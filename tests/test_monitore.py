"""Run with: python3 -m unittest discover -s tests"""
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from monitore import collect, config, detect, engine, scan, snapshot, util, views, watch, web  # noqa: E402


class Temp(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.cfg = config.Config(self.dir + "/data")

    def file(self, name, text=""):
        p = os.path.join(self.dir, name)
        with open(p, "w") as f:
            f.write(text)
        return p


def proc(**kw):
    p = {"pid": 900001, "ppid": 1, "name": "x", "user": "u", "uid": os.getuid(), "state": "S", "cpu": 0, "start": 5, "cmd": "x", "exe": "/usr/bin/x",
         "tracer": 0, "kernel": False, "rss": 1}
    p.update(kw)
    return p


def sock(**kw):
    s = {"proto": "tcp", "laddr": "10.0.0.1", "lport": 40000, "raddr": "9.9.9.9", "rport": 443, "state": "ESTABLISHED", "uid": 1, "user": "u", "inode": 1,
         "pid": 900001, "name": "x", "stdin": False}
    s.update(kw)
    return s


class Parsers(unittest.TestCase):
    def test_stat_with_hostile_name(self):
        rest = "S 7 1 1 34816 1 0 0 0 0 0 30 12 0 0 20 5 3 0 999 1000 50 " + "0 " * 30
        s = collect.parse_stat("42 (a) R (b\n) " + rest)
        self.assertEqual((s["pid"], s["ppid"], s["ticks"], s["nice"], s["threads"], s["start"]), (42, 7, 42, 5, 3, 999))
        self.assertEqual(s["name"], "a) R (b?")

    def test_addresses(self):
        if sys.byteorder == "little":
            self.assertEqual(collect.parse_addr("0100007F:1F90"), ("127.0.0.1", 8080))
            self.assertEqual(collect.parse_addr("00000000000000000000000001000000:0050"), ("::1", 80))
            self.assertEqual(collect.parse_addr("0000000000000000FFFF00000100007F:0050"), ("127.0.0.1", 80))
        self.assertEqual(collect.split_hostport("[::ffff:1.2.3.4]:5"), ("1.2.3.4", 5))
        self.assertEqual(collect.split_hostport("127.0.0.53%lo:53"), ("127.0.0.53", 53))

    def test_cpu(self):
        a, b = collect.parse_cpu("cpu 0 0 0 100 0 0 0 0\ncpu0 0 0 0 100 0 0 0 0\nintr 1"), collect.parse_cpu("cpu 25 0 0 175 0 0 0 0\ncpu0 25 0 0 175 0 0 0 0")
        self.assertEqual(collect.cpu_percent(a, b), {"total": 25.0, "cores": [25.0]})

    def test_mounts(self):
        m = collect.parse_mounts("36 35 0:40 / /home/me\\040x rw,nosuid shared:1 - nfs4 srv:/export rw\n37 35 8:1 /data /srv rw - ext4 /dev/sda1 rw\n38 1 0:5 / /proc rw - proc proc rw")
        self.assertEqual(m[0]["mount"], "/home/me x")
        self.assertEqual(collect.classify_mount(m[0])[0], "network")
        self.assertIn("bind mount", collect.classify_mount(m[1])[1][0])
        self.assertEqual(collect.classify_mount(m[2]), ("pseudo", []))

    def test_utmp(self):
        rec = struct.pack("hi32s4s32s256shhiii4i20s", 7, 1, b"pts/0", b"", b"bob", b"1.2.3.4", 0, 0, 0, 1234, 0, 0, 0, 0, 0, b"")
        self.assertEqual(collect.parse_utmp(rec + b"junk"), [{"user": "bob", "tty": "pts/0", "host": "1.2.3.4", "since": 1234}])

    def test_redact_and_clean(self):
        self.assertEqual(util.redact("mysql --password=hunter2 -u x"), "mysql --password=*** -u x")
        self.assertEqual(util.redact("curl --token abc http://x"), "curl --token *** http://x")
        self.assertEqual(util.redact("ls -la"), "ls -la")
        self.assertEqual(util.clean("a\x1b[2Jb"), "a?[2Jb")

    def test_proc_sys_is_readable(self):
        self.assertTrue(util.read("/proc/sys/kernel/ostype").startswith("Linux"))


class CapsTest(unittest.TestCase):
    def test_fallback_and_reason(self):
        c = util.Caps()

        def bad():
            raise util.Unavailable("no such thing")
        self.assertEqual(c.attempt("f", [("first", bad), ("second", lambda: 7)]), 7)
        self.assertEqual((c.items["f"]["status"], c.items["f"]["method"], c.items["f"]["tried"]), ("ok", "second", ["first: no such thing"]))
        self.assertEqual(c.attempt("g", [("first", bad)], []), [])
        self.assertIn("no such thing", c.items["g"]["reason"])

    def test_missing_command_and_hang(self):
        with self.assertRaisesRegex(util.Unavailable, "not installed"):
            util.run(["surely-not-a-command"])
        with self.assertRaisesRegex(util.Unavailable, "not responding"):
            util.with_timeout("t", lambda: time.sleep(1), 0.05)
        with self.assertRaisesRegex(util.Unavailable, "still blocked"):
            util.with_timeout("t", lambda: 1, 0.05)


class Files(Temp):
    def changes(self, w, path):
        return [(e["what"], os.path.basename(e["path"]), e["detail"]) for e in w.check([path], builtin=False)]

    def test_lifecycle(self):
        d = self.dir + "/w"
        os.mkdir(d)
        f = self.file("w/a", "one")
        w = watch.FileWatcher(self.dir)
        self.assertEqual(self.changes(w, d), [])
        self.assertEqual(self.changes(w, d), [])
        self.file("w/a", "two!")
        self.assertIn("content changed", self.changes(w, d)[0][2])
        os.chmod(f, 0o777)
        self.assertIn("permissions", self.changes(w, d)[0][2])
        self.file("w/b")
        self.assertEqual(self.changes(w, d)[0][:2], ("created", "b"))
        os.unlink(f)
        self.assertEqual(self.changes(w, d)[0][:2], ("deleted", "a"))
        self.assertEqual(self.changes(w, d), [])

    def test_forged_date(self):
        f = self.file("x", "aaa")
        w = watch.FileWatcher(self.dir)
        self.changes(w, f)
        st = os.stat(f)
        self.file("x", "bbb")
        os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertIn("forged", self.changes(w, f)[0][2])

    def test_change_while_off(self):
        f = self.file("x", "aaa")
        w = watch.FileWatcher(self.dir)
        w.check([f], builtin=False)
        w.save()
        self.file("x", "bbbb")
        e = watch.FileWatcher(self.dir).check([f], builtin=False)
        self.assertTrue(e[0]["offline"])

    def test_missing_then_created_and_fifo(self):
        w, p = watch.FileWatcher(self.dir), self.dir + "/later"
        self.assertEqual(self.changes(w, p), [])
        os.mkfifo(p)                                # must not block on it
        self.assertEqual(self.changes(w, p)[0][0], "created")

    def test_many_changes_are_grouped(self):
        d = self.dir + "/w"
        os.mkdir(d)
        w = watch.FileWatcher(self.dir)
        self.changes(w, d)
        for i in range(50):
            self.file("w/%d" % i)
        ev = self.changes(w, d)
        self.assertEqual(len(ev), 9)
        self.assertIn("42 more", ev[-1][2])


class RulesTest(Temp):
    def setUp(self):
        super().setUp()
        self.a = detect.Alerts(self.cfg)
        self.r = detect.Rules(self.cfg, self.a)

    def keys(self, sev=None):
        return [a["title"] for a in self.a.list() if sev in (None, a["severity"])]

    def test_suspicious_processes(self):
        self.r.processes([proc(exe="/tmp/evil"), proc(pid=900002, exe="/usr/bin/x (deleted)"), proc(pid=900003, cmd="[kworker/0:1]", exe="/usr/bin/perl"),
                          proc(pid=900004), proc(pid=900005, cmd="[kworker/0:2]", exe="", kernel=True)], [])
        self.assertEqual(len(self.keys()), 3)
        self.assertEqual(len(self.keys("critical")), 1)

    def test_condition_resolves_and_returns(self):
        p = proc(exe="/tmp/evil")
        self.r.processes([p], [])
        self.assertTrue(self.a.list()[0]["active"])
        self.r.processes([], [])
        self.assertFalse(self.a.list()[0]["active"])
        self.r.processes([p], [])
        self.assertEqual((self.a.list()[0]["active"], self.a.list()[0]["count"]), (True, 2))

    def test_reverse_shell(self):
        self.r.sockets([sock(stdin=True)], [proc(name="bash")])
        self.assertIn("takes its commands from the network", self.keys("critical")[0])
        self.setUp()
        self.r.sockets([sock(stdin=True)], [proc(name="sshd")])
        self.assertEqual(self.keys(), [])

    def test_new_listener_only_after_first_look(self):
        l = sock(state="LISTEN", laddr="0.0.0.0", lport=8080, raddr="0.0.0.0", rport=0)
        self.r.sockets([l], [])
        self.assertEqual(self.keys(), [])
        self.r.sockets([l, dict(l, lport=9090)], [])
        self.assertEqual(self.keys(), ["New listening port 9090 (tcp)"])

    def test_watched_process(self):
        self.cfg.add("watch_procs", "fire")
        p = proc(name="firefox", cmd="firefox")
        self.r.watched_processes([], [])
        self.r.watched_processes([p], [])
        self.r.watched_processes([p], [sock()])
        self.r.watched_processes([], [])
        self.assertEqual(len(self.keys()), 3)
        self.assertTrue(all(a["watched"] for a in self.a.list()))

    def test_gateway_spoof(self):
        route = [{"default": True, "gateway": "1.1.1.1"}]
        for mac in ("aa", "aa", "bb"):
            self.r.slow([], [], [], [], [{"ip": "1.1.1.1", "mac": mac}], route, [])
        self.assertEqual(len(self.keys("critical")), 1)

    def test_services_scan_keeps_suid_alerts(self):
        s = {"path": "/x", "writable": False, "mine": False, "packaged": False, "owner": "root", "mode": "-rws"}
        self.r.software(None, [s], None)
        self.r.software(None, None, [{"active": "active"}])
        self.assertTrue(self.a.list()[0]["active"])

    def test_same_program_is_one_alert_and_repeat_notifies(self):
        self.r.processes([proc(pid=900001 + i, exe="/tmp/w") for i in range(30)], [])
        self.assertEqual(len(self.keys()), 1)
        self.assertIn("30 processes", self.keys()[0])
        got = []
        self.a.on_new = got.append
        self.a.add("e", "info", "c", "E")
        self.a.add("e", "info", "c", "E")                 # burst: quiet
        self.a.items["e"]["last"] -= 60
        self.a.add("e", "info", "c", "E")
        self.assertEqual([x["count"] for x in got], [1, 3])
        self.assertNotEqual(got[0]["id"], got[1]["id"])

    def test_mute_and_order(self):
        self.a.add("a", "critical", "c", "A")
        self.a.add("b", "warning", "c", "B", watched=True)
        self.assertEqual(self.keys(), ["B", "A"])
        self.cfg.add("muted", "c")
        self.a.add("c", "critical", "c", "C")
        self.assertNotIn("C", self.keys())


class ConfigTest(Temp):
    def test_bad_values_are_ignored(self):
        util.write_private(self.cfg.path, json.dumps({"interval": "fast", "cpu_alert": -5, "watch_files": [1, "/a"], "notify": "x"}))
        c = config.Config(self.dir + "/data")
        self.assertEqual((c["interval"], c["cpu_alert"], c["watch_files"], c["notify"]), (2.0, 5, ["/a"], True))
        util.write_private(self.cfg.path, "{broken")
        self.assertEqual(config.Config(self.dir + "/data")["interval"], 2.0)

    def test_private(self):
        self.cfg.add("muted", "x")
        self.assertEqual(os.stat(self.cfg.path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.cfg.snap_dir).st_mode & 0o777, 0o700)


class Access(Temp):
    def test_explain(self):
        f = self.file("a", "x")
        os.chmod(f, 0o400)
        r = scan.explain_access(f)
        self.assertTrue(r["read"])
        if os.getuid():
            self.assertFalse(r["write"])
            self.assertIn("'r--'", r["why"][0])
        self.assertIn("does not exist", scan.explain_access(self.dir + "/no")["why"][0])


class Live(Temp):
    """Against the real machine: must work on any Linux, whatever is missing."""

    def test_engine_snapshot_web(self):
        child = subprocess.Popen(["sleep", "30"])
        self.addCleanup(lambda: (child.kill(), child.wait()))
        srv = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(srv.close)
        e = engine.Engine(self.cfg, log=False)
        e.once()
        self.assertEqual([n for n in e.caps.items if n.startswith("internal")], [])
        self.assertIn(child.pid, [p["pid"] for p in e.state["procs"]])
        mine = [s for s in e.state["sockets"] if s["lport"] == srv.getsockname()[1]]
        self.assertEqual(mine[0]["pid"], os.getpid())
        for fn in (views.alert_rows, views.proc_rows, views.net_rows, views.net_info_rows, views.fs_rows, views.software_rows, views.watch_rows,
                   views.access_rows, views.caps_rows, views.log_rows):
            views.align(fn(e))
        name = e.snapshot("../../evil name")
        self.assertRegex(name, r"^\d{8}-\d{6}_evil-name\.json\.gz$")
        old = snapshot.load(self.cfg.snap_dir, name)
        child.kill()
        child.wait()
        e.fast(full=True)
        d = {s["section"]: s for s in snapshot.diff(old, e.dump())["sections"]}
        self.assertTrue(any("sleep 30" in x for x in d["Processes"]["removed"]))

        w, url = web.serve(e, port=0)
        self.addCleanup(w.server_close)
        self.addCleanup(w.shutdown)
        base = url.split("#")[0]

        def call(path, key=w.key, body=None, **hdr):
            req = urllib.request.Request(base + path, headers=dict({"X-Key": key}, **hdr), data=json.dumps(body).encode() if body is not None else None)
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as err:
                with err:
                    return err.code, err.read()
        self.assertEqual(call("", key="")[0], 200)
        self.assertEqual(call("api/state", key="")[0], 401)
        self.assertEqual(call("api/state", key="wrong")[0], 401)
        self.assertEqual(call("api/state", Host="evil.example")[0], 403)
        code, data = call("api/state")
        self.assertEqual(code, 200)
        self.assertIn("slow", json.loads(data))
        self.assertEqual(call("api/process?pid=%d" % os.getpid())[0], 200)
        self.assertEqual(call("api/process?pid=abc")[0], 400)
        self.assertEqual(call("api/process?pid=99999999")[0], 409)
        self.assertEqual(call("api/download?name=../config.json")[0], 409)
        self.assertEqual(call("api/download?name=" + name)[0], 200)
        self.assertEqual(call("api/diff?a=%s&b=now" % name)[0], 200)
        self.assertEqual(call("api/watch", body={"kind": "file", "value": self.dir})[0], 200)
        self.assertEqual(self.cfg["watch_files"], [self.dir])
        self.assertEqual(call("api/watch", body={"kind": "file", "value": "/proc/1"})[0], 400)
        self.assertEqual(call("api/watch", body=[1])[0], 400)
        self.assertEqual(call("api/nothing", body={})[0], 404)


if __name__ == "__main__":
    unittest.main()
