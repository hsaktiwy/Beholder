"""Command line entry point."""
import argparse
import json
import os
import signal
import sys

from . import __version__, scan, snapshot, views as v
from .config import Config
from .engine import Engine
from .util import Unavailable, clock, explain, human

COLORS = {"": "", "dim": "2", "good": "32", "warn": "33", "bad": "1;31", "head": "1;36", "accent": "36"}


class Out:
    def __init__(self):
        self.color = sys.stdout.isatty() and "NO_COLOR" not in os.environ

    def line(self, cells):
        parts = []
        for c in cells:
            t, st = (c, "") if isinstance(c, str) else c
            if t:
                parts.append("\033[%sm%s\033[0m" % (COLORS[st], t) if self.color and COLORS[st] else t)
        print("  ".join(parts))

    def rows(self, rows):
        for r in v.align(rows):
            self.line(r[0] if isinstance(r, tuple) else r)


def collect_now(cfg):
    print("Looking at the machine, this takes a few seconds...", file=sys.stderr)
    e = Engine(cfg, log=False)
    e.once()
    return e


def cmd_live(a, cfg):
    from . import tui, web
    e, srv, url = Engine(cfg), None, ""
    if a.cmd == "web" or a.web:
        srv, url = web.serve(e, a.host, a.port)
        if not srv.local_only:
            print("WARNING: listening on %s without encryption: people on the network can reach this page,\nand could read its key in transit. Prefer: ssh -L %d:127.0.0.1:%d <machine>" % (
                a.host, srv.server_port, srv.server_port), file=sys.stderr)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    signal.signal(signal.SIGHUP, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    e.start()
    try:
        if a.cmd == "web":
            print("Open this link in your browser (it contains your private key, do not share it):\n\n    %s\n\nCtrl+C to stop." % url, flush=True)
            e.listeners.append(lambda x: print("%s %-8s %s - %s" % (clock(x["first"]), x["severity"], x["title"], x["detail"]), flush=True))
            web.wait(e)
        else:
            tui.main(e, url)
    except KeyboardInterrupt:
        pass
    finally:
        if srv:
            srv.shutdown()
        e.close()
    return 0


def cmd_report(a, cfg):
    e = collect_now(cfg)
    if a.json:
        json.dump(e.dump(), sys.stdout, indent=1)
        print()
        return 0
    o, s = Out(), e.state
    h, m = s["host"], s["mem"] or {"percent": 0, "used": 0, "total": 0}
    o.line([("%s  %s  kernel %s" % (h["hostname"], h["os"], h["kernel"]), "head"), clock(s["time"], True)])
    o.line(["CPU %.0f%% (%s)" % (s["cpu"]["total"], h["cpu"]), "RAM %.0f%% (%s / %s)" % (m["percent"], human(m["used"]), human(m["total"])), "load %.2f" % s["load"][0]])
    sections = [("ALERTS", v.alert_rows(e) or [[("nothing suspicious found", "good")]]),
                ("TOP PROCESSES", [[c for c in r[0]] for r in v.proc_rows(e)[:a.top]]), ("NETWORK", v.net_info_rows(e) + [r[0] for r in v.net_rows(e)]),
                ("FILESYSTEMS", v.fs_rows(e)), ("SOFTWARE", v.software_rows(e)), ("WATCH", v.watch_rows(e)), ("ACCESS", v.access_rows(e)), ("DOCTOR", v.caps_rows(e))]
    for name, rows in sections:
        print()
        o.line([("== %s ==" % name, "head")])
        o.rows(rows)
    return 0


def cmd_access(a, cfg):
    o = Out()
    if a.path:
        for p in a.path:
            r = scan.explain_access(p)
            o.line([(r["path"], "accent"), r["kind"], (r["owner"], "dim")])
            o.line(["  "] + [(n + ": yes", "good") if r[k] else (n + ": no", "bad") for n, k in (("read", "read"), ("write", "write"), ("execute/enter", "exec"))])
            for w in r["why"]:
                o.line(["   ", w])
        return 0
    e = Engine(cfg, log=False)
    e.put(access=scan.access_report(), kernel=scan.kernel_settings())
    o.rows(v.access_rows(e))
    return 0


def cmd_doctor(a, cfg):
    Out().rows(v.caps_rows(collect_now(cfg)))
    return 0


def cmd_snapshot(a, cfg):
    e = collect_now(cfg)
    print(os.path.join(cfg.snap_dir, e.snapshot(a.label)))
    return 0


def cmd_snapshots(a, cfg):
    items = snapshot.listing(cfg.snap_dir)
    for i in items:
        print("%-52s %9s  %s" % (i["name"], human(i["size"]), clock(i["time"], True)))
    print("%d snapshot(s) in %s" % (len(items), cfg.snap_dir))
    return 0


def cmd_show(a, cfg):
    d, o = snapshot.load(cfg.snap_dir, a.name), Out()
    s = d["state"]
    o.line([("%s on %s (%s)" % (clock(d["time"], True), s["host"]["hostname"], s["host"]["os"]), "head")])
    o.line([v.head("Alerts at that moment")[0]])
    for x in d["alerts"]:
        o.line([(clock(x["last"]), "dim"), (x["severity"], v.SEV[x["severity"]]), x["title"], (x["detail"], "dim")])
    o.line([v.head("The minutes before")[0]])
    for r in d["recorder"]:
        o.line([(clock(r["t"]), "dim"), "cpu %3.0f%%  ram %3.0f%%  load %.2f" % (r["cpu"], r["mem"] or 0, r["load"]),
                (", ".join("%s %.0f%%" % (p["name"], p["cpu"]) for p in r["top"][:4] if p["cpu"] >= 1), "")])
    o.line([v.head("Processes started / stopped")[0]])
    for p in d["proclog"][-60:]:
        o.line([(clock(p["t"]), "dim"), (p["event"], "good" if p["event"] == "start" else "warn"), str(p["pid"]), p["user"], p["cmd"] or p["name"]])
    o.line([v.head("Processes")[0]])
    for p in sorted(s["procs"], key=lambda p: -p["cpu"])[:40]:
        o.line([("%7d" % p["pid"], "dim"), "%-10s %5.1f%% %8s" % (p["user"], p["cpu"], human(p["rss"])), p["cmd"] or p["name"]])
    o.line([v.head("Sockets")[0]])
    for x in s["sockets"]:
        o.line(["%-5s %s:%d -> %s:%d" % (x["proto"], x["laddr"], x["lport"], x["raddr"], x["rport"]), (x["state"], "accent"), x["user"], x["name"]])
    return 0


def cmd_diff(a, cfg):
    old = snapshot.load(cfg.snap_dir, a.old)
    new = collect_now(cfg).dump() if a.new == "now" else snapshot.load(cfg.snap_dir, a.new)
    d, o = snapshot.diff(old, new), Out()
    o.line([("From %s to %s" % (clock(d["from"], True), clock(d["to"], True)), "head")])
    for s in d["sections"]:
        o.line(v.head(s["section"]))
        o.rows([[("+ " + x, "good")] for x in s["added"]] + [[("- " + x, "bad")] for x in s["removed"]] + [[("~ " + x, "warn")] for x in s["changed"]])
    if not d["sections"]:
        print("No difference.")
    return 0


def cmd_watch(a, cfg):
    e = Engine(cfg, log=False)
    if a.action == "list":
        for k, n in (("watch_files", "file"), ("watch_procs", "proc")):
            for x in cfg[k]:
                print("%s  %s" % (n, x))
        return 0
    if not a.kind or not a.value:
        raise Unavailable("usage: monitor.py watch %s file|proc VALUE" % a.action)
    val = e.watch(a.kind, a.value, a.action == "add")
    if a.kind == "file" and a.action == "add":      # take the reference fingerprint right now
        e.files.check([val], builtin=False)
        e.files.save()
    print("%s %s: %s" % ("Watching" if a.action == "add" else "No longer watching", a.kind, val))
    return 0


def cmd_mute(a, cfg):
    if not a.key:
        print("\n".join(cfg["muted"]) or "nothing is muted")
    elif a.remove:
        print("unmuted" if cfg.remove("muted", a.key) else "that key is not muted")
    else:
        cfg.add("muted", a.key)
        print("muted")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="monitor.py", description="Unprivileged Linux monitor: terminal and web. Without a command it opens the terminal view.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--data-dir", help="keep settings, baseline and snapshots in this folder instead of ~/.config and ~/.local/state")
    sub = p.add_subparsers(dest="cmd", metavar="command")

    def add(name, fn, text):
        s = sub.add_parser(name, help=text, description=text)
        s.set_defaults(fn=fn)
        return s
    for n, t in (("tui", "interactive terminal view (default)"), ("web", "web page on this machine")):
        s = add(n, cmd_live, t)
        s.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this machine only)")
        s.add_argument("--port", type=int, default=8765)
        if n == "tui":
            s.add_argument("--web", action="store_true", help="serve the web page at the same time")
    s = add("report", cmd_report, "print everything once")
    s.add_argument("--json", action="store_true")
    s.add_argument("--top", type=int, default=25, help="number of processes")
    add("access", cmd_access, "what may I read, write, run? optionally explain given paths").add_argument("path", nargs="*")
    add("doctor", cmd_doctor, "which features work here, and why the others do not")
    add("snapshot", cmd_snapshot, "save the state of the machine").add_argument("label", nargs="?", default="manual")
    add("snapshots", cmd_snapshots, "list saved snapshots")
    add("show", cmd_show, "read a snapshot").add_argument("name", nargs="?", default="last")
    s = add("diff", cmd_diff, "compare two snapshots, or a snapshot with now")
    s.add_argument("old", nargs="?", default="last")
    s.add_argument("new", nargs="?", default="now")
    s = add("watch", cmd_watch, "add, remove or list watched files and processes")
    s.add_argument("action", choices=("add", "remove", "list"))
    s.add_argument("kind", nargs="?", choices=("file", "proc"))
    s.add_argument("value", nargs="?")
    s = add("mute", cmd_mute, "hide one alert for good (by its key), or list muted ones")
    s.add_argument("key", nargs="?")
    s.add_argument("--remove", action="store_true")
    a = p.parse_args(argv)
    if not a.cmd:
        a = p.parse_args((argv if argv is not None else sys.argv[1:]) + ["tui"])
    try:
        os.nice(5)                                  # never compete with real work
    except OSError:
        pass
    try:
        return a.fn(a, Config(os.path.abspath(a.data_dir) if a.data_dir else None))
    except (Unavailable, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        return 0
    except OSError as e:
        print("error: %s" % explain(e), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
