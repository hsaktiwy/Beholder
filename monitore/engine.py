"""The engine: samples on a schedule, applies the rules, and keeps the current picture.

Work is split by cost. A fast thread handles CPU, memory, processes and sockets; a slow one
handles disks, software and logs, so that a hanging network share never freezes the screen.
"""
import collections
import os
import shutil
import subprocess
import threading
import time

from . import collect as c, scan, snapshot
from .config import Config
from .detect import Alerts, Rules
from .util import Caps, explain
from .watch import FileWatcher


class Engine:
    def __init__(self, cfg=None, log=True):
        self.cfg = cfg or Config()
        self.caps = Caps()
        self.listeners = []                            # called with each new alert
        self.alerts = Alerts(self.cfg, self.cfg.state_dir + "/alerts.jsonl" if log else None, self._new_alert)
        self.rules = Rules(self.cfg, self.alerts)
        self.procs = c.Processes(self.caps)
        self.files = FileWatcher(self.cfg.state_dir)
        self.flock = threading.Lock()                  # file watcher is used by both threads
        self.state = {"host": c.host(), "procs": [], "sockets": [], "mounts": [], "interfaces": [], "cpu": None, "mem": None,
                      "load": [0, 0, 0], "watched": [], "net": {}, "net_rates": {}, "disk_io": {"read": 0, "write": 0}, "psi": None,
                      "uptime": 0, "self_cpu": 0}
        self.rev = 0                                   # changes whenever slow data changes
        self.history = collections.deque(maxlen=600)
        self.recorder = collections.deque(maxlen=90)   # "black box": top processes every 10s, 15 min
        self.proclog = collections.deque(maxlen=800)
        self.stop, self.wake = threading.Event(), threading.Event()
        self.threads, self._cpu, self._net, self._disk = [], None, None, None
        self._traffic, self._last_auto = {}, 0.0
        self._due = {}
        self.caps.set("network.traffic_capture", "unavailable", "", "reading packet contents needs CAP_NET_RAW (root)" if os.getuid() else "not implemented")
        self.caps.set("short_lived_processes", "partial", "sampling", "a process that starts and ends between two samples is not seen; "
                      "catching all of them needs root (eBPF / audit)")
        self.caps.set("who_changed_a_file", "unavailable", "", "the kernel reports changes but not their author without root (audit / fanotify)")
        self.caps.set("storage", "ok" if not self.cfg.state_dir.startswith("/tmp/") else "partial", self.cfg.state_dir,
                      "" if not self.cfg.state_dir.startswith("/tmp/") else "data is kept under /tmp and may disappear at reboot")

    # --- scheduling ---
    def due(self, name, every):
        now = time.monotonic()
        if now >= self._due.get(name, 0):
            self._due[name] = now + every
            return True
        return False

    def start(self):
        for fn, name in ((self._fast_loop, "fast"), (self._slow_loop, "slow")):
            t = threading.Thread(target=fn, name=name, daemon=True)
            t.start()
            self.threads.append(t)

    def close(self):
        self.stop.set()
        self.wake.set()
        for t in self.threads:
            t.join(2)
        self._save()

    def _save(self):
        try:
            with self.flock:
                self.files.save()
        except OSError as e:
            self.caps.set("storage", "partial", self.cfg.state_dir, "cannot save: " + explain(e))

    def _guard(self, name, fn):
        """One broken feature must never take the others down."""
        try:
            fn()
        except Exception as e:
            self.caps.set("internal." + name, "unavailable", "", explain(e))

    def _fast_loop(self):
        while not self.stop.is_set():
            t = time.monotonic()
            self.cfg.reload()
            self._guard("fast", self.fast)
            self.wake.wait(max(0.1, self.cfg["interval"] - (time.monotonic() - t)))
            self.wake.clear()

    def _slow_loop(self):
        while not self.stop.is_set():
            self._guard("slow", self.slow)
            self.stop.wait(1)

    def put(self, **kw):
        self.state = dict(self.state, **kw)            # replaced, never mutated: readers need no lock

    # --- fast samples ---
    def fast(self, full=False):
        now, caps = time.time(), self.caps
        mono = time.monotonic()
        raw = caps.attempt("cpu", [("/proc/stat", lambda: c.parse_cpu(c.read("/proc/stat")))])
        cpu = c.cpu_percent(self._cpu, raw) if raw and self._cpu else {"total": 0.0, "cores": []}
        self._cpu = raw or self._cpu
        mem = caps.attempt("memory", [("/proc/meminfo", lambda: c.parse_meminfo(c.read("/proc/meminfo"))), ("free", c.mem_from_free)])
        try:
            procs = self.procs.sample(mem["total"] if mem else 0)
        except (OSError, c.Unavailable) as e:
            procs = caps.attempt("processes", [("ps", c.procs_from_ps)], [])
            caps.set("processes", "partial" if procs else "unavailable", "ps", "/proc failed: " + explain(e))
        net = caps.attempt("network.interfaces", [("/proc/net/dev", c.net_counters)], {})
        rates = {}
        if self._net and mono > self._net[0]:
            dt = mono - self._net[0]
            rates = {k: {"rx": max(0, v["rx"] - self._net[1][k]["rx"]) / dt, "tx": max(0, v["tx"] - self._net[1][k]["tx"]) / dt}
                     for k, v in net.items() if k in self._net[1]}
        self._net = (mono, net)
        disk = caps.attempt("disk.io", [("/proc/diskstats", c.disk_counters)], {})
        io = {"read": 0.0, "write": 0.0}
        if self._disk and mono > self._disk[0]:
            dt = mono - self._disk[0]
            for k, v in disk.items():
                if k in self._disk[1]:
                    io["read"] += max(0, v[0] - self._disk[1][k][0]) / dt
                    io["write"] += max(0, v[1] - self._disk[1][k][1]) / dt
        self._disk = (mono, disk)
        try:
            load = list(os.getloadavg())
        except OSError:
            load = [0, 0, 0]
        rx = sum(v["rx"] for k, v in rates.items() if k != "lo")
        tx = sum(v["tx"] for k, v in rates.items() if k != "lo")
        self.put(time=now, cpu=cpu, mem=mem, procs=procs, net=net, net_rates=rates, disk_io=io, load=load, uptime=c.uptime(),
                 self_cpu=next((p["cpu"] for p in procs if p["pid"] == os.getpid()), 0),
                 psi=caps.attempt("pressure", [("/proc/pressure", c.pressure)]))
        if raw and mem:
            self.history.append({"t": now, "cpu": cpu["total"], "mem": mem["percent"], "rx": round(rx), "tx": round(tx),
                                 "read": round(io["read"]), "write": round(io["write"])})
        self.rules.system(cpu, mem)
        self.rules.processes(procs, self.proclog)
        if full or self.due("sockets", 4):
            self.sockets(procs)
        self.put(watched=self.rules.watched_processes(procs, self.state["sockets"]))
        if self.cfg["watch_files"] and (full or self.due("userfiles", 2)):
            with self.flock:
                ev = self.files.check(self.cfg["watch_files"], builtin=False)
            self.rules.files(ev)
        if full or self.due("recorder", 10):
            top = sorted(procs, key=lambda p: (-p["cpu"], -p["rss"]))[:12]
            self.recorder.append({"t": now, "cpu": cpu["total"], "mem": mem["percent"] if mem else None, "load": load[0],
                                  "top": [{k: p[k] for k in ("pid", "name", "user", "cpu", "mem")} for p in top],
                                  "connections": sorted({"%s:%d %s" % (s["raddr"], s["rport"], s["name"] or s["user"]) for s in self.state["sockets"]
                                                         if s["state"] == "ESTABLISHED" and not s["raddr"].startswith("127.")})[:40]})

    def sockets(self, procs):
        socks = c.collect_sockets(self.caps, procs)
        traffic = self.caps.attempt("network.per_connection_traffic", [("ss -ti", c.tcp_traffic)], {})
        t, prev = time.monotonic(), self._traffic
        for s in socks:
            k = (s["laddr"], s["lport"], s["raddr"], s["rport"])
            s["rx"], s["tx"] = traffic.get(k, (None, None))
            s["rate"] = 0
            if k in traffic and k in prev.get("v", {}):
                s["rate"] = round(max(0, sum(traffic[k]) - sum(prev["v"][k])) / max(0.1, t - prev["t"]))
        self._traffic = {"t": t, "v": traffic}
        self.put(sockets=socks, unix=self.caps.attempt("sockets.unix", [("/proc/net/unix", c.unix_listeners)], []))
        self.rules.sockets(socks, procs)

    # --- slow samples ---
    def slow(self, full=False):
        caps, a = self.caps, self.caps.attempt
        if full or self.due("medium", 30):
            m = c.mounts(caps)
            users = a("users", [("/var/run/utmp", c.users_utmp), ("loginctl", c.users_loginctl), ("who", c.users_who)], [])
            usb, mods = a("usb", [("/sys/bus/usb", c.usb_devices)], []), a("kernel.modules", [("/proc/modules", c.modules)], [])
            arp, routes = a("network.neighbours", [("/proc/net/arp", c.neighbours)], []), a("network.routes", [("/proc/net/route", c.routes)], [])
            ifs = c.interfaces(self.state.get("net") or a("network.interfaces", [("/proc/net/dev", c.net_counters)], {}))
            temps = a("temperature", [("/sys/class/hwmon, thermal", c.temperatures)], [])
            self.put(mounts=m, users=users, usb=usb, modules=mods, arp=arp, routes=routes, interfaces=ifs, temps=temps,
                     dns=a("network.dns", [("/etc/resolv.conf", c.dns)], []))
            self.rules.slow(m, users, usb, mods, arp, routes, ifs)
            with self.flock:
                ev = self.files.check(self.cfg["watch_files"], user=full) + self.files.crontab(caps)
                unreadable = [r["path"] for r in self.files.status.values() if r["error"]]
            caps.set("files.integrity", "partial" if unreadable else "ok", "fingerprint comparison",
                     "limited on: " + ", ".join(unreadable[:12]) if unreadable else "")
            self.rules.files(ev)
            self._save()
            self.rev += 1
        if full or self.due("logs", 60):
            self.put(logs=a("logs.system", scan.logs(), []), auth=a("logs.authentication", scan.auth_logs(), []),
                     services=a("services", [("systemctl", scan.services), ("openrc", scan.services_openrc)], []),
                     kernel=scan.kernel_settings(), access=scan.access_report())
            self.rules.software(None, None, self.state["services"])
            self.rev += 1
        if full or self.due("software", 600):
            sw = scan.software(caps, self.state["mounts"])
            caps.set("software", "ok" if not sw["skipped"] else "partial", "PATH scan",
                     "slow network folders were skipped: " + ", ".join(sw["skipped"][:4]) if sw["skipped"] else "")
            self.put(software=sw)
            self.rules.software(sw, None, None)
            self.rev += 1
        if full or self.due("suid", 1800):
            suid = scan.suid_files(caps)
            self.put(suid=suid)
            self.rules.software(None, suid, None)
            self.rev += 1

    def once(self):
        """A complete picture, synchronously (for reports and snapshots from the command line)."""
        self.fast(full=True)
        time.sleep(0.6)
        self.slow(full=True)
        self.fast(full=True)

    # --- actions ---
    def _new_alert(self, a):
        for fn in self.listeners:
            try:
                fn(a)
            except Exception:
                pass
        loud = a["severity"] == "critical" or a["watched"]
        if self.threads and loud and self.cfg["notify"]:
            self._desktop(a)
        if self.threads and a["severity"] == "critical" and self.cfg["auto_snapshot"] and time.time() - self._last_auto > 300:
            self._last_auto = time.time()
            threading.Timer(1.0, lambda: self._guard("auto_snapshot", lambda: self.snapshot("auto-" + a["category"]))).start()

    def _desktop(self, a):
        exe = shutil.which("notify-send")
        if not exe or not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            self.caps.set("desktop_notifications", "unavailable", "", "notify-send is missing" if not exe else "no graphical session",
                          ["alerts still show in the terminal banner (with a bell) and in the web page"])
            return
        self.caps.set("desktop_notifications", "ok", "notify-send")
        subprocess.Popen([exe, "-u", "critical" if a["severity"] == "critical" else "normal", "--", "monitore: " + a["title"], a["detail"][:200]],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

    def dump(self):
        with self.flock:
            files = {r: dict(e) for r, e in self.files.roots.items()}
        return {"monitore": 1, "time": time.time(), "state": self.state, "alerts": self.alerts.list(), "caps": self.caps.items, "files": files,
                "history": list(self.history), "recorder": list(self.recorder), "proclog": list(self.proclog)}

    def snapshot(self, label="manual"):
        return snapshot.save(self.cfg.snap_dir, self.dump(), label)

    def watch(self, kind, value, add=True):
        """Add/remove a watch. Returns the normalised value."""
        value = value.strip()
        if not value or len(value) > 1000 or any(ord(ch) < 32 for ch in value):
            raise ValueError("empty or invalid value")
        key = {"file": "watch_files", "proc": "watch_procs"}[kind]
        if kind == "file":
            value = os.path.abspath(os.path.expanduser(value))
            if add and value.startswith(("/proc", "/sys")) or value == "/":
                raise ValueError("%s cannot be watched as files" % value)
        if add:
            self.cfg.add(key, value)
        else:
            self.cfg.remove(key, value)
            if kind == "file":
                with self.flock:
                    self.files.forget(value)
        self.wake.set()
        return value

    def mute(self, key):
        self.cfg.add("muted", key)
        self.alerts.drop(key)

    def sorted_caps(self):
        return sorted(self.caps.items.values(), key=lambda x: ({"unavailable": 0, "partial": 1, "ok": 2}[x["status"]], x["name"]))
