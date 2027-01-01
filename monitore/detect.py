"""Alerts and the rules that raise them.

Two kinds: an *event* happened once (a file changed); a *condition* is true for a while
(disk full) and is marked resolved when it stops. Rules are hints to look at, not verdicts.
"""
import collections
import json
import os
import re
import threading
import time

RANK = {"critical": 3, "warning": 2, "info": 1}
ME = os.getuid()


class Alerts:
    def __init__(self, cfg, log_path=None, on_new=None):
        self.cfg, self.log_path, self.on_new = cfg, log_path, on_new
        self.items, self.lock, self.next = collections.OrderedDict(), threading.RLock(), 1
        self.seen = {}

    def add(self, key, severity, category, title, detail="", watched=False, condition=False):
        if key in self.cfg["muted"]:
            return
        now = time.time()
        with self.lock:
            if condition:
                self.seen[key] = now
            a = self.items.get(key)
            if a and (a["active"] if condition else now - a["last"] < 300):
                again = not condition and now - a["last"] > 10
                a["last"], a["title"], a["detail"] = now, title, detail
                if not condition:
                    a["count"] += 1
                    a["acked"] = False
                if again:                            # it happened again: notify again, as the same line
                    a["id"], self.next = self.next, self.next + 1
                    self._log(a)
                    if self.on_new:
                        self.on_new(dict(a))
                return
            a = {"id": self.next, "key": key, "severity": severity, "category": category, "title": title, "detail": detail,
                 "first": now, "last": now, "count": (a["count"] + 1) if a else 1, "watched": watched, "condition": condition,
                 "active": condition, "acked": False}
            self.next += 1
            self.items.pop(key, None)
            self.items[key] = a
            while len(self.items) > 600:
                self.items.pop(next((k for k, v in self.items.items() if not v["active"]), next(iter(self.items))))
            self._log(a)
        if self.on_new:
            self.on_new(dict(a))

    def settle(self, prefixes, started):
        """Conditions of these families that were not raised again since `started` are over."""
        with self.lock:
            for k, a in self.items.items():
                if a["active"] and k.startswith(prefixes) and self.seen.get(k, 0) < started:
                    a["active"], a["last"] = False, time.time()

    def ack(self, ident):
        with self.lock:
            for a in self.items.values():
                if ident == "all" or a["id"] == ident:
                    a["acked"] = True

    def drop(self, key):
        with self.lock:
            self.items.pop(key, None)

    def list(self):
        """Unacknowledged first, then what the user asked to watch, then severity, then newest."""
        with self.lock:
            return [dict(a) for a in sorted(self.items.values(), key=lambda a: (
                a["acked"], a["condition"] and not a["active"], not a["watched"], -RANK[a["severity"]], -a["last"]))]

    def _log(self, a):
        if not self.log_path:
            return
        try:
            if os.path.exists(self.log_path) and os.path.getsize(self.log_path) > 2 << 20:
                os.replace(self.log_path, self.log_path + ".1")
            fd = os.open(self.log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps({k: a[k] for k in ("first", "severity", "category", "title", "detail", "key", "watched")}) + "\n")
        except OSError:
            pass                                     # disk full / quota: alerts still show on screen


SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "ash"}
MINERS = re.compile(r"\b(xmrig|minerd|cpuminer|ethminer|nbminer|t-rex|cgminer|stratum\+tcp)\b", re.I)
TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")
ODD_PORTS = {4444: "Metasploit default", 1337: "common backdoor port", 31337: "common backdoor port", 6667: "IRC, used by old botnets",
             3333: "mining pools", 5555: "ADB / mining", 9001: "Tor", 9050: "Tor"}


def is_local(ip):
    return ip.startswith("127.") or ip in ("::1", "0.0.0.0", "::")


def endpoint(ip, port):
    return ("[%s]:%d" if ":" in ip else "%s:%d") % (ip, port)


def who(p):
    return "%s (pid %d, %s)" % (p["name"], p["pid"], p["user"])


class Rules:
    def __init__(self, cfg, alerts):
        self.cfg, self.a, self.hot = cfg, alerts, {}
        self.prev = {}
        self.procs_seen = None
        self.watch_state = {}

    def changed(self, name, new):
        """Set of things added/removed since last time; nothing the first time."""
        new, old = set(new), self.prev.get(name)
        self.prev[name] = new
        return (set(), set()) if old is None else (new - old, old - new)

    # --- every sample ---
    def system(self, cpu, mem):
        t, lim = time.time(), self.cfg["mem_alert"]
        if mem and mem["percent"] >= lim:
            self.a.add("sys:mem", "warning", "system", "Memory is %.0f%% used" % mem["percent"], "limit is %d%%" % lim, condition=True)
        self.a.settle(("sys:mem",), t)

    def processes(self, procs, log):
        t, own = time.time(), os.getpid()
        cur = {(p["pid"], p["start"]): p for p in procs}
        if self.procs_seen is not None:
            for k in cur.keys() - self.procs_seen.keys():
                p = cur[k]
                if not p["kernel"] and p["ppid"] != own:
                    log.append({"t": t, "event": "start", "pid": p["pid"], "ppid": p["ppid"], "user": p["user"], "name": p["name"], "cmd": p["cmd"][:300]})
            for k in self.procs_seen.keys() - cur.keys():
                p = self.procs_seen[k]
                if not p["kernel"] and p["ppid"] != own:
                    log.append({"t": t, "event": "exit", "pid": p["pid"], "ppid": p["ppid"], "user": p["user"], "name": p["name"], "cmd": p["cmd"][:300]})
        self.procs_seen = cur
        byid, hot, groups = {p["pid"]: p for p in procs}, {}, {}
        for p in procs:
            if p["pid"] == own:
                continue
            # Keys use the program, not the pid: muting survives restarts, and 50 workers are one alert.
            k, ident = "proc:%s:%s:" % (p["user"], p["name"]), (p["pid"], p["start"])
            if p["cpu"] >= self.cfg["cpu_alert"]:
                hot[ident] = self.hot.get(ident, t)
                if t - hot[ident] >= 20:
                    self.a.add(k + "cpu", "info", "process", "%s has been using %.0f%% CPU" % (who(p), p["cpu"]), "for %ds - %s" % (t - hot[ident], p["cmd"][:200]), condition=True)
            if p["kernel"]:
                continue
            exe = p["exe"]
            if exe.endswith(" (deleted)"):
                groups.setdefault(("deleted", p["user"], exe), []).append(p)
            elif exe.startswith(TEMP):
                groups.setdefault(("temp", p["user"], exe), []).append(p)
            # A user program can rename itself "[kworker/0:1]" to hide among kernel threads.
            if p["cmd"].startswith("[") and exe and p["name"] not in ("[",):
                self.a.add(k + "mask", "critical", "process", "%s disguises itself as a kernel thread" % who(p), "%s is really %s" % (p["cmd"][:60], exe), condition=True)
            if MINERS.search(p["cmd"]):
                self.a.add(k + "miner", "warning", "process", "%s looks like a crypto miner" % who(p), p["cmd"][:200], condition=True)
            if p["tracer"] and p["uid"] == ME:
                tr = byid.get(p["tracer"])
                self.a.add(k + "traced", "info" if tr and tr["uid"] == ME else "critical", "process", "%s is being traced" % who(p),
                           "by %s (a debugger can read its memory)" % (who(tr) if tr else "pid %d" % p["tracer"]), condition=True)
        for (kind, user, exe), ps in groups.items():
            name = who(ps[0]) if len(ps) == 1 else "%s (%d processes, %s)" % (ps[0]["name"], len(ps), user)
            if kind == "temp":
                self.a.add("proc:temp:%s:%s" % (user, exe), "warning", "process", "%s runs from a temporary folder" % name, exe, condition=True)
            else:
                temp = exe.startswith(TEMP) or "memfd:" in exe
                self.a.add("proc:deleted:%s:%s" % (user, exe), "critical" if temp else "info", "process", "%s runs a program that was deleted from disk" % name,
                           exe + ("" if temp else " - usual after a software update; restart the program"), condition=True)
        self.hot = hot
        zombies = [p for p in procs if p["state"] == "Z"]
        if len(zombies) >= 20:
            self.a.add("proc:zombies", "info", "process", "%d zombie processes" % len(zombies), "a parent program is not cleaning up its children", condition=True)
        self.a.settle(("proc:",), t)

    def match(self, spec, p):
        if spec.startswith("pid:"):
            return spec[4:] == str(p["pid"])
        return p["pid"] != os.getpid() and not p["kernel"] and (spec.lower() in p["name"].lower() or spec.lower() in p["cmd"].lower()) \
            and "monitor.py" not in p["cmd"]

    def watched_processes(self, procs, sockets):
        state, t = {}, time.time()
        for spec in self.cfg["watch_procs"]:
            hits = {p["pid"]: p for p in procs if self.match(spec, p)}
            conns = {}
            for s in sockets:
                if s["pid"] in hits:
                    if s["state"] == "LISTEN":
                        conns[(s["pid"], "listens on " + endpoint(s["laddr"], s["lport"]))] = 1
                    elif s["rport"] and not is_local(s["raddr"]):
                        conns[(s["pid"], "talks to " + endpoint(s["raddr"], s["rport"]))] = 1
            new = {"pids": {(p["pid"], p["start"]): p for p in hits.values()}, "conns": set(conns)}
            old = self.watch_state.get(spec)
            if old is not None:
                for k in new["pids"].keys() - old["pids"].keys():
                    p = new["pids"][k]
                    self.a.add("watchp:%s:start" % spec, "warning", "watch", "Watched '%s' started: %s" % (spec, who(p)), p["cmd"][:200], watched=True)
                for k in old["pids"].keys() - new["pids"].keys():
                    p = old["pids"][k]
                    self.a.add("watchp:%s:exit" % spec, "warning", "watch", "Watched '%s' stopped: %s" % (spec, who(p)), p["cmd"][:200], watched=True)
                for pid, c in new["conns"] - old["conns"]:
                    self.a.add("watchp:%s:%s" % (spec, c), "warning", "watch", "Watched %s now %s" % (who(hits[pid]), c), "", watched=True)
            state[spec] = new
        self.watch_state = state
        return [{"spec": s, "running": len(v["pids"]), "pids": [p["pid"] for p in v["pids"].values()][:20],
                 "cpu": round(sum(p["cpu"] for p in v["pids"].values()), 1), "rss": sum(p["rss"] for p in v["pids"].values()),
                 "connections": sorted(c[1] for c in v["conns"])[:20], "t": t} for s, v in state.items()]

    # --- every few seconds ---
    def sockets(self, socks, procs):
        t, byid = time.time(), {p["pid"]: p for p in procs}
        listen = {}
        for s in socks:
            if s["state"] == "LISTEN":
                listen[(s["proto"], s["laddr"], s["lport"], s["uid"])] = s
            p = byid.get(s["pid"])
            k = "sock:%s:%d-%s:%d:" % (s["laddr"], s["lport"], s["raddr"], s["rport"])
            if p and s["stdin"] and p["name"] in SHELLS and s["proto"].startswith("tcp") and s["rport"]:
                self.a.add(k + "revshell", "critical", "network", "%s takes its commands from the network" % who(p),
                           "shell input is connected to %s: typical reverse/bind shell" % endpoint(s["raddr"], s["rport"]), condition=True)
            if s["state"] == "ESTABLISHED" and not is_local(s["raddr"]) and s["rport"] in ODD_PORTS and s["proto"].startswith("tcp"):
                self.a.add(k + "port", "warning", "network", "Connection to unusual port %d (%s)" % (s["rport"], ODD_PORTS[s["rport"]]),
                           "%s to %s" % (who(p) if p else "user " + s["user"], endpoint(s["raddr"], s["rport"])), condition=True)
        added, _ = self.changed("listen", listen)
        for key in added:
            s, p = listen[key], byid.get(listen[key]["pid"])
            if p and p["pid"] == os.getpid():
                continue
            open_ = not is_local(s["laddr"]) or s["laddr"] in ("0.0.0.0", "::")
            self.a.add("listen:%s:%s:%d" % key[:3], "warning" if open_ else "info", "network", "New listening port %d (%s)" % (s["lport"], s["proto"]),
                       "%s opened %s%s" % (who(p) if p else "user " + s["user"], endpoint(s["laddr"], s["lport"]), " - reachable from other machines" if open_ else ""))
        self.a.settle(("sock:",), t)

    # --- every half minute ---
    def slow(self, mounts, users, usb, mods, arp, routes, ifs):
        t = time.time()
        for m in mounts:
            if m["percent"] is not None and "ro" not in m["options"] and m["category"] not in ("image", "pseudo") and m["percent"] >= self.cfg["disk_alert"]:
                self.a.add("fs:full:" + m["mount"], "warning", "filesystem", "%s is %.0f%% full" % (m["mount"], m["percent"]), m["source"], condition=True)
            if (m["inodes"] or 0) >= 95 and "ro" not in m["options"]:
                self.a.add("fs:inodes:" + m["mount"], "warning", "filesystem", "%s has almost no free inodes" % m["mount"], "no new file can be created even with free space", condition=True)
            if "not responding" in m["error"]:
                self.a.add("fs:hung:" + m["mount"], "critical", "filesystem", "%s does not respond" % m["mount"], "%s - programs touching it will freeze" % m["source"], condition=True)
        for i in ifs:
            if i["promisc"]:
                self.a.add("net:promisc:" + i["name"], "warning", "network", "%s is in promiscuous mode" % i["name"], "somebody may be capturing the traffic", condition=True)
        self.a.settle(("fs:", "net:promisc"), t)
        for name, things, sev, cat, text in (
                ("mount", {(m["mount"], m["fstype"], m["source"]) for m in mounts if m["category"] != "pseudo"}, "info", "filesystem", "Filesystem"),
                ("usb", {(u["name"], u["id"], "port " + u["port"]) for u in usb or []}, "warning", "device", "USB device"),
                ("module", {(m["name"],) for m in mods or []}, "info", "kernel", "Kernel module"),
                ("login", {(u["user"], u["tty"], u["host"]) for u in users or []}, "warning", "user", "Login session")):
            add, gone = self.changed(name, things)
            for x in add:
                self.a.add("%s:+:%s" % (name, ":".join(x)), sev, cat, "%s appeared: %s" % (text, x[0]), " ".join(x[1:]))
            for x in gone:
                self.a.add("%s:-:%s" % (name, ":".join(x)), "info", cat, "%s gone: %s" % (text, x[0]), " ".join(x[1:]))
        gateways = {r["gateway"] for r in routes or [] if r["default"]}
        macs = {n["ip"]: n["mac"] for n in arp or []}
        for gw in gateways & set(macs):
            old = self.prev.get("gw:" + gw)
            if old and old != macs[gw]:
                self.a.add("arp:" + gw, "critical", "network", "The gateway %s changed its hardware address" % gw,
                           "%s -> %s: router replaced, network changed, or ARP spoofing" % (old, macs[gw]))
            self.prev["gw:" + gw] = macs[gw]

    def software(self, sw, suid, services):
        t = time.time()
        if sw:
            for f in sw["findings"]:
                self.a.add("path:" + f, "warning" if "PATH" in f else "info", "software", f, condition=True)
            byp = {c["path"]: c for c in sw["custom"]}
            for p in self.changed("custom", byp)[0]:
                self.a.add("tool:" + p, "warning", "software", "New tool installed outside the package manager: %s" % byp[p]["name"], "%s, owner %s" % (p, byp[p]["owner"]))
            self.a.settle(("path:",), t)
        t = time.time()
        for s in suid or []:
            if s["writable"] and not s["mine"]:
                self.a.add("suid:w:" + s["path"], "critical", "filesystem", "You can modify a SUID program: %s" % s["path"], "anyone in your position could become %s; tell the admin" % s["owner"], condition=True)
            elif s["packaged"] is False:
                self.a.add("suid:x:" + s["path"], "warning", "filesystem", "SUID program not from a package: %s" % s["path"], "runs as %s (%s)" % (s["owner"], s["mode"]), condition=True)
        if suid is not None:
            self.a.settle(("suid:",), t)
        if services:
            t = time.time()
            for s in services:
                if s["active"] == "failed":
                    self.a.add("unit:%s:%s" % (s["scope"], s["name"]), "info", "service", "Service failed: %s" % s["name"], s["desc"], condition=True)
            self.a.settle(("unit:",), t)

    def files(self, events):
        for e in events:
            detail = e["detail"] + (" (while the monitor was off)" if e["offline"] else "")
            sev = "critical" if "became SUID" in detail or "forged" in detail else e["severity"]
            self.a.add("file:%s:%s" % (e["what"], e["path"]), sev, "watch" if e["watched"] else "file",
                       "%s %s" % (e["path"], e["what"]), detail, watched=e["watched"])
