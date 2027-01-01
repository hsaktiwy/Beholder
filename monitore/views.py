"""Turns engine state into plain rows, shared by the terminal UI and the text report.

A cell is a (text, style) tuple or a string. Styles: '', dim, good, warn, bad, head, accent.
"""
from .detect import endpoint, is_local
from .util import clock, duration, human

ICON = {"critical": "!!", "warning": "! ", "info": "i "}
SEV = {"critical": "bad", "warning": "warn", "info": "accent"}
CAP = {"ok": ("ok", "good"), "partial": ("partial", "warn"), "unavailable": ("no", "bad")}


def level(p, warn=70, bad=90):
    return "dim" if p is None else "bad" if p >= bad else "warn" if p >= warn else "good"


def bar(p, width):
    n = int(round(max(0, min(100, p or 0)) * width / 100.0))
    return "█" * n + "░" * (width - n)


def align(rows, cap=46):
    """Pad neighbouring rows with the same number of cells so that they read as columns."""
    cells = lambda r: r[0] if isinstance(r, tuple) else r
    text = lambda c: c if isinstance(c, str) else c[0]
    out, i = [], 0
    while i < len(rows):
        n, j = len(cells(rows[i])), i
        while j < len(rows) and len(cells(rows[j])) == n:
            j += 1
        block = [cells(r) for r in rows[i:j]]
        wide = [min(cap, max(len(text(r[k])) for r in block)) for k in range(n - 1)]
        for r in rows[i:j]:
            new = [(text(c).ljust(wide[k]) if k < n - 1 else text(c), "" if isinstance(c, str) else c[1]) for k, c in enumerate(cells(r))]
            out.append((new, r[1]) if isinstance(r, tuple) else new)
        i = j
    return out


def head(t):
    return [("── %s " % t, "head")]


def alert_rows(e, limit=None):
    rows = []
    for a in e.alerts.list()[:limit]:
        over = a["condition"] and not a["active"]
        st = "dim" if a["acked"] or over else SEV[a["severity"]]
        rows.append(([(ICON[a["severity"]] + clock(a["last"]), st), ("★ " if a["watched"] else "") + a["title"] + (" (x%d)" % a["count"] if a["count"] > 1 else ""),
                      (a["detail"], "dim"), ("resolved" if over else "seen" if a["acked"] else "", "good")], ("alert", a)))
    return rows


# columns: (title, width, priority, align) - width 0 takes the rest; the highest priority numbers go first when narrow
PROC_COLS = [("PID", 8, 0, ">"), ("USER", 11, 1, "<"), ("S", 2, 3, "<"), ("CPU%", 6, 0, ">"), ("MEM%", 6, 0, ">"), ("RSS", 9, 2, ">"),
             ("THR", 5, 5, ">"), ("TIME", 8, 4, ">"), ("NET", 4, 3, ">"), ("COMMAND", 0, 0, "<")]


def proc_rows(e, sort="cpu", mine=False, text=""):
    s, me = e.state, e.state["host"]["uid"]
    conns = {}
    for x in s["sockets"]:
        if x["pid"]:
            conns[x["pid"]] = conns.get(x["pid"], 0) + 1
    ps = [p for p in s["procs"] if (not mine or p["uid"] == me) and (
        not text or text in ("%d %s %s %s" % (p["pid"], p["user"], p["name"], p["cmd"])).lower())]
    keys = {"cpu": lambda p: (-p["cpu"], -p["rss"]), "mem": lambda p: -p["rss"], "pid": lambda p: p["pid"], "user": lambda p: (p["user"], p["pid"]),
            "time": lambda p: -p["time"], "new": lambda p: -p["start"], "net": lambda p: -conns.get(p["pid"], 0)}
    watched = {i for w in s.get("watched", []) for i in w["pids"]}
    rows = []
    for p in sorted(ps, key=keys[sort]):
        cmd = p["cmd"] or "[%s]" % p["name"]
        rows.append(([(str(p["pid"]), "dim"), (p["user"], "accent" if p["uid"] == me else "warn" if p["uid"] == 0 else ""),
                      (p["state"], {"R": "good", "D": "bad", "Z": "bad"}.get(p["state"], "dim")), ("%.1f" % p["cpu"], level(p["cpu"], 30, 80) if p["cpu"] else "dim"),
                      ("%.1f" % p["mem"], level(p["mem"], 10, 30) if p["mem"] else "dim"), human(p["rss"], ""), str(p["threads"]), duration(p["time"]),
                      str(conns.get(p["pid"], "")), (("★ " if p["pid"] in watched else "") + cmd, "dim" if p["kernel"] else "warn" if p["pid"] in watched else "")], ("proc", p)))
    return rows


NET_COLS = [("PROTO", 6, 3, "<"), ("LOCAL", 27, 0, "<"), ("REMOTE", 27, 1, "<"), ("STATE", 12, 2, "<"), ("USER", 10, 2, "<"), ("RATE", 10, 4, ">"), ("PROCESS", 0, 0, "<")]


def net_rows(e):
    s, rows = e.state, []
    order = {"LISTEN": 0, "ESTABLISHED": 1}
    for x in sorted(s["sockets"], key=lambda x: (order.get(x["state"], 2), x["lport"])):
        wide = x["state"] == "LISTEN" and not (is_local(x["laddr"]) and x["laddr"] not in ("0.0.0.0", "::"))
        remote = endpoint(x["raddr"], x["rport"]) if x["rport"] else "(any machine)" if wide else "-"
        rows.append(([(x["proto"], "dim"), endpoint(x["laddr"], x["lport"]), (remote, "warn" if wide else "" if x["rport"] else "dim"),
                      (x["state"], {"LISTEN": "accent", "ESTABLISHED": "good"}.get(x["state"], "dim")), x["user"],
                      (human(x["rate"], "/s") if x.get("rate") else "", "warn"),
                      "%s (%d)" % (x["name"], x["pid"]) if x["pid"] else ("hidden: other user" if x["inode"] else "-", "dim")], ("sock", x)))
    return rows


def net_info_rows(e):
    s, rows = e.state, [head("Interfaces")]
    for i in s["interfaces"]:
        r = s.get("net_rates", {}).get(i["name"], {"rx": 0, "tx": 0})
        n = s["net"].get(i["name"], {"rx": 0, "tx": 0, "errors": 0})
        rows.append([(i["name"], "accent"), (i["state"], "good" if i["state"] == "up" else "dim"), "down %s  up %s" % (human(r["rx"], "/s"), human(r["tx"], "/s")),
                     ("total %s / %s" % (human(n["rx"]), human(n["tx"])), "dim"), " ".join(i["addrs"]), ("PROMISCUOUS" if i["promisc"] else "", "bad")])
    gw = [r["gateway"] + " via " + r["iface"] for r in s.get("routes") or [] if r["default"]]
    rows.append([("gateway", "dim"), ", ".join(gw) or "-", ("dns", "dim"), ", ".join(s.get("dns") or []) or "-",
                 ("neighbours", "dim"), ", ".join("%s=%s" % (n["ip"], n["mac"]) for n in (s.get("arp") or [])[:6]) or "-"])
    return rows


def fs_rows(e, width=16):
    rows, pseudo = [], 0
    for m in sorted(e.state["mounts"], key=lambda m: (not m["notes"], m["mount"])):
        if m["category"] == "pseudo":
            pseudo += 1
            continue
        ro = "ro" in m["options"]
        flags = " ".join(f for f in ("ro", "noexec", "nosuid") if f in m["options"])
        rows.append([(m["mount"], "accent"), m["fstype"], (bar(m["percent"], width) + " %3.0f%%" % m["percent"], "dim" if ro else level(m["percent"], 80, 90)) if m["percent"] is not None else
                     (m["error"] or "no size", "bad" if m["error"] else "dim"), "%s / %s" % (human(m["used"]), human(m["total"])),
                     ("you may write" if m["writable"] and not ro else "read only for you", "good" if m["writable"] and not ro else "dim"), (flags, "dim"), ("; ".join(m["notes"]), "warn")])
    rows.append([("+ %d kernel pseudo filesystems (proc, sysfs, cgroup...)" % pseudo, "dim")])
    return rows


def software_rows(e):
    sw = e.state.get("software")
    if not sw:
        return [[("scanning installed software...", "dim")]]
    rows = []
    if sw["findings"]:
        rows += [head("Worth a look")] + [[(f, "warn")] for f in sw["findings"]]
    suid = e.state.get("suid") or []
    odd = [x for x in suid if x["packaged"] is not True or (x["writable"] and not x["mine"])]
    rows.append(head("SUID/SGID programs: %d, not from a package: %d" % (len(suid), len(odd))))
    rows += [[(x["mode"], "warn"), x["path"], ("%s:%s" % (x["owner"], x["group"]), "dim")] for x in odd[:60]]
    rows.append(head("Commands installed outside the package manager: %d" % sw["custom_total"]))
    rows += [[(c["name"], "accent"), (clock(c["mtime"], True), "dim"), c["owner"], c["path"], ("-> " + c["target"] if c["target"] else "", "dim")] for c in sw["custom"][:400]]
    rows.append(head("Applications and extensions: %d" % len(sw["apps"])))
    rows += [[(a["kind"], "dim"), (a["name"], "accent"), a["path"]] for a in sw["apps"]]
    rows.append(head("Recent package activity"))
    rows += [[(r["when"], "dim"), r["action"], (r["name"], "accent"), (r["version"], "dim")] for r in sw["recent"][:40]] or [[("no history available", "dim")]]
    sv = e.state.get("services") or []
    rows.append(head("Services: %d known, %d active, %d failed" % (len(sv), sum(x["active"] == "active" for x in sv), sum(x["active"] == "failed" for x in sv))))
    rows += [[(x["sub"], "bad" if x["active"] == "failed" else "good"), x["name"], (x["scope"], "dim"), (x["desc"], "dim")]
             for x in sorted(sv, key=lambda x: (x["active"] != "failed", x["name"])) if x["active"] in ("active", "failed")]
    return rows


def watch_rows(e):
    rows = [head("Watched by you - processes (press w on a process, or p here)")]
    for w in e.state.get("watched", []):
        rows.append(([("★ " + w["spec"], "accent"), ("running x%d" % w["running"], "good") if w["running"] else ("not running", "warn"),
                      "cpu %.1f%%" % w["cpu"], human(w["rss"]), ("; ".join(w["connections"]), "dim")], ("watchproc", w["spec"])))
    if len(rows) == 1:
        rows.append([("nothing yet", "dim")])
    rows.append(head("Watched by you - files and folders (press f to add)"))
    st = e.files.status
    for p in e.cfg["watch_files"]:
        x = st.get(p, {"entries": 0, "error": "", "exists": False})
        rows.append(([("★ " + p, "accent"), ("%d entries" % x["entries"], "good") if x["exists"] else ("missing", "warn"), (x["error"], "warn")], ("watchfile", p)))
    if not e.cfg["watch_files"]:
        rows.append([("nothing yet", "dim")])
    rows.append(head("Always watched - startup files, trust files, system accounts"))
    for p, x in sorted(st.items()):
        if not x["watched"] and x["exists"]:
            rows.append([(p, ""), ("%d" % x["entries"], "dim"), (x["severity"], SEV[x["severity"]]), (x["error"], "dim")])
    return rows


def access_rows(e):
    a = e.state.get("access")
    if not a:
        return [[("checking...", "dim")]]
    yes = lambda b, c: (c, "good") if b else ("-", "dim")
    rows = [head("You are %s (uid %d)" % (a["user"], a["uid"]))]
    rows.append([("groups", "dim")] + [(g["name"], "warn" if g["meaning"] else "") for g in a["groups"]])
    rows += [[("  " + g["name"], "accent"), g["meaning"]] for g in a["groups"] if g["meaning"]]
    rows.append(head("What you can do"))
    rows += [[("yes" if x["allowed"] else "no ", "good" if x["allowed"] else "bad"), x["name"], (x["why"], "dim")] for x in a["abilities"]]
    rows.append(head("Places (read / write / execute-or-enter)"))
    for p in a["paths"]:
        rows.append([yes(p["read"], "r"), yes(p["write"], "w"), yes(p["exec"], "x"), p["path"], (p["owner"], "dim"), ("; ".join(p["why"][:2]), "dim")])
    if a["readable_homes"]:
        rows.append([("other homes open to you:", "dim"), ", ".join(a["readable_homes"][:30])])
    rows.append(head("Limits"))
    rows.append([x["what"] + " " + x["value"] for x in a["limits"]])
    rows.append(head("Tools"))
    rows.append([("present:", "good"), " ".join(t["name"] for t in a["tools"] if t["path"])])
    rows.append([("missing:", "bad"), " ".join(t["name"] for t in a["tools"] if not t["path"])])
    rows.append(head("Kernel protections"))
    rows += [[(k["what"], ""), (k["meaning"], "warn" if "weak" in k["meaning"] else "good"), (k["key"], "dim")] for k in e.state.get("kernel", [])]
    return rows


def caps_rows(e):
    rows = [head("What this tool can and cannot see here")]
    for c in e.sorted_caps():
        t, st = CAP[c["status"]]
        rows.append([(t, st), (c["name"], "accent"), ("via " + c["method"] if c["method"] else "", "dim"), c["reason"]])
        if c["status"] != "ok" or c["tried"]:
            rows += [[("", ""), ("  tried " + x, "dim")] for x in c["tried"] if x != c["reason"]]
    return rows


def log_rows(e):
    s, rows = e.state, [head("Login sessions")]
    rows += [[(u["user"], "accent"), u["tty"], ("from " + u["host"] if u["host"] else "local", "warn" if u["host"] else "dim")] for u in s.get("users") or []] or [[("none visible", "dim")]]
    rows.append(head("USB devices"))
    rows += [[(u["id"], "dim"), u["name"]] for u in s.get("usb") or []] or [[("none visible", "dim")]]
    rows.append(head("Processes started and stopped while monitoring"))
    rows += [[(clock(p["t"]), "dim"), (p["event"], "good" if p["event"] == "start" else "warn"), str(p["pid"]), (p["user"], "accent"), p["cmd"] or p["name"]]
             for p in list(e.proclog)[::-1][:150]] or [[("nothing yet", "dim")]]
    for title, key, cap in (("Authentication log", "auth", "logs.authentication"), ("System warnings", "logs", "logs.system")):
        rows.append(head(title))
        c = e.caps.items.get(cap, {})
        rows += [[(l, "")] for l in (s.get(key) or [])[::-1]] or [[(c.get("reason") or "no entry", "dim")]]
    return rows
