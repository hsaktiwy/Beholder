"""Snapshots: freeze everything we know, and compare two moments."""
import glob
import gzip
import json
import os
import re
import time
from collections import Counter

from .util import Unavailable, write_private

NAME = re.compile(r"^[\w.-]{1,120}\.json\.gz$")
KEEP_AUTO = 20


def save(directory, data, label="manual"):
    label = re.sub(r"[^\w-]+", "-", label).strip("-")[:40] or "manual"
    base = "%s_%s" % (time.strftime("%Y%m%d-%H%M%S"), label)
    name, n = base + ".json.gz", 1
    while os.path.exists(os.path.join(directory, name)):
        name, n = "%s-%d.json.gz" % (base, n), n + 1
    write_private(os.path.join(directory, name), gzip.compress(json.dumps(data).encode("utf-8", "replace"), 6))
    for old in sorted(glob.glob(directory + "/*_auto-*.json.gz"))[:-KEEP_AUTO]:
        os.unlink(old)
    return name


def listing(directory):
    out = []
    for p in sorted(glob.glob(directory + "/*.json.gz"), reverse=True):
        try:
            st = os.stat(p)
        except OSError:
            continue
        n = os.path.basename(p)
        out.append({"name": n, "size": st.st_size, "time": st.st_mtime, "label": n.partition("_")[2][:-8]})
    return out


def path_of(directory, name):
    if name in ("last", "latest"):
        names = listing(directory)
        if not names:
            raise Unavailable("there is no snapshot yet")
        name = names[0]["name"]
    if not NAME.match(name):
        raise Unavailable("invalid snapshot name")
    return os.path.join(directory, name)


def load(directory, name):
    path = name if os.path.sep in name else path_of(directory, name)
    try:
        with gzip.open(path, "rb") as f:
            d = json.loads(f.read(256 << 20))
    except (OSError, EOFError, ValueError) as e:
        raise Unavailable("cannot read snapshot %s: %s" % (name, e))
    if not isinstance(d, dict) or "state" not in d:
        raise Unavailable("%s is not a monitore snapshot" % name)
    return d


def _sets(d):
    """Comparable, pid-independent views of a snapshot."""
    s = d["state"]
    g = lambda k: s.get(k) or []
    sw = s.get("software") or {}
    return {
        "Processes": Counter("%s  %s" % (p["user"], p["cmd"][:200] or p["name"]) for p in g("procs") if not p["kernel"]),
        "Listening ports": Counter("%s %s:%d  %s %s" % (x["proto"], x["laddr"], x["lport"], x["user"], x["name"]) for x in g("sockets") if x["state"] == "LISTEN"),
        "Remote connections": Counter("%s:%d  %s %s" % (x["raddr"], x["rport"], x["user"], x["name"]) for x in g("sockets") if x["rport"] and x["state"] == "ESTABLISHED"),
        "Filesystems": Counter("%s  %s %s" % (m["mount"], m["fstype"], m["source"]) for m in g("mounts")),
        "Login sessions": Counter("%s %s %s" % (u["user"], u["tty"], u["host"]) for u in g("users")),
        "USB devices": Counter("%s %s" % (u["id"], u["name"]) for u in g("usb")),
        "Kernel modules": Counter(m["name"] for m in g("modules")),
        "Services": Counter("%s %s" % (u["name"], u["active"]) for u in g("services")),
        "Network addresses": Counter("%s %s" % (i["name"], a) for i in g("interfaces") for a in i["addrs"]),
        "Custom tools": Counter(c["path"] for c in sw.get("custom", [])),
        "Installed apps": Counter("%s: %s" % (a["kind"], a["name"]) for a in sw.get("apps", [])),
        "SUID programs": Counter("%s %s" % (x["path"], x["mode"]) for x in g("suid")),
        "Kernel settings": Counter("%s = %s" % (k["key"], k["value"]) for k in g("kernel")),
    }


def diff(a, b):
    """What was added to / removed from the machine between snapshots a and b."""
    sa, sb, out = _sets(a), _sets(b), []
    for k in sa:
        add, gone = sorted((sb[k] - sa[k]).elements()), sorted((sa[k] - sb[k]).elements())
        if add or gone:
            out.append({"section": k, "added": add[:300], "removed": gone[:300], "changed": []})
    from .watch import describe
    fa = {p: f for r in a.get("files", {}).values() for p, f in r.items() if "mode" in f}
    fb = {p: f for r in b.get("files", {}).values() for p, f in r.items() if "mode" in f}
    ra, rb = a.get("files", {}), b.get("files", {})
    both = set(ra) & set(rb)                          # only compare roots watched in both
    ina, inb = {p for r in both for p in ra[r]}, {p for r in both for p in rb[r]}
    ch = [(p, describe(fa[p], fb[p])) for p in sorted(ina & inb) if p in fa and p in fb and fa[p] != fb[p]]
    sec = {"section": "Watched files", "added": sorted(inb - ina)[:300], "removed": sorted(ina - inb)[:300],
           "changed": ["%s: %s" % (p, "; ".join(w)) for p, w in ch if w][:300]}
    if sec["added"] or sec["removed"] or sec["changed"]:
        out.append(sec)
    return {"from": a["time"], "to": b["time"], "sections": out}
