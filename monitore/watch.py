"""File integrity watching by comparing fingerprints.

Polling is used on purpose instead of inotify: it also works on network homes (NFS, Ceph...)
and it can compare with the last run, so changes made while the monitor was off are found.
The trade-off: a file created AND deleted between two looks is missed.
"""
import glob
import hashlib
import json
import os
import stat

from .util import Unavailable, clean, explain, groupname, read_json, run, username, write_private

MAX_HASH = 16 << 20
MAX_ENTRIES = 3000

# Places where programs arrange to be started again, or that decide who/what is trusted.
BUILTIN = {
    "critical": ["~/.ssh/authorized_keys", "~/.ssh/rc", "/etc/ld.so.preload", "/etc/sudoers", "/etc/sudoers.d"],
    "warning": ["~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.bash_logout", "~/.profile", "~/.zshrc", "~/.zshenv", "~/.zprofile", "~/.zlogin",
                "~/.config/fish/config.fish", "~/.pam_environment", "~/.ssh/config", "~/.gitconfig", "~/.config/autostart",
                "~/.config/systemd/user", "~/.config/environment.d", "~/.xprofile", "~/.xsessionrc", "/etc/passwd", "/etc/group", "/etc/crontab", "/etc/cron.d",
                "/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/environment", "/etc/systemd/system", "/etc/xdg/autostart",
                "/etc/ssh/sshd_config", "/etc/pam.d"],
    "info": ["/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf"],
}


def fingerprint(path, old=None):
    st = os.lstat(path)
    f = {"mode": st.st_mode, "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size, "mtime": st.st_mtime_ns,
         "ctime": st.st_ctime_ns, "ino": st.st_ino, "sha": None, "link": None}
    if stat.S_ISLNK(st.st_mode):
        f["link"] = os.readlink(path)
    elif stat.S_ISREG(st.st_mode) and st.st_size <= MAX_HASH:
        # ctime cannot be forged by a normal user, so an unchanged ctime means unchanged content
        if old and old["ctime"] == f["ctime"] and old["ino"] == f["ino"] and old["size"] == f["size"]:
            f["sha"] = old["sha"]
        else:
            try:
                with open(path, "rb") as fh:
                    f["sha"] = hashlib.sha256(fh.read(MAX_HASH + 1)).hexdigest()
            except OSError:
                pass
    elif stat.S_ISDIR(st.st_mode):
        f["size"] = f["mtime"] = f["ctime"] = 0       # its entries are compared one by one
    return f


def walk(root, old):
    """Fingerprints below root. Returns (entries, truncated, error)."""
    entries, err = {}, ""
    try:
        entries[root] = fingerprint(root, old.get(root))
    except FileNotFoundError:
        return {}, False, ""
    except OSError as e:
        return {}, False, explain(e)
    top = root if not stat.S_ISLNK(entries[root]["mode"]) else None
    if top is None and os.path.isdir(root):
        top = root                                     # follow the link the user named, not deeper ones
    stack = [(top, 0)] if top and os.path.isdir(top) else []
    if not stack and not os.access(root, os.R_OK):
        err = "content is not readable by you: only size, date and permissions are watched"
    while stack:
        d, depth = stack.pop()
        try:
            names = sorted(os.listdir(d))
        except OSError as e:
            err = explain(e)
            continue
        for n in names:
            p = d + "/" + n
            if len(entries) >= MAX_ENTRIES:
                return entries, True, "only the first %d entries are watched" % MAX_ENTRIES
            try:
                entries[p] = fingerprint(p, old.get(p))
            except OSError:
                continue
            if stat.S_ISDIR(entries[p]["mode"]) and depth < 8 and n not in (".git", "node_modules", "__pycache__"):
                stack.append((p, depth + 1))
    return entries, False, err


def describe(a, b):
    """Human list of what differs between two fingerprints."""
    out = []
    if a["link"] != b["link"]:
        out.append("link now points to %s (was %s)" % (b["link"], a["link"]))
    content = a["sha"] != b["sha"] if a["sha"] and b["sha"] else a["size"] != b["size"] or (
        a["mtime"] != b["mtime"] and not (a["sha"] or b["sha"]))
    if content:
        out.append("content changed (%d -> %d bytes)" % (a["size"], b["size"]))
        if a["mtime"] == b["mtime"]:
            out.append("but its modification date did not: the date may have been forged")
    if a["mode"] != b["mode"]:
        out.append("permissions %s -> %s" % (stat.filemode(a["mode"]), stat.filemode(b["mode"])))
        if b["mode"] & stat.S_ISUID and not a["mode"] & stat.S_ISUID:
            out.append("it became SUID")
    if (a["uid"], a["gid"]) != (b["uid"], b["gid"]):
        out.append("owner %s:%s -> %s:%s" % (username(a["uid"]), groupname(a["gid"]), username(b["uid"]), groupname(b["gid"])))
    return out


class FileWatcher:
    def __init__(self, state_dir):
        self.path = state_dir + "/baseline.json"
        self.base = read_json(self.path, {})
        self.saved = {r: {p: f for p, f in e.items() if isinstance(f, dict)} for r, e in
                      self.base.get("roots", {}).items() if isinstance(e, dict)} if self.base.get("v") == 1 else {}
        self.roots = self.saved
        self.status, self.dirty, self.fresh = {}, False, set(self.roots)

    def check(self, user_paths, builtin=True, user=True):
        """Scan and yield change events: {root, path, what, detail, severity, watched, offline}."""
        todo = []
        if user:
            todo += [(os.path.expanduser(p).rstrip("/") or "/", "warning", True) for p in user_paths]
        mine = {t[0] for t in todo} or {os.path.expanduser(p).rstrip("/") for p in user_paths}
        if builtin:
            todo += [(os.path.expanduser(p), sev, False) for sev, ps in BUILTIN.items() for p in ps
                     if os.path.expanduser(p) not in mine]
        events = []
        for root, sev, watched in todo:
            old = self.roots.get(root)
            new, truncated, err = walk(root, old or {})
            first = old is None
            offline = root in self.fresh               # compared with a previous run of the tool
            self.fresh.discard(root)
            changes = []
            if not first:
                for p, f in old.items():
                    if p not in new:
                        if os.path.lexists(p) or (err and not truncated and p != root):
                            new[p] = f                   # still there but out of reach: keep the old fingerprint
                        else:
                            changes.append((p, "deleted", "was %d bytes, owner %s" % (f["size"], username(f["uid"]))))
                    elif f != new[p]:
                        diff = describe(f, new[p])
                        if diff:
                            changes.append((p, "changed", "; ".join(diff)))
                last = max([f["ctime"] for f in old.values()] or [0])
                for p, f in new.items():
                    if p not in old and not (truncated and f["ctime"] <= last):
                        changes.append((p, "created", "%s, %d bytes, owner %s" % (stat.filemode(f["mode"]), f["size"], username(f["uid"]))))
            if first or new != old:
                self.roots[root], self.dirty = new, True
            self.status[root] = {"path": clean(root), "watched": watched, "entries": len(new), "error": err,
                                 "exists": root in new, "severity": sev}
            head, more = (changes[:8], changes[8:]) if len(changes) > 12 else (changes, [])
            for p, what, detail in head:
                events.append({"root": root, "path": clean(p), "what": what, "detail": clean(detail), "severity": sev, "watched": watched, "offline": offline})
            if more:
                events.append({"root": root, "path": clean(root), "what": "changed", "detail": "and %d more changes inside" % len(more),
                               "severity": sev, "watched": watched, "offline": offline})
        if user and builtin:
            keep = {t[0] for t in todo} | {"<crontab>"}
            for r in [r for r in self.roots if r not in keep]:
                del self.roots[r]
                self.status.pop(r, None)
                self.dirty = True
        return events

    def crontab(self, caps):
        """The personal crontab lives in a folder we may not read, but `crontab -l` may."""
        def get():
            if not glob.glob("/usr/bin/crontab") and not glob.glob("/bin/crontab"):
                raise Unavailable("crontab is not installed")
            return run(["crontab", "-l"], ok_codes=(0, 1))
        text = caps.attempt("crontab", [("crontab -l", get)], None)
        if text is None:
            return []
        sha = hashlib.sha256(text.encode()).hexdigest()
        old, self.roots["<crontab>"] = self.roots.get("<crontab>"), {"sha": {"sha": sha}}
        if old is None or old == self.roots["<crontab>"]:
            self.dirty |= old is None
            return []
        self.dirty = True
        return [{"root": "<crontab>", "path": "your crontab", "what": "changed", "detail": clean(" | ".join(
            l for l in text.splitlines() if l and l[0] != "#")[:300]) or "now empty", "severity": "warning", "watched": False, "offline": False}]

    def forget(self, path):
        self.roots.pop(os.path.expanduser(path).rstrip("/") or "/", None)
        self.status.pop(os.path.expanduser(path).rstrip("/") or "/", None)

    def save(self):
        if self.dirty:
            write_private(self.path, json.dumps({"v": 1, "roots": self.roots}))
            self.dirty = False
