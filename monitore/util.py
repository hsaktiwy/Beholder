"""Shared helpers: safe reads, subprocess with timeout, and the capability registry.

The registry is what makes the tool honest: every feature goes through
``Caps.attempt`` with an ordered list of ways to get the data. The first one
that works wins; if none does, the user is told what was tried and why it failed.
"""
import errno
import grp
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time


class Unavailable(Exception):
    """A provider cannot deliver; the message is shown to the user as the reason."""


def read(path, limit=4 << 20):
    """Read in small chunks: /proc/sys refuses a single read with a large buffer."""
    out = []
    with open(path, "rb", buffering=0) as f:
        while limit > 0:
            b = f.read(min(65536, limit))
            if not b:
                break
            out.append(b)
            limit -= len(b)
    return b"".join(out).decode("utf-8", "replace")


def read_or(path, default=""):
    try:
        return read(path).strip()
    except OSError:
        return default


def tail(path, lines=50, block=65536):
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        f.seek(max(0, f.tell() - block))
        return f.read().decode("utf-8", "replace").splitlines()[-lines:]


def run(cmd, timeout=4, ok_codes=(0,)):
    """Run a command (no shell). Raises Unavailable with a readable reason."""
    exe = shutil.which(cmd[0])
    if not exe:
        raise Unavailable("command '%s' is not installed or not in PATH" % cmd[0])
    try:
        p = subprocess.run([exe] + cmd[1:], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, env=dict(os.environ, LC_ALL="C"))
    except subprocess.TimeoutExpired:
        raise Unavailable("'%s' did not answer within %ss" % (cmd[0], timeout))
    except OSError as e:
        raise Unavailable("'%s' could not be executed: %s" % (cmd[0], e.strerror))
    if p.returncode not in ok_codes:
        err = p.stderr.decode("utf-8", "replace").strip().splitlines()
        raise Unavailable("'%s' failed: %s" % (cmd[0], err[-1][:160] if err else "exit %d" % p.returncode))
    return p.stdout.decode("utf-8", "replace")


_hung = {}


def with_timeout(key, fn, timeout=1.5):
    """Run fn in a daemon thread. Needed for statvfs(): a dead NFS server blocks it
    forever, and no signal can interrupt that. A key that is still stuck is not retried."""
    t = _hung.get(key)
    if t and t.is_alive():
        raise Unavailable("not responding (an earlier request is still blocked)")
    box = {}

    def work():
        try:
            box["v"] = fn()
        except Exception as e:  # handed back to the caller below
            box["e"] = e
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        _hung[key] = t
        raise Unavailable("not responding after %ss (server down?)" % timeout)
    _hung.pop(key, None)
    if "e" in box:
        raise box["e"]
    return box["v"]


# --- names -----------------------------------------------------------------
# Cached because on school machines these lookups may go to LDAP over the network.
_users, _groups = {}, {}


def username(uid):
    if uid not in _users:
        try:
            _users[uid] = pwd.getpwuid(uid).pw_name
        except (KeyError, OSError):
            _users[uid] = str(uid)
    return _users[uid]


def groupname(gid):
    if gid not in _groups:
        try:
            _groups[gid] = grp.getgrgid(gid).gr_name
        except (KeyError, OSError):
            _groups[gid] = str(gid)
    return _groups[gid]


def owner_of(st):
    return "%s:%s %s" % (username(st.st_uid), groupname(st.st_gid), stat.filemode(st.st_mode))


def explain(e):
    """Turn an exception into a reason a human can act on."""
    if isinstance(e, Unavailable):
        return str(e)
    if isinstance(e, OSError):
        path = e.filename if isinstance(e.filename, str) else ""
        if e.errno in (errno.EACCES, errno.EPERM):
            msg = "permission denied" + (" on " + path if path else "")
            try:
                st = os.stat(path) if path else None
            except OSError:
                st = None
            if st:
                msg += " (%s)" % owner_of(st)
            return msg
        if e.errno == errno.ENOENT:
            return "%s does not exist on this machine" % (path or "file")
        return "%s%s" % (e.strerror or str(e), " on " + path if path else "")
    return "%s: %s" % (type(e).__name__, e)


class Caps:
    """Registry of features: ok / partial / unavailable, by which method, and why."""

    def __init__(self):
        self.items = {}

    def set(self, name, status, method="", reason="", tried=None):
        self.items = dict(self.items, **{name: {
            "name": name, "status": status, "method": method, "reason": reason, "tried": tried or []}})

    def attempt(self, name, providers, default=None):
        tried = []
        for method, fn in providers:
            try:
                value = fn()
            except Exception as e:  # any failing provider just means "try the next one"
                tried.append("%s: %s" % (method, explain(e)))
                continue
            self.set(name, "ok", method, "", tried)
            return value
        self.set(name, "unavailable", "", tried[-1] if tried else "no method", tried)
        return default


# --- files -----------------------------------------------------------------
def write_private(path, data):
    """Atomic write, readable only by the user."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")  # mkstemp is 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8", "replace"))
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path, default):
    try:
        v = json.loads(read(path, 64 << 20))
        return v if isinstance(v, type(default)) else default
    except (OSError, ValueError):
        return default


def private_dir(candidates):
    """First candidate we can create, own, and keep private."""
    for d in candidates:
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            st = os.lstat(d)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                continue  # somebody else prepared this name in /tmp: do not trust it
            os.chmod(d, 0o700)
            if os.access(d, os.W_OK):
                return d
        except OSError:
            continue
    return tempfile.mkdtemp(prefix="monitore-")


_SECRET = re.compile(
    r"((?:--?|\b)[\w-]*(?:passw(?:or)?d|passwd|secret|token|api[-_]?key)[\w-]*[= ])(\S+)", re.I)


def redact(cmd):
    """Hide obvious secrets in command lines before they reach a screen or a snapshot."""
    return _SECRET.sub(r"\1***", cmd)


def clean(s):
    """Strip control characters: process names and paths are attacker-controlled text."""
    return "".join(c if c.isprintable() else "?" for c in s)


def human(n, suffix="B"):
    if n is None:
        return "-"
    n = float(n)
    for u in ("", "K", "M", "G", "T"):
        if abs(n) < 1024:
            return ("%d%s%s" if u == "" else "%.1f%s%s") % (n, u, suffix)
        n /= 1024
    return "%.1fP%s" % (n, suffix)


def duration(s):
    s = int(max(0, s))
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return "%dd%02dh" % (d, h) if d else "%dh%02dm" % (h, m) if h else "%dm%02ds" % (m, s % 60)


def clock(t, full=False):
    return time.strftime("%Y-%m-%d %H:%M:%S" if full else "%H:%M:%S", time.localtime(t))
