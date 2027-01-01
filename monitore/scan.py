"""Slow scans: installed software, SUID files, services, logs, and what this user may do."""
import glob
import os
import re
import stat
import time

from .util import (Unavailable, clean, explain, groupname, owner_of, read, read_or, redact, run, tail,
                   username)

HOME = os.path.expanduser("~")
ME = os.getuid()


# --- packages ------------------------------------------------------------------
def _dpkg_lists():
    lists = glob.glob("/var/lib/dpkg/info/*.list")
    if not lists:
        raise Unavailable("no dpkg database")
    for f in lists:
        yield read(f, 32 << 20).split("\n")


def _command_list(cmd, prefix=""):
    def it():
        lines = run(cmd, timeout=60).split("\n")
        if len(lines) < 20:
            raise Unavailable("'%s' has no package list" % cmd[0])
        yield [prefix + l for l in lines]
    return it


PACKAGE_DBS = [("dpkg", _dpkg_lists), ("rpm", _command_list(["rpm", "-qal"])),
               ("pacman", _command_list(["pacman", "-Qlq"])),
               ("apk", lambda: iter([[("/" + d + "/" + f) for d, f in _apk()]]))]


def _apk():
    d, out = "", []
    for line in read("/lib/apk/db/installed", 64 << 20).splitlines():
        if line[:2] == "F:":
            d = line[2:]
        elif line[:2] == "R:":
            out.append((d, line[2:]))
    return out


def _variants(p):
    """/bin is a link to /usr/bin on modern systems; package lists may use either form."""
    return {p, p[4:]} if p.startswith("/usr/") else {p, "/usr" + p}


def packaged(caps, paths):
    """Subset of paths that the distribution's package manager installed, or None if unknown."""
    wanted = {}
    for p in paths:
        for v in _variants(p):
            wanted.setdefault(v, set()).add(p)
    keys = set(wanted)

    def check(gen):
        found = set()
        for lines in gen():
            for k in keys.intersection(lines):
                found |= wanted[k]
            time.sleep(0)                      # let the UI threads breathe
        return found
    return caps.attempt("software.package_db", [(n, lambda g=g: check(g)) for n, g in PACKAGE_DBS], None)


# --- software ----------------------------------------------------------------------
EXTRA_BIN = ["~/.local/bin", "~/bin", "~/.brew/bin", "~/homebrew/bin", "/home/linuxbrew/.linuxbrew/bin",
             "~/.cargo/bin", "~/go/bin", "~/.npm-global/bin", "/usr/local/bin", "/usr/local/sbin", "/opt/*/bin", "/opt/bin"]
SYSTEM_BIN = ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/games"]


def slow_mounts(mounts):
    """Network mounts that would make a directory scan crawl (Windows drives in WSL, sshfs...)."""
    return [m["mount"] for m in mounts
            if m["fstype"] in ("9p", "fuse.sshfs", "drvfs", "fuse.rclone", "virtiofs") or m.get("error")]


def under(path, roots):
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def software(caps, mounts):
    path_dirs = [d for d in os.environ.get("PATH", "").split(":")]
    findings, dirs, seen, skipped = [], [], set(), []
    slow = slow_mounts(mounts)
    extra = [d for pat in EXTRA_BIN for d in sorted(glob.glob(os.path.expanduser(pat)))]
    for i, d in enumerate(path_dirs + SYSTEM_BIN + extra):
        in_path = i < len(path_dirs)
        if in_path and (d in ("", ".") or not d.startswith("/")):
            findings.append("PATH contains a relative entry %r: a program in the current folder can replace a command" % d)
            continue
        if under(d, slow):
            skipped.append(d)
            continue
        real = os.path.realpath(d)
        if real in seen or not os.path.isdir(real):
            continue
        seen.add(real)
        try:
            st = os.stat(real)
            # a sticky bit does not help here: anybody could still ADD a command
            if in_path and st.st_mode & stat.S_IWOTH:
                findings.append("PATH directory %s is writable by everybody" % d)
        except OSError:
            pass
        dirs.append((real, in_path))
    items, first = [], {}
    for d, in_path in dirs:
        try:
            names = sorted(os.listdir(d))[:6000]
        except OSError:
            continue
        for n in names:
            p = d + "/" + n
            try:
                st = os.stat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
                continue
            real = os.path.realpath(p)
            items.append((p, n, d, real, st, in_path))
            if in_path and n in first and first[n][1] != real and d in SYSTEM_BIN and first[n][0].rsplit("/", 1)[0] not in SYSTEM_BIN:
                findings.append("'%s' runs %s and hides the system one %s" % (n, first[n][0], p))
            if in_path:
                first.setdefault(n, (p, real))
    owned = packaged(caps, {i[0] for i in items} | {i[3] for i in items})
    custom = []
    for p, n, d, real, st, in_path in items:
        if owned is not None:
            if p in owned or real in owned:
                continue
        elif d in SYSTEM_BIN:
            continue                           # cannot tell: only report non-system folders
        custom.append({"name": clean(n), "path": clean(p), "target": clean(real) if real != p else "",
                       "owner": username(st.st_uid), "mode": stat.filemode(st.st_mode), "size": st.st_size,
                       "mtime": st.st_mtime, "in_path": in_path,
                       "where": "system folder" if d in SYSTEM_BIN else "home" if d.startswith(HOME) else "local"})
    custom.sort(key=lambda x: -x["mtime"])
    return {"custom": custom[:1500], "custom_total": len(custom), "findings": sorted(set(findings))[:60],
            "skipped": skipped, "apps": apps(), "recent": recent_packages(caps), "scanned": len(items)}


def apps():
    """Things installed outside of the package manager, by kind."""
    out = []
    for kind, pat in (("opt", "/opt/*"), ("snap", "/snap/*"), ("flatpak", "/var/lib/flatpak/app/*"),
                      ("flatpak (me)", "~/.local/share/flatpak/app/*"), ("python (me)", "~/.local/lib/python*/site-packages/*.dist-info"),
                      ("appimage", "~/Applications/*.AppImage"), ("appimage", "~/Downloads/*.AppImage"), ("appimage", "~/*.AppImage"),
                      ("brew", "~/.brew/Cellar/*"), ("brew", "/home/linuxbrew/.linuxbrew/Cellar/*"),
                      ("VS Code extension", "~/.vscode/extensions/*/"), ("pipx", "~/.local/share/pipx/venvs/*"),
                      ("GNOME extension", "~/.local/share/gnome-shell/extensions/*")):
        for p in sorted(glob.glob(os.path.expanduser(pat)))[:300]:
            p = p.rstrip("/")
            n = os.path.basename(p).replace(".dist-info", "")
            if n not in ("README", "bin"):
                out.append({"kind": kind, "name": clean(n), "path": clean(p)})
    return out


def recent_packages(caps):
    def dpkg():
        ev = [l.split() for l in tail("/var/log/dpkg.log", 4000, 1 << 20)]
        return [{"when": " ".join(f[:2]), "action": f[2], "name": f[3], "version": f[5] if len(f) > 5 else ""}
                for f in ev if len(f) > 3 and f[2] in ("install", "remove", "purge", "upgrade")][-40:][::-1]

    def rpm():
        return [{"when": "", "action": "installed", "name": l, "version": ""}
                for l in run(["rpm", "-qa", "--last"], timeout=30).splitlines()[:40]]

    def pacman():
        ev = [re.match(r"\[(.+?)\] \[ALPM\] (installed|removed|upgraded) (\S+) \((.*)\)", l)
              for l in tail("/var/log/pacman.log", 4000, 1 << 20)]
        return [{"when": m.group(1), "action": m.group(2), "name": m.group(3), "version": m.group(4)} for m in ev if m][-40:][::-1]
    return caps.attempt("software.history", [("dpkg.log", dpkg), ("pacman.log", pacman), ("rpm", rpm)], [])


# --- suid -------------------------------------------------------------------------------
def suid_files(caps, limit=150000):
    """Programs that run with somebody else's rights: the classic privilege-escalation spot."""
    roots, out, n, denied = ["/usr", "/opt", "/bin", "/sbin", "/var/tmp", "/tmp", "/dev/shm", HOME + "/.local"], [], 0, 0
    stack = [r for r in roots if os.path.isdir(r) and not os.path.islink(r)]
    dev = {os.stat(r).st_dev for r in stack}   # never wander into other (network) filesystems
    skip = ("/usr/share/doc", "/usr/share/icons", "/usr/share/man", "/usr/share/locale", "/usr/include", "/usr/src")
    while stack and n < limit:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    n += 1
                    try:
                        if e.is_dir(follow_symlinks=False):
                            if e.path not in skip and e.stat(follow_symlinks=False).st_dev in dev:
                                stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            st = e.stat(follow_symlinks=False)
                            if st.st_mode & stat.S_ISUID or (st.st_mode & stat.S_ISGID and st.st_mode & 0o010):
                                out.append({"path": clean(e.path), "owner": username(st.st_uid), "group": groupname(st.st_gid),
                                            "mode": stat.filemode(st.st_mode), "mtime": st.st_mtime,
                                            "writable": ME != 0 and os.access(e.path, os.W_OK), "packaged": None,
                                            "mine": st.st_uid == ME})
                    except OSError:
                        denied += 1
        except OSError:
            denied += 1
        time.sleep(0)
    owned = packaged(caps, {s["path"] for s in out}) if out else set()
    for s in out:
        s["packaged"] = None if owned is None else s["path"] in owned
    if stack or denied:
        caps.set("suid", "partial", "directory walk", ("stopped after %d files; " % limit if stack else "") +
                 "%d folders or files could not be read" % denied)
    else:
        caps.set("suid", "ok", "directory walk")
    return sorted(out, key=lambda s: (s["packaged"] is not False, s["path"]))


# --- services and logs ---------------------------------------------------------------------
def services():
    def units(scope):
        out = []
        for l in run(["systemctl"] + scope + ["list-units", "--type=service,timer,socket", "--all", "--no-legend", "--plain",
                                              "--no-pager"], timeout=6).splitlines():
            f = l.split(None, 4)
            if len(f) >= 4 and f[1] != "not-found":
                out.append({"name": clean(f[0]), "active": f[2], "sub": f[3], "desc": clean(f[4]) if len(f) > 4 else "",
                            "scope": "user" if scope else "system"})
        return out
    res = units([])
    try:
        res += units(["--user"])
    except Unavailable:
        pass
    if not res:
        raise Unavailable("systemd returned no unit")
    return res


def services_openrc():
    return [{"name": clean(os.path.basename(p)), "active": "active", "sub": "started", "desc": "", "scope": "system"}
            for p in glob.glob("/run/openrc/started/*")] or _raise("no service manager found (container?)")


def _raise(msg):
    raise Unavailable(msg)


def _journal(args):
    out = run(["journalctl", "--no-pager", "-q", "-o", "short-iso"] + args, timeout=8)
    lines = [l for l in out.splitlines() if l and not l.startswith("-- ")]
    if not lines and not glob.glob("/var/log/journal/*/system.journal") and not glob.glob("/run/log/journal/*/system.journal"):
        raise Unavailable("no journal is stored here")
    if not any(os.access(p, os.R_OK) for d in ("/var/log/journal", "/run/log/journal") for p in glob.glob(d + "/*/system.journal")):
        if not lines:
            raise Unavailable("the system journal is restricted to root and the groups adm / systemd-journal")
    return [redact(clean(l)) for l in lines]


def logs():
    return [("journalctl", lambda: _journal(["-n", "80", "-p", "warning"])),
            ("/var/log/syslog", lambda: [redact(clean(l)) for l in tail("/var/log/syslog", 80)]),
            ("/var/log/messages", lambda: [redact(clean(l)) for l in tail("/var/log/messages", 80)]),
            ("dmesg", lambda: [clean(l) for l in run(["dmesg"]).splitlines()[-80:]])]


AUTH = re.compile(r"fail|invalid|sudo|accepted|session opened|refused|authentication|su:", re.I)


def auth_logs():
    def pick(lines):
        return [redact(clean(l)) for l in lines if AUTH.search(l) and "CRON" not in l][-60:]
    return [("/var/log/auth.log", lambda: pick(tail("/var/log/auth.log", 2000, 1 << 20))),
            ("/var/log/secure", lambda: pick(tail("/var/log/secure", 2000, 1 << 20))),
            ("journalctl", lambda: pick(_journal(["-n", "300", "-t", "sshd", "-t", "sudo", "-t", "su", "-t", "login",
                                                  "-t", "gdm-password]", "-t", "sshd-session"])))]


# --- kernel hardening -------------------------------------------------------------------------
SYSCTLS = {
    "kernel.yama.ptrace_scope": ("who may debug/trace other processes", {"0": "any process of the same user", "1": "only parents", "2": "admin only", "3": "nobody"}),
    "kernel.dmesg_restrict": ("kernel log", {"0": "everybody may read it", "1": "admin only"}),
    "kernel.kptr_restrict": ("kernel addresses", {"0": "visible", "1": "hidden from users", "2": "always hidden"}),
    "kernel.randomize_va_space": ("address randomisation (ASLR)", {"0": "OFF - weak", "1": "partial", "2": "full"}),
    "kernel.unprivileged_bpf_disabled": ("eBPF for users", {"0": "allowed", "1": "blocked", "2": "blocked (admin can change)"}),
    "kernel.perf_event_paranoid": ("perf profiling", {"-1": "no limits", "0": "almost everything", "1": "kernel + user", "2": "own processes", "3": "blocked", "4": "blocked"}),
    "kernel.unprivileged_userns_clone": ("user namespaces (rootless containers)", {"0": "blocked", "1": "allowed"}),
    "kernel.apparmor_restrict_unprivileged_userns": ("AppArmor limit on user namespaces", {"0": "no limit", "1": "limited"}),
    "net.ipv4.ip_unprivileged_port_start": ("first port you may listen on", {}),
    "fs.protected_symlinks": ("symlink attack protection", {"0": "OFF - weak", "1": "on"}),
    "fs.protected_hardlinks": ("hardlink attack protection", {"0": "OFF - weak", "1": "on"}),
    "fs.suid_dumpable": ("core dumps of SUID programs", {"0": "off", "1": "ON - weak", "2": "admin only"}),
    "net.ipv4.ip_forward": ("machine routes traffic for others", {"0": "no", "1": "yes"}),
}


def kernel_settings():
    out = []
    for k, (what, names) in SYSCTLS.items():
        try:
            v = read("/proc/sys/" + k.replace(".", "/")).strip()
            out.append({"key": k, "what": what, "value": v, "meaning": names.get(v, v)})
        except OSError:
            continue                            # this kernel does not have the setting
    lsm = read_or("/sys/kernel/security/lsm")
    if lsm:
        out.append({"key": "lsm", "what": "security modules", "value": lsm, "meaning": lsm})
    return out


# --- what am I allowed to do? --------------------------------------------------------------------
GROUPS = {"sudo": "may become root with a password", "wheel": "may become root with a password", "admin": "may become root",
          "docker": "controls Docker, which is equivalent to root", "lxd": "controls LXD, which is equivalent to root",
          "adm": "may read system logs", "systemd-journal": "may read the system journal", "disk": "raw access to disks (equivalent to root)",
          "shadow": "may read password hashes", "video": "direct access to screen/camera", "audio": "direct access to sound",
          "dialout": "serial ports", "plugdev": "may mount USB sticks", "wireshark": "may capture network traffic",
          "kvm": "may run hardware virtual machines", "libvirt": "manages virtual machines", "input": "may read keyboards and mice directly"}


def _class_of(st):
    """Which permission triplet applies to us: the kernel picks exactly one."""
    if ME == 0:
        return "root"
    if st.st_uid == ME:
        return "owner"
    if st.st_gid in os.getgroups() + [os.getegid()]:
        return "group"
    return "others"


def explain_access(path):
    """May I read / write / execute this path, and if not, what stops me?"""
    p = os.path.abspath(os.path.expanduser(path))
    r = {"path": clean(p), "exists": False, "read": False, "write": False, "exec": False, "why": [], "owner": "", "kind": ""}
    cur = ""
    for part in [""] + [x for x in os.path.dirname(p).split("/") if x]:
        cur = cur.rstrip("/") + "/" + part
        if os.path.isdir(cur) and not os.access(cur, os.X_OK):
            r["why"].append("blocked at %s: you may not enter this folder (%s)" % (clean(cur), owner_of(os.stat(cur))))
            return r
    try:
        st = os.stat(p)
    except OSError as e:
        r["why"].append(explain(e))
        parent = os.path.dirname(p)
        if os.path.isdir(parent):
            r["why"].append("you %s create it in %s" % ("could" if os.access(parent, os.W_OK) else "may not", clean(parent)))
        return r
    d = stat.S_ISDIR(st.st_mode)
    r.update(exists=True, owner=owner_of(st), kind="folder" if d else "file" if stat.S_ISREG(st.st_mode) else
             "device" if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode) else "socket" if stat.S_ISSOCK(st.st_mode) else "special",
             read=os.access(p, os.R_OK), write=os.access(p, os.W_OK), exec=os.access(p, os.X_OK))
    who = _class_of(st)
    shift = {"owner": 6, "group": 3, "others": 0}.get(who, 6)
    bits = stat.filemode(st.st_mode)[1:][6 - shift:9 - shift]
    missing = []
    for key, bit in (("read", 4), ("write", 2), ("exec", 1)):
        allowed_by_mode = bool(st.st_mode >> shift & bit)
        if r[key] and not allowed_by_mode and ME:
            r["why"].append("%s is allowed by an ACL, beyond the normal mode bits" % key)
        elif not r[key] and allowed_by_mode:
            r["why"].append("%s is allowed by the mode bits but refused: read-only filesystem, ACL, or security policy" % key)
        elif not r[key] and (key != "exec" or d):
            missing.append("enter" if key == "exec" else key)
    if missing:
        r["why"].append("no %s: you count as '%s' here, which grants only '%s'" % ("/".join(missing), who, bits))
    if d and r["write"] and st.st_mode & stat.S_ISVTX:
        r["why"].append("sticky folder: you may add files but only delete your own")
    if r["exec"] and not d:
        try:
            if os.statvfs(p).f_flag & os.ST_NOEXEC:
                r["exec"] = False
                r["why"].append("the filesystem is mounted noexec: programs cannot start from here")
        except OSError:
            pass
    return r


PATHS = ["~", "/home", "/root", "/tmp", "/var/tmp", "/dev/shm", "/goinfre", "~/goinfre", "/sgoinfre", "~/sgoinfre", "/opt", "/usr/local/bin",
         "/usr/bin", "/etc", "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/hosts", "/var/log", "/var/log/auth.log",
         "/var/log/syslog", "/var/log/journal", "/dev/kmsg", "/dev/mem", "/dev/video0", "/dev/input", "/dev/kvm", "/var/run/docker.sock", "/media",
         "/mnt", "/boot", "/var/spool/cron/crontabs", "/var/lib/docker"]
TOOLS = ("gcc clang make gdb strace ltrace valgrind git vim tmux docker podman ssh curl wget nc ncat nmap tcpdump tshark ss lsof ip netstat "
         "systemctl journalctl crontab at notify-send bwrap unshare python3 pip3 node go cargo java snap flatpak").split()


def _no(ok, yes, no):
    return {"allowed": ok, "why": yes if ok else no}


def access_report():
    import resource
    from shutil import which
    gids = sorted(set(os.getgroups() + [os.getegid()]))
    status = read_or("/proc/self/status")
    m = re.search(r"CapEff:\s*(\w+)", status)
    caps = int(m.group(1), 16) if m else 0
    root = ME == 0
    names = [groupname(g) for g in gids]
    admin = [g for g in names if g in ("sudo", "wheel", "admin")]
    sysctl = {s["key"]: s["value"] for s in kernel_settings()}
    port = int(sysctl.get("net.ipv4.ip_unprivileged_port_start", "1024") or 1024)
    traced = sysctl.get("kernel.yama.ptrace_scope", "0")
    userns = (sysctl.get("kernel.unprivileged_userns_clone", "1") == "1" and read_or("/proc/sys/user/max_user_namespaces", "1") != "0")
    aa = sysctl.get("kernel.apparmor_restrict_unprivileged_userns") == "1"
    docker = os.access("/var/run/docker.sock", os.W_OK)
    abilities = [
        dict(name="Become administrator (sudo)", **_no(root or bool(admin), "member of group %s (not tested: a failed sudo is reported to the admins)" % ", ".join(admin) if not root else "you are root",
             "you are in none of the groups sudo / wheel / admin")),
        dict(name="Control Docker", **_no(docker, "docker.sock is writable - this is equivalent to being root", "docker.sock is missing or closed to you")),
        dict(name="Capture network packets", **_no(bool(caps >> 13 & 1), "CAP_NET_RAW present", "needs CAP_NET_RAW (root)")),
        dict(name="See every process's files and sockets", **_no(bool(caps >> 19 & 1), "CAP_SYS_PTRACE present", "only for your own processes; others need root")),
        dict(name="Debug your own running programs", **_no(traced in ("0", "1") or root, "ptrace_scope=%s%s" % (traced, " (only programs started by the debugger)" if traced == "1" else ""), "blocked by ptrace_scope=" + traced)),
        dict(name="Listen on ports below %d" % port, **_no(bool(caps >> 10 & 1), "CAP_NET_BIND_SERVICE present", "you may use ports %d-65535" % port)),
        dict(name="Read the kernel log", **_no(sysctl.get("kernel.dmesg_restrict", "0") == "0" or root, "dmesg_restrict=0", "blocked by dmesg_restrict=1")),
        dict(name="Create user namespaces (rootless containers)", **_no(userns and not (aa and not root), "enabled by the kernel", "restricted by AppArmor" if aa else "disabled by the kernel")),
        dict(name="Schedule jobs with cron", **_no(bool(which("crontab")) and not _cron_denied(), "crontab is available", "crontab is missing or you are listed in cron.deny")),
    ]
    limits = []
    for n, what in (("RLIMIT_NPROC", "processes"), ("RLIMIT_NOFILE", "open files"), ("RLIMIT_AS", "memory per process"),
                    ("RLIMIT_FSIZE", "file size"), ("RLIMIT_CORE", "core dump size"), ("RLIMIT_CPU", "CPU seconds")):
        v = resource.getrlimit(getattr(resource, n))[0]
        limits.append({"what": what, "value": "unlimited" if v == resource.RLIM_INFINITY else str(v)})
    paths = []
    for p in PATHS:
        e = explain_access(p)
        if e["exists"] or any("blocked" in w for w in e["why"]):
            paths.append(e)
    homes = []
    try:
        for n in sorted(os.listdir("/home"))[:400]:
            if os.path.realpath("/home/" + n) != os.path.realpath(HOME) and os.access("/home/" + n, os.R_OK | os.X_OK):
                homes.append(clean(n))
    except OSError:
        pass
    return {"user": username(ME), "uid": ME, "groups": [{"name": n, "meaning": GROUPS.get(n, "")} for n in names],
            "abilities": abilities, "limits": limits, "paths": paths, "readable_homes": homes,
            "tools": [{"name": t, "path": which(t) or ""} for t in TOOLS]}


def _cron_denied():
    me = username(ME)
    if os.path.exists("/etc/cron.allow"):
        return me not in read_or("/etc/cron.allow").split()
    return me in read_or("/etc/cron.deny").split()
