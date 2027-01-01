"""Live data: CPU, memory, disks, processes, sockets, interfaces, users, devices.

Everything reads /proc and /sys directly (world-readable, no tools required) and
falls back to ps / ss / ip / loginctl when that fails.
"""
import fcntl
import glob
import os
import re
import socket
import struct
import sys
import time

from .util import (Unavailable, clean, explain, read, read_or, redact, run, username,
                   with_timeout)

TICK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")
ME = os.getuid()


# --- cpu / memory ------------------------------------------------------------
def parse_cpu(text):
    out = {}
    for line in text.splitlines():
        if not line.startswith("cpu"):
            break
        name, *v = line.split()
        v = [int(x) for x in v[:8]]           # guest time is already inside user time
        out[name] = (v[3] + v[4], sum(v))     # idle+iowait, total
    return out


def cpu_percent(prev, cur):
    def pct(k):
        idle, total = cur[k][0] - prev[k][0], cur[k][1] - prev[k][1]
        return round(min(100.0, max(0.0, 100.0 * (total - idle) / total)), 1) if total > 0 else 0.0
    return {"total": pct("cpu"),
            "cores": [pct(k) for k in cur if k != "cpu" and k in prev]}


def parse_meminfo(text):
    m = {}
    for line in text.splitlines():
        k, _, v = line.partition(":")
        if v:
            m[k] = int(v.split()[0]) * 1024
    total = m["MemTotal"]
    avail = m.get("MemAvailable", m.get("MemFree", 0) + m.get("Cached", 0))
    st, sf = m.get("SwapTotal", 0), m.get("SwapFree", 0)
    return {"total": total, "available": avail, "used": total - avail,
            "percent": round(100.0 * (total - avail) / total, 1),
            "cached": m.get("Cached", 0), "buffers": m.get("Buffers", 0), "swap_total": st,
            "swap_used": st - sf, "swap_percent": round(100.0 * (st - sf) / st, 1) if st else 0.0}


def mem_from_free():
    for line in run(["free", "-b"]).splitlines():
        if line.startswith("Mem:"):
            f = [int(x) for x in line.split()[1:]]
            return parse_meminfo("MemTotal: %d\nMemAvailable: %d" % (f[0] // 1024, f[-1] // 1024))
    raise Unavailable("unexpected output from free")


def pressure():
    """PSI: how long tasks were stalled waiting for a resource (better than load)."""
    out = {}
    for r in ("cpu", "memory", "io"):
        out[r] = float(re.search(r"some avg10=([\d.]+)", read("/proc/pressure/" + r)).group(1))
    return out


def temperatures():
    out = []
    for f in sorted(glob.glob("/sys/class/hwmon/hwmon*/temp*_input")):
        d = os.path.dirname(f)
        label = read_or(f.replace("_input", "_label")) or read_or(d + "/name", "sensor")
        v = read_or(f)
        if v.lstrip("-").isdigit():
            out.append({"label": clean(label), "c": int(v) / 1000.0})
    for z in sorted(glob.glob("/sys/class/thermal/thermal_zone*")) if not out else []:
        v = read_or(z + "/temp")
        if v.lstrip("-").isdigit():
            out.append({"label": clean(read_or(z + "/type", "zone")), "c": int(v) / 1000.0})
    if not out:
        raise Unavailable("no temperature sensor is exposed in /sys (normal in a VM or container)")
    return out


def host():
    osr = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', read_or("/etc/os-release"), re.M))
    model = re.search(r"model name\s*:\s*(.+)", read_or("/proc/cpuinfo"))
    u = os.uname()
    return {"hostname": u.nodename, "kernel": u.release, "arch": u.machine,
            "os": osr.get("PRETTY_NAME", "Linux"), "cpu": model.group(1) if model else u.machine,
            "cpus": os.cpu_count() or 1,
            "product": clean(read_or("/sys/class/dmi/id/product_name", "")),
            "user": username(ME), "uid": ME, "boot": boot_time()}


def boot_time():
    m = re.search(r"^btime (\d+)", read_or("/proc/stat"), re.M)
    return int(m.group(1)) if m else 0


# --- processes ---------------------------------------------------------------
def parse_stat(text):
    """/proc/PID/stat - the name may itself contain spaces and parentheses."""
    a, b = text.index("("), text.rindex(")")
    f = text[b + 2:].split()
    return {"pid": int(text[:a]), "name": clean(text[a + 1:b]), "state": f[0], "ppid": int(f[1]),
            "tty": int(f[4]), "ticks": int(f[11]) + int(f[12]), "nice": int(f[16]),
            "threads": int(f[17]), "start": int(f[19]), "rss": int(f[21]) * PAGE}


class Processes:
    """Keeps per-process state between samples so that CPU% and caching work."""

    def __init__(self, caps):
        self.caps, self.cache, self.last, self.n = caps, {}, 0.0, 0
        self.boot = boot_time()

    def _details(self, pid, c):
        """Slow-changing attributes; cached and refreshed now and then."""
        base = "/proc/%d/" % pid
        try:
            raw = read(base + "cmdline", 4096)
            c["cmd"] = redact(clean(raw.rstrip("\0").replace("\0", " ").replace("\n", " ")))
        except OSError:
            c["cmd"] = ""
        try:
            c["exe"], c["exe_hidden"] = clean(os.readlink(base + "exe")), False
        except PermissionError:
            c["exe"], c["exe_hidden"] = "", True
        except OSError:
            c["exe"], c["exe_hidden"] = "", False
        try:
            m = re.search(r"TracerPid:\s*(\d+)", read(base + "status"))
            c["tracer"] = int(m.group(1)) if m else 0
        except OSError:
            c["tracer"] = 0

    def sample(self, mem_total):
        now, dt = time.monotonic(), 0.0
        if self.last:
            dt = now - self.last
        self.last, self.n = now, self.n + 1
        out, cache, hidden = [], {}, 0
        for d in os.listdir("/proc"):
            if not d.isdigit():
                continue
            pid = int(d)
            try:
                s = parse_stat(read("/proc/%d/stat" % pid, 4096))
                uid = os.stat("/proc/%d" % pid).st_uid
            except (OSError, ValueError, IndexError):
                continue                       # it exited while we were looking
            old = self.cache.get(pid)
            if old and old["start"] == s["start"]:
                c, delta = old, s["ticks"] - old["ticks"]
            else:
                c, delta = {"start": s["start"], "born": self.n}, 0
            # exec() replaces cmdline/exe under the same pid: refresh when the name changes,
            # while the process is young, and every ~10 samples (staggered by pid) otherwise.
            if c.get("name") != s["name"] or self.n - c["born"] < 3 or (self.n + pid) % 10 == 0:
                self._details(pid, c)
            c["ticks"], c["name"] = s["ticks"], s["name"]
            cache[pid] = c
            kernel = pid == 2 or s["ppid"] == 2
            hidden += c["exe_hidden"] and not kernel
            out.append({
                "pid": pid, "ppid": s["ppid"], "name": s["name"], "user": username(uid), "uid": uid,
                "state": s["state"], "nice": s["nice"], "threads": s["threads"], "rss": s["rss"],
                "mem": round(100.0 * s["rss"] / mem_total, 1) if mem_total else 0.0,
                "cpu": round(100.0 * delta / TICK / dt, 1) if dt else 0.0,
                "time": s["ticks"] / TICK, "started": self.boot + s["start"] / TICK, "start": s["start"],
                "cmd": c["cmd"], "exe": c["exe"], "exe_hidden": c["exe_hidden"],
                "tracer": c["tracer"], "kernel": kernel, "tty": s["tty"] != 0})
        if not out:
            raise Unavailable("/proc is not readable")
        self.cache = cache
        self._report(out, hidden)
        return out

    def _report(self, procs, hidden):
        m = re.search(r" /proc .*hidepid=(\w+)", read_or("/proc/self/mountinfo"))
        if m and m.group(1) not in ("0", "off") and ME:
            self.caps.set("processes", "partial", "/proc", "the admin mounted /proc with hidepid=%s: "
                          "only your own processes are visible" % m.group(1))
        elif hidden:
            self.caps.set("processes", "partial", "/proc", "all %d processes are listed, but the kernel hides the "
                          "binary path, open files and working directory of %d that are not yours"
                          % (len(procs), hidden))
        else:
            self.caps.set("processes", "ok", "/proc")


def procs_from_ps():
    out = []
    for line in run(["ps", "-eo", "pid=,ppid=,uid=,stat=,ni=,nlwp=,rss=,pmem=,pcpu=,comm=,args="]).splitlines():
        f = line.split(None, 10)
        if len(f) < 10:
            continue
        out.append({"pid": int(f[0]), "ppid": int(f[1]), "uid": int(f[2]), "user": username(int(f[2])),
                    "state": f[3][0], "nice": int(f[4]) if f[4].lstrip("-").isdigit() else 0,
                    "threads": int(f[5]), "rss": int(f[6]) * 1024, "mem": float(f[7]), "cpu": float(f[8]),
                    "time": 0, "started": 0, "start": 0, "name": clean(f[9]),
                    "cmd": redact(clean(f[10] if len(f) > 10 else "")), "exe": "", "exe_hidden": True,
                    "tracer": 0, "kernel": f[1] == "2", "tty": True})
    return out


def process_detail(pid, procs, sockets):
    """Everything we may know about one process, with reasons for what we may not."""
    byid = {p["pid"]: p for p in procs}
    p = byid.get(pid)
    if not p:
        raise Unavailable("process %d no longer exists" % pid)
    base, d, denied = "/proc/%d/" % pid, {"process": p}, {}

    def get(key, fn):
        try:
            d[key] = fn()
        except OSError as e:
            denied[key] = explain(e)
    get("cwd", lambda: clean(os.readlink(base + "cwd")))

    def files():
        res = []
        for fd in sorted(os.listdir(base + "fd"), key=int)[:400]:
            try:
                res.append({"fd": int(fd), "target": clean(os.readlink(base + "fd/" + fd))})
            except FileNotFoundError:
                pass
        return res
    get("files", files)
    get("io", lambda: {k: int(v) for k, v in re.findall(r"^(read_bytes|write_bytes): (\d+)", read(base + "io"), re.M)})
    get("cgroup", lambda: clean(read(base + "cgroup").strip().split(":")[-1]))
    get("caps", lambda: re.search(r"CapEff:\s*(\w+)", read(base + "status")).group(1))
    chain, cur = [], p
    while cur and len(chain) < 20:
        chain.append({"pid": cur["pid"], "name": cur["name"], "user": cur["user"]})
        cur = byid.get(cur["ppid"])
    d["ancestry"] = chain[::-1]
    d["children"] = [{"pid": c["pid"], "name": c["name"]} for c in procs if c["ppid"] == pid][:50]
    d["sockets"] = [s for s in sockets if s["pid"] == pid]
    d["denied"] = denied
    return d


# --- sockets -------------------------------------------------------------------
TCP = {1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1", 5: "FIN_WAIT2", 6: "TIME_WAIT",
       7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING", 12: "NEW_SYN_RECV"}


def parse_addr(s):
    h, p = s.split(":")
    raw = bytes.fromhex(h)
    if sys.byteorder == "little":            # the kernel prints each 32-bit word in host order
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    if len(raw) == 16 and raw[:12] == b"\0" * 10 + b"\xff\xff":
        raw = raw[12:]                       # IPv4 mapped in IPv6
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw), int(p, 16)


def parse_net(text, proto):
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        (la, lp), (ra, rp), st = parse_addr(f[1]), parse_addr(f[2]), int(f[3], 16)
        state = TCP.get(st, str(st))
        if not proto.startswith("tcp"):      # UDP has no states; 1 means connect()ed
            state = "CONNECTED" if st == 1 else "OPEN"
        out.append({"proto": proto, "laddr": la, "lport": lp, "raddr": ra, "rport": rp, "state": state,
                    "uid": int(f[7]), "user": username(int(f[7])), "inode": int(f[9]), "pid": None, "name": ""})
    return out


def sockets_proc():
    out, seen = [], False
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            out += parse_net(read("/proc/net/" + proto), proto)
            seen = True
        except FileNotFoundError:            # IPv6 disabled
            pass
    if not seen:
        raise Unavailable("/proc/net is not readable")
    return out


def split_hostport(s):
    h, _, p = s.rpartition(":")
    h = h.strip("[]").split("%")[0].strip("[]")
    return ("0.0.0.0" if h == "*" else h[7:] if h.startswith("::ffff:") and "." in h else h), int(p) if p.isdigit() else 0


def sockets_ss():
    names = {"ESTAB": "ESTABLISHED", "UNCONN": "OPEN"}
    out = []
    for line in run(["ss", "-tunaeHO"]).splitlines():
        f = line.split()
        (la, lp), (ra, rp) = split_hostport(f[4]), split_hostport(f[5])
        uid = re.search(r"uid:(\d+)", line)
        ino = re.search(r"ino:(\d+)", line)
        uid = int(uid.group(1)) if uid else 0
        out.append({"proto": f[0], "laddr": la, "lport": lp, "raddr": ra, "rport": rp,
                    "state": names.get(f[1], f[1].replace("-", "_")), "uid": uid, "user": username(uid),
                    "inode": int(ino.group(1)) if ino else 0, "pid": None, "name": ""})
    return out


def map_inodes(procs):
    """socket inode -> (pid, is_stdin). Only works for processes we own (or as root)."""
    out, denied = {}, 0
    for p in procs:
        if p["kernel"]:
            continue
        if ME and p["uid"] != ME:
            denied += 1
            continue
        base = "/proc/%d/fd" % p["pid"]
        try:
            fds = os.listdir(base)
        except PermissionError:
            denied += 1
            continue
        except OSError:
            continue
        for fd in fds:
            try:
                t = os.readlink(base + "/" + fd)
            except OSError:
                continue
            if t.startswith("socket:["):
                ino = int(t[8:-1])
                if ino not in out or fd == "0":
                    out[ino] = (p["pid"], fd == "0")
    return out, denied


def collect_sockets(caps, procs):
    socks = caps.attempt("sockets", [("/proc/net", sockets_proc), ("ss", sockets_ss)], [])
    inodes, denied = map_inodes(procs)
    names, unknown = {p["pid"]: p["name"] for p in procs}, 0
    for s in socks:
        pid, stdin = inodes.get(s["inode"], (None, False))
        s["pid"], s["stdin"], s["name"] = pid, stdin, names.get(pid, "")
        unknown += pid is None and s["inode"] != 0
    if unknown:
        caps.set("socket.owner_process", "partial", "/proc/PID/fd",
                 "%d sockets belong to processes of other users (%d processes closed to you): the owner account is shown "
                 "but not the exact process - that needs root" % (unknown, denied))
    else:
        caps.set("socket.owner_process", "ok", "/proc/PID/fd")
    return socks


def tcp_traffic():
    """Bytes per TCP connection. The kernel gives this to everybody through ss."""
    out = {}
    for line in run(["ss", "-tinHO"]).splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        tx, rx = re.search(r"bytes_sent:(\d+)", line), re.search(r"bytes_received:(\d+)", line)
        out[split_hostport(f[3]) + split_hostport(f[4])] = (int(rx.group(1)) if rx else 0, int(tx.group(1)) if tx else 0)
    return out


def unix_listeners():
    out = set()
    for line in read("/proc/net/unix").splitlines()[1:]:
        f = line.split(None, 7)
        if len(f) == 8 and int(f[3], 16) & 0x10000:
            out.add(clean(f[7]))
    return sorted(out)[:300]


# --- interfaces ------------------------------------------------------------------
def net_counters():
    out = {}
    for line in read("/proc/net/dev").splitlines()[2:]:
        name, _, v = line.partition(":")
        v = v.split()
        out[name.strip()] = {"rx": int(v[0]), "tx": int(v[8]), "errors": int(v[2]) + int(v[10]),
                             "drops": int(v[3]) + int(v[11])}
    return out


def interfaces(counters):
    v6 = {}
    for line in read_or("/proc/net/if_inet6").splitlines():
        f = line.split()
        v6.setdefault(f[5], []).append(socket.inet_ntop(socket.AF_INET6, bytes.fromhex(f[0])) + "/" + str(int(f[2], 16)))
    out = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for name in counters:
            addrs = []
            try:                                  # SIOCGIFADDR: no 'ip' command needed
                r = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name.encode()[:15]))
                addrs.append(socket.inet_ntoa(r[20:24]))
            except OSError:
                pass
            base = "/sys/class/net/%s/" % name
            try:
                # members of a bridge (Docker, virtual machines) are always promiscuous: not suspicious
                promisc = bool(int(read_or(base + "flags", "0x0"), 16) & 0x100) and not os.path.exists(base + "brport")
            except ValueError:
                promisc = False
            out.append({"name": name, "addrs": addrs + v6.get(name, []), "mac": read_or(base + "address"),
                        "state": read_or(base + "operstate", "?"), "promisc": promisc})
    return out


def routes():
    out = []
    for line in read("/proc/net/route").splitlines()[1:]:
        f = line.split()
        ip = [socket.inet_ntoa(struct.pack("=I", int(f[i], 16))) for i in (1, 2, 7)]
        out.append({"iface": f[0], "dest": ip[0], "gateway": ip[1], "mask": ip[2], "default": ip[0] == ip[2] == "0.0.0.0"})
    return out


def neighbours():
    out = []
    for line in read("/proc/net/arp").splitlines()[1:]:
        f = line.split()
        if len(f) >= 6 and f[3] != "00:00:00:00:00:00":
            out.append({"ip": f[0], "mac": f[3], "iface": f[5]})
    return out


def dns():
    servers = re.findall(r"^nameserver\s+(\S+)", read("/etc/resolv.conf"), re.M)
    if servers == ["127.0.0.53"]:               # systemd-resolved stub: show the real upstreams
        servers += re.findall(r"^nameserver\s+(\S+)", read_or("/run/systemd/resolve/resolv.conf"), re.M)
    return servers


# --- filesystems -------------------------------------------------------------------
PSEUDO = set("proc sysfs devtmpfs devpts cgroup cgroup2 securityfs pstore bpf tracefs debugfs configfs hugetlbfs "
             "mqueue fusectl autofs binfmt_misc nsfs rpc_pipefs efivarfs selinuxfs fuse.portal "
             "fuse.gvfsd-fuse fuse.lxcfs fuse.snapfuse rootfs".split())
NETWORK = set("nfs nfs4 cifs smb3 smbfs ceph fuse.ceph fuse.ceph-fuse fuse.sshfs fuse.glusterfs glusterfs 9p afs lustre "
              "gfs2 ocfs2 beegfs fuse.rclone fuse.s3fs virtiofs".split())
COMMON = set("ext2 ext3 ext4 xfs btrfs vfat exfat ntfs3 iso9660 tmpfs squashfs ramfs".split())
TMPFS_OK = ("/run", "/dev", "/tmp", "/sys", "/var/lock", "/var/run")


def _unescape(s):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def parse_mounts(text):
    out = []
    for line in text.splitlines():
        a, _, b = line.partition(" - ")
        a, b = a.split(), b.split(" ", 2)
        if len(a) < 6 or len(b) < 2:
            continue
        out.append({"dev": a[2], "root": _unescape(a[3]), "mount": clean(_unescape(a[4])), "options": a[5].split(","),
                    "fstype": b[0], "source": clean(_unescape(b[1]))})
    return out


def block_transport(dev):
    """Detect disks that look local but live on the network (iSCSI, Ceph RBD, NBD)."""
    path = os.path.realpath("/sys/dev/block/" + dev)
    if "/session" in path:
        return "iSCSI network disk"
    m = re.search(r"/(rbd|nbd|drbd)\d", path)
    if m:
        return {"rbd": "Ceph RBD network disk", "nbd": "network block device", "drbd": "replicated DRBD disk"}[m.group(1)]
    if "/usb" in path:
        return "USB disk"
    if "/dm-" in path and read_or(path + "/dm/uuid").startswith("CRYPT"):
        return "encrypted volume"
    return ""


def classify_mount(m):
    """Return (category, notes). Notes say what is unusual compared with a stock Ubuntu."""
    fs, mp, notes = m["fstype"], m["mount"], []
    if fs in PSEUDO:
        return "pseudo", notes
    cat = "local"
    if fs in NETWORK:
        cat = "network"
        notes.append("remote filesystem (%s) served by %s" % (fs, m["source"]))
    elif fs == "overlay":
        cat = "overlay"
        notes.append("overlay: several directories stacked into one (container or customised image)")
    elif fs.startswith("fuse"):
        cat = "fuse"
        notes.append("implemented by a user-space program (%s)" % fs)
    elif fs == "tmpfs":
        cat = "memory"
        if not mp.startswith(TMPFS_OK) and not mp.startswith("/snap"):
            notes.append("RAM disk in an unusual place: content is lost at reboot")
    elif fs not in COMMON:
        cat = "custom"
        notes.append("uncommon filesystem type '%s'" % fs)
    if fs == "squashfs":
        cat = "image"
        if not mp.startswith(("/snap", "/var/lib/snapd")):
            notes.append("read-only image mounted outside of snap")
    if m["root"] != "/" and fs not in ("btrfs", "overlay", "tmpfs") and not notes:
        notes.append("bind mount: shows %s of %s" % (m["root"], m["source"]))
    t = block_transport(m["dev"]) if m["source"].startswith("/dev/") else ""
    if t:
        cat = "network" if "network" in t or "DRBD" in t else cat
        notes.append(t)
    return cat, notes


def mounts(caps, usage=True):
    def via_mount():
        out = []
        for l in run(["mount"]).splitlines():
            m = re.match(r"(.+?) on (.+?) type (\S+) \((.*)\)", l)
            if m:
                out.append({"dev": "0:0", "root": "/", "source": clean(m.group(1)), "mount": clean(m.group(2)),
                            "fstype": m.group(3), "options": m.group(4).split(",")})
        return out
    raw = caps.attempt("filesystems", [("/proc/self/mountinfo", lambda: parse_mounts(read("/proc/self/mountinfo"))),
                                       ("mount", via_mount)], [])
    out, dead = [], []
    for m in raw:
        m["category"], m["notes"] = classify_mount(m)
        m.update(total=None, used=None, percent=None, inodes=None, writable=None, error="")
        if usage and m["category"] != "pseudo":
            try:
                def probe(p=m["mount"]):
                    return os.statvfs(p), os.access(p, os.W_OK)
                v, m["writable"] = with_timeout("fs:" + m["mount"], probe)
                m["total"], m["used"] = v.f_blocks * v.f_frsize, (v.f_blocks - v.f_bfree) * v.f_frsize
                usable = m["used"] + v.f_bavail * v.f_frsize      # same formula as df
                m["percent"] = round(100.0 * m["used"] / usable, 1) if usable else None
                m["inodes"] = round(100.0 * (v.f_files - v.f_ffree) / v.f_files, 1) if v.f_files else None
            except (OSError, Unavailable) as e:
                m["error"] = explain(e)
                if "not responding" in m["error"]:
                    dead.append(m["mount"])
        out.append(m)
    if dead:
        caps.set("filesystems", "partial", "/proc/self/mountinfo", "not responding: " + ", ".join(dead))
    return out


def disk_counters():
    out = {}
    for line in read("/proc/diskstats").splitlines():
        f = line.split()
        if os.path.isdir("/sys/block/" + f[2]) and not f[2].startswith(("loop", "ram", "zram")):
            out[f[2]] = (int(f[5]) * 512, int(f[9]) * 512)
    if not out:
        raise Unavailable("no physical disk is visible")
    return out


# --- users, devices, modules ---------------------------------------------------------
UTMP = struct.Struct("hi32s4s32s256shhiii4i20s")


def parse_utmp(data):
    out = []
    for i in range(0, len(data) - UTMP.size + 1, UTMP.size):
        f = UTMP.unpack_from(data, i)
        if f[0] == 7:                             # USER_PROCESS
            s = [clean(x.split(b"\0")[0].decode("utf-8", "replace")) for x in (f[4], f[2], f[5])]
            out.append({"user": s[0], "tty": s[1], "host": s[2], "since": f[9]})
    return out


def users_utmp():
    with open("/var/run/utmp", "rb") as f:
        u = parse_utmp(f.read())
    if not u:
        raise Unavailable("utmp is empty on this machine")
    return u


def users_loginctl():
    out = []
    for line in run(["loginctl", "list-sessions", "--no-legend", "--no-pager"]).splitlines():
        f = line.split()
        if len(f) >= 3:
            info = dict(l.split("=", 1) for l in run(["loginctl", "show-session", f[0]]).splitlines() if "=" in l)
            if info.get("Class", "user") == "user":
                out.append({"user": f[2], "tty": info.get("TTY") or info.get("Type", ""),
                            "host": info.get("RemoteHost", ""), "since": 0})
    return out


def users_who():
    out = []
    for line in run(["who"]).splitlines():
        f, h = line.split(), re.search(r"\((.*)\)", line)
        out.append({"user": f[0], "tty": f[1], "host": h.group(1) if h else "", "since": 0})
    return out


def usb_devices():
    if not os.path.isdir("/sys/bus/usb/devices"):
        raise Unavailable("no USB bus is exposed to this system")
    out = []
    for d in sorted(glob.glob("/sys/bus/usb/devices/*")):
        vid = read_or(d + "/idVendor")
        if vid:
            out.append({"id": vid + ":" + read_or(d + "/idProduct"), "port": os.path.basename(d),
                        "name": clean((read_or(d + "/manufacturer") + " " + read_or(d + "/product")).strip()) or "unknown"})
    return out


def modules():
    out = []
    for line in read("/proc/modules").splitlines():
        f = line.split()
        taint = re.search(r"\(([A-Z]+)\)$", line)
        out.append({"name": f[0], "size": int(f[1]), "taint": taint.group(1) if taint else ""})
    return out


def uptime():
    try:
        return float(read("/proc/uptime").split()[0])
    except OSError:
        return 0.0


