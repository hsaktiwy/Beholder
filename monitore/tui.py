"""Interactive terminal interface (curses)."""
import curses
import locale
import os
import signal
import textwrap
import time

from . import collect, views as v
from .util import clock, duration, explain, human

THEMES = {  # accent, good, warn, bad (curses colours 0-7)
    "ocean": (curses.COLOR_CYAN, curses.COLOR_GREEN, curses.COLOR_YELLOW, curses.COLOR_RED),
    "violet": (curses.COLOR_MAGENTA, curses.COLOR_GREEN, curses.COLOR_YELLOW, curses.COLOR_RED),
    "matrix": (curses.COLOR_GREEN, curses.COLOR_GREEN, curses.COLOR_YELLOW, curses.COLOR_RED),
    "blue": (curses.COLOR_BLUE, curses.COLOR_CYAN, curses.COLOR_YELLOW, curses.COLOR_RED),
    "mono": None,
}
TABS = ["Overview", "Processes", "Network", "Disks", "Watch", "Alerts", "Software", "Access", "Activity", "Doctor"]
SORTS = ["cpu", "mem", "pid", "user", "time", "new", "net"]
HELP = """Moving
  1-9 0, Tab, Left/Right   change tab
  Up/Down j/k PgUp/PgDn    move        Home/End g/G   first / last
  /                        filter      Esc            clear filter / close
  Enter                    details of the selected line
Processes
  s change sort     u only mine     w watch this program     K stop it (your own only)
Watch
  f watch a file or folder     p watch a process name     d remove the selected watch
Alerts
  a mark selected as seen      A mark all as seen         m never show this one again
Everywhere
  S save a snapshot     t change colours     + / - sampling speed     space pause     q quit"""


def sparkline(values, width, top=None):
    marks = "▁▂▃▄▅▆▇█"
    values = list(values)[-width:]
    top = top or max(values + [1])
    return "".join(marks[min(7, int(x / top * 7.99))] if x > 0 else marks[0] for x in values)


class UI:
    def __init__(self, scr, engine, url=""):
        self.scr, self.e, self.url = scr, engine, url
        self.tab, self.pos, self.top = 0, 0, 0
        self.sort, self.mine, self.filter = "cpu", False, ""
        self.rows, self.cols, self.keyed, self.paused = [], None, None, False
        self.msg, self.msg_until, self.popup, self.ptop = "", 0, None, 0
        self.bell = False
        engine.listeners.append(self.on_alert)
        curses.curs_set(0)
        scr.keypad(True)
        scr.timeout(250)
        self.theme(engine.cfg["theme"])

    def on_alert(self, a):
        if a["severity"] == "critical" or a["watched"]:
            self.bell = True

    def theme(self, name):
        self.tname = name = name if name in THEMES else "ocean"
        self.st = {"": 0, "dim": curses.A_DIM, "head": curses.A_BOLD, "accent": curses.A_BOLD, "good": 0, "warn": curses.A_BOLD, "bad": curses.A_BOLD | curses.A_REVERSE}
        if THEMES[name] and curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            for i, col in enumerate(THEMES[name], 1):
                curses.init_pair(i, col, -1)
            curses.init_pair(5, curses.COLOR_WHITE, curses.COLOR_RED)
            curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_YELLOW)
            a = curses.color_pair
            self.st.update(accent=a(1), good=a(2), warn=a(3), bad=a(4) | curses.A_BOLD, head=a(1) | curses.A_BOLD)
            self.banner = {"critical": a(5) | curses.A_BOLD, "warning": a(6), "info": a(1) | curses.A_REVERSE}
        else:
            self.banner = dict.fromkeys(("critical", "warning", "info"), curses.A_REVERSE | curses.A_BOLD)

    def say(self, text):
        self.msg, self.msg_until = text, time.time() + 5

    # --- drawing ---
    def put(self, y, x, text, style="", extra=0):
        h, w = self.scr.getmaxyx()
        if 0 <= y < h and 0 <= x < w and text:
            attr = self.st.get(style, 0) if isinstance(style, str) else style
            try:
                self.scr.addnstr(y, x, text, w - x, attr | extra)
            except curses.error:
                pass                       # writing the bottom-right cell always raises
        return x + len(text)

    def header(self, w):
        s = self.e.state
        ho, cpu, mem = s["host"], (s["cpu"] or {"total": 0})["total"], s["mem"] or {"percent": 0, "used": 0, "total": 0, "swap_percent": 0}
        y = 0
        x = self.put(y, 0, " monitore ", self.st["accent"] | curses.A_REVERSE | curses.A_BOLD)
        info = " %s@%s  %s  up %s  load %s" % (ho["user"], ho["hostname"], ho["os"], duration(s.get("uptime", 0)), " ".join("%.2f" % l for l in s.get("load", [])))
        self.put(y, x, info[:max(0, w - x - 10)])
        self.put(y, max(0, w - 9), "PAUSED" if self.paused else clock(time.time()), "warn" if self.paused else "dim")
        y += 1
        net = s.get("net_rates", {})
        rx, tx = (sum(r[k] for n, r in net.items() if n != "lo") for k in ("rx", "tx"))
        bw = max(6, min(30, (w - 50) // 2))
        x = self.put(y, 1, "CPU ", "dim")
        x = self.put(y, x, v.bar(cpu, bw) + " %3.0f%%" % cpu, v.level(cpu))
        x = self.put(y, x + 2, "RAM ", "dim")
        x = self.put(y, x, v.bar(mem["percent"], bw) + " %3.0f%%" % mem["percent"], v.level(mem["percent"]))
        if w > 90:
            self.put(y, x + 2, "net ↓%s ↑%s" % (human(rx, "/s"), human(tx, "/s")), "dim")
        y += 1
        new = [a for a in self.e.alerts.list() if not a["acked"] and (a["active"] or not a["condition"])]
        loud = [a for a in new if a["watched"] or a["severity"] != "info"]
        if loud:
            a = loud[0]
            t = " %s%s - %s" % ("★ " if a["watched"] else v.ICON[a["severity"]], a["title"], a["detail"])
            more = "  +%d more [6] " % (len(loud) - 1) if len(loud) > 1 else "  [6] "
            self.put(y, 0, t[:max(0, w - len(more))].ljust(max(0, w - len(more))) + more, self.banner[a["severity"]])
            y += 1
        x = 0
        names = [" %d %s " % ((i + 1) % 10, t) for i, t in enumerate(TABS)]
        if sum(map(len, names)) > w:                 # narrow: only the current tab keeps its name
            names = [n if i == self.tab else " %d " % ((i + 1) % 10) for i, n in enumerate(names)]
        for i, n in enumerate(names):
            x = self.put(y, x, n, self.st["accent"] | (curses.A_REVERSE | curses.A_BOLD if i == self.tab else 0))
        return y + 1

    def build(self, w):
        """Rows of the current tab as (cells, key); self.cols is set for real tables."""
        e, self.cols, f = self.e, None, self.filter.lower()
        name = TABS[self.tab]
        if name == "Processes":
            self.cols = v.PROC_COLS
            return v.proc_rows(e, self.sort, self.mine, f)
        if name == "Overview":
            rows = self.overview(w)
        elif name == "Alerts":
            rows = v.alert_rows(e) or [[("no alert so far", "good")]]
        elif name == "Network":
            self.cols = v.NET_COLS
            rows = v.net_rows(e)
        else:
            rows = {"Disks": lambda: v.fs_rows(e, 12), "Watch": lambda: v.watch_rows(e), "Software": lambda: v.software_rows(e),
                    "Access": lambda: v.access_rows(e), "Activity": lambda: v.log_rows(e), "Doctor": lambda: v.caps_rows(e)}[name]()
        rows = [r if isinstance(r, tuple) else (r, None) for r in (rows if self.cols or name == "Overview" else v.align(rows))]
        if f:
            rows = [r for r in rows if f in " ".join(c if isinstance(c, str) else c[0] for c in r[0]).lower()]
        return rows

    def overview(self, w):
        e, s = self.e, self.e.state
        hist, mem, rows = list(e.history), s["mem"] or {}, []
        g = max(10, min(w - 34, 120))
        row = lambda n, key, text, top=None: [("%-6s" % n, "dim"), (sparkline([x[key] for x in hist], g, top), "accent"), text]
        rows.append(row("CPU", "cpu", "%.0f%%" % (s["cpu"] or {"total": 0})["total"], 100))
        rows.append(row("RAM", "mem", "%s / %s" % (human(mem.get("used")), human(mem.get("total"))), 100))
        last = hist[-1] if hist else {"rx": 0, "tx": 0, "read": 0, "write": 0}
        rows.append(row("net ↓", "rx", human(last["rx"], "/s")))
        rows.append(row("net ↑", "tx", human(last["tx"], "/s")))
        rows.append(row("disk W", "write", human(last["write"], "/s")))
        cores = (s["cpu"] or {"cores": []})["cores"]
        per = max(1, (w - 2) // 17)
        for i in range(0, min(len(cores), per * 6), per):
            rows.append([x for j, p in enumerate(cores[i:i + per], i) for x in ((("%2d" % j), "dim"), (v.bar(p, 7) + "%3.0f%%" % p, v.level(p)))])
        facts = [("swap %.0f%%" % mem.get("swap_percent", 0), ""), "%d processes" % len(s["procs"]), "%d sockets, %d listening" % (len(s["sockets"]), sum(x["state"] == "LISTEN" for x in s["sockets"])),
                 "login sessions: %d" % len(s.get("users") or [])]
        if s.get("psi"):
            facts.append(("waiting: cpu %(cpu).0f%% mem %(memory).0f%% io %(io).0f%%" % s["psi"], "dim"))
        if s.get("temps"):
            facts.append("%.0f°C" % max(t["c"] for t in s["temps"]))
        facts.append(("monitor uses %.1f%% cpu" % s.get("self_cpu", 0), "dim"))
        rows += [facts, v.head("Alerts")]
        rows += v.align(v.alert_rows(e, 8)) or [[("all quiet", "good")]]
        rows.append(v.head("Busiest processes"))
        for cells, key in v.proc_rows(e)[:8]:
            rows.append(([cells[0], cells[1], ("%5s%%" % cells[3][0], cells[3][1]), ("%5s%%" % cells[4][0], cells[4][1]), cells[9]], key))
        rows.append(v.head("Disks to look at"))
        rows += v.align([r for r in v.fs_rows(e, 12)[:-1] if r[6][0]][:6]) or [[("only standard filesystems", "good")]]
        if self.url:
            rows += [v.head("Web page (private link, do not share)"), [(self.url, "accent")]]
        return rows

    def draw_row(self, y, cells, w, selected):
        x, extra = 0, curses.A_REVERSE if selected else 0
        if self.cols:
            cols = [(c, cell) for c, cell in zip(self.cols, cells)]
            keep = self.visible(w)
            for (title, width, _, align), cell in cols:
                if title not in keep:
                    continue
                t, st = (cell, "") if isinstance(cell, str) else cell
                width = width or max(0, w - x)
                t = t[:width - 1] if align == "<" else t[:width]
                self.put(y, x, t.ljust(width) if align == "<" else t.rjust(width - 1) + " ", st, extra)
                x += width
            return
        for cell in cells:
            t, st = (cell, "") if isinstance(cell, str) else cell
            if t:
                x = self.put(y, x, t, st, extra) + 2
        if selected:
            self.put(y, x - 2 if x else 0, " " * max(0, w - x + 2), "", extra)

    def visible(self, w):
        cols = list(self.cols)
        while len(cols) > 3 and sum(c[1] or 24 for c in cols) > w:
            cols.remove(max(cols, key=lambda c: c[2]))
        return {c[0] for c in cols}

    def draw(self):
        self.scr.erase()
        h, w = self.scr.getmaxyx()
        if h < 8 or w < 30:
            self.put(0, 0, "window too small")
            self.scr.refresh()
            return
        y = self.header(w)
        if not self.paused or not self.rows or self.keyed != (self.tab, self.sort, self.mine, self.filter, w):
            old = self.rows[self.pos][1] if self.keyed and self.pos < len(self.rows) and self.keyed[0] == self.tab else None
            self.rows, self.keyed = self.build(w), (self.tab, self.sort, self.mine, self.filter, w)
            if old and old[0] in ("alert", "sock") and self.pos:   # keep the cursor on the same item while lists move
                ident = (lambda k: k[1]["id"]) if old[0] == "alert" else (lambda k: (k[1]["laddr"], k[1]["lport"], k[1]["raddr"], k[1]["rport"], k[1]["proto"]))
                self.pos = next((i for i, r in enumerate(self.rows) if r[1] and r[1][0] == old[0] and ident(r[1]) == ident(old)), self.pos)
        if self.cols:
            x, keep = 0, self.visible(w)
            for title, width, _, align in self.cols:
                if title in keep:
                    width = width or max(0, w - x)
                    self.put(y, x, title.ljust(width) if align == "<" else title.rjust(width - 1) + " ", "head", curses.A_UNDERLINE)
                    x += width
            y += 1
        space = h - y - 1
        self.pos = max(0, min(self.pos, len(self.rows) - 1))
        self.top = max(0, min(self.top, self.pos, max(0, len(self.rows) - space)))
        if self.pos >= self.top + space:
            self.top = self.pos - space + 1
        for i, (cells, _) in enumerate(self.rows[self.top:self.top + space]):
            self.draw_row(y + i, cells, w, self.top + i == self.pos)
        if self.msg and time.time() < self.msg_until:
            self.put(h - 1, 0, (" " + self.msg).ljust(w), self.st["accent"] | curses.A_REVERSE)
        else:
            hint = {"Processes": "s sort:%s  u mine:%s  w watch  K stop  Enter details" % (self.sort, "yes" if self.mine else "no"), "Alerts": "a seen  A all seen  m mute  Enter details",
                    "Watch": "f add file  p add process  d remove"}.get(TABS[self.tab], "Enter details")
            self.put(h - 1, 0, " %d/%d  %s  / filter%s  S snapshot  t theme  ? help  q quit" % (self.pos + 1 if self.rows else 0, len(self.rows), hint, ":" + self.filter if self.filter else ""), "dim")
        if self.popup:
            self.draw_popup(h, w)
        if self.bell:
            self.bell = False
            if self.e.cfg["notify"]:
                curses.beep()
        self.scr.refresh()

    def draw_popup(self, h, w):
        title, text = self.popup
        pw = min(w - 2, 110)
        lines = [l for t in text.splitlines() for l in (textwrap.wrap(t, pw - 4, subsequent_indent="    ", drop_whitespace=False, break_long_words=True) or [""])]
        ph = min(h - 2, len(lines) + 2)
        self.ptop = max(0, min(self.ptop, len(lines) - ph + 2))
        y0, x0 = (h - ph) // 2, (w - pw) // 2
        self.put(y0, x0, ("┌─ %s " % title)[:pw - 1].ljust(pw - 1, "─") + "┐", "head")
        for i in range(ph - 2):
            self.put(y0 + 1 + i, x0, "│ " + lines[self.ptop + i].ljust(pw - 4)[:pw - 4] + " │")
        foot = " Esc close%s " % ("  ↑↓ scroll" if len(lines) > ph - 2 else "")
        self.put(y0 + ph - 1, x0, "└" + foot.rjust(pw - 2, "─") + "┘", "head")

    def ask(self, label):
        """One-line text input; returns None when cancelled."""
        text = ""
        while True:
            h, w = self.scr.getmaxyx()
            self.put(h - 1, 0, (" %s: %s_" % (label, text))[-w:].ljust(w), self.st["accent"] | curses.A_REVERSE)
            self.scr.refresh()
            try:
                k = self.scr.get_wch()
            except curses.error:
                continue
            if k in ("\n", "\r", curses.KEY_ENTER):
                return text.strip()
            if k == "\x1b":
                return None
            if k in ("\x7f", "\b", curses.KEY_BACKSPACE):
                text = text[:-1]
            elif isinstance(k, str) and k.isprintable():
                text += k

    # --- actions ---
    def details(self, key):
        if not key:
            return
        kind, x = key
        if kind == "sock":
            if not x["pid"]:
                self.say("Owned by %s: the exact process is hidden without root" % x["user"])
                return
            kind, x = "proc", {"pid": x["pid"]}
        if kind == "alert":
            self.popup = (x["severity"].upper(), "%s\n\n%s\n\nfirst seen  %s\nlast seen   %s\ntimes       %d\ncategory    %s%s\nkey         %s" % (
                x["title"], x["detail"], clock(x["first"], True), clock(x["last"], True), x["count"], x["category"], "  (watched by you)" if x["watched"] else "", x["key"]))
        elif kind == "proc":
            try:
                d = collect.process_detail(x["pid"], self.e.state["procs"], self.e.state["sockets"])
            except collect.Unavailable as err:
                self.say(str(err))
                return
            p = d["process"]
            L = ["command   " + (p["cmd"] or p["name"]), "program   " + (p["exe"] or "hidden"), "user      %s (%d)" % (p["user"], p["uid"]),
                 "started   " + clock(p["started"], True), "folder    " + d.get("cwd", "hidden"), "memory    %s   threads %d   nice %d" % (human(p["rss"]), p["threads"], p["nice"]),
                 "parents   " + " > ".join("%s(%d)" % (a["name"], a["pid"]) for a in d["ancestry"])]
            if d.get("io"):
                L.append("disk      read %s, written %s" % (human(d["io"].get("read_bytes", 0)), human(d["io"].get("write_bytes", 0))))
            L += ["children  " + ", ".join("%s(%d)" % (c["name"], c["pid"]) for c in d["children"])] if d["children"] else []
            L += ["", "Network"] + ["  %s %s:%d -> %s:%d %s" % (s["proto"], s["laddr"], s["lport"], s["raddr"], s["rport"], s["state"]) for s in d["sockets"]] if d["sockets"] else []
            L += ["", "Open files"] + ["  %3d %s" % (f["fd"], f["target"]) for f in d["files"]] if d.get("files") else []
            L += ["", "Not available"] + ["  %s: %s" % i for i in d["denied"].items()] if d["denied"] else []
            self.popup = ("process %d" % p["pid"], "\n".join(L))
        self.ptop = 0

    def kill(self, p):
        if p["uid"] != os.getuid():
            self.say("%s belongs to %s: you may only stop your own processes" % (p["name"], p["user"]))
            return
        ans = self.ask("Stop %s (pid %d)? type y, or 9 to force" % (p["name"], p["pid"]))
        if ans not in ("y", "9"):
            return
        try:
            with open("/proc/%d/stat" % p["pid"]) as f:            # the pid may have been reused while we asked
                if collect.parse_stat(f.read())["start"] != p["start"]:
                    self.say("That process already ended")
                    return
            os.kill(p["pid"], signal.SIGKILL if ans == "9" else signal.SIGTERM)
            self.say("Signal sent to %s" % p["name"])
        except OSError as err:
            self.say("Could not stop it: " + explain(err))

    def watch(self, kind, value, add=True):
        if value:
            try:
                value = self.e.watch(kind, value, add)
                self.say(("Now watching " if add else "Stopped watching ") + value)
            except (ValueError, OSError) as err:
                self.say(str(err))

    def key(self, k):
        h = self.scr.getmaxyx()[0]
        if self.popup:
            if k in (curses.KEY_DOWN, "j", curses.KEY_NPAGE, " "):
                self.ptop += 1 if k in (curses.KEY_DOWN, "j") else h - 6
            elif k in (curses.KEY_UP, "k", curses.KEY_PPAGE):
                self.ptop = max(0, self.ptop - (h - 6 if k == curses.KEY_PPAGE else 1))
            elif k != curses.KEY_RESIZE:
                self.popup = None
            return True
        sel = self.rows[self.pos][1] if self.pos < len(self.rows) else None
        kind, item = sel or (None, None)
        move = {curses.KEY_UP: -1, "k": -1, curses.KEY_DOWN: 1, "j": 1, curses.KEY_PPAGE: -(h - 7), curses.KEY_NPAGE: h - 7,
                curses.KEY_HOME: -10 ** 6, "g": -10 ** 6, curses.KEY_END: 10 ** 6, "G": 10 ** 6}
        if k in ("q", "Q"):
            return False
        if k in move:
            self.pos = max(0, min(len(self.rows) - 1, self.pos + move[k]))
        elif isinstance(k, str) and k.isdigit():
            self.go((int(k) - 1) % 10)
        elif k in ("\t", curses.KEY_RIGHT):
            self.go((self.tab + 1) % len(TABS))
        elif k in (curses.KEY_BTAB, curses.KEY_LEFT):
            self.go((self.tab - 1) % len(TABS))
        elif k in ("\n", "\r", curses.KEY_ENTER):
            self.details(sel)
        elif k == "/":
            self.filter = self.ask("Filter") or ""
            self.pos = 0
        elif k == "\x1b":
            self.filter = ""
        elif k in ("?", "h", curses.KEY_F1):
            self.popup, self.ptop = ("help", HELP), 0
        elif k == " ":
            self.paused = not self.paused
        elif k == "s":
            self.sort = SORTS[(SORTS.index(self.sort) + 1) % len(SORTS)]
        elif k == "u":
            self.mine = not self.mine
        elif k == "K" and kind == "proc":
            self.kill(item)
        elif k == "w" and kind == "proc":
            self.watch("proc", item["name"])
        elif k == "f":
            self.watch("file", self.ask("File or folder to watch"))
        elif k == "p":
            self.watch("proc", self.ask("Process name, part of its command, or pid:123"))
        elif k == "d" and kind in ("watchproc", "watchfile"):
            self.watch(kind[5:], item, add=False)
        elif k == "a" and kind == "alert":
            self.e.alerts.ack(item["id"])
        elif k == "A":
            self.e.alerts.ack("all")
        elif k == "m" and kind == "alert":
            self.e.mute(item["key"])
            self.say("Muted. Undo with: monitor.py mute --remove '%s'" % item["key"])
        elif k == "S":
            try:
                self.say("Saved " + os.path.join(self.e.cfg.snap_dir, self.e.snapshot()))
            except OSError as err:
                self.say("Snapshot failed: " + explain(err))
        elif k == "t":
            names = list(THEMES)
            self.theme(names[(names.index(self.tname) + 1) % len(names)])
            self.e.cfg.update(theme=self.tname)
            self.say("Theme: " + self.tname)
        elif k in ("+", "-"):
            n = min(60, max(0.5, self.e.cfg["interval"] * (0.5 if k == "+" else 2)))
            self.e.cfg.update(interval=n)
            self.say("Sampling every %gs" % n)
        return True

    def go(self, tab):
        self.tab, self.pos, self.top, self.filter = tab, 0, 0, ""

    def loop(self):
        last = 0
        while True:
            try:
                k = self.scr.get_wch()
            except curses.error:
                k = None
            except KeyboardInterrupt:
                return
            if k is not None:
                try:
                    if not self.key(k):
                        return
                except OSError as err:
                    self.say(explain(err))
            stamp = self.e.state.get("time", 0)
            if k is not None or stamp != last or time.time() < self.msg_until + 1 or self.bell or self.tab in (4, 5):
                self.draw()
                last = stamp


def main(engine, url=""):
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")
    curses.wrapper(lambda scr: UI(scr, engine, url).loop())
