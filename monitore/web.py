"""Local web interface.

School machines are shared: other accounts on the same computer can also reach 127.0.0.1.
So the page alone is public, and every piece of data needs a random per-run key. The key
travels in the URL fragment (never sent in requests, logs or referrers) and then in a header.
"""
import gzip
import hmac
import ipaddress
import json
import os
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__, collect, scan, snapshot
from .util import Unavailable, explain

PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
SLOW = ("host", "mounts", "interfaces", "users", "usb", "modules", "arp", "routes", "dns", "temps", "logs", "auth", "services", "kernel", "access", "software", "suid", "unix")


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version, timeout = "monitore", "", "HTTP/1.1", 30

    def log_message(self, *a):
        pass

    def reply(self, code, body, ctype="application/json", extra=()):
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8", "replace")
        zipped = len(data) > 2048 and "gzip" in self.headers.get("Accept-Encoding", "") and ctype != "application/gzip"
        if zipped:
            data = gzip.compress(data, 1)
        self.send_response(code)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                     ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy",
                      "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")) + tuple(extra):
            self.send_header(k, v)
        if zipped:
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def host_ok(self):
        """Refuse foreign names, so a web site cannot point its own domain at us (DNS rebinding)."""
        h = (urlsplit("//" + self.headers.get("Host", "")).hostname or "").lower()
        if h in ("localhost", "127.0.0.1", "::1"):
            return True
        if self.server.local_only:
            return False
        try:
            ipaddress.ip_address(h)
            return True
        except ValueError:
            return h in (socket.gethostname().lower(), socket.getfqdn().lower())

    def handle_any(self):
        u = urlsplit(self.path)
        body = b""
        if self.command == "POST":
            n = self.headers.get("Content-Length", "0")
            if not n.isdigit() or int(n) > 65536:
                self.close_connection = True
                return self.reply(413, {"error": "request too large"})
            body = self.rfile.read(int(n))
        if not self.host_ok():
            return self.reply(403, {"error": "unknown host name"})
        if u.path == "/" and self.command in ("GET", "HEAD"):
            with open(PAGE, "rb") as f:
                return self.reply(200, f.read(), "text/html; charset=utf-8")
        if not u.path.startswith("/api/"):
            return self.reply(404, {"error": "not found"})
        if not hmac.compare_digest(self.headers.get("X-Key", "").encode("utf-8", "replace"), self.server.key.encode()):
            return self.reply(401, {"error": "missing or wrong access key: open the exact link printed in the terminal"})
        try:
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if self.command == "GET":
                fn = getattr(self, "get_" + u.path[5:], None)
                arg = q
            else:
                fn = getattr(self, "post_" + u.path[5:], None)
                arg = json.loads(body or b"{}")
                if not isinstance(arg, dict):
                    raise ValueError("an object is expected")
            if not fn:
                return self.reply(404, {"error": "not found"})
            out = fn(arg)
            if out is not None:
                self.reply(200, out)
        except (Unavailable, OSError) as e:
            self.reply(409, {"error": explain(e)})
        except (ValueError, KeyError, TypeError) as e:
            self.reply(400, {"error": "bad request: %s" % e})

    def do_GET(self):
        try:
            self.handle_any()
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
    do_POST = do_HEAD = do_GET

    # --- API ---
    def get_state(self, q):
        e = self.server.engine
        rev, s = e.rev, e.state
        since = float(q.get("since", 0))
        out = {k: v for k, v in s.items() if k not in SLOW}
        out.update(rev=rev, version=__version__, alerts=e.alerts.list()[:300], history=[h for h in list(e.history) if h["t"] > since],
                   proclog=list(e.proclog)[-200:], interval=e.cfg["interval"], caps=e.sorted_caps(),
                   watch={"files": [dict(e.files.status.get(p, {"entries": 0, "error": "not checked yet", "exists": False}), path=p) for p in e.cfg["watch_files"]],
                          "procs": e.cfg["watch_procs"], "builtin": [x for x in list(e.files.status.values()) if not x["watched"] and x["exists"]],
                          "muted": e.cfg["muted"]})
        if q.get("rev") != str(rev):
            out["slow"] = {k: s.get(k) for k in SLOW}
        return out

    def get_process(self, q):
        s = self.server.engine.state
        return collect.process_detail(int(q["pid"]), s["procs"], s["sockets"])

    def get_access(self, q):
        if "\0" in q["path"]:
            raise ValueError("invalid path")
        return scan.explain_access(q["path"])

    def get_snapshots(self, q):
        return {"dir": self.server.engine.cfg.snap_dir, "items": snapshot.listing(self.server.engine.cfg.snap_dir)}

    def get_download(self, q):
        with open(snapshot.path_of(self.server.engine.cfg.snap_dir, q["name"]), "rb") as f:
            self.reply(200, f.read(), "application/gzip")

    def get_diff(self, q):
        e = self.server.engine
        load = lambda n: e.dump() if n == "now" else snapshot.load(e.cfg.snap_dir, n if snapshot.NAME.match(n) else "last")
        return snapshot.diff(load(q["a"]), load(q["b"]))

    def post_snapshot(self, b):
        return {"name": self.server.engine.snapshot(str(b.get("label") or "manual"))}

    def post_ack(self, b):
        self.server.engine.alerts.ack(b["id"])
        return {"ok": True}

    def post_mute(self, b):
        e = self.server.engine
        if b.get("remove"):
            e.cfg.remove("muted", str(b["key"]))
        else:
            e.mute(str(b["key"])[:500])
        return {"ok": True}

    def post_watch(self, b):
        return {"value": self.server.engine.watch(str(b["kind"]), str(b["value"]), not b.get("remove"))}

    def post_settings(self, b):
        self.server.engine.cfg.update(interval=min(60.0, max(0.5, float(b["interval"]))))
        return {"ok": True}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):                       # the base class does a slow reverse DNS lookup here
        socket.socket.setsockopt(self.socket, socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client):
        pass


def serve(engine, host="127.0.0.1", port=8765):
    """Start in the background. Returns (server, private url). Tries the next ports if taken."""
    err = None
    cls = type("Server6", (Server,), {"address_family": socket.AF_INET6}) if ":" in host else Server
    for p in [port] + ([] if port == 0 else list(range(port + 1, port + 20)) + [0]):
        try:
            srv = cls((host, p), Handler)
            break
        except OSError as e:
            err = e
    else:
        raise Unavailable("cannot open a web port on %s: %s" % (host, explain(err)))
    srv.engine, srv.key = engine, secrets.token_urlsafe(24)
    srv.local_only = host in ("127.0.0.1", "localhost", "::1")
    threading.Thread(target=srv.serve_forever, daemon=True, name="web").start()
    shown = "127.0.0.1" if host == "0.0.0.0" else "[%s]" % ("::1" if host == "::" else host) if ":" in host else host
    return srv, "http://%s:%d/#key=%s" % (shown, srv.server_port, srv.key)


def wait(engine):
    while not engine.stop.is_set():
        time.sleep(0.5)
