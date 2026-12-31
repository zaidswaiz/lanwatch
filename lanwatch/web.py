"""The dashboard, served on localhost."""
import json
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .engine import Store

PAGE = (Path(__file__).parent / "dashboard.html").read_bytes()
LOCAL = {"127.0.0.1", "localhost", "[::1]"}
POLICY = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; "
          "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def serve(cfg, database, names=None):
    # The dashboard has no login. If someone opens it to the network, it becomes
    # read-only, so nobody can hide an alert by marking it reviewed.
    local_only = cfg["host"] in ("127.0.0.1", "localhost", "::1")

    class Handler(BaseHTTPRequestHandler):
        def allowed(self):
            name = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            if local_only and name not in LOCAL:        # blocks DNS rebinding
                self.reply(403, b"forbidden", "text/plain")
                return False
            return True

        def do_GET(self):
            if not self.allowed():
                return
            if self.path == "/":
                return self.reply(200, PAGE, "text/html; charset=utf-8")
            if self.path == "/api":
                with closing_store() as store:
                    body = {"status": store.get("status"), "alerts": store.alerts(), "traffic": store.traffic(),
                            "names": names or {}, "can_review": local_only}
                return self.reply(200, json.dumps(body).encode(), "application/json")
            self.reply(404, b"not found", "text/plain")

        def do_POST(self):
            if not self.allowed():
                return
            # Other websites cannot send this header without permission, which is never given.
            if not local_only or self.headers.get("X-Lanwatch") != "1":
                return self.reply(403, b"forbidden", "text/plain")
            try:
                size = int(self.headers.get("Content-Length") or 0)
                if self.path != "/api/review" or not 0 < size < 1000:
                    raise ValueError
                body = json.loads(self.rfile.read(size))
                alert_id, reviewed = body["id"], body["reviewed"]
                if type(alert_id) is not int or type(reviewed) is not bool:
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                return self.reply(400, b"bad request", "text/plain")
            with closing_store() as store:
                found = store.review(alert_id, reviewed)
            self.reply(200 if found else 404, b"{}", "application/json")

        def reply(self, code, body, kind):
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", POLICY)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    class closing_store(closing):
        def __init__(self):
            self.store = Store(database)
            super().__init__(self.store.db)

        def __enter__(self):
            return self.store

    server = ThreadingHTTPServer((cfg["host"], cfg["port"]), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
