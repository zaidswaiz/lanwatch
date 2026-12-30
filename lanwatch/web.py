"""A read-only dashboard on localhost."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .engine import Store

PAGE = (Path(__file__).parent / "dashboard.html").read_bytes()
LOCAL = {"127.0.0.1", "localhost", "[::1]"}


def serve(cfg, database):
    local_only = cfg["host"] in ("127.0.0.1", "localhost", "::1")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            name = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            if local_only and name not in LOCAL:        # blocks DNS rebinding
                return self.reply(403, b"forbidden", "text/plain")
            if self.path == "/":
                return self.reply(200, PAGE, "text/html; charset=utf-8")
            if self.path == "/api":
                store = Store(database)
                try:
                    body = {"status": store.get("status"), "alerts": store.alerts()}
                finally:
                    store.db.close()
                return self.reply(200, json.dumps(body).encode(), "application/json")
            self.reply(404, b"not found", "text/plain")

        def reply(self, code, body, kind):
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer((cfg["host"], cfg["port"]), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
