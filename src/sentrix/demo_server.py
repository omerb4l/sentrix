"""A deliberately vulnerable web server for safe local practice.
Binds to 127.0.0.1 only. Never expose it to a network."""

from __future__ import annotations

import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

INDEX = """<!doctype html>
<html><head><title>Acme Intranet</title></head>
<body>
<h1>Acme Intranet</h1>
<p><a href="/search?q=hello">Search</a> · <a href="/search?q=news">News</a> · <a href="/item?id=1">Item 1</a> · <a href="/admin">Admin</a></p>
</body></html>
"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.29"
    sys_version = ""

    def log_message(self, format, *args):  # noqa: A002 - silence default stderr logging
        pass

    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "PHP/7.1.33")
        self.send_header("Set-Cookie", "session=4f2a9c; Path=/")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == "/":
            self._send(200, INDEX)
        elif url.path == "/.env":
            self._send(200, "APP_ENV=production\nDB_PASSWORD=demo-not-a-real-secret\n", "text/plain")
        elif url.path == "/admin":
            self._send(200, "<h1>Admin panel</h1><form><input name=user><input name=pass type=password></form>")
        elif url.path == "/search":
            q = query.get("q", [""])[0]
            self._send(200, f"<h1>Results for {q}</h1><p>No results.</p>")  # unescaped on purpose
        elif url.path == "/item":
            item = query.get("id", [""])[0]
            if "'" in item:
                self._send(
                    500,
                    "<b>Fatal error</b>: You have an error in your SQL syntax; check the manual that "
                    f"corresponds to your MySQL server version near '{html.escape(item)}'",
                )
            else:
                self._send(200, f"<h1>Item {html.escape(item)}</h1>")
        else:
            self._send(404, "<h1>Not found</h1>")


def run_demo_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), _Handler)
    server.daemon_threads = True
    return server


def start_demo_server_thread(port: int = 8000) -> ThreadingHTTPServer:
    server = run_demo_server("127.0.0.1", port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
