#!/usr/bin/env python3
"""Minimal /search?q= hosts for XSS reflection fixtures.

MODE=good HTML-escapes q before embedding it.
MODE=bad  echoes q raw into the HTML body (intentional local sink).
"""

from __future__ import annotations

import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MODE = os.environ.get("MODE", "good").strip().lower()
PORT = int(os.environ.get("PORT", "8080"))

PAGE_SHELL = """\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Colonia XSS fixture ({mode})</title>
</head>
<body>
  <h1>Search</h1>
  <p>Results for: {query}</p>
  <p>Trivial page shell shared by xss-good-host and xss-bad-host.</p>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:  # quieter fixture logs
        return

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/search":
            self.send_error(404, "not found")
            return

        q_values = parse_qs(parsed.query).get("q", [""])
        raw_q = q_values[0] if q_values else ""
        if MODE == "bad":
            # INTENTIONAL: unescaped reflection into HTML body.
            rendered_q = raw_q
        else:
            rendered_q = html.escape(raw_q, quote=True)

        body = PAGE_SHELL.format(mode=MODE, query=rendered_q).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    if MODE not in ("good", "bad"):
        raise SystemExit(f"MODE must be 'good' or 'bad', got {MODE!r}")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"colonia xss fixture mode={MODE} on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
