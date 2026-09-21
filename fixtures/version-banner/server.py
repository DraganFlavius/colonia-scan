#!/usr/bin/env python3
"""Minimal HTTP server that advertises a fixed Server: banner.

Does not run Apache (or any other real httpd). The banner is only a
response-header string for fingerprint / CVE-matching tests.
"""

from __future__ import annotations

import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BANNER = os.environ.get("SERVER_BANNER", "Apache/2.4.68 (Unix)").strip()
PORT = int(os.environ.get("PORT", "8080"))

BODY = (
    "<!DOCTYPE html>\n"
    "<html lang=\"en\">\n"
    "<head><meta charset=\"utf-8\">"
    "<title>Colonia version-banner fixture</title></head>\n"
    "<body><p>Trivial page. Vulnerability signal is the Server header only — "
    "this process is not real Apache httpd.</p></body>\n"
    "</html>\n"
).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # BaseHTTPRequestHandler appends sys_version unless we override.
    server_version = BANNER
    sys_version = ""

    def version_string(self) -> str:
        # Exact banner bytes Colonia should fingerprint — no Python suffix.
        return BANNER

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_headers(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("Connection", "close")
        self.end_headers()

    def do_HEAD(self) -> None:
        # So curl -sSI / verify.sh headers() work (BaseHTTPRequestHandler
        # otherwise answers HEAD with 501 when only do_GET is defined).
        self._send_headers()

    def do_GET(self) -> None:
        self._send_headers()
        self.wfile.write(BODY)


def main() -> None:
    if not BANNER:
        raise SystemExit("SERVER_BANNER must be non-empty")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"colonia version-banner Server={BANNER!r} on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
