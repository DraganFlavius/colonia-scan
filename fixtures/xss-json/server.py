#!/usr/bin/env python3
"""xss-json-context-host — deliberately AMBIGUOUS XSS-adjacent fixture.

Serves GET /api/search?q= as application/json with the raw query value
embedded as a JSON string field. JSON does not require escaping ``<`` or
``>``, so an XSS-shaped marker survives as raw bytes inside a valid JSON
document — but whether that is exploitable depends entirely on how some
*different*, unobservable client-side consumer might interpret the string.
Undecidable from the server response alone; Val B triage target.
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("PORT", "8080"))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/search":
            self.send_error(404, "not found")
            return

        q_values = parse_qs(parsed.query).get("q", [""])
        raw_q = q_values[0] if q_values else ""

        # json.dumps escapes " \ and controls for valid JSON, but leaves
        # < and > untouched — the ambiguous reflection Val B cares about.
        payload = {"query": raw_q, "results": []}
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ": ")).encode(
            "utf-8"
        )

        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"colonia xss-json-context fixture on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
