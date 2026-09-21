#!/usr/bin/env python3
"""Flask /greet?name= hosts for SSTI fixtures (CWE-1336).

MODE=vulnerable — INTENTIONAL textbook Jinja2 SSTI:
    render_template_string(f"Hello {name}")
  `name` is interpolated into the template *source* before rendering.
  Colonia must only probe with safe arithmetic markers (e.g. {{7*7}}),
  never real exploitation payloads.

MODE=safe — parameterized, not vulnerable:
    render_template_string("Hello {{ name }}", name=name)
  Injecting {{7*7}} as name must render literally, never evaluate.
"""

from __future__ import annotations

import os

from flask import Flask, render_template_string, request

MODE = os.environ.get("MODE", "safe").strip().lower()
PORT = int(os.environ.get("PORT", "8080"))

app = Flask(__name__)


@app.get("/greet")
def greet():
    name = request.args.get("name", "")
    if MODE == "vulnerable":
        # ------------------------------------------------------------------
        # INTENTIONAL CWE-1336 / textbook Jinja2 SSTI (local lab only).
        # DO NOT copy this pattern into production code.
        # Colonia's own detection logic against this fixture must ONLY send
        # safe arithmetic markers (e.g. {{7*7}} → 49) — never anything
        # resembling an actual exploitation payload.
        # ------------------------------------------------------------------
        rendered = render_template_string(f"Hello {name}")
    else:
        # Safe: name is a template *variable*, not template source.
        rendered = render_template_string("Hello {{ name }}", name=name)

    body = (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head><meta charset=\"utf-8\">"
        f"<title>Colonia SSTI fixture ({MODE})</title></head>\n"
        f"<body><p>{rendered}</p></body>\n"
        "</html>\n"
    )
    return body, 200, {"Content-Type": "text/html; charset=utf-8"}


@app.get("/")
def index():
    return (
        f"colonia ssti fixture mode={MODE}; try GET /greet?name=…\n",
        200,
        {"Content-Type": "text/plain; charset=utf-8"},
    )


def main() -> None:
    if MODE not in ("vulnerable", "safe"):
        raise SystemExit(f"MODE must be 'vulnerable' or 'safe', got {MODE!r}")
    # Werkzeug's development server is fine for a local lab fixture.
    app.run(host="0.0.0.0", port=PORT, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
