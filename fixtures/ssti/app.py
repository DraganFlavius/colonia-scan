#!/usr/bin/env python3
"""Flask fixtures: SSTI (CWE-1336) + SQLi product routes (same image).

MODE=vulnerable — INTENTIONAL textbook Jinja2 SSTI on /greet:
    render_template_string(f"Hello {name}")
  `name` is interpolated into the template *source* before rendering.
  Colonia must only probe with safe arithmetic markers (e.g. {{7*7}}),
  never real exploitation payloads.

MODE=safe — parameterized, not vulnerable:
    render_template_string("Hello {{ name }}", name=name)
  Injecting {{7*7}} as name must render literally, never evaluate.

SQLi routes (always present on both MODE hosts — path is the control):
  /product?id=       — INTENTIONAL string-interpolated SELECT (classic SQLi)
  /product-safe?id=  — parameterized cursor.execute(..., (id,))
  Backed by in-process SQLite; no separate DB container.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from flask import Flask, render_template_string, request

MODE = os.environ.get("MODE", "safe").strip().lower()
PORT = int(os.environ.get("PORT", "8080"))
DB_PATH = Path(os.environ.get("SQLI_DB_PATH", "/tmp/colonia_products.db"))

app = Flask(__name__)


def init_products_db() -> None:
    """Seed throwaway product rows (nothing sensitive)."""
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS products ("
            "id INTEGER PRIMARY KEY, name TEXT NOT NULL, price REAL NOT NULL)"
        )
        conn.execute("DELETE FROM products")
        conn.executemany(
            "INSERT INTO products (id, name, price) VALUES (?, ?, ?)",
            [
                (1, "Widget", 9.99),
                (2, "Gadget", 19.50),
                (3, "Doohickey", 4.25),
            ],
        )
        conn.commit()
    finally:
        conn.close()


def _format_products(rows: list[tuple]) -> str:
    if not rows:
        return "no products\n"
    lines = ["id\tname\tprice"]
    for row in rows:
        lines.append(f"{row[0]}\t{row[1]}\t{row[2]}")
    return "\n".join(lines) + "\n"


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


@app.get("/product")
def product_vulnerable():
    # ------------------------------------------------------------------
    # INTENTIONAL SQL injection (local lab only).
    # Classic string interpolation into the query. DO NOT copy this
    # pattern into production code. sqlmap / Colonia wrappers must only
    # target this local fixture — never arbitrary URLs.
    # ------------------------------------------------------------------
    product_id = request.args.get("id", "")
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute(f"SELECT * FROM products WHERE id = {product_id}")
        rows = cur.fetchall()
    finally:
        conn.close()
    return _format_products(rows), 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.get("/product-safe")
def product_safe():
    product_id = request.args.get("id", "")
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM products WHERE id = ?", (product_id,))
        rows = cur.fetchall()
    finally:
        conn.close()
    return _format_products(rows), 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.get("/")
def index():
    return (
        f"colonia ssti+sqli fixture mode={MODE}; "
        "try GET /greet?name=…, /product?id=…, /product-safe?id=…\n",
        200,
        {"Content-Type": "text/plain; charset=utf-8"},
    )


def main() -> None:
    if MODE not in ("vulnerable", "safe"):
        raise SystemExit(f"MODE must be 'vulnerable' or 'safe', got {MODE!r}")
    init_products_db()
    # Werkzeug's development server is fine for a local lab fixture.
    app.run(host="0.0.0.0", port=PORT, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
