# Colonia local fixtures (Milestone 1, 2, and 3)

This fixture is the canonical test target for Milestone 1. Do not point the pipeline at any domain you do not own or have explicit written authorization to test.

That warning still applies to every Milestone 2 and Milestone 3 service below. These containers exist so Colonia can be tested against deterministic, local targets. They must never be used as internet scan targets or deployed outside a local/CI lab network.

## What this provides

| Service | Container | Port | Hostname (see `hosts.txt`) | Mechanism | What it simulates |
|---------|-----------|------|----------------------------|-----------|-------------------|
| `vulnerable-git-host` | nginx:alpine | **8081** | `git-exposed.colonia.test` | Exposed Git | Unprotected `.git` over HTTP (dotfiles + autoindex intentionally enabled) |
| `dangling-cname-host` | nginx:alpine | **8082** | `dangling.colonia.test` | Subdomain takeover | HTTP 404 whose body matches the real GitHub Pages “no site here” page byte-for-byte |
| `response-hygiene-good-host` | nginx:alpine | **8083** | `hygiene-good.colonia.test` | Response hygiene (control) | Same trivial page as the bad host, **with** CSP, HSTS, X-Content-Type-Options, X-Frame-Options: DENY, and a Set-Cookie with Secure / HttpOnly / SameSite=Strict |
| `response-hygiene-bad-host` | nginx:alpine | **8084** | `hygiene-bad.colonia.test` | Response hygiene, open redirect, CORS | Same trivial page **without** those headers; `/redirect?url=` unchecked 302; `/cors` reflects any `Origin` in `Access-Control-Allow-Origin` **and** sets `Access-Control-Allow-Credentials: true` (the dangerous pair, not `ACAO: *`) |
| `known-paths-host` | nginx:alpine | **8085** | `known-paths.colonia.test` | Known-path exposure | `/.env`, `/backup.sql.bak`, `/actuator/health`, `/phpmyadmin/`, `/swagger-ui.html`, `/api-docs`, `/listing/` autoindex |
| `tls-health-selfsigned-host` | nginx:alpine | **8543** (HTTPS) | `localhost` | TLS health | Self-signed, **long-lived** leaf over TLS 1.2/1.3 — live path for `check_tls_health` (self-signed detection only; expiry-window cases are unit-tested) |
| `unauth-redis-host` | redis:alpine | **6380** | `redis.colonia.test` | Unauthenticated Redis | `redis-server --protected-mode no` and no password. **Intentionally insecure, local-only.** Host port 6380 avoids clashing with a developer Redis on 6379. |
| `unauth-mongo-host` | mongo:7 | **27018** | `mongo.colonia.test` | Unauthenticated MongoDB | `mongod --bind_ip_all` with no `--auth` and no `MONGO_INITDB_ROOT_*`. **Intentionally insecure, local-only.** Host port 27018 avoids clashing with a developer mongod on 27017. |
| `xss-good-host` | python:3.12-alpine | **8086** | `xss-good.colonia.test` | XSS (control) | `/search?q=` HTML-escapes `q` before echoing it (`<` → `&lt;`, etc.) |
| `xss-bad-host` | python:3.12-alpine | **8087** | `xss-bad.colonia.test` | Reflected XSS | Same page shell; `q` echoed **unescaped** into the HTML body |
| `ssti-vulnerable-host` | Flask (see `ssti/`) | **8088** | `ssti-vulnerable.colonia.test` | SSTI (CWE-1336) + SQLi target | `/greet?name=` via `render_template_string(f"Hello {name}")` — intentional textbook Jinja2 SSTI. Also serves `/product?id=` (INTENTIONAL string-interpolated SQLite SELECT) and `/product-safe?id=` (parameterized control). **First fixture with real application logic.** Local-only. Colonia must only send safe arithmetic markers (e.g. `{{7*7}}`), never exploit payloads. |
| `ssti-safe-host` | Flask (see `ssti/`) | **8089** | `ssti-safe.colonia.test` | SSTI (control) | Same `/greet?name=` shape, parameterized: `render_template_string("Hello {{ name }}", name=name)`. `{{7*7}}` renders literally. Same `/product` + `/product-safe` routes as the twin (path is the SQLi control). |
| `version-banner-old-host` | python:3.12-alpine | **8090** | `version-banner-old.colonia.test` | Version banner | Trivial page; `Server: Apache/2.4.49 (Unix)` only (CVE-2021-41773 banner). **Does not run Apache.** |
| `version-banner-current-host` | python:3.12-alpine | **8091** | `version-banner-current.colonia.test` | Version banner (control) | Same pattern; `Server: Apache/2.4.68 (Unix)` (current, unaffected). **Does not run Apache.** |
| `xss-json-context-host` | python:3.12-alpine | **8092** | `xss-json-context.colonia.test` | XSS context (**ambiguous**, Val B) | `/api/search?q=` returns `application/json` with `q` embedded as a JSON string. `<`/`>` survive unescaped; exploitability is undecidable from the response alone. |
| `secret-ambiguous-host` | nginx:alpine | **8093** | `secret-ambiguous.colonia.test` | Secret exposure (**ambiguous**, Val B) | `/env-placeholder` (obvious placeholders) vs `/env-real-shaped` (one fake Stripe-shaped `API_KEY`). Triage targets, not confirmed secrets. |
| `sqlmap-api-host` | sqlmap **1.10** (pinned; see `sqlmap/`) | **8776** | _(API only)_ | sqlmap REST API | Official `sqlmapapi.py -s` with **basic auth**. Host port 8776 (internal 8775) so a developer sqlmapapi on 8775 does not collide. **Not** the vulnerability under test — scanner tool for later wrappers. Local-only; never leave unauthenticated. |

DNS hygiene (SPF/DMARC) has no Docker service. `colonia-recon`'s `DnsResolve` / `FakeDnsResolve` already supplies canned TXT records for those tests; live DNS infrastructure is out of scope here.

Every Milestone 1, 2, and 3 target binds via Docker port publishing on the developer machine / CI runner. They must never be used as internet scan targets or deployed outside a local/CI lab network.

## Quick start

```bash
# From repo root
docker compose -f fixtures/docker-compose.yml up -d

# Smoke checks (no hosts file required)
curl http://localhost:8081/.git/HEAD
curl http://localhost:8082/
curl -sSI http://localhost:8083/ | head
curl -sSI http://localhost:8084/
curl -sSI "http://localhost:8084/redirect?url=http://127.0.0.1:9/"
curl -sSI -H "Origin: https://attacker.colonia.test" http://localhost:8084/cors
curl http://localhost:8085/.env
curl http://localhost:8085/actuator/health
curl http://localhost:8085/phpmyadmin/ | head
curl http://localhost:8085/swagger-ui.html
curl http://localhost:8085/api-docs
curl http://localhost:8085/listing/
curl -vk https://localhost:8543/
# Milestone 3
curl --get --data-urlencode 'q=<script>alert(1)</script>' http://localhost:8086/search
curl --get --data-urlencode 'q=<script>alert(1)</script>' http://localhost:8087/search
curl --get --data-urlencode 'name={{7*7}}' http://localhost:8088/greet
curl --get --data-urlencode 'name={{7*7}}' http://localhost:8089/greet
curl "http://localhost:8088/product?id=1"
curl "http://localhost:8088/product-safe?id=1"
curl -sSI http://localhost:8090/ | grep -i ^Server
curl -sSI http://localhost:8091/ | grep -i ^Server
# Milestone 3 Val B — ambiguous triage targets
curl --get --data-urlencode 'q=<colonia-xss-probe-demo>' http://localhost:8092/api/search
curl http://localhost:8093/env-placeholder
curl http://localhost:8093/env-real-shaped
# sqlmapapi (requires fixtures/.env — see below)
# curl -u "$SQLMAP_API_USERNAME:$SQLMAP_API_PASSWORD" http://localhost:8776/task/new
```

Expected (Milestone 1):

- Port 8081: `ref: refs/heads/master` (or `main`, depending on the fixture repo’s default branch)
- Port 8082: HTTP 404 with the GitHub Pages missing-site HTML fingerprint

Expected (Milestone 2): see `bash fixtures/verify.sh`. The TLS fixture on **8543** is self-signed — `curl -vk` is expected; a verifying client must reject it.

Expected (Milestone 3):

- Port 8086: escaped `&lt;script&gt;…` in the body (good)
- Port 8087: raw `<script>…` in the body (bad)
- Port 8088: `Hello 49` (SSTI evaluates `{{7*7}}`); `/product?id=1` returns seeded Widget row; `/product-safe?id=1` returns the same via parameterized SQL
- Port 8089: `Hello {{7*7}}` literally (safe)
- Port 8090: `Server: Apache/2.4.49 (Unix)`
- Port 8091: `Server: Apache/2.4.68 (Unix)`
- Port 8092: JSON body containing the raw `q` value (including `<`/`>`) inside a `"query"` string field; `Content-Type: application/json`
- Port 8093: `/env-placeholder` has `your-key-here` / `CHANGE_ME_IN_PROD`; `/env-real-shaped` has a single fake Stripe-shaped `API_KEY` (see below)
- Port **8776**: sqlmapapi with basic auth (401 without credentials; `{"success": true, …}` from `/task/new` with auth)

Local verification gate (same checks CI should trust):

```bash
bash fixtures/verify.sh
```

Stop with:

```bash
docker compose -f fixtures/docker-compose.yml down
```

### Dangling-CNAME 404 body provenance

The response body is `dangling-cname/github-pages-404.html`. It was captured via a
**real live HTTP fetch** (not typed from memory) from
`https://this-domain-definitely-does-not-exist-colonia-test-xyz.github.io/` on
`2026-09-19T19:25:43Z` (UTC), and re-verified identical on `2026-09-19T19:42:54Z`.
See `dangling-cname/github-pages-404.SOURCE.txt`. A comment was intentionally
**not** embedded inside the HTML file — that would change bytes and break the
Validator fingerprint.

### Known-path fingerprint provenance

Product fingerprints under `known-paths/` were captured from **real current
instances** where that is feasible, then frozen into this repo so tests stay
deterministic:

| Path | Source | Notes |
|------|--------|-------|
| `/actuator/health` | Spring Boot 3.5.0 health-endpoint docs + a published live capture of the default compact body `{"status":"UP"}` (`application/vnd.spring-boot.actuator.v3+json`) | See `known-paths/actuator-health.SOURCE.txt` |
| `/phpmyadmin/` | Live `GET /` against `phpmyadmin:latest` 5.2.3 (image digest in the SOURCE file), 2026-09-20 | CSRF `token` / `set_session` rotate per request; those two fields were frozen to zeros. Static signatures (`<title>phpMyAdmin</title>`, `pma_username`, `pma_password`, `version:"5.2.3"`) are asserted as well as SHA-256 of the snapshot. See `known-paths/phpmyadmin-index.SOURCE.txt` |
| `/swagger-ui.html` | Live `GET /` against `swaggerapi/swagger-ui:latest` (image digest in the SOURCE file), 2026-09-20 | Static per image. See `known-paths/swagger-ui.SOURCE.txt` |
| `/api-docs` | Minimal OpenAPI 3.0.3 document authored to the OpenAPI Object shape (`openapi` + `info` + `paths`) | See `known-paths/api-docs.SOURCE.txt`. Not a live springdoc capture. |
| `/.env`, `/backup.sql.bak` | Dummy files invented for this fixture | Not product fingerprints; dummy values only (`dummy-not-real-…`) |
| `/listing/` | nginx `autoindex on`, same pattern as Milestone 1 `exposed-git/nginx.conf` | Directory listing is the finding. **nginx-only** markup; not Apache FancyIndexing. |

### Milestone 3 — SSTI (CWE-1336) — first fixture with application logic

`ssti-vulnerable-host` is the **first Colonia fixture that runs real application
logic**, not just misconfigured static serving. It implements the textbook
Jinja2 SSTI pattern:

```python
render_template_string(f"Hello {name}")  # name is template SOURCE — CWE-1336
```

Documented prominently in `fixtures/ssti/Dockerfile` and here:

- **Deliberate, well-known vulnerability** (CWE-1336 Improper Neutralization of
  Special Elements Used in a Template Engine).
- **Local / CI only.** Never publish port 8088.
- **Colonia’s own detection logic must ONLY ever send safe arithmetic markers**
  against this host (e.g. `{{7*7}}` expecting `49`) — **never** anything
  resembling an actual exploitation payload (`config`, `os`, `popen`,
  `__class__`, `__mro__`, etc.).

The twin `ssti-safe-host` uses the correct parameterization:

```python
render_template_string("Hello {{ name }}", name=name)
```

Injecting `{{7*7}}` as `name` there must render as the literal string
`Hello {{7*7}}`, never evaluate to `49`.

### Milestone 3 — SQLi product routes + sqlmapapi

Do not point the pipeline at any domain you do not own or have explicit written authorization to test.

The same Flask image that serves SSTI also seeds a tiny SQLite `products`
table (id / name / price — throwaway fixture data only) and exposes:

| Path | Intent |
|------|--------|
| `GET /product?id=` | **VULNERABLE** — `f"SELECT * FROM products WHERE id = {id}"` (classic string interpolation). |
| `GET /product-safe?id=` | **SAFE** — `cursor.execute("SELECT * FROM products WHERE id = ?", (id,))`. |

No separate database container. Hit them on **8088** (or **8089** — both MODE
hosts serve both paths; the path is the control).

`sqlmap-api-host` runs the official [sqlmap](https://github.com/sqlmapproject/sqlmap)
REST server (`sqlmapapi.py -s -H 0.0.0.0`) from **pinned tag `1.10`**
(commit `ea8c6bdb63a3b2da1584f328836eb0d28116f7c4`), built under
`fixtures/sqlmap/` on `python:3-slim` — **not** a random third-party Hub image.
Host mapping is **8776→8775** so a developer sqlmapapi already on 8775 does not
collide. Basic auth is **required** (`--username` / `--password`); credentials
live in `fixtures/.env` (gitignored).

Regenerate credentials (from repo root):

```bash
python -c "import secrets; print('SQLMAP_API_USERNAME=colonia-sqlmap'); print('SQLMAP_API_PASSWORD=' + secrets.token_urlsafe(24))" > fixtures/.env
```

Or copy `fixtures/.env.example` and replace the password. Compose loads
`fixtures/.env` for `sqlmap-api-host`. Without auth, anyone else on the same
machine could ask the API to attack an arbitrary URL — treat this like the
Redis/Mongo “intentionally powerful, local-only” fixtures.

sqlmap’s own `--risk` / `--level` / `--batch` (and related) flags will constrain
actual usage later; they are **not** configured in this fixture. That is the
wrapper’s job in the next prompt, not the fixture’s.

From inside the compose network, point a task at
`http://ssti-vulnerable-host:8080/product?id=1` (injectable) vs
`http://ssti-vulnerable-host:8080/product-safe?id=1` (not injectable).

### Milestone 3 — version banners (no real old software)

`version-banner-old-host` / `version-banner-current-host` follow the same spirit
as the Milestone 1 dangling-CNAME fixture: a minimal server that only sets a
custom `Server:` response header. They do **not** run Apache HTTP Server (or any
other real httpd).

| Port | Advertised `Server:` | Provenance |
|------|----------------------|------------|
| 8090 | `Apache/2.4.49 (Unix)` | Real CVE-2021-41773–affected version string. See `version-banner/SOURCE.txt` and [NVD CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773). |
| 8091 | `Apache/2.4.68 (Unix)` | Real current 2.4.x release string (unaffected by that CVE). |

This tests fingerprint extraction and CVE matching without ever executing
software that is actually vulnerable, even locally.

### Milestone 3 Val B — deliberately AMBIGUOUS fixtures

These two hosts are **not** Val A detector targets. They exist so triage
(Val B) can practice distinguishing “looks interesting” from “confirmed
exploitable / confirmed secret.” Both are local / CI only.

#### `xss-json-context-host` (port **8092**)

`GET /api/search?q=…` returns `Content-Type: application/json` with a body
shaped like:

```json
{"query": "<colonia-xss-probe-{value}>", "results": []}
```

JSON string encoding does **not** require escaping `<` or `>`. The marker
therefore survives as raw angle-bracket bytes inside a *valid* JSON
document. Whether that is XSS depends entirely on how some **different,
unobservable** client-side script might later interpolate that string into
HTML (or another sink). From the server response alone this is **genuinely
undecidable** — not “clearly vulnerable” like `xss-bad-host`, and not
“clearly safe” like `xss-good-host`. That ambiguity is the point.

#### `secret-ambiguous-host` (port **8093**)

Two `.env`-shaped files, extending the known-paths pattern:

| Path | Content intent |
|------|----------------|
| `/env-placeholder` | Obvious placeholders: `API_KEY=your-key-here`, `API_KEY=CHANGE_ME_IN_PROD`. A human would immediately recognize these as not real credentials. |
| `/env-real-shaped` | **One** fake Stripe-shaped `API_KEY` (`sk_test_…` + random-looking body with an embedded `COLONIAFIXTURE` marker). **Not a real secret.** A naive scan might flag it; Val B triage should not treat it as a confirmed live credential. Single value on purpose so triage has one unambiguous candidate per ambiguous case. |

Exact line served on `/env-real-shaped` (invented for this fixture only):

```
API_KEY=sk_test_51COLONIAFIXTUREm9Kx7Wp2Qn4Rv8Ty6Hb3Jc5Lf1Gd0Sa9UeZq4Ni8
```

## Hostnames

See [`hosts.txt`](./hosts.txt) for WSL (`/etc/hosts`) and Windows (`C:\Windows\System32\drivers\etc\hosts`) mapping instructions. Agents cannot edit those files for you.

## Layout notes (`exposed-git`)

The fake repository was created with `git init`, one committed file
(`secret-config.txt`), then the metadata directory was renamed to `git-dir/`.
Parent Git refuses to track any path component literally named `.git`;
`docker-compose.yml` mounts `git-dir` back to `/usr/share/nginx/html/.git` so
HTTP clients still see `/.git/HEAD`.

## Safety

- Every published port in `docker-compose.yml` is bound to `127.0.0.1` (`"127.0.0.1:HOST:CONTAINER"`), so none of these services is reachable from the local network. Keep that prefix on any port you add.
- Everything here is on loopback, which the scanner refuses by default (address policy, threat model T-13). Scanning the fixture needs `colonia run --allow-private-targets`; the end-to-end tests opt in in code.
- Dummy credentials only (`API_KEY=dummy-not-real-12345`). Not real secrets.
- The nginx config under `exposed-git/nginx.conf` **intentionally** serves `.git`. That misconfiguration is the point of the fixture and is scoped to this compose stack.
- `unauth-redis-host` and `unauth-mongo-host` are **intentionally unauthenticated**. That is the finding. They listen on non-default host ports (6380, 27018) so they do not collide with a developer’s own Redis/Mongo, and they must not be published beyond localhost / the CI runner network.
- `response-hygiene-bad-host` **intentionally** open-redirects and reflects CORS origins. Do not point it at the public internet.
- `xss-bad-host` **intentionally** reflects unescaped HTML. Local / CI only.
- `ssti-vulnerable-host` **intentionally** implements CWE-1336 and classic SQLi on `/product`. Local / CI only. Detectors must use safe arithmetic markers only for SSTI; sqlmap usage is constrained by the future wrapper (`--risk` / `--level` / `--batch`), not this fixture.
- `sqlmap-api-host` is a **scanner tool** (pinned sqlmap 1.10), not a vulnerable app. It requires basic auth and must not be published beyond localhost / the CI runner network.
- Version-banner hosts advertise CVE-relevant `Server:` strings but **do not run** the corresponding software.
- `xss-json-context-host` and `secret-ambiguous-host` are **deliberately ambiguous** Val B triage targets, not confirmed vulns/secrets. Local / CI only.
