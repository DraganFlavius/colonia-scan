# Colonia local fixtures (Milestone 1)

This fixture is the canonical test target for Milestone 1. Do not point the pipeline at any domain you do not own or have explicit written authorization to test.

## What this provides

| Service | Container | Port | Hostname (see `hosts.txt`) | Purpose |
|---------|-----------|------|----------------------------|---------|
| `vulnerable-git-host` | nginx:alpine | **8081** | `git-exposed.colonia.test` | Unprotected `.git` over HTTP (dotfiles + autoindex intentionally enabled) |
| `dangling-cname-host` | nginx:alpine | **8082** | `dangling.colonia.test` | HTTP 404 whose body matches the real GitHub Pages “no site here” page byte-for-byte |

Both targets bind to localhost only via Docker port publishing. They must never be used as internet scan targets or deployed outside a local/CI lab network.

## Quick start

```bash
# From repo root
docker compose -f fixtures/docker-compose.yml up -d

# Smoke checks (no hosts file required)
curl http://localhost:8081/.git/HEAD
curl http://localhost:8082/
```

Expected:

- Port 8081: `ref: refs/heads/master` (or `main`, depending on the fixture repo’s default branch)
- Port 8082: HTTP 404 with the GitHub Pages missing-site HTML fingerprint

Local verification gate (same checks CI should trust for Milestone 1):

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

## Hostnames

See [`hosts.txt`](./hosts.txt) for WSL (`/etc/hosts`) and Windows (`C:\Windows\System32\drivers\etc\hosts`) mapping instructions. Agents cannot edit those files for you.

## Layout notes (`exposed-git`)

The fake repository was created with `git init`, one committed file
(`secret-config.txt`), then the metadata directory was renamed to `git-dir/`.
Parent Git refuses to track any path component literally named `.git`;
`docker-compose.yml` mounts `git-dir` back to `/usr/share/nginx/html/.git` so
HTTP clients still see `/.git/HEAD`.

## Safety

- Dummy credentials only (`API_KEY=dummy-not-real-12345`). Not real secrets.
- The nginx config under `exposed-git/nginx.conf` **intentionally** serves `.git`. That misconfiguration is the point of the fixture and is scoped to this compose stack.
