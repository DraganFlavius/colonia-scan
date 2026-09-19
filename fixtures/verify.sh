#!/usr/bin/env bash
# Local verification gate for Colonia Milestone 1 fixtures.
# Does not scan any third-party or public internet targets.
set -euo pipefail

FIXTURE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${FIXTURE_ROOT}/.." && pwd)"
cd "${REPO_ROOT}"

echo "== colonia fixtures verify =="

# 1) Compose config must parse
docker compose -f fixtures/docker-compose.yml config >/dev/null
echo "[ok] docker compose config"

# 2) Ensure stack is up
docker compose -f fixtures/docker-compose.yml up -d
sleep 2

# 3) Exposed .git HEAD
head="$(curl -sS --fail "http://localhost:8081/.git/HEAD")"
case "${head}" in
  ref:\ refs/heads/*) ;;
  *)
    echo "unexpected .git/HEAD body: ${head}" >&2
    exit 1
    ;;
esac
echo "[ok] exposed-git HEAD: ${head}"

# 4) Dangling CNAME / GitHub Pages fingerprint (status + body bytes)
tmp="$(mktemp)"
trap 'rm -f "${tmp}"' EXIT
status="$(curl -sS -o "${tmp}" -w "%{http_code}" "http://localhost:8082/")"
if [[ "${status}" != "404" ]]; then
  echo "expected HTTP 404 from dangling-cname-host, got ${status}" >&2
  exit 1
fi
expected="${FIXTURE_ROOT}/dangling-cname/github-pages-404.html"
if ! cmp -s "${expected}" "${tmp}"; then
  echo "404 body byte mismatch against ${expected}" >&2
  wc -c "${expected}" "${tmp}" >&2
  exit 1
fi
bytes="$(wc -c < "${tmp}" | tr -d ' ')"
echo "[ok] dangling-cname 404 fingerprint (${bytes} bytes)"

# 5) Scope sanity: compose file must not reference public scan targets
compose="${FIXTURE_ROOT}/docker-compose.yml"
for f in hackthebox tryhackme bugcrowd hackerone; do
  if grep -qi "${f}" "${compose}"; then
    echo "compose references out-of-scope host pattern: ${f}" >&2
    exit 1
  fi
done
echo "[ok] compose scope check (local-only)"

echo "== all fixture checks passed =="
