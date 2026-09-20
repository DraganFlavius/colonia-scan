#!/usr/bin/env bash
# Local verification gate for Colonia Milestone 1 fixtures.
# Does not scan any third-party or public internet targets.
set -euo pipefail

FIXTURE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${FIXTURE_ROOT}/.." && pwd)"
cd "${REPO_ROOT}"

wait_for_http() {
  local url="$1"
  local timeout="${2:-15}"
  local deadline=$((SECONDS + timeout))
  until curl -sS -o /dev/null "${url}" 2>/dev/null; do
    if (( SECONDS >= deadline )); then
      echo "timed out after ${timeout}s waiting for ${url}" >&2
      return 1
    fi
    sleep 0.5
  done
}

echo "== colonia fixtures verify =="

# 1) Compose config must parse
docker compose -f fixtures/docker-compose.yml config >/dev/null
echo "[ok] docker compose config"

# 2) Ensure stack is up and actually responding (no fixed sleep)
docker compose -f fixtures/docker-compose.yml up -d
wait_for_http "http://localhost:8081/.git/HEAD" 15
wait_for_http "http://localhost:8082/" 15
echo "[ok] fixture HTTP readiness"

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

# 4b) Cross-check against the DOCUMENTED, externally-recorded provenance
# (github-pages-404.SOURCE.txt), not just internal self-consistency against
# the checked-out file on disk. The `cmp` above alone would still "pass"
# even if this exact file had been silently corrupted by a bad checkout
# (e.g. a git-attributes bug letting core.autocrlf rewrite it) -- because
# it only compares the live body against the same possibly-corrupted file.
# This step is what actually catches that class of bug: it anchors to the
# SHA-256 recorded at the time this fixture was really, live-fetched from
# GitHub Pages, independent of whatever any given checkout currently has on
# disk.
source_note="${FIXTURE_ROOT}/dangling-cname/github-pages-404.SOURCE.txt"
recorded_sha256="$(sed -n 's/^# SHA256: \([0-9a-f]\{64\}\)$/\1/p' "${source_note}")"
if [[ -z "${recorded_sha256}" ]]; then
  echo "could not parse a '# SHA256: <64 hex chars>' line out of ${source_note}" >&2
  exit 1
fi
actual_sha256="$(sha256sum "${tmp}" | awk '{print $1}')"
if [[ "${actual_sha256}" != "${recorded_sha256}" ]]; then
  echo "served 404 body's SHA256 does not match its documented provenance:" >&2
  echo "  expected (from ${source_note}): ${recorded_sha256}" >&2
  echo "  actual   (live from :8082):     ${actual_sha256}" >&2
  exit 1
fi
echo "[ok] dangling-cname 404 body matches documented provenance (sha256 ${actual_sha256})"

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
