#!/usr/bin/env bash
# Local verification gate for Colonia Milestone 1 + 2 + 3 fixtures.
# Does not scan any third-party or public internet targets.
set -euo pipefail

FIXTURE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${FIXTURE_ROOT}/.." && pwd)"
cd "${REPO_ROOT}"
COMPOSE=(docker compose -f fixtures/docker-compose.yml)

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

# HTTPS readiness for the self-signed TLS fixture — verification must be
# off (`-k`) because the leaf is intentionally untrusted.
wait_for_https_insecure() {
  local url="$1"
  local timeout="${2:-15}"
  local deadline=$((SECONDS + timeout))
  until curl -skS -o /dev/null "${url}" 2>/dev/null; do
    if (( SECONDS >= deadline )); then
      echo "timed out after ${timeout}s waiting for ${url}" >&2
      return 1
    fi
    sleep 0.5
  done
}

# Poll until a command succeeds. Used for Redis/Mongo, which have no HTTP
# surface — a fixed sleep would flake on a cold image pull the same way
# the old HTTP sleep did.
wait_for_cmd() {
  local timeout="$1"
  shift
  local deadline=$((SECONDS + timeout))
  until "$@" >/dev/null 2>&1; do
    if (( SECONDS >= deadline )); then
      echo "timed out after ${timeout}s waiting for: $*" >&2
      return 1
    fi
    sleep 0.5
  done
}

headers() {
  # Strip CR so header greps work the same on Git-Bash/Windows curl and Linux.
  curl -sSI "$@" | tr -d '\r'
}

echo "== colonia fixtures verify =="

# sqlmap-api-host declares env_file: .env — compose config/up fail hard if
# that path is missing. Generate ephemeral credentials before any compose
# invocation so CI (no committed secrets) and a fresh local clone both work.
if [[ ! -f "${FIXTURE_ROOT}/.env" ]]; then
  python3 -c "import secrets; print('SQLMAP_API_USERNAME=colonia-sqlmap'); print('SQLMAP_API_PASSWORD=' + secrets.token_urlsafe(24))" \
    >"${FIXTURE_ROOT}/.env"
  echo "[ok] generated fixtures/.env (sqlmapapi basic auth)"
else
  echo "[ok] fixtures/.env present"
fi

# 1) Compose config must parse
"${COMPOSE[@]}" config >/dev/null
echo "[ok] docker compose config"

# 1b) .gitattributes directory globs must apply to files that do not yet
# exist. `git check-attr -a` omits unspecified attributes, so a per-file
# list can look complete on today's tracked files while the next HTML
# added under known-paths/ silently inherits core.autocrlf. These canary
# paths are deliberately not tracked.
assert_git_attr() {
  local path="$1"
  local attr="$2"
  local want="$3"
  local line value
  line="$(git check-attr "${attr}" -- "${path}")"
  value="${line##*: }"
  if [[ "${value}" != "${want}" ]]; then
    echo "git check-attr ${attr} ${path}: expected ${want}, got ${value} (${line})" >&2
    exit 1
  fi
}
assert_git_attr "fixtures/response-hygiene/__eol_canary.html" text set
assert_git_attr "fixtures/response-hygiene/__eol_canary.html" eol lf
assert_git_attr "fixtures/known-paths/__eol_canary.html" text set
assert_git_attr "fixtures/known-paths/__eol_canary.html" eol lf
assert_git_attr "fixtures/known-paths/listing/__eol_canary.txt" text set
assert_git_attr "fixtures/known-paths/listing/__eol_canary.txt" eol lf
assert_git_attr "fixtures/xss/__eol_canary.py" text set
assert_git_attr "fixtures/xss/__eol_canary.py" eol lf
assert_git_attr "fixtures/ssti/__eol_canary.py" text set
assert_git_attr "fixtures/ssti/__eol_canary.py" eol lf
assert_git_attr "fixtures/version-banner/__eol_canary.py" text set
assert_git_attr "fixtures/version-banner/__eol_canary.py" eol lf
assert_git_attr "fixtures/xss-json/__eol_canary.py" text set
assert_git_attr "fixtures/xss-json/__eol_canary.py" eol lf
assert_git_attr "fixtures/secret-ambiguous/env-placeholder" text set
assert_git_attr "fixtures/secret-ambiguous/env-placeholder" eol lf
assert_git_attr "fixtures/sqlmap/__eol_canary.py" text set
assert_git_attr "fixtures/sqlmap/__eol_canary.py" eol lf
assert_git_attr "fixtures/sqlmap/Dockerfile" text set
assert_git_attr "fixtures/sqlmap/Dockerfile" eol lf
assert_git_attr "fixtures/sqlmap/entrypoint.sh" text set
assert_git_attr "fixtures/sqlmap/entrypoint.sh" eol lf
assert_git_attr "fixtures/.env.example" text set
assert_git_attr "fixtures/.env.example" eol lf
# phpMyAdmin capture stays binary even though it lives under known-paths/**
assert_git_attr "fixtures/known-paths/phpmyadmin-index.html" text unset
echo "[ok] .gitattributes directory globs apply to new files"

# 2) Ensure stack is up and actually responding (no fixed sleep)
"${COMPOSE[@]}" up -d --build
wait_for_http "http://localhost:8081/.git/HEAD" 15
wait_for_http "http://localhost:8082/" 15
wait_for_http "http://localhost:8083/" 15
wait_for_http "http://localhost:8084/" 15
wait_for_http "http://localhost:8084/cors" 15
wait_for_http "http://localhost:8084/redirect?url=http://127.0.0.1:9/" 15
wait_for_http "http://localhost:8085/.env" 15
wait_for_http "http://localhost:8085/backup.sql.bak" 15
wait_for_http "http://localhost:8085/actuator/health" 15
wait_for_http "http://localhost:8085/swagger-ui.html" 15
wait_for_http "http://localhost:8085/api-docs" 15
wait_for_http "http://localhost:8085/phpmyadmin/" 15
wait_for_http "http://localhost:8085/listing/" 15
wait_for_https_insecure "https://localhost:8543/" 15
wait_for_cmd 30 "${COMPOSE[@]}" exec -T unauth-redis-host redis-cli PING
# Mongo's first boot (WiredTiger + image pull) is slower than nginx.
wait_for_cmd 90 "${COMPOSE[@]}" exec -T unauth-mongo-host mongosh --quiet --eval 'db.runCommand({ping:1}).ok'
# Milestone 3 — first boot may include image builds for Python/Flask.
wait_for_http "http://localhost:8086/search?q=ready" 60
wait_for_http "http://localhost:8087/search?q=ready" 60
wait_for_http "http://localhost:8088/greet?name=ready" 90
wait_for_http "http://localhost:8089/greet?name=ready" 90
wait_for_http "http://localhost:8088/product?id=1" 90
wait_for_http "http://localhost:8088/product-safe?id=1" 90
wait_for_http "http://localhost:8090/" 60
wait_for_http "http://localhost:8091/" 60
wait_for_http "http://localhost:8092/api/search?q=ready" 60
wait_for_http "http://localhost:8093/env-placeholder" 30
wait_for_http "http://localhost:8093/env-real-shaped" 30
echo "[ok] fixture HTTP + HTTPS(self-signed) + Redis + Mongo + M3 readiness"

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

# 5) Response-hygiene good host: required headers + cookie flags
good_hdrs="$(headers "http://localhost:8083/")"
for h in "Content-Security-Policy" "Strict-Transport-Security" "X-Content-Type-Options" "X-Frame-Options"; do
  if ! grep -qi "^${h}:" <<<"${good_hdrs}"; then
    echo "response-hygiene-good-host missing header ${h}:" >&2
    echo "${good_hdrs}" >&2
    exit 1
  fi
done
if ! grep -qi "^X-Frame-Options: DENY" <<<"${good_hdrs}"; then
  echo "response-hygiene-good-host X-Frame-Options is not DENY" >&2
  exit 1
fi
if ! grep -qi "^X-Content-Type-Options: nosniff" <<<"${good_hdrs}"; then
  echo "response-hygiene-good-host X-Content-Type-Options is not nosniff" >&2
  exit 1
fi
cookie="$(grep -i "^Set-Cookie:" <<<"${good_hdrs}" || true)"
if [[ -z "${cookie}" ]]; then
  echo "response-hygiene-good-host missing Set-Cookie" >&2
  exit 1
fi
for attr in Secure HttpOnly "SameSite=Strict"; do
  if ! grep -qi "${attr}" <<<"${cookie}"; then
    echo "response-hygiene-good-host Set-Cookie missing ${attr}: ${cookie}" >&2
    exit 1
  fi
done
echo "[ok] response-hygiene-good-host headers"

# 6) Response-hygiene bad host: those headers must be absent
bad_hdrs="$(headers "http://localhost:8084/")"
for h in "Content-Security-Policy" "Strict-Transport-Security" "X-Content-Type-Options" "X-Frame-Options" "Set-Cookie"; do
  if grep -qi "^${h}:" <<<"${bad_hdrs}"; then
    echo "response-hygiene-bad-host unexpectedly sent ${h}:" >&2
    echo "${bad_hdrs}" >&2
    exit 1
  fi
done
echo "[ok] response-hygiene-bad-host has no hygiene headers"

# 7) Open redirect: Location is the url= value, unchecked
redir="$(headers "http://localhost:8084/redirect?url=http://127.0.0.1:9/")"
if ! grep -qi "^HTTP/1.1 302" <<<"${redir}"; then
  echo "expected 302 from /redirect, got:" >&2
  echo "${redir}" >&2
  exit 1
fi
if ! grep -qi "^Location: http://127.0.0.1:9/$" <<<"${redir}"; then
  echo "open-redirect Location was not the raw url= value:" >&2
  echo "${redir}" >&2
  exit 1
fi
echo "[ok] open-redirect 302 Location echoes url="

# 8) CORS: reflected Origin + credentials (the dangerous pair, not ACAO: *)
cors="$(headers -H "Origin: https://attacker.colonia.test" "http://localhost:8084/cors")"
if ! grep -qi "^Access-Control-Allow-Origin: https://attacker.colonia.test$" <<<"${cors}"; then
  echo "CORS fixture did not reflect Origin:" >&2
  echo "${cors}" >&2
  exit 1
fi
if ! grep -qi "^Access-Control-Allow-Credentials: true$" <<<"${cors}"; then
  echo "CORS fixture missing Access-Control-Allow-Credentials: true:" >&2
  echo "${cors}" >&2
  exit 1
fi
if grep -qi "^Access-Control-Allow-Origin: \*$" <<<"${cors}"; then
  echo "CORS fixture used ACAO: * ; that is not the dangerous combination under test" >&2
  exit 1
fi
echo "[ok] CORS reflects Origin with credentials"

# 9) Known paths
env_body="$(curl -sS --fail "http://localhost:8085/.env")"
if ! grep -q "API_KEY=dummy-not-real-12345" <<<"${env_body}"; then
  echo "/.env did not contain the dummy API_KEY" >&2
  exit 1
fi
echo "[ok] /.env dummy body"

bak_body="$(curl -sS --fail "http://localhost:8085/backup.sql.bak")"
if ! grep -q "CREATE TABLE users" <<<"${bak_body}"; then
  echo "/backup.sql.bak did not look like the dummy dump" >&2
  exit 1
fi
echo "[ok] /backup.sql.bak dummy body"

act_hdrs="$(headers "http://localhost:8085/actuator/health")"
curl -sS --fail -o "${tmp}" "http://localhost:8085/actuator/health"
if ! grep -qi "^Content-Type: application/vnd.spring-boot.actuator.v3+json" <<<"${act_hdrs}"; then
  echo "/actuator/health missing Spring Boot actuator Content-Type:" >&2
  echo "${act_hdrs}" >&2
  exit 1
fi
if ! cmp -s "${FIXTURE_ROOT}/known-paths/actuator-health.json" "${tmp}"; then
  echo "/actuator/health body mismatch against actuator-health.json" >&2
  exit 1
fi
act_sha="$(sha256sum "${tmp}" | awk '{print $1}')"
act_recorded="$(sed -n 's/^# SHA256: \([0-9a-f]\{64\}\)$/\1/p' "${FIXTURE_ROOT}/known-paths/actuator-health.SOURCE.txt")"
if [[ "${act_sha}" != "${act_recorded}" ]]; then
  echo "/actuator/health SHA256 ${act_sha} != documented ${act_recorded}" >&2
  exit 1
fi
echo "[ok] /actuator/health fingerprint (${act_sha})"

curl -sS --fail -o "${tmp}" "http://localhost:8085/swagger-ui.html"
if ! grep -q "<title>Swagger UI</title>" "${tmp}"; then
  echo "/swagger-ui.html missing <title>Swagger UI</title>" >&2
  exit 1
fi
if ! grep -q 'id="swagger-ui"' "${tmp}"; then
  echo "/swagger-ui.html missing id=\"swagger-ui\"" >&2
  exit 1
fi
if ! grep -q "swagger-ui-bundle.js" "${tmp}"; then
  echo "/swagger-ui.html missing swagger-ui-bundle.js" >&2
  exit 1
fi
if ! cmp -s "${FIXTURE_ROOT}/known-paths/swagger-ui.html" "${tmp}"; then
  echo "/swagger-ui.html body mismatch against captured swagger-ui.html" >&2
  exit 1
fi
sw_sha="$(sha256sum "${tmp}" | awk '{print $1}')"
sw_recorded="$(sed -n 's/^# SHA256: \([0-9a-f]\{64\}\)$/\1/p' "${FIXTURE_ROOT}/known-paths/swagger-ui.SOURCE.txt")"
if [[ "${sw_sha}" != "${sw_recorded}" ]]; then
  echo "/swagger-ui.html SHA256 ${sw_sha} != documented ${sw_recorded}" >&2
  exit 1
fi
echo "[ok] /swagger-ui.html fingerprint (${sw_sha})"

curl -sS --fail -o "${tmp}" "http://localhost:8085/api-docs"
if ! grep -q '"openapi"' "${tmp}"; then
  echo "/api-docs missing \"openapi\" field" >&2
  exit 1
fi
if ! grep -q '"paths"' "${tmp}"; then
  echo "/api-docs missing \"paths\" field" >&2
  exit 1
fi
if ! grep -q '"info"' "${tmp}"; then
  echo "/api-docs missing \"info\" field" >&2
  exit 1
fi
if ! cmp -s "${FIXTURE_ROOT}/known-paths/api-docs.json" "${tmp}"; then
  echo "/api-docs body mismatch against api-docs.json" >&2
  exit 1
fi
echo "[ok] /api-docs OpenAPI document"

curl -sS --fail -o "${tmp}" "http://localhost:8085/phpmyadmin/"
for sig in '<title>phpMyAdmin</title>' 'pma_username' 'pma_password' 'version:"5.2.3"'; do
  if ! grep -q "${sig}" "${tmp}"; then
    echo "/phpmyadmin/ missing signature ${sig}" >&2
    exit 1
  fi
done
if ! cmp -s "${FIXTURE_ROOT}/known-paths/phpmyadmin-index.html" "${tmp}"; then
  echo "/phpmyadmin/ body mismatch against captured phpmyadmin-index.html" >&2
  exit 1
fi
pma_sha="$(sha256sum "${tmp}" | awk '{print $1}')"
pma_recorded="$(sed -n 's/^# SHA256: \([0-9a-f]\{64\}\)$/\1/p' "${FIXTURE_ROOT}/known-paths/phpmyadmin-index.SOURCE.txt")"
if [[ "${pma_sha}" != "${pma_recorded}" ]]; then
  echo "/phpmyadmin/ SHA256 ${pma_sha} != documented ${pma_recorded}" >&2
  exit 1
fi
echo "[ok] /phpmyadmin/ fingerprint (${pma_sha})"

listing="$(curl -sS --fail "http://localhost:8085/listing/")"
if ! grep -qi "Index of" <<<"${listing}"; then
  echo "/listing/ is not an nginx autoindex page" >&2
  exit 1
fi
if ! grep -q "readme.txt" <<<"${listing}"; then
  echo "/listing/ autoindex did not include readme.txt" >&2
  exit 1
fi
echo "[ok] /listing/ autoindex"

# 9b) TLS health self-signed fixture (HTTPS :8543)
# A verifying curl must fail; an insecure curl must succeed and see the body.
if curl -sS --fail "https://localhost:8543/" >/dev/null 2>&1; then
  echo "https://localhost:8543/ unexpectedly succeeded with certificate verification ON" >&2
  exit 1
fi
tls_body="$(curl -skS --fail "https://localhost:8543/")"
if ! grep -q "colonia tls-health self-signed fixture" <<<"${tls_body}"; then
  echo "tls-health fixture body mismatch: ${tls_body}" >&2
  exit 1
fi
echo "[ok] /tls-health self-signed HTTPS on :8543 (verify fails, -k succeeds)"

# 10) Unauthenticated Redis (protected-mode no, empty requirepass)
pong="$("${COMPOSE[@]}" exec -T unauth-redis-host redis-cli PING | tr -d '\r')"
if [[ "${pong}" != "PONG" ]]; then
  echo "redis PING expected PONG, got ${pong}" >&2
  exit 1
fi
requirepass="$("${COMPOSE[@]}" exec -T unauth-redis-host redis-cli CONFIG GET requirepass | tr -d '\r')"
# CONFIG GET prints the key on one line and the value on the next. Empty value = no password.
if ! grep -q "^requirepass$" <<<"${requirepass}"; then
  echo "unexpected redis CONFIG GET requirepass: ${requirepass}" >&2
  exit 1
fi
if grep -v "^requirepass$" <<<"${requirepass}" | grep -q '[^[:space:]]'; then
  echo "redis requirepass is not empty (fixture must be unauthenticated): ${requirepass}" >&2
  exit 1
fi
protected="$("${COMPOSE[@]}" exec -T unauth-redis-host redis-cli CONFIG GET protected-mode | tr -d '\r')"
if ! grep -qx "no" <<<"${protected}"; then
  echo "redis protected-mode is not no: ${protected}" >&2
  exit 1
fi
echo "[ok] unauth redis PING + empty requirepass + protected-mode no"

# 11) Unauthenticated MongoDB (no authenticated users)
mongo_ping="$("${COMPOSE[@]}" exec -T unauth-mongo-host mongosh --quiet --eval 'db.runCommand({ping:1}).ok' | tr -d '\r')"
if [[ "${mongo_ping}" != "1" ]]; then
  echo "mongo ping.ok expected 1, got ${mongo_ping}" >&2
  exit 1
fi
mongo_users="$("${COMPOSE[@]}" exec -T unauth-mongo-host mongosh --quiet --eval 'db.runCommand({connectionStatus:1}).authInfo.authenticatedUsers.length' | tr -d '\r')"
if [[ "${mongo_users}" != "0" ]]; then
  echo "mongo authenticatedUsers.length expected 0, got ${mongo_users}" >&2
  exit 1
fi
echo "[ok] unauth mongo ping + zero authenticated users"

# 12) XSS good host: HTML-escapes q
xss_probe='<script>alert(1)</script>'
xss_good="$(curl -sS --fail --get --data-urlencode "q=${xss_probe}" "http://localhost:8086/search")"
if grep -Fq "${xss_probe}" <<<"${xss_good}"; then
  echo "xss-good-host echoed raw <script> (must HTML-escape):" >&2
  echo "${xss_good}" >&2
  exit 1
fi
if ! grep -Fq '&lt;script&gt;alert(1)&lt;/script&gt;' <<<"${xss_good}"; then
  echo "xss-good-host missing escaped script marker:" >&2
  echo "${xss_good}" >&2
  exit 1
fi
echo "[ok] xss-good-host HTML-escapes q"

# 13) XSS bad host: raw echo of q into HTML body
xss_bad="$(curl -sS --fail --get --data-urlencode "q=${xss_probe}" "http://localhost:8087/search")"
if ! grep -Fq "${xss_probe}" <<<"${xss_bad}"; then
  echo "xss-bad-host did not echo raw q:" >&2
  echo "${xss_bad}" >&2
  exit 1
fi
if grep -Fq '&lt;script&gt;' <<<"${xss_bad}"; then
  echo "xss-bad-host unexpectedly HTML-escaped q:" >&2
  echo "${xss_bad}" >&2
  exit 1
fi
echo "[ok] xss-bad-host echoes q unescaped"

# 14) SSTI vulnerable: {{7*7}} must evaluate to 49 (CWE-1336 lab only)
ssti_vuln="$(curl -sS --fail --get --data-urlencode 'name={{7*7}}' "http://localhost:8088/greet")"
if ! grep -Fq 'Hello 49' <<<"${ssti_vuln}"; then
  echo "ssti-vulnerable-host did not evaluate {{7*7}} to 49:" >&2
  echo "${ssti_vuln}" >&2
  exit 1
fi
if grep -Fq '{{7*7}}' <<<"${ssti_vuln}"; then
  echo "ssti-vulnerable-host left {{7*7}} literal (expected evaluation):" >&2
  echo "${ssti_vuln}" >&2
  exit 1
fi
echo "[ok] ssti-vulnerable-host evaluates {{7*7}} → 49"

# 15) SSTI safe: {{7*7}} must render literally, never as 49
ssti_safe="$(curl -sS --fail --get --data-urlencode 'name={{7*7}}' "http://localhost:8089/greet")"
if ! grep -Fq 'Hello {{7*7}}' <<<"${ssti_safe}"; then
  echo "ssti-safe-host did not render {{7*7}} literally:" >&2
  echo "${ssti_safe}" >&2
  exit 1
fi
if grep -Fq 'Hello 49' <<<"${ssti_safe}"; then
  echo "ssti-safe-host evaluated {{7*7}} (must not):" >&2
  echo "${ssti_safe}" >&2
  exit 1
fi
echo "[ok] ssti-safe-host renders {{7*7}} literally"

# 15b) SQLi product routes (same SSTI image; path is the control)
product="$(curl -sS --fail "http://localhost:8088/product?id=1")"
if ! grep -Fq 'Widget' <<<"${product}"; then
  echo "product?id=1 missing seeded Widget row:" >&2
  echo "${product}" >&2
  exit 1
fi
# Classic injection: OR 1=1 should return multiple rows on the vulnerable path.
product_inj="$(curl -sS --fail "http://localhost:8088/product?id=1%20OR%201=1")"
if ! grep -Fq 'Gadget' <<<"${product_inj}"; then
  echo "product?id=1 OR 1=1 did not dump extra rows (fixture not injectable?):" >&2
  echo "${product_inj}" >&2
  exit 1
fi
product_safe="$(curl -sS --fail "http://localhost:8088/product-safe?id=1")"
if ! grep -Fq 'Widget' <<<"${product_safe}"; then
  echo "product-safe?id=1 missing seeded Widget row:" >&2
  echo "${product_safe}" >&2
  exit 1
fi
product_safe_inj="$(curl -sS --fail "http://localhost:8088/product-safe?id=1%20OR%201=1")"
if grep -Fq 'Gadget' <<<"${product_safe_inj}"; then
  echo "product-safe unexpectedly returned extra rows for injection payload:" >&2
  echo "${product_safe_inj}" >&2
  exit 1
fi
echo "[ok] /product injectable; /product-safe parameterized"

# 15c) sqlmapapi reachable on :8776 with basic auth; 401 without
# shellcheck source=/dev/null
set -a
# shellcheck disable=SC1091
source "${FIXTURE_ROOT}/.env"
set +a
: "${SQLMAP_API_USERNAME:?}"
: "${SQLMAP_API_PASSWORD:?}"
sqlmap_auth_deadline=$((SECONDS + 120))
until curl -sS -o /dev/null -u "${SQLMAP_API_USERNAME}:${SQLMAP_API_PASSWORD}" \
  "http://localhost:8776/task/new" 2>/dev/null; do
  if (( SECONDS >= sqlmap_auth_deadline )); then
    echo "timed out waiting for sqlmapapi on :8776 with configured auth" >&2
    exit 1
  fi
  sleep 1
done
unauth_code="$(curl -sS -o /dev/null -w "%{http_code}" "http://localhost:8776/task/new" || true)"
if [[ "${unauth_code}" != "401" ]]; then
  echo "sqlmapapi without credentials expected HTTP 401, got ${unauth_code}" >&2
  exit 1
fi
task_new="$(curl -sS --fail -u "${SQLMAP_API_USERNAME}:${SQLMAP_API_PASSWORD}" \
  "http://localhost:8776/task/new")"
if ! grep -Fq '"success": true' <<<"${task_new}" && ! grep -Fq '"success":true' <<<"${task_new}"; then
  echo "sqlmap /task/new did not succeed:" >&2
  echo "${task_new}" >&2
  exit 1
fi
echo "[ok] sqlmapapi :8776 requires basic auth; /task/new succeeds with fixtures/.env"

# 16) Version banners — Server: header only (not real Apache)
old_hdrs="$(headers "http://localhost:8090/")"
if ! grep -qi '^Server: Apache/2\.4\.49 (Unix)$' <<<"${old_hdrs}"; then
  echo "version-banner-old-host missing Server: Apache/2.4.49 (Unix):" >&2
  echo "${old_hdrs}" >&2
  exit 1
fi
echo "[ok] version-banner-old-host Server: Apache/2.4.49 (Unix) (CVE-2021-41773 banner)"

cur_hdrs="$(headers "http://localhost:8091/")"
if ! grep -qi '^Server: Apache/2\.4\.68 (Unix)$' <<<"${cur_hdrs}"; then
  echo "version-banner-current-host missing Server: Apache/2.4.68 (Unix):" >&2
  echo "${cur_hdrs}" >&2
  exit 1
fi
echo "[ok] version-banner-current-host Server: Apache/2.4.68 (Unix)"

# 18) xss-json-context-host — ambiguous JSON reflection (Val B)
# GET only (no do_HEAD on the Python fixture) — fetch headers via -D.
json_probe='<colonia-xss-probe-verify>'
json_hdrs="$(curl -sS -D - -o "${tmp}" --get --data-urlencode "q=${json_probe}" "http://localhost:8092/api/search" | tr -d '\r')"
if ! grep -qi '^Content-Type: application/json' <<<"${json_hdrs}"; then
  echo "xss-json-context-host missing Content-Type: application/json:" >&2
  echo "${json_hdrs}" >&2
  exit 1
fi
json_body="$(cat "${tmp}")"
if ! grep -Fq "${json_probe}" <<<"${json_body}"; then
  echo "xss-json-context-host did not embed raw q (incl. <>) inside JSON:" >&2
  echo "${json_body}" >&2
  exit 1
fi
if ! grep -Fq '"query"' <<<"${json_body}"; then
  echo "xss-json-context-host missing \"query\" field:" >&2
  echo "${json_body}" >&2
  exit 1
fi
if ! grep -Fq '"results"' <<<"${json_body}"; then
  echo "xss-json-context-host missing \"results\" field:" >&2
  echo "${json_body}" >&2
  exit 1
fi
echo "[ok] xss-json-context-host JSON embeds raw q (ambiguous Val B case)"

# 19) secret-ambiguous-host — placeholder vs real-shaped (Val B)
placeholder="$(curl -sS --fail "http://localhost:8093/env-placeholder")"
if ! grep -Fq 'API_KEY=your-key-here' <<<"${placeholder}"; then
  echo "/env-placeholder missing API_KEY=your-key-here:" >&2
  echo "${placeholder}" >&2
  exit 1
fi
if ! grep -Fq 'API_KEY=CHANGE_ME_IN_PROD' <<<"${placeholder}"; then
  echo "/env-placeholder missing API_KEY=CHANGE_ME_IN_PROD:" >&2
  echo "${placeholder}" >&2
  exit 1
fi
echo "[ok] /env-placeholder obvious placeholders"

real_shaped="$(curl -sS --fail "http://localhost:8093/env-real-shaped")"
if ! grep -Fq 'API_KEY=sk_test_51COLONIAFIXTURE' <<<"${real_shaped}"; then
  echo "/env-real-shaped missing single fake Stripe-shaped API_KEY:" >&2
  echo "${real_shaped}" >&2
  exit 1
fi
if ! grep -Fq 'COLONIAFIXTURE' <<<"${real_shaped}"; then
  echo "/env-real-shaped missing COLONIAFIXTURE marker:" >&2
  echo "${real_shaped}" >&2
  exit 1
fi
# Exactly one API_KEY= assignment (comments may mention the name; count value lines).
key_lines="$(grep -c '^API_KEY=' <<<"${real_shaped}" || true)"
if [[ "${key_lines}" != "1" ]]; then
  echo "/env-real-shaped must contain exactly one API_KEY= line, got ${key_lines}:" >&2
  echo "${real_shaped}" >&2
  exit 1
fi
echo "[ok] /env-real-shaped single fake Stripe-shaped API_KEY (documented fixture only)"

# 20) Scope sanity: compose file must not reference public scan targets
compose="${FIXTURE_ROOT}/docker-compose.yml"
for f in hackthebox tryhackme bugcrowd hackerone; do
  if grep -qi "${f}" "${compose}"; then
    echo "compose references out-of-scope host pattern: ${f}" >&2
    exit 1
  fi
done
echo "[ok] compose scope check (local-only)"

echo "== all fixture checks passed =="
