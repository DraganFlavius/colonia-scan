#!/bin/sh
# Fail closed: sqlmapapi must never listen without basic auth on this fixture.
set -eu

if [ -z "${SQLMAP_API_USERNAME:-}" ] || [ -z "${SQLMAP_API_PASSWORD:-}" ]; then
  echo "sqlmap-api-host: SQLMAP_API_USERNAME and SQLMAP_API_PASSWORD are required" >&2
  exit 1
fi

exec python sqlmapapi.py -s \
  -H "${SQLMAP_API_HOST}" \
  -p "${SQLMAP_API_PORT}" \
  --username "${SQLMAP_API_USERNAME}" \
  --password "${SQLMAP_API_PASSWORD}"
