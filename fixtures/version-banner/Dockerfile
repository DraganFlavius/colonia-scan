# =============================================================================
# Version-banner fixtures — Server: header only, NO real old software.
#
# Same spirit as the Milestone 1 dangling-CNAME fixture: a minimal server
# that serves a trivial page while advertising a specific Server: string
# so Colonia can exercise fingerprint extraction + CVE matching without
# ever running software that is actually vulnerable, even locally.
#
# SERVER_BANNER selects the advertised string (see SOURCE.txt).
# =============================================================================

FROM python:3.12-alpine

WORKDIR /app
COPY server.py /app/server.py

ENV SERVER_BANNER="Apache/2.4.68 (Unix)"
ENV PORT=8080

EXPOSE 8080
CMD ["python", "/app/server.py"]
