# =============================================================================
# Colonia XSS reflection fixtures — good (escaped) vs bad (raw echo).
#
# MODE=good  → html.escape(q) before embedding in the HTML body
# MODE=bad   → q echoed completely unescaped (INTENTIONAL XSS sink)
#
# Local / CI only. Never publish these ports.
# =============================================================================

FROM python:3.12-alpine

WORKDIR /app
COPY server.py /app/server.py

ENV MODE=good
ENV PORT=8080

EXPOSE 8080
CMD ["python", "/app/server.py"]
