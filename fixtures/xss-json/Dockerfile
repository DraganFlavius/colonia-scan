# =============================================================================
# Colonia xss-json-context-host — AMBIGUOUS JSON reflection (Val B triage).
#
# /api/search?q= returns application/json with q embedded as a JSON string.
# < and > survive unescaped (JSON does not require escaping them). Whether
# that is XSS depends on an unobservable client consumer — not decidable
# from the server response alone. Local / CI only. Never publish this port.
# =============================================================================

FROM python:3.12-alpine

WORKDIR /app
COPY server.py /app/server.py

ENV PORT=8080

EXPOSE 8080
CMD ["python", "/app/server.py"]
