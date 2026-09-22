# =============================================================================
# INTENTIONAL LOCAL-ONLY SSTI + SQLi FIXTURE (CWE-1336 / classic SQLi)
# =============================================================================
#
# This image builds TWO Flask apps from the same tree:
#   MODE=vulnerable → render_template_string(f"Hello {name}")
#                     (name is interpolated into the template SOURCE — textbook
#                     Jinja2 SSTI). Colonia's detector must ONLY ever send safe
#                     arithmetic markers such as {{7*7}} against this host —
#                     never anything resembling an actual exploitation payload
#                     (no os/popen/config/class/mro/etc.).
#   MODE=safe        → render_template_string("Hello {{ name }}", name=name)
#                     (parameterized; {{7*7}} in name renders literally).
#
# Same image also always exposes SQLite-backed product routes (path is the
# control — both MODE hosts serve both endpoints):
#   /product?id=       → f"SELECT … WHERE id = {id}"  (INTENTIONAL SQLi)
#   /product-safe?id=  → parameterized ? placeholder   (control)
#
# SCOPE: docker-compose ports 8088 / 8089 on localhost / CI runners only.
# Never publish these ports. Never deploy this image outside the lab.
# =============================================================================

FROM python:3.12-alpine

WORKDIR /app

# Pin Flask; Jinja2 comes in as Flask's dependency.
RUN pip install --no-cache-dir "Flask==3.0.3"

COPY app.py /app/app.py

ENV MODE=safe
ENV PORT=8080
ENV FLASK_APP=app.py

EXPOSE 8080
CMD ["python", "/app/app.py"]
