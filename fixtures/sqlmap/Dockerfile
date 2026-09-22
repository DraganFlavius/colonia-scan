# =============================================================================
# LOCAL-ONLY sqlmap REST API (sqlmapapi) FOR COLONIA FIXTURES
# =============================================================================
#
# Built from the official sqlmap source at a pinned stable release — NOT a
# random third-party Docker Hub image. sqlmap itself is not the vulnerability
# under test; it is an external scanner Colonia will wrap later. Treat its
# exposure surface like Redis/Mongo fixtures: local/CI only, authenticated,
# never published beyond the developer machine / CI runner.
#
# Pin: GitHub release tag 1.10 ("Tiarsus Helexina", published 2026-01-01),
# commit ea8c6bdb63a3b2da1584f328836eb0d28116f7c4. Verified via
# repos/sqlmapproject/sqlmap/releases/latest and git/refs/tags/1.10.
# =============================================================================

FROM python:3-slim

ARG SQLMAP_REF=1.10
ARG SQLMAP_COMMIT=ea8c6bdb63a3b2da1584f328836eb0d28116f7c4

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt

# Shallow clone of the pinned tag, then assert the commit SHA so a retagged
# upstream cannot silently drift the fixture.
RUN git clone --depth 1 --branch "${SQLMAP_REF}" \
        https://github.com/sqlmapproject/sqlmap.git sqlmap \
    && cd sqlmap \
    && test "$(git rev-parse HEAD)" = "${SQLMAP_COMMIT}"

WORKDIR /opt/sqlmap

ENV SQLMAP_API_HOST=0.0.0.0
ENV SQLMAP_API_PORT=8775
# Credentials MUST be supplied at runtime (compose env_file). Fail closed
# in entrypoint.sh if either is empty — never start an open API.
ENV SQLMAP_API_USERNAME=
ENV SQLMAP_API_PASSWORD=

EXPOSE 8775

COPY entrypoint.sh /entrypoint.sh
# Defense in depth: strip any CR that survived a Windows checkout so the
# shebang remains a real /bin/sh path (CRLF → "no such file or directory").
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
