# Egress router for sandboxed subagents. Config and secrets are mounted, never baked in.
ARG BASE=ubuntu:25.10
FROM ${BASE}
# For routes over SSH: the client, and a name for the user the router runs as, which the
# client will not start without.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 65532 --no-create-home --home-dir /nonexistent --shell /bin/sh router
COPY goose-sandbox-router /usr/local/bin/goose-sandbox-router
EXPOSE 8080
ENTRYPOINT ["goose-sandbox-router", "/etc/goose-sandbox/router.toml"]
