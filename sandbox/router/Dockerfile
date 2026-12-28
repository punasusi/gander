# Egress router for sandboxed subagents. Config and secrets are mounted, never baked in.
ARG BASE=ubuntu:25.10
FROM ${BASE}
COPY goose-sandbox-router /usr/local/bin/goose-sandbox-router
EXPOSE 8080
ENTRYPOINT ["goose-sandbox-router", "/etc/goose-sandbox/router.toml"]
