# Image for sandboxed goose subagents. Holds no credentials.
# The base must have a glibc at least as new as the machine that built the goose binary.
ARG BASE=ubuntu:25.10
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git curl ripgrep patch \
 && rm -rf /var/lib/apt/lists/*
COPY goose /usr/local/bin/goose
ENV GOOSE_DISABLE_KEYRING=1 \
    GOOSE_TELEMETRY_OFF=1
WORKDIR /workspace
ENV GOOSE_SANDBOX_AGENT_CMD="goose acp --with-builtin developer"
CMD ["goose", "acp", "--with-builtin", "developer"]
