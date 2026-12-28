#!/usr/bin/env bash
# Starts the egress router and the internal network that sandboxes attach to.
# Sandboxes on that network can reach the router and nothing else.
#
#   GOOSE_SANDBOX_CONFIG_DIR  holds router.toml and secrets/ (default: ~/.config/goose-sandbox)
#   GOOSE_SANDBOX_NETWORK     internal network name (default: goose-sandbox)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
runtime=${GOOSE_SANDBOX_RUNTIME:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
config=${GOOSE_SANDBOX_CONFIG_DIR:-$HOME/.config/goose-sandbox}
network=${GOOSE_SANDBOX_NETWORK:-goose-sandbox}
image=goose-sandbox-router:latest
name=goose-router

[ -f "$config/router.toml" ] || { echo "missing $config/router.toml (see router/router.example.toml)" >&2; exit 1; }
mkdir -p "$config/secrets" && chmod 700 "$config/secrets"

(cd "$here/router" && cargo build --release --quiet)
context=$(mktemp -d); trap 'rm -rf "$context"' EXIT
cp "$here/router/target/release/goose-sandbox-router" "$here/router/Dockerfile" "$context/"
"$runtime" build -q -t "$image" "$context" >/dev/null

"$runtime" network inspect "$network" >/dev/null 2>&1 || "$runtime" network create --internal "$network" >/dev/null
"$runtime" rm -f "$name" >/dev/null 2>&1 || true
# Starts on the default network for its own egress, then joins the internal one.
"$runtime" run -d --name "$name" --restart unless-stopped \
  --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --security-opt no-new-privileges \
  --volume "$config/router.toml:/etc/goose-sandbox/router.toml:ro" \
  --volume "$config/secrets:/secrets:ro" \
  "$image" >/dev/null
"$runtime" network connect "$network" "$name"
echo "router up: http://$name:8080 on network '$network' (audit log: $runtime logs $name)"
