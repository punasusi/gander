#!/usr/bin/env bash
# Deploys the router and the sandbox network lockdown to a cluster.
#
# The cluster is always named explicitly; this script never uses the default context.
#   GOOSE_SANDBOX_KUBECONFIG    kubeconfig file (default: ~/.config/goose-sandbox/kubeconfig)
#   GOOSE_SANDBOX_KUBE_CONTEXT  context in it (default: k3d-goose-sandbox)
#   GOOSE_SANDBOX_CONFIG_DIR    holds router.toml and secrets/ (default: ~/.config/goose-sandbox)
#   GOOSE_SANDBOX_K3D_CLUSTER   if set, images are imported into this k3d cluster
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
config=${GOOSE_SANDBOX_CONFIG_DIR:-$HOME/.config/goose-sandbox}
kubeconfig=${GOOSE_SANDBOX_KUBECONFIG:-$config/kubeconfig}
context=${GOOSE_SANDBOX_KUBE_CONTEXT:-k3d-goose-sandbox}
k() { kubectl --kubeconfig "$kubeconfig" --context "$context" "$@"; }

[ -f "$config/router.toml" ] || { echo "missing $config/router.toml" >&2; exit 1; }

(cd "$here/../router" && cargo build --release --quiet)
build=$(mktemp -d); trap 'rm -rf "$build"' EXIT
cp "$here/../router/target/release/goose-sandbox-router" "$here/../router/Dockerfile" "$build/"
docker build -q -t goose-sandbox-router:latest "$build" >/dev/null

(cd "$here/../spawner" && cargo build --release --quiet)
cp "$here/../spawner/target/release/goose-sandbox-spawner" "$build/"
docker build -q -t goose-sandbox-spawner:latest -f "$here/../Dockerfile.spawner" "$build" >/dev/null

if [ -n "${GOOSE_SANDBOX_K3D_CLUSTER:-}" ]; then
  k3d image import -c "$GOOSE_SANDBOX_K3D_CLUSTER" goose-sandbox-router:latest goose-sandbox-spawner:latest \
    ${GOOSE_SANDBOX_IMAGE:-goose-sandbox-claude:latest} >/dev/null
fi

k apply -f "$here/router.yaml" >/dev/null
k apply -f "$here/spawner.yaml" >/dev/null
k -n goose-spawner rollout restart deployment/goose-spawner >/dev/null
k -n goose-router create configmap goose-router-config --from-file=router.toml="$config/router.toml" \
  --dry-run=client -o yaml | k apply -f - >/dev/null
# Made once and kept: the router's certificate authority has to stay the same across
# restarts for running sandboxes to go on trusting it.
if [ ! -s "$config/secrets/router-authority-key" ]; then
  (umask 077 && "$here/../router/target/release/goose-sandbox-router" --new-authority-key \
    >"$config/secrets/router-authority-key")
fi
k -n goose-router create secret generic goose-router-secrets --from-file="$config/secrets" \
  --dry-run=client -o yaml | k apply -f - >/dev/null
if [ -n "${GOOSE_SANDBOX_K3D_CLUSTER:-}" ] && docker image inspect goose-parent:latest >/dev/null 2>&1; then
  # The parent goose, limited to DNS, the Kubernetes API and the host's model gateway.
  k3d image import -c "$GOOSE_SANDBOX_K3D_CLUSTER" goose-parent:latest >/dev/null
  k apply -f "$here/code-pvc-k3d.yaml" >/dev/null
  k apply -f "$here/parent.yaml" >/dev/null
  cidr=$(docker network inspect "k3d-$GOOSE_SANDBOX_K3D_CLUSTER" --format '{{(index .IPAM.Config 0).Subnet}}')
  sed "s|K3D_NETWORK_CIDR|$cidr|" "$here/parent-netpol-k3d.yaml" | k apply -f - >/dev/null
  k -n goose-parent rollout restart deployment/goose-parent >/dev/null
  k -n goose-parent rollout status deployment/goose-parent --timeout=120s >/dev/null
fi

k -n goose-router rollout restart deployment/goose-router >/dev/null
k -n goose-router rollout status deployment/goose-router --timeout=120s
echo "router: http://$(k -n goose-router get service goose-router -o jsonpath='{.spec.clusterIP}'):8080"
