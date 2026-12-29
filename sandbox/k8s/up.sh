#!/usr/bin/env bash
# Deploys the router, the spawner, the sandbox network lockdown and the parent goose to
# a cluster. Without a registry the images are built here, which suits local k3d; with
# one they are taken from it, as on a real cluster.
#
# The cluster is always named explicitly; this script never uses the default context.
#   GOOSE_SANDBOX_KUBECONFIG    kubeconfig file (default: ~/.config/goose-sandbox/kubeconfig)
#   GOOSE_SANDBOX_KUBE_CONTEXT  context in it (default: k3d-goose-sandbox)
#   GOOSE_SANDBOX_CONFIG_DIR    holds router.toml and secrets/ (default: ~/.config/goose-sandbox)
#   GOOSE_SANDBOX_K3D_CLUSTER   if set, images are imported into this k3d cluster
#   GOOSE_SANDBOX_REGISTRY      take images from here instead of building them, such as
#                               ghcr.io/OWNER (see .github/workflows/sandbox-images.yml)
#   GOOSE_SANDBOX_TAG           image tag to deploy from the registry (default: latest)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
config=${GOOSE_SANDBOX_CONFIG_DIR:-$HOME/.config/goose-sandbox}
kubeconfig=${GOOSE_SANDBOX_KUBECONFIG:-$config/kubeconfig}
context=${GOOSE_SANDBOX_KUBE_CONTEXT:-k3d-goose-sandbox}
k() { kubectl --kubeconfig "$kubeconfig" --context "$context" "$@"; }

[ -f "$config/router.toml" ] || { echo "missing $config/router.toml" >&2; exit 1; }

registry=${GOOSE_SANDBOX_REGISTRY:-}
tag=${GOOSE_SANDBOX_TAG:-latest}
# The manifests name local images; with a registry they are pointed there.
manifest() {
  if [ -n "$registry" ]; then
    sed -E "s#(goose-(sandbox-router|sandbox-spawner|sandbox-claude|parent)):latest#$registry/\\1:$tag#" "$1"
  else
    cat "$1"
  fi
}

if [ -z "$registry" ]; then
  (cd "$here/../router" && cargo build --release --quiet)
  build=$(mktemp -d); trap 'rm -rf "$build"' EXIT
  cp "$here/../router/target/release/goose-sandbox-router" "$here/../router/Dockerfile" "$build/"
  docker build -q -t goose-sandbox-router:latest "$build" >/dev/null

  (cd "$here/../spawner" && cargo build --release --quiet)
  cp "$here/../spawner/target/release/goose-sandbox-spawner" "$build/"
  docker build -q -t goose-sandbox-spawner:latest -f "$here/../Dockerfile.spawner" "$build" >/dev/null
  new_authority_key() { "$here/../router/target/release/goose-sandbox-router" --new-authority-key; }
else
  new_authority_key() {
    docker run --rm --entrypoint goose-sandbox-router "$registry/goose-sandbox-router:$tag" --new-authority-key
  }
fi

if [ -n "${GOOSE_SANDBOX_K3D_CLUSTER:-}" ] && [ -z "$registry" ]; then
  k3d image import -c "$GOOSE_SANDBOX_K3D_CLUSTER" goose-sandbox-router:latest goose-sandbox-spawner:latest \
    ${GOOSE_SANDBOX_IMAGE:-goose-sandbox-claude:latest} >/dev/null
fi

manifest "$here/router.yaml" | k apply -f - >/dev/null
manifest "$here/spawner.yaml" | k apply -f - >/dev/null
k -n goose-spawner rollout restart deployment/goose-spawner >/dev/null
k -n goose-router create configmap goose-router-config --from-file=router.toml="$config/router.toml" \
  --dry-run=client -o yaml | k apply -f - >/dev/null
# Made once and kept: the router's certificate authority has to stay the same across
# restarts for running sandboxes to go on trusting it.
if [ ! -s "$config/secrets/router-authority-key" ]; then
  (umask 077 && new_authority_key >"$config/secrets/router-authority-key")
fi
k -n goose-router create secret generic goose-router-secrets --from-file="$config/secrets" \
  --dry-run=client -o yaml | k apply -f - >/dev/null
if [ -n "${GOOSE_SANDBOX_K3D_CLUSTER:-}" ] &&
  { [ -n "$registry" ] || docker image inspect goose-parent:latest >/dev/null 2>&1; }; then
  # On k3d the code volume is a stand-in, and the parent's model gateway is on the host.
  [ -n "$registry" ] || k3d image import -c "$GOOSE_SANDBOX_K3D_CLUSTER" goose-parent:latest >/dev/null
  k apply -f "$here/parent-netpol.yaml" >/dev/null
  k apply -f "$here/code-pvc-k3d.yaml" >/dev/null
  cidr=$(docker network inspect "k3d-$GOOSE_SANDBOX_K3D_CLUSTER" --format '{{(index .IPAM.Config 0).Subnet}}')
  # k3d gives the host the name host.k3d.internal when it starts the cluster, and the
  # name is lost when the machine restarts under it. The parent's gateway is reached by
  # that name, so it is put back.
  hosts=$(k -n kube-system get configmap coredns -o jsonpath='{.data.NodeHosts}')
  if ! grep -q ' host\.k3d\.internal$' <<<"$hosts"; then
    gateway=$(docker network inspect "k3d-$GOOSE_SANDBOX_K3D_CLUSTER" --format '{{(index .IPAM.Config 0).Gateway}}')
    k -n kube-system patch configmap coredns --type merge \
      -p "$(jq -n --arg hosts "$hosts"$'\n'"$gateway host.k3d.internal"$'\n' '{data: {NodeHosts: $hosts}}')" >/dev/null
  fi
  sed "s|K3D_NETWORK_CIDR|$cidr|" "$here/parent-netpol-k3d.yaml" | k apply -f - >/dev/null
  manifest "$here/parent.yaml" | k apply -f - >/dev/null
  k -n goose-parent rollout restart deployment/goose-parent >/dev/null
  k -n goose-parent rollout status deployment/goose-parent --timeout=120s >/dev/null
elif [ -n "$registry" ]; then
  # Elsewhere the claim `goose-code` must exist, and parent.yaml's model settings must
  # suit the cluster: see the gateway route in router.example.toml.
  k apply -f "$here/parent-netpol.yaml" >/dev/null
  manifest "$here/parent.yaml" | k apply -f - >/dev/null
fi

k -n goose-router rollout restart deployment/goose-router >/dev/null
k -n goose-router rollout status deployment/goose-router --timeout=120s
echo "router: http://$(k -n goose-router get service goose-router -o jsonpath='{.spec.clusterIP}'):8080"
