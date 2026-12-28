#!/usr/bin/env bash
# Writes a kubeconfig for the `goose-launcher` service account, which may start, attach
# to and delete sandbox pods and nothing else. Use it as GOOSE_SANDBOX_KUBECONFIG so the
# launcher does not run with an administrator's access. The token expires; rerun to renew.
#
#   GOOSE_SANDBOX_ADMIN_KUBECONFIG  admin kubeconfig (default: ~/.config/goose-sandbox/kubeconfig)
#   GOOSE_SANDBOX_KUBE_CONTEXT      context in it (default: k3d-goose-sandbox)
#   GOOSE_SANDBOX_TOKEN_DURATION    token lifetime (default: 24h)
set -euo pipefail
config=${GOOSE_SANDBOX_CONFIG_DIR:-$HOME/.config/goose-sandbox}
admin=${GOOSE_SANDBOX_ADMIN_KUBECONFIG:-$config/kubeconfig}
context=${GOOSE_SANDBOX_KUBE_CONTEXT:-k3d-goose-sandbox}
out=${1:-$config/launcher.kubeconfig}
k() { kubectl --kubeconfig "$admin" --context "$context" "$@"; }

cluster=$(k config view --raw --minify -o jsonpath='{.clusters[0].name}')
server=$(k config view --raw --minify -o jsonpath='{.clusters[0].cluster.server}')
ca=$(k config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
token=$(k --namespace goose-parent create token goose-launcher --duration "${GOOSE_SANDBOX_TOKEN_DURATION:-24h}")

umask 077
cat >"$out" <<KUBECONFIG
apiVersion: v1
kind: Config
clusters:
  - name: $cluster
    cluster: {server: "$server", certificate-authority-data: "$ca"}
users:
  - name: goose-launcher
    user: {token: "$token"}
contexts:
  - name: $context
    context: {cluster: $cluster, user: goose-launcher, namespace: goose-sandbox}
current-context: $context
KUBECONFIG
echo "wrote $out"
