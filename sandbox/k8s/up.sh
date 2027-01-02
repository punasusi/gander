#!/usr/bin/env bash
# Deploys the router, the spawner, the sandbox network lockdown and the parent goose to
# a cluster. Without a registry the images are built here, which suits local k3d; with
# one they are taken from it, as on a real cluster.
#
# The cluster is always named explicitly; this script never uses the default context.
#   GOOSE_SANDBOX_KUBECONFIG    kubeconfig file (default: ~/.config/goose-sandbox/kubeconfig)
#   GOOSE_SANDBOX_KUBE_CONTEXT  context in it (default: k3d-goose-sandbox)
#   GOOSE_SANDBOX_CONFIG_DIR    holds router.toml (default: ~/.config/goose-sandbox)
#                               and, if wanted, a folder routes.d of more route files
#   GOOSE_SANDBOX_SECRETS_FROM_FILES  1: for a throwaway cluster, make the Secrets from
#                               plain files in <config>/secrets. Otherwise they must be in
#                               the cluster already (SECRETS.md) and are only checked.
#   GOOSE_SANDBOX_K3D_CLUSTER   if set, images are imported into this k3d cluster
#   GOOSE_SANDBOX_REGISTRY      take images from here instead of building them, such as
#                               ghcr.io/OWNER (see .github/workflows/sandbox-images.yml)
#   GOOSE_SANDBOX_TAG           image tag to deploy from the registry (default: latest)
#   GOOSE_SANDBOX_NODE          run everything, sandboxes included, on this node only,
#                               whatever its taints
#   GOOSE_SANDBOX_ANY_NODE      1: sandboxes prefer GOOSE_SANDBOX_NODE but may run on any
#                               node. A build cache must then be on storage that every
#                               node can mount (GOOSE_SANDBOX_BUILD_CACHE_CLASS).
#   GOOSE_SANDBOX_ROUTER_NODE   run the router on this node instead
#   GOOSE_SANDBOX_GATEWAY_ROUTE the router route (its prefix, without the slash) to the
#                               model sandboxes use by default. Without it every
#                               sandbox uses the subscription route, `anthropic`.
#   GOOSE_SANDBOX_MODELS        the model of each tier a task may ask for, such as
#                               `small=NAME,standard=NAME,large=NAME`
#   GOOSE_SANDBOX_SUBSCRIPTION_JOBS  names of the jobs whose sandboxes may use the
#                               subscription, comma separated (default: none)
#   GOOSE_SANDBOX_OPEN_JOBS     names of the jobs whose sandboxes may reach hosts the
#                               router has no route for (default: none)
#   GOOSE_SANDBOX_CODE_JOBS     names of the jobs whose sandboxes may read the whole code
#                               volume at /code (default: none). Needs the code volume
#                               to be a folder on a node (GOOSE_SANDBOX_CODE_HOST_PATH).
#   GOOSE_SANDBOX_TOOLS         tool servers a sandbox may be given, each a route of
#                               the router, with the jobs that may have it:
#                               `route=job|job,route=*`
#   GOOSE_SANDBOX_HOSTS         machines outside the cluster that work may be sent to in
#                               place of a sandbox, space separated. Each needs its
#                               token as a key of that name in the Secret
#                               `goose-spawner-hosts` (namespace goose-spawner) and a
#                               runner (goose-host-runner) that dials in to the
#                               node port this script prints. Work only goes there for
#                               the jobs in GOOSE_SANDBOX_HOST_JOBS, and only once the
#                               client namespace has approved it (spawner port 8092).
#   GOOSE_SANDBOX_HOST_JOBS     names of the jobs that may run on a host (default: none)
#   GOOSE_SANDBOX_SSH_JOBS      names of the jobs whose sandboxes may be given machines to
#                               reach over SSH, through the router's `[ssh]` (default:
#                               none). Its keys are the Secret `fleet-ssh`, see SECRETS.md
#   GOOSE_SANDBOX_ONLY          `router` or `spawner`: update that one alone, from the
#                               registry, and leave the parent running. For a change
#                               to the router's configuration or image, or to the
#                               spawner's or the sandbox's image.
#   GOOSE_SANDBOX_FORCE         1: deploy although work is going on. A deploy restarts the
#                               router and spawner, and the parent when its image or
#                               settings change, which ends running tasks and, unless
#                               /workspace is a volume, empties it.
#   GOOSE_SANDBOX_WORKSPACE_SIZE  keep the parent's /workspace on a volume of this size,
#                               such as 50Gi, from the default storage class, so that
#                               working copies and sessions outlast the parent pod
#   GOOSE_SANDBOX_MAX           how many sandboxes may run at once (default: 10). The quota
#                               allows that many at their full limits.
#   GOOSE_SANDBOX_BUILD_CACHE_SIZE  keep a build cache of this size, such as 20Gi, that
#                               every sandbox starts from: a job fills it every few
#                               hours from the Go modules in the code folder. Needs
#                               GOOSE_SANDBOX_CODE_HOST_PATH.
#   GOOSE_SANDBOX_BUILD_CACHE_CLASS  the storage class of a new build cache, which must
#                               allow mounting from many nodes at once (default: the
#                               cluster's default class, on one node)
#   GOOSE_SANDBOX_CODE_SIZE     make the code volume `goose-code` at this size, such as
#                               20Gi, if it does not exist; something else fills it
#   GOOSE_SANDBOX_CODE_HOST_PATH  or make it this folder on GOOSE_SANDBOX_NODE, which
#                               another namespace can then be given too:
#   GOOSE_SANDBOX_CODE_WRITER_NAMESPACE  gets a claim `goose-code` on the same folder, for
#                               whatever keeps the code up to date; it must run on that node
#   GOOSE_SANDBOX_PUSH_FORKS    hosts where the parent pushes to a fork, as goose-push's
#                               GOOSE_PUSH_FORKS: `host=owner`, space separated
#   GOOSE_SANDBOX_CLIENT_BUSY_SELECTOR  pods in the client namespace with these labels,
#                               such as `job=coding`, are work a deploy would end
#   GOOSE_SANDBOX_CLIENT_NAMESPACE  may call the parent's ACP server; it needs the
#                               server's key as a Secret `goose-serve` of its own
#   GOOSE_SANDBOX_CLIENT_SERVICE_ACCOUNT  in that namespace, may also open a shell in the
#                               parent pod (kubectl exec)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
config=${GOOSE_SANDBOX_CONFIG_DIR:-$HOME/.config/goose-sandbox}
kubeconfig=${GOOSE_SANDBOX_KUBECONFIG:-$config/kubeconfig}
context=${GOOSE_SANDBOX_KUBE_CONTEXT:-k3d-goose-sandbox}
k() { kubectl --kubeconfig "$kubeconfig" --context "$context" "$@"; }

[ -f "$config/router.toml" ] || { echo "missing $config/router.toml" >&2; exit 1; }

only=${GOOSE_SANDBOX_ONLY:-}
case $only in
  "" | router | spawner) ;;
  *) echo "GOOSE_SANDBOX_ONLY is router or spawner, not '$only'" >&2; exit 1 ;;
esac

# Work that a deploy would cut short: sandboxes; the parent talking to its model or
# writing to its sessions in the last five minutes, which is all that shows of a turn
# on its ACP server; a goose at work in the parent beside that server, which is also how
# work waiting for a sandbox or for approval on a host shows; and working copies with
# files changed in the last five minutes. A session on the server that sits idle between
# two prompts is not seen, and loses nothing: its history is kept on the volume.
# Restarting the spawner alone only matters to sandboxes; the router alone, to them and
# to a parent in mid-conversation.
if [ "${GOOSE_SANDBOX_FORCE:-}" != 1 ] && k -n goose-parent get deployment goose-parent >/dev/null 2>&1; then
  busy=()
  sandboxes=$(k -n goose-sandbox get pods --field-selector=status.phase=Running --no-headers 2>/dev/null | wc -l)
  [ "$sandboxes" -eq 0 ] || busy+=("$sandboxes sandbox(es) running")
  if [ "$only" != spawner ]; then
    calls=$(k -n goose-router logs deployment/goose-router --since=5m 2>/dev/null | grep -c '"route":"gateway"' || true)
    [ "$calls" -eq 0 ] || busy+=("$calls model call(s) by the parent in the last five minutes")
    sessions=$(k -n goose-parent exec deployment/goose-parent -c serve -- \
      sh -c 'find "${XDG_DATA_HOME:-$HOME/.local/share}/goose/sessions" -type f -mmin -5 2>/dev/null | wc -l' 2>/dev/null || true)
    [ "${sessions:-0}" -eq 0 ] || busy+=("a session on the parent's ACP server was active in the last five minutes")
  fi
  if [ -n "${GOOSE_SANDBOX_CLIENT_BUSY_SELECTOR:-}" ] && [ -n "${GOOSE_SANDBOX_CLIENT_NAMESPACE:-}" ]; then
    jobs=$(k -n "$GOOSE_SANDBOX_CLIENT_NAMESPACE" get pods -l "$GOOSE_SANDBOX_CLIENT_BUSY_SELECTOR" \
      --field-selector=status.phase=Running --no-headers 2>/dev/null | wc -l)
    [ "$jobs" -eq 0 ] || busy+=("$jobs job(s) of the client running")
  fi
  if [ -z "$only" ]; then
    # shellcheck disable=SC2016
    at_work='n=0; for p in /proc/[0-9]*; do c=$(tr "\0" " " <"$p/cmdline" 2>/dev/null) || continue
      case $c in "sh -c "* | "goose serve "* | "tini "*) ;; goose\ * | */goose\ * | *goose-sandbox-acp*) n=$((n + 1)) ;; esac
      done; echo "$n"'
    working=0
    for container in goose serve; do
      found=$(k -n goose-parent exec deployment/goose-parent -c "$container" -- sh -c "$at_work" 2>/dev/null || true)
      working=$((working + ${found:-0}))
    done
    [ "$working" -eq 0 ] || busy+=("$working goose process(es) at work in the parent")
    # shellcheck disable=SC2016
    changed='for d in /workspace/*/; do [ -z "$(find "$d" -mmin -5 -print -quit 2>/dev/null)" ] || printf "%s " "${d%/}"; done'
    recent=$(k -n goose-parent exec deployment/goose-parent -c goose -- sh -c "$changed" 2>/dev/null || true)
    [ -z "$recent" ] || busy+=("working copies with files changed in the last five minutes: $recent")
  fi
  if [ "${#busy[@]}" -gt 0 ]; then
    echo "The parent goose looks busy; deploying now would end that work:" >&2
    printf '  %s\n' "${busy[@]}" >&2
    echo "Wait, or set GOOSE_SANDBOX_FORCE=1." >&2
    exit 1
  fi
fi

registry=${GOOSE_SANDBOX_REGISTRY:-}
tag=${GOOSE_SANDBOX_TAG:-latest}
node=${GOOSE_SANDBOX_NODE:-}
# The manifests name local images and no node; with a registry or a node they are
# pointed there.
manifest() {
  local images=() placement=()
  [ -z "$registry" ] ||
    images=(-e "s#(goose-(sandbox-router|sandbox-spawner|sandbox-claude|parent)):latest#$registry/\\1:$tag#")
  local on=$node
  case $1 in */router.yaml) on=${GOOSE_SANDBOX_ROUTER_NODE:-$node} ;; esac
  [ -z "$node" ] || placement=(
    -e "s#^    spec:\$#&\n      nodeSelector: {kubernetes.io/hostname: $on}\n      tolerations: [{operator: Exists}]#"
    -e "s#^( *)- \\{name: GOOSE_SPAWNER_IMAGE,.*#&\n\\1- {name: GOOSE_SPAWNER_${GOOSE_SANDBOX_ANY_NODE:+PREFERRED_}NODE, value: \"$node\"}#"
  )
  local most=${GOOSE_SANDBOX_MAX:-10} workspace=() cached=() host_files="" host
  for host in ${GOOSE_SANDBOX_HOSTS:-}; do host_files+="${host_files:+,}$host=/hosts/$host"; done
  # With a build cache: its claim and the code's in the sandboxes' namespace, one more
  # pod for the job that fills it, and the spawner told to mount it.
  if [ -n "${GOOSE_SANDBOX_BUILD_CACHE_SIZE:-}" ]; then
    most=$((most + 1))
    cached=(
      -e "s#^(    persistentvolumeclaims: )\"0\"#\\1\"2\"#"
      -e "s#^( *)- \\{name: GOOSE_SPAWNER_IMAGE,.*#&\n\\1- {name: GOOSE_SPAWNER_CACHE_CLAIM, value: goose-build-cache}#"
    )
  fi
  [ -z "${GOOSE_SANDBOX_WORKSPACE_SIZE:-}" ] || workspace=(
    -e "s#\\{name: workspace, emptyDir: .*#{name: workspace, persistentVolumeClaim: {claimName: goose-workspace}}#"
    # Its sessions go there too, so that a client can load one again after a restart.
    -e "s#^( *)- \\{name: HOME, value: /home/goose\\}#&\n\\1- {name: XDG_DATA_HOME, value: /workspace/.goose}#"
  )
  sed -E -e "s#^(    pods: )\"10\"#\\1\"$most\"#" -e "s#^(    limits\\.cpu: )\"20\"#\\1\"$((most * 2))\"#" \
    -e "s#^(    limits\\.memory: )40Gi#\\1$((most * 4))Gi#" \
    -e "s#^(    limits\\.ephemeral-storage: )120Gi#\\1$((most * 12))Gi#" \
    "${cached[@]}" \
    -e "s#(name: GOOSE_PUSH_FORKS, value: )\"\"#\\1\"${GOOSE_SANDBOX_PUSH_FORKS:-}\"#" \
    -e "s#(name: GOOSE_SPAWNER_GATEWAY_ROUTE, value: )\"\"#\\1\"${GOOSE_SANDBOX_GATEWAY_ROUTE:-}\"#" \
    -e "s#(name: GOOSE_SPAWNER_MODELS, value: )\"\"#\\1\"${GOOSE_SANDBOX_MODELS:-}\"#" \
    -e "s#(name: GOOSE_SPAWNER_SUBSCRIPTION_JOBS, value: )\"\"#\\1\"${GOOSE_SANDBOX_SUBSCRIPTION_JOBS:-}\"#" \
    -e "s#(name: GOOSE_SPAWNER_OPEN_JOBS, value: )\"\"#\\1\"${GOOSE_SANDBOX_OPEN_JOBS:-}\"#" \
    -e "s#(name: GOOSE_SPAWNER_CODE_JOBS, value: )\"\"#\\1\"${GOOSE_SANDBOX_CODE_JOBS:-}\"#" \
    -e "s#(name: GOOSE_SPAWNER_CODE_CLAIM, value: )\"\"#\\1\"${GOOSE_SANDBOX_CODE_JOBS:+goose-code}\"#" \
    -e "s#(name: GOOSE_SPAWNER_TOOLS, value: )\"\"#\\1\"${GOOSE_SANDBOX_TOOLS:-}\"#" \
    -e "s#(name: GOOSE_SPAWNER_HOSTS, value: )\"\"#\\1\"$host_files\"#" \
    -e "s#(name: GOOSE_SPAWNER_HOST_JOBS, value: )\"\"#\\1\"${GOOSE_SANDBOX_HOST_JOBS:-}\"#" \
    -e "s#(name: GOOSE_SPAWNER_SSH_JOBS, value: )\"\"#\\1\"${GOOSE_SANDBOX_SSH_JOBS:-}\"#" \
    "${images[@]}" "${placement[@]}" "${workspace[@]}" "$1"
}

# The router's configuration: router.toml, and the files of routes.d beside it if there
# are any, which router.toml takes in with `routes_dir = "/etc/goose-sandbox/routes.d"`.
router_config() {
  local more=()
  [ ! -d "$config/routes.d" ] || more=(--from-file="$config/routes.d")
  k -n goose-router create configmap goose-router-config --from-file=router.toml="$config/router.toml" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n goose-router create configmap goose-router-routes "${more[@]}" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
}

host_runners() {
  # Runners on hosts come from outside the cluster and whoever approves their work from the
  # client namespace: each gets a way in to its own listener and to nothing else.
  if [ -n "${GOOSE_SANDBOX_HOSTS:-}" ]; then
    k apply -f - >/dev/null <<HOSTS
apiVersion: v1
kind: Service
metadata: {name: goose-spawner-hosts, namespace: goose-spawner}
spec:
  type: NodePort
  selector: {app: goose-spawner}
  ports: [{port: 8091, targetPort: 8091}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: spawner-ingress-host-runners, namespace: goose-spawner}
spec:
  podSelector: {matchLabels: {app: goose-spawner}}
  policyTypes: [Ingress]
  ingress:
    - from: [{ipBlock: {cidr: 0.0.0.0/0}}]
      ports: [{protocol: TCP, port: 8091}]
    - from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ${GOOSE_SANDBOX_CLIENT_NAMESPACE:-goose-none}}}}]
      ports: [{protocol: TCP, port: 8092}]
HOSTS
    # Where the cluster's network is Cilium, machines that are nodes, and callers from
    # outside, are not addresses to it but kinds of caller, and are let in as such.
    if k get crd ciliumnetworkpolicies.cilium.io >/dev/null 2>&1; then
      k apply -f - >/dev/null <<HOSTS
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: spawner-ingress-host-runners, namespace: goose-spawner}
spec:
  endpointSelector: {matchLabels: {app: goose-spawner}}
  ingress:
    - fromEntities: [host, remote-node, world]
      toPorts: [{ports: [{port: "8091", protocol: TCP}]}]
HOSTS
    fi
    echo "host runners dial in to node port $(k -n goose-spawner get service goose-spawner-hosts -o jsonpath='{.spec.ports[0].nodePort}')"
  fi
}

# A deployment whose image is not in the registry yet, such as a tag that is still being
# built, would stop what runs now and start nothing. So the registry is asked first. Only
# its clear "no such image" stops the deploy; a registry that cannot be asked does not.
images_exist() {
  [ -n "$registry" ] || return 0
  local name host=${registry%%/*} path code realm service token missing=0
  for name in "$@"; do
    path="${registry#*/}/$name"
    token=
    realm=$(curl -sS -m 10 -o /dev/null -D - "https://$host/v2/" 2>/dev/null |
      tr -d '\r' | sed -n 's/^[Ww][Ww][Ww]-[Aa]uthenticate: Bearer realm="\([^"]*\)".*/\1/p')
    service=$(curl -sS -m 10 -o /dev/null -D - "https://$host/v2/" 2>/dev/null |
      tr -d '\r' | sed -n 's/^[Ww][Ww][Ww]-[Aa]uthenticate: .*service="\([^"]*\)".*/\1/p')
    if [ -n "$realm" ]; then
      token=$(curl -sS -m 10 "$realm?service=$service&scope=repository:$path:pull" 2>/dev/null |
        jq -r '.token // .access_token // empty' 2>/dev/null) || token=
    fi
    code=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' -I \
      ${token:+-H "Authorization: Bearer $token"} \
      -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
      "https://$host/v2/$path/manifests/$tag" 2>/dev/null) || code=000
    case $code in
      200) ;;
      404)
        echo "no image $registry/$name:$tag in the registry: is it still being built?" >&2
        missing=1
        ;;
      *) echo "could not check $registry/$name:$tag (the registry answered $code); going on" >&2 ;;
    esac
  done
  return $missing
}
case $only in
  router) images_exist goose-sandbox-router ;;
  spawner) images_exist goose-sandbox-spawner goose-sandbox-claude ;;
  *) images_exist goose-sandbox-router goose-sandbox-spawner goose-sandbox-claude goose-parent ;;
esac || exit 1

if [ -n "$only" ]; then
  [ -n "$registry" ] || { echo "GOOSE_SANDBOX_ONLY needs GOOSE_SANDBOX_REGISTRY" >&2; exit 1; }
  if [ "$only" = router ]; then
    router_config
    # The file holds more than the router; only its Deployment is taken from it.
    manifest "$here/router.yaml" | awk -v RS='\n---\n' -v ORS='\n---\n' '/\nkind: Deployment\n/' | k apply -f - >/dev/null
  else
    # The quota goes with the spawner: it counts what the spawner's sandboxes may use.
    manifest "$here/router.yaml" | awk -v RS='\n---\n' -v ORS='\n---\n' '/\nkind: ResourceQuota\n/' | k apply -f - >/dev/null
    manifest "$here/spawner.yaml" | k apply -f - >/dev/null
    host_runners
  fi
  k -n "goose-$only" rollout restart "deployment/goose-$only" >/dev/null
  k -n "goose-$only" rollout status "deployment/goose-$only" --timeout=180s
  exit 0
fi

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
  # A stale login for the registry gets a public image refused, so this is tried again
  # without one.
  new_authority_key() {
    local image="$registry/goose-sandbox-router:$tag"
    docker run --rm --entrypoint goose-sandbox-router "$image" --new-authority-key 2>/dev/null ||
      DOCKER_CONFIG=$(mktemp -d) docker run --rm --entrypoint goose-sandbox-router "$image" --new-authority-key
  }
fi

if [ -n "${GOOSE_SANDBOX_K3D_CLUSTER:-}" ] && [ -z "$registry" ]; then
  k3d image import -c "$GOOSE_SANDBOX_K3D_CLUSTER" goose-sandbox-router:latest goose-sandbox-spawner:latest \
    ${GOOSE_SANDBOX_IMAGE:-goose-sandbox-claude:latest} >/dev/null
fi

manifest "$here/router.yaml" | k apply -f - >/dev/null
manifest "$here/spawner.yaml" | k apply -f - >/dev/null
k -n goose-spawner rollout restart deployment/goose-spawner >/dev/null
host_runners
router_config
client=${GOOSE_SANDBOX_CLIENT_NAMESPACE:-}
if [ "${GOOSE_SANDBOX_SECRETS_FROM_FILES:-}" = 1 ]; then
  # For a throwaway cluster only: the Secrets are made from plain files in the config
  # folder, and the two keys that are this deployment's own are made up on first use.
  if [ ! -s "$config/secrets/router-authority-key" ]; then
    (umask 077 && new_authority_key >"$config/secrets/router-authority-key")
  fi
  k -n goose-router create secret generic goose-router-secrets --from-file="$config/secrets" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
  [ -s "$config/serve-key" ] || (umask 077 && openssl rand -hex 32 >"$config/serve-key")
  for namespace in goose-parent $client; do
    k -n "$namespace" create secret generic goose-serve \
      --from-literal=GOOSE_SERVER__SECRET_KEY="$(cat "$config/serve-key")" \
      --dry-run=client -o yaml | k apply -f - >/dev/null
  done
else
  # Secrets are someone else's to put in the cluster, from wherever they are kept safe.
  # This only checks that what the configuration refers to is there.
  missing=()
  need() { # need <namespace> <secret> <key>...
    local namespace=$1 name=$2 keys key
    shift 2
    keys=$(k -n "$namespace" get secret "$name" -o json 2>/dev/null | jq -r '.data // {} | keys[]')
    for key in "$@"; do
      grep -qxF -- "$key" <<<"$keys" || missing+=("$namespace/$name: $key")
    done
  }
  mapfile -t wanted < <(cat "$config/router.toml" "$config"/routes.d/*.toml 2>/dev/null | grep -v '^ *#' | grep -o '"/secrets/[^"]*"' | tr -d '"' | sed 's#^/secrets/##' | sort -u)
  need goose-router goose-router-secrets "${wanted[@]}"
  need goose-parent goose-serve GOOSE_SERVER__SECRET_KEY
  [ -z "$client" ] || need "$client" goose-serve GOOSE_SERVER__SECRET_KEY
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "These secrets are not in the cluster (Secret: key). The namespaces exist now;" >&2
    echo "create them and run this again. See sandbox/k8s/SECRETS.md." >&2
    printf '  %s\n' "${missing[@]}" >&2
    exit 1
  fi
fi
client=${GOOSE_SANDBOX_CLIENT_NAMESPACE:-}
if [ -n "$client" ]; then
  k apply -f - >/dev/null <<POLICY
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: parent-ingress-clients, namespace: goose-parent}
spec:
  podSelector: {matchLabels: {app: goose-parent}}
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $client}}
      ports: [{protocol: TCP, port: 3284}]
POLICY
  if [ -n "${GOOSE_SANDBOX_CLIENT_SERVICE_ACCOUNT:-}" ]; then
    k apply -f - >/dev/null <<ROLE
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: parent-shell, namespace: goose-parent}
rules:
  - {apiGroups: [""], resources: [pods], verbs: [get, list]}
  - {apiGroups: [apps], resources: [deployments], verbs: [get]}
  - {apiGroups: [""], resources: [pods/exec], verbs: [create, get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: parent-shell, namespace: goose-parent}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: parent-shell}
subjects:
  - {kind: ServiceAccount, name: $GOOSE_SANDBOX_CLIENT_SERVICE_ACCOUNT, namespace: $client}
ROLE
  fi
fi
if [ -n "${GOOSE_SANDBOX_K3D_CLUSTER:-}" ] &&
  { [ -n "$registry" ] || docker image inspect goose-parent:latest >/dev/null 2>&1; }; then
  # On k3d the code volume is a stand-in, and the model gateway is on the host.
  [ -n "$registry" ] || k3d image import -c "$GOOSE_SANDBOX_K3D_CLUSTER" goose-parent:latest >/dev/null
  k apply -f "$here/parent-netpol.yaml" >/dev/null
  k apply -f "$here/code-pvc-k3d.yaml" >/dev/null
  # k3d gives the host the name host.k3d.internal when it starts the cluster, and the
  # name is lost when the machine restarts under it. The router reaches the model gateway
  # by that name, so it is put back.
  hosts=$(k -n kube-system get configmap coredns -o jsonpath='{.data.NodeHosts}')
  if ! grep -q ' host\.k3d\.internal$' <<<"$hosts"; then
    gateway=$(docker network inspect "k3d-$GOOSE_SANDBOX_K3D_CLUSTER" --format '{{(index .IPAM.Config 0).Gateway}}')
    k -n kube-system patch configmap coredns --type merge \
      -p "$(jq -n --arg hosts "$hosts"$'\n'"$gateway host.k3d.internal"$'\n' '{data: {NodeHosts: $hosts}}')" >/dev/null
  fi
  k -n goose-parent delete networkpolicy parent-egress-host-gateway --ignore-not-found >/dev/null
  manifest "$here/parent.yaml" | k apply -f - >/dev/null
  k -n goose-parent rollout restart deployment/goose-parent >/dev/null
  k -n goose-parent rollout status deployment/goose-parent --timeout=120s >/dev/null
elif [ -n "$registry" ]; then
  # Elsewhere the claim `goose-code` must exist, or is made here empty.
  k apply -f "$here/parent-netpol.yaml" >/dev/null
  code_path=${GOOSE_SANDBOX_CODE_HOST_PATH:-}
  # One folder on one node, claimed from a namespace: `code_claim <namespace> <volume>`.
  code_claim() {
    k apply -f - >/dev/null <<PV
apiVersion: v1
kind: PersistentVolume
metadata: {name: $2}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  claimRef: {namespace: $1, name: goose-code}
  hostPath: {path: $code_path, type: DirectoryOrCreate}
  nodeAffinity:
    required:
      nodeSelectorTerms:
        - matchExpressions:
            - {key: kubernetes.io/hostname, operator: In, values: [$node]}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: goose-code, namespace: $1}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: ""
  volumeName: $2
  resources: {requests: {storage: 1Gi}}
PV
  }
  if [ -n "$code_path" ]; then
    [ -n "$node" ] || { echo "GOOSE_SANDBOX_CODE_HOST_PATH needs GOOSE_SANDBOX_NODE" >&2; exit 1; }
    code_claim goose-parent goose-code
    [ -z "${GOOSE_SANDBOX_CODE_WRITER_NAMESPACE:-}" ] ||
      code_claim "$GOOSE_SANDBOX_CODE_WRITER_NAMESPACE" "goose-code-$GOOSE_SANDBOX_CODE_WRITER_NAMESPACE"
  fi
  if [ -n "${GOOSE_SANDBOX_CODE_SIZE:-}" ] && ! k -n goose-parent get pvc goose-code >/dev/null 2>&1; then
    k apply -f - >/dev/null <<PVC
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: goose-code, namespace: goose-parent}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: $GOOSE_SANDBOX_CODE_SIZE}}
PVC
  fi
  if [ -n "${GOOSE_SANDBOX_CODE_JOBS:-}" ]; then
    [ -n "$code_path" ] || { echo "GOOSE_SANDBOX_CODE_JOBS needs GOOSE_SANDBOX_CODE_HOST_PATH" >&2; exit 1; }
    code_claim goose-sandbox goose-code-goose-sandbox
  fi
  if [ -n "${GOOSE_SANDBOX_BUILD_CACHE_SIZE:-}" ]; then
    [ -n "$code_path" ] || { echo "GOOSE_SANDBOX_BUILD_CACHE_SIZE needs GOOSE_SANDBOX_CODE_HOST_PATH" >&2; exit 1; }
    code_claim goose-sandbox goose-code-goose-sandbox
    cache_mode=ReadWriteOnce
    [ -z "${GOOSE_SANDBOX_BUILD_CACHE_CLASS:-}" ] || cache_mode=ReadWriteMany
    k -n goose-sandbox get pvc goose-build-cache >/dev/null 2>&1 || k apply -f - >/dev/null <<PVC
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: goose-build-cache, namespace: goose-sandbox}
spec:
  ${GOOSE_SANDBOX_BUILD_CACHE_CLASS:+storageClassName: $GOOSE_SANDBOX_BUILD_CACHE_CLASS}
  accessModes: [$cache_mode]
  resources: {requests: {storage: $GOOSE_SANDBOX_BUILD_CACHE_SIZE}}
PVC
    # The job is a sandbox in all but two things: it reads the code and may write the
    # cache. Like a sandbox it reaches nothing but the router.
    router_ip=$(k -n goose-router get service goose-router -o jsonpath='{.spec.clusterIP}')
    filler_image=goose-sandbox-claude:latest
    [ -z "$registry" ] || filler_image="$registry/goose-sandbox-claude:$tag"
    filler_node=""
    [ -z "$node" ] || filler_node="nodeSelector: {kubernetes.io/hostname: $node}
          tolerations: [{operator: Exists}]"
    k apply -f - >/dev/null <<JOB
apiVersion: batch/v1
kind: CronJob
metadata: {name: goose-cache-fill, namespace: goose-sandbox}
spec:
  schedule: "17 */4 * * *"
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: 1
  failedJobsHistoryLimit: 1
  jobTemplate:
    spec:
      backoffLimit: 0
      activeDeadlineSeconds: 3600
      ttlSecondsAfterFinished: 3600
      template:
        metadata: {labels: {app: goose-cache-fill}}
        spec:
          restartPolicy: Never
          automountServiceAccountToken: false
          enableServiceLinks: false
          $filler_node
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            runAsGroup: 1000
            fsGroup: 1000
            seccompProfile: {type: RuntimeDefault}
          containers:
            - name: fill
              image: $filler_image
              imagePullPolicy: IfNotPresent
              command: [goose-sandbox-entry]
              workingDir: /workspace
              env:
                - {name: HOME, value: /home/goose}
                - {name: GOOSE_SANDBOX_AGENT_CMD, value: "goose-cache-fill /code /cache"}
                - {name: GOOSE_SANDBOX_ROUTER_URL, value: "http://$router_ip:8080"}
                - {name: HTTPS_PROXY, value: "http://$router_ip:8081"}
                - {name: https_proxy, value: "http://$router_ip:8081"}
                - {name: NO_PROXY, value: "$router_ip,localhost,127.0.0.1"}
                - {name: no_proxy, value: "$router_ip,localhost,127.0.0.1"}
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                capabilities: {drop: [ALL]}
              resources:
                requests: {cpu: 250m, memory: 1Gi}
                limits: {cpu: "2", memory: 4Gi, ephemeral-storage: 12Gi}
              volumeMounts:
                - {name: code, mountPath: /code, readOnly: true}
                - {name: cache, mountPath: /cache}
                - {name: workspace, mountPath: /workspace}
                - {name: home, mountPath: /home/goose}
                - {name: tmp, mountPath: /tmp}
          volumes:
            - {name: code, persistentVolumeClaim: {claimName: goose-code, readOnly: true}}
            - {name: cache, persistentVolumeClaim: {claimName: goose-build-cache}}
            - {name: workspace, emptyDir: {sizeLimit: 2Gi}}
            - {name: home, emptyDir: {sizeLimit: 6Gi}}
            - {name: tmp, emptyDir: {sizeLimit: 4Gi}}
JOB
  fi
  if [ -n "${GOOSE_SANDBOX_WORKSPACE_SIZE:-}" ] && ! k -n goose-parent get pvc goose-workspace >/dev/null 2>&1; then
    k apply -f - >/dev/null <<PVC
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: goose-workspace, namespace: goose-parent}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: $GOOSE_SANDBOX_WORKSPACE_SIZE}}
PVC
  fi
  manifest "$here/parent.yaml" | k apply -f - >/dev/null
fi

k -n goose-router rollout restart deployment/goose-router >/dev/null
k -n goose-router rollout status deployment/goose-router --timeout=120s
echo "router: http://$(k -n goose-router get service goose-router -o jsonpath='{.spec.clusterIP}'):8080"
