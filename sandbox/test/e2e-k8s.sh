#!/usr/bin/env bash
# End-to-end checks of sandboxed subagents on a cluster set up with k8s/up.sh.
#
# usage: sandbox/test/e2e-k8s.sh [--slow] [--live]
#   --slow  also wait for an over-full workspace to be evicted (about two minutes)
#   --live  also fetch from the internet through the proxy and run real delegated
#           subagents; this spends the router's real credential and needs a goose binary
#           built from this tree (GOOSE_BIN, default target/debug/goose)
#
# The cluster is always named explicitly; the default kubectl context is never used.
#   GOOSE_SANDBOX_CONFIG_DIR    default ~/.config/goose-sandbox (kubeconfig, launcher.kubeconfig)
#   GOOSE_SANDBOX_KUBE_CONTEXT  default k3d-goose-sandbox
set -uo pipefail

slow=false live=false
for arg in "$@"; do
  case $arg in
    --slow) slow=true ;;
    --live) live=true ;;
    *) echo "unknown option $arg" >&2; exit 2 ;;
  esac
done

here=$(cd "$(dirname "$0")" && pwd)
sandbox=$(dirname "$here")
config=${GOOSE_SANDBOX_CONFIG_DIR:-$HOME/.config/goose-sandbox}
context=${GOOSE_SANDBOX_KUBE_CONTEXT:-k3d-goose-sandbox}
admin() { kubectl --kubeconfig "$config/kubeconfig" --context "$context" "$@"; }
as_launcher() { kubectl --kubeconfig "$config/launcher.kubeconfig" "$@"; }

scratch=$(mktemp -d)
export GOOSE_SANDBOX_BACKEND=k8s
export GOOSE_SANDBOX_KUBECONFIG="$config/launcher.kubeconfig"
export GOOSE_SANDBOX_KUBE_CONTEXT="$context"
export GOOSE_SANDBOX_STATE_DIR="$scratch/state"
launcher="$sandbox/goose-sandbox-acp"
holders=()
stop_holders() {
  for pid in "${holders[@]:-}"; do kill -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null; done
  holders=()
}
cleanup() {
  stop_holders
  sleep 3
  rm -rf "$scratch"
}
trap cleanup EXIT

failures=0
check() { # check <what> <expected> <actual>
  if [ "$2" = "$3" ]; then
    printf '  ok    %s\n' "$1"
  else
    printf '  FAIL  %s: expected %s, got %s\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

workspace="$scratch/workspace"
mkdir -p "$workspace" "$GOOSE_SANDBOX_STATE_DIR"
printf 'def add(a, b):\n    return a - b\n' >"$workspace/calc.py"
printf 'ignored.txt\nsecret.env\ndeps/\n' >"$workspace/.gitignore"
printf 'TOKEN=not-for-agents\n' >"$workspace/secret.env"
mkdir -p "$workspace/deps" && printf 'library\n' >"$workspace/deps/lib.txt"
# A repository whose own configuration holds a credential, as a remote URL may.
(cd "$workspace" && git init -q -b main && git add -A \
  && git -c user.name=e2e -c user.email=e2e@localhost commit -qm first \
  && git remote add origin https://user:not-for-agents@example.invalid/repo.git)
# Of what git ignores, only this goes into a sandbox.
export GOOSE_SANDBOX_INCLUDE="deps"

# Starts a sandbox whose agent's stdin is held open, and waits until it is ready.
start_sandbox() { # start_sandbox <run-name> [VAR=value ...]
  local run=$1; shift
  # In its own process group, so the whole pipeline can be stopped at the end.
  setsid sh -c 'sleep 600 | env "$@"' sh "$@" "$launcher" "$workspace" \
    "$GOOSE_SANDBOX_STATE_DIR/$run" >/dev/null 2>&1 &
  holders+=($!)
  for _ in $(seq 1 60); do
    [ "$(admin -n goose-sandbox get pod "goose-sandbox-$run" -o jsonpath='{.status.phase}' 2>/dev/null)" = Running ] \
      && admin -n goose-sandbox exec "goose-sandbox-$run" -- test -e /workspace/calc.py 2>/dev/null && return 0
    sleep 1
  done
  return 1
}
in_sandbox() { admin -n goose-sandbox exec "goose-sandbox-$1" -- sh -c "$2" 2>&1; }
pod_gone() { # waits up to <seconds> for the pod to disappear
  for _ in $(seq 1 "$2"); do
    admin -n goose-sandbox get pod "goose-sandbox-$1" >/dev/null 2>&1 || { echo yes; return; }
    sleep 1
  done
  echo no
}

echo "launcher account"
can() { as_launcher auth can-i "$@" 2>/dev/null | head -1; }
check "may create sandbox pods" yes "$(can create pods -n goose-sandbox)"
check "may exec into sandbox pods" yes "$(can create pods/exec -n goose-sandbox)"
check "may delete sandbox pods" yes "$(can delete pods -n goose-sandbox)"
check "may not read the router's secrets" no "$(can get secrets -n goose-router)"
check "may not create pods beside the router" no "$(can create pods -n goose-router)"
check "may not create pods beside the parent" no "$(can create pods -n goose-parent)"
check "may not change sandbox network policy" no "$(can create networkpolicies.networking.k8s.io -n goose-sandbox)"
check "may not see nodes" no "$(can get nodes)"

echo "sandbox isolation"
router=$(admin -n goose-router get service goose-router -o jsonpath='{.spec.clusterIP}')
api=$(admin -n default get service kubernetes -o jsonpath='{.spec.clusterIP}')
if start_sandbox iso; then
  # curl prints 000 when it could not connect; its failing exit status is not the answer.
  code() { in_sandbox iso "curl -sk -m 5 -o /dev/null -w '%{http_code}' $* 2>/dev/null; true" | tail -c 3; }
  check "workspace was copied in" "def add(a, b):" "$(in_sandbox iso 'head -1 /workspace/calc.py')"
  check "git-ignored files stay behind" absent "$(in_sandbox iso 'test -e /workspace/secret.env && echo present || echo absent')"
  check "the agent has the repository's history" first "$(in_sandbox iso 'git -c safe.directory=/workspace -C /workspace log -1 --format=%s')"
  check "but not its configuration" 0 "$(in_sandbox iso 'grep -rc not-for-agents /workspace/.git/config; true' | head -1)"
  check "but for those named as exceptions" library "$(in_sandbox iso 'cat /workspace/deps/lib.txt')"
  check "runs as an ordinary user" 1000 "$(in_sandbox iso 'id -u')"
  check "no internet" 000 "$(code https://1.1.1.1)"
  check "no DNS" none "$(in_sandbox iso 'getent hosts example.com || echo none' | tail -1)"
  check "no API server" 000 "$(code "https://$api:443/version")"
  check "no spawner" 000 "$(code "http://$(admin -n goose-spawner get service goose-spawner -o jsonpath='{.spec.clusterIP}'):8090/")"
  check "no router listeners for the parent" "000 000" "$(code "http://$router:8082/ca.pem") $(code "http://$router:8083/")"
  check "no service account token" absent "$(in_sandbox iso 'test -e /var/run/secrets/kubernetes.io/serviceaccount && echo present || echo absent')"
  check "root filesystem is read-only" refused "$(in_sandbox iso 'touch /usr/x 2>/dev/null && echo written || echo refused')"
  check "router refuses an unlisted path" 403 "$(code "http://$router:8080/anthropic/v1/models")"
  allowed=$(code "-X POST http://$router:8080/anthropic/v1/messages -H content-type:application/json -H anthropic-version:2023-06-01 -d {}")
  case $allowed in 000|403|502) check "router forwards a listed path" "an upstream answer" "$allowed" ;; *) check "router forwards a listed path" ok ok ;; esac

  if $live; then
    echo "fetching through the proxy (needs the example config's github route)"
    fetch() { in_sandbox iso ". /dev/null; ca=\$HOME/router-ca.pem; export GIT_SSL_CAINFO=\$ca CURL_CA_BUNDLE=\$ca; $1"; }
    fcode() { fetch "curl -s -m 10 -o /dev/null -w '%{http_code}' $* 2>/dev/null; true" | tail -c 3; }
    check "clone from an allowed host" README "$(fetch 'cd /tmp && git clone -q --depth 1 https://github.com/octocat/Hello-World.git hw >/dev/null 2>&1; ls hw' | tail -1)"
    check "push to it is refused" 403 "$(fcode -X POST https://github.com/octocat/Hello-World.git/git-receive-pack)"
    check "an unlisted host is refused" 000 "$(fcode https://example.com)"
    check "going around the proxy fails" 000 "$(fcode --noproxy "'*'" https://github.com/)"
  fi

  echo "patch"
  in_sandbox iso 'printf "def add(a, b):\n    return a + b\n" > /workspace/calc.py; echo note > /workspace/NOTES.md; echo junk > /workspace/ignored.txt' >/dev/null
  patch=$("$launcher" --collect "$GOOSE_SANDBOX_STATE_DIR/iso")
  check "collect reports a patch while the sandbox runs" "$GOOSE_SANDBOX_STATE_DIR/iso/changes.patch" "$patch"
  check "patch has the edit" 1 "$(grep -c '^+    return a + b' "$patch" 2>/dev/null)"
  check "patch has the new file" 1 "$(grep -c '^+++ b/NOTES.md' "$patch" 2>/dev/null)"
  check "patch leaves out ignored files" 0 "$(grep -c 'ignored.txt' "$patch" 2>/dev/null)"
  check "patch applies to the original" applies "$(cd "$workspace" && git init -q 2>/dev/null; git apply --check "$patch" 2>/dev/null && echo applies || echo rejected)"
  check "original workspace is untouched" "    return a - b" "$(sed -n 2p "$workspace/calc.py")"

  echo "hard kill"
  pkill -9 -f "exec -i goose-sandbox-iso " 2>/dev/null
  check "pod is removed after the launcher is killed" yes "$(pod_gone iso 40)"
  sleep 2
  check "patch survives the kill" present "$(test -s "$GOOSE_SANDBOX_STATE_DIR/iso/changes.patch" && echo present || echo missing)"
  check "working copy is cleaned up" gone "$(test -e "$GOOSE_SANDBOX_STATE_DIR/iso/workspace" && echo left || echo gone)"
else
  check "sandbox starts" started "did not start"
fi

echo "orphans"
if start_sandbox orphan; then
  # Whoever started it disappears, finalizer included: nothing is left to delete the pod.
  pkill -9 -f "goose-sandbox-acp-k8s --finalize .*/orphan " 2>/dev/null
  pkill -9 -f "exec -i goose-sandbox-orphan " 2>/dev/null
  phase() { admin -n goose-sandbox get pod goose-sandbox-orphan -o jsonpath='{.status.phase}' 2>/dev/null; }
  for _ in $(seq 1 100); do [ "$(phase)" = Running ] || break; sleep 1; done
  check "a pod nobody is attached to ends by itself" Succeeded "$(phase)"
  start_sandbox sweeper >/dev/null
  check "the next launch clears it away" yes "$(pod_gone orphan 30)"
  pkill -9 -f "exec -i goose-sandbox-sweeper " 2>/dev/null
  check "sweeper pod is removed" yes "$(pod_gone sweeper 100)"
else
  check "sandbox starts" started "did not start"
fi

echo "limits"
if start_sandbox mem GOOSE_SANDBOX_MEMORY=600Mi; then
  check "memory limit is set on the pod" 600Mi "$(admin -n goose-sandbox get pod goose-sandbox-mem -o jsonpath='{.spec.containers[0].resources.limits.memory}')"
  in_sandbox mem 'node -e "const a=[];for(let i=0;i<800;i++)a.push(Buffer.alloc(1048576,1))"' >/dev/null
  check "a sandbox over its memory limit is stopped and removed" yes "$(pod_gone mem 60)"
else
  check "sandbox starts" started "did not start"
fi
if $slow; then
  if start_sandbox disk GOOSE_SANDBOX_WORKSPACE_SIZE=50Mi; then
    in_sandbox disk 'dd if=/dev/zero of=/workspace/big bs=1M count=200' >/dev/null
    check "a sandbox over its workspace limit is evicted" yes "$(pod_gone disk 240)"
  else
    check "sandbox starts" started "did not start"
  fi
fi

if $live; then
  echo "delegation (live)"
  goose=${GOOSE_BIN:-$sandbox/../target/debug/goose}
  port=18490
  setsid python3 -I "$here/fake_parent.py" "$port" \
    "calc.py has a bug in add(). Fix it, and create NOTES.md with one line describing the fix." \
    >/dev/null 2>&1 &
  holders+=($!)
  sleep 1
  out=$(cd "$workspace" && env -i PATH="$sandbox:$PATH" HOME="$scratch/home" TERM=dumb \
    GOOSE_PROVIDER=openai GOOSE_MODEL=gpt-4o OPENAI_HOST="http://127.0.0.1:$port" OPENAI_API_KEY=fake \
    GOOSE_MODE=auto GOOSE_DISABLE_KEYRING=1 GOOSE_TELEMETRY_OFF=1 \
    GOOSE_SUBAGENT_PROVIDER=sandbox-acp GOOSE_SUBAGENT_MODEL=default \
    GOOSE_SANDBOX_BACKEND=k8s GOOSE_SANDBOX_KUBECONFIG="$GOOSE_SANDBOX_KUBECONFIG" \
    GOOSE_SANDBOX_KUBE_CONTEXT="$context" GOOSE_SANDBOX_STATE_DIR="$scratch/live" \
    timeout 400 "$goose" run --no-session -t "Delegate fixing calc.py to a subagent." 2>&1)
  check "subagent completed" 1 "$(printf '%s' "$out" | grep -c 'Subagent .* completed$')"
  patch=$(printf '%s' "$out" | grep -o 'git apply [^` ]*changes.patch' | head -1 | cut -d' ' -f3)
  check "parent was told where the patch is" told "$([ -n "$patch" ] && echo told || echo 'not told')"
  check "patch fixes the bug" 1 "$(grep -c '^+    return a + b' "$patch" 2>/dev/null)"
  check "patch applies to the original" applies "$(cd "$workspace" && git apply --check "$patch" 2>/dev/null && echo applies || echo rejected)"
  sleep 6
fi

if admin -n goose-parent get deployment goose-parent >/dev/null 2>&1; then
  echo "parent pod"
  in_parent() { admin -n goose-parent exec deploy/goose-parent -- sh -c "$1" 2>/dev/null; }
  pcode() { in_parent "curl -sk -m 5 -o /dev/null -w '%{http_code}' $* 2>/dev/null; true" | tail -c 3; }
  check "no internet" 000 "$(pcode https://1.1.1.1)"
  check "cannot reach the router's listeners for sandboxes" "000 000" "$(pcode "http://$router:8080/anthropic/v1/models") $(pcode "http://$router:8081/")"
  check "reaches the router's listener for the parent" 200 "$(pcode '$GOOSE_ROUTER_URL/ca.pem')"
  check "a sandbox's route does not answer there" 403 "$(pcode -X POST '$GOOSE_ROUTER_URL/anthropic/v1/messages')"
  check "pushing where no route allows is refused" 1 "$(in_parent 'cd /tmp && rm -rf e2e-push && git init -q e2e-push && cd e2e-push && git -c user.name=e -c user.email=e@x commit -q --allow-empty -m x && GOOSE_PUSH_URL=https://github.com/octocat/Spoon-Knife.git goose-push e2e 2>&1 | grep -c "error: 403"')"
  check "holds no service account token" none "$(in_parent 'ls /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || echo none')"
  check "cannot reach the Kubernetes API" 000 "$(pcode https://kubernetes.default.svc/version)"
  check "cannot write to the code volume" no "$(in_parent '(touch /code/.e2e 2>/dev/null && echo yes) || echo no')"

  echo "spawner"
  # One request to the spawner from the parent pod; prints the answer line.
  spawn() {
    admin -n goose-parent exec deploy/goose-parent -- bash -c '
      exec 3<>"/dev/tcp/${GOOSE_SANDBOX_SPAWNER%:*}/${GOOSE_SANDBOX_SPAWNER##*:}"
      printf "%s\n" "$1" >&3; IFS= read -r answer <&3; printf "%s" "$answer"' bash "$1" 2>/dev/null
  }
  refused() { case $(spawn "$1") in *'"ok":false'*) echo refused ;; *) echo "not refused" ;; esac; }
  check "will not take an image from the caller" refused "$(refused '{"op":"create","workspace_bytes":0,"image":"busybox"}')"
  check "will not take a command from the caller" refused "$(refused '{"op":"attach","id":"0198f2a4-7c1e-4b6f-9a3d-2f5e8c7b6a10","command":"sh"}')"
  check "will not act on a name that is not a sandbox id" refused "$(refused '{"op":"delete","id":"../goose-router"}')"
  check "knows no other operations" refused "$(refused '{"op":"exec","id":"0198f2a4-7c1e-4b6f-9a3d-2f5e8c7b6a10"}')"
  check "will not take an oversized workspace" refused "$(refused '{"op":"create","workspace_bytes":99999999999}')"
  made=$(spawn '{"op":"create","workspace_bytes":0}')
  if [[ $made =~ \"id\":\"([0-9a-f-]{36})\" ]]; then
    id=${BASH_REMATCH[1]}
    spec() { admin -n goose-sandbox get pod "goose-sandbox-$id" -o jsonpath="$1" 2>/dev/null; }
    check "starts a sandbox from its own template" "$(admin -n goose-spawner get deployment goose-spawner -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="GOOSE_SPAWNER_IMAGE")].value}')" "$(spec '{.spec.containers[0].image}')"
    check "the sandbox has no service account token" false "$(spec '{.spec.automountServiceAccountToken}')"
    check "the sandbox's root filesystem is read-only" true "$(spec '{.spec.containers[0].securityContext.readOnlyRootFilesystem}')"
    spawn "{\"op\":\"delete\",\"id\":\"$id\"}" >/dev/null
    check "removes it when asked" yes "$(pod_gone "$id" 40)"
  else
    check "starts a sandbox" "an id" "$made"
  fi
  gateway=$(in_parent 'curl -s -m 8 -o /dev/null -w "%{http_code}" -X POST "$ANTHROPIC_HOST/v1/messages" -H content-type:application/json -d "{}"; true' | tail -c 3)
  case $gateway in 000) check "reaches its model gateway" "an answer" 000 ;; *) check "reaches its model gateway" ok ok ;; esac
  check "reaches it only through the router" 000 "$(pcode http://host.k3d.internal:8787/)"
  check "the sandbox listener has no gateway route" 000 "$(pcode -X POST http://goose-router.goose-router.svc.cluster.local:8080/gateway/v1/messages)"
  if $live; then
    echo "delegation from the parent pod"
    in_parent 'rm -rf /workspace/e2e && mkdir -p /workspace/e2e && cd /workspace/e2e && printf "def add(a, b):\n    return a - b\n" > calc.py && git init -q' >/dev/null
    out=$(in_parent 'cd /workspace/e2e && GOOSE_MODE=auto timeout 400 goose run --no-session -t "calc.py here has a bug in add(). Delegate the fix to a subagent, then apply the patch it returns here." 2>&1')
    check "parent pod's subagent completed" 1 "$(printf '%s' "$out" | grep -c 'Subagent .* completed$')"
    check "parent pod applied the fix" "    return a + b" "$(in_parent 'sed -n 2p /workspace/e2e/calc.py')"
  fi
fi

echo "cleanup"
stop_holders
sleep 8
check "no sandbox pods left" 0 "$(admin -n goose-sandbox get pods --no-headers 2>/dev/null | grep -c goose-sandbox-)"

echo
if [ "$failures" -eq 0 ]; then echo "all checks passed"; else echo "$failures check(s) failed"; fi
exit "$((failures > 0))"
