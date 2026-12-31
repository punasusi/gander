#!/usr/bin/env bash
# End-to-end checks of sandboxed subagents on a cluster set up with k8s/up.sh.
#
# usage: sandbox/test/e2e-k8s.sh [--slow] [--live] [--disruptive]
#   --disruptive  also restart the router and the spawner under running sandboxes. On a
#           cluster in use this ends other people's tasks.
#   --slow  also wait for an over-full workspace to be evicted (about two minutes)
#   --live  also fetch from the internet through the proxy and run real delegated
#           subagents; this spends the router's real credential and needs a goose binary
#           built from this tree (GOOSE_BIN, default target/debug/goose)
#
# The cluster is always named explicitly; the default kubectl context is never used.
#   GOOSE_SANDBOX_CONFIG_DIR    default ~/.config/goose-sandbox (kubeconfig, launcher.kubeconfig)
#   GOOSE_SANDBOX_KUBE_CONTEXT  default k3d-goose-sandbox
#   GOOSE_SANDBOX_IMAGE, GOOSE_SANDBOX_NODE  as the launcher takes them: the sandbox image
#                               where it is not a local one, and the node to run on
set -uo pipefail

slow=false live=false disruptive=false
for arg in "$@"; do
  case $arg in
    --slow) slow=true ;;
    --live) live=true ;;
    --disruptive) disruptive=true ;;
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
printf 'old\n' >"$workspace/old.txt"; printf 'moves\n' >"$workspace/move.txt"
printf '#!/bin/sh\n' >"$workspace/run.sh"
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
  check "has Go to build and test with" go "$(in_sandbox iso 'go version 2>/dev/null | cut -d" " -f1')"
  check "and Rust" cargo "$(in_sandbox iso 'cargo --version 2>/dev/null | cut -d" " -f1')"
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
    fetch() { in_sandbox iso ". /dev/null; ca=\$HOME/router-ca.pem; export GIT_SSL_CAINFO=\$ca CURL_CA_BUNDLE=\$ca SSL_CERT_FILE=\$ca; $1"; }
    fcode() { fetch "curl -s -m 10 -o /dev/null -w '%{http_code}' $* 2>/dev/null; true" | tail -c 3; }
    check "clone from an allowed host" README "$(fetch 'cd /tmp && git clone -q --depth 1 https://github.com/octocat/Hello-World.git hw >/dev/null 2>&1; ls hw' | tail -1)"
    check "push to it is refused" 403 "$(fcode -X POST https://github.com/octocat/Hello-World.git/git-receive-pack)"
    check "fetches a Go module through the proxy (needs the example config's Go routes)" ok \
      "$(fetch 'cd /tmp && mkdir -p gomod && cd gomod && go mod init example.test/x >/dev/null 2>&1 && go get github.com/BurntSushi/toml@v1.3.2 >/dev/null 2>&1 && echo ok' | tail -1)"
    check "an unlisted host is refused" 000 "$(fcode https://example.com)"
    check "going around the proxy fails" 000 "$(fcode --noproxy "'*'" https://github.com/)"
  fi

  echo "patch"
  in_sandbox iso 'printf "def add(a, b):\n    return a + b\n" > /workspace/calc.py; echo note > /workspace/NOTES.md; echo junk > /workspace/ignored.txt' >/dev/null
  # Changes that are easy to lose on the way back: odd names, a deletion, a rename, an
  # executable bit, a symlink and binary content.
  in_sandbox iso 'cd /workspace && printf spaced > "with space.txt" && printf named > "ünï.txt" && rm old.txt \
    && mv move.txt moved.txt && chmod +x run.sh && ln -s calc.py link && head -c 2048 /dev/urandom > blob.bin' >/dev/null
  # shellcheck disable=SC2016
  listing='for f in "with space.txt" "ünï.txt" moved.txt run.sh link blob.bin calc.py NOTES.md; do
    if [ -L "$f" ]; then echo "$f -> $(readlink "$f")"
    else echo "$f $([ -x "$f" ] && echo x) $(sha256sum <"$f")"; fi; done; ls old.txt move.txt 2>/dev/null | wc -l'
  patch=$("$launcher" --collect "$GOOSE_SANDBOX_STATE_DIR/iso")
  check "collect reports a patch while the sandbox runs" "$GOOSE_SANDBOX_STATE_DIR/iso/changes.patch" "$patch"
  check "patch has the edit" 1 "$(grep -c '^+    return a + b' "$patch" 2>/dev/null)"
  check "patch has the new file" 1 "$(grep -c '^+++ b/NOTES.md' "$patch" 2>/dev/null)"
  check "patch leaves out ignored files" 0 "$(grep -c 'ignored.txt' "$patch" 2>/dev/null)"
  check "patch applies to the original" applies "$(cd "$workspace" && git init -q 2>/dev/null; git apply --check "$patch" 2>/dev/null && echo applies || echo rejected)"
  check "original workspace is untouched" "    return a - b" "$(sed -n 2p "$workspace/calc.py")"
  cp -a "$workspace" "$scratch/applied" && git -C "$scratch/applied" apply "$patch" 2>/dev/null
  check "applied, it gives what the sandbox has" "$(in_sandbox iso "cd /workspace && $listing")" "$(cd "$scratch/applied" && sh -c "$listing" 2>&1)"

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
  # Once its agent has started (a pod that never gets one waits five minutes for it),
  # whoever started it disappears, finalizer included: nothing is left to delete the pod.
  for _ in $(seq 1 30); do in_sandbox orphan 'test -s /tmp/.goose-sandbox-agent' >/dev/null && break; sleep 1; done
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
  # A build's test binaries: the node removes a pod that outgrows its temporary space.
  in_sandbox mem 'dd if=/dev/zero of=/tmp/big bs=1M count=2048 2>/dev/null' >/dev/null; sleep 40
  check "holds 2Gi of temporary files" Running "$(admin -n goose-sandbox get pod goose-sandbox-mem -o jsonpath='{.status.phase}' 2>/dev/null)"
  in_sandbox mem 'rm -f /tmp/big' >/dev/null
  check "memory limit is set on the pod" 600Mi "$(admin -n goose-sandbox get pod goose-sandbox-mem -o jsonpath='{.spec.containers[0].resources.limits.memory}')"
  in_sandbox mem 'node -e "const a=[];for(let i=0;i<800;i++)a.push(Buffer.alloc(1048576,1))"' >/dev/null
  check "a sandbox over its memory limit is stopped and removed" yes "$(pod_gone mem 60)"
else
  check "sandbox starts" started "did not start"
fi
echo "several at once"
if start_sandbox par1 && start_sandbox par2 && start_sandbox par3; then
  for n in 1 2 3; do in_sandbox "par$n" "echo $n > /workspace/from-$n.txt" >/dev/null; done
  for n in 1 2 3; do
    patch=$("$launcher" --collect "$GOOSE_SANDBOX_STATE_DIR/par$n")
    check "sandbox $n returns its own change only" "from-$n.txt" "$(grep '^+++ b/' "$patch" 2>/dev/null | cut -c7- | tr '\n' ' ' | sed 's/ $//')"
  done

  if $disruptive; then
    echo "router restart"
    # The certificate is made anew at each start; the key it carries is what must stay.
    authority() { in_sandbox par1 "curl -s -m 5 http://$router:8080/ca.pem" | openssl x509 -noout -pubkey 2>/dev/null | sha256sum; }
    before=$(authority)
    admin -n goose-router rollout restart deployment/goose-router >/dev/null
    admin -n goose-router rollout status deployment/goose-router --timeout=120s >/dev/null
    reached=000
    for _ in $(seq 1 30); do
      reached=$(in_sandbox par1 "curl -s -m 5 -o /dev/null -w '%{http_code}' http://$router:8080/anthropic/v1/models; true" | tail -c 3)
      [ "$reached" = 000 ] || break
      sleep 1
    done
    check "a running sandbox reaches the new router" 403 "$reached"
    check "and still trusts it" "$before" "$(authority)"
  fi
  stop_holders
  check "all are removed afterwards" "yes yes yes" "$(pod_gone par1 60) $(pod_gone par2 20) $(pod_gone par3 20)"
else
  check "three sandboxes start" started "did not start"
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
    GOOSE_SANDBOX_NODE="${GOOSE_SANDBOX_NODE:-}" GOOSE_SANDBOX_IMAGE="${GOOSE_SANDBOX_IMAGE:-}" \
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
  check "its ACP server is up" ok "$(in_parent 'curl -s -m 5 http://127.0.0.1:3284/health')"
  check "and wants its key" 401 "$(pcode -X POST http://127.0.0.1:3284/acp)"
  check "a push goes to the fork where a host has one" "https://git.example.test/bot/repo.git https://github.com/org/repo.git" \
    "$(in_parent 'cd /tmp && rm -rf e2e-fork && git init -q e2e-fork && cd e2e-fork && git checkout -q -b w && export GOOSE_PUSH_FORKS="git.example.test=bot" \
      && git config goose.pushurl https://git.example.test/org/repo.git && a=$(goose-push -n) && git config goose.pushurl https://github.com/org/repo.git && echo "$a $(goose-push -n)"')"
  check "a working copy is worked on again with new settings, and removed" "b- gone refused" \
    "$(in_parent 'rm -rf /tmp/e2e-code /tmp/e2e-work && mkdir -p /tmp/e2e-code /tmp/e2e-work/other && git init -q /tmp/e2e-code/repo \
      && git -C /tmp/e2e-code/repo -c user.name=e -c user.email=e@x commit -q --allow-empty -m x \
      && export GOOSE_CODE_DIR=/tmp/e2e-code GOOSE_WORK_DIR=/tmp/e2e-work \
      && copy=$(GOOSE_SANDBOX_JOB=a GOOSE_SANDBOX_MODEL=small goose-workspace repo) \
      && again=$(GOOSE_SANDBOX_JOB=b goose-workspace -w "$copy") && [ "$again" = "$copy" ] \
      && set=$(git -C "$copy" config goose.sandbox.job)-$(git -C "$copy" config goose.sandbox.model || true) \
      && goose-workspace -d "$copy" && { [ -e "$copy" ] && left=left || left=gone; } \
      && { goose-workspace -d /tmp/e2e-work/other 2>/dev/null && other=removed || other=refused; } \
      && echo "$set $left $other"; rm -rf /tmp/e2e-code /tmp/e2e-work')"
  # Where the configuration has a push route that allows new branches only, a push that
  # would move a branch is refused by the router, before anything reaches the host.
  guarded=$(python3 - "$config/router.toml" <<'ROUTE'
import sys, tomllib
for route in tomllib.load(open(sys.argv[1], "rb")).get("route", []):
    for rule in route.get("allow", []):
        if route.get("for") == "parent" and route.get("host") and "push" in rule:
            print("https://" + route["host"] + rule["path_prefix"])
            sys.exit()
ROUTE
  )
  if [ -n "$guarded" ]; then
    move="1111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/main"
    check "a push that would move a branch is refused" 403 "$(in_parent "curl -s -o /tmp/e2e-ca.pem \$GOOSE_ROUTER_URL/ca.pem; \
      printf '%04x%s\\0report-status\\n0000' $((${#move} + 19)) '$move' | curl -s -m 10 -o /dev/null -w '%{http_code}' \
      --proxy \$GOOSE_ROUTER_PROXY --cacert /tmp/e2e-ca.pem -X POST --data-binary @- $guarded" | tail -c 3)"
  fi
  # A process whose parent is gone lands on the pod's first process, which must collect it.
  in_parent '(sleep 1 &) ; true' >/dev/null; sleep 3
  check "finished processes are collected" 0 "$(in_parent 'grep -l "^State:.Z" /proc/[0-9]*/status 2>/dev/null | wc -l')"
  check "holds no service account token" none "$(in_parent 'ls /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || echo none')"
  check "cannot reach the Kubernetes API" 000 "$(pcode https://kubernetes.default.svc/version)"
  check "cannot write to the code volume" no "$(in_parent '(touch /code/.e2e 2>/dev/null && echo yes) || echo no')"

  if $disruptive && [ -n "$(admin -n goose-parent get pvc goose-workspace -o name 2>/dev/null)" ]; then
    in_parent 'echo kept > /workspace/.e2e-kept'
    admin -n goose-parent rollout restart deployment/goose-parent >/dev/null
    admin -n goose-parent rollout status deployment/goose-parent --timeout=180s >/dev/null
    check "working copies outlast the parent pod" kept "$(in_parent 'cat /workspace/.e2e-kept; rm -f /workspace/.e2e-kept')"
  fi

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
  check "will not give tools that are not set up" refused "$(refused '{"op":"create","workspace_bytes":0,"job":"e2e","tools":["e2e-no-such-tools"]}')"
  check "will not run work on a host that is not named" refused "$(refused '{"op":"create","workspace_bytes":0,"job":"e2e","host":"e2e-no-such-host"}')"
  check "will not take an oversized workspace" refused "$(refused '{"op":"create","workspace_bytes":99999999999}')"
  made=$(spawn '{"op":"create","workspace_bytes":0}')
  if [[ $made =~ \"id\":\"([0-9a-f-]{36})\" ]]; then
    id=${BASH_REMATCH[1]}
    spec() { admin -n goose-sandbox get pod "goose-sandbox-$id" -o jsonpath="$1" 2>/dev/null; }
    check "starts a sandbox from its own template" "$(admin -n goose-spawner get deployment goose-spawner -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="GOOSE_SPAWNER_IMAGE")].value}')" "$(spec '{.spec.containers[0].image}')"
    check "the sandbox has no service account token" false "$(spec '{.spec.automountServiceAccountToken}')"
    check "the sandbox's root filesystem is read-only" true "$(spec '{.spec.containers[0].securityContext.readOnlyRootFilesystem}')"
    setting() { admin -n goose-spawner get deployment goose-spawner -o jsonpath="{.spec.template.spec.containers[0].env[?(@.name==\"GOOSE_SPAWNER_$1\")].value}"; }
    gateway=$(setting GATEWAY_ROUTE)
    if [ -n "$gateway" ]; then
      check "the sandbox is set to the gateway, not the subscription" "gateway http://$router:8080/$gateway" \
        "$(spec '{.metadata.labels.goose/billing}') $(spec '{.spec.containers[0].env[?(@.name=="ANTHROPIC_BASE_URL")].value}')"
      admin -n goose-sandbox wait --for=condition=Ready "pod/goose-sandbox-$id" --timeout=120s >/dev/null 2>&1 || true
      from_it() { admin -n goose-sandbox exec "goose-sandbox-$id" -- curl -s -m 10 -o /dev/null -w '%{http_code}' -X POST "http://$router:8080/$1/v1/messages" -H content-type:application/json -d '{}' 2>/dev/null; }
      check "and the subscription route is closed to it" 403 "$(from_it anthropic)"
      case $(from_it "$gateway") in 403 | 000) check "and the gateway route is open to it" open closed ;; *) check "and the gateway route is open to it" open open ;; esac
      [ -n "$(setting SUBSCRIPTION_JOBS)" ] ||
        check "will not put a job that is not listed on the subscription" refused "$(refused '{"op":"create","workspace_bytes":0,"job":"e2e","subscription":true}')"
      [ -n "$(setting OPEN_JOBS)" ] ||
        check "will not give a job that is not listed open network access" refused "$(refused '{"op":"create","workspace_bytes":0,"job":"e2e","open":true}')"
      [ -n "$(setting CODE_JOBS)" ] ||
        check "will not let a job that is not listed read the code volume" refused "$(refused '{"op":"create","workspace_bytes":0,"job":"e2e","code":true}')"
      check "will not take a model tier it has no model for" refused "$(refused '{"op":"create","workspace_bytes":0,"model":"no-such-tier"}')"
    fi
    spawn "{\"op\":\"delete\",\"id\":\"$id\"}" >/dev/null
    check "removes it when asked" yes "$(pod_gone "$id" 40)"
  else
    check "starts a sandbox" "an id" "$made"
  fi
  if $disruptive; then
    echo "spawner restart"
    # A launcher in the parent pod with a sandbox open, as goose would hold it.
    in_parent 'rm -rf /workspace/e2e-sp /tmp/e2e-sp && mkdir -p /workspace/e2e-sp /tmp/e2e-sp && cd /workspace/e2e-sp && echo one > a.txt && git init -q \
      && (setsid sh -c "sleep 600 | goose-sandbox-acp /workspace/e2e-sp /tmp/e2e-sp/run" >/dev/null 2>&1 &)'
    held=
    for _ in $(seq 1 60); do
      held=$(in_parent 'cat /tmp/e2e-sp/run/sandbox-id 2>/dev/null')
      [ -n "$held" ] && admin -n goose-sandbox exec "goose-sandbox-$held" -- test -e /workspace/a.txt 2>/dev/null && break
      sleep 1
    done
    if [ -n "$held" ]; then
      in_sandbox "$held" 'echo two > /workspace/a.txt' >/dev/null
      admin -n goose-spawner rollout restart deployment/goose-spawner >/dev/null
      admin -n goose-spawner rollout status deployment/goose-spawner --timeout=120s >/dev/null
      kept=no
      for _ in $(seq 1 90); do
        [ "$(in_parent 'grep -c "^+two" /tmp/e2e-sp/run/changes.patch 2>/dev/null')" = 1 ] && { kept=yes; break; }
        sleep 1
      done
      check "the work comes back when the spawner restarts under it" yes "$kept"
      check "and the sandbox is removed" yes "$(pod_gone "$held" 60)"
      in_parent 'pkill -f "sleep 600" 2>/dev/null; true' >/dev/null
    else
      check "a sandbox starts through the spawner launcher" started "did not start"
    fi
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
