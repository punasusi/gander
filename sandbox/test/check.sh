#!/usr/bin/env bash
# Everything the Sandbox workflow checks, to run before a push: sandbox/test/check.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

for crate in router spawner; do
  (
    cd "sandbox/$crate"
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
  )
done

shellcheck --severity=warning \
  sandbox/goose-sandbox-acp sandbox/goose-sandbox-acp-k8s sandbox/goose-sandbox-acp-spawner \
  sandbox/goose-sandbox-entry sandbox/goose-sandbox-pack sandbox/goose-workspace sandbox/goose-push sandbox/fleet-ssh \
  sandbox/*.sh sandbox/k8s/*.sh sandbox/test/*.sh
python3 -m py_compile sandbox/test/fake_parent.py
# A Python without extraction filters takes the runner's other path: both must pass.
for python in python3 ${CHECK_PYTHONS:-}; do
  "$python" sandbox/test/host_runner_test.py
done
python3 - <<'PY'
import yaml
for path in ("sandbox/k8s/router.yaml", "sandbox/k8s/parent.yaml", "sandbox/k8s/code-pvc-k3d.yaml",
             "sandbox/k8s/spawner.yaml", "sandbox/k8s/parent-netpol.yaml"):
    docs = [d for d in yaml.safe_load_all(open(path)) if d]
    assert docs and all("kind" in d for d in docs), path
PY
echo "all checks passed"
