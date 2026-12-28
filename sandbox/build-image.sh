#!/usr/bin/env bash
# Builds the images that carry goose, from a goose binary built on this machine: the
# goose sandbox image, and the parent image, which also carries the launchers.
# usage: sandbox/build-image.sh [path-to-goose-binary]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
binary=${1:-$here/../target/debug/goose}
runtime=${GOOSE_SANDBOX_RUNTIME:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
image=${GOOSE_SANDBOX_IMAGE:-goose-sandbox:latest}

context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
cp "$binary" "$context/goose"
cp "$here/Dockerfile" "$here/goose-sandbox-entry" "$context/"
"$runtime" build -t "$image" "$context"

cp "$here/goose-sandbox-acp" "$here/goose-sandbox-acp-k8s" "$here/goose-sandbox-acp-spawner" \
  "$here/goose-sandbox-pack" "$here/goose-push" \
  "$here/goose-workspace" "$context/"
"$runtime" build -t "${GOOSE_PARENT_IMAGE:-goose-parent:latest}" -f "$here/Dockerfile.parent" "$context"
