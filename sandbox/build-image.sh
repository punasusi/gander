#!/usr/bin/env bash
# Builds the sandbox image from a goose binary built on this machine.
# usage: sandbox/build-image.sh [path-to-goose-binary]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
binary=${1:-$here/../target/debug/goose}
runtime=${GOOSE_SANDBOX_RUNTIME:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
image=${GOOSE_SANDBOX_IMAGE:-goose-sandbox:latest}

context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
cp "$binary" "$context/goose"
cp "$here/Dockerfile" "$context/Dockerfile"
"$runtime" build -t "$image" "$context"
