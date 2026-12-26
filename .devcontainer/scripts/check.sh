#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"

log() {
  printf '==> %s\n' "$1"
}

fail() {
  printf 'devcontainer check: %s\n' "$1" >&2
  exit 1
}

require_tool() {
  local name="$1"
  command -v "$name" >/dev/null 2>&1 || fail "missing required tool: ${name}"
}

cd "$repo_root"

require_tool cargo
require_tool gpg
require_tool pass
require_tool pkg-config
require_tool python3
require_tool fusermount3

log "tool versions"
rustc --version
cargo --version
gpg --version | sed -n '1p'
pass --version | sed -n '1p'
pkg-config --version
python3 --version
fusermount3 --version | sed -n '1p'

log "checking fuse3 pkg-config visibility"
pkg-config --modversion fuse3 || fail "pkg-config cannot resolve fuse3; install fuse3 development headers"

./tests/build.sh
./scripts/docs/check-docs.sh --skip-build
