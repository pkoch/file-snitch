#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked
cargo test --locked

echo "==> release source tarball sanity"
release_check_dir="$(mktemp -d "${TMPDIR:-/tmp}/file-snitch-release-source-check.XXXXXX")"
trap 'rm -rf "$release_check_dir"' EXIT
python3 ./scripts/release/build-release-source-tarball.py \
  --version "$(cat VERSION)" \
  --output "$release_check_dir/source.tar.gz"
tar -tzf "$release_check_dir/source.tar.gz" | grep -Fx "file-snitch-$(cat VERSION)/scripts/release/build-release-artifact.sh" >/dev/null
tar -tzf "$release_check_dir/source.tar.gz" | grep -Fx "file-snitch-$(cat VERSION)/scripts/vendor/extract-macfuse-sdk.sh" >/dev/null
for source in Cargo.toml Cargo.lock rust-toolchain.toml build.rs src/main.rs; do
  tar -tzf "$release_check_dir/source.tar.gz" | grep -Fx "file-snitch-$(cat VERSION)/$source" >/dev/null
done
