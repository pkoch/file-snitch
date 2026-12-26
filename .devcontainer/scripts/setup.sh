#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"

log() {
  printf '==> %s\n' "$1"
}

fail() {
  printf 'devcontainer setup: %s\n' "$1" >&2
  exit 1
}

run_as_root() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    fail "need root privileges for package installation; install sudo or run as root"
  fi
}

install_linux_packages() {
  if command -v apt-get >/dev/null 2>&1; then
    log "installing apt packages"
    run_as_root apt-get update
    run_as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      curl \
      fuse3 \
      git \
      gnupg \
      libfuse3-dev \
      pass \
      pkg-config \
      python3 \
      sudo \
      xz-utils \
    ;
  else
    fail "unsupported Linux distro; install curl git pkg-config fuse3 libfuse3-dev gnupg pass python3 and Rust manually"
  fi
}

require_tool() {
  local name="$1"
  command -v "$name" >/dev/null 2>&1 || fail "missing required tool after setup: ${name}"
}

print_version() {
  local label="$1"
  shift
  log "$label"
  "$@" | sed -n '1p'
}

cd "$repo_root"

case "$(uname -s)" in
  Linux)
    if [[ "${1:-}" != "--skip-packages" ]]; then
      install_linux_packages
    fi
    ;;
  *)
    fail "setup currently supports Linux hosts only"
    ;;
esac

if ! command -v rustup >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -fsS https://sh.rustup.rs | sh -s -- -y --default-toolchain none
fi
export PATH="$HOME/.cargo/bin:$PATH"
rustup show active-toolchain

require_tool curl
require_tool git
require_tool gpg
require_tool pass
require_tool pkg-config
require_tool python3
require_tool fusermount3
require_tool cargo

print_version "rustc version" rustc --version
print_version "gpg version" gpg --version
print_version "pass version" pass --version
print_version "pkg-config version" pkg-config --version
print_version "python3 version" python3 --version
print_version "fuse3 pkg-config version" pkg-config --modversion fuse3
print_version "fusermount3 version" fusermount3 --version
