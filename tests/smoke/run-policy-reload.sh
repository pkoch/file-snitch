#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"

source "$repo_root/tests/smoke/lib/assertions.sh"
source "$repo_root/tests/smoke/lib/run-fixture.sh"

case "$(uname -s)" in
  Darwin) source "$repo_root/tests/smoke/lib/platform-Darwin.sh" ;;
  Linux) source "$repo_root/tests/smoke/lib/platform-Linux.sh" ;;
  *)
    echo "unsupported platform: $(uname -s)" >&2
    exit 1
    ;;
esac

cleanup() {
  cleanup_run_fixture
}

main() {
  trap cleanup EXIT

  prepare_run_fixture "run-policy-reload"
  mkdir -p "$home_dir/.kube"
  printf 'host kube\n' >"$home_dir/.kube/config"
  printf 'plain sibling\n' >"$home_dir/.kube/cache"

  start_file_snitch_run allow
  sleep 0.3
  if ! kill -0 "$daemon_pid" 2>/dev/null; then
    fail "expected run to stay alive before the first enrollment appears"
  fi

  capture_file_snitch enroll "$home_dir/.kube/config" >/dev/null
  mount_paths=("$home_dir/.local/state/file-snitch/projection")
  wait_for_mounts_ready
  platform_prime_guarded_path "$home_dir/.kube/config"

  assert_projected_file_eq_eventually \
    "$home_dir/.kube/config" \
    "host kube" \
    "expected the reconciler to project a newly enrolled file without restarting run"
  assert_eq \
    "$(cat "$home_dir/.kube/cache")" \
    "plain sibling" \
    "expected siblings to remain outside policy-driven projection activation"

  # A decision change must affect the next open without invalidating the
  # previously granted descriptor or restarting the mount.
  python3 - "$home_dir/.kube/config" "$policy_file" <<'PYTHON'
import json
import os
from pathlib import Path
import sys
import time

target, policy = map(Path, sys.argv[1:])
original = policy.read_text()

def publish(text):
    tmp = policy.with_suffix(".tmp")
    tmp.write_text(text)
    tmp.replace(policy)

executable = os.path.realpath(sys.executable)
denial = f"""decisions:
  - executable_path: {json.dumps(executable)}
    path: {json.dumps(str(target))}
    approval_class: read_like
    outcome: deny
    expires_at: null"""
assert "decisions: []" in original
with target.open("rb") as granted:
    publish(original.replace("decisions: []", denial))
    try:
        try:
            target.read_bytes()
        except PermissionError:
            pass
        else:
            raise AssertionError("policy change did not deny a new open")
        time.sleep(0.35)
        assert granted.read() == b"host kube\n"
    finally:
        publish(original)
assert target.read_bytes() == b"host kube\n"
PYTHON

  unenroll_output="$(capture_file_snitch unenroll "$home_dir/.kube/config")"
  grep -F "file-snitch: waiting for active projection to stop: $home_dir/.kube/config" <<<"$unenroll_output" >/dev/null || fail "expected unenroll to wait for active projection teardown"
  grep -F "file-snitch: unenrolled $home_dir/.kube/config from $policy_file" <<<"$unenroll_output" >/dev/null || fail "expected unenroll output to mention the target path"

  wait_for_mounts_gone

  assert_file_exists \
    "$home_dir/.kube/config" \
    "expected unenroll to restore the file after tearing the projection down"
  assert_eq \
    "$(cat "$home_dir/.kube/config")" \
    "host kube" \
    "expected unenroll to restore the guarded file contents after active teardown"
  assert_eq \
    "$(cat "$home_dir/.kube/cache")" \
    "plain sibling" \
    "expected siblings to remain after unenroll-driven teardown"
}

main "$@"
