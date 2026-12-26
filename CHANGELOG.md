# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- Switched source builds to Rust and Cargo while retaining version 1 policies,
  stored objects, and the local agent protocol.
- Kept open files mounted when only remembered decisions changed.

### Fixed

- Fixed a potential crash when `file-snitch enroll` cleaned up its target path.

## [0.8.1] - 2026-05-01

### Added

- Added an in-memory guarded-store backend and backend metadata/listing hooks
  for development and test workflows.

## [0.8.0] - 2026-04-29

### Changed

- Refactored `build.zig` to use data-driven test configuration, reducing code
  by 42% (99 lines removed). Unit tests are now defined in a compile-time
  array with a single loop handling all test setup.
- Split large agent, filesystem, config, and policy command implementations
  into focused submodules while preserving the existing import surface.

### Fixed

- Fixed RFC3339 timestamp validation for policy expirations and agent protocol
  deadlines.

## [0.7.1] - 2026-04-28

### Fixed

- Fixed Linux release artifact builds with Zig 0.16 and glibc fortify enabled.

## [0.7.0] - 2026-04-28

### Added

- Added `file-snitch services` commands to render, install, and uninstall the
  embedded per-user launchd and systemd service definitions.

### Changed

- Changed `doctor` to report stale per-user service files and stale loaded
  service-manager config by comparing them with the current binary's render
  output.
- Changed remembered decisions to apply by executable path, enrolled path, and
  approval class.
- Changed daemon-to-agent prompt display paths to use `~/...` for enrolled
  paths under the current user's home directory.
- Changed enrollment projection to mount guarded files from the state
  projection directory by `object_id`, instead of mounting over the target's
  original parent directory.
- Changed the projection state directory to honor `XDG_STATE_HOME`, falling
  back to `$HOME/.local/state`.

### Fixed

- Fixed invalid projection states caused by unsafe or duplicate enrollment
  object IDs and unsupported transient rename targets.
- Fixed `doctor` service checks so absent or stale service files do not fail
  because unrelated host-loaded user services are stale.

## [0.6.1] - 2026-04-27

### Changed

- Changed policy writes to store enrolled home-directory paths as `~/...`, and
  to expand that form when loading policies.
- Rejected manually configured policy paths outside the current user's home
  directory.

## [0.6.0] - 2026-04-27

### Removed

- Removed permissive legacy input aliases for prompt outcomes, linux-ui
  selections, policy expiry nulls, and the `file-snitch -V` version spelling.

### Fixed

- Fixed remembered decisions so they are stored and matched against the
  enrolled path, and so `unenroll` removes decisions attached to that path.

## [0.5.0] - 2026-04-27

### Fixed

- Fixed `unenroll` so it asks an active `file-snitch run` projection to stop,
  waits for the projected path to disappear, and then restores the guarded file.

## [0.4.1] - 2026-04-26

### Changed

- Changed the default agent user-interaction timeout from 5 seconds to 30
  seconds.

## [0.4.0] - 2026-04-26

### Fixed

- Fixed macOS root directory listing so projected parent directories do not
  hang after macFUSE mounts over the source path.
- Recovered stale macOS macFUSE mounts before respawning mount workers, avoiding
  launchd restart loops after a crashed worker.
- Reported stale target devices in `doctor` with actionable guidance instead of
  surfacing an unexpected errno stack trace.

## [0.3.3] - 2026-04-25

### Changed

- Split requester/agent protocol liveness timeouts from agent-owned
  user-interaction timeouts.

### Fixed

- Fixed macOS prompt dialogs so remembered-decision prompts compile, time out
  cleanly, and do not leave stale `osascript` windows behind.

## [0.3.2] - 2026-04-25

### Fixed

- Fixed macOS run services so launchd supplies the Homebrew paths needed by
  `pass` and its helper tools before projecting guarded files.

## [0.3.1] - 2026-04-25

### Fixed

- Fixed the test-only agent frame reader to enforce the same payload length
  limit as the socket frame reader.

## [0.3.0] - 2026-04-25

### Changed

- Changed per-user service installation to pin the `pass` binary path in the
  run service environment.

### Fixed

- Fixed enrollment on macOS so a stale LaunchAgent that cannot find `pass`
  fails before moving the target file into guarded storage.
- Fixed macOS release artifact stripping so binaries keep a Mach-O UUID that
  dyld accepts.
- Reported stale macOS run services that cannot find `pass` in `doctor`.

## [0.2.3] - 2026-04-25

### Changed

- Documented the current 1 MiB `pass` JSON/base64 payload cap as a File
  Snitch store limit rather than a `pass` limit.

### Fixed

- Reported oversized guarded-store payloads with explicit CLI and `doctor`
  diagnostics.
- Allowed `unenroll` to stream oversized guarded objects back to disk as a
  recovery path before removing the store entry.

## [0.2.2] - 2026-04-25

## [0.2.1] - 2026-04-24

### Changed

- Changed Zig toolchain selection to use Anyzig and `build.zig.zon` instead of
  the project-specific `zig-toolchain.json` checksum manifest.

### Fixed

- Fixed the `config` test root to link libc when CI cross-targets Linux.

## [0.2.0] - 2026-04-11

### Changed

- Changed `file-snitch run` and `file-snitch agent` to stay in the foreground
  and rely on the caller or service manager for supervision.
- Changed the packaged `launchd` and `systemd --user` service definitions and
  helper scripts to invoke `file-snitch` without execution-mode flags.

### Removed

- Removed the `--foreground` and `--daemon` execution-mode flags from
  `file-snitch run` and `file-snitch agent`.

### Fixed

- Fixed the smoke-test harness to supervise prompt-agent processes without
  leaking orphaned `file-snitch` children during teardown.

## [0.1.0] - 2026-04-10

### Added

- Added policy-driven exact-file enrollment, guarded custody through `pass`,
  and in-place projection back into real parent directories.
- Added a local requester/agent protocol with `terminal-pinentry`,
  `macos-ui`, and `linux-ui` frontends.
- Added per-user service helpers for `launchd` and `systemd --user`.
- Added reproducible demo, install, operations, and threat-model docs.

### Changed

- Iterated on release packaging and artifact generation.
  (Patch releases 0.1.1–0.1.12 were part of the same effort.)

### Fixed

- Fixed remembered decisions so they take effect inside the live worker on the
  next guarded access instead of waiting for remount.
