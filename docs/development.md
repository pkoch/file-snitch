# Development

Read [CONTRIBUTING.md](../CONTRIBUTING.md) for scope, ownership, and review
conventions.

## Development environment

The [devcontainer](../.devcontainer/devcontainer.json) provides Ubuntu, FUSE 3
build dependencies, GPG, `pass`, Python, and the Rust version pinned in
[rust-toolchain.toml](../rust-toolchain.toml). Open it with your editor's Dev Containers
support or the Dev Container CLI:

```bash
devcontainer up --workspace-folder .
devcontainer exec --workspace-folder . ./.devcontainer/scripts/check.sh
```

The container requires the Linux host's `/dev/fuse`; its configuration grants
the container access to that device and the capabilities needed to mount FUSE.
The check script verifies tool versions, runs the build and Rust tests, and
checks the docs. Run the mounted suite separately.

### Native setup

Install Rust with [rustup](https://rustup.rs/). Cargo selects the pinned
toolchain in this checkout. Install Python 3 for docs and release checks.

| Platform | Build dependencies |
| --- | --- |
| Linux | A C compiler, `pkg-config`, `fuse3`, and `libfuse3-dev` (Debian/Ubuntu package names) |
| macOS | Xcode Command Line Tools, `pkg-config` and macFUSE with libfuse compatibility libraries |

On macOS, set the SDK path for the C compiler.

```bash
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
```

[build.rs](../build.rs) compiles the C shim. Linux uses `pkg-config fuse3`.
macOS uses `pkg-config fuse` or the explicit SDK directories
`FILE_SNITCH_FUSE_INCLUDE_DIR` and `FILE_SNITCH_FUSE_LIB_DIR`.
Extracting the SDK for CI builds does not install a working FUSE runtime.

## Core loop

```bash
cargo build --locked
cargo test --locked
./scripts/docs/check-docs.sh
```

Cargo builds the CLI at `target/debug/file-snitch`. The docs check builds the
CLI, checks `--version` against [VERSION](../VERSION), compares the documented
commands with its help, and loads the
[policy examples](./policy.md) with `file-snitch status` in a disposable home.
Across the project's Markdown it checks local links and section anchors. It
runs `bash -n` on Bash examples, checks the repository scripts they reference,
and parses JSON examples. It also verifies the smoke-test inventory below.
Linux CI uses `--skip-build` to reuse its binary.

[tests/build.sh](../tests/build.sh) runs formatting checks, Clippy, the build,
Rust tests, and a release-source tarball check. The tarball includes files
tracked by Git.

## Smoke tests

Build the binary first. The smoke fixtures use a fake `pass` executable and a
disposable home/store. Mounted scenarios still require a working host FUSE
runtime; fake GUI helpers exercise frontend behavior without opening dialogs.

| Command | Coverage |
| --- | --- |
| `./tests/smoke/run-empty-policy.sh` | Empty-policy daemon stays alive |
| `./tests/smoke/policy-lifecycle.sh` | Enroll, status, doctor, unenroll |
| `./tests/smoke/doctor-debug-dossier.sh` | Dossier export without guarded contents |
| `./tests/smoke/run-policy-reload.sh` | Policy changes activate and remove projections |
| `./tests/smoke/run-expired-decision-cleanup.sh` | Expired decisions are pruned |
| `./tests/smoke/run-single-enrollment.sh` | One projected file with unguarded siblings |
| `./tests/smoke/run-multi-mount.sh` | Multiple enrolled paths in one projection root |
| `./tests/smoke/run-prompt-linux-ui.sh` | Linux frontend with fake `zenity` |
| `./tests/smoke/run-prompt-single.sh` | Terminal allow, deny, and timeout |
| `./tests/smoke/run-prompt-remembered-decision.sh` | Durable choice and prompt suppression |
| `./tests/smoke/user-service-rendering.sh` | launchd and systemd service rendering |
| `./tests/smoke/run-prompt-macos-ui.sh` | macOS projection with fake `osascript` |
| `./tests/smoke/run-prompt-macos-ui-agent.sh` | macOS agent socket/frontend without a mount |

Only the mounted macOS script requires macOS. `run-multi-mount.sh` retains its historical
name; it checks the shared projection root.

[tests/verify.sh](../tests/verify.sh) combines the CI build entrypoint, the main
smoke suite, and demo checks. Run `run-prompt-macos-ui-agent.sh` separately on
macOS; that script and the docs check are separate CI steps. See
[repro scripts](../tests/repro/README.md) for intermittent process/harness failures.

## Shell and demo checks

To check each shell script's syntax:

```bash
find .devcontainer scripts tests -type f -name '*.sh' -print0 | xargs -0 -n 1 bash -n
```

CI also runs ShellCheck and `./scripts/demo/check-demo-artifacts.sh`. The latter
checks artifact presence and known leakage markers, not recording freshness.
See [demo](./demo.md) for regeneration and
[redaction review](./redaction-review.md) for manual review.

## Source layout

| Path | Responsibility |
| --- | --- |
| [src/main.rs](../src/main.rs) | Argument parsing, paths and dispatch |
| [src/supervisor.rs](../src/supervisor.rs) | Projection lifecycle and policy watching |
| [src/policy.rs](../src/policy.rs) | Policy parsing, locking, updates and decisions |
| [src/enrollment.rs](../src/enrollment.rs) | File migration and rollback |
| [src/doctor.rs](../src/doctor.rs) | Diagnostics and redaction |
| [src/agent.rs](../src/agent.rs) | Unix socket protocol and prompt frontends |
| [src/filesystem.rs](../src/filesystem.rs) | Filesystem model, authorization and audit |
| [src/fuse.rs](../src/fuse.rs), [c/](../c/) | FUSE callbacks and C ABI |
| [src/store.rs](../src/store.rs) | Pass objects and streaming recovery |
| [src/services.rs](../src/services.rs), [packaging/](../packaging/) | User service definitions and installation |

## Store testing

[Lifecycle tests](../tests/lifecycle.rs) run the CLI with a temporary home
and a fake `pass` command, including failed writes and removals.

For a real-store check, follow the [first-run walkthrough](./install.md#first-run)
with its disposable file. Use a disposable home, password store, and GPG keyring
when testing migrations or recovery behavior that could damage data.
