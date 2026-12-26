# Contributing

Start with the [development guide](./docs/development.md) for setup and checks.
Before changing behavior, read the [threat model](./docs/threat-model.md) and
[error-handling conventions](./docs/error-handling.md).

File Snitch mediates individual files for one user. Policy, state, sockets,
locks, and services stay per-user. Keep product policy in Rust. The C shim owns
the FUSE boundary and syscall bridging. Authorize operations before they take
effect, and keep read-only grants from authorizing later writes.

## Commit Discipline

- keep commits small and isolated
- do not mix feature work with broad cleanup
- update docs when the user-facing behavior changes
- do not leave old compatibility shims behind unless they are explicitly needed

## Ownership Conventions

Use owned types for persisted state, policy snapshots and worker inputs.
Use references for values that stay within a call. Keep borrowed FUSE paths
and buffers inside the callback that received them.

- Keep ABI definitions and pointer conversions in [src/fuse.rs](src/fuse.rs).
- Match each C layout and document how long the referenced storage is valid.
- Use RAII for files, locks and temporary paths. When passing ownership of
  a file descriptor to C, document where C closes it.
- Publish mutations only after storage succeeds. Test the failure path.
- Run `cargo fmt`, `cargo clippy --locked --all-targets -- -D warnings` and
  `cargo test --locked` before submitting changes.

## Documentation

Give instructions one home and link to them from other pages. The README
introduces the project, the install guide owns the first-run walkthrough, the
CLI and policy pages describe behavior, and the development guide owns checks.
Update those guides when behavior changes. Keep experiments and superseded
proposals in [research](./docs/research/README.md), labeled as history.

For diagnostics or demo changes, follow the
[redaction review](./docs/redaction-review.md). Packaging changes belong with
the [release workflow](./docs/releasing.md).
