# Error Handling

This project treats errors as part of the API contract. Code should preserve
the original failure until it reaches a boundary that is responsible for
deciding what to do with it.

## Default Rule

Propagate errors from helpers and model code. A helper that cannot complete its
job should return an error, not guess whether the caller can tolerate a partial
answer.

Avoid silently discarding a `Result`. Swallowing an error is a strong claim that the
error cannot matter. If that is true, keep the swallowing local to a deliberately
best-effort helper whose name and comments make that contract obvious.

## FUSE Boundaries

Model methods use `FsResult<T>` with positive errno values. Convert errors
to negative callback results in [src/fuse.rs](../src/fuse.rs). A missing lookup
represents a definitively absent entry. Propagate permission, I/O, allocation
and other transient errors.

## Audit Events

Emit JSON from the callback boundary. Report audit write failures on stderr
and preserve the result of the operation. Never log stored data, pass payloads
or xattr values.

## Mutations and rollback

Prepare a candidate object and publish it only after the backend accepts it.
Serialize policy updates under the sidecar lock. Restore files via a private
temporary file in the destination directory and refuse to overwrite unrelated
files. Preserve the pending unenrollment record if rollback fails and report
the recovery path.

## Logging

Report failures where a caller decides to retry, downgrade or stop. Keep the
original error as context unless its message may contain secret data.
