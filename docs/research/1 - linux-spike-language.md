# Linux spike and FUSE integration

## What the spike established

The first Linux spike needed to identify the calling process, mediate file
operations, and leave a path to macOS. The original recommendation was to
start with the high-level C API in [libfuse](https://github.com/libfuse/libfuse).
[macFUSE](https://github.com/macfuse/macfuse) provided a compatible interface
for the second platform. At the time, the [fuser](https://github.com/cberner/fuser)
crate listed macOS as untested.

The spike kept the filesystem model separate from a small C shim. That
split mattered when the two platforms needed different signatures for
`getattr`, `readdir`, and `truncate`. The shim could adapt the arguments
while the same model handled the operation on both platforms. See the
[Phase 1 lessons](./3%20-%20phase-1-lessons-learned.md) for the live tests.

## What the Rust port keeps

[The C shim](../../c/libfuse_shim.c) includes the platform headers, installs
the [operation callbacks](https://libfuse.github.io/doxygen/structfuse__operations.html),
and runs the mount loop. It reads the caller's PID, UID, and GID from
[`fuse_get_context()`](https://libfuse.github.io/doxygen/structfuse__context.html).
It also translates the bitfields in
[`fuse_file_info`](https://github.com/libfuse/libfuse/blob/master/include/fuse_common.h)
into fields with explicit widths, so Rust does not have to reproduce the
platform compiler's bitfield layout.

[The Rust callbacks](../../src/fuse.rs) borrow request paths and buffers
for one call. The [filesystem model](../../src/filesystem.rs) lives for
the mount session and owns the state that must survive between calls.

For example, when a process opens an enrolled file, the model checks the
policy and records the PID, inode, access mode, and open lock file. The
shim puts a numeric handle in `fuse_file_info.fh`. Later operations use
that handle to look up the grant. A policy reload can deny a subsequent
open while an existing descriptor remains readable. Releasing the handle
drops its grant and closes the lock file. Session teardown drops any
remaining grants.
