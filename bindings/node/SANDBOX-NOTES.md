# kern-sandbox (Node): the operational notes

The long tail, kept out of the package README. None of it is needed for a first call; read it when a
box does something you did not expect. The Python binding has the same list, with more of it:
[SANDBOX-NOTES.md](https://github.com/getkern/kern/blob/main/bindings/python/SANDBOX-NOTES.md).

**Writable paths: `/workspace`, `/tmp` and `/dev/shm`.** The box root is read-only, so `/tmp` is a
64 MiB tmpfs this binding mounts for you. It is charged to the box's memory cgroup, so it never fills
the host disk, and filling it returns `ENOSPC` at its size while the box lives: under a 128 MiB cap, a
64 MiB `/tmp` stopped writes with `ENOSPC` at 64 MiB, and a 128 MiB one was an OOM. Resize with
`tmpfs: { "/tmp": "512m" }`, remove with `tmpfs: {}`, or bind your own directory at `/tmp` through
`mounts`. **The unit is required and the target may not contain a `:`**: kern's CLI reads a bare
`"64"` as 64 bytes and `"0"` as unlimited, so both are refused here. A size larger than `memoryMb` is
refused too.

**`memoryMb` bounds the cgroup, not the workload's usable memory.** Memory-backed filesystems in the
box share the cap, and `/dev/shm` has no size of its own (the kernel default, half of host RAM): 200
MiB written there under `memoryMb: 128` OOM-kills the box. `tmpfs: { "/dev/shm": ... }` is refused;
`mounts` at that target is accepted, but a plain directory there is unbounded on disk and outlives the
box.

**Scratch does not survive a call, except in a `kernel()`.** Each `runCode` is a fresh box, so `/tmp`
is fresh while the workspace persists. A `kernel()` is one long-lived box, so its `/tmp` accumulates
across cells until it fills (`ENOSPC`). Put anything a later call needs in the workspace. The `setup`
box gets no default `/tmp` cap, because an install needs room.

**A fault ends a `kernel()`, and only the workspace comes back.** A killed cell (OOM, timeout, a
blocked syscall) takes the interpreter with it, and the next `runCode` throws `kernel is dead: a prior
cell ended it (oom)` rather than handing back a fresh interpreter in silence. Open a new kernel and
re-run the setup cell.

**Toolchains in the box need two writable places, and the error names neither.** Go reports `failed to
initialize build cache at /root/.cache`; npm reports a failed `mkdir /root/.npm` as `Invalid response
body while trying to fetch https://registry.npmjs.org/...`, which reads as a network fault and is not
one. Pass both:

```js
new Sandbox({
  image: "golang:1.23-alpine",
  env: { HOME: "/workspace" },   // npm's ~/.npm, Go's ~/.cache, Rust's CARGO_HOME, .NET's NuGet
  tmpfs: { "/tmp": "512m" },     // scratch; 64 MiB fits a small install, a real one needs more
});
```

**The fault taxonomy does not depend on the language.** `fault` comes from a descriptor kern writes at
teardown, so a Node process or a Go binary past its cap is `oom` like a Python cell, and `./hog ||
echo handled` is still `oom` because the kill takes the whole box. A toolchain that cannot start
(no `HOME`) is an ordinary `exitCode 1, fault null`, so give it `HOME` before reading anything into a
clean exit 1.

**Nothing bounds the workspace unless you ask, and `df` inside the box reports the host.** The
workspace is a host directory charged to your disk: a 400 MiB file under `memoryMb: 128` returns
`fault: null`. `workspaceMaxBytes` stops the call that crosses it with `workspace_full`. The default
workspace is a temp directory removed on close; a `workspace` you pass is not.

**`network: true` puts the box in the host's network namespace**, so a server bound to the host's
`127.0.0.1` is in reach. `network: false` refuses the same request and `egressAllow` answers `403`,
localhost included.

**Pin the image by digest when a run must be reproducible.** `image: "alpine@sha256:..."` works and is
cached by digest. kern does not record the digest a tag resolved to.

**An enforced `pids` cap produces no fault, deliberately.** A refused `fork` returns `EAGAIN`; code that
catches it and exits 0 reports `fault: null, success: true`. The cap is still enforced.

**`language` does not promise what is in the image.** On the default `python:3.12-slim`, `python`,
`sh` and `bash` run and `node` does not: `{ language: "node" }` there is refused before a box starts.
On an image you named, a missing interpreter comes back as `exec_failed`, naming the binary and the
image. A `command not found` inside your script stays an ordinary non-zero exit.

**Which failures throw, and which come back as a fault.** kern's exit 125 with its own diagnostic (a
mount refused at runtime, an unmappable `user`, a seccomp, AppArmor or cgroup setup error) throws:
no code ran. An image that cannot be pulled does not: kern exits 1 and `runCode`/`run` return
`fault.type: "startup_failed"` with kern's message in `stderr`. A `kernel()` throws for either,
because there the box is the session. Branch on `fault`, not on `exitCode`.

**`readFile` refuses anything that is not a regular file.** A FIFO the box leaves at a name would
otherwise make the host's read wait for a writer that never comes.

**Snapshots are opt-in in this binding.** `snapshot()`/`restore()` need `KERN_SANDBOX_SNAPSHOT=1` and
are not available on macOS; the Python binding has neither restriction. `restore` refuses absolute,
`..` and symlink members.

The MCP server (`kern-mcp`) ships in the Python package: `pip install kern-sandbox`.
