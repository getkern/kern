# Architecture

The structure of kern and the design choices behind it.

## How it works

```text
   kern  ·  one static binary, no daemon        box · run · compose · exec · pull · top …
     │
     ▼
   runtime  (kern-isolation)
     ├─ namespaces   user · pid · net · mnt · uts · ipc · cgroup
     ├─ rootfs       OCI overlay → pivot_root   (typestate: Mounted → OldRootReady → ReadOnly)
     ├─ devices      fresh /dev · --device nodes · -v volumes (symlink-safe)
     ├─ cgroups v2   MemoryMax · CPUQuota · TasksMax
     ├─ seccomp      always-on deny-by-default allowlist (+ wrong-arch / x32)
     └─ supervisor   fork → PID 1 → reap → exec / stats / stop
     │
     ▼
   images  (kern-oci)   registry v2 · sha256 per blob · in-process tar vetting
```

A box is one short-lived process tree: no daemon, no shared state.

1. **Namespaces.** `unshare` into a fresh user, PID, mount, UTS, IPC, cgroup and net namespace. The
   net namespace gets a NAT of its own (pasta) with outbound access and no reach into the host's
   loopback; `--network none` leaves it loopback only, as every SDK sandbox has it; `--net` shares
   the host's. Two user and net namespaces with their NAT already up are kept ready between boxes,
   so a box usually enters one instead of waiting for pasta, also when boxes start one right after
   another (`KERN_NET_POOL=0` turns it off). An `--image` box maps a sub-uid range by default; your
   uid is root *inside* the box only.
2. **Root filesystem.** An **overlay** by default (the image is the read-only lower, a private upper
   takes writes). `--read-only` remounts it read-only *after* a self-pivot
   (`pivot_root(".", ".")`), which works even where a bind remount is denied. Many boxes share one
   read-only image root. `--bind-rootfs` binds a `--rootfs` directly: faster on a slow overlayfs, but
   the source is mutable and shared.
3. **Devices, volumes and secrets.** A fresh `/dev` with the safe nodes (plus `/dev/net/tun` with
   `--tun`); `-v` targets resolved **symlink-safely** inside the new root; secrets on a RAM
   `/run/secrets` (`0400`); `--device` binds exactly the host nodes it names; `--gpus` binds whole
   NVIDIA cards and the host driver's libraries read-only.
4. **Lockdown.** A clean environment, capabilities stripped, an optional `--user` drop, cgroup caps,
   and an always-on deny-by-default **seccomp allowlist**: moby's default filter minus kern's 37
   escape syscalls, with wrong-arch and x32 calls refused. A call outside the allowlist answers
   `ENOSYS`, as on a kernel without it. Of the 37, 25 answer `EPERM` (but `ptrace`, which
   is permitted) and kill the caller under `--security-opt seccomp-deny=kill` or `--security-profile
   untrusted`; the other 12 answer `EPERM` or `ENOSYS` and never kill
   ([SECURITY.md](../SECURITY.md#what-a-denied-syscall-returns)).

`kern box <name> --plan` prints the exact sequence for your invocation without running it, generated
from the code. [SECURITY.md](../SECURITY.md) says where each boundary is real, cooperative or opt-in.

## Peer relays, when a stack gives each service its own namespace

A stack is normally one pod. `kern compose --no-pod` gives each service its own network namespace and
reaches peers over relays. Each service gets a stack-wide loopback alias; its own name resolves to
`127.0.0.1`, every peer to that peer's alias.

- **A relay is two processes and a socketpair**, passing the accepted socket as `SCM_RIGHTS`, because
  one process cannot enter both boxes' namespaces.
- **Which side of a shared port is the wildcard is measured**, from `/proc/<pid1>/net/tcp` of the box
  after its services have bound, and re-measured while a service has not bound yet. A wildcard
  listener that owns the port is reported by name.
- **Both halves drop their privilege or refuse to serve.** The connector drops every capability on
  entry; the listener keeps `CAP_NET_BIND_SERVICE` only for its bind. Both run with `NoNewPrivs` and a
  seccomp denylist that refuses `execve`, the file-opening family, `mount`, `ptrace`,
  `process_vm_*`, `setns`, `unshare`, `bpf` and the module calls.
- **A dead half is rebuilt** against the namespaces that exist now. An edge that keeps failing is
  printed by `kern compose ps` as `peer edge DOWN: <a> -> <b> on <port>`.
- **Every pump has `PR_SET_PDEATHSIG`**, so killing the holder leaves nothing behind; a peer reading
  through a relay then sees end-of-file and should reconnect.

## Workspace

```
crates/
  kern-cli/        the `kern` binary (published as `getkern`)
  kern-common/     shared newtypes (BoxName, …), so units can't be mixed up
  kern-oci/        OCI pull / layer extraction / whiteout (security-critical path safety)
  kern-isolation/  namespace / cgroup / mount primitives + the characterization seam
  kern-compose/    the compose-file parser, pure parsing, fuzzed on its own
  kern-compat/     the Docker Engine API on a Unix socket (`kern compat docker`)
  kern-win/        `kern.exe`, the Windows forwarder to kern in WSL2
```

GPU support grants whole NVIDIA cards as devices: `kern-cli/src/gpu.rs` reads sysfs to find the
cards, and the grant binds their nodes and the host driver's libraries. kern does not slice or cap a
GPU.

## Design choices

- **Real modules.** The binary uses ordinary modules with `pub(crate)` boundaries and a command enum
  with `match` dispatch.
- **The sandbox is a sequence of steps against a seam.** Mount and pivot operations go through the
  `kern_isolation::MountOps` trait. A `Recorder` impl captures the ordered call list so a test asserts
  it byte-identical across a refactor. Real-syscall tests still mount, pivot and assert the escape is
  blocked.
- **Mount ordering as a typestate.** `Rootfs<Mounted>` → `create_old_root()` →
  `Rootfs<OldRootReady>` → `into_readonly()` makes "remount read-only before `.old_root` exists" a
  compile error ([the post](blog/what-the-type-system-buys-you.md)).
- **Errors.** `Result` in libraries, mapped to an exit code in one place in the binary. Post-fork,
  pre-exec child code stays `exit()`-based, since a `Result` cannot unwind across `fork`.
- **Zero-heap on hot paths only**, where it matters (per-syscall buffers).

## Tests

Four layers: unit (inline `#[cfg(test)]`), integration (`tests/`, black-box binary), the
characterization seam (deterministic, privilege-free), and real-syscall tests (skipped where
namespaces or hardware are unavailable). CI runs on x86_64 and a native aarch64 runner; boards
(Pi, Jetson, UNO Q) are validated by hand. See `CONTRIBUTING.md`.
