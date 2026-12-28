# Security Policy
kern runs untrusted images inside a sandbox. This file is the security model and how to report a
problem with it.

## Reporting a vulnerability
**Please do not open a public issue for security bugs.** Report privately via GitHub Security
Advisories ("Report a vulnerability" on the repo) or email hello@getkern.dev. You will get an
acknowledgement and a coordinated-disclosure timeline.

## Threat model
Assets, entry points and the two trust levels (a kernel-enforced boundary versus a cooperative
governor) are tabulated in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

**In scope. Kernel-enforced isolation must hold:**

- A malicious OCI image or `--rootfs` must not read or write host files outside the rootfs (path
  traversal, cross-layer symlink escape, whiteout-through-symlink, tar traversal).
- A box must not see or affect host processes, mounts, or other boxes.
- A box must not read or write kern's own runtime registry (a peer box's ssh host keys, secrets, and
  recorded capability/seccomp posture) through any host-path input: `-v`, `--secret`, `--env-file`,
  `--rootfs`, the `kern build` context/`-f` Dockerfile, or `kern cp`/`kern save -o`.
- Resource limits must hold WHERE KERN SAYS THEY DO. A cap reported as in force while the kernel is
  not enforcing it is in scope. A host with no cgroup delegation, where `kern box` warns and runs
  uncapped (`--require-limits` makes that fatal) and which `kern doctor` names, is not a
  vulnerability. The workspace cap (`workspace_max_bytes`) is cooperative by construction, and its
  documented overshoot is not a finding.
- seccomp must block the dangerous syscall set unconditionally.

**On Windows, kern runs in its own WSL2 distro as its ordinary user `kern` (uid 1000), never as
root.** Started as root, kern becomes that user in a delegated cgroup subtree before anything else,
in a terminal and session of its own, so uid 1000 cannot push input into root's shell. A process that
escaped a box would have no capability and no access to other distributions' disks, but it would
reach the Windows user's files under `/mnt/c`, which kern must use to run a project from `C:\` (as
Docker Desktop's file sharing does). WSL2 distributions share one VM and one kernel, and Microsoft
does not treat them as a security boundary between each other.

**On macOS, kern runs inside a Lima VM** the installer creates, with your home mounted writable.
Boxes are isolated inside that VM as on Linux. The VM sees your home and nothing else of the Mac, and
kern refuses a bind source outside it. A process that escaped a box into the VM would reach what the
VM reaches, your home included.

**Out of scope, by design: the GPU.** A box can be given a whole GPU as a device; kern does not split
or cap it, so there is no GPU limit here to attack.

**An unprivileged user namespace is itself kernel attack surface.** kern's isolation is *built on*
one, and user namespaces have been a frequent source of kernel privilege-escalation CVEs. Running
untrusted code in a box hands it that surface to probe.

## kern or a microVM
kern isolates with namespaces, seccomp and a pivoted root: millisecond start, one small binary, no
VM, no daemon. That boundary is real and its attack surface is the host **kernel**, so a kernel
privilege-escalation bug is an escape.

- **Reach for kern** when the code is yours or semi-trusted: CI jobs, build steps, dev sandboxes,
  your own agent's tool-calls under your supervision.
- **Reach for a microVM** (Firecracker, Kata) or gVisor when you run actively hostile, multi-tenant
  code from strangers on one host, and a hardware-virtualization boundary is worth the startup cost.

## Credentials and network in the sandbox SDK
The SDK (`kern-sandbox`, and the MCP server built on it) runs code an agent wrote. That is two
threats, and the defence against the first does not cover the second.

- **A compromised dependency** is contained by the filesystem and the network: no network unless
  asked, a read-only root, and only the host paths you name. A `setup=` step gets the network for
  that step alone, in its own box, and what it installs is mounted read-only into every later call.
- **A prompt-injected agent** runs exactly the code it was asked to run, so containment does not
  help. The defence is that credentials are never in the box: mounts over the host's own
  directories, kern's own state and 17 credential directories by name (`.ssh`, `.aws`, `.kube`,
  `.gnupg`, `.netrc`, `.npmrc`, `.git-credentials` and the rest, plus `~/.config/gh`,
  `~/.config/gcloud`, `~/.config/doctl` and `~/.config/rclone`, and 9 shell and client history
  files) are refused, with no opt-out, and the box does not inherit the caller's environment: only
  what `env=` passes reaches it.

The SDK's network has three settings. None is the default, for the SDKs, `kern-mcp` and `kern sandbox
run` alike (a `kern run` box, by contrast, has a NAT of its own). `egress_allow=[...]` opens the named
hosts and nothing else, through an isolated network namespace and kern's filtering proxy.
`network=True` shares the host network, the host's loopback and its services included. For code from
strangers on shared hardware, see [kern or a microVM](#kern-or-a-microvm).

## What is enforced now
- **Namespaces**: user, PID, network, UTS, IPC, mount and cgroup. By default the network namespace
  has a NAT of its own, as a Docker container's does: outbound to the internet and the LAN, while
  the host's loopback-only services are not reachable (measured with a canary on `127.0.0.1`).
  `--network none` leaves it loopback only, and so does every SDK sandbox.
- **`pivot_root`** into the rootfs: a writable overlay over the image cache (shared read-only), every
  write landing in a per-box upper discarded on exit; `--read-only` remounts it read-only.
- **Least-privilege capabilities**: 27 caps, every one outside Docker's default set (module load,
  raw I/O, `SYS_TIME`, `SYSLOG`, `BPF`, `PERFMON`, MAC and audit admin, `SYS_BOOT`, `SYS_PTRACE`,
  `NET_ADMIN`, `SYS_ADMIN`, `DAC_READ_SEARCH` and the rest Docker and Podman drop) are dropped from
  the effective, permitted, inheritable, **ambient and bounding** sets just before exec, so no
  setuid or file-capability binary in the image can wield them. Dropping `SYS_PTRACE` closes the
  **cross-UID** `/proc/<pid>/mem` read in a multi-uid box. A **same-uid** read inside one box stays
  possible and is not a boundary: a box is one trust domain. Host and peer-box memory is
  unreachable, because those pids are not in the box's pid namespace.
- **Always-on seccomp, allowlist by default**: moby's default filter minus kern's 37
  (deny-by-default, the long tail returning `ENOSYS`); `KERN_SECCOMP=denylist` opts out to the wider
  denylist. Either posture lists the **37 escape syscalls**: 25 that answer `EPERM` (or kill, see
  below) plus the 12 that return an errno and never kill (ten `EPERM`, two `ENOSYS`). One of the 25
  is `ptrace`, which the default verdict permits (see below), so 36 are refused under it and all 37
  under the kill verdict. A rootless `--privileged` box denies 5 fewer. Ask the binary rather than
  this file: `kern box <name> --image <ref> --show-config` prints `seccomp_denied_syscalls` from the
  live lists (the count includes `ptrace`).
- **Four syscalls are filtered on their ARGUMENTS**: `clone` on its namespace flags, `socket` on its
  family, `setsockopt` on two `SOL_PACKET` options and `ioctl` on two terminal requests (below).
- **`socket(AF_VSOCK, …)` and `socket(AF_XDP, …)` are refused** with `EAFNOSUPPORT`, in BOTH the
  denylist and the allowlist.
- **Device access is deny-by-default**: the box's `/dev` is a fresh box-owned tmpfs shadowing the
  image's, with only `null`, `zero`, `full`, `random` and `urandom` bound in.
- **Landlock write-allowlist** (`--landlock-rw <path>`, opt-in, Linux 5.13+): a kernel LSM confines
  the box's writes to the named paths while the root stays read+exec, with symlinks opened
  `O_NOFOLLOW`. Measured with a positive control: enforced on Linux 7.0 and on Ubuntu 24.04 as root (a
  write outside the grant is denied at uid 0 too); **refused**, never run unconfined, on a Raspberry
  Pi 5 whose only LSM is `capability` and on a Jetson Orin Nano (5.15-tegra). Its limits, measured:
  - **A FIFO inside the grant is a channel out.** A named pipe in the granted directory, read from
    outside the confinement, carries data past the boundary. Landlock bounds *where bytes land*, not
    *who reads them*.
  - **Metadata is not confined, only content.** Landlock has no right for `chmod`, `chown` or
    `utimes`: a confined command changed the mode, owner and timestamps of a file outside the grant
    while a write to its contents was denied. The gap is in the LSM; kern cannot close it. In a box the
    reach is what was mounted into it.
  - **A device node inside the grant is granted as a device**, writable raw. Creating one needs
    privileges the box does not have, so this applies only if the operator put one there.
- **Egress allowlist** (`--egress-allow`, opt-in): the box reaches the network only through a
  kern-run filtering proxy. **SSRF-guarded**: a domain resolving to any non-public address is refused
  even if allowlisted. A domain sharing a CDN with an allowed one is reachable over HTTPS, so this is
  an application-layer allowlist for a semi-trusted workload, **not a hard exfiltration boundary**.
  Full model in [docs/EGRESS.md](docs/EGRESS.md).

### What a denied syscall returns
Real escape vectors (kexec, module load/unload, the mount API, `bpf`, `process_vm_readv`/`writev`,
`setns`/`unshare`/`pivot_root`) answer **`EPERM`** by default, as under Docker's default filter, so
software that probes one (a browser's or bubblewrap's `unshare`) reports it instead of dying. None of
them ever runs. `--security-opt seccomp-deny=kill` makes them **kill** the caller with `SIGSYS`, and
so do `--security-profile untrusted` and every SDK sandbox: the kill is the verdict a supervisor
reads as "this code tried to leave" (`escape_blocked`). `kern exec` and a health probe get the box's
own verdict.

`ptrace` is **permitted** under the default verdict, as in Docker's and Podman's default profiles, so
`strace`, `gdb` and profilers work. It reaches the dumpable, same-uid processes of the box's own pid
namespace (shared with nothing). A `kern exec` child is not dumpable from its fork to its `execve`, so
the box cannot read its descriptors or attach to it while it is still kern (runc's CVE-2016-9962
class, attacked in `pentest/pentest-ptrace.sh`). `CAP_SYS_PTRACE` stays dropped. Under the kill
verdict, `ptrace` is denied again.

Twelve, in eight families, are denied and never kill, under any verdict, because software probes them and falls back
(Redis or Node take their epoll path): ten (io_uring's three,
`userfaultfd`, `perf_event_open`, the keyring's three, `syslog`, `open_by_handle_at`) return
**`EPERM`**, as Docker's default profile does, and `clone3` and `listns` return **`ENOSYS`**, the one
answer glibc falls back from in `pthread_create`. Measured against Docker 29: the same errno for each.

Two rules refuse an **argument**, returning what a kernel without the feature returns:
`socket(AF_VSOCK, …)` and `socket(AF_XDP, …)` get `EAFNOSUPPORT`, and the two `SOL_PACKET` options
that enable a caller-chosen `virtio_net_hdr` get `ENOPROTOOPT`. Ordinary sockets and packet capture
keep working. This is for compatibility, not concealment: a kernel that implements the option
returns success, so the refusal shows a filter to anyone who knows the host kernel has the feature.
A third, `ioctl(TIOCSTI)` and `ioctl(TIOCLINUX)`, answers `EPERM`: both push bytes into the input of
the terminal the box was started from, and neither has a use inside a box.

Measured inside a box on x86_64, kernel 7.0:

| syscall probed inside the box | result |
|---|---|
| `io_uring_setup` (denied, degrade set) | `-1 EPERM`, process survives, also under `seccomp-deny=kill` |
| syscall number 998 (exists on no kernel) | `-1 ENOSYS`, process survives |
| `kexec_load`, `bpf`, `mount` (denied) | `-1 EPERM`, process survives; killed by `SIGSYS` (exit 159) under `seccomp-deny=kill` |
| `ptrace(PTRACE_TRACEME)` | `0` in a box; killed by `SIGSYS` (exit 159) under `seccomp-deny=kill` and `--security-profile untrusted` |
| the same calls with no kern filter (control) | a *different* errno, never `ENOSYS` |

A survivable denial reveals no more than a fatal one: what is cheap to enumerate is the
**permitted** set, since a permitted syscall runs and returns its own errno.

### Read-only and cgroup-mask integrity
The default cap drop removes `CAP_SYS_ADMIN`; `--privileged` or `--cap-add SYS_ADMIN` gives it back,
held only over the box's own user namespace. The always-on filter **refuses** the mount API
(`mount`, `umount2`, `pivot_root`, `setns` and the whole reconfiguration family, new mount API
included), so a box cannot re-mount its root writable OR `umount` the cgroup masks to reach the host
hierarchy, whatever caps it holds.

### Boxes that run a container runtime (`--privileged`)
By default a `kern box`, docker-in-docker or BuildKit cannot run inside a box: their namespaces are
refused (`EPERM`). `--privileged` gives the box:

- **exactly five** relaxed syscalls: `unshare`, `setns`, `mount`, `umount2`, `pivot_root`. The keyring
  stays denied, with `ENOSYS` instead of `EPERM` (the one refusal runc steps over): the kernel's owner
  check on a key compares the uid, and the box's root has the operator's, so an open `keyctl` would
  hand the box the operator's keys by serial number;
- every capability in the box's OWN user namespace, acting on the box's namespaces only;
- a writable cgroup tree one level BELOW the cgroup that carries its `memory.max` and `pids.max`, so
  nothing it writes lifts them;
- a sysfs of its own network namespace on `/sys`;
- `/dev/tty` when the box's terminal is its own (`-t`) or none (detached, or through kern's Docker
  socket). A foreground box launched from a terminal gets none: there it would be the operator's.

Unlike Docker's `--privileged`, it gets none of the host's devices and cannot write the host's kernel
settings (`/proc/sys`, `sysrq-trigger`, sysfs knobs). `pentest/pentest-privileged.sh` checks this in
11 cases with positive controls (caps holding from a cgroup the box made; docker:dind, moby/buildkit
and a nested `kern run` working). moby/buildkit:rootless needs its `/etc/subuid` to name ids the box
has (65536 on a stock host; its default `user:100000:65536` lies past them).

**Rootless-only, gated on the effective mapping, not the caller's euid:** honoured only when
`/proc/self/uid_map`, read after the namespace is set up, maps the box's root to an unprivileged host
uid, and refused as real root, where a relaxed `mount` could reach the host-global `/proc/sys`.
Rootless, those knobs stay unwritable: verified against `core_pattern`.

### Boxes that run a browser's own sandbox (`--security-opt nested-userns`)
Chromium confines each process it does not trust in a new user, pid and network namespace, under a
seccomp filter of its own: a second boundary inside the box. In a default box it does not start (its
namespaces are refused), and `--privileged` would re-allow `mount` and `setns` too, which it never
calls. `--security-opt nested-userns` (set by `kern browser`) allows **`unshare`, and `clone` with a
namespace flag**, and nothing else: `setns`, `mount`, `umount2`, `pivot_root`, the new mount API and
`clone3` stay refused, for the box and for everything it starts.

**The kernel holds the line on what those namespaces may be.** Any namespace but a user namespace
needs `CAP_SYS_ADMIN` in the caller's user namespace, and a box has none in its own (the option is
refused beside `--cap-add SYS_ADMIN`). So the box makes one only inside a user namespace it made
first, which owns it; the capabilities it holds there act on those namespaces, and on files whose
owner and group that namespace maps, which are only the box's own ids. What the option opens is
kernel code reachable from a user namespace, the reason it is not a default. As real root the box's
root is the host's, with Docker's default capabilities (`CAP_DAC_OVERRIDE` among them), so a nested
namespace adds no reach over files the box did not have. `pentest/pentest-nested-userns.sh` checks
it in 27 cases, rootless and as root, and Chromium starts with its own sandbox on.

**On Ubuntu 23.10 and later**, `kernel.apparmor_restrict_unprivileged_userns=1` makes such a nested
namespace with no capabilities, as root too: the box's processes hold no `CAP_SYS_ADMIN`, which is
what the restriction looks at. The kern binary then needs the profile `kern doctor
--apparmor-profile` prints (one permission, `userns`), which its boxes inherit.

### Pods share two namespaces, and one of them is the identity domain
Read from `/proc/self/ns` in four boxes alive at the same time:

| namespace | in a pod | standalone |
|---|---|---|
| **user** | **shared** | private |
| **network** | **shared** | private |
| mount, PID, IPC, uts, cgroup | private | private |

Pod members are one identity and capability domain: root in one member and root in another are the
same mapped authority, and a capability held over that namespace is held by all of them. They also
share `127.0.0.1` and the abstract socket namespace, so a loopback listener in one member is reachable
from another:

```sh
kern pod create p
kern box srv --image alpine --pod p -d -- sh -c 'echo secret | nc -l -p 9999 -s 127.0.0.1'
kern box cli --image alpine --pod p    -- nc -w 2 127.0.0.1 9999    # prints: secret
```
The same command from a box outside the pod reaches nothing.

**Put workloads in one pod only when you would have put them in one trust boundary anyway**, as a
compose stack is, not to start a box faster ([BENCHMARKS.md](docs/BENCHMARKS.md): 2.59 ms against
3.89). A pod maps a sub-uid range by default,
as a standalone `--image` box does; `--no-uid-range` asks for the tighter single-uid map.

## Resource caps
Inside the systemd **user** manager's tree, `kern box` caps directly in its delegated `kern.slice`;
where that is out of reach it falls back to a transient `systemd-run --user --scope` with
`MemoryMax`/`TasksMax`. Either way fork bombs and OOM are cgroup-enforced, verified by read-back.

**Defaults.** A box with no `--memory` is bounded by the host's RAM and may use the host's swap;
`--memory M` allows M of swap, `--memory-swap-max` sets it. An OOM kills the process the kernel picks
and the box goes on; `--oom-group` kills every process in the box. The Python and Node sandboxes pass
`--oom-group` and a 512 MiB budget with no swap.

**`--require-limits` makes the uncapped fallback fatal.** With it (or `KERN_REQUIRE_LIMITS`) a box
refuses to start unless the memory and pids caps are in force, **read back from the cgroup**. cpu and
cpuset stay best-effort, as they carry no containment role. It also refuses when a `memory.high` on a
cgroup above the box is below the box's cap, since the kernel would throttle there instead of
OOM-killing. Without the flag kern prints a note naming that cgroup, and never changes it.

**`kern exec` and the box's caps.** An exec'd command inherits them **only where the box sits in a
delegated cgroup kern can write**. On the rootless per-box-scope path (an SSH login whose shell is a
sibling scope) it runs **outside** the box's caps, and kern warns.

## Delivering an environment, and who can read it
`--env-file` keeps a secret out of `argv`, where the process table shows it to every local user while
the box lives. That is all it buys.

**Against another user on the host**, the file's mode is the guard. The Python binding's LangChain
policy passes the environment in an anonymous `memfd`: no file name to open, and nothing left behind
by a `kill -9` of the caller.

**Against another process of the SAME user, it is not a boundary.** kern does not close descriptors
it did not open, so an inherited one stays open for the life of the box: `/proc/<kern-pid>/fd/N` is
readable by anything running as you (measured). So: better than `argv`, better than a named file
after the process dies, and the same as either while it lives. A host where other local processes are
hostile is not one to hand a secret to through any of these paths.

## Flags that change the posture
- **`--security-profile untrusted`**: an opt-in bundle for code nobody has read: the seccomp
  **allowlist**, **`--cap-drop ALL`**, **`--read-only`** root, **no-new-privileges** and the kill
  verdict, applied as a BASE that explicit flags override. It does not change the network: add
  `--network none` for a box with no way out.
- **`--security-opt no-new-privileges`** stops a setuid or file-capability program from raising its
  caller. Without it `sudo` works, as in a Docker container, up to the bounding set, which equals the
  box's own `CapEff` (`00000000a80425fb`, Docker's default). The sandbox SDKs always pass it.
- **`--apparmor <profile>`** enters a pre-loaded AppArmor profile on the box's `exec`, layered over
  namespaces and seccomp (Docker's `--security-opt apparmor=`). A missing or unloaded profile fails
  closed.
- **`--user UID[:GID]` (or a name)** drops the workload after all privileged setup and the
  capability drop.
- **`--tmpfs PATH[:size]`** mounts a fresh `NOSUID,NODEV` tmpfs.
- **`--net`** (`--network host`) shares the host network namespace: **no network isolation**.
- **`--tun`** binds `/dev/net/tun` in. The box holds `CAP_NET_ADMIN`, but only over namespaces its
  user namespace owns, so even with `--network host` it **cannot reconfigure the host's interfaces**
  (`EPERM`).
- **`-v src:dst`** binds a host path in. A writable volume is a hole through the sandbox by design;
  use `:ro`.
- **`-p [ip:]host:box`** binds **`0.0.0.0` by default**: every interface, the LAN included.
- **`kern exec`** is restricted to the user who started the box.
- **`kern cp`** resolves the in-box path with `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`, so
  every symlink and `..` resolves as if the box root were `/`: a hostile image cannot make the copy
  touch a host file (the CVE-2019-14271 class).
- **`kern pause`/`unpause`** write only the box's own cgroup and refuse when it has none.
- **What kern RENDERS is sanitised; what the WORKLOAD wrote is not.** Box names cannot carry control
  characters, and `ps`, `top` and `inspect` strip escape and carriage-return bytes. **`kern logs`
  passes the workload's bytes through**, as `docker logs` does, so a hostile workload CAN colour,
  retitle and overwrite lines in the terminal reading its log. Where output goes to a model, the
  LangChain renderer and the MCP server strip ANSI and control characters.

## OCI pull, build and push
- **Integrity**: every blob is verified against its `sha256:` digest before use, which defends
  against a compromised or MITM registry beyond TLS.
- **Layer vetting, in-process.** Absolute and `..` paths, device nodes, escaping hardlink and
  symlink targets, decompression bombs and too many entries are rejected before anything is written.
  A layer may expand to 20 times its compressed size, never less than 2 GiB nor more than 64 GiB.
- **Isolated staging, no-follow merge**: each layer extracts into a fresh staging dir, then merges
  into the rootfs refusing to traverse any symlink, closing the cross-layer escape class by structure.
- **Image file modes are preserved** (sticky `/tmp`, setuid `sudo`) in kern's cache, which only the
  caller can enter (`0700`). `kern pull --dest` clears setuid and setgid, because that tree may be
  reachable by other users, and a setuid-root file pulled by root would be a way to host root.
- **File capabilities are kept like the setuid bits**, in the cache and not in a `--dest` tree, as v3
  capabilities whose root is the caller's uid: honoured in a box, by nothing on the host (measured).
  The box's capability set bounds them, and `no-new-privileges` disables them.
- **`push`** and **`save`** write each file with the owner and group the box sees, as docker's
  layers do. A setuid bit survives where that owner is one the box can name, a setgid bit where the
  group is. An id the box cannot name goes out as the overflow id (65534), what the box itself sees,
  and loses its setuid/setgid bit. A file capability goes out as v2; a v3 one whose root is not the
  box's is dropped.
- **kern's data is its user's alone.** Volumes, boxes and images are under folders only that user can enter
  (`0700`), whatever the umask; the first command after an update closes folders an earlier release left
  open, and `kern doctor` says whether they are.

## Registry authentication
- Auth follows the standard registry-v2 challenge, so any compliant registry works, anonymously or
  with `kern login`.
- **Every request is TLS-pinned**: `--proto =https`, `--proto-redir =https` where redirects are
  followed, a bounded `--max-redirs` and a `--` URL terminator, so a hostile registry cannot
  downgrade a fetch to `http://` or `file://` or smuggle a `-`-leading URL into a flag.
- **Credentials never touch argv.** They are stored `0600` in a `0700` dir, base64-encoded for
  obfuscation only (the mode is the protection), read from the terminal with echo off, and fed to
  `curl` through a `-K -` **stdin config**, so no same-uid process can read them from
  `/proc/<pid>/cmdline`.
- **Realm pinning (CVE-2020-15157 class).** For a Bearer challenge the stored password goes to the
  advertised token realm **only if that host is the registry host or a subdomain of its parent
  domain**; otherwise the token is fetched anonymously, with a warning.

## GPU: a device grant, not a slice
`--gpus device=0` (or the CDI spelling `--device nvidia.com/gpu=0`) gives a box one whole card,
through the host's driver; kern does not split or cap it.
A granted card is NOT a boundary against malicious code in the box: the workload has the driver's whole attack surface, reachable with a raw
ioctl even with no vendor library loaded, which `pentest/pentest-gpu-claims.sh` measures. Grant a
card only to workloads you would trust with that hardware.

**Other cards.** A card you did not name has no device node in the box, and CUDA cannot initialise
it: that line holds, measured. `/proc/driver/nvidia` names only your card, so the others' model, UUID
and video BIOS are not readable. The host's PCI bus is still readable, so **how many cards the host
has, and their addresses, can be worked out** from inside (masking it would break drivers).
Enumeration, not access.

**NVML reports HOST process ids for the card's other users.** `nvmlDeviceGetProcessUtilization` in a
box holding a card returns the host-namespace pids of every process using it, other tenants'
included (measured); `nvmlDeviceGetComputeRunningProcesses_v3` is filtered to the box. It discloses
the existence, pid and GPU utilisation of other work on the card, not its memory, data or any way to
touch it. kern does not filter the driver's call. **If two workloads must not learn that the other
exists, do not grant them the same card.**

NVIDIA's licence terms do not license GeForce and Titan cards for datacenter deployment; kern does
not detect or warn about that.

## Secrets (`--secret`)
`--secret` delivers a value as `/run/secrets/<name>`, mode **0400**, outside the image and the
environment. Three forms: `NAME=value` (inline, and **visible in the host's `ps`**, so prefer a file
or stdin for real secrets), `NAME=-` (read from kern's stdin, never in argv), and `SRC[:NAME]` (a host
file; a world-writable source is refused and a group-readable one warned).

The bytes are read on the host **before the fork** and written to a RAM-backed tmpfs in the box, never
to the overlay upper, and are gone when the box exits. A hostile image
shipping `/run/secrets` as a symlink is neutralised: each file is created `O_EXCL | O_NOFOLLOW` inside
the box-owned tmpfs.

## SSH (`--ssh`)
`--ssh PORT` runs a throwaway `sshd` **inside** the box, published through the rootless forwarder. It
is for interactive access, not a hardened bastion.

- **Keys never touch the image.** Without `--ssh-key`, kern generates a throwaway ed25519 keypair in
  the owner-only runtime dir.
- **Needs a group mapping**: sshd's privilege separation calls `setgroups`, which a single-uid user
  namespace forbids.
- **The forked sshd, and its shells, run WITHOUT the box's seccomp filter and with the pre-drop
  capability set**, because they are forked before both steps.
- **It logs in as (namespaced) root even with `--user`**, for the same reason.

## Volumes
- **Named volumes** live under `~/.local/share/kern/volumes`.
- **Per-volume quota** is real only when the box runs privileged (ext4-on-loop); otherwise it falls
  back to a plain directory and kern **says the quota is not enforced**.
- **Network volumes** (`nfs://`, `smb://`, `sshfs://`) mount rootless via FUSE.

## Supervision (`--timeout`, `--health-action`)
The watchdogs run **host-side**, forked **before** the box's `unshare(CLONE_NEWPID)`, the only place
from which they can reliably signal the box's ns-init. An in-box process cannot reach them: the
foreground `--timeout` pipe is `FD_CLOEXEC`, and the target pid comes from the trusted `fork()` return
or the host-only registry, never from anything the box can write.

Known, bounded limitation: `--health-action restart` re-reads PID 1 from the registry and `SIGKILL`s
it, and in a restart gap that pid could in principle be reused by another process **of the same
user** before the kill lands. The window is sub-quantum and not attacker-targetable: an unprivileged
kill only reaches same-uid processes, and an in-box workload cannot create host-namespace processes.
It is not a cross-tenant boundary.

## Check it yourself
The adversarial suites in [pentest/](pentest/) (`pentest/run-all.sh` runs every one) ask the kernel
what is true rather than asking kern. Among what they assert: that a published port cannot tunnel
into a host service, that `--ssh` does not hand out the host's shell, that `kern exec` does not
escape the box, that a box cannot raise its own `memory.max` and sees no cgroup above its own, that
a device not granted does not cross, that a SIGKILLed supervisor does not leave a host port held,
and that `kern doctor`'s GPU report matches the host's driver.

```sh
sh pentest/pentest-gpu-claims.sh ./target/release/kern
```
```sh
cargo build --release
sh pentest/run-with-local-registry.sh ./target/release/kern pentest/pentest-ports.sh
```
The wrapper serves the test image from your loopback (no registry account or network). Exit status is 0 only if every asserted property held; a host that cannot answer a question
reports `SKIP` with the reason, never a pass.

## What a release contains
Every release carries `kern.spdx.json` (SPDX 2.3), signed with minisign like the binaries
(`target=sbom` in the signed comment). It lists each published file with its SHA256 and contents:
each binary's Rust crates as compiled for that target (version, license, `purl`, `Cargo.lock` SHA256;
build-only crates apart), the Rust standard library and the static C runtime (musl, or MinGW-w64 in
`kern.exe`), and the Alpine packages of the WSL rootfs with their licenses. A crate under a license
outside `scripts/sbom.py`'s list fails `scripts/sbom-check.py` on every change. To check the file, with
either release key:

```sh
minisign -Vm kern.spdx.json -P RWSuYG/qtD8AV5p5IzIqfRuCwh5eJlT7ed5+7lVKrgILE1qvIpPGv+Ej
minisign -Vm kern.spdx.json -P RWRLQt2lFPXXsC0g2+1SPfSmOdjpxJ/f+t5DU+xPOaRNjElnisOR0Uo3
```

## What's supported
The code on `main` is what's supported; security fixes land there.
