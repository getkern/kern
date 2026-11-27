# Virtual resources

kern is built around one idea, *virtual resources*: a box gets *only* what you slice for it. `kern run`
starts a container from an image, as `docker run` does, and `kern box` is the same with the box name
first; both take the caps below as flags. Every shipping cap is a real cgroup v2 or kernel control, and
devices are deny-by-default. kern's own settings are in [CONFIG.md](CONFIG.md).

| Resource | Flag | What the box gets | Enforcement |
|---|---|---|---|
| **CPU** | `--cpus` · `--cpuset-cpus` · `--nice` | Fractional CPU-time quota, core pinning, priority | cgroup `cpu.max` / `cpuset`: a hard quota where the controller is delegated, and NOT proven by `--require-limits`, which governs memory and pids (see below) |
| **Memory** | `--memory` · `--memory-swap-max` · `--shm-size` | Hard RAM ceiling, swap allowance, `/dev/shm` size | cgroup `memory.max`, hard¹ |
| **Disk** | `--tmpfs /path:size=` · `kern volume create --size` | Size-capped scratch at a path you name; a quota on a named volume | `--tmpfs`: a **RAM-backed tmpfs**, charged to the box's memory cap; a volume quota: ext4-on-loop, see [Volumes](#volumes) |
| **Devices** | `--device /dev/<node>` | *Only* the host nodes you name | fresh `/dev` + a bind of each named node (a missing node is refused, never created) |
| **PIDs** | `--pids-limit` | Fork-bomb ceiling | cgroup `pids.max`, hard |
| **Block I/O** | `--io-weight` | I/O bandwidth weight | cgroup `io` |
| **GPU** | `--gpus N\|device=N\|device=GPU-<uuid>\|all` · `--device nvidia.com/gpu=N` · `display` grant · compose `gpus:`, `deploy.resources.reservations.devices`, `devices:` | Whole cards, as devices | no per-box cap |

¹ Where the `memory` controller is not delegated to a non-root user's scope, kern warns and shows the
one-line `.wslconfig` fix; enforced natively on Linux.

## Checking a cap, and how not to

`free`, `top` and `htop` inside a box report the **host's** memory, because the kernel does not
namespace `/proc/meminfo`. That is true of every runtime without a `/proc` shim, and it makes an
enforced cap look absent. A runtime that sizes itself from the **cgroup** (a modern JVM, Go's memory
limit, most container-aware tooling) gets the right number. Read the cgroup, or hit the ceiling:

```sh
kern box check --image alpine --memory 256m -- cat /sys/fs/cgroup/memory.max   # 268435456
kern box oom   --image alpine --memory 256m -- \
  sh -c 'dd if=/dev/zero of=/dev/shm/x bs=1M count=512' ; echo "exit=$?"       # exit=137, OOM-killed
```

An over-allocation is OOM-killed (exit **137**, recorded for `kern wait` and `kern ps -a`). By
default the kernel kills the process it picks, as under Docker: an `exec` that runs out of memory dies
and the box goes on (measured: `kern exec` 137, the box still `running`). `--oom-group` makes the
whole box go as one: kern writes `memory.oom.group=1` on the box's own cgroup, so the kernel SIGKILLs
every task at once, which is what the Python and Node sandboxes ask for. That holds on both cap paths,
re-checked on four hosts and four systemd versions (**249, 252, 255, 257**).

⚠️ Exit **137** alone does not prove a cap fired: it is SIGKILL, which the system OOM killer delivers
identically. A kill by the box's own cap always carries kern's OOM message on stderr.

**Enforce, or refuse to start.** Where the controllers are not delegated, a `kern box` warns once and
runs uncapped; `--require-limits` (or `KERN_REQUIRE_LIMITS`) makes that fatal, reading the caps back
from the cgroup before starting. `--allow-uncapped` (`KERN_ALLOW_UNCAPPED`) is the explicit inverse;
the two are mutually exclusive. cpu and cpuset stay best-effort under both.

`cpu.max` reads directly: `50000 100000` is half a core, `200000 100000` is two.

`--pids-limit` counts **every task in the box**, not just the ones you fork, so your available forks are
the limit minus what is already there. That baseline depends on whether the command is a shell or an
exec'd binary and on whether the box is detached: measured at 2 on one box, so `--pids-limit 30` allowed
28 forks. It is a fork-bomb ceiling, not an exact budget.

## The model

A box (`kern run`, or `kern box` with the name first) isolates a workload and slices its resources:
its own namespaces, overlay or read-only fs, private process tree, seccomp, **plus** the caps below. It
follows Docker: with no `--memory` it is bounded by the machine, and `--memory M` alone allows as much
swap as memory.

Capping a program of this host WITHOUT a container is not something kern does (Docker has no such
verb either). systemd does it: `systemd-run --user --scope -p MemoryMax=1G -p CPUQuota=200% -- ./job`.

### What memory ceiling you get

| what you ran | ceiling and swap with no flag or key | why |
|---|---|---|
| `kern box`, `kern run`, `docker run` through kern's socket | **the host's RAM**, the host's swap; `--memory M` alone: M and M of swap | Docker parity: Docker does not cap a container, and its `--memory` alone allows an equal swap. `--memory-swap-max` sets the swap |
| a `kern compose` service with no `mem_limit:` | **the host's RAM**, the host's swap; `mem_limit` alone: an equal swap | compose parity, the same rule |
| a sandbox of the Python or Node SDK, or the Rust `Sandbox` builder | **512 MiB**, no swap | the sandbox's default; the cap is the whole budget, which is what its `oom` verdict reports |

Measured on a host with 33464963072 bytes of RAM and 25322409984 of swap: `kern run alpine` reads
`memory.max` `33464963072` and `memory.swap.max` `25322409984` (Docker reads `max` and `max`); with
`--memory 256m` both engines read `268435456` and `268435456`, and an SDK sandbox reads `536870912`
and `0`. The host's RAM is still a ceiling, not an absence of one: the box keeps a `memory.max` of its
own, so a failure stays attributable to its own cgroup. `[kern] compose_memory_max` puts a strict
ceiling back on compose services ([CONFIG.md](CONFIG.md), [DOCKER-COMPAT.md](DOCKER-COMPAT.md)).

**No mechanism at all.** A host with no systemd user manager, whose own cgroup cannot take
a capped child, has neither path, so NO cap is in force, default or asked-for. A `kern box` warns at
start, and `kern doctor` names the directories it probed. For a
running box it is a fact you can read:

```console
$ kern inspect web --json | grep memory
"memory_max":67108864,"memory_max_enforced":null
```

`memory_max` is what you asked for; `memory_max_enforced` is what the kernel will hold the box to,
walked up its cgroup chain and counting each level's swap (an ancestor with unlimited swap is not a
ceiling). `null` means nothing is enforcing it, and the human output says
`64M (requested, NOT enforced here)`.

**A limit above the box that throttles instead of killing.** A `memory.high` on a cgroup
above the box is not a kill limit: past it the kernel slows the box's allocations to a halt, so a box
that should be OOM-killed at its cap stalls until its timeout. Measured on a Jetson Orin with
`MemoryHigh=80M` on `kern.slice`: an OOM that takes 0.06 s took **317 s**. kern does not change that
limit, it reports it, in a `kern: note:` at start, a row in `kern doctor`, and in `kern inspect`:

```console
$ kern inspect web | grep mem-cap
mem-cap  512M; throttled above 80M by /user.slice/user-1000.slice/user@1000.service/kern.slice (memory.high)
```

`--json` carries it as `memory_high_outer` and `memory_high_outer_cgroup`, and `--require-limits`
refuses to start such a box.

Two ways to change the default ceiling, and they are not the same: `--memory <size>` raises or lowers
it, which is the one you want; `KERN_NO_SCOPE=1` removes the scope and with it every ceiling above,
leaving the command in your shell's cgroup.

From a session outside your systemd user subtree (an ssh login on a server, a `wsl.exe -u` shell),
a box cannot join kern's delegated cgroup, so it gets a scope of its own, which kern asks systemd for
over D-Bus from its own process. `KERN_SCOPE_VIA_SYSTEMD_RUN=1` asks through `systemd-run` instead.

## Confining writes

`--landlock-rw <path>` confines a box's writes with the Landlock LSM: the root stays readable and
executable, and writes go only under the paths named (repeatable), plus the box's own `/dev`, `/tmp`,
`/run` and `/proc`. It refuses to start where the kernel has no Landlock, and implies `no_new_privs`,
which Landlock requires, so `sudo` inside the box stops working.

## Storage: volumes and scratch space

| I want | Use |
|---|---|
| Data that survives runs, or is shared between boxes | a **volume**, `-v name:/path` |
| A cap on how big that shared data can get | a **volume with `--size`** |
| One box with its own capped scratch space | a **tmpfs**, `--tmpfs /scratch:size=2g` |
| Data on a remote server | a **network volume**, `-v nfs://…` |

A **volume** is shared, persistent data. A **tmpfs** is one box's private scratch space, in RAM and gone
when the box exits.

### Volumes

Attach with `-v NAME:/path-in-the-box`; kern creates it on first use.

```sh
kern box w --image alpine -v data:/out -- sh -c 'echo hello > /out/note.txt'
kern box r --image alpine -v data:/out -- cat /out/note.txt      # → hello
```

They live under `~/.local/share/kern/volumes/` (or where `volumes_dir` says, see
[CONFIG.md](CONFIG.md#where-kern-keeps-its-data-and-each-part)), and `kern top` → Storage tab
manages them.

One volume can keep its files in a directory of your choosing, on any disk:

```sh
kern volume create media --path /mnt/ssd2/media
kern volume create media --driver local --opt type=none --opt o=bind --opt device=/mnt/ssd2/media  # Docker's spelling
```

The box mounts that directory, checked at every mount as a `-v` path is (never inside kern's own state);
`kern volume ls` shows `at <dir>`, and `kern volume rm` removes the volume and leaves the files where they
are, as Docker does. Such a volume has no kern quota.

`kern volume create cache --size 2g` gives one a quota. The quota is **enforced** only when a
**privileged, foreground** box mounts it, where kern backs the volume with a real ext4-on-loop image.
Rootless or detached, kern falls back to a bind-mount and **says the quota is not enforced** rather than
pretending. Your data is in the same place either way.

A `-v` source can also be a URL, mounted for the box's lifetime:

```sh
kern box app --image alpine -v nfs://server/export:/data   -- ./run.sh
kern box app --image alpine -v smb://server/share:/data    -- ./run.sh
kern box app --image alpine -v sshfs://user@host/srv:/data -- ./run.sh
```

### Scratch space

`--tmpfs PATH:size=SIZE` mounts a RAM-backed tmpfs at `PATH` for the box's lifetime (`PATH:SIZE` and
Docker's option list, `PATH:size=64m,mode=1770`, are read the same way). The size is a hard cap: a
write past it fails with `ENOSPC`. Its pages count against the box's memory, so pair a large tmpfs with
`--memory`.

```sh
kern box build --image alpine --memory 4g --tmpfs /scratch:size=2g -- ./compile.sh
```
