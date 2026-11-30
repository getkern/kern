# Virtual resources

A box gets only the resources you give it. `kern run` starts a container from an image, as
`docker run` does, and `kern box` is the same with the box name first; both take the caps below as
flags. Every cap is a real cgroup v2 or kernel control, and devices are deny-by-default. kern's own
settings are in [CONFIG.md](CONFIG.md).

| Resource | Flag | What the box gets | Enforcement |
|---|---|---|---|
| **CPU** | `--cpus` · `--cpuset-cpus` · `--nice` | Fractional CPU-time quota, core pinning, priority | cgroup `cpu.max` / `cpuset`, where the controller is delegated; not proven by `--require-limits` |
| **Memory** | `--memory` · `--memory-swap-max` · `--shm-size` | Hard RAM ceiling, swap allowance, `/dev/shm` size | cgroup `memory.max`, hard¹ |
| **Disk** | `--tmpfs /path:size=` · `kern volume create --size` | Size-capped scratch at a path; a quota on a named volume | `--tmpfs`: RAM-backed, charged to the box's memory; a volume quota: ext4-on-loop, see [Volumes](#volumes) |
| **Devices** | `--device /dev/<node>` | Only the host nodes you name | fresh `/dev` + a bind of each named node (a missing node is refused) |
| **PIDs** | `--pids-limit` | Fork-bomb ceiling | cgroup `pids.max`, hard |
| **Block I/O** | `--io-weight` | I/O bandwidth weight | cgroup `io` |
| **GPU** | `--gpus N\|device=N\|device=GPU-<uuid>\|all` · `--device nvidia.com/gpu=N` · `display` grant · compose `gpus:`, `deploy.resources.reservations.devices`, `devices:` | Whole cards, as devices | no per-box cap |

¹ Where the `memory` controller is not delegated to a non-root user's scope, kern warns and shows the
one-line `.wslconfig` fix; enforced natively on Linux.

## What memory ceiling you get

| what you ran | with no flag or key | why |
|---|---|---|
| `kern run`, `kern box`, `docker run` through kern's socket | **the host's RAM** and the host's swap; `--memory M` alone: M and M of swap | as Docker; `--memory-swap-max` sets the swap |
| a `kern compose` service with no `mem_limit:` | **the host's RAM** and the host's swap; `mem_limit` alone: an equal swap | as compose |
| a Python or Node SDK sandbox, or the Rust `Sandbox` builder | **512 MiB**, no swap | the sandbox's whole budget, which its `oom` verdict reports |

With no `--memory`, the box still gets a `memory.max` of its own (the host's RAM), so a failure stays
attributable to its cgroup. `[kern] compose_memory_max` puts a strict ceiling back on compose services
([CONFIG.md](CONFIG.md)).

## Checking a cap

`free`, `top` and `htop` inside a box report the **host's** memory, because the kernel does not
namespace `/proc/meminfo`. A runtime that sizes itself from the cgroup (a modern JVM, Go) gets the
right number. Read the cgroup, or hit the ceiling:

```sh
kern box check --image alpine --memory 256m -- cat /sys/fs/cgroup/memory.max   # 268435456
kern box oom   --image alpine --memory 256m -- \
  sh -c 'dd if=/dev/zero of=/dev/shm/x bs=1M count=512' ; echo "exit=$?"       # exit=137, OOM-killed
```

An over-allocation is OOM-killed (exit **137**, recorded for `kern wait` and `kern ps -a`). The kernel
kills the process it picks, as under Docker: an `exec` that runs out of memory dies and the box goes
on. `--oom-group` makes the whole box go as one (`memory.oom.group=1`), which is what the Python and
Node sandboxes ask for. Exit 137 alone does not prove a cap fired, since the system OOM killer sends
the same SIGKILL; a kill by the box's own cap carries kern's OOM message on stderr.

**Enforce, or refuse to start.** Where the controllers are not delegated, a box warns once and runs
uncapped; `--require-limits` (or `KERN_REQUIRE_LIMITS`) makes that fatal, reading the caps back from
the cgroup before starting. `--allow-uncapped` (`KERN_ALLOW_UNCAPPED`) is the explicit inverse. cpu and
cpuset stay best-effort under both.

`cpu.max` reads directly: `50000 100000` is half a core, `200000 100000` is two.

`--pids-limit` counts **every task in the box**, so your available forks are the limit minus what is
already there (2 on one measured box: `--pids-limit 30` allowed 28 forks).

`kern inspect` says what is enforced:

```console
$ kern inspect web --json | grep memory
"memory_max":67108864,"memory_max_enforced":null
```

`memory_max_enforced` is what the kernel will hold the box to, walked up its cgroup chain; `null`
means nothing enforces it (`64M (requested, NOT enforced here)` in the human output).

A `memory.high` on a cgroup above the box throttles instead of killing, so a box that should be
OOM-killed stalls until its timeout. kern reports it at start, in `kern doctor` and in `kern inspect`:

```console
$ kern inspect web | grep mem-cap
mem-cap  512M; throttled above 80M by /user.slice/user-1000.slice/user@1000.service/kern.slice (memory.high)
```

`--json` carries it as `memory_high_outer` and `memory_high_outer_cgroup`, and `--require-limits`
refuses to start such a box. `KERN_NO_SCOPE=1` removes the box's scope and every ceiling with it.

Capping a program of this host without a container is systemd's job, not kern's:
`systemd-run --user --scope -p MemoryMax=1G -p CPUQuota=200% -- ./job`.

## Confining writes

`--landlock-rw <path>` confines a box's writes with the Landlock LSM: the root stays readable, and
writes go only under the paths named (repeatable), plus the box's own `/dev`, `/tmp`, `/run` and
`/proc`. It refuses to start where the kernel has no Landlock, and implies `no_new_privs`, so `sudo`
inside the box stops working.

## Storage: volumes and scratch space

| I want | Use |
|---|---|
| Data that survives runs, or is shared between boxes | a **volume**, `-v name:/path` |
| A cap on how big that data can get | a **volume with `--size`** |
| One box with its own capped scratch space | a **tmpfs**, `--tmpfs /scratch:size=2g` |
| Data on a remote server | a **network volume**, `-v nfs://…` |

### Volumes

Attach with `-v NAME:/path-in-the-box`; kern creates it on first use.

```sh
kern box w --image alpine -v data:/out -- sh -c 'echo hello > /out/note.txt'
kern box r --image alpine -v data:/out -- cat /out/note.txt      # → hello
```

They live under `~/.local/share/kern/volumes/` (or `volumes_dir`, see
[CONFIG.md](CONFIG.md#where-kern-keeps-its-data-and-each-part)); `kern top` → Storage manages them.

A volume can keep its files in a directory of your choosing:

```sh
kern volume create media --path /mnt/ssd2/media
kern volume create media --driver local --opt type=none --opt o=bind --opt device=/mnt/ssd2/media  # Docker's spelling
```

`kern volume rm` leaves those files; such a volume has no kern quota.

`kern volume create cache --size 2g` gives a volume a quota, **enforced** only when a **privileged,
foreground** box mounts it (ext4-on-loop). Rootless or detached, kern bind-mounts it and says the quota
is not enforced.

A `-v` source can also be a URL, mounted for the box's lifetime:

```sh
kern box app --image alpine -v nfs://server/export:/data   -- ./run.sh
kern box app --image alpine -v smb://server/share:/data    -- ./run.sh
kern box app --image alpine -v sshfs://user@host/srv:/data -- ./run.sh
```

### Scratch space

`--tmpfs PATH:size=SIZE` mounts a RAM-backed tmpfs for the box's lifetime (`PATH:SIZE` and Docker's
`PATH:size=64m,mode=1770` work too). A write past the size fails with `ENOSPC`. Its pages count against
the box's memory, so pair a large tmpfs with `--memory`.

```sh
kern box build --image alpine --memory 4g --tmpfs /scratch:size=2g -- ./compile.sh
```
