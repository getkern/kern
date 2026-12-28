# FAQ

Short answers to the questions that come up first. The threat model in full is
[SECURITY.md](../SECURITY.md).

## Is kern a Docker replacement?

Partly. kern speaks Docker's **formats** (OCI images, `docker-compose.yml`, Dockerfiles) and, through
`kern compat docker`, the `docker` CLI and the Engine API that test tools use. It starts a real,
kernel-enforced container from an OCI image, with a network of its own, in ~3.1 ms (about 12 ms when
the image is not in memory and no network is ready) against `docker run`'s ~298 ms, with no daemon
and without root. It has no overlay networks, no plugin ecosystem and no Swarm, and it does not implement CRI (for Kubernetes,
use containerd or CRI-O). The compatibility matrix is [docs/DOCKER-COMPAT.md](DOCKER-COMPAT.md).

## What stays on when no container is running?

No daemon. After the first container with a network, kern keeps two networks ready, so that the next
start does not wait for one: about 30 MB of memory in all, measured with 0.63.8. They have no time
limit. They stay until the machine restarts or you turn them off with `kern config set net_pool 0`,
which ends them at once; each container then makes its own network, and starts a little slower.

## kern vs bubblewrap?

bubblewrap is a sandbox **launcher**; kern is a **runtime**. bwrap has no OCI image pull, no lifecycle
(`ps`/`stop`/`exec`/`stats`), no Python/Node SDK, no faults-as-data and no compose. They are in the
same speed class: measured together, 2.7 ms each, with kern applying memory and PID caps that bwrap
does not ([BENCHMARKS.md](BENCHMARKS.md)). If all you need is to unshare a few namespaces and exec,
bwrap is a fine, smaller tool.

## kern vs youki / runc?

youki and runc are **low-level OCI runtimes**: they run a pre-made bundle and are driven by an engine
(Docker, Podman, containerd). kern is the whole runtime (pull, box, lifecycle, SDK). On one host, a
youki create+start+delete took ~42 ms against kern's ~4 ms full box. kern also installs a
deny-by-default seccomp allowlist that a stock low-level runtime does not.

## kern vs E2B / Modal / Daytona?

Those are hosted clouds: an account, a network round-trip and a per-execution cost, and they do not
run offline, in your CI or on your own hardware. kern runs on your machine with nothing to call. For
hostile multi-tenant code they use a microVM; kern's ground is your own or semi-trusted code.

## Does it run on Windows?

Through WSL2. kern's isolation is Linux kernel machinery (user namespaces, cgroup v2, seccomp), so it
runs on **Linux** (x86_64 and ARM) and **WSL2**. The Windows installer sets up a WSL2 distro with kern
in it and puts a small `kern.exe` on your PATH ([INSTALL.md](INSTALL.md#windows)).

## Does it run on macOS?

Yes, in a Linux VM: macOS has no namespaces and no cgroups to build a box from. The Linux install line
sets it up on a Mac: a Lima VM (Ubuntu 24.04 LTS minimal, no Docker inside) with kern in it, and a
`kern` command on the Mac that runs it there ([INSTALL.md](INSTALL.md#macos)). Containers, compose,
caps and the default network work as on Linux. Kern Sandbox for Python and `kern-mcp` run on the Mac
itself and drive kern in the VM; the Node package installs on Linux only for now. A box reaches the
Mac at `host.kern.internal`, a model server on macOS included, which is how a box uses the Mac's GPU:
no GPU is passed into the VM itself.

Other Linux guests work too, with differences:

- **Fedora 43 on Lima**: a user's `kern doctor` in
  [issue #5](https://github.com/getkern/kern/issues/5) reported 16 ok and one warning (`sshfs`
  missing), caps enforced.
- **colima with Ubuntu 24.04**: kern installs and runs boxes, but the first box fails on AppArmor until
  `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (which a VM restart undoes; `kern
  doctor` prints it), and with no `systemd --user` manager the caps are not enforced. kern says so at
  every box start, and `--require-limits` refuses to run uncapped. The isolation itself is unaffected.

## Why does `kern ps` say "also running, not in this list"?

kern keeps the list of running containers in `$XDG_RUNTIME_DIR/kern`. A container started with another
`XDG_RUNTIME_DIR` is in that other list: a systemd unit written by `kern compose systemd` sets one, and
`systemctl show <unit> -p Environment` prints it. `kern stop` leaves such a container alone. To list or stop
it, run kern with the same value: `XDG_RUNTIME_DIR=/run/kern kern ps`.

If the list itself was deleted while a container ran, the line ends with `(kern stop NAME stops one)`, and
that works.

## Can I use kern on another machine?

Over SSH, as any other command: `ssh workstation kern ps`, and `ssh -t workstation kern top`. Nothing
listens on the remote machine.

- **kern has to be on the PATH of a non-interactive shell there.** A root install is in
  `/usr/local/bin`. A user install is in `~/.local/bin`, which a non-interactive SSH command on Ubuntu
  does not have: call `ssh workstation '~/.local/bin/kern ps'`.
- **A `-d` box outlives the SSH session only with lingering on** (`loginctl enable-linger`). `kern
  doctor` checks it.
- **Reuse the connection**: measured, 1.8 s per call with a new SSH connection, 0.29 s with
  `ControlMaster auto` and `ControlPersist 60` in `~/.ssh/config`.

## Is it safe to run truly hostile, untrusted multi-tenant code?

The boundary is the Linux kernel, so a kernel privilege-escalation bug is an escape, as for every
container runtime. For strangers' hostile code on shared hardware, use a microVM (Firecracker, Kata)
or gVisor. kern's ground is semi-trusted or your own code: CI, build steps, dev sandboxes, an agent's
tool calls. [SECURITY.md](../SECURITY.md) states the boundary.

## How do my SSH keys and cloud credentials stay out of the sandbox?

Nothing reaches the box by mount or by inheritance. Mounts over `~/.ssh`, `~/.aws`, `~/.kube`,
`~/.gnupg` and the other credential directories are refused, with no opt-out, and the box does not
inherit your environment. What reaches it is what you pass with `env=`. An SDK sandbox has no network
unless you open it. The two threats this separates, a compromised dependency and a prompt-injected
agent, are in [SECURITY.md](../SECURITY.md#credentials-and-network-in-the-sandbox-sdk).

## Isn't a fresh container per tool call slow?

One call costs about a twentieth of `docker run --rm`, and most of that is CPython starting in the
box. A prewarm pool starts the next box before it is asked for, and `Sandbox.kernel()` keeps one
interpreter warm across cells. The numbers are in [BENCHMARKS.md](BENCHMARKS.md).

## What does `kern --version` print from a source build?

The version lives in the git tag and the release, not in the source. A release binary reports its
version; a build from source reports what `git describe --tags --always --dirty` says of its checkout
(the nearest tag, the commits since it and the commit, `-dirty` for uncommitted changes), and `0.0.0`
where git cannot answer.

## Does kern support GPUs?

Yes, NVIDIA cards as devices: whole cards, never a slice of one, on Linux and WSL2.

- `--gpus 2` hands over two cards, `--gpus all` every card, `--gpus device=0` that one (Docker's
  grammar: a bare number is a count, `device=N` an index). A UUID works where the index does
  (`--gpus device=GPU-1950be8a-…`), and `--device nvidia.com/gpu=0` is the CDI spelling.
- The host's driver libraries are bound read-only into the image's library directory, so the box does
  not need a CUDA image. `nvidia-smi` and the driver's other tools are bound at `/usr/bin`, and
  `NVIDIA_VISIBLE_DEVICES` is set as Docker sets it. The tools are glibc builds, so they do not run on
  alpine, under Docker either.
- A compose service reaches a card through `gpus:`, `deploy.resources.reservations.devices`, a CDI
  name or host nodes under `devices:`, each needing `--allow-device-grants`. `allow_gpu_grants = true`
  in [`kern.toml`](CONFIG.md) grants the first three (and `runtime: nvidia`) with no flag.
- Two cards in one box work for compute and for NCCL collectives. If you write your own CUDA or NCCL
  probe through ctypes, declare `argtypes`: an undeclared pointer argument is passed as 32 bits.
- A `--gpus` box gets a read-only view of the part of `/sys` that places its cards, so `nvidia-smi
  topo -m` and NCCL's topology read as on the host. WSL2's `/dev/dxg` has no PCI topology to give.
- kern does not split a GPU between boxes or cap it per box, and a card you did not name has no device
  node in the box.
