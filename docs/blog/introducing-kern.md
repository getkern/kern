# Introducing kern: a container runtime that does less, on purpose

*A fast, rootless container runtime and sandbox. Run workloads in a real container, including
untrusted and AI-generated code. One static binary, no daemon. It starts a real, kernel-enforced box
in a few milliseconds, embeds from Python, Node or Rust, and runs the same on a laptop, in CI, or on a
Raspberry Pi.*

Most container tooling is built around a daemon. You install a service that stays resident, holds the
image store and the network, and every `run` is a round-trip to it. That buys a lot of features, and
it costs a resident process, a socket to secure, hundreds of milliseconds of start latency, and a
footprint that keeps it off a lot of small machines.

kern is the other trade. There is no daemon. `kern run` forks one short-lived process, sets up Linux
namespaces, seccomp and cgroups, `pivot_root`s into an overlay, and `exec`s your workload, then gets
out of the way. State lives in the kernel, so `kern ps` reads it from there. When the box exits,
nothing is left resident.

```sh
kern run --rm -it alpine sh    # a throwaway, isolated Alpine shell, in a few ms
```

That's a real OCI image, pulled from any registry, running in its own namespaces with an always-on
seccomp filter and a writable overlay that's discarded on exit. No Docker, no root.

## One engine

kern calls a container a **box**: its own namespaces, an overlay or read-only root, a private process
tree, seccomp, and the CPU, memory and I/O caps you give it. `kern run <image>` starts one with
`docker run`'s shape; `kern box <name> --image <ref>` is the same with the name first. `kern compose`
runs a whole `docker-compose.yml` out of the same engine.

## Embed it

The same engine runs from your program, one fresh isolated box per call, the shape you want for
untrusted code, agent tools, or per-request workers, with a structured result back:

```python
import kern_sandbox as kern
r = kern.run_code("print(sum(range(100)))")   # network OFF, hard caps, an enforced timeout
print(r.stdout, r.success)                     # → a fresh box, discarded after
```

Safe by default: every *relaxing* argument (`network=True`, extra `mounts`) has to be spelled out, and
the binding owns the timeout, so a `timeout` fault is a fact, not a guess. The Node package has the
same API, `kern-mcp` gives it to any MCP client, and there's a Rust crate (`kern-isolation`,
`Sandbox::builder()`). Local, one static binary, no cloud, no account.

## Fast

One isolated `/bin/true`, warm image cache, on an x86_64 desktop (Linux 7.0), median of three runs of
200 against the released binary, on 2026-08-22 with the machine below 0.4 load:

| runtime | cold start | |
|---|---|---|
| **kern** `box --rootfs` | **2.26 ms** uncapped, 2.60 capped | overlay + self-pivot + seccomp |
| bubblewrap | 2.30 ms | a sandbox *primitive*, no images, caps, or lifecycle |
| runc (rootless) | 18.6 ms | OCI runtime (Go) |
| podman (rootless) | 292.9 ms | daemonless engine: forks `conmon` + the full OCI stack per run |
| docker run --rm | 296.9 ms | client → daemon round-trip |

**Nobody wins single-shot latency outright**: the top tier is within a couple of milliseconds, i.e.
noise. kern leads that tier while being the only one of them with a full container UX (OCI pull and
build, overlay, volumes, secrets, `ps`/`exec`/`logs`, compose) in one static binary. The real gap is
to the *engines*: **~79-127× faster to start** than podman and Docker (2.3 ms with `--rootfs`, ~3.5 ms
with `--image`, which also maps a uid range), and **0 RAM resident** where Docker holds 154 to 160 MB
before you run anything. The method, including where kern *ties* (I/O, cold pull, in-box compute), is
in [BENCHMARKS.md](https://github.com/getkern/kern/blob/main/docs/BENCHMARKS.md).

## Runs where Docker won't

One static musl binary, multi-arch. The same `kern run` works on an x86_64 desktop, an NVIDIA Jetson,
a Raspberry Pi 5, and an Arduino UNO Q, the last on an *Android* kernel with a Debian userland: the
kernel flavor doesn't matter as long as it has unprivileged user namespaces and cgroup v2. On
RAM-constrained boards, no daemon means 0 resident memory.

**Windows and macOS** run kern in a Linux VM the installer sets up: WSL2 on Windows, a small Lima VM
on a Mac. The caps (`--memory`, `--cpus`) are real there, since it is a real Linux kernel; the win is
"no Docker Desktop", not "no VM". On a Mac the Python package and `kern-mcp` run on the Mac itself;
the Node package installs on Linux only for now.

## Where the boundary is

kern isolates with Linux **namespaces, seccomp and a user-namespace root**: a real kernel-level
boundary, deny-by-default on devices, host sysfs and procfs masked. Every pulled blob is
sha256-verified and every layer is vetted in-process (no `..`, absolute or device escapes,
decompression- and inode-bomb caps) before an isolated no-follow merge. One class of sandbox-escape
*ordering* bug is a compile error, not a test you hope exists:
[that's a separate post](what-the-type-system-buys-you.md).

That's strong for first-party and semi-trusted workloads: CI, dev, edge, your own agents' code. It is
**not** a hardware-virtualization boundary. For actively hostile, multi-tenant code, reach for a
microVM. [SECURITY.md](https://github.com/getkern/kern/blob/main/SECURITY.md) marks every guarantee
that's cooperative or opt-in, and says when to use kern versus a microVM.

## Try it

```sh
curl -fsSL https://raw.githubusercontent.com/getkern/kern/main/install.sh | sh
```

Or from source, `cargo install --git https://github.com/getkern/kern getkern --locked`. Then:

```sh
kern doctor                                              # will boxes run on this host?
kern run --rm -it alpine sh                              # a throwaway shell in a real image
kern run --rm --memory 256M --cpus 0.5 alpine echo hi    # caps on a box
```

kern skips a lot that Docker has, overlay networks and a plugin ecosystem among them, because the
point is a small, fast core you can read, embed, and put anywhere. The CLI isn't frozen until 1.0.

Code, benchmarks, and the security account:
**[github.com/getkern/kern](https://github.com/getkern/kern)**.
