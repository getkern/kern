<div align="center">

<img src="assets/brand/kern-logo.png" width="260" alt="kern">

[![CI](https://github.com/getkern/kern/actions/workflows/ci.yml/badge.svg)](https://github.com/getkern/kern/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/getkern/kern?color=blue)](https://github.com/getkern/kern/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/kern-sandbox?label=pypi%20kern-sandbox&color=blue)](https://pypi.org/project/kern-sandbox/)
[![npm](https://img.shields.io/npm/v/kern-sandbox?label=npm%20kern-sandbox&color=blue)](https://www.npmjs.com/package/kern-sandbox)
[![Runs on](https://img.shields.io/badge/runs%20on-Linux%20%C2%B7%20Windows%20via%20WSL2%20%C2%B7%20macOS%20via%20a%20Linux%20VM-informational.svg)](docs/INSTALL.md)

**kern:** fast, rootless container runtime and sandbox with no daemon and full NVIDIA GPU support. Runs untrusted code and AI agent tool calls under kernel-enforced isolation.


**A real, kernel-enforced container in a few milliseconds, out of one static binary with no daemon.**

**MCP support** for Claude Code, Cursor, Claude Desktop and LM Studio, through Kern Sandbox.

<img src="assets/readme-windows.svg" width="880" alt="Two windows. Container: kern box dev --image alpine -it -- sh; kern compose up -d, for your compose.yaml; kern ps. Sandbox: import kern_sandbox as kern; r = kern.run_code(&quot;print(6 * 7)&quot;); print(r.stdout) prints 42.">

<img src="assets/kern-top.gif" width="880" alt="kern top, recorded live on one machine: the Boxes tab with a GPU box, a dev box, a worker and a compose stack (app and postgres, healthy); the Sandboxes tab with SDK calls running and finishing, ok, exit codes and runs on the GPU; the Logs tab with every box's output in one stream.">

<sub>**0 RAM at rest** · no daemon, no socket, nothing to start · one static binary, `libc` its only Rust dependency</sub>

</div>

```sh
# Linux and macOS. Windows below.
curl -fsSL https://raw.githubusercontent.com/getkern/kern/main/install.sh | sh
```

---

## What kern is

A rootless container runtime in one static binary, with no daemon. The same binary is the sandbox an
agent's code runs in, called from Python, Node or any MCP client. kern calls a container a **box**.

- **Containers, as with Docker**: `kern run <image>` as `docker run`, real OCI images (`pull`,
  `build`, `commit`, `push`, `save`/`load`), and a box starts in single-digit milliseconds.
- **Your `docker-compose.yml`, unchanged**, or kern's own `stack.toml`; the `docker` CLI,
  Testcontainers and VS Code reach kern through `kern compat docker`, beside Docker or without it.
- **A sandbox for code your AI agent or LLM wrote.** It runs where it can't reach your files unless
  you hand them over, with no network unless you ask.
- **No daemon, and root is never required.** Six namespaces, a read-only or overlay root, a seccomp
  allowlist by default, cgroup v2 limits.
- **Full NVIDIA GPU support**: `--gpus all`, `--gpus 2`, `--gpus device=0,1`,
  and compose's `deploy.resources.reservations.devices`, on Linux and WSL2.
- **The tools you expect**: `ps`, `logs`, `exec`, `stats`, `inspect`, `top`, `doctor`.

## Install

<img src="assets/os/linux.svg" alt="Linux, x86_64 or aarch64">

```sh
curl -fsSL https://raw.githubusercontent.com/getkern/kern/main/install.sh | sh
```

<img src="assets/os/windows.svg" alt="Windows, through WSL2">

```powershell
irm https://raw.githubusercontent.com/getkern/kern/main/install.ps1 | iex
```

<img src="assets/os/macos.svg" alt="macOS, in a Linux VM">

```sh
curl -fsSL https://raw.githubusercontent.com/getkern/kern/main/install.sh | sh
```

On macOS kern runs in a small Lima VM, created automatically (Ubuntu 24.04 minimal, about 200 MB to
download, once), with no Docker inside; `kern` on the Mac runs it there, in the current directory. Kern Sandbox goes in the VM, with the code that calls
it: `limactl shell kern`, then `pip install kern-sandbox` there.

Then `kern doctor` checks the host and says what to fix. Ubuntu 23.10 and newer need one root step
first: [docs/INSTALL.md](docs/INSTALL.md#linux).

## Quickstart

| What it does | Command |
|---|---|
| A shell in a real OCI image | `kern box dev --image alpine -it -- sh` |
| A service, published on the host | `kern box svc --image nginx:alpine -d -p 8080:80` |
| The same, in `docker run`'s words | `kern run -d --name svc -p 8080:80 nginx:alpine` |
| Untrusted code, with the strict profile | `kern box job --image python:3.12-slim --security-profile untrusted -- python3 -c "print('hi')"` |
| What is running (`--json` too) | `kern ps` |

`--security-profile untrusted` is the seccomp allowlist, `--cap-drop ALL` and `--read-only` in one
flag. [examples/](examples/) holds 93 runnable scripts, one per thing kern does.

## Kern Sandbox: run an agent's code from Python or Node

In a terminal:

```sh
python3 -m venv .venv && . .venv/bin/activate
```

```sh
pip install -U kern-sandbox
```

Then in a Python file:

```python
import kern_sandbox as kern

r = kern.run_code("print(sum(range(100)))")
print(r.stdout, r.fault)   # 4950  None
```

Your code runs in a container of its own, for one call or for a whole session, and a timeout or an
out-of-memory comes back as a typed `fault`. On Linux, pip brings kern with it, and so does
`npm install kern-sandbox` for Node.

**On a GPU.** `gpus="all"` (or `"2"`, or `"device=0,1"`) hands the sandbox NVIDIA cards, with the
host's driver:

```python
r = kern.run_code(
    "import ctypes; cuda = ctypes.CDLL('libcuda.so.1'); n = ctypes.c_int()\n"
    "cuda.cuInit(0); cuda.cuDeviceGetCount(ctypes.byref(n)); print(n.value)",
    gpus="all",
)
print(r.stdout)   # 2, on a host with two NVIDIA cards
```

The same from a terminal:

```sh
kern box --rm --gpus all --image nvidia/cuda:12.9.0-base-ubuntu24.04 -- nvidia-smi -L
```

<img src="assets/readme-basics.svg" width="880" alt="Three windows. files.py: a Sandbox writes in.csv, runs a job, reads out.txt back. state.py: a kernel keeps x = 40 between calls and prints x + 2. package.py: a Sandbox with setup pip install numpy imports numpy.">

These three and three more, ready to copy: [the Python SDK](bindings/python/README.md#the-basics-one-call-each),
[the same for Node](bindings/node/README.md).

**MCP server** for Claude Code, Cursor, Claude Desktop and LM Studio. The same block goes in
`claude_desktop_config.json`, in Cursor's or LM Studio's `mcp.json`, or in `.mcp.json` at your
project root for Claude Code:

```json
{
  "mcpServers": {
    "kern": { "command": "uvx", "args": ["--from", "kern-sandbox", "kern-mcp"] }
  }
}
```

Every option: [docs/MCP.md](docs/MCP.md).

## Run a whole stack: your `docker-compose.yml`, unchanged

```toml
# stack.toml - one table per service, keys spelled like the `kern box` flags
[box.cache]
image = "redis:7-alpine"

[box.web]
image      = "nginx:alpine"
ports      = ["8080:80"]
depends_on = ["cache"]
```

```sh
kern compose stack.toml up            # start it (or point it at your compose.yaml)
kern compose stack.toml ps            # what is running, and what each service publishes
kern compose stack.toml port web 80   # the host address serving a port
```

Each service gets its own network namespace and they reach each other by name.
[docs/DOCKER-COMPAT.md](docs/DOCKER-COMPAT.md)

## Speed and footprint

<p align="center">
  <img src="assets/kern-demo.gif" width="720" alt="Terminal: 'kern box app --image alpine -- echo hello from a real container' prints the greeting, then reports that kern is 80x faster than docker run. A real OCI image, rootless, a static binary, no daemon, measured on x86 on 2026-09-20 with the image already pulled, and you should measure your own.">
</p>

| one isolated `/bin/true`&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp; | kern is |
|---|---:|
| one container, against `docker run --rm` | **80x faster** |
| 200 at once, against `docker run --rm` | **130x faster** |
| one container, against rootless `runc` | **3.6x faster** |

| | kern | Docker | Podman&emsp;&emsp;&emsp;&emsp;&emsp; |
|---|---|---|---|
| Daemon | **no** | yes (`dockerd` + `containerd`) | no |
| Resident memory, nothing running | **0** | 154 to 160 MB | 0 |
| Root required | **never** | opt-in to avoid it | never |

<sub>Same machine, same workload, same day, rounded down, with the image already local. A first run is
a registry pull, and the pull dominates: fetching and unpacking `alpine:3.19` took about 11 s on this
link against 3.6 ms to start the box, so cold against cold kern and `docker run` land inside each
other's noise. The method and every runtime: [BENCHMARKS.md](BENCHMARKS.md); on your machine:
`kern bench --image alpine:3.19`.</sub>

## Security

Namespaces, a `pivot_root`, dangerous capabilities dropped before exec, an always-on seccomp
**allowlist** that keeps kern's 37 escape syscalls denied, cgroup v2 limits and a deny-by-default
`/dev`. Where a boundary is cooperative rather
than kernel-enforced, [SECURITY.md](SECURITY.md) says so and names the bypass.
[docs/CVE-POSTURE.md](docs/CVE-POSTURE.md) runs 25 published container-runtime escapes against this
tree, one at a time, and [pentest/](pentest/) asserts the boundaries against the kernel.

Report a vulnerability privately via GitHub Security Advisories or hello@getkern.dev.

## Roadmap

In development: a VM tier and kern desktop, a desktop app for kern. Under consideration: a desktop
for computer use, kern in a Kubernetes pod, snapshots. Details: [ROADMAP.md](ROADMAP.md).

## Documentation

| Document | What is in it |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) · [docs/FAQ.md](docs/FAQ.md) | installing, and the questions people ask |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [docs/CVE-POSTURE.md](docs/CVE-POSTURE.md) | the threat model, and every published container-runtime escape reproduced against this tree |
| [docs/CONFIG.md](docs/CONFIG.md) · [docs/EGRESS.md](docs/EGRESS.md) | the `kern.toml` schema, and egress |
| [CHANGELOG.md](CHANGELOG.md) | what changed in each release |

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the workflow and the
gates; contributions are covered by the [CLA](CLA.md).

## Maintainer

Alessandro Polito, [@realexhub](https://github.com/realexhub).

## License

Apache-2.0. See [LICENSE](LICENSE) and [TRADEMARK.md](TRADEMARK.md).
