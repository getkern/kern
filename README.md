<div align="center">

<img src="assets/brand/kern-logo.png" width="260" alt="kern">

[![CI](https://github.com/getkern/kern/actions/workflows/ci.yml/badge.svg)](https://github.com/getkern/kern/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/getkern/kern?color=blue)](https://github.com/getkern/kern/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/kern-sandbox?label=pypi%20kern-sandbox&color=blue)](https://pypi.org/project/kern-sandbox/)
[![npm](https://img.shields.io/npm/v/kern-sandbox?label=npm%20kern-sandbox&color=blue)](https://www.npmjs.com/package/kern-sandbox)
[![Runs on](https://img.shields.io/badge/runs%20on-Linux%20%C2%B7%20Windows%20via%20WSL2%20%C2%B7%20macOS%20via%20a%20Linux%20VM-informational.svg)](docs/INSTALL.md)

## New: Kern Browser, a sandbox for the web

**A browser in a sandbox, for you and for the AI you choose.** Like OpenAI's Skydive, but for the web and in a sandbox: talk or type, and the AI you choose works in an isolated browser instead of on your computer. Runs on Linux, Windows and macOS, with local models on your own GPU, in eight languages, by voice or by text.

<a href="assets/kern-browser-tour.mp4"><img src="assets/kern-browser-tour-v5.gif" width="880" alt="A real run of Kern Browser 0.63.7, sped up: in one window, the isolated browser and the chat island on the right. The AI (Claude Code, Opus 5.5) finds Alan Turing's birth year on Wikipedia, plays solitaire, sudoku and checkers, plays Ode to Joy on a piano, makes a drum beat, draws a house with a sun and finds a flight from Rome to Paris; the island is moved, resized, docked and hidden."></a>

**Any agent, any model, local or in the cloud**: Claude Code, Codex, or your own code with any LLM. This tour uses Claude Code (Opus 5.5) with a Claude plan; [the agent clip](#2-kern-browser-for-your-agent) uses Qwen2.5-7B running locally.

<div align="left">

- **Isolated**: Chromium runs with its own sandbox on, inside a kern container, rootless, away from your files and your logged-in browser.
- **Any CDP client**: Playwright, Puppeteer, browser-use, Playwright MCP; the DevTools URL is on this host's loopback only.
- **Watch or take over** with `--desktop`: a Desktop link to control it and a View only link, each behind a password of its own.
- **Only the hosts you allow** with `--egress-allow`: one flag, a comma list, subdomains included (`--egress-allow wikipedia.org,wikimedia.org`); everything else is refused.
- **Logins kept** between runs with `--profile NAME`; from Python, `pip install kern-sandbox`.
- **Or tell it what to do yourself**: `kern browser` with no name opens one window with the isolated browser and a chat, by voice or by text, in eight languages, with the AI you choose (see [Kern Browser in one window](#1-kern-browser-in-one-window-say-what-you-want)).
- The first start downloads the browser image once (about 293 MB) and shows its progress.

</div>

<sub>**A real run of Kern Browser 0.63.7, in one take:** you type what you want, the AI does it in the isolated browser, and the chat floats on the right (the island). the island moved, resized, docked and hidden, Wikipedia, solitaire, sudoku, checkers, a piano, a drum beat, a drawing and a flight search. This preview is sped up; click it for the whole tour (6.4 min, MP4, with sound), where long tasks are sped up 2-3x and say so on screen and the voice is the AI's own commentary.</sub>

<div align="left">

**How it works**

1. `kern browser web` starts Chromium in a kern container and prints a **DevTools (CDP) address** on this machine.
2. **Your agent connects to it.** Claude Code or Codex through Playwright MCP: the model calls tools like *navigate* or *click*, and Playwright MCP turns them into CDP commands. Your own model, local or not (the clip: Qwen2.5-7B on a Mac): a small script asks it for the next action and sends it through Playwright.
3. **You watch the same browser** in the live view (`--desktop`), and can take over at any time.

**Quick install, then a browser your agent can drive** (Linux, WSL2, macOS):

```sh
curl -fsSL https://getkern.dev/install.sh | sh
```

```sh
kern browser web --desktop --egress-allow en.wikipedia.org
```

```sh
kern browser rm web
```

**Connect your agent** to the DevTools port that `kern browser web` prints. Claude Code, Codex or any MCP client, through Playwright MCP:

```sh
claude mcp add kern-browser -- npx @playwright/mcp@latest --cdp-endpoint http://127.0.0.1:PORT
```

Your own code, with any model (the clip's agent is a local Qwen, llama.cpp, driving it over CDP), for example through Playwright:

```python
from playwright.sync_api import sync_playwright
with sync_playwright() as pw:
    page = pw.chromium.connect_over_cdp("http://127.0.0.1:PORT").contexts[0].new_page()
    page.goto("https://en.wikipedia.org")
```

<sub>It prints a DevTools URL for your agent (Playwright, Puppeteer, any CDP client) and two links to watch or take over. More in [Kern Browser](#kern-browser-a-browser-for-ai-agents-in-a-kern-container-with-a-live-view) · [full clip (MP4)](assets/kern-browser-demo.mp4)</sub>

</div>

---

**kern:** fast, rootless container runtime and sandbox with MCP, no daemon and full NVIDIA GPU support. Runs untrusted code and AI agent tool calls under kernel-enforced isolation.


**A real, kernel-enforced container in a few milliseconds, out of one static binary with no daemon.**

**MCP support** for Claude Code, Cursor, Claude Desktop and LM Studio, through Kern Sandbox.

<img src="assets/readme-windows.svg" width="880" alt="Two windows. Container: kern box dev --image alpine -it -- sh; kern compose up -d, for your compose.yaml; kern ps. Sandbox: import kern_sandbox as kern; r = kern.run_code(&quot;print(6 * 7)&quot;); print(r.stdout) prints 42.">

<img src="assets/kern-top.gif" width="880" alt="kern top, recorded live on one machine: the Boxes tab with a GPU box, a dev box, a worker and a compose stack (app and postgres, healthy); the Sandboxes tab with SDK calls running and finishing, ok, exit codes and runs on the GPU; the Logs tab with every box's output in one stream.">

<sub>**0 RAM at rest** · no daemon, no socket, nothing to start · one static binary</sub>

</div>

## Install and quickstart

<img src="assets/os/macos.svg" alt="macOS, in a Linux VM">

```sh
brew install getkern/tap/kern
```

<sub>Without Homebrew, the `curl` line below works on macOS too.</sub>

<img src="assets/os/linux.svg" alt="Linux, x86_64 or aarch64">

```text
curl -fsSL https://getkern.dev/install.sh | sh
```

<img src="assets/os/windows.svg" alt="Windows, through WSL2">

```text
irm https://getkern.dev/install.ps1 | iex
```

On a Mac: Apple silicon or Intel, macOS 13.5 or newer ([which Macs](docs/INSTALL.md#which-macs)).

Then `kern doctor`. The installer checks the download against the SHA-256 it carries and, with
minisign installed, its signature ([the script](https://github.com/getkern/kern/releases/latest/download/install.sh)).
Debian, Ubuntu and Fedora packages, a checked manual download, updating (`kern self-update`) and
removing (`kern uninstall`): [docs/INSTALL.md](docs/INSTALL.md).

### A container

A shell in a real image:

```sh
kern run -it alpine sh
```

A web server, then open http://localhost:8088:

```sh
kern run -d --name hello -p 8088:80 nginx:alpine
```

Code you don't trust, locked down:

```sh
kern run --rm --security-profile untrusted --network none alpine echo hi
```

What is running:

```sh
kern ps
```

`--security-profile untrusted` is the seccomp allowlist, `--cap-drop ALL` and `--read-only` in one
flag; `--network none` leaves the box loopback only. Your compose file: [below](#kern-container-run-a-whole-stack-your-docker-composeyml-unchanged).
[examples/](examples/) holds 14 examples, one per thing kern does.

### A sandbox

```sh
kern sandbox run 'print(6 * 7)'
```

No network, a read-only root, every capability dropped: the posture the SDKs give an agent's code.
From Python:

```sh
pip install -U kern-sandbox
```

```python
import kern_sandbox as kern

print(kern.run_code("print(6 * 7)").stdout)   # 42
```

Node, a session that keeps state, GPUs and MCP: [below](#kern-sandbox-run-an-agents-code-from-python-or-node).

## What kern is

A rootless container runtime in one static binary, with no daemon. The same binary is the sandbox an
agent's code runs in, called from Python, Node or any MCP client. kern calls a container a **box**.

- **Containers**: its own container runtime, for any OCI image: `kern run --rm alpine echo hi`.
- **A sandbox for code your AI agent or LLM wrote.** It runs where it can't reach your files unless
  you hand them over, with no network unless you ask.
- **Your `docker-compose.yml`, unchanged**, and the `docker` CLI, Testcontainers and VS Code
  through `kern compat docker`, beside Docker or without it.
- **Every service by name**: `compose up` prints `http://<service>.<project>.localhost`.
- **No daemon, and root is never required.** Six namespaces, a read-only or overlay root, a seccomp
  allowlist by default, cgroup v2 limits.
- **A browser for AI agents**: `kern browser web` starts Chromium in a kern container with its own
  sandbox on, driven over CDP from Playwright or Puppeteer on this host's loopback; `--desktop`
  adds a live view in a web page, to watch your agent work or take over, behind a password made
  for the box, plus a view-only link ([docs/BROWSER.md](docs/BROWSER.md)).
- **Full NVIDIA GPU support**: `--gpus all`, `--gpus 2`, `--gpus device=0,1`,
  and compose's `deploy.resources.reservations.devices`, on Linux and WSL2.
- **macOS**: containers, compose, sandboxes, the Python SDK and `kern-mcp` run on a Mac, in a small
  Linux VM the installer sets up; the Node SDK is Linux-only for now. A box reaches the Mac at
  `host.kern.internal`, so a sandbox can call a model server running on macOS, which uses the Mac's
  GPU; no GPU is passed into the VM itself.
- **The tools you expect**: `ps`, `logs`, `exec`, `stats`, `inspect`, `top`, `doctor`.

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

## Kern Browser: a browser for AI agents, in a kern container, with a live view

Your AI agent browses real websites, opening pages, clicking, filling in forms, logging in and
reading what comes back, in a Chromium that runs in a kern container, isolated from your machine.
The agent drives it over CDP (Playwright, Puppeteer, any CDP client); you watch it
live, or take over, in a web page (noVNC) with `--desktop`.



**Two ways to use it**

| | `kern browser` | `kern browser NAME` |
|---|---|---|
| **What opens** | one window: the isolated browser and a chat | the isolated browser alone |
| **Who drives it** | you, or the AI you pick in its Settings (Claude Code with your plan, a key, or a model on this computer) | your own agent or code, over CDP (Playwright MCP, Playwright, Puppeteer) |
| **How you see it** | in its window, the chat floating on it | with `--desktop`: a page to watch it or take over |
| **For** | browsing safely, and asking the AI to do things for you | agents, scripts, tests and CI |

### 1. Kern Browser in one window: say what you want

```sh
kern browser                      # one window: the isolated browser and a chat; the AI drives it
```

You type or say what you want, and the AI chosen in its Settings does it in the isolated browser,
step by step in the chat; you watch and can take over with a click.

- **The AI you choose**: Claude Code with your Claude plan (no key, the browser's tools only),
  Claude, OpenAI, Gemini, OpenRouter or Z.ai with your key, or a model on this computer (Ollama,
  LM Studio, llama-server). The guide to a local model finds this computer's graphics card, on
  Windows and on a Mac too, and suggests models that fit it.
- **Voice**: push to talk (Ctrl+Space) or a hands-free conversation; speech to text on this computer
  (Parakeet, Whisper) or online; the answers read with the voice you pick. The page is in eight
  languages, switched live.
- **📎** gives the AI images and text files. The downloads folder can be shown to the isolated
  browser read-only (🔒 beside its path, off by default); the browser's sound and clipboard reach
  this computer.
- **A sandbox, every time**: each start is a new session on a blank page, nothing of the last one
  kept. Closing the window closes Kern Browser and its isolated browser.
- **Light on this computer**: the browser draws its frames on the CPU without an emulated GPU
  (measured: a news site full of ads took 1.03 cores, 10.2 before) and gives way to your programs
  when the CPU is busy.
- **An icon on every system**: the applications menu on Linux, the Start menu on Windows, and on a
  Mac an app in Applications with a window of its own (your Safari stays yours).

<p align="center"><img src="assets/kern-browser-tasks.png" width="880" alt="Six tasks of the tour, each with the chat island on the right: Wikipedia, solitaire, sudoku, checkers, a drawing of a house and a sun, a flight from Rome to Paris."></p>
<p align="center"><img src="assets/kern-browser-island.png" width="880" alt="The chat island: moved to a corner, made larger, its dock menu open (bottom centred, bottom left, bottom right, top, right side full height), and docked to the right at full height."></p>
<p align="center"><img src="assets/kern-browser-mac.png" width="880" alt="Kern Browser on a Mac, in a window of its own with the Mac's menu bar and Dock: the AI (Claude Code, Opus 5.5) plays Ode to Joy on a virtual piano while the chat island lists its steps."></p>
<p align="center"><sub>On a Mac, in a window of its own: <a href="assets/kern-browser-mac.mp4">the same tasks on a Mac</a> (3 min, sped up).</sub></p>

More in [docs/BROWSER.md](docs/BROWSER.md).

### 2. Kern Browser for your agent

<a href="assets/kern-browser-clip-v2.gif"><img src="assets/kern-browser-clip-v2.gif" width="760" alt="A real run of Kern Browser 0.63.5, waits cut: a local model (Qwen2.5-7B, llama.cpp, no cloud LLM) drives Chromium in a kern container over CDP. On Wikipedia it finds Alan Turing's birth year (1912), opens the Turing machine article, finds a Wikimedia Commons video and plays it; then it plays 2048 and an open-source Klondike solitaire. On the left the live view of the container's desktop, on the right the agent's log, at the bottom the kern command."></a>

<sub>**Who does what:** the agent is Qwen2.5-7B running **locally** (llama.cpp, no cloud LLM: Wikipedia on a Linux PC's GPU, the games on a Mac); it decides every step, logged on the **right**. On the **left**, the live view of Chromium in the kern container, driven over CDP. At the **bottom**, the kern command that started it, with the only hosts it may reach. Click the clip for full size. Use any agent: Claude Code, Codex, or your own model.</sub>

<p align="center">
  <a href="assets/kern-browser-demo.mp4">This clip, as an MP4</a>: a local model drives the browser, google.com is refused by the allow list, and the live view shows it all.
</p>

```sh
kern browser web                  # Chromium in a box; prints its DevTools URL on this host's loopback
kern browser web2 --desktop       # plus a visible desktop in a web page, behind a password
kern browser ls                   # the browsers, their URLs, and those that ended
kern browser rm web web2
```

From Python (`pip install kern-sandbox`; Node: `browser()` from `kern-sandbox`):
```python
from kern_sandbox import browser
from playwright.sync_api import sync_playwright

b = browser("web")
with sync_playwright() as pw:
    page = pw.chromium.connect_over_cdp(b.cdp_url).contexts[0].new_page()
    page.goto("https://example.com")
    page.screenshot(path="example.png")
b.close()
```

- **Two boundaries for a page.** Chromium runs with its own sandbox on, inside a kern box: each
  renderer has its own user, pid and network namespace and Chromium's seccomp filter. The box has no
  capabilities, a read-only root, a 2 GiB memory cap (`--memory`) and a task cap (`--pids-limit`).
- **Any CDP client** drives it: Playwright, Puppeteer, or your agent's own. `--json` prints the URLs.
- **Watch it, or take over** with `--desktop`: see [Kern Browser live view](#kern-browser-live-view-watch-your-agent-or-take-over) below.
- **Logins that last.** `--profile NAME` keeps cookies across browsers; `--profile-readonly` lets
  many browsers start from one profile without writing it back.
- **The network you choose.** `--egress-allow HOST` keeps it to the hosts you name, `--network none`
  turns it off, `--ca FILE` trusts your certificate authority.
- **Nothing left behind.** A browser the SDK started is removed when your program ends, even on
  SIGKILL; `--close-with PID` does the same from the command line.
- **Measured** rootless on Linux: ready in 149-173 ms; a page, a DOM read and a screenshot over CDP
  in 328 ms; 240 MB for one page with the desktop.

**You stay in control.** The agent browses as a person would, one page at a time, in a plain
Chromium as Debian ships it: kern adds nothing that hides automation, changes the browser's
fingerprint, solves CAPTCHAs or rotates IP addresses. Without `--desktop` it runs headless and its
user agent says `HeadlessChrome`; the site sees your own connection. You
decide what the agent does, watch every page it opens with `--desktop`, take over at any moment,
and confirm logins and payments yourself. Use it on sites whose terms and `robots.txt` allow
automated browsing, as you would Playwright or Selenium.

The image is kern's own (`ghcr.io/getkern/kern-browser`, amd64 and arm64), pulled on first use.
### Kern Browser live view: watch your agent, or take over

```sh
kern browser web --desktop          # prints Desktop (full) and View only, each with its own password
kern browser web2 --desktop --desktop-ttl 30m   # both links stop working after 30 minutes
kern browser rm web web2
```

The same browser your agent drives over CDP, on a virtual display, shown in a web page on this
host's loopback. Open the **Desktop** link to see every page the agent opens and to click, type or
log in yourself, for a login or a payment only you should confirm. Open the **View only** link
to watch without being able to touch it: the box's VNC server refuses its input.

- **A password per box, per link.** The full page and the view-only page each have their own; the
  page relays the desktop only for the whole password.
- **Links that expire.** `--desktop-ttl 30m` ends both links after that long, and closes one that is
  open; the browser keeps running for your agent.
- **HTTPS on a name of its own** after `kern proxy trust`, instead of a port on 127.0.0.1.
- **From the SDK:** `browser("web", desktop=True)` returns `desktop_url` and `desktop_view_url`
  (`desktopUrl`, `desktopViewUrl` in Node).
- **Measured:** 240 MB for one page with the desktop on; WebGL and video work, in software.

Everything else: [docs/BROWSER.md](docs/BROWSER.md).

## Kern Container: run a whole stack, your `docker-compose.yml` unchanged

kern is a container runtime of its own. It pulls, builds and runs OCI images by itself: **it does
not need Docker or Podman installed**, runs no daemon, and never needs root. Your compose file and
your images work as they are.

```yaml
# compose.yaml
services:
  web:
    image: nginx:alpine
    ports: ["8080:80"]
  cache:
    image: redis:7-alpine
```

```sh
kern compose up -d      # in the folder of the file
kern compose ps         # what runs, and what each service publishes
kern compose down
```

- **No Docker, no Podman, no daemon.** Images come from Docker Hub, GHCR or any OCI registry
  (`kern login` for private ones), and each container is a **box** that runs as your user. Nothing
  stays running between commands. If Docker is installed, kern runs beside it and neither touches
  the other's containers.
- **Real compose files, as written**: 247 of 259 real `docker-compose.yml` files from public
  repositories are accepted, and Docker refuses the same 12. kern reads `depends_on` with its
  conditions, `healthcheck`, `volumes`, `secrets`, `env_file` and the `.env`, `profiles`,
  `extends`, `include`, `restart:`, `deploy.resources.limits` and network aliases. A key it does
  not read is refused or reported, never dropped in silence.
- **Every service by name.** Services reach each other by name, each in a network namespace of its
  own, as under Docker; `networks:` keeps apart the services you separate. `compose up` prints
  `http://<service>.<project>.localhost` for each published port, with nothing to install.
- **HTTPS on the same names.** Run `kern proxy trust` once and they answer at
  `https://<service>.<project>.localhost:8443/` (on 443 where your user may bind it, with no port on
  a Mac), trusted by Chrome and Firefox. The certificate authority is your own, can sign only names
  under `localhost`, and `kern proxy untrust` removes it everywhere it was put.
- **GPUs**: `--gpus all` on the command line, compose's `deploy.resources.reservations.devices`
  in a file, on Linux and WSL2.
- **Build and publish**: `kern build` reads your Dockerfile (with BuildKit's `RUN --mount` for
  secrets, SSH and caches, and `--platform linux/amd64,linux/arm64`), `kern push` sends the image to
  a registry.
- **Your scripts and tools keep working**: `kern compat docker -- npm run dev` makes `docker` and
  `docker compose` mean kern inside that command, and Testcontainers, docker-py and Dev Containers
  drive kern through a socket of your user. There is no `/var/run/docker.sock`.
- **At boot**: `kern compose systemd` writes a unit that starts the stack, without a login when
  lingering is on.
- **The commands you know**: `ps`, `logs`, `exec`, `stats`, `top`, `inspect`, `stop`, `rm`.

What maps, what does not, and where the differences bite: [docs/DOCKER-COMPAT.md](docs/DOCKER-COMPAT.md).

## Speed and footprint

<p align="center">
  <img src="assets/kern-demo.gif" width="720" alt="Terminal: 'kern box app --image alpine -- echo hello from a real container' prints the greeting, then reports that kern is 80x faster than docker run. A real OCI image, rootless, a static binary, no daemon, measured on x86 on 2026-09-20 with the image already pulled, and you should measure your own.">
</p>

| one isolated `/bin/true`&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp; | kern is |
|---|---:|
| one container with its default network, against `docker run --rm` | **20x faster** |
| one container, no network, against `docker run --rm` | **70x faster** |
| 200 at once, no network, against `docker run --rm` | **over 100x faster** |
| one container, against rootless `runc` | **3x faster** |

| | kern | Docker | Podman&emsp;&emsp;&emsp;&emsp;&emsp; |
|---|---|---|---|
| Daemon | **no** | yes (`dockerd` + `containerd`) | no |
| Resident memory, nothing running | **0** | 154 to 160 MB | 0 |
| Root required | **never** | opt-in to avoid it | never |

<sub>Same machine, same workload, same day, rounded down, with the image already local; kern's boxes
ran with `--network none`, and the default NAT adds about 11 ms to a start. A first run
includes the registry pull, which dominates: about 11 s for `alpine:3.19` on this link against 3.6 ms
to start the box. The method and every runtime: [BENCHMARKS.md](docs/BENCHMARKS.md); on your machine:
`kern bench --image alpine:3.19`.</sub>

## Security

Namespaces, a `pivot_root`, dangerous capabilities dropped before exec, an always-on seccomp
**allowlist** that keeps kern's 37 escape syscalls denied, cgroup v2 limits and a deny-by-default
`/dev`. Where a boundary is cooperative rather than kernel-enforced, [SECURITY.md](SECURITY.md) says
so and names the bypass.
[docs/CVE-POSTURE.md](docs/CVE-POSTURE.md) runs 20 published container-runtime CVEs against this
tree, one at a time, and [pentest/](pentest/) asserts the boundaries against the kernel.

Report a vulnerability privately via GitHub Security Advisories or hello@getkern.dev.

## Roadmap

In development: a VM tier and a desktop app for kern. Planned: Kubernetes YAML, kern as a Kubernetes
container runtime (CRI), snapshot and restore. Shipped in 0.63.7: Kern Browser, a sandbox for the web, for you and
the AI you choose. Under consideration: kern in a Kubernetes pod. Details: [ROADMAP.md](docs/ROADMAP.md).

## Documentation

| Document | What is in it |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) · [docs/FAQ.md](docs/FAQ.md) | installing, and the questions people ask |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [docs/CVE-POSTURE.md](docs/CVE-POSTURE.md) | the threat model, and every published container-runtime escape reproduced against this tree |
| [docs/CONFIG.md](docs/CONFIG.md) · [docs/EGRESS.md](docs/EGRESS.md) | the `kern.toml` schema, and egress |
| [docs/OPENSANDBOX.md](docs/OPENSANDBOX.md) | `kern compat opensandbox`: OpenSandbox's SDKs and CLI on kern boxes |
| [CHANGELOG.md](CHANGELOG.md) | what changed in each release |

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](.github/CONTRIBUTING.md) has the workflow and the
gates; contributions are covered by the [CLA](docs/CLA.md).

## Maintainer

Alessandro Polito, [@realexhub](https://github.com/realexhub).

## License

Apache-2.0. See [LICENSE](LICENSE) and [TRADEMARK.md](docs/TRADEMARK.md).
