# Kern Sandbox

Run code you don't trust, from Python, Node, an AI client or the terminal. Each call gets a container of its own, with no
network and none of your files.

[Python and Node](#python-and-node) · [MCP](#mcp-server) · [Network rules](#network-rules) · [Kern Browser](#kern-browser) ·
[Claude Code](#claude-code-in-a-box) · [OpenSandbox](#opensandbox)

## Python and Node

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -U kern-sandbox      # Node: npm install kern-sandbox
```

```python
import kern_sandbox as kern

r = kern.run_code("print(sum(range(100)))")
print(r.stdout, r.fault)   # 4950  None
```

On Linux the package brings kern with it. On a Mac, [install kern](INSTALL.md#macos) first; the Node package is for Linux
only for now. In a terminal: `kern sandbox run 'print(6 * 7)'`.

Every option: [Python](../bindings/python/README.md), [Node](../bindings/node/README.md).

### The result says who stopped the run

| the code | `fault.type` | `exit_code` |
|---|---|---|
| `print(sum(range(100)))` | `None` | 0 |
| `while True: pass`, `timeout_s=3` | `timeout` | 137 |
| `bytearray(400<<20)`, `memory_mb=128` | `oom` | 137 |
| `urlopen(...)`, network off | `None` | 1 |

`fault` comes from kern, not from the output, so the code cannot fake it. The other values are `killed`, `workspace_full`,
`escape_blocked`, `exec_failed` and `startup_failed`. They and the exit codes are stable; new values can appear, so treat
one you do not know as a fault of the sandbox.

### What is off by default

- **No network, no folder of yours, no variable of yours.** Pass what the code needs with `mounts=`, `env=` and
  `egress_allow=`.
- **512 MiB of memory with no swap, and a time limit**, always. The memory cap needs a cgroup your user controls:
  `kern doctor` says whether you have it, and `require_limits=True` refuses to start without it.
- **Credential folders cannot be mounted** (`.ssh`, `.aws`, `.kube`, `.gnupg` and others), even if you ask.
- **`network=True` shares the host's network**, its loopback services included. `egress_allow=` is the narrow way.

### What stays between calls

| | per call | files stay | variables stay |
|---|---:|---|---|
| `kern.run_code(...)` | 12.6 ms | no | no |
| a `Sandbox()` you keep open | 6.9 ms | **yes** | no |
| `s.kernel()` | 0.05 ms | **yes** | **yes** |

<sub>40 calls each on a [precompiled image](../examples/09-precompiled-image); on the stock `python:3.12-slim` the first two
cost about three times as much.</sub>

```python
with kern.Sandbox(image="python:3.12-slim") as s:
    s.run_code("open('/workspace/f','w').write('ok')")   # a new container, the file stays
    with s.kernel() as k:
        k.run_code("x = 41")
        k.run_code("print(x)")                           # 41
```

- **One box for many processes**: `Sandbox(name="agent-1", persist=True, workspace="/tmp/agent-1")`. It ends after
  `persist_ttl_s` (one hour) or at `destroy()`.
- **Move it to another machine**: `snapshot("/tmp/a.tar.gz")` saves the workspace and the installed packages, `restore()`
  puts them back. Running processes, variables, symlinks and the image are not in it. In Node it needs
  `KERN_SANDBOX_SNAPSHOT=1`.
- **A folder the code closes to you** (`chmod 0`) gets read and search back after the call.

### What it is not

The boundary is the Linux kernel. For hostile code from strangers use a microVM: [SECURITY.md](../SECURITY.md#kern-or-a-microvm).

## MCP server

A code interpreter for Claude Code, Cursor, Claude Desktop, LM Studio and any other MCP client:

```json
{ "mcpServers": { "kern": { "command": "uvx", "args": ["--from", "kern-sandbox", "kern-mcp"] } } }
```

It goes in Cursor's or LM Studio's `mcp.json`, in `claude_desktop_config.json`, or in `.mcp.json` for Claude Code. The client
looks for the command in its own PATH, so a virtual environment is not enough: use `uvx`, or `pipx install kern-sandbox`.

| tool | what it does |
|---|---|
| `run_code` | runs `python` (default), `bash`, `sh` or `node` in a new box with no network; charts come back as images |
| `write_file`, `read_file`, `list_files` | the workspace's files, and no others |

Files stay between calls, variables do not (unless `KERN_MCP_KERNEL=1`). Calls run one at a time. The server's own
environment never reaches the box.

Settings go in the client's `env` block:

| variable | default | what it does |
|---|---|---|
| `KERN_MCP_IMAGE` | kern's image: Python 3.12 with numpy, pandas, matplotlib, and Node 22 | the image of every box (145 MB, downloaded once) |
| `KERN_MCP_SETUP` | none | one `pip install ...` at the start, the only moment with a network |
| `KERN_MCP_MEMORY_MB` | `1024` | memory per box (`0`: no cap) |
| `KERN_MCP_TIMEOUT` | `60` | seconds per call |
| `KERN_MCP_WORKSPACE` | a temporary folder | keep the files here |
| `KERN_MCP_WORKSPACE_MAX_MB` | none | stop a call that writes more than this. Without it nothing limits what a call writes on your disk |
| `KERN_MCP_PREWARM` | `1` | boxes started ahead (`0`: none) |
| `KERN_MCP_KERNEL` | off | `1`: one Python stays open, so variables stay |
| `KERN_MCP_TMPFS_MB` | `64` | size of `/tmp`, counted in the memory |
| `KERN_MCP_USER` | the image's | the account the code runs as |
| `KERN_MCP_GPUS` | none | NVIDIA cards: `all`, `2`, `device=0,1` |
| `KERN_MCP_QUIET` | on | `0` shows kern's notes |
| `KERN_BIN` | `kern` in PATH | where kern is |

On another machine, over SSH or in WSL:

```json
{ "mcpServers": { "kern": { "command": "ssh", "args": ["you@linux-host", "kern-mcp"] } } }
```

```json
{ "mcpServers": { "kern": { "command": "wsl", "args": ["-d", "Ubuntu", "--", "kern-mcp"] } } }
```

## Network rules

`--egress-allow` lets a box reach only the hosts you name, and their subdomains. In the SDKs it is `egress_allow=[...]`. `kern sandbox` does not take it: use `kern run --rm`, as here.

```sh
kern run --rm --egress-allow pypi.org,files.pythonhosted.org python:3.12-slim pip download requests
```

- **What it takes**: domains, addresses, ranges (`10.1.2.0/24`) and `*` for any public host. `--egress-deny` takes the same
  and always wins; alone, it means everything but those.
- **Never reachable**: loopback, link-local, and the clouds' metadata addresses. A private address only if you wrote its range.
- **Only ports 80 and 443.**
- **How it holds**: the box has no route out. Its one door is a proxy that kern runs outside it, for programs that use the
  proxy variables and for those that ignore them. If the proxy dies, the box has no network.

**What it does not stop.** Read this before you rely on it:

- **Shared CDNs, over HTTPS.** If an allowed site is on a big CDN, code in the box can reach other sites of the same CDN,
  one an attacker opened there included. `pypi.org` is on one (Fastly). kern does not read inside TLS, so it cannot see it.
- **Data sent to a site you allowed.** This is a list of hosts, not a check on content.
- **A determined attacker.** For hostile code use a microVM with a real firewall. To install packages, `setup=` in the SDK is
  safer: the network is on for that step only.

### Keys the box never sees: `--egress-secret`

```sh
export OPENAI_API_KEY=sk-...        # in your shell, not in the box
kern box agent --image python:3.12 \
  --egress-secret host=api.openai.com,header=Authorization,env=OPENAI_API_KEY,scheme=Bearer \
  -e OPENAI_BASE_URL=http://api.openai.com/v1 -e OPENAI_API_KEY=unused \
  -- python agent.py
```

The box calls `http://` with no key; the proxy adds the header and sends the request on over HTTPS. If the answer contains
the key, the box sees `[kern-secret]` in its place, unless the site sends it back in pieces or changed. `file=/path` reads
the key from a file. One rule per exact host; chunked uploads and WebSockets to that host are refused.

With `--restart always` use `file=`: such a box comes back after a reboot, when your shell's variables are gone, and kern
refuses `env=` unless your systemd has the variable. Make the file readable by you alone: `chmod 600 /path`.

## Kern Browser

A browser in a box, for you and for the AI you choose. Two ways to use it:

| | `kern browser` | `kern browser NAME` |
|---|---|---|
| **What opens** | one window: the browser and a chat | the browser alone |
| **Who drives it** | you, or the AI you pick in Settings | your agent or your code, over DevTools (CDP) |
| **Which AI** | Claude Code with your plan, a key (Anthropic, OpenAI, Gemini, OpenRouter, Z.ai), or a model on this computer | any |

```sh
kern browser                                        # the window with the chat
kern browser web --open --egress-allow wikipedia.org # for an agent, and a page where you watch
kern browser ls                                     # the addresses again
kern browser rm web                                 # end it
```

Each start is a new session, with no tabs, cookies or logins of yours. The first one downloads the image (about 293 MB).
Close the window, or run `kern browser stop`, to end it.

**Connect an agent.** `kern browser web` prints the address. With Playwright MCP:

```sh
claude mcp add kern-browser -- npx -y @playwright/mcp --cdp-endpoint "<DEVTOOLS_ADDRESS>"
```

From Python (Node: `kern.browser()` and `b.cdpUrl`):

```python
from playwright.sync_api import sync_playwright
import kern_sandbox

with kern_sandbox.browser(url="https://example.com") as b, sync_playwright() as p:
    page = p.chromium.connect_over_cdp(b.cdp_url).contexts[0].pages[0]
    print(page.title())
```

A complete agent with its own chat page: [examples/14-browser-agent.py](../examples/14-browser-agent.py).

| option | what it does |
|---|---|
| `--desktop` | a page where you watch the browser and can take over, and a second one only to watch. Each has its password in the address |
| `--desktop-ttl 30m` | those pages stop working after this time |
| `--profile work` | keeps cookies and logins in a volume. One browser writes it at a time; `--profile-readonly` lets many read it |
| `--ca company.pem` | trusts your company's certificates |
| `--egress-allow HOST` | only these sites |
| `--network none`, `--memory`, `--cpus`, `--pids-limit` | as for any box. The default is 2 GiB of memory |

- **Files**: uploads work as usual. A download stays in the box; copy it with `kern cp web:/tmp/Downloads/FILE .`, or
  `b.copy_out(...)` in Python. In the window, downloads go to your downloads folder, under Kern Browser.
- **End a browser that has a profile with `kern browser rm`**, not `kern rm -f`, or its last cookies are lost. A profile holds
  your logins: treat it as a secret. `kern browser profile ls`, `copy` and `rm` manage them.
- **Who can connect**: the ports are on this computer only. Whoever reaches the DevTools port drives the browser.
- **Isolation**: Chromium keeps its own sandbox on, inside a box with no capabilities and a read-only root. The boundary is
  the Linux kernel, not a VM. Sound and clipboard of the window reach your computer.
- **No GPU**: pages and WebGL are drawn by the CPU. Heavy 3D is slow.
- **Sites can tell**: without `--desktop` the browser calls itself `HeadlessChrome`. kern adds nothing to hide automation.
- **Ubuntu 23.10 and newer** need the one command of [INSTALL.md](INSTALL.md) first.

## Claude Code in a box

It sees one folder, reaches two hosts, and never holds your API key:

```sh
export ANTHROPIC_API_KEY=sk-ant-...        # in your shell, not in the box
cd ~/my-project
kern run --rm -it -v "$PWD:/work" -w /work \
  --egress-allow registry.npmjs.org --egress-allow api.anthropic.com \
  --egress-secret host=api.anthropic.com,header=x-api-key,env=ANTHROPIC_API_KEY \
  -e ANTHROPIC_BASE_URL=http://api.anthropic.com -e ANTHROPIC_API_KEY=unused \
  node:22 bash -c 'npm i -g @anthropic-ai/claude-code &&
    echo "{\"hasCompletedOnboarding\":true}" > ~/.claude.json && claude'
```

Answer Yes when it asks to trust `/work` and to use the key it found (`unused`). To leave it running, use
`-dit --name agent` in place of `--rm -it`, then `kern attach agent`; Ctrl-P Ctrl-Q leaves it. On a Mac the folder must be
inside your home.

## OpenSandbox

Programs written for [OpenSandbox](https://github.com/alibaba/OpenSandbox) 1.3.0 run on kern, unchanged:

```sh
kern compat opensandbox serve
```

```sh
export OPEN_SANDBOX_DOMAIN=localhost:8080 OPEN_SANDBOX_API_KEY=$(kern compat opensandbox key)
```

`serve` stays in the foreground, on this computer only. `kern compat opensandbox enable` starts it at the first connection
instead, `disable` removes it, `status` says which is on.

- **It answers**: sandboxes (create, list, pause, resume, renew, delete, snapshots), commands and sessions, files, the code
  interpreter, isolated sessions, network policy, lifecycle hooks and port proxy.
- **`serve --warm python`** starts the interpreter with each sandbox, so the first run does not wait for all of it. It costs
  59 MB per sandbox.
- **`serve --config ~/.sandbox.toml`** reads an OpenSandbox server file: host, port, key, environment, binds, capabilities.
- **It does not answer**: server-side pools and batch sandboxes (they need Kubernetes), OSSFS volumes, credential entries that
  rewrite requests, and eBPF observation. They are refused by name.
