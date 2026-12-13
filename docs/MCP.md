# `kern-mcp`: a local code interpreter for any MCP client

The model writes code, kern runs it on your machine in a fresh box per call, and charts come back as
images the client can render.

```json
{ "mcpServers": { "kern": { "command": "kern-mcp" } } }
```

`kern-mcp` ships in the Python package and speaks [Model Context Protocol](https://modelcontextprotocol.io)
over stdio, with no dependency beyond the standard library and `kern_sandbox`.

| client | where the block goes |
|---|---|
| **Cursor** | Settings, MCP, add a server (`mcp.json`). |
| **LM Studio** 0.3.17+ | the **Program** tab, Install, Edit `mcp.json`: the same block. |
| **Claude Desktop** | `claude_desktop_config.json`, same shape. |
| **Claude Code** | `claude mcp add kern -- kern-mcp`, or the block in `.mcp.json` at the project root. |

The client spawns `kern-mcp` from **its own** PATH, so a `pip install` into a virtual environment is
invisible to it. Use `pipx install kern-sandbox`, or let `uvx` fetch the package; on Linux `x86_64` and
`aarch64` it brings the `kern` binary with it, so this line is the whole install:

```json
{ "mcpServers": { "kern": { "command": "uvx", "args": ["--from", "kern-sandbox", "kern-mcp"] } } }
```

On a Mac, install kern first ([INSTALL.md](INSTALL.md#macos)): `kern-mcp` then runs on the Mac and
finds `kern` in `~/.local/bin`, even from an app started from the Dock. From Windows, use the `wsl` line
below.

## The tools

| tool | what it does |
|---|---|
| `run_code` | run a snippet in a fresh, **network-off** box. `language` is `python` (default), `bash`, `sh` or `node`, and the image must provide the interpreter. Rich results (last expression, `display()`, matplotlib figures) come back as content |
| `write_file` | write text to a workspace-relative path, `..`-safe and symlink-safe |
| `read_file` | read a UTF-8 workspace file, size-capped |
| `list_files` | list the regular files in the workspace |

- **Every reply says which kern ran it**, as `[exit 0 in kern vX.Y.Z]` with what `kern --version`
  prints for the binary that ran the call, so a client that answered "run this" from its own shell
  cannot pass for this server. A cell that prints that frame itself gets it labelled as its own words.
- **An argument a tool does not have is refused** (`-32602`, naming it), and nothing runs.
- **Files persist across calls** in the workspace; variables do not, because each call is a fresh box,
  unless `KERN_MCP_KERNEL=1`.

## Configuration

Every knob is an environment variable in the client's `env` block; there is no config file.

| variable | default | what it does |
|---|---|---|
| `KERN_MCP_IMAGE` | `ghcr.io/getkern/kern-sandbox:0.2.44`, pinned by digest | the image every box runs: Python 3.12 with numpy, pandas and matplotlib, plus Node 22 |
| `KERN_MCP_SETUP` | none | a one-time `pip install ...` at server start, the only moment the network is on |
| `KERN_MCP_MEMORY_MB` | `1024` | RAM cap per box (`0`: no cap) |
| `KERN_MCP_TIMEOUT` | `60` | per-call deadline in seconds |
| `KERN_MCP_WORKSPACE` | a temp dir | keep the workspace at this path |
| `KERN_MCP_WORKSPACE_MAX_MB` | none | stop a call whose workspace grows past this size |
| `KERN_MCP_PREWARM` | `1` | boxes started in advance; a call takes one (about 1.6 ms instead of 38) and it is not reused (`0`: none) |
| `KERN_MCP_KERNEL` | off | `1`: Python runs in ONE warm interpreter, so variables persist between calls |
| `KERN_MCP_TMPFS_MB` | `64` | scratch at `/tmp`, charged to the memory cap (`0`: none) |
| `KERN_MCP_USER` | the image's `USER` | the account the code runs as, e.g. `node` or `1000` |
| `KERN_MCP_GPUS` | none | NVIDIA cards for every box: `all`, `2`, `device=0,1` or a card's UUID. The operator decides, never the model. A CUDA framework needs more RAM than 1024 MB |
| `KERN_MCP_PROFILES` | none | `kern.toml` resource profiles for every box, comma-separated, e.g. `vcpu:heavy,vgpio:sensors`; a `vgpio:` profile is how a box gets a hardware device set |
| `KERN_MCP_QUIET` | on | `0` shows kern's notes, which otherwise land in the model's output |
| `KERN_BIN` | `kern` on `PATH` | where the binary is |

The default image is downloaded when the server starts (about 145 MB); the first call waits for it, the
next ones take under 0.1 s. `KERN_MCP_IMAGE=python:3.12-slim` uses a smaller image, or build the default
locally:

```sh
kern build -t kern-sandbox:local -f images/sandbox/Dockerfile images/sandbox
export KERN_MCP_IMAGE=kern-sandbox:local
```

## Bounding the workspace

`/tmp` is bounded by `KERN_MCP_TMPFS_MB`. **The workspace is a host directory** and nothing bounds it
by default: a runaway cell wrote 8 GB in 10 seconds. Three ways to bound it:

- `KERN_MCP_WORKSPACE_MAX_MB`: the size is measured while the call runs, and the box is stopped with a
  `workspace_full` fault. It is a measurement and a kill, not a refusal from the filesystem.
- a sized filesystem, where the cell gets `ENOSPC`: without root, `$XDG_RUNTIME_DIR` is a per-user tmpfs
  (`KERN_MCP_WORKSPACE="$XDG_RUNTIME_DIR/kern-mcp"`), which is RAM and is cleared at logout;
- `KERN_MCP_TIMEOUT`: the deadline bounds the write by rate times time.

A directory the code closes to the host (`chmod 0`) is given back read and search after the call, so it
cannot break the session: [SANDBOX.md](SANDBOX.md#the-one-thing-the-host-changes-in-your-workspace).

## Which client ran it

Every box carries the label `mcp.client`, from the client's `initialize`. `kern top` and
`kern sandbox history` show it (`MCP · Cursor`, `MCP · VS Code`), and `kern sandbox history --json` as
`mcp_client`.

## One call at a time

Calls run in the order they arrive. A `notifications/cancelled` is read at once: a cancelled call still
waiting is not run, and one already running finishes without its answer being sent.

## On another machine

MCP is one stdio pipe, so ssh or WSL carries it, with nothing listening and no token:

```json
{ "mcpServers": { "kern": { "command": "ssh", "args": ["you@linux-host", "kern-mcp"] } } }
```

```json
{ "mcpServers": { "kern": { "command": "wsl", "args": ["-d", "Ubuntu", "--", "kern-mcp"] } } }
```

ssh decides who may run code, kern what that code may touch. Measured on loopback, medians: the ssh
handshake and server start are paid once (172 and 200 ms); then a call costs 37.8 ms in a fresh box,
1.6 ms in a prewarmed one and 0.9 ms with `KERN_MCP_KERNEL=1`. Prewarming changes nothing a call gets;
the first call of a session is cold, and a burst without pauses drains the pool to the cold price.

## Questions clients ask, measured

| question | answer |
|---|---|
| Do the server's environment variables reach the box? | **No.** Four cloud tokens in the server process; the box saw none of them |
| Can the client mount a host directory? | **No.** The workspace is the only host path in a box. The SDK refuses `$HOME`, `/etc`, credential directories, their parents and kern's own state as a workspace |
| Several calls at once? | **Serialised**, in order, each seeing the previous one's files |
| Do two clients see each other? | **No.** Each client spawns its own server with its own workspace |
| Does `KERN_MCP_QUIET` hide a fault? | **No.** A cell over the memory cap still comes back `isError: true` with `oom` |
| Is `KERN_MCP_SETUP` paid per call? | **Once**, at server start |

## What this is not

It is not a hosted sandbox: no account, no API key, the code runs on a machine you control. And it is
not a way around a box's limits: everything in [RESOURCES.md](RESOURCES.md) applies, and each call is a
fresh box unless `KERN_MCP_KERNEL=1`, so what a later call must find belongs in the workspace.
