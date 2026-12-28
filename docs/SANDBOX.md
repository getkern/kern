# Kern Sandbox: running a model's code from Python or Node

Your model writes the code. This runs it where it cannot reach your files unless you hand them over:
a real Linux container per call, and a hundred of them cost 1.4 s in total. What it CAN write is the
workspace you give it: a host directory, by default a temp one deleted when the session ends, bounded
by `workspace_max_bytes`. How much survives between calls is
[your choice](#choose-how-much-survives-between-calls).

**Works with** Claude Code, Cursor, Claude Desktop, LM Studio, LangChain and pi.

`kern-sandbox` is the SDK in front of the `kern` binary: the isolation is the binary's, the package is
the API. On Linux `x86_64` and `aarch64` the package brings the binary with it, from PyPI and npm
alike; elsewhere it drives a `kern` on `PATH` or in `$KERN_BIN`.

```sh
# if the venv line fails, your distribution ships it separately: sudo apt install python3-venv
python3 -m venv .venv && . .venv/bin/activate
pip install -U kern-sandbox
```

On a Mac, install kern first ([macOS](INSTALL.md#macos)); the Python package then runs on the Mac
itself. The Node package installs on Linux only for now.

```python
import kern_sandbox as kern

r = kern.run_code("print(sum(range(100)))")
print(r.stdout, r.fault)   # 4950  None
```

That call started a container from an OCI image, ran the code with **no network**, memory and PID caps
and a deadline applied from outside, then threw the container away. From a shell, `kern sandbox run
'print(6 * 7)'` does the same.

A hallucinated `rm -rf ~` hits the container's own read-only `/root`, and a step that hangs or runs
out of memory comes back as a value your agent loop can branch on.

## The result says who stopped the run

Exit 137 does not say whether it was your timeout or the OOM killer. The result does, as a typed
field beside stdout and the exit code:

| the code | `fault.type` | `exit_code` |
|---|---|---|
| `print(sum(range(100)))` | `None` | 0 |
| `while True: pass`, `timeout_s=3` | `timeout` | 137 |
| `bytearray(400<<20)`, `memory_mb=128` | `oom` | 137 |
| `urlopen(...)`, network off | `None` | 1 |

In the last row the network was off, so the **code** raised and the sandbox did nothing. `fault` is
read from a pipe kern writes, not from stdout, so code that prints `[exit 0]` cannot fake it. The other
values are `killed`, `workspace_full`, `escape_blocked`, `exec_failed` and `startup_failed`. They and
the exit codes are stable: one changes only to correct a wrong outcome, and the
[CHANGELOG](https://github.com/getkern/kern/blob/main/CHANGELOG.md) entry says so first. New values can
appear: treat one you do not know as a fault of the sandbox.

## Safe by default

A bare `Sandbox()` has no network, no host mounts, seccomp on (a refused syscall kills, reported as
`escape_blocked`), capabilities dropped, 512 MiB with no swap, and a **mandatory** timeout. Every
relaxation is a named argument.

**Two threats.** A compromised dependency is stopped by the filesystem and the network. A
prompt-injected agent is not, because it runs the code you asked for: the defence there is that the
credentials are never in the box, which is why mounts over them are refused.

- **Mounts over sensitive sources are refused even if you ask**: the host's own directories, kern's
  state, and 17 credential directories by name (`.ssh`, `.aws`, `.kube`, `.gnupg`, `.netrc`, `.npmrc`,
  `.git-credentials` and the rest), shell and client histories (`.bash_history`, `.psql_history` and
  the rest), plus `~/.config/gh`, `~/.config/gcloud`, `~/.config/doctl` and `~/.config/rclone`.
  Mount a copy of what the code needs.
- **`network=True` includes the host's loopback**, where unauthenticated services live.
  [`egress_allow`](EGRESS.md) is the middle setting, route-level, so a client that cannot use an HTTP
  proxy has no path out at all.

The caps bind only where your host delegates a cgroup. `kern doctor` says whether yours does, and
`require_limits=True` refuses to start without them. See
[Install](INSTALL.md#requirements-and-limitations).

**`user="node"` runs every box as that account of the image**, a name or a number; an image that
declares `USER` runs as it with no argument. The workspace gets a POSIX ACL naming the account, so it
needs a filesystem with ACLs (plus `setfacl` for Node), and costs about a millisecond a call.

## Choose how much survives between calls

| | per call | files carry | variables carry |
|---|---:|---|---|
| `kern.run_code(...)`, one-shot | 12.6 ms | no | no |
| a `Sandbox()` you keep open | 6.9 ms | **yes** | no |
| `s.kernel()` | 0.05 ms | **yes** | **yes** |

The first two give every call its own container and share `/workspace`, so a file one call writes the
next one finds, while `x = 41` is gone with the process. `kernel()` is one long-lived box with a warm
interpreter.

```python
with kern.Sandbox(image="python:3.12-slim") as s:
    s.run_code("open('/workspace/f','w').write('ok')")   # a fresh container, file kept
    with s.kernel() as k:
        k.run_code("x = 41")
        k.run_code("print(x)")                           # 41
```

Measured with a
[precompiled image](https://github.com/getkern/kern/tree/main/examples/09-precompiled-image), 40 calls
each; on the stock `python:3.12-slim` the first two rows cost about three times as much.

**Pick the top row unless you need the state.** A hundred one-shot calls on the stock image take
**1.36 s in total**, after which `kern ps -a` lists nothing.

`Sandbox(name="agent-1", persist=True, workspace="/tmp/agent-1")` keeps one box alive across calls
and processes, so a second process naming the same sandbox finds what the first left in `/tmp`. The
`workspace=` is required: a temporary one would be a different path in every process, so nothing
could be resumed. It keeps the box, not the interpreter (11.4 ms a call against 13.9 for a fresh
box). It ends after `persist_ttl_s`, an hour by default, or at `destroy()`. Node spells it
`persist: true` and needs `workspace` too.

## The one thing the host changes in your workspace

**A directory the box closes to the host gets its owner bits back.** kern walks the workspace after
every call (to report changed files, enforce `workspace_max_bytes`, and answer `list_files()` and
`snapshot()`), so if `os.chmod("d", 0)` makes a directory unreadable, kern restores **read and search**
(`0o500`, never write) and warns. A mode-0 directory does not survive a call; a host-side
`write_file()` into it is still refused. A **file** at mode 0 is left alone.

**For a directory the host cannot read, run the box as another account** (`user=` in the SDK,
`KERN_MCP_USER` for the MCP server). kern leaves what that account creates alone and lists and sizes it
through a short-lived helper box running as that account.

## Move a sandbox to another machine

Every box has a read-only root, so a session's state lives in its workspace: the files the code wrote,
and `.deps`, where `setup=` installs packages. `snapshot()` writes it to one archive and `restore()`
puts it back, here or elsewhere:

```python
with kern.Sandbox(image="python:3.12-slim", setup="pip install orjson") as a:
    a.run_code("open('/workspace/state.json','w').write('{}')")
    a.snapshot("/tmp/ckpt.tar.gz")

# later, or elsewhere
with kern.Sandbox(image="python:3.12-slim") as b:
    b.restore("/tmp/ckpt.tar.gz")
```

It does not carry running processes, a `kernel()`'s variables, or the image, which is pulled by name.
`restore()` into a different image warns, since compiled packages import only under the same Python,
libc and CPU. A restored file keeps its bytes, modification time and owner permission bits; symlinks,
FIFOs and devices are left out, and `snapshot()` lists them. In Node, `snapshot`/`restore` need
`KERN_SANDBOX_SNAPSHOT=1` and run on Linux only.

## From an MCP client

The package ships `kern-mcp`, a dependency-free stdio server: the model writes code, kern runs it on
your machine, and charts come back as images.

```json
{ "mcpServers": { "kern": { "command": "uvx", "args": ["--from", "kern-sandbox", "kern-mcp"] } } }
```

A client spawns the server from **its own** PATH, so a venv is invisible to it; `uvx` needs no
install. The server is the middle row of the table above, and `KERN_MCP_KERNEL=1` makes it the bottom
row. Per-client config and every `KERN_MCP_*` variable: [the MCP page](MCP.md).

## What it is not

This is a **kernel boundary**: namespaces, cgroups and seccomp, for your own or semi-trusted code. For
actively hostile code, or someone else's, use a microVM (Firecracker, Kata) or gVisor. The full
statement is the [threat model](THREAT_MODEL.md).

The Python README, [bindings/python](https://github.com/getkern/kern/tree/main/bindings/python)
(examples, the faults, the LangChain tool), and the Node one,
[bindings/node](https://github.com/getkern/kern/tree/main/bindings/node) (the result fields and the
constructor options), are also the package pages of
[`kern-sandbox`](https://pypi.org/project/kern-sandbox/) on PyPI and
[npm](https://www.npmjs.com/package/kern-sandbox). What a box does that you may not expect:
[SANDBOX-NOTES.md](https://github.com/getkern/kern/blob/main/bindings/python/SANDBOX-NOTES.md).
