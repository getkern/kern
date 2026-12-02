# OpenSandbox compatibility

`kern compat opensandbox` answers the [OpenSandbox](https://github.com/alibaba/OpenSandbox) API on
this machine's loopback. A program written for OpenSandbox's SDKs or CLI points at it and its
sandboxes are kern boxes: no server to deploy, no container engine, no root.

The protocol answered is OpenSandbox 1.3.0: the lifecycle API 0.1.0, the execd API 1.0.0 and the
egress API.

## Start it

```
kern compat opensandbox serve
export OPEN_SANDBOX_DOMAIN=localhost:8080 OPEN_SANDBOX_API_KEY=$(kern compat opensandbox key)
```

`serve` runs in the foreground on `127.0.0.1:8080` (`--port`, `--host` to change them).
`kern compat opensandbox enable` installs a systemd user socket instead, so the server starts at the
first connection; `disable` removes it. `status` says which is in place, and `kern info` shows it on
its `opensandbox API` row.

The API key is made once for this user and kept `0600` in kern's config directory;
`kern compat opensandbox key` prints it.

Then, unchanged OpenSandbox code:

```python
from datetime import timedelta
from opensandbox import SandboxSync

sandbox = SandboxSync.create("python:3.12-slim", timeout=timedelta(minutes=5))
try:
    run = sandbox.commands.run("python -c 'print(6 * 7)'")
    print(run.logs.stdout[0].text, end="")
    sandbox.files.write_file("/tmp/hello.txt", "from the host\n")
    print(sandbox.files.read_file("/tmp/hello.txt"), end="")
finally:
    sandbox.kill()
```

prints `42` and `from the host`. The whole script took 0.47 s on the development machine, with the
image already pulled.

## What is answered

| Area | Routes |
|---|---|
| Lifecycle | create from an image, a snapshot or a template; list with filters and pages; get, delete, pause, resume, renew; endpoints; metrics; diagnostics (logs, events, inspect) |
| Commands | foreground (server-sent events) and background runs, status, logs, interrupt; bash sessions; the sandbox's environment file (`EXECD_ENVS`) |
| Files | info, list, search, upload, download (ranges and lines), replace, move, permissions, mkdir, remove |
| Code interpreter | contexts and runs on the Jupyter server of OpenSandbox's code-interpreter image |
| Isolated sessions | sessions nested in the sandbox with their own mount, pid and network namespaces, a private `/tmp`, a read-only or copy-on-write workspace, diff and commit |
| Egress | the network policy, read and changed while the sandbox runs, and the credential vault for inline credentials |
| Lifecycle policies | renew on access, pause on idle, preStart and periodic hooks |
| Hardening | the isolation file's floor (below) |
| Ports | `/sandboxes/<id>/proxy/<port>/...`, WebSocket included; port 8080 asked for without the server proxy (the SDKs' default) gets a direct loopback address with no header, as OpenSandbox's Docker backend publishes it |

**In a browser.** A browser cannot send the token header the proxy route asks for. Open the address
once as `http://127.0.0.1:8080/sandboxes/<id>/proxy/<port>/?access_token=<token>`, where the token is
the `X-EXECD-ACCESS-TOKEN` of the sandbox's endpoint answer: kern redirects to the same address without
it and sets a cookie for that sandbox's port only, so the page and everything it loads work. The
cookie is not passed on to the program in the sandbox. OpenSandbox's own server leaves this route
open to anyone who knows the sandbox id; kern does not, because on a shared machine the id can be read
from the process list.

**The first code run.** On a new sandbox of OpenSandbox's code-interpreter image, the first `/code`
waits for the image's Jupyter server and its first kernel to start: 3.6 s on the development machine
with one CPU, 12.5 s with `cpu: "0.25"`. `serve --warm python` (several: `--warm python,java`) starts
that context in the background as soon as each sandbox is created; the extension
`kern.interpreter.warm` does it for one sandbox (`""` turns the server's `--warm` off for it). The
languages are the code interpreter's: `python`, `java`, `go`, `typescript`, `javascript`, `bash`. It
cannot make the image start faster: a first run still waits for whatever is left of that start, and
finds the kernel ready only once the start is over. With one CPU and the first run 5 s after the
create, it answered in 8 ms instead of 536 ms on the development machine; on a slower WSL2 machine,
whose image took longer than 5 s to start, the same run waited 5.9 to 11 s, and 17 to 69 ms when it
came 25 s after the create. The cost is a running kernel per language
for a sandbox that may never run code: 59 MB for Python (the sandbox at 164 MB instead of 105 MB,
20 s after the create, three times), so it is off unless asked for.

```python
sandbox = SandboxSync.create(
    "sandbox-registry.cn-zhangjiakou.cr.aliyuncs.com/opensandbox/code-interpreter:v1.1.0",
    entrypoint=["/opt/code-interpreter/code-interpreter.sh"],
    extensions={"kern.interpreter.warm": "python"},
)
```

Each sandbox is a kern box named `osb-<id>`, with the label `opensandbox.id`. `kern sandbox ls`
and the Sandboxes tab of `kern top` list it with kern's own sandboxes, from `OpenSandbox`, and keep
it in the sandbox history once it ends; `kern ps` lists it with every box. Its commands, bash session
runs and code runs are kept for `kern sandbox show`, as the SDKs' calls are: the code, what it
printed and how it ended, in the same place and with the same limits (`kern sandbox keep`, `kern
sandbox clear`).

## The hardening floor

`kern compat opensandbox serve --config ~/.sandbox.toml` reads an OpenSandbox server file for the
settings kern applies: `[server] host, port, api_key`, `[runtime] execd_run_as_init`, and
`[docker] sandbox_env, sandbox_binds, drop_capabilities, no_new_privileges`. Every sandbox gets that
environment, those binds and that capability ceiling.

A sandbox whose environment names an isolation file (`EXECD_ISOLATION_CONFIG`, read on the host
through the bind that carries it) gets the floor the file asks for:

| Isolation file | In the box |
|---|---|
| `[hardening] enabled` | every capability dropped, the bounding set included, but `keep_capabilities` the ceiling allows; no new privileges; execd's own configuration variables removed from every command |
| `[seccomp] deny = [...]` | those syscalls answer `EPERM`, on top of kern's seccomp filter |
| `[landlock] enabled` | writes confined to `/tmp`, `/run` and the writable workspaces (`/workspace`, `/mnt`, `/media`, `/data`, or `allowed_writable`) |

With `execd_run_as_init` (the default) the box itself starts under the floor, so the entrypoint is
covered; without it only commands are, and the capabilities endpoint reports the layers as
`degraded`.

## Measured against OpenSandbox's own tests

OpenSandbox's Python end-to-end tests, run unchanged against `kern compat opensandbox`:

| Suite | Result |
|---|---|
| sandbox (async and sync), sandbox manager, command stream, sessions, environment, lifecycle metrics, diagnostics | all pass |
| isolated sessions | 56 of 56 |
| the SDKs' sandbox pools (sync and async, the Redis-backed scenarios included) | 28 and 27, all pass |
| code interpreter (async and sync) | all but `test_02_java_code_execution`, which fails the same way on OpenSandbox's own server |
| hardening, run phase by phase with their script's server files | phases 1, 3, 3b, 4 and 6 pass |

What does not pass, and why:

- **`isolator` is `"kern"`, not `"bwrap"`.** kern does not use bubblewrap and does not say it does.
- **execd itself.** Some tests read execd's own process: PID 1 named `execd`, commands as its
  children, its environment unreadable, its API reachable from inside the sandbox. In kern the API
  is served outside the box, and PID 1 is kern's init, whose environment is empty.
- **The `docker` command.** One test stops the sandbox with `docker stop` and copies a file out with
  `docker cp`. The behaviour it checks holds under `kern stop`: SIGTERM reaches the entrypoint and
  the sandbox ends with its exit code.
- **Hardening phase 2** expects the bounding set left full when the container lacks `CAP_SETPCAP`:
  kern trims it from outside the box, where that capability is not needed.
- **Hardening phase 5** expects a sandbox without a seccomp filter: every kern box has one.

Not run: the credential vault and egress interception suites, which need OpenSandbox's egress
sidecar (a target reached by IP through its transparent interception, `docker exec` into the
sidecar), and the suites that need Kubernetes.

## Not answered

- The server-side pools and batch sandboxes, which need Kubernetes (the SDKs' own pools work).
- OSSFS volumes: mount the bucket on the host and pass it as a host volume.
- Credential vault entries that rewrite requests (substitutions, methods, paths, token exchange):
  refused by name, not ignored.
- eBPF observation: the capabilities endpoint reports it `disabled`.
