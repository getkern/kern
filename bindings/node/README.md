<div align="center">

<img src="https://raw.githubusercontent.com/getkern/kern/main/assets/brand/kern-logo.png" width="220" alt="kern">

# Kern Sandbox

**Run code you don't trust, for your AI agents. Each run gets a container of its own, with no network
and none of your files unless you allow them.**

<sub>**Works with** Claude Code · Cursor · Claude Desktop · LM Studio · pi</sub>

[![npm](https://img.shields.io/npm/v/kern-sandbox?label=npm&color=0b7285)](https://www.npmjs.com/package/kern-sandbox)
[![PyPI](https://img.shields.io/pypi/v/kern-sandbox?label=PyPI&color=0b7285)](https://pypi.org/project/kern-sandbox/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/getkern/kern/blob/main/LICENSE)

<sub>rootless · no daemon · no socket · no cloud · no account</sub>

**[The runtime](https://github.com/getkern/kern)** ·
**[MCP server](https://github.com/getkern/kern/blob/main/docs/SANDBOX.md#mcp-server)** ·
**[Security model](https://github.com/getkern/kern/blob/main/SECURITY.md)** ·
**[Benchmarks](https://github.com/getkern/kern/blob/main/docs/BENCHMARKS.md)**

</div>

An agent's tool-call, a generated snippet, a notebook cell, a CI step: code nobody has read, run in
a container of its own.

`kern-sandbox` is the Node and TypeScript binding for **[kern](https://getkern.dev)**, with no
dependencies: it drives the `kern` binary. Python has the same API on PyPI as
[`kern-sandbox`](https://pypi.org/project/kern-sandbox/).

## Install

```sh
npm install kern-sandbox   # on Linux x64 and arm64, this brings kern with it
```

It runs on **Linux** (x64 and arm64) and on **Windows** inside WSL2. On a **Mac**, `npm install` refuses
it for now: use the [Python package](https://pypi.org/project/kern-sandbox/) there, once
[kern is installed](https://github.com/getkern/kern/blob/main/docs/INSTALL.md#macos).

Needs Node 18+ and, on Linux, unprivileged user namespaces and cgroup v2. `$KERN_BIN`, when set, wins
over the bundled `kern`.

```js
const kern = require("kern-sandbox");

const r = await kern.runCode("print(sum(range(100)))");
console.log(r.stdout, r.fault); // "4950\n" null
```

That ran in a fresh container from an OCI image, with **no network**, memory and PID caps and a
deadline set from outside, and the container was thrown away before the call returned.

TypeScript types ship in the package. `Buffer` is in the public surface, so a TypeScript consumer
needs `@types/node` **and** `{ "compilerOptions": { "types": ["node"] } }` in `tsconfig.json`.

## A session: files persist, processes are ephemeral

Each `runCode`/`run` spawns a fresh container on a shared `/workspace`, so files carry between calls and
in-memory state does not. `withSandbox` opens the session and cleans it up, even on throw:

```js
await kern.withSandbox(
  { setup: "pip install pandas matplotlib", memoryMb: 1536 },
  async (sbx) => {
    await sbx.writeFile("data.csv", "a,b\n1,2\n3,4\n");
    const r = await sbx.runCode(
      "import pandas as pd, matplotlib.pyplot as plt\n" +
        "df = pd.read_csv('data.csv'); print(df.describe())\n" +
        "df.plot(); plt.savefig('out.png')",
    );
    console.log(r.stdout);
    const chart = await sbx.readFile("out.png"); // a Uint8Array of the PNG
  },
);
```

`setup` runs once, in a separate container, and is the only moment the network is on. It shares your
`memoryMb` cap, so a large install needs more than the 512 MiB default.

`kernel()` returns a `Kernel`: one warm interpreter where variables carry between cells, like a
notebook. A cell that is killed takes the interpreter with it, and the next call throws
`kernel is dead`; the workspace files are still there.

## Run JavaScript or a shell in the container

```js
const r = await kern.runCode("console.log([1,2,3].map(x => x * x))", {
  image: "node:20-slim",
  language: "node",
});
```

`language` is `"python"` (default), `"bash"`, `"sh"` or `"node"`. `bash` runs bash and `sh` runs the
POSIX shell; alpine has no bash. A language an image you named lacks returns an `exec_failed` fault
naming it, never a different interpreter; `"node"` on the default image is refused before a container
starts.

## The result

`runCode`/`run` resolve to an `ExecutionResult`:

| field | meaning |
|---|---|
| `stdout`, `stderr` | captured output, each capped at `maxOutputBytes` |
| `codeStderr` | `stderr` without kern's own `note:`/`warning:` lines: what the code wrote. Feed this to a model |
| `runtimeNotes` | the lines kern wrote about itself. `stderr` still holds both, in order |
| `exitCode` | the process exit code |
| `durationMs` | wall-clock duration of the call |
| `success` | `true` iff `exitCode === 0` **and** no sandbox fault |
| `fault` | `{ type, message }` when the sandbox acted, else `null` |
| `files` | files created or modified in the workspace this call |
| `results` | mime-typed values: last expression, `display()`, matplotlib figures |
| `truncated` | output hit the cap and the overflow was discarded |

A non-zero exit from your code is **not** a fault. `fault` is read from a pipe kern writes, not from
stdout, so code that prints a verdict can't fake it.

| `fault.type` | when |
|---|---|
| `timeout` | the call exceeded `timeoutS`; the binding killed the container |
| `oom` | the kernel's OOM killer took the container against its own memory cap |
| `escape_blocked` | the seccomp filter blocked a syscall |
| `killed` | SIGKILL with no OOM reported: `kern stop`, a signal, the host out of memory, or a cap that did not bind here (the message says which) |
| `exec_failed` | the container started and the command did not exist inside it |
| `startup_failed` | the container never ran; kern's reason is in `stderr`: kern refused (an image it cannot pull, a mount it will not make), or `timeoutS` fired during a cold first image read |
| `workspace_full` | the workspace passed `workspaceMaxBytes` |

```js
const r = await kern.runCode("while True: pass", { timeoutS: 5 });
r.success;    // false
r.fault.type; // "timeout"
```

These values and exit codes are stable: one changes only to correct an outcome reported wrong, and
that release's [CHANGELOG](https://github.com/getkern/kern/blob/main/CHANGELOG.md) entry says so
first.

**What resolves, and what rejects.** A run resolves to a result whenever there is something to report
about it, `fault` included. Three things reject instead, each a `SandboxError`, because no code ran:

- a mount refused before any container starts, by this package or by kern (`MountRefused`);
- a container that kern began and that failed to start (kern's exit 125);
- an option the sandbox cannot take (`persist: true` without `name` and `workspace`, a bad `tmpfs`
  size, `language: "node"` on the default image, which has no node).

kern refusing an image or a GPU before any container exists resolves with `fault.type` `startup_failed`,
with kern's reason in `stderr`. So does `requireLimits: true` on a host where the caps cannot bind:
check `fault`, not only exceptions.

## Safe by default

A bare `Sandbox()` runs `python:3.12-slim` with a 30 second deadline, no network, no host mounts,
seccomp on and capabilities dropped. The timeout is **mandatory**. Every relaxation is a named option.

- **Caps**: `memoryMb` (512, no swap), `pids` (256), optional `cpus`, enforced by cgroup v2 where
  your host delegates a cgroup.
- **Output bounded**: `maxOutputBytes` (64 MiB per stream), so a flooding container cannot exhaust host RAM.
- **Env off argv**: `env` is written to a private `0600` file, never `--env K=V`, so a credential
  does not show in `ps`.
- **Mounts over sensitive sources are refused, with no opt-out**: the host's own directories and
  `$HOME`, credential directories (`.ssh`, `.aws`, `.kube`, `.gnupg` and the rest), kern's own state,
  and any parent of them. Mount a copy. The full list is in
  [SANDBOX-NOTES.md](https://github.com/getkern/kern/blob/main/bindings/python/SANDBOX-NOTES.md#mounts-that-are-refused).
- **Workspace I/O contained**: `writeFile`/`readFile` reject `..`, open the final component
  `O_NOFOLLOW`, and refuse anything that is not a regular file.
- **Each call's code and output are kept** for `kern sandbox show` and `kern sandbox history`, until
  reboot by default; `{ transcripts: false }` keeps none.
- **`network: true` includes the host's loopback**, where unauthenticated services live.
  `egressAllow` is the middle setting.
- **No network means no interface, not no channel**: a mounted Unix socket of a process with network
  reaches through. Mount only what the code may use.

These are the sandbox's own defaults, stricter than a plain `kern run`: no network, no swap, a refused
syscall ends the run, and running out of memory ends the whole container.

### Options

```ts
new Sandbox({
  image,             // default "python:3.12-slim"
  setup,             // one-time, network on, e.g. "pip install pandas"
  workspace,         // host dir to persist; omit for a temp dir deleted on close()
  workspaceMaxBytes, // default null; the call that crosses it stops with `workspace_full`
  persist,           // default false; true = one resident container per name, each call `kern exec`s
                     // into it. Needs name + workspace; destroy() stops it
  name,              // the identity two processes share a persist container by
  persistTtlS,       // default 3600: the resident container ends by itself after this
  memoryMb,          // default 512
  cpus,              // default null (uncapped)
  pids,              // default 256
  timeoutS,          // default 30, mandatory per-call deadline
  network,           // default false (relaxes isolation)
  egressAllow,       // hosts the run phase may reach through kern's proxy, nothing else
  egressDeny,        // destinations refused even when egressAllow covers them (deny wins)
  egressSecrets,     // credentials kern adds to outgoing requests; never in the container
  user,              // default null: the image's own USER. A non-root one needs `setfacl`
                     // and a range in /etc/subuid
  capDrop,           // default ["ALL"]; [] keeps the capabilities held over the container's own userns
  labels,            // { key: "value" } on every container; Sandbox.list(labels) finds them
  transcripts,       // default true: code and output kept for `kern sandbox show`
  ports,             // container ports published on this host's loopback (persist and kernel() containers);
                     // getHost(port) answers where
  startCmd,          // persist only: a background command the resident container runs when created
  readyCmd,          // persist only: run until it exits 0 before any call
  readyTimeoutS,     // default 60: the bound on readyCmd
  mounts,            // { hostSrc: boxTarget } or { src: [target, "ro"] }
  tmpfs,             // omitted -> 64 MiB at /tmp; {} -> none; { "/tmp": "512m" } to resize
  profiles,          // kern.toml resource profiles, e.g. ["vcpu:heavy"]
  env,               // { KEY: "value" }
  maxOutputBytes,    // default 64 MiB per stream
  enforceLimits,     // default true; false is best-effort
  requireLimits,     // default false; true refuses to start unless the caps are enforced
  securityProfile,   // "untrusted" = seccomp allowlist + cap-drop ALL + read-only root
  apparmor,          // a pre-loaded AppArmor profile; the container fails closed if it is not loaded
  gpus,              // "all", "2" (how many), "device=0,1" or "device=GPU-<uuid>"
  depsReadonly,      // default true: runCode cannot modify what setup installed
  pycCache,          // default true: the image's stdlib precompiled once, mounted read-only
  trackFiles,        // default true: diff the workspace each call for result.files
  prewarm,           // default 0: containers started in advance, see below
  onStdout,          // (chunk: Buffer) => void, live output; a slow callback drops chunks
  onStderr,          // (chunk: Buffer) => void
});
```

`runCode`/`run` also take `timeoutS`, `onStdout` and `onStderr` per call.

A granted GPU talks to the host's driver, so it is **not** a boundary against the code in the container; a
card you did not ask for is not there at all.

The sharp edges are in [SANDBOX-NOTES.md](https://github.com/getkern/kern/blob/main/bindings/node/SANDBOX-NOTES.md).

## Egress: one host, not the whole network

```js
await kern.withSandbox({ egressAllow: ["pypi.org"] }, async (sbx) => {
  const r = await sbx.runCode(
    "import urllib.request as u; print(u.urlopen('https://pypi.org').status)",
  );
  console.log(r.stdout); // 200
});
```

The container keeps its own network namespace and reaches out only through kern's proxy, which allows the
named domains and nothing else. It is route-level: a raw socket to an IP gets `ENETUNREACH`, DNS does
not resolve, and a domain outside the list gets `403`. A client that cannot speak to an HTTP proxy
(Postgres, MySQL, Redis) has no path out, so a database still needs `network: true`. Mutually
exclusive with `network: true`. The `setup` container keeps full network.

A key the code needs and must not hold goes in `egressSecrets`
([SANDBOX.md](https://github.com/getkern/kern/blob/main/docs/SANDBOX.md#network-rules)).

## Speed: the image and the prewarm pool

Most of a call's cost is the interpreter starting inside the container. `pycCache` (on by default)
precompiles the image's standard library once; a
[precompiled image](https://github.com/getkern/kern/tree/main/examples/09-precompiled-image) does it at
build time.

`prewarm: N` keeps N containers started in advance, each with a booted interpreter, and refills in the
background. It speeds up `runCode`, not `run()`, which starts a fresh container either way. It covers a
burst, not a rate: past N the cost returns to the default. Each prewarmed container still serves one call
and is thrown away, and the pool key includes the image and the caps.

```js
await kern.withSandbox({ prewarm: 4 }, async (sbx) => {
  const r = await sbx.runCode("print(1)"); // served from the pool
});
```

Method and numbers: [BENCHMARKS.md](https://github.com/getkern/kern/blob/main/docs/BENCHMARKS.md).

## Charts, rich results, live output, and checkpoints

`runCode` captures mime-typed values into `result.results` the way a notebook cell does: the last
bare expression, every `display(obj)`, and every matplotlib figure open when the code ends. In a
`kernel()` a figure is closed once its cell returned it, as in Jupyter. Accessors: `.png`, `.jpeg`,
`.html`, `.svg`, `.markdown`, `.json`, `.text`.

`snapshot(dest)` and `restore(src)` write and read a `.tar.gz` of the **workspace**, not of memory or
`/tmp`. In this binding they are opt-in with `KERN_SANDBOX_SNAPSHOT=1` and not available on macOS.

## A browser for the agent

`browser()` starts Chromium in a kern container, with its own sandbox on, and returns its DevTools
URL on this host's loopback; `desktop: true` adds a visible one behind a password
([SANDBOX.md](https://github.com/getkern/kern/blob/main/docs/SANDBOX.md#kern-browser)).

```js
const b = await kern.browser({ url: "https://example.com" });
console.log(b.cdpUrl); // puppeteer.connect({ browserURL: b.cdpUrl })
await b.close();
```

## Works with

The MCP server, `kern-mcp`, ships in the Python package
([SANDBOX.md](https://github.com/getkern/kern/blob/main/docs/SANDBOX.md#mcp-server)).
[`kern-pi`](https://github.com/getkern/kern/tree/main/bindings/pi), built on this binding, runs
[pi](https://github.com/earendil-works/pi)'s coding tools in a container.

## Current limitations

- **Not a boundary against deliberately hostile code.** The default seccomp filter is a
  deny-by-default allowlist (Docker's default list, minus the calls kern treats as escape routes), for your own or
  semi-trusted code. For hostile or someone else's code, use a microVM or gVisor:
  [SECURITY.md](https://github.com/getkern/kern/blob/main/SECURITY.md).
- **Caps bind only where your host delegates a cgroup.** `kern doctor` says whether yours does;
  `requireLimits: true` refuses to start rather than run uncapped.
- **The container reads the host's numbers** for what nothing charges it for: `nproc` reports the host's
  cores under a `cpus` cap, and `df` on the workspace reports the host's disk.
- **The workspace is bounded only if you ask**: `workspaceMaxBytes`.
- **The binary ships with the package only on Linux x64 and arm64.** With `$KERN_BIN` set, keep that `kern` current:
  an older one runs but reports fewer faults. If a verdict looks wrong, check `kern --version` first.

## License

[Apache-2.0](https://github.com/getkern/kern/blob/main/LICENSE).
