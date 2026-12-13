# Run pi's coding tools in a kern box

An extension for [pi](https://github.com/earendil-works/pi) that routes its built-in `bash`, `read`,
`write`, `edit`, `ls`, `grep` and `find` tools into a kern box. Your working directory is mounted at
`/workspace`, so edits write through to the host and everything else a command touches is discarded
with the box.

pi's default posture is no sandbox: it runs with the permissions of the user who launched it.

```sh
npm install kern-pi                 # the extension, and the SDK it drives
cd /path/to/your/project
pi -e ./node_modules/kern-pi
```

From a clone instead, which is what you want if you are changing it:

```sh
cd bindings/pi && npm install
cd /path/to/your/project
pi -e /path/to/kern/bindings/pi
```

Needs Linux, the `kern` binary (the `kern-sandbox` package brings it on x64 and arm64; elsewhere on
`PATH`, or `KERN_BIN` pointing at it, which always wins), and **Node 22 or newer** on the host: pi's
own package manager imports `globSync` from `node:fs`, and on Node 20 the extension dies at import
with an error naming a file inside `pi-coding-agent`.

## What is confined, and by what

The two halves are not confined by the same thing.

| Tool | Runs where | Confined by |
|---|---|---|
| `bash` and `!` | **inside the box** | namespaces, seccomp allowlist, memory/pids/CPU cgroup caps |
| `ls`; the path checks of `read`, `write`, `grep` and `find` (`access`, `stat`, exists); placing a write (`mkdir`, `mv`) | **inside the box** | the box's mount namespace: no view of the host outside `/workspace`. A symlink under the workspace resolves inside the box |
| `read`, the file contents `grep` searches, the file list `find` matches, and the staging half of `write` | host filesystem | a path check, plus the SDK's `O_NOFOLLOW` and a post-open `readlink("/proc/self/fd")` |

A command the agent runs cannot see your `$HOME`, cannot reach the network unless you name a host,
and cannot outlive its cap. That boundary is the kernel's.

The file tools are ordinary host I/O. What keeps them inside your project is
`refuseOutsideWorkspace()`, which resolves `..` before testing the prefix and **refuses** anything
outside `/workspace` rather than clamping it. Reads and writes then go through the SDK, which opens
the final component `O_NOFOLLOW` and walks directory components itself, so a symlink planted in the
workspace cannot redirect them. That is a path check and a syscall flag, not a namespace: a prompt
injection aimed at `~/.ssh/id_rsa` is stopped by the kernel on the command path and by that function
on the file path.

kern's boundary is the shared Linux kernel, so a kernel privilege-escalation bug is an escape. If the
code your agent runs is hostile, use a microVM.

## Configuration

All optional, all environment variables, so `pi -e` needs no config file.

| Variable | Default | What it does |
|---|---|---|
| `KERN_PI_IMAGE` | `python:3.12-slim` | the OCI image commands run in |
| `KERN_PI_EGRESS` | (none) | comma-separated hosts the box may reach, e.g. `registry.npmjs.org,pypi.org` |
| `KERN_PI_MEMORY_MB` | `2048` | hard RAM cap per command |
| `KERN_PI_PIDS` | `512` | task ceiling per command |
| `KERN_PI_TIMEOUT` | `120` | seconds per command, unless pi passes its own |
| `KERN_PI_MAX_OUTPUT` | `1048576` | cap on captured stdout and stderr, each, per command; lower than the SDK's 64 MiB because every chunk goes to pi's renderer |
| `KERN_PI_TMPFS_MB` | `256` | scratch at `/tmp`, charged to the box's memory cap, thrown away with the box |
| `KERN_PI_HOME` | `/workspace` | where `$HOME` points, so a toolchain's cache has somewhere to go. `/tmp/home` keeps the cache out of your project and loses it with the box |

**The image must carry your project's toolchain.** The default has Python and no `node`, so on a
TypeScript project the agent's first `npm` fails. Point `KERN_PI_IMAGE` at an image that matches
what you build with.

**Nothing installs without egress.** The box has no network by default, so `npm install` and `pip
install` fail until you name the registry:

```sh
KERN_PI_IMAGE=node:22 KERN_PI_EGRESS=registry.npmjs.org pi -e /path/to/kern/bindings/pi
```

`KERN_PI_EGRESS` is a host allowlist, not a boolean: an agent that needs one registry does not need
your whole network.

## Every command is a fresh box

The workspace is the only path that survives a command. Three things follow:

- **A package cache re-downloads per command** unless it lives in the workspace, which is why
  `KERN_PI_HOME` defaults to `/workspace`.
- **A lockfile, daemon socket or resume file in `TMPDIR` is gone on the next command**, while whatever
  in the workspace referenced it is still there.
- **`KERN_PI_MEMORY_MB` bounds the cgroup, not usable memory.** `/dev/shm` and the `/tmp` scratch are
  memory, charged to the same cap; `/dev/shm` has no size of its own and `multiprocessing` uses it.

**The shell is detected, not assumed.** The extension asks the box once which shell it has: bash on
`python:3.12-slim`, `sh` on an image without bash. The status line says which.

**`$HOME` and `/tmp` are set for you** because a toolchain needs both writable, and the error without
them misleads: npm reports a failed `mkdir /root/.npm` as

```
npm error enoent Invalid response body while trying to fetch https://registry.npmjs.org/express
```

which sends you to check `KERN_PI_EGRESS`. Go reports `failed to initialize build cache at
/root/.cache`, which says nothing about `HOME`.

## Running it non-interactively

```sh
pi --mode json -p "your prompt"        # events on stdout, one JSON object per line
```

Use `--mode json`, not the default `--mode text`: only `json` prints something (a
`{"type":"session"}` line) before the answer, while a `--mode text -p` run that stalls prints nothing
at all. That is pi's behaviour. In a script, read pi's own exit code, not the exit code of the last
command in a pipe.

## Tests

```sh
node --experimental-strip-types test.ts        # the seven operations, against a real box
node --experimental-strip-types test-edge.ts   # the adversarial edges of the containment
npx tsc --noEmit                               # against pi's and kern's real types
```

No test runner: `node` runs the files, and both exit non-zero on a failure. `harness.ts` holds the
shared assertions. `test-edge.ts` lets the agent choose every string and plant symlinks in its own
workspace, and checks the path check holds. Both need `kern` and a cached image.

## Status: 1.0

1.0 freezes seven tools and eight environment variables. What it claims about the boundary:

- The `path` argument of every file verb goes through one gate **before anything is spawned**. An
  absolute path outside the workspace, or a `..` above it, is refused rather than clamped.
- `bash` and `ls` run **in the box**, and so do the path checks of every file verb, so a symlink
  under the workspace resolves inside the box rather than being refused. The bytes `read` returns and
  `grep` searches are read on the host, as the table above says.
- The workspace is a **bind mount**: the host's bytes, by design.
- **No network** unless `KERN_PI_EGRESS` names a host.
- Resource limits are enforced **where the host delegates cgroups**. Where `kern doctor` reports
  uncapped, they do not bind.

It does not claim that a model will choose these tools well, that every verb has the same symlink
policy, or that caps bind on every Linux.

## Compatibility

What is covered, for anyone coming from pi's
[gondolin example](https://github.com/earendil-works/pi/tree/main/packages/coding-agent/examples/extensions/gondolin),
which runs the tools in a microVM:

| | this | gondolin |
|---|---|---|
| `bash` tool, `!command` | in the box | in the VM |
| `read` `write` `edit` `ls` `grep` `find` | host I/O, workspace-confined | in the VM |
| `powershell` tool | **not routed**: stays on the host | not routed |
| Image reads (`detectImageMimeType`) | **not implemented** | implemented |
| Cancelling a running command | the call returns at once; the box dies on its own deadline | the guest process is aborted |
| `PI_*` session environment | exported into the script | passed as env |
| Session shutdown | box closed | VM closed |
| macOS / Windows host | no (Linux only) | yes |

**`powershell` is not routed** because kern runs Linux images and the default one has no `pwsh`. On a
Windows host pi's powershell tool stays outside the box.

**Cancellation is weaker.** The SDK has no abort, so Ctrl-C returns to pi at once and the box runs on
until its `timeoutS`.
