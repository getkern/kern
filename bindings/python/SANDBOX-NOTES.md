# Kern Sandbox: the operational notes

The long tail, kept out of the package README. None of it is needed for a first call; read it when a
box does something you did not expect.

## Writable paths, scratch and `HOME`

The box root is read-only. Three paths are writable: **`/workspace`** (a host directory, persists),
**`/tmp`** (a 64 MiB tmpfs the binding mounts for you) and **`/dev/shm`**.

`/tmp` is charged to the box's memory cgroup, so filling it never fills the host disk.
Resize with `tmpfs={"/tmp": "512m"}`, remove with `tmpfs={}`, or bind your own directory there.

**Scratch does not survive a call, except in a `kernel()`.** Each `run_code` is a fresh box, so `/tmp`
is fresh too. A `kernel()` is one long-lived box, so its `/tmp` accumulates until it fills
(`OSError: [Errno 28]`). Put anything a later call needs
in the workspace. The `setup=` box gets no default `/tmp` cap, because an install needs room.

**Toolchains cache under `$HOME`, and `$HOME` is inside the read-only root.** No error says so. Go
reports `failed to initialize build cache at /root/.cache`. npm reports a failed `mkdir /root/.npm` as
`Invalid response body while trying to fetch https://registry.npmjs.org/express`, which reads as a
network fault and is not one. Give it both a `HOME` and scratch:

```python
Sandbox(
    image="golang:1.23-alpine",
    env={"HOME": "/workspace"},   # npm's ~/.npm, Go's ~/.cache, Rust's CARGO_HOME, .NET's NuGet
    tmpfs={"/tmp": "512m"},       # scratch; 64 MiB fits a small install, a real one needs more
)
```

Point `HOME` at the workspace, not at `/tmp`: a real `npm install` cache outgrows the 64 MiB default.
For a capped cache thrown away with the box, use `tmpfs={"/home": "512m"}` instead.

**Name the real mountpoint.** `/var/run` is a symlink to `/run` on Alpine, and a tmpfs at the alias
leaves the path the program opens untouched.

**The tmpfs rules.** The unit is required and a target may not contain a `:`: kern's CLI reads a bare
`"64"` as 64 bytes, `"0"` as unlimited and `"/scratch:9g"` as a size, so all three are refused here.
A size larger than `memory_mb` is refused, and so is a `tmpfs` that would cover a `mounts` bind.

**`/dev/shm` cannot be resized and can be replaced.** It has no size of its own (the kernel default,
half of host RAM) and shares the memory cap: 200 MiB written there under `memory_mb=128` OOM-kills the
box, while the same write to `/tmp` returns `ENOSPC` and the box lives. `tmpfs={"/dev/shm": ...}` is
refused. `mounts={host_dir: "/dev/shm"}` is accepted, but a plain directory there is unbounded on disk
and outlives the box. Python's `multiprocessing` uses `/dev/shm` by default.

**`setup=` installs Python packages into the workspace, not system packages into the image.** The
root is read-only, so `apk add git` fails with `Read-only file system`. If the job needs `git`,
`make` or a compiler, choose an `image=` that has them.

**Nothing in `/tmp` survives a `snapshot`.** A snapshot holds the workspace only.

## The numbers a box reads describe the HOST

**`nproc` and `df` do not know about your caps.** Under `cpus=0.5`, `nproc` reports every host core,
so `make -j$(nproc)` starts one job per host core against half a core and a `pids` ceiling. Go's
`GOMAXPROCS`, some JVMs and `ray`-style CPU detection behave the same way.

**The workspace is bounded only if you ask.** It is a host directory charged to your disk, and
`shutil.disk_usage("/workspace")` in the box reports the host's free space, so a job that checks
before writing is told yes. `workspace_max_bytes` stops the call that crosses it with a
`workspace_full` fault. The default workspace is a temp directory removed on close; a `workspace=` you
pass is not.

**SQLite spills `CREATE INDEX` into `/tmp`.** A large index fails with `database or disk is full`
while `df /workspace` shows plenty free, and `/tmp` is empty again by the time you look. Point
`TMPDIR` at the workspace, or raise the scratch.

## Faults: what is one, and what is not

**The taxonomy is kern's, not Python's.** `fault` comes from a descriptor kern writes at teardown, so
a compiled program gets the same verdicts as a cell: a Node process or a Go program past its cap is
`oom`, a sleeper past the deadline is `timeout`. `./hog || echo handled` still comes back `oom`,
because the kill takes the whole box. A toolchain that cannot start (no `HOME`) is an ordinary
`exit_code 1, fault=None`, so give it `HOME` before reading anything into a clean exit 1.

**An enforced `pids` cap produces no fault, deliberately.** A refused `fork` returns `EAGAIN`, which a
program may catch and exit 0 on, so a contained fork bomb reads as a successful run. The cap is still
enforced.

**A fault ends a `kernel()`, and only the workspace comes back.** A killed cell takes the interpreter
with it. The SDK raises on the next call (`kernel is dead: a prior cell ended it (oom)`); the MCP
server cannot raise at a model, so it opens a fresh kernel and says so in the reply. Either way, when
`fault` is not `None` the names are gone and the files are not.

**Two cases raise instead of returning a `startup_failed` result.** Every other refusal is a value: a
typo'd image tag returns `fault.type` `startup_failed` with kern's `manifest unknown` in `stderr`. The
exceptions are kern's exit **125**, its box-not-started code (a refused mount, an unmappable `user`, a
seccomp or cgroup setup error), and any failure to start a `kernel()`, where the box is the session.

**`setup=` runs under the same `memory_mb` as your cells.** A setup killed by the cap raises
`SandboxError: setup failed (exit 137)` from `__enter__`; raise `memory_mb` for large installs.

**The cap belongs to the session, not to a call.** `Sandbox.run_code` takes `timeout_s` but not
`memory_mb`; the module-level `kern.run_code` takes both. After an `oom`, open a new `Sandbox` with
more memory on the same `workspace=`: `.deps` is already there, so it starts without reinstalling.

## Output

**`max_output_bytes` limits what you receive, not what the job costs.** Past the cap the output is
discarded and the process keeps running, so `exit_code` can be 0 with `truncated=True`. The cap is per
stream, so a failure on stderr survives a flood on stdout.

**`stderr` is shared by kern and your code.** `code_stderr` is the same text without kern's own lines,
and `runtime_notes` holds exactly what was taken out. Feed `code_stderr` to a model; the LangChain
tool and the MCP server do.

**`track_files` reports the workspace only.** A call writing `/workspace/a` and `/tmp/b` reports
`['a']`.

**matplotlib works and complains.** With `$HOME` read-only it falls back to a temporary
`MPLCONFIGDIR`, so the figure is produced and stderr carries `mkdir -p failed for path
/root/.config/matplotlib`. Pass `env={"MPLCONFIGDIR": "/tmp"}`, as the MCP server does.

## Network

**`network=True` puts the box in the host's network namespace, so the host's own `127.0.0.1` is in
reach.** The services on a developer machine's loopback are often unguarded. Network is a
session-level choice with no per-call override.

**`egress_allow` is route-level.** In the box a raw socket to an IP returns `ENETUNREACH`, DNS does not
resolve, and a domain outside the list gets `403 Forbidden` from the proxy, localhost included. A
client that cannot speak to an HTTP proxy (Postgres, MySQL, Redis) has no path out.

## Mounts that are refused

The README names the groups. This is the list.

- Absolute sources: `/`, `/boot`, `/dev`, `/dev/shm`, `/dev/mqueue`, `/etc`, `/proc`, `/root`,
  `/sys`, `/run/docker.sock`, `/var/run/docker.sock`.
- Host credential paths and everything below them: `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`,
  `/etc/sudoers.d`, `/etc/ssh`, `/etc/ssl/private`, `/etc/wireguard` and a few more. The rest of
  `/etc` (`resolv.conf`, `hosts`, `localtime`) stays mountable.
- Credential directories, refused as a component anywhere in the path: `.ssh`, `.aws`, `.gnupg`,
  `.kube`, `.docker`, `.azure`, `.oci`, `.terraform.d`, `.password-store`, `.netrc`,
  `.git-credentials`, `.pypirc`, `.npmrc`, `.databrickscfg`, `.boto`, `.s3cfg`, `.rclone.conf`.
- Shell and client histories, refused the same way: `.bash_history`, `.zsh_history`, `.histfile`,
  `.python_history`, `.psql_history`, `.mysql_history`, `.sqlite_history`, `.node_repl_history`,
  `.rediscli_history`.
- Under `.config`, refused as a pair because the child name alone is too generic: `gcloud`, `gh`,
  `doctl`, `rclone`.
- kern's own state: `$XDG_RUNTIME_DIR/kern`, the image cache, the config dir and the data dir that
  holds every named volume.
- Any parent of the above, and a directory with a credential directory or a shell history in its
  first two levels, so `$HOME` and `/home` are refused.

**Not refused: `.cargo`, `.m2`, `.gem`.** Each holds one credential file next to a package cache
people mount on purpose (`~/.cargo/registry` for an offline build). Mounting `~/.cargo` still exposes
`credentials.toml`.

## Images

**The image decides more than the runtime does.** The stock `python:3.12-slim` ships its standard
library as source, so every import compiles. `pyc_cache` (on by default) precompiles it once per image
and mounts it read-only. To do it at build time instead:

```dockerfile
FROM python:3.12-slim
RUN python3 -m compileall -q -j 0 /usr/local/lib/python3.12
```

**The first image read is not small.** On a Raspberry Pi 5 an arm64 image read for the first time took
38 s, against 0.1 s warm. That is the usual cause of a `startup_failed` whose `stderr` shows kern still
building the box. Run it again; if the second call is fast, it was the cold read.

**Pin the image by digest when a run has to be reproducible.** `image="alpine@sha256:..."` works and is
cached by digest; a wrong digest is refused at the registry. kern does not record the digest a tag
resolved to, so a record has to carry the digest in the reference you ran.

**Server images need writable paths and capabilities.** On `nginx:alpine`:

```python
Sandbox(image="nginx:alpine",
        tmpfs={"/run": "1m", "/var/cache/nginx": "16m", "/var/log/nginx": "4m"},
        cap_drop=())   # CAP_CHOWN is in the default drop, and nginx chowns its cache
```

`cap_drop=()` widens the default posture: it keeps the capabilities held over the box's own user
namespace. Under `security_profile="untrusted"` it has no effect, because the bundle wins, so a server
image like this one and that bundle do not mix. `user=` runs every box as a non-root account of the
image; it needs a filesystem with ACLs and a range in `/etc/subuid`.

## Prewarm and `kernel()`

**The prewarm pool speeds up `run_code` and leaves `run()` alone.** A prewarmed box holds a booted
interpreter, so the pool removes the interpreter's cost, not the box's. `run(["true"])` starts a fresh
box either way.

**The pool covers a burst, not a rate.** With `prewarm=8`, eight calls in a tight loop are served
from the pool and the next eight pay the normal cost while it refills; at an agent's pace it keeps up.
The pool key includes the image and the caps, and each prewarmed box still serves one call.

**`deps_readonly`** (default on) mounts `.deps` read-only, so a cell cannot rewrite a dependency or
its `.pyc` and change what the next cell imports.
