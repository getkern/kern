# Kern Sandbox as a LangChain shell execution policy

LangChain's shell middleware wants a **session**: one long-lived shell an agent writes commands
into, so `cd` and `export` persist the way a terminal does. This plugs into that extension point as a
peer of `DockerExecutionPolicy`.

The other shape, one box per call with file state on the workspace, is `kern_code_tool()` in the
[package README](https://github.com/getkern/kern/blob/main/bindings/python/README.md).

```bash
pip install 'kern-sandbox[langchain-shell]'
```

```python
from langchain.agents.middleware import ShellToolMiddleware
from kern_sandbox.langchain import kern_execution_policy

middleware = ShellToolMiddleware(execution_policy=kern_execution_policy())
```

Requires `langchain>=1.3`.

## Coming from `DockerExecutionPolicy`

A 32-command battery through langchain's own `ShellSession` comes back identical between the two,
with one flag:

```python
kern_execution_policy(match_docker_capabilities=True)
```

The default drops every capability, which breaks two things Docker allows: `chown` to another uid,
and `apt-get update` (apt drops privileges to `_apt`). The flag adds back exactly the fourteen
capabilities a Docker container keeps. The descriptor limit is matched without asking: `nofile` is
1024 soft, 524288 hard, as in a container.

**One difference remains: raw sockets, so `ping` and `traceroute`.** With `network_enabled` the box
shares the host's network namespace, and a capability held in a nested user namespace does not apply
there. That is a kernel rule for rootless containers. DNS, TCP and HTTP are unaffected.

## What it costs

Same image pre-pulled in both runtimes, through langchain's own abstraction, n=16, kern rootless with
no daemon against Docker with its daemon already running:

    phase                      kern      docker
    start up, FIRST session  14.5 ms   159.6 ms      11x
    start up, steady state    4.1 ms   157.4 ms      38x
    round-trip                0.05 ms    0.15 ms      3x
    tear down                 1.1 ms    63.4 ms      59x

The first session is the one a reader running the snippet sees. Once a session is up, the
per-command cost is the same for any practical purpose; the difference is in creating and destroying
sessions. That matters because **the middleware restarts the whole session on every command
timeout**: one restart is 5.4 ms here against 219.6 ms, and nothing counts or caps those restarts in
either runtime.

## Defaults, and three differences from the Docker policy

No network (`--net none`), `--cap-drop ALL`, a 512 MiB memory cap with no swap
(`--memory-swap-max 0`), a 256-process ceiling and a reaping init (`--init`). The policy does not pass
the SDK sandboxes' `--oom-group` or `seccomp-deny=kill`, so it follows a plain `kern box`: an OOM kills
one process and a refused syscall answers `EPERM`.

- **The default image can run the default shell.** The middleware's default is `/bin/bash`; this
  policy's default image is `python:3.12-slim`, which has it. The Docker policy's default,
  `python:3.12-alpine3.19`, does not.
- **Environment variables go through an anonymous `memfd`, not `-e` flags**, so a secret is not in
  the host's process table for the life of the session. It is not secret from another process of the
  same user: `/proc/<kern-pid>/fd/N` stays readable while the session lives.
- **A workspace path containing a colon works.** It is mounted through a colon-free alias.

`mount_workspace` decides whether the workspace is bind-mounted. `auto` (the default) mirrors the
Docker policy and skips the mount for the ephemeral directory the middleware creates when the caller
supplied none; `always` mounts it regardless; `never` runs with no mount and a working directory of
`/`.

```python
kern_execution_policy(mount_workspace="always", image="python:3.12-slim", memory_bytes=1 << 30)
```

## Two vocabularies, both accepted

`command_timeout`, `max_output_bytes`, `startup_timeout` and `termination_timeout` are langchain's
names, kept so this stays a drop-in peer of `DockerExecutionPolicy`. `Sandbox` spells the same ideas
`timeout_s` and `memory_mb`. Both reach the policy, and the unit converts with the name:

```python
kern_execution_policy(timeout_s=17, memory_mb=256)                   # this package's names
kern_execution_policy(command_timeout=17, memory_bytes=268435456)    # langchain's, the same policy
```

`network`/`network_enabled`, `pids`/`pids_limit` and `cap_drop`/`drop_all_capabilities` pair up the
same way. Passing both halves is a `TypeError`, and an unknown name is refused with the accepted
spelling in the message.

## Two things that bite an agent running for hours

Both behave the same through `DockerExecutionPolicy`: they come from the middleware and the bind
mount, not from this policy.

**A command can desynchronise the session.** The middleware writes a marker after every command and
reads until it comes back; a `cat` with no arguments swallows that marker, and from there every
command times out. The middleware recovers by restarting, which loses the session's state. A restart
after a timeout does not re-run `startup_commands`, so a guard put there (`ulimit`, `umask`, a
`readonly` variable) stops applying while the session keeps answering. Reported upstream as
[langchain-ai/langchain#39953](https://github.com/langchain-ai/langchain/issues/39953).

**The model is told the command timed out, not that its state is gone**, so it carries on with paths
that no longer resolve. Say it in the tool description, the one place a model reliably reads:

```python
ShellToolMiddleware(
    execution_policy=kern_execution_policy(),
    tool_description=DEFAULT_TOOL_DESCRIPTION + (
        "\n\nIf a command times out the shell is restarted and all session state is lost: "
        "the working directory, exported variables, and any background processes."
    ),
)
```

Nothing accumulates on this side across restarts: no environment, alias or descriptor is left behind.

**If the host removes the workspace under a live session**, nothing reports it: `ls` returns an empty
listing and writes fail quietly. A workspace that is already missing, or is a file, is refused at
`spawn`.

The workspace has **no disk ceiling**: it is a host directory. Bound it yourself if that matters where
you run.
