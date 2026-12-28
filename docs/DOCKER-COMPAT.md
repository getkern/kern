# Docker compatibility

kern speaks Docker's **formats**, so existing images and stacks work. The `docker` command line and
the part of the Docker Engine API that test tools use are translated into kern's own commands; there
is no Docker daemon. This page says what is supported, what is not, and where the differences bite.

[RUNTIME-PARITY.md](RUNTIME-PARITY.md) lists the differences one by one, measured against
**Docker 29.6.2** and **podman 4.9.3** rootless; the tables below name the Docker they used.

## The `docker` command line: `kern-docker`

Scripts that call the `docker` CLI (`docker exec -i db psql < seed.sql`, `docker compose up -d
--build`) run against kern's boxes through `kern-docker`, a link to kern that translates the command
into kern's own. No daemon and no socket.

| How | What changes |
|---|---|
| `ln -s "$(command -v kern)" ~/.local/bin/kern-docker` | `kern-docker <docker command>` works; nothing else |
| `kern compat docker -- npm run dev` | inside that command and every process it starts, `docker` and `docker-compose` are kern, and programs that speak the Docker API are pointed at kern's socket (`DOCKER_HOST` set, `DOCKER_CONTEXT` removed, `DOCKER_BUILDKIT=0` and `TESTCONTAINERS_RYUK_DISABLED=true` unless already set) |
| `kern compat docker link <dir>` | a recorded `docker` link in `<dir>`; `kern compat docker status` and `kern doctor` show it and which `docker` comes first in PATH; `unlink <dir>` removes it |
| `kern compat docker -- npm run dev` in Windows | the same for a Windows command, through kern's `docker.exe` and `docker-compose.exe`, with `C:\` paths translated |

A `docker` link to kern made any other way is refused. On Windows there is no `link`, because Docker
Desktop's `docker.exe` comes first in PATH. kern never replaces a file that is not its own, and never
hands a command to a Docker engine.

**Translated, flag by flag.** A flag passes only when kern's flag of that name means the same:
`run`, `create`, `exec`, `ps`, `logs`, `inspect`, `rm`, `stop`, `restart`, `start`, `kill`,
`images`, `rmi`, `pull`, `push`, `tag`, `save`, `load`, `history`, `cp`, `stats`, `top`, `attach`,
`wait`, `rename`, `port`, `login`, `logout`, `info`, `build`, `volume ls|rm|create|inspect`,
`network ls|inspect|create|rm`, `container <verb>`, `image <verb>`, and `compose` whole. Any other
flag or verb stops with exit 125, naming it: `kern-docker: docker run --log-opt: kern has no flag
with the same meaning, so the command is not run`.

**What differs.**

- `docker version` prints kern's version, so a script that checks for a Docker version number stops.
- `docker run` with no `--network`, or `--network bridge`, gets a NAT of the box's own (`eth0` on
  `10.0.2.15`, the host's resolvers), as under Docker. `--network none` is loopback only; `--network
  <project>_default` joins a running stack; `--network host` shares this machine's.
- `docker run -d` and `docker create` print the box's name where Docker prints an id (`kd-` and 8 hex
  digits when no `--name` is given), so `id=$(docker run -d ...)` still feeds `docker logs "$id"`.
- `DOCKER_HOST`, `DOCKER_CONTEXT`, `-H` or `--context` naming another engine is refused.
- A script that calls `docker` by full path (`/usr/bin/docker`) is not reached by `kern compat docker`.

## The Docker socket: `kern compat docker enable`

Programs that speak the Docker Engine API (Testcontainers, docker-py, Dev Containers, the `docker`
CLI pointed at a socket) drive kern's boxes through a socket of this user, mode `0600`, at
`$XDG_RUNTIME_DIR/kern/compat-docker.sock`. Every request becomes a `kern` command run as this user,
so every rule kern applies to a box applies here. There is no `/var/run/docker.sock`.

| How | What happens |
|---|---|
| `kern compat docker enable` | a `systemd --user` socket unit: the server starts at the first connection (24 ms for the first answer, 9 ms after) and exits after a minute without a client; its boxes keep running |
| `kern compat docker disable` | the unit and the socket removed; boxes keep running |
| `kern compat docker serve` | the same server in the foreground, where there is no systemd user manager (WSL without systemd, CI) |
| `kern compat docker status [--json]` | whether the socket is enabled, listening and served; `--json` adds the links, PATH order, whether Docker runs here, the context and the profile lines |
| `kern compat docker enable --with-cli` | also installs Docker's own `docker` CLI (29.10.1, checksum fixed in kern) at `~/.local/bin/docker` when no other `docker` is in PATH; `disable` removes it |

```sh
kern compat docker enable
export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/kern/compat-docker.sock TESTCONTAINERS_RYUK_DISABLED=true
```

**Beside Docker**, `enable` changes nothing of Docker's:

- With a Docker engine running, `DOCKER_HOST` is left alone and `enable` makes a `docker context`
  named `kern`, not current: `docker context use kern` points the docker CLI and VS Code at kern,
  `docker context use default` points them back.
- With no Docker engine, `enable` adds `DOCKER_HOST` and `TESTCONTAINERS_RYUK_DISABLED=true` to
  `~/.profile`, each line ending in `# kern compat`; `disable` removes them.
- `kern image load --from-docker <image>...` copies an image Docker has into kern's cache.
- A port Docker already publishes is refused at the box's start, naming the container that holds it.

**On a Mac**, `enable` serves the API in kern's VM and forwards it to `~/.kern/docker.sock`. With
Docker Desktop running it makes the `kern` context; without it, `DOCKER_HOST` goes in `~/.zprofile`.
`--with-cli` installs Docker's CLI for macOS in `~/.kern/docker-cli`. `disable` undoes all of it.

**Ryuk is refused; kern does its job.** No box may mount the socket, so Testcontainers' reaper is
refused at create, naming `TESTCONTAINERS_RYUK_DISABLED=true`. A container labelled with a
Testcontainers session is removed once the process that created it ends, `kill -9` included (1.0 s
after the kill on Linux).

**From Windows: `kern compat docker pipe`.** Windows programs (Testcontainers for Java or .NET, the
`docker` CLI) reach the same API on the named pipe `\\.\pipe\kern-docker` while that command runs:

```bat
kern compat docker pipe
set DOCKER_HOST=npipe:////./pipe/kern-docker
set TESTCONTAINERS_RYUK_DISABLED=true
```

The pipe admits only the account that started it, refuses remote clients, and opens no TCP port. Each
connection costs one `wsl.exe` (61 ms on Windows 10). A test session's containers are removed when its
Windows process ends.

| Request | Becomes |
|---|---|
| `containers/create`, `start` | `kern box <name> -d`: image, command, entrypoint, env, labels, workdir, user, hostname, ports, binds, `--mount`, memory, CPUs, `AutoRemove`, `NetworkMode` |
| `attach`, `start` (`docker run` without `-d`) | the box's log followed, stdout and stderr apart, exit code from `kern wait` |
| `attach` of a running `-it` container, `resize` | `kern attach`; Ctrl-P Ctrl-Q detaches |
| `exec` | `kern exec`: stdout and stderr apart, exit code, `-t`, `-u`, `-w`, env, detached, stdin |
| `logs`, `json`, `wait`, `stop`, `kill`, `restart`, `DELETE`, `pause`, `unpause`, `rename`, `top`, `stats`, `update` | the `kern` verb of that name; list filters `label`, `name`, `id`, `status`; `update` takes memory, CPU and pids limits |
| `events` | container and exec events as they happen; `since`/`until` refused |
| `containers/{id}/archive` (`docker cp`) | `kern cp`, streamed, every path resolved inside the box |
| `images/*` (pull, list, inspect, history, tag, load, save, remove) | `kern pull`, `images`, `image history`, `tag`, `load`, `save`, `rmi` |
| `networks` (create, inspect, remove, `connect`, `disconnect`) | a kern pod with a bridge, `10.89.0.0/24`; `Internal` has no way out |
| `volumes` | `kern volume`, local driver only |
| `*/prune` with a `label` filter | Docker's empty answer; without a label filter, 501 |
| `build` | `kern build` of the streamed context. A build through buildx (BuildKit in a privileged container) is refused, naming `DOCKER_BUILDKIT=0` |
| `_ping`, `version`, `info` | kern's version; `Version` is `24.0.0` (API 1.43), since clients gate on it |

Tested through the socket (Linux x86_64, images cached):

| Client | Cases | Time |
|---|---|---|
| `docker` CLI 29.1.3 | 18 of 18, `run --rm` to `--privileged` refused | `docker run --rm alpine` 28 ms, `exec` 15 ms |
| Testcontainers for Python 4.15.0 | Redis, Postgres with SQLAlchemy, nginx | Redis 136 ms, Postgres 1181 ms |
| Testcontainers for Java 1.21.3 | log and HTTP waits, `exec`, a failing start, prune at exit | log wait 361 ms |
| Testcontainers for Node 12.2.2 | log wait, `exec`, a published port | ready 7 ms |
| Testcontainers for .NET 4.17.0 (Windows 10, named pipe) | log wait, `exec`, a published port at `localhost` | log wait 1306 ms |
| Dev Containers CLI 0.91.0 (what VS Code runs) | `up`, `postCreateCommand`, reuse, `exec` | `up` 373 ms |
| docker-py 7.2.0 | 9 of 9 exec cases | `exec_run` 6 ms |

**What differs.**

- A container keeps its files until it is removed, so `docker stop` then `docker start` resumes it
  (Dev Containers relies on this). `--rm` and Testcontainers containers keep their writes in memory.
- A container started attached is a detached box whose log is followed, so it outlives the server.
  `docker run -it` runs in the foreground and ends with the server.
- `--mount` options kern's mount does not have (a propagation other than `rprivate`, a non-recursive
  bind, volume driver options, a tmpfs mode) are refused by name.
- When stdout and stderr are written microseconds apart, their order in `logs` can differ, as with
  Docker's log driver.
- `docker ps` lists all of kern's boxes, not only those made through the socket.
- `Devices`, `CapAdd`, `SecurityOpt`, `Links` and the host's pid, ipc or uts namespace are a 400
  naming them. `Privileged` works when the operator sets `compose_privileged` in their own
  `kern.toml` (docker:dind runs this way); a GPU when they set `allow_gpu_grants`. An endpoint kern
  does not translate answers 501 naming it.
- `docker inspect` reports `OOMKilled` when the kernel's OOM killer ended the container's process or
  one of its children.
- `docker network connect` works within a container's own compose project; another project's network
  is refused by name.

## What "compose compatibility" means, in three numbers

**Corpus: 259 real compose files**, one per repository, sampled across 733; measured 2026-09-11.

| Question | Answer | What it means |
|---|---|---|
| Does kern **accept** the file? | **247 / 259 = 95%** | `compose config` exits 0. Accepted, not executed. The 12 it refuses, Docker refuses too |
| Accepted with **no difference kern names**? | **198 / 259 = 76%** | no warning at `config` that is a behavioural difference |
| The same, on a host that permits **low ports** | **222 / 259 = 85%** | with `net.ipv4.ip_unprivileged_port_start=0` |

24 of the 49 remaining files publish a port below 1024, which the kernel refuses to bind rootless
(podman too; Docker binds it as root). The rest: no daemon behind `/var/run/docker.sock` (14),
`privileged: true` (7), `runtime:` (2), and one each for seven other keys.

⚠ The table predates the refusal, at `compose config`, of a relative path that leaves the project
directory (see [below](#what-is-refused-rather-than-dropped)). On a separate sample of 110 files that
rule refused 8 more. Read the first row as an upper bound.

## What is frozen

**A key kern reads keeps its meaning.** It changes only to correct a wrong mapping, and such a change
leads that release's [CHANGELOG](../CHANGELOG.md) entry.

**A key kern does not read is never silent.** It is refused, or reported with what kern does instead.
A key not in Docker's compose schema (a typo like `enviroment:`) is refused, naming the key it is one
edit from. A value of the wrong shape is refused by `up`, `run`, `config`, `build` and `pull` with
Docker's own schema message, such as `validating /srv/app/compose.yaml: services.web.command.1 must
be a string`. Two silences are deliberate: `x-*` fields, and the four keys Docker ignores on Linux
(`cpu_count`, `cpu_percent`, `cpus_shares`, `isolation`).

## The perimeter

kern replaces `docker compose` on files that do not need:

- the Engine API at `/var/run/docker.sock` (Traefik's docker provider, Portainer, Watchtower). A
  reverse proxy configured by file works;
- `privileged: true` without an operator grant, or a `runtime:` other than `nvidia`;
- a host port below 1024 kept where the file wrote it, rootless (the port is moved and announced);
- under `--pod`, a service bound to `127.0.0.1` kept private from its peers;
- UDP between peers under `--no-pod`;
- rootless, bind-mounted files owned by the service's uid: the host sees a subordinate uid, as under
  rootless Docker. As root, kern gives Docker's ownership;
- a stack that comes back after a reboot on its own: use `compose systemd` plus `loginctl
  enable-linger`.

| From your Docker setup | kern |
|---|---|
| **OCI images** (Docker Hub, GHCR, quay, Harbor, self-hosted) | ✅ multi-arch, v2 auth, gzip **+ zstd**, `@sha256:` refs **content-verified** |
| **`docker-compose.yml`** | ✅ read as-is, 25 verbs, multi-file merge, `up` reconciles |
| **Dockerfile** `build` | ✅ `kern build`, daemonless: each `RUN` is a real box. `kern build --check` parses without building |
| **`.dockerignore`** (also **`.kernignore`**) | ✅ last-match-wins, `!` re-include, `**` |
| **`docker save` / `load`** | ✅ `kern save` / `kern load` |
| **`tag` / `push`**, **`images` / `rmi` / `search`** | ✅ same verbs |
| **`docker commit`** | ✅ `kern commit <box> <image>`; the image keeps the box's user, environment, working directory, command and entrypoint; volumes and secrets are left out |
| **`docker run` security flags** | ✅ `--cap-drop`/`--cap-add`, `--read-only`, `--tmpfs`, `--apparmor`, `--security-opt no-new-privileges`, `--security-opt seccomp-deny=kill`, `--security-profile untrusted`, `--landlock-rw`; seccomp **always on**, native 64-bit calls only ([32-bit programs](#differences-that-bite)). Absent: **SELinux** labelling and a **default** AppArmor profile. [SECURITY.md](../SECURITY.md) |
| **Docker Engine API** / `docker.sock` | ✅ `kern compat docker enable` ([above](#the-docker-socket-kern-compat-docker-enable)) |
| **Swarm** | ❌ out of scope for a single-host, daemonless runtime |

**What `kern compose` reads**, as-is: `depends_on` (+ conditions), `healthcheck`,
`deploy.resources.limits`, `ulimits`, `sysctls`, `labels`, `extra_hosts`, `init`, `stop_signal`,
`restart:`, `devices`, `dns*`, `logging`, `links`, `ipc`/`pid`, `tmpfs`, `cpu_shares`, `platform`,
`volumes_from`, `shm_size`, `secrets`, `group_add`, YAML anchors and merge keys, `extends`,
`include`, `x-` fields, `!reset` and `!override`, the project `.env` with
`${VAR:-default}`/`${VAR:?err}`, and network aliases.

**`include:`** is read in both spellings and merged as Docker merges it; each included model keeps its
own `.env` and directory. Unlike Docker, an included file must stay inside the project directory
unless `--project-root` widens it (see [below](#what-is-refused-rather-than-dropped)).

**What `kern build` supports.** All common instructions, multi-stage (+ `target:`), `COPY --from=…`,
COPY globs, heredocs, `ADD <url>` (+ `--checksum`/`--chmod`), `COPY --chmod`, `FROM scratch`,
`SHELL`, `# escape`, `--build-arg`, `RUN --mount` of every BuildKit type, `--secret`, `--ssh`,
`--no-cache`, a per-instruction cache, and `.dockerignore`. A cached rebuild of a 3 s install step
took 64 ms. Without an unprivileged overlay the build is **flat** and the cache whole-build; `kern
build inspect <id>` says which.

## How a stack is wired

kern picks the wiring from the file and says which.

**A namespace per service on a bridge (the default, from two services up).** Docker's arrangement:
each service has its own `127.0.0.1`, peers are reached by name. It costs +17 ms for 2 services and
+27 ms for 8 on `up -d`, alternated against `--pod` (2026-09-11; the medians are in
[RUNTIME-PARITY.md](RUNTIME-PARITY.md), section 43).

**A bridge per network**, when the file's `networks:` leave two services with nothing in common. Each
service is attached only to its own networks' bridges (`eth0`, `eth1`, ... in its order), and a peer
is reached at its address on the first network the two share. A service on no shared network has
neither the name nor a route.

**One shared namespace (`--pod`).** Services reach each other by name at `192.0.0.8`, and share
`127.0.0.1`. Two services cannot listen on the same port, and kern refuses such a stack.

**A namespace per service with relays (`--no-pod`).** Only when asked for. Peers are reached through
loopback aliases (`127.0.0.2` upward); the relay costs 34% of bulk throughput and 16% of connection
rate. A relay is built per declared port (`port:`, `expose:`, `ports:`) or, failing that, per port the
image EXPOSEs; a port that is neither has to be written as `expose:`, and `up` names the service.

**`network_mode: service:X` joins X's network namespace, in every wiring.** The service shares X's
loopback and route out (a client behind a VPN container stays behind it), and a peer reaches it at
X's name. `ports:` or `hostname:` on it are refused, as Docker refuses them. On the command line:
`kern box --network container:<box>`.

**`networks:` is enforced on a bridge per network and under `--no-pod`, and inert in a pod.** Two
services with no network in common have no path and no `/etc/hosts` entry between them. `up` names
every pair the file cuts apart.

**The project and its names are Docker's.** The project is `-p`, `COMPOSE_PROJECT_NAME`, the file's
`name:`, or the directory's name; every file in one directory is one project. A service's box is
`<project>-<service>-1` and a network is `<project>_<network>`; `kern run --network
<project>_<network>` joins it, as `docker run --network` does.

**A network shared between projects (`external: true`).** `kern network create <name>` makes it, and
services of different files on it reach each other by name. A file naming one that does not exist is
refused, as Docker refuses it.

**The host is outside the stack under every wiring.**

## Egress

`kern compose up` attaches `pasta` (the `passt` package) for NAT'd egress and DNS; without it a pod
comes up loopback-only and says so. Outside a pod each service gets its own NAT.

A box reaches the host at the host's address, never the host's loopback: a service bound to
`127.0.0.1` or `[::1]` on the host is out of reach from every box. Where the host has IPv6, a box
reaches the IPv6 internet (Docker needs daemon configuration for that). The box's resolvers and search
domains are the host's.

`internal: true` gives the service no NAT, so there is no route out. The exceptions are named: a
service on the host network, and one with `restart:`, which becomes a systemd unit.

On a host that uses BBR congestion control, a box with a NAT uses CUBIC and a send buffer of 1 MiB at most
(`net.ipv4.tcp_wmem`): BBR and pasta get on badly. What leaves the host keeps the host's BBR, and `--sysctl`
or compose's `sysctls:` still choose the box's settings.

Pasta costs about **3.6 ms per round trip** and about 9% of download throughput. A box's start does not wait
for it when a network is ready (kern keeps two); making one during a cold start takes about 5 ms.

## Differences that bite

**Under `--pod` the services share `127.0.0.1`.** Admin endpoints, `/metrics`, pprof, anything that
trusts loopback, is reachable from every member. The default bridge gives each service its own.

**A closed port can be refused about a second later than under Docker.** With the pasta Ubuntu 24.04
ships (`0.0~git20240220`), kern adds two rules in the box's network namespace so a closed port is
refused in about 1.1 s (Docker: 0.3 s) instead of at the client's timeout. `kern info` shows whether
the rules hold (`pasta tcp`). A pasta from 2025-02 on needs no rules and refuses in 13 ms.

**A published port binds `0.0.0.0` and `[::]`, like Docker**, and every form is read as Docker reads
it: `8080:80` both families, `0.0.0.0:8080:80` IPv4 only, `[::1]:8080:80` that address only,
`::8080:80` refused. A service listening only on the box's own `127.0.0.1` is not published, and kern
says so. A client arrives from the box's address, so "trust local connections" does not admit it.
To keep every published port on the loopback, as a ceiling a downloaded file cannot widen:

```toml
[kern]
publish_bind = "127.0.0.1"
```

**A published service also gets a name**: `compose up` prints `http://<service>.<project>.localhost/`.
See [CONFIG.md](CONFIG.md#local-names-for-compose-services) for the port and `local_domains = false`.

**A box with no memory limit gets the host's RAM and swap**, as under Docker: a compose service with
no `mem_limit:`, or `kern run`/`docker run` with no `--memory`. `--memory M` alone allows M of swap;
`--memory-swap-max` sets it. An OOM kills the process the kernel picks and the box goes on;
`--oom-group` kills the whole box. `[kern] compose_memory_max` sets a ceiling for compose services
([CONFIG.md](CONFIG.md)).

**A refused syscall answers `EPERM`**, and the program goes on. `--security-opt seccomp-deny=kill`
(and `--security-profile untrusted`) kills it instead.

**32-bit programs do not run in a box**: neither i386 on x86_64 nor 32-bit ARM on ARM64. The seccomp
filter accepts native 64-bit calls only, so they end with `Bad system call` (exit 159). This is by
design. Running i386 programs through `qemu-i386` works, but is slower.

**An empty named volume is seeded from the image**, contents, owner and mode; a bind mount never is.

**The image's own `HEALTHCHECK` and `STOPSIGNAL` are used** when the file declares none; a
`healthcheck:` in the file replaces the image's entirely.

**A service mounting `/var/run/docker.sock` has nothing to talk to.** The mount succeeds and the
service fails later in its own code.

**`restart:` in a pod does not survive a reboot.** Run that service as a standalone box: `kern box
<name> --restart unless-stopped`.

**`devices:` is a bind, and its ceiling is the invoking user.** A device the host does not have is
refused. `/dev/net/tun` maps to `--tun`.

**Secrets are delivered at `/run/secrets/<source>`**, mode `0444` or `mode:`. `target:`, `uid:` and
`gid:` are named as not applied.

**A box's gateway is not the host.** Docker's `172.17.0.1` reaches the host; a kern box's gateway
(`10.0.2.2`) does not. Use the host's address or `host-gateway` (see
[Reaching the host](#reaching-the-host-from-inside-a-box-hostdockerinternal)).

**A hard `ulimit` above the host's is applied at the host's ceiling, with a warning.** Docker refuses
the value and the container does not start.

**`--privileged` is a box a container runtime can run in, not the host's root**: every capability in
the box's own user namespace, a cgroup tree, a sysfs; not the host's devices or kernel settings
([SECURITY.md](../SECURITY.md)).

**An image's `VOLUME` gets an anonymous volume, as under Docker**, removed with the box (`rm`,
`--rm`, `compose down`), where `docker rm` without `-v` leaves it on disk.

**`ptrace` works, `process_vm_readv` does not.** `strace` and `gdb` run as under Docker;
`process_vm_readv` answers `EPERM`, which Docker lifts with `--cap-add SYS_PTRACE`.

**`docker pull --platform` keeps one entry per platform**, so a run without `--platform` runs this
machine's image.

**Replicas** (`up --scale web=3`, `scale:`, `deploy.replicas`) are one box each, `<project>-web-1`
on, with their own addresses and ports. `port --index` and `exec --index` reach one. The service name
lists every replica; Docker shuffles that list at each query, kern rotates it per box.

**Shared IPC** works as Docker's: `ipc: shareable` on one service, `ipc: "service:<it>"` on another
(`kern box --ipc shareable`, `--ipc container:<box>`), both in one stack or pod.

**`--ipc=host`** is accepted and not applied, and kern says so. A box's `/dev/shm` is sized to its
`--memory`; `--shm-size` sets it.

## What is refused rather than dropped

**A relative path that leaves the compose file's directory.** Docker accepts these; kern refuses them,
naming the service and the path. Symlinks are resolved first. An absolute bind source, or one under
`~/`, is mounted as written, as Docker does, so read a downloaded file's `volumes:` before `up`.

| in the file | refused when |
|---|---|
| `build: <ctx>` | the context resolves outside the compose directory |
| `dockerfile: <f>` | it resolves outside the **context** (as Docker resolves it) |
| `volumes: - <src>:<dst>` | a relative bind source resolves outside the compose directory |
| `secrets: file: <f>` | the file resolves outside the compose directory |

`kern compose --project-root <dir>` widens the project to a directory that contains the file; paths
still resolve from the file's own directory, so a file in `deploy/` that builds from `..` runs with
`--project-root .`. Inside a git repository the repository is the project with no flag, unless the
repository holds your home directory. A build context is checked when the build runs, so `compose
config` does not report it.

**The host's `/dev/shm` or `/dev/mqueue` as a bind source.** It hands the box every shared-memory
object your processes hold, as `ipc: host` would. Use `--shm-size` (compose: `shm_size:`), or bind one
object's own path under `/dev/shm`.

**`${VAR:?message}`** with no value. Every such variable is named, not just the first.

**A `RUN --mount` that cannot be read**: an unknown type, a missing `target=`, a non-octal `mode=`.

**`external: true` on a volume that does not exist**, as Docker refuses it.

**A volume driver other than `local`, or `driver_opts` kern does not mount.** `type: none, o: bind,
device: <dir>` and `type: tmpfs` work. For `nfs` and `cifs`, mount the share on the host and bind its
mount point.

**Two services on the same internal port under `--pod`.** Declare each one's port with `port:` or
`expose:`; kern passes it as `PORT`.

## kern keys in a compose file

`x-kern-security-profile` sets a service's `--security-profile` (`untrusted`); `x-` keeps the file
portable. An `x-kern-` key kern does not read is named in a warning.

## Starting a stack at boot

`kern compose <file> systemd` generates a unit, adding no supervision beyond each service's own
`restart:` policy; `loginctl enable-linger` starts it without a login. A single box with `--restart`
installs its own unit.

## Everyday `docker` commands

| `docker …` | `kern …` | Notes |
|---|---|---|
| `run` | `run` | `kern run [options] <image> [command...]`; `-d`, `-it`, `--entrypoint`, `--network <name>` joins a running stack or pod |
| `create` / `start` | same | a box recorded and not started; `start` runs it |
| `exec` | `exec` | `-t` allocates a PTY |
| `ps` / `inspect` / `stats` | same | `--filter`, `--format` (`json` is Docker's line), `--json`, `--no-trunc`; `inspect -f` takes Docker's paths; `kern top` is the live view |
| `logs` | `logs` | `--tail`, `-f`, `-t`, `--since`/`--until`; `kern logs --all` merges every box. Log drivers: `json-file`/`local` (default), `none`, `journald`; others refused |
| `stop` / `kill` | same | `stop` signals, waits 10 s, then SIGKILLs; `kill -s SIGNAL` |
| `pause` / `unpause` / `attach` | same | cgroup v2 freezer; Ctrl-P Ctrl-Q detaches a `-dit` box |
| `cp` | `cp` | running or stopped box, `-` for a tar; symlinks cannot escape the box root |
| `images` / `rename` / `wait` | same | `kern wait <box>` prints the exit code and exits 0 |
| `history` | `image history` | `kern history` lists recent boxes |
| `top` | `top <box>` | `ps -ef`'s columns; `kern top` alone is the live view |
| `update` / `diff` / `events` | same | live cgroup limits; `events` is best-effort |
| `commit` | `commit` | box → image |
| `rm` | `rm` | `kern run` keeps the box until `kern rm` (`-v` removes its anonymous volumes), unless `--rm`; `kern box` keeps it only with `--keep`. A kept box's name is taken until `kern rm` |
| `restart` / `export` / `container <verb>` | same | |
| `login` / `logout` / `port` | same | |

### Every `docker compose` verb and flag kern accepts

| | |
|---|---|
| **Verbs** | `up`, `down`, `stop`, `start`, `restart`, `ps`, `logs`, `build`, `pull`, `config`, `watch`, `port`, `systemd`, `run`, `cp`, `exec`, `wait`, `events`, `images`, `push`, `rm`, `top`, `version`, `kill`, `scale`. `create` is refused (`up` creates a stack) |
| **`up`** | `-d`, `--wait`, `--wait-timeout`, `--exit-code-from`, `--abort-on-container-exit`, `--no-deps`, `--build`, `--no-build`, `--pull`, `--remove-orphans`, `--quiet-pull`, `--force-recreate`, `--no-recreate`, `-V`, `--scale` |
| **`down` / `run`** | `-v`, `--remove-orphans`, `-t`, `--rmi local\|all` · `-d`, `--rm`, `-T`, `--name`, `--entrypoint`, `-e`, `--user`, `--pull`, `--no-deps` |
| **`logs` / `ps`** | `--tail`, `-f`, `-t`, `--since`, `--until`, `--no-log-prefix` · `-q`, `--services`, `--format json`, a template, or `table ...` |
| **Everywhere** | `-p`, `--env-file`, `--profile`, `--build-arg`, `--project-root`, `--flag=value` |
| **The file** | positional, `-f`, or found: `docker-compose.yml`, `compose.yml`, their `.yaml` spellings, `kern.toml` |
| **Also read** | `docker-compose.override.yml`, `extends: {file:}`, `.env`, `env_file:`, `cpu_shares`, `memswap_limit`, `runtime:`, `ipv4_address:`, `network_mode: service:X` and `host` |
| **Named, not dropped** | an unknown key (with a suggestion), every `deploy.*` kern does not apply |

What needs a daemon does not exist here: `swarm` / `service` / `stack`, and `docker.sock`.

## GPUs: `--gpus`

`--gpus` takes Docker's grammar: `--gpus 2` (how many), `device=0` or `device=0,1` (which), `all`,
`count=N`, and a card's UUID (one no card here carries is refused, listing those present).
`--gpus 'all,"capabilities=compute,utility"'` is accepted; the list selects nothing, because a grant
binds the whole driver. `--gpus 0` is refused with a request for `device=0`, because Docker reads it as
no GPUs and others as card 0. `--device nvidia.com/gpu=0` (CDI, repeatable, `=all` for every card)
and `--device /dev/X[:/dev/Y[:rwm]]` work as under Docker. A card you did not get has no device node
in the box; a granted card's sysfs directory is bound read-only, so `nvidia-smi
--query-gpu=pci.bus_id` answers.

**The grammar is Docker's and the result is not.** Same host, same `--gpus device=0`:

| | Docker 29.1.3 | kern |
|---|---|---|
| device nodes in the container | 4 | 7 |
| nvidia/cuda libraries | 20 | 50 |
| `nvidia-smi` and its neighbours | injected into `/usr/bin` | bound into `/usr/bin` |
| `NVIDIA_VISIBLE_DEVICES` | `0` | `0` |

kern binds the driver's whole library set and the card's `/dev/dri` nodes, so a box can encode video
without asking. A box given a card has more of the driver than under Docker, which is a wider surface
for code you do not trust. Vulkan, EGL and OptiX find the driver, and the loader cache lists it.

**On WSL2**, `--gpus` grants `/dev/dxg`, the vendor libraries and `nvidia-smi`, as Docker does;
`LD_LIBRARY_PATH` is not touched, and the image must be glibc. WSL2 has no per-card node, so a box
sees every adapter, under Docker too, and kern says so.

**On a Jetson**, `--gpus all` grants what NVIDIA's toolkit grants in CSV mode (Docker needs
`--runtime nvidia -e NVIDIA_VISIBLE_DEVICES=all` there). `device=<UUID>` takes the UUID the Jetson's
`nvidia-smi` prints, with no `GPU-` prefix. A box's memory cap bounds GPU memory only with nvmap's page
pool off (`/sys/module/nvmap/parameters/enable_page_pools` = `N`); `kern doctor` says which.

**In a compose file**, `gpus:`, a `deploy` GPU reservation, CDI names, host nodes under `devices:` and
`runtime: nvidia` all need `--allow-device-grants`. `runtime: nvidia` alone grants what the service's
`NVIDIA_VISIBLE_DEVICES` names (`all` in a CUDA image); `NVIDIA_VISIBLE_DEVICES` with no `runtime:`
is not a request, and kern names the line to write. `allow_gpu_grants = true` in your own
[`kern.toml`](CONFIG.md) allows the four GPU spellings with no flag; host nodes still need the flag,
and a config a compose file names cannot set the key. On a Mac a compose file that asks for a GPU is
refused.

**`healthcheck: test: ["CMD", "nvidia-smi"]`** passes as under Docker, because the grant binds the
tool at the same path. It fails without a GPU grant, when the host's driver has no such tool, or when
the probe names a path other than `/usr/bin`, and kern says which. On an alpine image, probe `test -c
/dev/nvidiactl` instead.

### Reaching the host from inside a box: `host.docker.internal`

On Linux, map the name yourself:

```yaml
services:
  app:
    image: python:3.12-slim
    extra_hosts: ["host.docker.internal:host-gateway"]
```

```sh
kern run --rm --add-host host.docker.internal:host-gateway python:3.12-slim python3 app.py
```

`host-gateway` resolves to the host's own address, so a port the host serves on its interfaces is
reachable, a port kern publishes included. What the host keeps on `127.0.0.1` is not. `add_host =
[...]` in a `kern.toml` works too.

**On a Mac** every box reaches the Mac at `host.kern.internal` and `host.docker.internal` with no
flag.

### A private registry: `docker login`

```sh
kern login                      # Docker Hub
kern login ghcr.io              # any registry, prompted for the credentials
kern logout ghcr.io
```

Credentials never touch `argv`; they are stored `0600`. See
[SECURITY.md](../SECURITY.md#registry-authentication).

## Building and publishing images

`kern build` reads a Dockerfile and `kern push` sends the result to a registry. Each `RUN` is a real
box. **`kern commit`** bakes a one-time setup into a reusable image.

kern gives BuildKit's answers on:

- **`RUN --mount=type=bind`**, `from=`, `rw`; the mounted content is in the cache key.
- **`RUN --mount=type=secret`** from `kern build --secret id=<id>,src=<file>` (or `env=<VAR>`, or
  compose's `build: secrets:`): a file at `/run/secrets/<id>`, mode 0400. The value reaches no layer
  and no cache key.
- **`RUN --mount=type=ssh`** from `kern build --ssh default` or `--ssh <id>=<key>`, with
  `SSH_AUTH_SOCK` set. Compose: `build: ssh:`.
- **`RUN --mount=type=cache`** kept between builds per `id`, `sharing=` honoured; `--no-cache` starts
  empty. **`type=tmpfs`** is a tmpfs.
- **`USER`** applies to `RUN`; **`WORKDIR`** creates directories owned by the current `USER`;
  **`COPY`** through an image symlink writes through it.

**`kern build --platform linux/amd64,linux/arm64`** builds one variant each through qemu-user, and
`kern push` publishes a manifest list. `kern pull --platform` and `kern run --platform` use that
platform's image.

**In compose**, `up <service>` builds only that service and its dependencies. A service with `image:`
and `build:` runs the image when it can be pulled, and builds only when the registry has no such
image, or on `--build` or `pull_policy: build`. `up --wait` fails on a service that has exited, except
one another waits on with `condition: service_completed_successfully`.

**Pulls.** `--pull always` re-downloads only a changed image. A transfer cut by the network is
resumed, up to five tries, and an interrupted pull keeps the layers it completed.
