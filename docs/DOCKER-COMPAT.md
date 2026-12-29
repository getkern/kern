# Docker compatibility

## Is kern a Docker replacement?

For most images, compose files and Dockerfiles, yes. kern reads Docker's formats, answers the `docker` command, and answers
the part of Docker's API that test tools use. It starts a container, with a network of its own, in ~3.1 ms against
`docker run`'s ~298 ms ([BENCHMARKS.md](BENCHMARKS.md)), with no daemon and without root.

It has no Swarm, no overlay networks and no plugins, and it is not a Kubernetes runtime (CRI).

## Your Docker setup, in kern

| yours | kern |
|---|---|
| images from any registry | the same, `@sha256:` checked, gzip and zstd, private ones with `kern login` in place of `docker login` |
| `docker-compose.yml` | read as it is, with its override file, `.env`, `profiles`, `extends`, `include` |
| `Dockerfile`, `.dockerignore` | `kern build`: multi-stage, heredocs, `RUN --mount` (cache, secret, ssh, bind, tmpfs), `ADD` that opens a tar (plain, gzip, bzip2, xz, zstd), `--platform`, a cache per step |
| `docker run`, `ps`, `exec`, `logs`, `cp`, `stop`, `rm` ... | the same verbs: [CLI.md](CLI.md) |
| `docker save`, `load`, `push`, `tag`, `commit` | the same verbs |
| programs that use Docker's API | [the socket](#the-docker-socket) |
| `docker swarm`, `service`, `stack` | not there |

**How many real files work.** Of 259 compose files from public repositories, kern accepts 247 (95%), and Docker refuses the
same 12. 198 (76%) run with no difference that kern names. Most of the others publish a port below 1024 or need
`/var/run/docker.sock`. Measured 2026-09-11. Since then kern also refuses relative paths that leave the project folder, so a
few more files are refused.

## The docker command line

```sh
kern compat docker -- npm run dev                         # docker means kern inside this command only
ln -s "$(command -v kern)" ~/.local/bin/kern-docker       # a kern-docker command
kern compat docker link <dir>                             # a docker link in <dir>; unlink removes it
```

Each flag is translated only if kern's means the same. Any other stops with exit 125 and its name. Differences:

- `docker version` prints kern's version.
- `docker run -d` prints the container's name, not an id. `docker logs "$id"` still works with it.
- A script that calls `/usr/bin/docker` by its full path is not reached.

## The Docker socket

For Testcontainers, docker-py, VS Code Dev Containers and the `docker` CLI:

```sh
kern compat docker enable       # starts at the first connection, stops a minute after the last
kern compat docker status
kern compat docker disable
```

- **Next to Docker**: `enable` leaves Docker alone and adds a context: `docker context use kern`, and `docker context use
  default` to go back. Without Docker it sets `DOCKER_HOST` in `~/.profile` (`~/.zprofile` on a Mac).
- **No `docker` command yet?** `kern compat docker enable --with-cli` installs Docker's own.
- **No systemd** (some WSL, CI): `kern compat docker serve` stays in the foreground.
- **From Windows programs**: `kern compat docker pipe`, then `set DOCKER_HOST=npipe:////./pipe/kern-docker`.
- **Testcontainers**: set `TESTCONTAINERS_RYUK_DISABLED=true` (`enable` does it where it sets `DOCKER_HOST`). kern removes the
  test's containers itself when the test ends.
- **Images Docker already has**: `kern image load --from-docker <image>`.

The socket belongs to your user (`0600`), and every request runs as a `kern` command of yours. Refused by name: `Devices`,
`CapAdd`, `SecurityOpt`, `Links`, the host's pid, ipc or uts namespace, and BuildKit builds (set `DOCKER_BUILDKIT=0`).
`Privileged` needs `compose_privileged`, and a GPU `allow_gpu_grants`, in [your settings](CLI.md#settings-kerntoml).

## Compose

```sh
kern compose up -d      # finds compose.yaml or docker-compose.yml here
kern compose config     # what each service will get, starting nothing
kern compose down       # -v also removes the volumes
```

Project, container, network and volume names are Docker's. A service is reached by its name, and at
`http://<service>.<project>.localhost:8780` if it publishes a port ([local names](CLI.md#local-names)).

**Networks.** Each service has its own network namespace, as under Docker, and `networks:` keeps apart the services you
separate. `--pod` puts all of them in one: a little faster to start, but they share `127.0.0.1` and cannot use the same port.
`network_mode: service:X` and `external: true` networks (`kern network create`) work.

### What is frozen

**A key kern reads keeps its meaning.** If a wrong one has to change, the [CHANGELOG](../CHANGELOG.md) says so first.

**A key kern does not read is never dropped in silence**: it is refused, or reported with what kern does instead. A typo is
refused with the right name. Only `x-*` fields and the keys Docker itself ignores on Linux say nothing.

### What is refused

- **A relative path that leaves the project** (`build:`, `dockerfile:`, `volumes:`, `secrets:`). Docker accepts it. In a git
  repository the project is the repository; elsewhere, `--project-root <dir>` widens it. An absolute path is mounted as
  written, so read the `volumes:` of a file you downloaded before `up`.
- `privileged: true`, host devices and GPUs, until you allow them: `--allow-device-grants`, or
  [your settings](CLI.md#settings-kerntoml).
- The host's `/dev/shm` as a volume. Use `shm_size:`.
- Volume drivers other than `local`. For NFS or SMB, mount the share on the host and use its folder.
- The same host port for two container ports, before anything starts.

## Differences that matter

**Build**

- **A `COPY` that finds nothing stops the build**, also with a pattern: Docker makes the image without the files. If the files
  may be missing, name one that is always there in the same line: `COPY package.json yarn.lock* ./`.
- **A stage with about 35 lines that write files or more** stops with "too many layers to overlay". Join some `RUN` or `COPY`
  lines, or split the stage in two.
- **`FROM scratch` leaves `PATH` and the working directory empty**: Docker writes both in the image. If your program needs
  them, add `ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` and `WORKDIR /`.

**Network**

- **Ports below 1024 move**, as root too: 80 becomes 8080 and 443 becomes 8443, and kern says so. To keep them, allow low
  ports with `sudo sysctl net.ipv4.ip_unprivileged_port_start=80`.
- **Ports open on every interface, as with Docker.** To keep them on this computer: `kern config set publish_bind 127.0.0.1`.
- **A container cannot reach the host's `127.0.0.1`.** It reaches the host at its own address: add
  `--add-host host.docker.internal:host-gateway` (compose: `extra_hosts`). On a Mac the name is already there.
- **A program in the container that trusts local connections** does not see a client of a published port as local.
- **A closed port** can be refused about a second late with the `passt` of Ubuntu 24.04.
- **On a host with BBR**, a container uses CUBIC. Traffic that leaves the host keeps BBR.

**Files and users**

- **Files a container writes in your folder** as another user belong to a high number on the host (without root). Fix them with
  `kern unshare -- chown -R 0:0 ./data`.
- **Other disks mounted inside a `-v` folder** are not carried into the container.
- **`localhost` is IPv4 first** in the container, so `wget localhost` reaches a server that listens only on IPv4. In Docker's
  Alpine images it fails.

**Running**

- **After a reboot nothing starts by itself**: no daemon. `kern compose systemd` writes a unit, and `loginctl enable-linger`
  starts it without a login.
- **32-bit programs do not run** (i386, 32-bit ARM): they end with exit 159, by design.
- **`up -d` fails if a service exits at once with an error**, and names it. Docker returns 0.
- **No memory limit means the host's memory**, as under Docker. `compose_memory_max` sets a ceiling.
- **`kern start` reads `--env-file` again**: change the file between `stop` and `start` and the container gets the new
  values. Docker keeps the old ones. To keep them here, leave the file as it is, or write the values with `-e`.
- **A container that cannot hear the stop** ends at once if it is one program at rest (`sleep 9999`, a small web server).
  If it has work to finish, or may have, it gets its 10 seconds, as with Docker: a script, `tail -f /dev/null`. To wait
  less: `kern stop -t 1`.
- **`kern commit` and `kern export` want a running container.** For a stopped one: `kern start NAME`, then the command.
  `kern cp` and `kern diff` take a stopped one too.
- **`kern run` keeps the container** until `kern rm`, unless `--rm`. `kern box` removes it at the end, unless `--keep`.
- **`kern gc` and `kern rmi` see a container of another `XDG_RUNTIME_DIR`** only once it is running, not while it starts. With
  one image cache and two runtime directories, clean up when nothing is starting.
- **`--privileged`** gives a container that can run containers, not the host's root: no host devices, no host kernel settings.
- **`ptrace` works** (`strace`, `gdb`); `process_vm_readv` does not.
- **Traefik's docker provider, Portainer and Watchtower** need `/var/run/docker.sock`, which is not there.
- **Not applied, with a warning**: `oom_score_adj`, `ipc: host`, `runtime:` other than `nvidia`, SELinux labels.

## GPUs

NVIDIA cards, whole, on Linux, WSL2 and Jetson:

```sh
kern run --rm --gpus all nvidia/cuda:12.9.0-base-ubuntu24.04 nvidia-smi -L
```

- `--gpus 2` is how many, `--gpus device=0` which one; a card's UUID and `--device nvidia.com/gpu=0` work too.
- **The driver comes from the host**, so the image needs no CUDA to see the card, but it must use glibc (not Alpine).
- **In a compose file**, `gpus:`, a `deploy` reservation and `runtime: nvidia` need `--allow-device-grants`, or
  `kern config set allow_gpu_grants true` once.
- **More of the driver than under Docker** is in the container: all its libraries and the card's `/dev/dri`.
- kern does not split a card or limit its memory. A card you did not name has no device in the container. On WSL2 a container
  sees every card, as under Docker.
- On a Mac there is no GPU in a container.
