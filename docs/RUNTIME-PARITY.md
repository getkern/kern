# Where kern agrees with Docker and podman, and where it deviates on purpose

Every line here is a measurement, not a reading of a specification. Three runtimes, the same image,
the same command:

* **kern**, this tree, x86_64.
* **podman 4.9.3**, rootless, same host.
* **Docker 29.6.2**, rootful, aarch64 (a Jetson Orin Nano, the only host here with a Docker daemon).

The architecture differs on the Docker column. Nothing measured below depends on it: these are
identity, environment and mount rules, decided by runc and the daemon rather than by the ISA.

| # | Question | Docker 29.6.2 | podman 4.9.3 | kern | verdict |
|---|---|---|---|---|---|
| 1 | Supplementary groups for a bare numeric `USER` | `groups=0(root),1000(app)` | same | same | agree |
| 1b | ... for an explicit `--user 1000:1000` | `groups=1000(app)` | same | same | agree |
| 2 | `HOME` for a uid the image does not know | `/` | the WorkingDir | `/` | kern follows **Docker** |
| 3 | `wget http://localhost:PORT` at an IPv4-only listener | **fails** | works | works | kern follows **podman**, deliberately |
| 3b | ... on which network | the default `bridge` | rootless pasta | pod / bridge | see the entry |
| 4 | `HOSTNAME` in the environment | container id, = `hostname` | same | box name, = `hostname` | agree |
| 5 | Identity and cwd of a `HEALTHCHECK` | the container's user, its `WORKDIR` | same | same | agree |
| 6 | A privileged host port, rootless | not measured (see below) | refuses | moves it | kern deviates, documented |
| 7 | Submounts of a `-v` source | carried INTO the container | (as Docker) | left outside | kern deviates: EXPOSURE |
| 7b | ... and does `:ro` cover them | yes, `ro` inside, write refused | (as Docker) | n/a, they are not there | Docker has no `:ro` hole |
| 8 | `cpu_shares: 512` / `1024` / `2048` | `cpu.weight` 59 / 100 / 174 | not measured | same | agree (curve fitted to 10 points) |
| 9 | `mem_limit` alone | `swap.max` = the memory limit | same as Docker | same | agree (see 37) |
| 9b | `memswap_limit` present | `swap.max` = total minus memory | not measured | same, and the same two refusals | agree |
| 10 | `oom_score_adj` of PID 1 | the daemon's (0) | not measured | inherited from the session (100 here) | kern deviates: no daemon to reset it |
| 11 | `/etc/resolv.conf` | the daemon's DNS (`127.0.0.11`) | not measured | the host's nameservers and search domains | differs; peers resolve from `/etc/hosts` either way |
| 12 | `logging: max-size` | rotates into `max-file` files | not measured | same: `max-file` files, the active one included, the oldest dropped | agree (see below) |
| 13 | `network_mode: host` | the host's interfaces | not measured | same (measured: `lo enp5s0 wlp4s0`) | agree |
| 14 | A named volume, two different uids | writer AND reader refused (`0:0 755`) | not measured | same | agree |
| 15 | UDP between peers | works (one network) | works | works in a pod, NOT under the relay wiring | kern deviates under the relay wiring, and says so |
| 16 | Two projects, one volume name | isolated (`pa_shared`, `pb_shared`); the reader gets `EMPTY` | not measured | same, keyed on the project name | agree (see below) |
| 17 | `docker-compose.override.yml` beside the file | loaded by `docker compose`, NOT by `-f <file>` | not measured | loaded, and the line is printed | kern follows the no-`-f` form, deliberately |
| 18 | The same port written twice | one mapping, stack runs | not measured | same | agree |
| 19 | Two sources on one volume target | one mount, the LAST source | not measured | same | agree |
| 20 | Two mappings sharing a host port | accepted, **fails at runtime** half-started | not measured | refused at `config` | kern deviates: STRICTER, before anything runs |
| 21 | `up -d` when a service exits immediately | exit **0**, nothing said | not measured | exit **1**, names the service | kern deviates: LOUDER |
| 22 | `up` without `-d` | attaches, streams, Ctrl-C stops the stack | not measured | same, on a terminal or not; `-d` returns at once | agree |
| 24 | `run --rm web sh -c 'exit 7'` | 7, deps up, ports not published | not measured | same on all three | agree |
| 25 | `up --wait`, four cases | 0 / 0 / 1 / 1 | not measured | same | agree |
| 26 | `up --build` after editing the Dockerfile | the OLD image without the flag | not measured | the old image without the flag, the new one with it; the service is recreated only when the image changed | agree |
| 27 | `--exit-code-from db` while `tests` exits 3 | **137** (the abort ended db) | not measured | same | agree |
| 29 | `compose ps --format json` | NDJSON since Compose 2.21 | not measured | NDJSON, kern's fields plus nine of Docker's (`ID`, `Name`, `Service`, `State`, `Publishers`, ...) | five of Docker's fields missing |

---

## 1. Supplementary groups come from the image's `/etc/group`

A `config.User` that names no group gets the memberships its name has in the image's own
`/etc/group`; `1000:0` and an explicit `--user 1000:1000` get none. This is runc's `GetExecUser` rule.

```
# Docker 29.6.2, image with `USER 1000` and `root:x:0:app`
uid=1000(app) gid=1000(app) groups=0(root),1000(app)
# same image, --user 1000:1000
uid=1000(app) gid=1000(app) groups=1000(app)

# podman 4.9.3, docker.elastic.co/kibana/kibana:8.19.16 (`User "1000"`)
uid=1000(kibana) gid=1000(kibana) groups=1000(kibana),0(root)
# podman, docker.elastic.co/elasticsearch/elasticsearch:8.19.16 (`User "1000:0"`)
uid=1000(elasticsearch) gid=0(root) groups=0(root)
```

kern matches. Kibana depends on it: it reads certificates written `root:root` mode 640.

## 2. `HOME` for a uid the image does not know

```
# Docker 29.6.2: --user 1234 -w /opt/wd  ->  HOME=/
# podman 4.9.3:  --user 1000 on airflow  ->  HOME=/opt/airflow   (the image's WorkingDir)
```

kern prints `/`, following Docker. For a uid the image DOES know, all three give that user's passwd
home (`/home/airflow` for `--user 50000` on `apache/airflow:3.3.1`), which `pip install --user`
tooling needs.

## 3. `localhost` and an IPv4-only listener: kern deviates from Docker on purpose

Image `python:3.12-alpine`, listener `python -m http.server 5000` (IPv4 only), check
`wget -q -O- http://localhost:5000/`, the usual compose health check.

```
Docker 29.6.2   hosts: 127.0.0.1 localhost / ::1 localhost ip6-localhost ip6-loopback
                disable_ipv6=0, lo has ::1
                wget localhost   rc=1        <- FAILS
                wget 127.0.0.1   rc=0
podman 4.9.3    hosts: 127.0.0.1 localhost / ::1 ip6-localhost ip6-loopback
                wget localhost   rc=0
kern            follows podman: wget localhost rc=0
```

With both records present, musl prefers `::1` and busybox's `wget` uses the first address only, so
the name cannot reach an IPv4-only server. podman avoids this by not claiming the name for `::1`, and
kern does the same. What decides it is the hosts file and musl's sorting, not the network driver. A
dual-stack listener works everywhere.

## 4. `HOSTNAME`

```
Docker 29.6.2:  env=b46a2216132c  uts=b46a2216132c
kern:           env=<box name>    uts=<box name>
```

Agree, on `run`, `exec` and health probes alike (Airflow's scheduler check reads `$HOSTNAME`).

## 5. A health check runs as the container's user, in its WorkingDir

```
# Docker 29.6.2: --user 1000:1000 -w /tmp, probe records `id` and `pwd`
uid=1000 gid=1000 groups=1000
/tmp
status: healthy
```

kern matches on both axes. A probe run as box root could read what the workload cannot and report
healthy while the service is failing.

## 6. A privileged host port, rootless

```
$ podman run --rm -p 80:80 alpine true
Error: rootlessport cannot expose privileged port 80, you can add
'net.ipv4.ip_unprivileged_port_start=80' to /etc/sysctl.conf (currently 1024), or choose a larger
port number (>= 1024): listen tcp 0.0.0.0:80: bind: permission denied
```

kern moves the port instead (`80` to `8080`, `443` to `8443`), once for the whole stack, before
anything starts, and prints both numbers. `[kern] privileged_port = "refuse"` gets podman's
behaviour. 15 of the 39 samples Docker ships publish a privileged port, `80` in fourteen of them.

Docker rootless is not measured: the only Docker host here runs a rootful daemon, which binds 80.

## 7. Submounts of a `-v` source

```
# Docker 29.6.2 (kernel 5.15.148-tegra), tmpfs at /tmp/kern-sub on the host, then -v /tmp:/x
2 mount lines under /x, and /x/kern-sub IS a mount point inside the container

# the same with -v /tmp:/x:ro
/x           ro,relatime
/x/kern-sub  ro,relatime
touch /x/probe-root      -> Read-only file system
touch /x/kern-sub/probe  -> Read-only file system
```

Docker binds recursively, and its `:ro` covers the submounts too, so Docker has no read-only hole.
kern does not bind recursively: filesystems someone else mounted under the source stay outside the
box. The deviation is about exposure only. When the kernel refuses such a bind because the submounts
were inherited (`has_locked_children`), kern's error names the paths and the reason instead of
`Invalid argument`.

## 8. `cpu_shares`

Ten points read off the daemon, one container per value:

```
shares       2     8   100   256   512  1024  2048   8192  65536  262144
cpu.weight   1     3    17    35    59   100   174    532   3023   10000
```

Neither a linear scale on 1024 (50 for 512) nor `1 + (shares - 2) * 9999 / 262142` (20 for 512)
reproduces it. kern computes `ceil(100 ^ ((l - 1)(l + 126) / 1224))` with `l = log2(shares)`, which
reproduces all ten.

## 9. `memswap_limit` is a total; `memory.swap.max` is not

Six cases, all measured on Docker:

```
--memory 256m                    -> memory.max 268435456   swap.max 268435456
--memory 256m --memory-swap 512m -> memory.max 268435456   swap.max 268435456
--memory 256m --memory-swap 256m -> memory.max 268435456   swap.max 0
--memory 256m --memory-swap -1   -> memory.max 268435456   swap.max max
--memory-swap 512m (no --memory) -> refused: "You should always set the Memory limit when using
                                    Memoryswap limit"
--memory 512m --memory-swap 256m -> refused: "Minimum memoryswap limit should be larger than
                                    memory limit"
```

kern converts by subtraction and copies both refusals. With no `memswap_limit` it allows swap equal
to the memory limit, as Docker does. `--memory-swap-max` sets the swap allowance directly.

## 10. `oom_score_adj`

A kern box inherits the caller's value (100 in a systemd user session here); a Docker container gets
the daemon's, which is 0. A rootless runtime has no daemon to reset it, and resetting it to 0 would
make a box harder for the kernel to pick than the session that started it. The compose key
`oom_score_adj:` is not applied, and kern warns about it.

## 12. The log window

`logging: options: max-size` and `max-file` are honoured as Docker honours them: the log rotates
at `max-size` into `max-file` files, the active one included, and the oldest is dropped (with no
key, `[kern] log_max_size` and `log_max_file`, 16m and 2). `kern logs` reads the rotated files too
and says on stderr how much rotation discarded.

## 15. UDP between peers

In a pod the services share one namespace and UDP crosses.
Under the relay wiring (`--no-pod`) a peer is reached through a per-service loopback alias served by
a TCP relay, so a datagram does not cross. The wiring note says so for every stack wired that way,
not only for services that declare a UDP port.

## 16. A named volume belongs to a project

Two directories, two projects, the same volume name; project A writes `/d/who`, project B mounts a
volume with that name and reads it.

```
Docker 29.6.2   b-1 | EMPTY        volumes: pa_shared, pb_shared
kern            B   | EMPTY        volumes: pa_shared, pb_shared
```

The scope key is Docker's: the directory's name, normalized as compose-go normalizes it (`pA` is
`pa`). `/a/myapp` and `/b/myapp` are one project and share volumes under either runtime, and a moved
project directory keeps its volumes. `-p NAME` pins the project name. A volume declared
`external: true` is never renamed and never removed.

## 17. The override file

`docker compose` with no `-f` loads `compose.override.yaml` / `.yml` / `docker-compose.override.*`
beside the file it discovered; `docker compose -f docker-compose.yml` does not. `COMPOSE_FILE`
suppresses it as well.

`kern compose <file>` follows the no-`-f` form: it loads the override and prints a line saying so,
because the command a compose file's author runs is `docker compose up`. `COMPOSE_FILE` pins an exact
list here too, and is the way to opt out.

The merge rules are Docker's, measured: `command` and `entrypoint` replace, `environment` merges per
key, `ports` append without duplicates, and `volumes` are keyed on the container path.

## 20. A host port claimed twice

`ports: ["8001:80", "8001:81"]` is accepted by `docker compose config` and fails at `up`, after the
container has been created:

```
Error response from daemon: failed to set up container networking: driver failed programming
external connectivity ... Bind for :::8001 failed: port is already allocated
```

kern refuses the same file at `config`, before anything starts. `8001:80` written twice is one
request and is accepted (row 18); `8001:80` with `8001:81` is two requests that cannot both happen.

## 21-22. `up`, attached and detached

`docker compose up -d` exits 0 even when a service exits 7 immediately; only
`--abort-on-container-exit` or `--exit-code-from` surface it. kern's `up` reports the death, names
the service, and exits 1.

`docker compose up` without `-d` attaches and streams every service's log, prefixed, and Ctrl-C
stops the stack. kern does the same whether stdout is a terminal, a pipe or a file, and returns when
every service has ended. `-d` returns as soon as the stack is up.

## 22b. `up` on a pipe

```
Docker 29.6.2, service that loops forever:
  timeout 5 sh -c 'docker compose up 2>&1 | cat'   EXIT=124   (attached, killed by timeout)
  timeout 5 sh -c 'docker compose up > file 2>&1'  EXIT=124
  timeout 5 sh -c 'docker compose up </dev/null 2>&1 | cat'   EXIT=124
  timeout 5 sh -c 'docker compose up -d'           EXIT=0

kern, the same service:
  timeout 5 sh -c 'kern up 2>&1 | cat'             EXIT=124
  timeout 5 sh -c 'kern up > file 2>&1'            EXIT=124
  timeout 5 sh -c 'kern up </dev/null 2>&1 | cat'  EXIT=124
  timeout 5 sh -c 'kern up -d'                     EXIT=0
```

The same four answers. The unit `kern compose <file> systemd` emits writes `-d` explicitly.

## 23. The 12 files kern refuses

Docker 29.6.2 refuses all twelve too: YAML scanner errors, `services must be a mapping`, failed
`${VAR:?}` interpolations, and files that are not compose files at all (`.bak`, `.dist`, `.md`).

`compose config` also refuses a path that leaves the project directory, which `up` refuses and
Docker accepts. See [DOCKER-COMPAT.md](DOCKER-COMPAT.md).

## 24. `compose run`

```
Docker 29.6.2                                        kern
  run --rm web sh -c 'echo $DATABASE_URL $(pwd)'
    postgres://x /tmp                                  postgres://x /tmp
  the service's depends_on come up, alone              same (db up, web not)
  run --rm web sh -c 'exit 7'   ->  7                  7
  the service's published ports are NOT taken          same (nothing binds 8055)
```

kern brings the dependencies up with `up -d <deps>`, so `service_healthy`, `profiles:` and pod
creation behave as in `up`. The one-off joins the stack's pod when there is one, so it reaches `db` by name.
`--service-ports` is not implemented: the ports stay unpublished, which is Docker's default.

## 25. `up --wait`

| case | Docker | kern |
|---|---|---|
| no healthcheck, service stays up | exit 0, 1 s | exit 0, 0 s |
| healthcheck flips at 6 s | exit 0, 7 s | exit 0, 6 s |
| healthcheck never passes, `--wait-timeout 8` | exit 1, 8 s | exit 1, 8 s |
| service exits 0 immediately, no healthcheck | exit 1, 1 s | exit 1, 0 s |

"Ready" means still running, so a one-shot that finished fails `--wait` under both runtimes,
whatever its status. Default bound: Docker waits forever; kern uses its own condition timeout, the
one `depends_on: service_healthy` waits under. `--wait-timeout N` sets it.

## 26. `--build`

```
Dockerfile edited between two runs, then `up`:
  Docker without --build   first build      (the image it built before)
  Docker with --build      second build
  kern without --build     first build
  kern with --build        second build
```

A service with `build:` and no `image:` is built when its image is missing, as Docker builds it: a
later `up` reuses the image the last build made and leaves the service running, and `--build` or
`pull_policy: build` builds it again.

A service that names an `image:` AND declares `build:` follows Docker (Compose v5.0.2, measured): the
image is used when it is here or can be pulled, built when it cannot be, and built when `--build` or
`pull_policy: build` asks. `--no-build` never builds it. kern says which of the two images it runs.

## 27. `--exit-code-from` and `--abort-on-container-exit`

Stack of `db` (sleeps) and `tests` (exits 3 after two seconds), measured on Docker 29.6.2:

```
up --exit-code-from tests        exit 3    13 s   no container left running
up --abort-on-container-exit     exit 3    13 s
up --exit-code-from db           exit 137  13 s   db was ended BY the abort
up --exit-code-from nosuch       "no such service: nosuch: not found"
```

The flag reports the status of the service it NAMES, not of the one that triggered the teardown.
kern reproduces all four.

## 28. `down --remove-orphans`

Docker keys orphans on the project label; kern keys them on membership of the project, so a
same-named service in another project is never caught. `down --remove-orphans` stops orphans still
running and removes those that already exited.

## 29. `compose ps` for scripts

`--format json` emits NDJSON, one object per line, as Docker has since Compose 2.21; kern renders it
with `kern ps --json`. `--services` answers from the file under both runtimes, up or down. Each line
carries kern's own fields (documented with `kern ps --help`) and Docker's `ID`, `Name`,
`Service`, `Project`, `State`, `Health`, `ExitCode`, `Command` and `Publishers`. Five of Docker's are
not there: `CreatedAt`, `Image`, `Labels` (kern's is the lowercase `labels`), `RunningFor` and
`Status`. `ps -q` prints the same `ID`, which is the box's supervisor pid: `kern stop`, `exec` and
`logs` take it, and a recreate changes it, as a container ID changes. `ps SERVICE...` lists those
services alone.

## 30. The shared loopback, measured

With `--pod` (and for a single-service stack) every service shares one network namespace. That
differs from Docker in two observable ways: a listener on `127.0.0.1` or `::1` is reachable by every
peer, and two services cannot bind the same undeclared port. `scripts/loopback-census.py` reads both
from inside the running stack, with a control for each bucket.

```
136   corpus files the pod wiring affected
 94   declare `build:` and cannot start here (no build contexts in the corpus)
 22   of the 41 image-only files came up

  2   loopback-semantic, both nominal
  0   collision
 20   notice-only
```

Both hits are nominal: one is a port the same file publishes to the host, the other a listener
bound to the service's own name, which peers reach under Docker too. The census cannot see a bind
made after its settle window, nor an address a service announces to peers and is contacted at later
(Kafka, MongoDB, Redis Sentinel). Of the 94 `build:` files, `scripts/declared-bind-census.py` finds
0 that declare a collision or a loopback bind, 11 that bind `0.0.0.0`, and 83 that say nothing; no
build-and-run census has been run on them.

## 31. The wiring depends on reading the images

kern reads each image's `EXPOSE` set to find two services claiming one internal port; that decides
the wiring. `up` and the other verbs that start boxes resolve the images first, as Docker does, so
the decision is made with the images in hand.

`config` is a dry run and does not pull, so with an uncached image it can print a different wiring
than `up` will use. Its summary on stderr names the images it could not read
(`wiring-images-unread: N (service (image), ...)`). `KERN_COMPOSE_FETCH_IMAGE_CONFIG=1` makes it
fetch each image's config blob (a few kilobytes, no layer, nothing written to the image store):
exact, but 2 s instead of 2 ms for an uncached image, and up to 80 s against an unreachable registry.

## 37. Memory with no keys, and swap

```
                             Docker 29.6.2   podman 4.9.3 rootless   kern
no memory key at all         max / max       max / max               hostRAM / host SwapTotal
mem_limit: 256m              256m / 256m     256m / 256m             256m / 256m
mem_limit + memswap_limit    the subtraction  not measured           the subtraction
```

(`memory.max` / `memory.swap.max`.) With no memory key kern writes the machine's own RAM and swap
where Docker and podman write `max`. The bound is the same in practice, and an OOM stays attributed to
the box's own cgroup rather than to the host OOM killer choosing a victim elsewhere. The same holds
for `kern run` and `kern box` with no `--memory`. The Python and Node sandboxes and the Rust
`Sandbox` builder pass `--memory-swap-max 0` and keep 512 MiB as their whole budget.

## 38. The owner of a file a service writes on a bind mount

```
service with `user: "1000:1000"`, writing into a bind-mounted host directory
  Docker 29.6.2, rootful     the file is uid 1000 on the host
  kern, rootless             the file is uid 100999 on the host
```

Rootless, kern maps the box's uids through the caller's subuid range, so the box's 1000 is 100999
outside. This is structural to running without root.

`kern unshare` is the tool for such a tree, as `podman unshare` is for podman's: it runs a command as
uid 0 of the user namespace kern builds with that same map, where the file is uid 1000 again.

```
kern unshare -- ls -ln ./data            # the box's ids: 999, not 100998
kern unshare -- chown -R 0:0 ./data      # hand the tree back to you
kern unshare -- rm -rf ./old-rootfs      # what a plain rm refuses (Permission denied)
kern unshare                             # your shell, there
```

The command's exit code is kern's. Where there is no subordinate id range (no
`newuidmap`/`newgidmap`, or no `/etc/subuid` line), the command still runs as uid 0 with only your
own id mapped, and kern says so before it starts: files of a box's other users stay out of reach.

As root, a bind mount is idmapped, as with Docker: the box's 1000 writes host uid 1000, and root
changes or removes that tree without `kern unshare`. A root with no `root:` row in `/etc/subuid` maps
a box's ids onto the host's own ids 1-65535; with a `root:` row, a box's other files (image layers, a
kept box's upper) carry that range, and `kern unshare` is how root reaches them.

## 39. After a reboot

Docker restarts a container with `restart: always` or `unless-stopped` at boot, because its daemon
starts at boot. kern has no daemon, and after a reboot nothing brings a stack back by itself.

The path is `kern compose <file> systemd`, which emits a unit, plus `loginctl enable-linger` for a
user unit so it starts without a login. The generated unit prints both commands in its header.

## 41. `runtime:`, answered by its value

* `runtime: nvidia` is honoured with NVIDIA's meaning: the box gets the GPUs its own
  `NVIDIA_VISIBLE_DEVICES` names (a `gpus:` or device reservation beside it wins). As for every GPU
  request, the operator grants it, with `--allow-device-grants` or `allow_gpu_grants = true` in
  their own `kern.toml`; a file cannot grant itself the card.
* Any other value (`runsc`, `kata`) asks for a different runtime. kern is the runtime, so it warns
  that the key is not applied: the workload needs the engine that ships it.

## 42. A key that is not a compose key

A service key outside the Compose specification is refused, as Docker refuses it
(`additional properties '<key>' not allowed`). A key one edit away from a known one gets a hint, with
hyphens and underscores folded first:

```
depend-on    -> did you mean `depends_on:`?
comand       -> did you mean `command:`?
enviroment   -> did you mean `environment:`?
enviroments  -> no hint (two edits)
```

A key that is in the specification but that kern does not act on is accepted with a warning, because
the file is valid and runs under Docker.

## 43. The default wiring

From two services up, kern gives each service its own network namespace on a bridge, as Docker
does: a port bound on `127.0.0.1` stays private to its service. A single-service stack, and
`--pod`, use one shared namespace. A file whose `networks:` separate two services gets a bridge per
network, each service attached only to its own networks' bridges, because one bridge would put them
back on one network.

The cost, whole `up -d`, warm images, medians of five (`scripts/wiring-cost.py`):

```
services     pod      bridge
   2       172 ms     190 ms  1.10x
   4       172 ms     195 ms  1.14x
   8       174 ms     202 ms  1.15x
```

Each veth peer is created directly in its target namespace, and the members' NATs are attached
concurrently; no service is released until every NAT is up.

On the neutral corpus (2026-09-11) the bridge default alone took the compatibility rate from 87 of
259 to 188 of 259: the 101 files that carried the shared-loopback note and nothing else.

## 44. An `external:` network between two projects

Under Docker a network declared `external: true` is shared with other projects: a proxy in one
compose file reaches the applications in another. kern does the same with `kern network
create|ls|inspect|rm`, and, as Docker does, requires the network to exist before a stack uses it:

```
docker compose config   renders the file, says nothing
docker compose up       network X declared as external, but could not be found
```

kern refuses at `up` too, and its `config` says so in advance.

Rootless, two stacks sit in sibling user namespaces, where the kernel refuses a shared bridge
(`EPERM`), so kern connects them with its peer relay. Each member gets an address
`127.1.<network>.<member>`, outside the `127.0.0.x` range of a stack's own peer aliases, and its
name is written into the other members' `/etc/hosts` when it joins and removed when it leaves.

Measured end to end: two stacks on one network read each other in both directions; after the
joiner's `down`, its name stops resolving in the other project and the network reports one member.

## 45. A uid switch makes a box unreadable until it execs

```
same uid in both arms, nothing between them but the flag:
  dumpable=1   open /proc/<pid>/ns/user   OK
  dumpable=0   open /proc/<pid>/ns/user   Permission denied (errno 13)
```

A credential change clears `PR_SET_DUMPABLE`, which makes `/proc/<pid>/ns/*` unreadable to every
caller until `execve`. A peer relay enters a box held at kern's pre-exec gate through those files, so
the box restores the flag right after its uid switch. Only kern's setup code runs in that interval,
and a later setuid `execve` recomputes the flag anyway.
