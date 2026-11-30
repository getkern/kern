# kern.toml

kern reads TOML from `~/.config/kern/kern.toml` and from compose files. Every key is spelled like its
CLI flag: if you know the flag, you know the key.

`KERN_CONFIG=<path>` picks another file for every command. `kern info` prints the file in effect, and
`kern validate <file>` checks one.

## Compose stacks: `[box.NAME]`

`kern compose stack.toml up` starts the boxes in `depends_on` order; a `docker-compose.yml` works too.
Every service runs detached.

```toml
[box.db]
image = "redis:7-alpine"

[box.api]
image      = "alpine:3.19"
command    = ["/bin/sh", "-c", "exec sleep 60"]
depends_on = ["db"]
ports      = ["127.0.0.1:8080:80"]
env        = ["LOG=debug"]
memory     = "512m"
restart    = true
health_cmd = "wget -qO- localhost/health"
```

Every key is its flag's long name, with `_` for `-`. Where the flag differs, it is in brackets:

| | keys |
|---|---|
| source | `image`, `rootfs`, `bind_rootfs` |
| command and order | `command`, `depends_on`, `depends_healthy`, `depends_completed` |
| filesystem | `workdir`, `read_only`, `tmpfs`, `volumes` (`-v`), `volumes_from`, `user`, `uid_range`, `hostname` |
| resources | `memory`, `cpus`, `cpuset` (`--cpuset-cpus`), `swap_max` (`--memory-swap-max`), `pids_limit`, `cpu_weight`, `io_weight`, `nice`, `mem_reservation` or `memory_reservation`, `shm_size` |
| network | `net`, `tun`, `ports` (`-p`), `networks`, `links`, `add_host`, `dns`, `dns_search`, `dns_opt` or `dns_options`, `ssh`, `ssh_key`, `port`, `expose` |
| security | `security_profile`, `cap_add`, `cap_drop`, `devices`, `init`, `labels`, `sysctls`, `ulimits` |
| environment | `env`, `env_file`, `secrets` |
| supervision | `restart`, `restart_max`, `stop_signal`, `stop_grace_period` (`--stop-timeout`), `timeout`, `health_cmd`, `health_interval`, `health_retries`, `health_timeout`, `health_start_period`, `health_start_interval`, `health_action` |
| images and logs | `pull` or `pull_policy`, `log_max_size`, `log_max_file`, `log_driver` (`none` keeps no log, as `--log-driver none`) |

`port` and `expose` have no flag: they say what a service listens on inside the shared pod, so a port
collision is refused before anything starts. `kern compose stack.toml config` prints on stderr what
each service will get, without starting it.

## `[kern]` settings

```toml
[kern]
publish_bind        = "127.0.0.1"  # a port with no address binds here
compose_memory_max  = "512m"       # memory ceiling per compose service
allow_device_grants = true         # compose stacks may use host devices
allow_gpu_grants    = true         # compose stacks may take GPUs, and no other device
sandbox_history     = "disk"       # keep the finished-sandbox lines across reboots
```

Every key can also be set from the command line, which checks the value before it writes the line:

```sh
kern config set log_max_size 10m    # write one key; a bad value is refused, nothing written
kern config get                     # every key, its value or -, and what it does (--json too)
kern config get log_max_size        # one value; exit 1 if it is not set, 3 if kern.toml does not parse
kern config unset log_max_size      # remove it: kern's default again
```

| Key | Default | What it does |
|---|---|---|
| `publish_bind` | every interface | address a port with no address binds: `"0.0.0.0"` or `"127.0.0.1"` |
| `privileged_port` | `"shift"` | a host port below 1024 that kern cannot bind: `"shift"` moves it (80 to 8080, 443 to 8443) and says so, `"refuse"` fails the box |
| `compose_memory_max` | the host's RAM | memory ceiling of a compose service; also caps a `mem_limit` that asks for more |
| `allow_device_grants` | `false` | compose stacks may use host devices |
| `allow_gpu_grants` | `false` | compose stacks may take the GPUs they ask for (`gpus:`, a `deploy` reservation, `runtime: nvidia`, an `nvidia.com/gpu` CDI name), and no other device |
| `compose_privileged` | `false` | compose `privileged: true`, and a Docker client's `Privileged`, are honoured |
| `net_pool` | `1` | NATs kept ready so a box starts without waiting for pasta; 0 to 8, about 29 MB each |
| `log_level` | | kern's own log level: `trace`, `debug`, `info`, `warn`, `error` |

The grant and privilege keys are read only from your own config, never from a file a stack names, so
a downloaded stack cannot grant itself anything. `publish_bind` and `compose_memory_max` are
ceilings: a stack cannot ask for more. `kern config set net_pool N` removes the ready NATs past the
new number at once, and `kern info` says how many are ready.

### Sandbox history

`sandbox_history` is where kern keeps one line per finished box (time, name, image, run time, exit
code, outcome, GPU; never the output). `kern sandbox history` and the Sandboxes tab of `kern top`
read it.

| value | where | kept |
|---|---|---|
| `"memory"` (the default) | `$XDG_RUNTIME_DIR/kern/history/` | until reboot |
| `"disk"` | `$XDG_DATA_HOME/kern/history/` (or `history_dir`) | across reboots |
| `"off"` | nothing new is written | |

`kern sandbox keep disk` (or `m` in the Sandboxes tab) writes this key and moves the lines already
kept. `kern sandbox keep` and `kern info` say where they are, and `kern sandbox clear` removes them.
Neither directory can be mounted into a box.

### Where kern keeps its data, and each part

```sh
kern config set data_dir /media/sd/kern
```

Volumes, kept boxes, builds, the sandbox history kept on disk, the local CA and bench results go in
`data_dir`, and the images in its `cache/`, instead of `~/.local/share/kern` and `~/.cache/kern`.
`kern config unset data_dir` puts them back. A part can have a disk of its own, ahead of `data_dir`:

| Key | What | Default |
|---|---|---|
| `images_dir` | images and their layers | `data_dir`'s `cache/`, or `~/.cache/kern` |
| `volumes_dir` | named volumes | `data_dir`'s `volumes/` |
| `logs_dir` | box logs | `data_dir`'s `logs/` |
| `history_dir` | the sandbox history kept on disk | `data_dir`'s `history/` |

```sh
kern config set images_dir  /mnt/nvme2/kern-images
kern config set volumes_dir /mnt/ssd3/kern-volumes
```

`kern info` says where each part is. In `kern top`, the Storage tab shows the same, and `m` moves a
part to another disk or path. One volume can also be put anywhere with
`kern volume create <name> --path <dir>` ([RESOURCES.md](RESOURCES.md)).

`set` makes the directory private (0700) and checks it first: it must be yours, writable by nobody
else, and keep file modes and symlinks, so a FAT or exFAT card is refused (format it ext4). A change
is refused while a box runs. What is at the old place stays there: `set` prints the `mv` that moves
it. kern does not move it on its own.

### Local names for compose services

```toml
[kern]
local_domains      = true  # compose up answers http://<service>.<project>.localhost (default true)
local_domains_port = 8780  # the port of those names (default 80 where allowed, else 8780)
```

When a compose service publishes a TCP port, `compose up` prints a name for it, e.g.
`web: http://web.shop.localhost:8780/`. A router of your user answers it on loopback and forwards by
the request's `Host` to the port the service published. `.localhost` resolves to this machine with
nothing to install.

| name | goes to |
|---|---|
| `<service>.<project>.localhost` | the service's published port: container port 80, else 8080, 3000, 8000, 5000, else the first |
| `<port>.<service>.<project>.localhost` | the published port of that container port |
| `<service>-2.<project>.localhost` | replica 2 |
| `<box>.kern.localhost` | a box by its own name, with a published port: `kern run -d -p ... --name web <image>`, or a service with `container_name` |
| `<service>.kern.localhost` | otherwise, the one running project that has that service; several are refused by name |

The router listens on port 80 where an ordinary user may bind it
(`net.ipv4.ip_unprivileged_port_start` at 80 or below), otherwise on the first free port from 8780 to
8789. It reaches only ports your boxes published, and exits a few seconds after the last box with a
published port. `local_domains = false` starts no router.

On Windows, the names answer from Windows through WSL's `localhost` forwarding for `curl.exe`;
Windows' own resolver does not resolve `<name>.localhost`, so send `Host: web.shop.localhost` to
`http://localhost:8780/` instead.

#### HTTPS for the local names: `kern proxy trust`

```
kern proxy trust     # once: https://<service>.<project>.localhost:8443/ answers, trusted by your browsers
kern proxy status
kern proxy untrust   # takes it out of every store it was put in, and deletes it
```

Without it the names answer `http://` only. `trust` makes a certificate authority of your own in
`~/.local/share/kern/local-ca/` that can sign names under `localhost` only, and adds it to your
user's Chrome and Firefox stores (not the system store; this needs NSS's `certutil`, and `trust` says
what to install). The router then also answers HTTPS on 443 where an ordinary user may bind it,
otherwise on the first free port from 8443 to 8452. Without the browser stores, use
`curl --cacert <ca.pem>`, `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE`.

On a Mac, `trust` adds the authority to your login keychain (run it in Terminal) and the URL has no
port. On Windows, run in PowerShell it also adds it to your Windows user's store.

### Logs and retention

```toml
[kern]
log_max_size             = "10m"  # every box's log rotates at this size (default 16m)
log_max_file             = 2      # files each box keeps, the active one included (default 2)
log_keep_ended           = "24h"  # the log of a box that ended goes after this long (default 7d)
log_driver               = "journald"  # json-file (default), local, journald, none
build_keep               = 200    # build records kept; older ones go when a build ends (default: all)
sandbox_history_max_size = "1m"   # the history rotates at this size, two files kept (default 1m)
sandbox_transcripts      = true   # keep the code SDK sandboxes ran and its output (default true)
sandbox_transcripts_max_size = "16m"  # the most they occupy; the oldest go past it (default 16m)
```

A box's own `--log-max-size` and `--log-max-file`, compose `logging: options`, and a stack's
`log_max_size` win over these, for boxes started after the change. Logs are on disk in `logs_dir`, so
a reboot keeps them. `log_driver = "journald"` also sends each line to the journal
(`journalctl -t <box>`) and keeps the file; where there is no journal such a box is refused. The log
of an ended box is removed after `log_keep_ended` when a box starts with `-d`; a kept box's log stays
until the box is removed. `kern prune` and `kern gc` remove ended logs at once. `30m`, `24h` and `7d`
are periods.

Sandbox calls through the SDKs and MCP write no log file. They leave the one-line history and a
transcript per call (`kern sandbox show`): up to 64 KiB of code and 256 KiB of each stream, kept where
the history is, mode 0600. Code and output can hold a secret: `sandbox_transcripts = false` keeps
none, and `kern sandbox clear` removes them.

`kern info` shows the values in force and where each comes from.

## Values

- A flag's argument is a quoted string: `memory = "512m"`. A switch is `true` or `false`. A
  repeatable flag is an array: `volumes = ["/data:/data:ro"]`.
- Unknown keys are ignored with a warning: check the file with `kern validate`.
- The file must be valid TOML. A duplicate key, `[kern]` twice, a broken header or a stray line is
  refused by line number, and the whole file is then not applied (boxes start on the defaults, with
  published ports on loopback). `[[kern]]` is refused: the settings are one table.
- Seccomp and the cgroup caps cannot be turned off from a config file.

## Limits for many boxes

`KERN_MAX_CONCURRENT=N` refuses a new box while `N` are running. `KERN_FLEET_MEMORY_MAX` and
`KERN_FLEET_PIDS_MAX` cap all boxes together, but only where boxes share `kern.slice` (as root, or on a
delegated slice); kern warns when they do not apply. Per-box `--memory` and `--pids-limit` are the
caps that hold everywhere.
