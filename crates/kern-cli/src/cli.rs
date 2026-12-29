//! Command parsing and dispatch.
//!
//! A tiny hand-rolled parser keeps the binary dependency-free. The roadmap target is a
//! `clap`-derive command enum + `match` dispatch (same shape, see .github/CONTRIBUTING.md).

use crate::commands;
use crate::error::Error;

/// Global runtime options that apply to any command. Reserved for future global flags (none today).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GlobalOpts;

/// What `kern proxy` does: see [`Command::Proxy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAction {
    Trust,
    Untrust,
    Status,
}

/// The parsed subcommand.
// `BoxRun` carries every `kern box` flag, so it dwarfs the unit variants - but a `Command` is built
// exactly once per process on the cold parse path, so boxing it would only add indirection for no
// runtime benefit.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq)]
pub enum Command {
    Version,
    /// `kern version --json` / `kern --version --json`: the binary's version and the schema of
    /// `kern top --json`, so a reader decides by a number whether it can read this kern.
    VersionJson,
    /// Bare `kern`: a short logo + tagline + the most-used commands (full list via `--help`).
    Banner,
    Help,
    /// `kern box <name> --plan`: print the ordered isolation step sequence (no privileges).
    BoxPlan {
        name: String,
        /// The `vcpu:`/`vgpio:`/`vdisk:` tokens on the command line. A preview that omits the
        /// hardware a profile hands over is not a preview of what will be created.
        profiles: Vec<String>,
        /// `--config <path>`, carried because the preview resolves those tokens. Without it the
        /// plan read a DIFFERENT kern.toml from the one the launch would use, and reported
        /// "no [[vcpu]] profile named 'slim'" for a profile sitting in the file that was passed.
        config: Option<String>,
        /// `--gpus <spec>` and `--device <cdi name>`, carried for the same reason the profiles are.
        ///
        /// They were DROPPED here, so the plan could not describe the box being planned: a box with
        /// no GPU flag previewed the whole host inventory as though it were getting one, and
        /// `--gpus device=0` previewed every card rather than the one it asked for. A preview that
        /// does not depend on the request is not a preview of the request.
        gpus: Option<String>,
        /// See `gpus`.
        device: Option<String>,
    },
    /// `kern box <name> (--rootfs <dir> | --image <ref>) [-d] [-- cmd...]`: run in a sandbox.
    BoxRun {
        /// `--rm`: leave no exit record behind, as Docker's `--rm` leaves no container.
        ///
        /// A BOX IS ALREADY THROWN AWAY: its scratch and its registry entry go at teardown, and the
        /// only residue is the transient `waitexit` breadcrumb `kern ps -a` reads for an hour. This
        /// flag drops that too, which is the whole difference between kern's default and Docker's
        /// flag. `kern wait` then has nothing to read, exactly as `docker wait` has nothing to read
        /// for a container that removed itself.
        rm: bool,
        name: String,
        /// Whether the command line NAMED the box (`--name` or the positional name), not the
        /// `box-<pid>` given in its place: a `--restart` unit must pin a generated name, which the
        /// next start would otherwise draw again (see `install_persistent_box`).
        name_given: bool,
        rootfs: Option<String>,
        image: Option<String>,
        /// `--pull <missing|never|always>`: registry-image fetch policy (see [`commands::PullPolicy`]).
        pull: commands::PullPolicy,
        /// INTERNAL `--copy-in <archive>` (repeatable, written by the Docker API): see
        /// [`commands::BoxRunArgs::copy_in`].
        copy_in: Vec<String>,
        /// `--security-opt seccomp-deny=kill|eperm` (see [`commands::BoxRunArgs::seccomp_deny_kill`]).
        seccomp_deny_kill: Option<bool>,
        /// `--security-opt seccomp-deny-extra=a,b` (see [`commands::BoxRunArgs::seccomp_deny_extra`]).
        seccomp_deny_extra: Vec<String>,
        /// `--security-opt nested-userns` (see [`commands::BoxRunArgs::nested_userns`]).
        nested_userns: bool,
        /// `--platform <os/arch>`: run that platform's image, through the kernel's binfmt handler
        /// when it is not this machine's (`docker run --platform`). `None`: this machine's.
        platform: Option<kern_oci::Platform>,
        command: Vec<String>,
        /// `--entrypoint <arg>` (repeatable): REPLACE the image's `ENTRYPOINT`.
        ///
        /// `None` when the flag is absent, which leaves the image's own entrypoint standing.
        /// `Some(list)` replaces it, and Docker's rule then applies: the image's `CMD` is discarded,
        /// because that default belonged to the entrypoint being replaced.
        ///
        /// REPEATABLE, one argv element per occurrence, because the two spellings kern must speak
        /// disagree: `docker run --entrypoint` takes a single executable, compose's `entrypoint:`
        /// takes a list. One occurrence is Docker's form; several express compose's exec form
        /// without a second flag or a quoting convention to get wrong.
        ///
        /// `Some(empty)` CLEARS the entrypoint: `--entrypoint ""`, which is compose's
        /// `entrypoint: []`. The distinction between absent and cleared is why this is an `Option`
        /// around a `Vec` and not a bare `Vec`.
        entrypoint: Option<Vec<String>>,
        detached: bool,
        read_only: bool,
        /// `-v src:dst[:ro]` (repeatable): host paths bind-mounted in.
        volumes: Vec<String>,
        /// `--volumes-from BOX[:ro|:rw]` (repeatable): every mount of another box.
        volumes_from: Vec<String>,
        /// `--mount type=…,src=…,dst=…[,ro]` (repeatable), ALREADY split into (source, target, ro).
        ///
        /// Apart from `volumes` because that one holds `-v` strings: turning these back into one is
        /// what destroyed a source containing a `:`, which is the case `--mount` exists to carry.
        mounts: Vec<(String, String, bool)>,
        /// `--env K=V` / `-e K=V` (repeatable): extra environment for the workload.
        env: Vec<String>,
        /// `--egress-allow d1,d2` (repeatable / comma-separated): outbound restricted to these domains.
        egress_allow: Vec<String>,
        /// `--egress-deny d,cidr` (repeatable / comma-separated): destinations refused even when the
        /// allowlist covers them. Alone, it implies `--egress-allow '*'`.
        egress_deny: Vec<String>,
        /// `--egress-secret host=H,header=N,env=VAR|file=PATH[,scheme=S]` (repeatable): a header
        /// the egress proxy adds to the box's plain-HTTP requests to H. The rule, never the value.
        egress_secret: Vec<String>,
        /// `--landlock-rw <path>` (repeatable): a Landlock write-allowlist (box RO except these paths).
        landlock_rw: Vec<String>,
        /// `--pod-bridge <ip>/<prefix>[@<n>]` (repeatable): join the pod through its bridge number
        /// `n` (0 when absent) with this address, once per network the box is on.
        pod_bridges: Vec<kern_isolation::BridgeAttach>,
        /// `--ip <addr>` (repeatable): extra IPv4 addresses this box's `lo` answers on, each a `/32`.
        /// Parsed into `Ipv4Addr` here rather than carried as a string, so a value that is not an
        /// address is refused before a box exists instead of failing where nothing can point at it.
        net_ips: Vec<std::net::Ipv4Addr>,
        /// `--apparmor <profile>`: a pre-loaded AppArmor profile the box enters on exec (Docker's
        /// `--security-opt apparmor=`). A missing/unloaded profile fails the box closed.
        apparmor: Option<String>,
        /// `--workdir <dir>` / `-w <dir>`: working directory inside the box.
        workdir: Option<String>,
        /// `--net`: share the host network namespace (outbound networking; no net isolation).
        share_net: bool,
        /// `--pod <name>`: join a pod's shared loopback network (reach peers by name).
        pod: Option<String>,
        /// `--network container:<box>`: live in that running box's network namespace (Docker's
        /// spelling, and compose `network_mode: service:`).
        net_container: Option<String>,
        /// `--ipc shareable` / `--ipc container:<box>`: a /dev/shm another box can join, or join
        /// that box's IPC namespace and /dev/shm (Docker's `ipc:`); `private`/`host` only note.
        ipc: Option<String>,
        /// `--uid-range`: map a sub-uid/gid range (apt/dpkg, www-data). Default maps only the caller.
        uid_range: bool,
        /// `--no-uid-range`: opt OUT of the range mapping an `--image` box gets by default.
        no_uid_range: bool,
        /// `--bind-rootfs`: bind the rootfs directly instead of an overlay (faster on slow-overlay
        /// kernels; source becomes mutable & shared).
        bind_rootfs: bool,
        /// `--privileged`: relax the seccomp filter so a NESTED `kern box` (or docker-in-docker-style
        /// workload) can create its namespaces. Rootless-only; refused as real host root.
        privileged: bool,
        /// `--oom-group`: an OOM kills every process in the box at once (see
        /// [`kern_isolation::set_whole_box_oom`]); without it, the process the kernel picks, as Docker.
        oom_group: bool,
        /// `--net none` / `--network none` said explicitly: no NAT, the box's own loopback only.
        /// Without it (and with no other network named), the box gets Docker's default: a NAT.
        net_none: bool,
        /// `--network-alias NAME` / `--net-alias NAME` (repeatable): Docker's network-scoped alias.
        network_aliases: Vec<String>,
        /// `--require-limits`: refuse to start (non-zero exit) if a requested/default resource cap
        /// cannot actually be enforced here, instead of running best-effort UNCAPPED with a warning.
        require_limits: bool,
        /// `--allow-uncapped`: explicitly accept running UNCAPPED on a host with no cgroup delegation,
        /// silencing the best-effort notice. Mutually exclusive with `--require-limits`.
        allow_uncapped: bool,
        /// `--security-profile <untrusted>`: a bundle of opt-in hardening (seccomp allowlist +
        /// cap-drop ALL + read-only) applied as a base that explicit flags override.
        security_profile: Option<commands::SecurityProfile>,
        /// INTERNAL (used by `kern build`): the read-only base's layers, ONE PER `--overlay-lower`,
        /// top first, used instead of `--rootfs`/`--image`. Paired with `--overlay-upper`.
        ///
        /// Repeated rather than `:`-joined because a layer path may contain a `:`: joined, a cache
        /// under `colon:cache` split into two layers that did not exist. argv is already a list.
        overlay_lower: Vec<String>,
        /// INTERNAL (used by `kern build`): a PERSISTENT overlay upper dir (the build layer) instead
        /// of the ephemeral scratch upper - so a build's writes accumulate across RUN steps.
        overlay_upper: Option<String>,
        /// INTERNAL `--layer-of <box>`: run on that KEPT box's layer, its anonymous volumes and the
        /// image it was created from, writing no record (see `commands::BoxRunArgs::layer_of`).
        layer_of: Option<String>,
        /// `--keep`: the box's writable layer survives its exit, and `kern start <name>` runs it
        /// again. See [`crate::keepbox`]. Without it a box leaves nothing behind, which stays the
        /// default.
        keep: bool,
        /// `--memory`/`-m`: hard memory ceiling in bytes (default cap if `None`).
        memory: Option<u64>,
        /// `--memory-swap-max`: swap allowance in bytes → `memory.swap.max` (v2, separate from
        /// `memory.max`; NOT Docker's combined mem+swap total). `None` → `0` (swap off).
        memory_swap_max: Option<u64>,
        /// `--cpus`: CPU cap in cores, K8s semantics (1.5 = 1½ cores; uncapped if `None`).
        cpus: Option<f64>,
        /// `--cpuset-cpus`: pin to specific CPUs (e.g. `"0-3"`, `"0,2,4"`). `None` → no pinning.
        cpuset: Option<String>,
        /// `-it`/`-t`: allocate a PTY so the box gets an interactive controlling terminal.
        tty: bool,
        /// `-i`: keep stdin open. A foreground box inherits it either way; a DETACHED one (`-di`,
        /// `-dit`) gets an stdin `kern attach` writes to, as `docker run -di` does.
        interactive: bool,
        /// `-p host:box` (repeatable): publish a box TCP/UDP port (or range) on a host port.
        ports: Vec<kern_isolation::PortMap>,
        /// `--add-host NAME:IP` (repeatable): extra `/etc/hosts` entries; `IP` may be `host-gateway`.
        add_hosts: Vec<(String, String)>,
        /// `--dns IP` (repeatable): the box's `nameserver` lines. Validated as IP literals HERE, so
        /// no later layer parses them and a typo is refused before anything is started.
        dns: Vec<String>,
        /// `--dns-search DOMAIN` (repeatable): the `search` line of the box's `/etc/resolv.conf`.
        dns_search: Vec<String>,
        /// `--dns-option OPT` (repeatable): the `options` line (e.g. `ndots:2`, `timeout:2`).
        dns_options: Vec<String>,
        /// `--log-max-size <size>`: how large the box's captured log may grow before it rotates.
        /// `None` leaves kern's default (16 MiB).
        log_max_size: Option<u64>,
        /// `--log-max-file <n>`: how many log files are kept IN TOTAL, active one included (Docker's
        /// `max-file` counting). `None` leaves kern's default (2: active plus one generation).
        log_max_file: Option<u32>,
        /// `--log-driver none`: the box's output is not kept (Docker's driver of that name).
        log_none: bool,
        /// `--log-driver journald`: every line also goes to the journal.
        log_journald: bool,
        /// A `--log-driver` was given: `[kern] log_driver` applies only when it was not.
        log_driver_given: bool,
        /// `--log-streams`: written by the Docker API server, never typed by hand. The log records
        /// which of its bytes came from stderr, so `docker logs` answers the two apart.
        log_streams: bool,
        /// `--memory-reservation <size>` → cgroup `memory.low`: a soft floor, never a cap.
        memory_reservation: Option<u64>,
        /// `--cpu-weight <n>` (1..=10000) → cgroup `cpu.weight`: relative CPU share under contention.
        cpu_weight: Option<u64>,
        /// `--secret SRC[:NAME]` / `NAME=value` / `NAME=-` (repeatable): deliver a secret to the box
        /// as `/run/secrets/NAME` (mode 0400) without it touching the image or the workload env.
        secrets: Vec<String>,
        /// `--secret-env <name>`: content from `KERN_SECRET_<name>`, never from argv.
        secret_envs: Vec<String>,
        /// `--secret-mode <octal>`: the mode every secret of this box is created with. Defaults to
        /// `secret::DEFAULT_SECRET_MODE` (0400); `kern compose` passes the Compose Specification's
        /// `0444` explicitly, because a secret only the owner can read is unreadable to every image
        /// that drops to a non-root user.
        secret_mode: libc::mode_t,
        /// `--ssh PORT`: run an in-box sshd, published on host `PORT` (→ box `:22`).
        ssh_port: Option<u16>,
        /// `--ssh-key FILE`: authorize this public key instead of generating a throwaway keypair.
        ssh_key: Option<String>,
        /// `--hostname NAME`: the box's UTS hostname (default: the box name).
        hostname: Option<String>,
        /// `--tun`: expose `/dev/net/tun` in the box (WireGuard / userspace VPN).
        tun: bool,
        /// `--device <vendor/class=name>`: the same card, named the way CDI names it.
        ///
        /// An ALIAS over `--gpus`, which is the plan's rule: the spec says which card a name
        /// means, the mounts come from discovery, and a test proves the two name the same nodes.
        device: Option<String>,
        /// `--runtime nvidia`: the GPUs the box's own `NVIDIA_VISIBLE_DEVICES` names, as NVIDIA's
        /// runtime grants them under docker.
        runtime_nvidia: bool,
        /// INTERNAL (build steps only): `--build-ssh-agent <socket>:<target>`, an SSH agent socket a
        /// `RUN --mount=type=ssh` reaches. See `buildmounts`.
        build_ssh_agents: Vec<(String, String)>,
        /// `--security-opt no-new-privileges[:true]`: no setuid program in the box raises its user.
        no_new_privs: bool,
        /// `--gpus <spec>`: hand the box NVIDIA GPUs, resolved from native discovery.
        ///
        /// DOCKER'S GRAMMAR, measured rather than assumed: a bare number is a COUNT, `device=N`
        /// is an index, and `all` is every card. This flag shipped reading the bare number as an
        /// index, which made `--gpus 2` mean card 2 where docker means two cards; a flag that
        /// carries docker's name and does something else is worse than one that is missing.
        /// A selection is satisfied whole or refused whole, so a box never starts with fewer
        /// cards than the command named.
        gpus: Option<String>,
        /// `--init`: run a built-in reaping init as box PID 1 (no zombies; forwards SIGTERM/SIGINT).
        init: bool,
        /// INTERNAL `--idle`: PID 1 runs nothing and waits for SIGTERM (`SandboxSpec::idle`). Written
        /// by `kern cp` for the box it starts on a stopped kept box's layer; not for users.
        idle: bool,
        /// `--pids-limit N`: cap the box's process/thread count (`pids.max`) - fork-bomb containment.
        pids_limit: Option<u64>,
        /// `--tmpfs PATH[:size]` (repeatable): mount a fresh tmpfs at PATH inside the box.
        tmpfs: Vec<String>,
        /// `--shm-size SIZE`: cap `/dev/shm`. `None` derives the cap from `--memory`, which is the
        /// bound the cgroup already enforces; this only overrides what the box is TOLD it has.
        shm_size: Option<u64>,
        /// `--ulimit NAME=SOFT[:HARD]` (repeatable), pre-resolved to `(RLIMIT_*, soft, hard)` so the
        /// sandbox layer does no parsing. `unlimited`/`-1` map to `RLIM_INFINITY`.
        ulimits: Vec<(i32, u64, u64)>,
        /// `--sysctl KEY=VALUE` (repeatable): namespaced kernel knobs set inside the box.
        sysctls: Vec<(String, String)>,
        /// `--label k=v` (repeatable): descriptive metadata recorded in the registry.
        labels: Vec<String>,
        /// `--restart-max <n>`: retry cap for the on-failure policy (0 = kern's default).
        restart_max: u32,
        /// `--def-hash <hex>`: fingerprint of the compose definition (drift detection).
        def_hash: Option<String>,
        /// `--stop-signal`: signal sent before the SIGKILL. `None` = not given, which lets the
        /// image's own `STOPSIGNAL` decide (Docker's rule); neither means `SIGTERM`.
        stop_signal: Option<i32>,
        /// `--stop-timeout <secs>`: grace before the SIGKILL.
        stop_grace: u64,
        /// `--user UID[:GID]` / `-u`: drop to this uid/gid inside the box before the command runs.
        run_as: Option<String>,
        /// `--group-add <name|gid>` (repeatable): an extra supplementary group, docker's flag.
        group_add: Vec<String>,
        /// `--cap-add CAP` (repeatable): keep a capability kern would otherwise drop (or `ALL`).
        cap_add: Vec<String>,
        /// `--cap-drop CAP` (repeatable): drop an extra capability (or `ALL`).
        cap_drop: Vec<String>,
        /// `--restart [policy]`: restart policy for a detached box (see `commands::RestartPolicy`).
        restart: commands::RestartPolicy,
        /// `--health-cmd <cmd>`: shell command run periodically in the box (exit 0 = healthy).
        health_cmd: Option<String>,
        /// `--health-cmd-argv <arg>` (repeatable): the same check in Docker's `CMD` exec form - one
        /// argv element per occurrence, run with NO shell.
        health_cmd_argv: Vec<String>,
        /// `--health-interval <sec|duration>`: MILLISECONDS between health checks (default 30 s).
        health_interval_ms: u64,
        /// `--health-retries <n>`: consecutive failures before a box is marked unhealthy (default 3).
        health_retries: u32,
        /// `--health-start-period <sec>`: initial grace where a failing check keeps "starting" (0).
        health_start_period: u64,
        /// `--health-start-interval <sec|duration>`: probe THIS often (MILLISECONDS) while inside the
        /// start period (0 = use the steady interval throughout). Docker 25+'s `StartInterval`.
        health_start_interval_ms: u64,
        /// `--health-timeout <sec>`: kill a single check that runs longer than this (0 = no timeout).
        health_timeout: u64,
        /// `--health-action <restart|stop|none>`: what to do when a box turns unhealthy.
        health_action: Option<String>,
        /// `--env-file <file>` (repeatable): read `K=V` lines from a file into the box's environment.
        env_file: Vec<String>,
        /// `--env-file-compose <file>` (internal, repeatable): a compose service's `env_file:`.
        env_file_compose: Vec<String>,
        /// `--timeout <sec>`: stop the box automatically after this many seconds (0 = no timeout).
        ///
        /// N is when the SIGTERM lands, NOT when the process is gone: a workload that ignores it
        /// gets a fixed 2 s grace and then a SIGKILL, so the wall-clock is N+2 in that case. This is
        /// `docker stop`'s shape and it is deliberate, but it was never written down and never
        /// timed, so `--timeout 30` in a CI job that budgets exactly 30 s would overrun. The 2 s
        /// here is the foreground watchdog's own (`commands::mod`), unrelated to `--stop-timeout`,
        /// which defaults to 10 and governs `kern stop`.
        timeout: u64,
        /// `--nice <n>`: scheduling niceness (-20..19) for the box workload.
        nice: Option<i64>,
        /// `--io-weight <n>`: cgroup v2 `io.weight` (1..10000) - relative I/O priority.
        io_weight: Option<u64>,
        /// `--config <path>`: a specific `kern.toml` for this invocation (else the default / `KERN_CONFIG`).
        config: Option<String>,
        /// `--show-config`: print the resolved box configuration and exit (no run).
        show_config: bool,
        /// `--quiet` / `-q`: suppress the foreground status panel, and the pull progress of an image
        /// not yet cached (Docker's `run -q`).
        quiet: bool,
        /// `--verbose`: expand the one-line summary into the full isolation posture panel.
        verbose: bool,
        /// Resource-profile tokens (`vcpu:name` …) given before the command; applied to the box's
        /// caps (see `kern.toml`). Empty when none.
        profiles: Vec<String>,
    },
    /// `kern exec <name> [-it] [-u <user>] [--env K=V] [--workdir <dir>] [--] [cmd...]`: run a
    /// command in a box.
    Exec {
        name: String,
        command: Vec<String>,
        env: Vec<String>,
        workdir: Option<String>,
        /// `-it`/`-t`/`-i`: allocate an interactive PTY for the exec'd command.
        tty: bool,
        /// `-u`/`--user <user[:group]>`: run as this account of the BOX, each half a name or a number.
        /// `None` is box root.
        user: Option<String>,
        /// `-d`/`--detach`: start the command and return, its output discarded, as `docker exec -d`.
        detach: bool,
        /// `--isolate[-share-net]` / `--isolate-workspace P[:ro|:overlay]`: the command in a session
        /// nested in the box (see `nestedplan`), as the JSON `KERN_EXEC_ISOLATE` carries.
        isolate: Option<String>,
    },
    /// `kern stop <name>... | --all`: stop running box(es) by name, or every running box.
    Stop {
        names: Vec<String>,
        all: bool,
        /// `-t/--timeout N`: seconds before the kill, for this stop, as `docker stop -t`. `None`
        /// keeps each box's own `--stop-timeout`.
        grace: Option<u64>,
        /// `kern kill`: a named box that is not running is an error, as `docker kill` answers
        /// "is not running" where `docker stop` succeeds.
        kill: bool,
    },
    /// `kern kill -s SIGNAL <name>... | --all`: SIGNAL to each box's init, as `docker kill -s`
    /// sends it to the container's PID 1. The box is not stopped by kern: its init decides. A
    /// `kern kill` without `-s`, or with `-s KILL`, is a [`Command::Stop`] with no grace.
    Signal {
        names: Vec<String>,
        all: bool,
        signal: i32,
    },
    /// `kern pause <name>... | --all` / `kern unpause …`: freeze / thaw running box(es).
    Pause {
        names: Vec<String>,
        all: bool,
        freeze: bool,
    },
    /// `kern attach <name>`: stream a detached box's output live (Ctrl-C detaches).
    Attach {
        name: String,
    },
    /// `kern cp <src> <dst>`: copy a file between the host and a box (one side is `<box>:<path>`).
    Cp {
        src: String,
        dst: String,
        /// `-L`/`--follow-link`: copy what a symlink SRC points to, not the link.
        follow: bool,
    },
    /// `kern pull <image>`: fetch an OCI image into the cache. `--dest <dir>` extracts a rootfs
    /// instead.
    Pull {
        image: String,
        dest: Option<String>,
        /// `--platform os/arch`: fetch a specific arch from a multi-arch index (default: this host).
        platform: Option<String>,
        /// `-q`/`--quiet`: print the reference and nothing else.
        ///
        /// A FLAG THAT PARSES AND DOES NOTHING IS THE ONE THING THIS CLI REFUSES ELSEWHERE, and
        /// it was added to the accepted list without being carried anywhere. It suppresses the
        /// three orientation lines (`run it:`, `cached at`, the refresh hint), which are for a
        /// person at a terminal, and keeps the reference, which is what a script reads.
        quiet: bool,
    },
    /// `kern push <local-ref> [as <remote-ref>]`: publish a cached image to a registry.
    Push {
        local: String,
        remote: Option<String>,
    },
    /// `kern tag <src> <dst>`: give a cached image a second name (build→tag→push).
    Tag {
        src: String,
        dst: String,
        /// `--platform <os/arch>`: the source is that platform's entry of the image.
        platform: Option<kern_oci::Platform>,
    },
    /// `kern commit <box> <image>`: snapshot a running box's filesystem into a reusable local image
    /// (warm sessions: bake an expensive setup once, start the next box warm).
    Commit {
        box_ref: String,
        image: String,
    },
    /// `kern build -t <name> [-f Dockerfile] [--build-arg K=V] [<context>]`: build a local image
    /// from a Dockerfile subset.
    Build {
        /// `--check`: parse the Dockerfile, report what kern does with every instruction, and build
        /// nothing. `compose config`'s sibling for a Dockerfile.
        check: bool,
        /// The FIRST `-t`: the name the build itself is stored under.
        tag: Option<String>,
        /// Every LATER `-t`, applied to the finished image as an alias. Docker takes one `-t` per
        /// name and applies them all; kern kept only the last and said nothing, so a CI line like
        /// `build -t repo:$VERSION -t repo:latest .` produced `:latest` alone and the `push
        /// repo:$VERSION` that followed it failed on an image that had never been named.
        extra_tags: Vec<String>,
        file: Option<String>,
        context: String,
        build_args: Vec<String>,
        quiet: bool,
        /// `--target <stage>`: stop at that stage of a multi-stage Dockerfile (compose's
        /// `build.target:`).
        target: Option<String>,
        /// `--secret id=...[,src=...|,env=...]`, repeatable: what `RUN --mount=type=secret` reads.
        secrets: Vec<String>,
        /// `--ssh default|<id>[=...]`, repeatable: what `RUN --mount=type=ssh` reaches.
        ssh: Vec<String>,
        /// `--no-cache`: reuse no layer, and start every `type=cache` mount empty.
        no_cache: bool,
        /// `--platform <os/arch>`, as many as given: the platforms to build for (none: this machine).
        platforms: Vec<String>,
        /// `--build-context name=<dir>|docker-image://<ref>`, as many as given (buildx's flag).
        build_contexts: Vec<String>,
    },
    /// `kern pod create <name> [--no-outbound] [--no-uid-range] [--bridge <cidr>]` / `pod ls` / `pod rm
    /// <name>`: a pod is a shared network, either one namespace or one bridge.
    /// `kern pod __record`: one network record of a pod on a bridge, its hosts on stdin (hidden).
    PodRecord {
        pod: String,
        network: String,
        bridge: u8,
        prefix: u8,
        internal: bool,
    },
    PodCreate {
        name: String,
        outbound: bool,
        /// `--uid-range`: the caller asking in as many words, so an unmet request is REPORTED.
        /// Distinct from the default, which attempts the same mapping and degrades silently.
        uid_range: bool,
        /// `--no-uid-range`: opt OUT of the range the pod now maps by default. Single-uid is the
        /// tighter map, and it is a choice to make deliberately rather than to arrive at because a
        /// flag was forgotten.
        no_uid_range: bool,
        /// `--bridge <cidr>` (repeatable): hold a bridge instead of a shared loopback, so every
        /// member gets its own network namespace and its own `127.0.0.1` while still reaching its
        /// peers. A second `--bridge` is a second network (`kbr1`), joined with `--pod-bridge ..@1`.
        bridges: Vec<String>,
    },
    PodList {
        /// `--json`: the same scan as the table, machine-readable. Every read verb takes it; a verb
        /// that does not is a hole a script falls into, and it falls into it by parsing a table.
        json: bool,
    },
    PodRemove {
        names: Vec<String>,
    },
    /// `kern network create <name>` / `network ls [--json]` / `network rm <name>`: a network shared
    /// BETWEEN projects, which is what `networks: {x: {external: true}}` in a compose file names.
    ///
    /// EXPLICIT, LIKE DOCKER'S. `docker compose up` refuses a file naming an external network that
    /// does not exist, and so does kern: inferring it would turn a typo in a network name into a
    /// second, empty network whose members resolve nothing, which is the failure the key exists to
    /// prevent.
    NetworkCreate {
        name: String,
    },
    NetworkList {
        /// `--json`: the same scan as the table, machine-readable, like every other read verb here.
        json: bool,
    },
    /// `network inspect <name>`: one network's subnet and its live members.
    NetworkInspect {
        name: String,
        json: bool,
        /// `-f`/`--format`: the Docker keys kern has a true value for (`.Name`, `.IPAM.Config`,
        /// `.Containers`). Any other is refused rather than rendered empty.
        format: Option<String>,
    },
    NetworkRemove {
        names: Vec<String>,
    },
    /// `kern network connect [--alias A] <network> <box>`: a running box joins another network of
    /// its pod, as `docker network connect`.
    NetworkConnect {
        network: String,
        name: String,
        aliases: Vec<String>,
    },
    /// `kern network disconnect <network> <box>`: a running box leaves one network of its pod.
    NetworkDisconnect {
        network: String,
        name: String,
    },
    /// Hidden: the pod namespace holder process (spawned by `pod create`, not user-facing).
    PodHolder,
    /// Hidden: make the prepared networks of one kind (`single`/`range`), started in the background
    /// by a box that took one (see `netpool`).
    NetpoolFill {
        kind: String,
    },
    /// Hidden: every volume's size, for `kern top`, which measures in a child so the walk never
    /// blocks a frame (see `tui::VolumeSizer`).
    VolumeSizes,
    /// Hidden: a file operation of `kern compat opensandbox` inside a running box (`osbfs`).
    OsbFs {
        args: Vec<String>,
    },
    /// Hidden: a TCP connection inside a running box, handed over stdin (`osbfs::connect_main`).
    OsbConnect {
        args: Vec<String>,
    },
    /// Hidden: replace a running box's egress lists and secrets (`egress::set_live_verb`).
    EgressSet {
        args: Vec<String>,
    },
    /// Hidden: attach pasta to a throwaway namespace and exit with what happened (installer).
    PastaProbe,
    /// `kern __lima-notices`: see [`crate::limanotices`].
    LimaNotices {
        args: Vec<String>,
    },
    /// Hidden: check a release file's signature with this binary's keys (`install.ps1` updates).
    VerifyRelease {
        args: Vec<String>,
    },
    /// Hidden: owns a `--no-pod` stack's peer relays until killed. Argument is the stack's
    /// runtime directory, where the plan file lives.
    RelayHolder {
        dir: String,
    },
    /// Hidden: the local router behind `<service>.<project>.localhost` (`crate::localrouter`).
    LocalRouter,
    /// Hidden: the port of those names, for `kern.exe doctor` (`crate::localrouter::port_verb`).
    RouterPort,
    /// `proxy trust|untrust|status`: HTTPS for the `.localhost` names (`crate::localtls`).
    Proxy {
        action: ProxyAction,
    },
    /// Hidden: the local CA's name and certificate, for `kern.exe` (`crate::localtls::print_authority`).
    LocalCa,
    /// `__launcher`: run commands handed over from outside the user manager's tree (see `launch`).
    Launcher,
    /// Hidden: `kern wait`, also for a box that has just gone with `--rm`, for kern's Docker API
    /// (`commands::wait_removed`).
    WaitRemoved {
        name: String,
    },

    /// `compat docker ...`: run a command with `docker` answered by kern, or manage the `docker`
    /// links kern made (`crate::dockershim`).
    Compat {
        args: Vec<String>,
    },
    /// `unshare [--] [CMD...]`: run CMD (default: the caller's shell) as uid 0 of a user namespace
    /// with the ids a box's files carry on disk (`crate::unshare`).
    Unshare {
        cmd: Vec<String>,
    },
    /// Hidden: inotify on a sandbox workspace directory for an SDK (`crate::dirwatch`).
    WatchDir {
        root: String,
        rel: String,
        recursive: bool,
    },
    /// Hidden: the re-exec'd egress filtering proxy (spawned by `--egress-allow`, not user-facing).
    EgressProxy {
        sock: String,
        allow: String,
        deny: String,
        /// The pipe the launcher wrote the `--egress-secret` rules into.
        secrets_fd: Option<i32>,
    },
    /// Hidden: a build step's SSH agent proxy (spawned by `RUN --mount=type=ssh`).
    BuildSshProxy {
        listen: String,
        upstream: String,
    },
    /// Hidden: the re-exec'd egress box-netns pump (spawned by `--egress-allow`, not user-facing).
    /// `read_fd` is an inherited pipe from box_run over which the box init pid arrives (the pump is
    /// spawned in the HOST pid namespace, before box_run makes the box's pid namespace, so it cannot be
    /// told the pid at spawn time; delivering it over a pipe keeps the pump out of the box pidns).
    EgressPump {
        read_fd: i32,
        box_port: u16,
        sock: String,
        /// Write end of the readiness pipe: the pump writes one byte once it is listening inside
        /// the box. `-1` when the launcher passed none, which is how an older launcher behaves.
        ready_fd: i32,
    },
    /// `kern search <query> [--json]`: search Docker Hub for images.
    Search {
        query: String,
        json: bool,
    },
    /// `kern images [--json]`: list pulled (cached) images.
    Images {
        json: bool,
        /// `--digests`: a DIGEST column, each image's repository digest (Docker's flag).
        digests: bool,
        /// `--filter reference=<pattern>` / `--filter dangling=<bool>`, repeatable and ANDed. The
        /// two keys kern's cache can answer; any other is refused at parse time by name. A
        /// positional `images <repo>` lands here too, as `reference=<repo>`.
        filters: Vec<(String, String)>,
        /// `--format T`: one line per image through a Go-style template. The fields the cache
        /// holds and no others; an unknown token is refused rather than rendered empty.
        format: Option<String>,
    },
    /// `kern image history <image> [--json] [--no-trunc] [-q]`: the steps an image was made of,
    /// newest first, as `docker history` lists them.
    ImageHistory {
        image: String,
        json: bool,
        no_trunc: bool,
        quiet: bool,
        /// `--platform <os/arch>`: that platform's entry of the image, as `docker history --platform`.
        platform: Option<kern_oci::Platform>,
    },
    /// `kern rmi <image>...`: remove cached images by ref (or sanitized stem), reclaiming any layers
    /// left referenced by no other image.
    Rmi {
        images: Vec<String>,
        /// `-f`: remove an image a stopped box uses, as `docker rmi -f`; never a running one's.
        force: bool,
    },
    /// `kern save <image>... [-o file]`: export cached images to one `docker load`-compatible tar.
    Save {
        images: Vec<String>,
        out: Option<String>,
    },
    /// `load --from-docker <image>...`: images out of Docker's own engine (`docker save`).
    LoadFromDocker {
        images: Vec<String>,
    },
    /// `kern load [-i file]`: import an image from a `docker save`-format tar (file or stdin).
    Load {
        input: Option<String>,
    },
    /// `kern builds [<tag>] [--status S] [-n N] [--json]`: list past builds (build history - the
    /// `docker buildx history` analogue), optionally filtered by tag substring / outcome / count.
    Builds {
        json: bool,
        filter: Option<String>,
        status: Option<String>,
        limit: Option<usize>,
    },
    /// `kern build logs <id>`: print a past build's captured transcript.
    BuildLogs {
        id: String,
    },
    /// `kern build inspect <id> [--json]`: full detail for one past build.
    BuildInspect {
        id: String,
        json: bool,
    },
    /// `kern build rm <id>...`: delete build-history records.
    BuildRm {
        ids: Vec<String>,
    },
    /// `kern build prune [--keep N]`: keep the N newest build records, delete the rest.
    BuildPrune {
        keep: usize,
    },
    /// `kern ps [-a] [--json]`: list running boxes (`-a`/`--all` also lists recently-exited ones).
    ///
    /// The exited rows are DETACHED boxes only, and that is a consequence rather than a policy: the
    /// exit note is written by the detached supervisor, and a foreground box has none. Measured
    /// 2026-09-20, the discriminant is foreground/detached and NOT the exit status: a `-d` box
    /// exiting 0 is listed, a foreground box exiting 7 is not. Docker lists both, and matching it
    /// would mean one row per SDK call, since `run_code` runs a box in the foreground.
    Ps {
        json: bool,
        quiet: bool,
        /// `-a`/`--all`: also list RECENTLY exited boxes (from the `waitexit` breadcrumb), not only the
        /// running ones. Unlike Docker's `ps -a`, these are transient: reaped by `gc` (and past a display
        /// window), they do NOT hold the box name, and may disappear - kern keeps no durable store.
        all: bool,
        filters: Vec<(String, String)>,
        format: Option<String>,
        /// `--no-trunc` and `--last N`: how the listing is PRESENTED, as opposed to which boxes it
        /// holds. See [`commands::PsView`].
        view: commands::PsView<'static>,
    },
    /// `kern sandbox ls|history|stats`: the SDK and MCP sandboxes, live and finished.
    Sandbox(crate::history::SandboxCmd),
    /// `kern sandbox run|create|exec|rm`: a sandbox from the shell.
    SandboxCli(crate::sandboxcli::Verb),
    /// `kern browser NAME`: a browser for AI agents, in a kern container.
    Browser(crate::browsercli::Verb),
    /// `kern stats [--json] [name...]`: per-box memory + CPU (all boxes, or just the named ones).
    Stats {
        json: bool,
        names: Vec<String>,
    },
    /// `kern logs <name>`: print a box's captured output.
    Logs {
        name: String,
        tail: Option<usize>,
        follow: bool,
        /// Prefix each line with the recorded time of the mark it falls after. See
        /// `boxlog::MARK_EVERY` for why that is a bucket and not a per-line instant.
        timestamps: bool,
        /// `--since` / `--until` as unix nanoseconds: show only lines the index places inside the
        /// window. A line the index cannot place is KEPT (see `boxlog::Stamper::window`).
        window: (Option<u64>, Option<u64>),
        /// `--frames`: written by the Docker API server, never typed by hand. Docker's multiplexed
        /// frames, stdout and stderr apart for a box started with `--log-streams`.
        frames: bool,
    },
    /// `logs --all`: every box's output in one stream, ordered by time. See `logview::print_all`.
    LogsAll {
        tail: Option<usize>,
        follow: bool,
        timestamps: bool,
        window: (Option<u64>, Option<u64>),
    },
    /// `kern inspect <name> [--json]`: full detail for one running box (identity + resources).
    Inspect {
        name: String,
        json: bool,
        /// `--format <go template>`: Docker's, for the field set kern can answer truthfully.
        format: Option<String>,
        /// `--platform <os/arch>`: an image's entry for that platform, as `docker image inspect
        /// --platform` picks it.
        platform: Option<kern_oci::Platform>,
    },
    /// `kern prune`: garbage-collect leftover logs/health/registry files of boxes no longer running.
    Prune,
    /// `container prune [-f]`: remove every stopped box, as `docker container prune`.
    ContainerPrune {
        force: bool,
        bytes: bool,
    },
    /// `kern gc [--images]`: `prune` + optionally reclaim the pulled-image cache.
    Gc {
        images: bool,
    },
    /// `kern doctor`: preflight - will boxes run here, and which optional features are available?
    Doctor,
    /// `doctor --apparmor-profile`: write the shipped AppArmor profile to stdout and exit.
    DoctorApparmorProfile,
    /// `kern info`: compact runtime + host snapshot.
    Info,
    /// `kern bench [--rootfs R] [--bind-rootfs] [-n N]`: time N box start→exit cycles.
    Bench {
        rootfs: Option<String>,
        /// `--image <ref>`: bench an OCI image instead of a prepared directory. Every other verb
        /// that needs a filesystem takes `--image`; bench took only `--rootfs`, so the one command
        /// the README tells a newcomer to run was the one command that needed two others first.
        image: Option<String>,
        /// `--bind-rootfs`: bench the bind path instead of the overlay, the same choice `kern box`
        /// offers. bench accepted this flag and dropped it, so on a host where the overlay mount is
        /// the cost (22 ms on the Arduino UNO Q's Android kernel, 0.1 ms on x86) it reported the
        /// overlay number for a run the user believed was measuring the bind. A benchmark that
        /// silently measures something other than what was asked is worse than one that refuses.
        bind_rootfs: bool,
        count: u32,
        /// `--compare docker|podman`: the same image and command with that runtime, paired run by
        /// run. Only when asked: kern never starts another runtime on its own.
        compare: Option<String>,
        /// `--json`: the report as one JSON object (also saved under the data directory).
        json: bool,
    },
    /// `kern recover`: clean up stale registry entries / orphaned scratch of dead boxes.
    Recover,
    /// `kern start <name>...`: run a `--keep` box again, on the writable layer it left behind. See
    /// [`crate::keepbox`].
    Start {
        names: Vec<String>,
        /// `-a/--attach`: follow the box's output after the start and exit with its code.
        attach: bool,
    },
    /// `kern restart [-t N] <name>...`: stop a kept box and start it again (see
    /// [`commands::restart`]).
    Restart {
        names: Vec<String>,
        grace: Option<u64>,
    },
    /// `kern create [OPTIONS] IMAGE [COMMAND] [ARG...]`: a kept box recorded and not started.
    Create {
        name: String,
        image: String,
        /// The `kern box` command line recorded for `kern start`.
        argv: Vec<String>,
    },
    /// `kern export <box> [-o file]`: the box's filesystem as a tar.
    Export {
        name: String,
        out: Option<String>,
    },
    /// `kern rm <name>...`: remove a stopped `--keep` box - its layer and its record.
    Rm {
        names: Vec<String>,
        /// `-f`/`--force`: stop a running box first, as `docker rm -f` does.
        force: bool,
    },
    /// `kern rename <old> <new>`: give a running box a new name.
    Rename {
        old: String,
        new: String,
    },
    /// `kern port <box> [<container-port>[/tcp|/udp]]`: the host address serving a running box's
    /// port, or every mapping it has. `docker port`, for one box rather than a stack.
    Port {
        name: String,
        /// `None` lists every mapping, as `docker port <container>` with no port does.
        container_port: Option<String>,
    },
    /// `kern port-forward <box> [--address A] [LOCAL:]BOX_PORT...`: a running box's port on this
    /// machine, for as long as the command runs (see `portfwd`).
    PortForward {
        name: String,
        address: String,
        specs: Vec<String>,
    },
    /// `kern update <box> [--memory M] [--cpus N] [--pids-limit P]`: change a running box's caps live.
    Update {
        name: String,
        memory: Option<u64>,
        cpus: Option<f64>,
        pids: Option<u64>,
        /// `--timeout N`: the box ends N seconds from now (0: no deadline).
        timeout: Option<u64>,
    },
    /// `kern wait <box>...`: block until each box exits, print its exit code.
    Wait {
        names: Vec<String>,
    },
    /// `kern diff <box>`: list filesystem changes vs the box's image.
    Diff {
        name: String,
        /// `--json`: `[{"change":"C","path":"/etc/hosts"}]`. The human form prints `C /etc/hosts`,
        /// which a script has to split on the first space, and a box-controlled filename is exactly
        /// the input that makes that split wrong.
        json: bool,
    },
    /// `kern <verb> --help`: the slice of the full reference describing that verb.
    HelpFor(String),
    /// `kern events`: stream box lifecycle events (start/die/rename) until interrupted.
    Events,
    /// `kern history [-n N]`: recent boxes (from their captured logs).
    History {
        count: usize,
    },
    /// `kern login [registry] [--username U]`: store registry credentials for private-image pulls.
    Login {
        registry: Option<String>,
        username: Option<String>,
        /// `-p/--password <value>`: the password on the command line, where `ps` can read it.
        /// Docker's own help deprecates it; kern accepts it and says what it costs.
        password: Option<String>,
        /// `--password-stdin`: read the password from stdin with no prompt, which is the form every
        /// CI pipeline uses (`… get-login-password | kern login -u AWS --password-stdin <reg>`).
        password_stdin: bool,
    },
    /// `kern logout [registry]`: remove stored registry credentials.
    Logout {
        registry: Option<String>,
    },
    /// `kern completions <bash|zsh|fish>`: print a shell-completion script.
    Completions {
        shell: String,
    },
    /// `kern top`: live auto-refreshing box monitor.
    Top,
    /// `kern top <name>`: the processes of one box, `ps -ef`'s columns, as `docker top` prints them.
    TopBox {
        name: String,
    },
    /// `kern top --json [--tab LIST] [--stream [--interval S]]`: the same frames as JSON, one a line.
    TopJson {
        tabs: Vec<usize>,
        stream: bool,
        interval_ms: u64,
    },
    /// `kern compose <file> [up|down] [--no-pod] [-d]`: bring up (or tear down) a stack of boxes in
    /// dependency order. `up` auto-creates a pod so services reach each other by name (`--no-pod`
    /// opts out); `down` stops the boxes and removes the pod. `-d`/`--detach` returns as soon as the
    /// stack is up; without it, an `up` ON A TERMINAL streams the stack's logs the way `docker
    /// compose up` does, and Ctrl-C stops the stack (see [`Command::Compose::detach`]).
    Compose {
        /// One or more compose files, merged left-to-right (`-f base -f override`).
        files: Vec<String>,
        /// Which compose verb to run (see [`commands::ComposeAction`]).
        /// `--pull <always|missing|never>`: overrides every service's `pull_policy:` for this
        /// invocation, which is what `docker compose run --pull=never` means.
        pull: Option<String>,
        /// `-t/--timeout <secs>` on `stop`/`down`/`restart`: the grace before the SIGKILL.
        stop_timeout: Option<u64>,
        /// `kill -s <SIGNAL>`: what `compose kill` sends (default SIGKILL, the kill with no grace).
        kill_signal: Option<i32>,
        /// `--ignore-pull-failures`: a registry that cannot serve an image ends the image, not the run.
        ignore_pull_failures: bool,
        /// `build --build-arg K=V`, repeatable: forwarded to every service built by this invocation.
        build_args: Vec<String>,
        /// `--build` / `--no-build` on `up`: see [`commands::BuildPolicy`].
        build_policy: commands::BuildPolicy,
        /// `run --name <n>`: the one-off's box name.
        run_name: Option<String>,
        /// `run --entrypoint <cmd>`: replaces the image's entrypoint for this run.
        run_entrypoint: Option<String>,
        /// `run -e KEY=VALUE`, repeatable: environment for this one-off, over the service's own.
        run_env: Vec<String>,
        /// `run -v SRC:DST[:ro]`, repeatable: a mount for this one-off, beside the service's own.
        run_volumes: Vec<String>,
        /// `up --scale SERVICE=NUM` (repeatable): that many replicas of the service.
        scale: Vec<String>,
        /// `port --index N` / `exec --index N`: the replica N of the service named.
        index: Option<u32>,
        /// `run --user <uid[:gid]>`: the identity this one-off runs as.
        run_user: Option<String>,
        /// `down --rmi <local|all>`: `Some(false)` removes the images this file BUILDS, `Some(true)`
        /// every image it names.
        rmi: Option<bool>,
        /// `up --force-recreate` / `up --no-recreate`: the override of the drift comparison that
        /// decides which running services `up` leaves alone. See [`commands::RecreatePolicy`].
        recreate: commands::RecreatePolicy,
        /// `up -V/--renew-anon-volumes`: discard the anonymous volumes of the services this `up`
        /// starts, instead of carrying the previous run's contents into them.
        renew_anon_volumes: bool,
        /// `logs -t/--timestamps`.
        log_timestamps: bool,
        /// `logs --since` / `--until`, as unix nanoseconds.
        log_window: (Option<u64>, Option<u64>),
        /// `logs --no-log-prefix`: no `=== <service> ===` heading between services' blocks.
        no_log_prefix: bool,
        action: commands::ComposeAction,
        no_pod: bool,
        /// `--bridge`: wire the stack the way Docker does. Each service keeps its OWN network
        /// namespace, and therefore its own `127.0.0.1`, and they meet on a bridge the pod holds.
        /// One `veth` per service instead of a TCP relay per ordered pair per port.
        bridge: bool,
        /// `--allow-privileged`: the operator's half of a file's `privileged: true`.
        allow_privileged: bool,
        /// `--pod`: keep one shared namespace even when the file expresses segregation.
        force_pod: bool,
        /// `--allow-device-grants`: see [`commands::ComposeOpts::allow_device_grants`]. CLI-only on
        /// purpose, so a compose file cannot grant itself the hardware it names.
        allow_device_grants: bool,
        /// `-d`/`--detach`: return as soon as the stack is up, instead of streaming its logs.
        ///
        /// THE FLAG USED TO DO NOTHING. `up` always returned immediately, and `-d` was accepted as
        /// a name for what already happened - a flag that changes nothing, which is the shape this
        /// codebase refuses everywhere else. `docker compose up` attaches, and a switcher's first
        /// command produced a prompt where Docker produces a stream of logs.
        ///
        /// ATTACHING IS GATED ON STDOUT BEING A TERMINAL, which is not timidity: every existing
        /// caller that redirects or pipes (a CI script, a systemd unit, the SDK, `getkern.dev`'s own
        /// unit) keeps today's behaviour exactly and CANNOT be left blocking on a follow that never
        /// ends. An interactive `up` is the one place where the Docker habit is unambiguous.
        detach: bool,
        /// `--wait`: after `up`, hold until every service this invocation started is ready.
        ///
        /// Docker's semantics, MEASURED on 29.6.2: a service with a healthcheck must reach
        /// `healthy` (7 s for one that flips at 6 s), a service without one must be RUNNING and
        /// returns at once, a service that has already EXITED fails the wait even with status 0,
        /// and `--wait-timeout 8` on a check that never passes exits 1 after 8 seconds.
        wait_ready: bool,
        /// `--wait-timeout N`, in seconds. `None` uses kern's own condition timeout, the same bound
        /// `depends_on: service_healthy` already waits under.
        wait_timeout: Option<u64>,
        /// The argv after `run <service>`, verbatim. Empty means "the service's own command".
        run_cmd: Vec<String>,
        /// `run --rm`: drop the one-off box's registry entry when it exits.
        run_rm: bool,
        /// `--no-deps`: do not bring the target's `depends_on` up first.
        no_deps: bool,
        /// `--exit-code-from <service>`: adopt that service's exit status as kern's.
        ///
        /// MEASURED on Docker 29.6.2, three cases: with `tests` exiting 3 it exits 3 and leaves no
        /// container running; `--abort-on-container-exit` alone exits 3 the same way; and
        /// `--exit-code-from db`, where `db` never exits on its own, exits **137**, because the
        /// abort is what ended it. Naming a service the file does not define is refused there
        /// ("no such service") and here.
        exit_code_from: Option<String>,
        /// `--abort-on-container-exit`: stop the whole stack as soon as any service exits.
        abort_on_exit: bool,
        /// `up`/`down --remove-orphans`: also stop and remove this project's boxes the file no longer names.
        remove_orphans: bool,
        /// `ps -q`: print ids only, for `for c in $(compose ps -q)`.
        ps_quiet: bool,
        /// `ps --services`: print this stack's service NAMES, one per line.
        ps_services: bool,
        /// `ps --format <template|json>`: threaded to `kern ps`, the renderer the compose view
        /// already shares, so the two can never disagree about a column.
        ps_format: Option<String>,
        /// `-v`/`--volumes` on `down`: also delete the named volumes this project owns.
        ///
        /// kern DOES create named volumes and never removed them, so a stack torn down and started
        /// again silently reused the previous run's data - the opposite of what someone typing
        /// `down -v` is asking for. The flag used to be a usage error whose message named no flag.
        remove_volumes: bool,
        /// `--tail N` for `logs`.
        tail: Option<usize>,
        /// `-f/--follow` for `logs` (the whole stack, interleaved, or a named subset).
        follow: bool,
        /// `-a/--all` for `ps`: also list the stack's recently-exited services.
        all: bool,
        /// Optional service subset for the read-only verbs; empty = every service.
        services: Vec<String>,
        /// `-p/--project-name`: pod name override.
        project: Option<String>,
        /// `--env-file`: interpolation table instead of the project `.env`.
        env_file: Option<String>,
        /// `--project-root <dir>`: the directory the file's paths may reach, wider than its own.
        project_root: Option<String>,
        /// `--profile` (repeatable).
        profiles: Vec<String>,
        /// Where `files` came from (see [`commands::ComposeFilesFrom`]).
        files_from: commands::ComposeFilesFrom,
        /// `config`'s views and output (see [`commands::ConfigFlags`]).
        config_flags: commands::ConfigFlags,
    },
    /// `kern config [edit|setup|probe|clear]`: manage `kern.toml` (default: list its profiles).
    Config {
        sub: String,
        force: bool,
        /// `--json`, accepted by `config list` only. See the parser for why the other four refuse it.
        json: bool,
    },
    /// `kern config add <kind:name> [--flags]`: create/replace a resource profile non-interactively -
    /// the CLI twin of `kern top`'s profile forms (same validation + surgical write).
    ConfigAdd {
        args: Vec<String>,
    },
    /// `kern config rm <kind:name>`: delete a resource profile.
    ConfigRm {
        args: Vec<String>,
    },
    /// `kern config set <key> <value>`: write one `[kern]` setting.
    ConfigSet {
        args: Vec<String>,
    },
    /// `kern config get [<key>] [--json]`: read the `[kern]` settings.
    ConfigGet {
        args: Vec<String>,
        json: bool,
    },
    /// `kern config unset <key>`: remove one `[kern]` setting, so kern's default applies again.
    ConfigUnset {
        args: Vec<String>,
    },
    /// `kern validate [path]`: parse a `kern.toml` and report OK or the offending line.
    Validate {
        path: Option<String>,
    },
    /// `kern uninstall [--yes] [--keep-images]`: remove everything kern created on this host. A dry
    /// run by default, because the paths it owns hold the image cache and named volumes.
    Uninstall {
        yes: bool,
        keep_images: bool,
    },
    /// `kern self-update [--check [--json]] [--to X.Y.Z] [--rollback]`: replace this kern with a newer
    /// signed release, report whether one exists, or put the replaced binary back.
    SelfUpdate(crate::selfupdate::Request),
    /// `kern examples`: print an example `kern.toml` to stdout.
    Examples,
    /// `kern volume <create|ls|rm|inspect|prune> …`: manage named volumes.
    Volume {
        args: Vec<String>,
    },
}

// Usage/rejection strings shared by the `box` and `run` resource-flag arms, so the two parsers
// can never drift out of sync (they take the same flags with identical semantics).
const USAGE_MEMORY: &str = "--memory <size> (e.g. 512m, 1g, 268435456)";

/// The message for a size flag whose VALUE is wrong, as opposed to missing.
///
/// IT NAMES THE VALUE, and the sentence it replaces did not. `usage: kern --memory <size>` is what a
/// compose user saw when their file said `memory: 1.5G`: an error about a kern flag they never
/// typed, for a value it did not print, from a file it did not mention. Three keys in a compose file
/// reach this flag, so the last line says so and the reader knows where to look.
fn bad_size(flag: &str, v: &str) -> String {
    format!(
        "{flag} '{v}' is not a size. Write digits with an optional binary unit (512m, 1g, 1.5g, \
         2gb, 268435456). A compose file's `mem_limit:`, `memswap_limit:` or \
         `deploy.resources.limits.memory:` reaches this flag, so this may be a value your compose \
         file wrote rather than one you typed"
    )
}
/// The message for a memory cap that PARSED but is too small for a box to start.
///
/// Separate from [`bad_size`] because the reader's mistake is different: the value is a well-formed
/// size, so telling them how to write a size answers a question they did not ask. What they did was
/// omit the unit, and a bare number is bytes. MEASURED before this existed: `--memory 64` exits 137 in
/// 3 ms on every box, with kern's OOM message advising a bigger cap; a reader who then writes `128`
/// gets the identical failure. The floor and the measurement behind it are
/// [`kern_common::MIN_MEMORY_CAP_BYTES`].
fn cap_below_floor(flag: &str, v: &str, bytes: u64) -> String {
    format!(
        "{flag} '{v}' is {bytes} bytes, below the {floor} KiB a box needs to start. A BARE NUMBER IS \
         BYTES: `{flag} 64` caps the box at 64 bytes, not at 64 MiB. Write the unit ({flag} 64m, \
         {flag} 1g), or a byte count of at least {min}. A compose file's `mem_limit:`, \
         `memswap_limit:` or `deploy.resources.limits.memory:` reaches this flag, so this may be a \
         value your compose file wrote rather than one you typed",
        floor = kern_common::MIN_MEMORY_CAP_BYTES / 1024,
        min = kern_common::MIN_MEMORY_CAP_BYTES,
    )
}
const USAGE_CPUS: &str = "--cpus <n> (e.g. 1.5 = 1½ cores, 2)";
const USAGE_CPUSET: &str = "--cpuset-cpus <list> (e.g. 0-3, 0,2,4)";
const USAGE_SWAP_MAX: &str = "--memory-swap-max <size> (e.g. 1g, 512m)";
const REJECT_MEMORY_SWAP: &str =
    "--memory-swap is not supported (Docker's mem+swap total, ambiguous on cgroup v2); \
     use --memory-swap-max <size> = the swap allowance (memory.swap.max)";

/// Split argv into global options and a subcommand.
/// Refuse a flag the verb does not take, instead of ignoring it.
///
/// ONE definition, because the rule was being written out per verb and thirteen verbs had simply never
/// had it written: measured with a sweep of every verb in `--help`, `kern ps --zzzz`, `kern images
/// --zzzz`, `kern stats --zzzz`, `doctor`, `examples`, `gc`, `history`, `info`, `probe`, `prune`,
/// `recover`, `top` and `validate` all printed their normal output and exited **0**. The dangerous shape
/// is the format flag: `kern ps --jsn` printed the human table and exited 0, so a script that asked for
/// JSON got prose and had no way to tell.
///
/// The message POINTS AT `--help` rather than enumerating `allowed`: that list is a hand-kept
/// duplicate of what the parser accepts, and stating it to a user who is already confused asserts,
/// as fact, what the verb takes. This line used to say the opposite and call it an advantage -
/// left stale by the fix twenty lines below, which is the same way three earlier defects were born. A bare
/// `-` and everything after `--` are left alone: the former is a conventional stdin marker, the latter is
/// a workload's own argv and not ours to judge.
/// `args[0]` is the verb (or subcommand) itself and is skipped; callers with a nested subcommand
/// pass the slice starting AT that subcommand, so `pod ls --x` and `volume ls --x` reach the same
/// rule as `ps --x`. Shared rather than restated: a refusal expressed twice drifts, and the drift is
/// invisible precisely because both spellings look right.
/// A sweep over every ended box takes no box name, as `docker container prune` "accepts no
/// arguments": a name it ignored made `kern prune web` remove the logs of EVERY ended box, which the
/// reader of that line did not ask for. `rest[0]` is the verb itself.
fn reject_operands(verb: &str, rest: &[&str]) -> Result<(), Error> {
    match rest.iter().skip(1).find(|a| !a.starts_with('-')) {
        Some(extra) => Err(Error::Cli(format!(
            "{verb} accepts no arguments ('{extra}'): it sweeps what every ended box left; one box's \
             leftovers go with `kern rm {extra}`"
        ))),
        None => Ok(()),
    }
}

pub(crate) fn reject_unknown_flags(
    verb: &str,
    args: &[&str],
    allowed: &[&str],
) -> Result<(), Error> {
    reject_unknown_flags_attached(verb, args, allowed, &[])
}

/// [`reject_unknown_flags`], told which flags' ATTACHED form (`--flag=value`) the verb's parser
/// honours.
///
/// ⛔ THE DEFAULT IS STILL TO REFUSE IT, and the comment below records why with the measurements
/// that bought it: a gate that accepted `--json=1` while the parser ignored it printed the human
/// table with exit 0 to a script asking for JSON. That is still the rule for every verb whose
/// parser reads only the two-token form.
///
/// WHAT CHANGED on 2026-11-12 is the premise for five verbs. `box`, `run`, `exec`, `build` and
/// `pull` now split `--flag=value` for the flags that take one (see [`split_equals_flags`]), so for
/// THOSE flags the attached form is honoured end to end and refusing it here would be the gate
/// contradicting the parser. The caller names them, one list per verb, so nothing is assumed.
pub(crate) fn reject_unknown_flags_attached(
    verb: &str,
    args: &[&str],
    allowed: &[&str],
    attached_ok: &[&str],
) -> Result<(), Error> {
    for a in args.iter().skip(1) {
        let s: &str = a;
        if s == "--" {
            break;
        }
        if !s.starts_with('-') || s == "-" {
            continue;
        }
        // EXACT match, on the argument as written. The `--flag=value` form used to be normalised to
        // `--flag` before the lookup, on the same unmeasured assumption that cost this function three
        // rewrites for `-n5`: that the parsers honour the attached form. They do not. `kern images
        // --json=1` was accepted here, ignored there, and printed the HUMAN TABLE with exit 0 - a
        // script asking for JSON got prose, which is the opening case of this whole change committed
        // by the function that closes it. `kern gc --images=no` was accepted and did not touch the
        // image cache. Both are refused now; `--json` and `--images` are the documented forms.
        let name = s;
        // Two attempts at an attached SHORT form (`-n5`) failed the same way:
        // the first let any argument beginning with an allowed short flag through, so `ps -quiet`
        // printed the table and exited 0; the second restricted the tail to digits, which refused that
        // but ACCEPTED `-n5` while no parser honours it - `history -n 3` prints 3 rows and `history -n3`
        // prints all of them, `builds -n 2` prints 2 and `-n2` prints none. Permitting a form the
        // parsers ignore is the silent acceptance this function exists to refuse, committed by the
        // function itself. `-n 5` is the documented form and it works.
        if allowed.contains(&name) {
            continue;
        }
        // THE ATTACHED FORM, but only for the flags the caller said its parser splits. Everything
        // else keeps the exact match above, which is what stops `--json=1` being accepted here and
        // ignored there.
        if let Some((head, _)) = name.split_once('=') {
            if attached_ok.contains(&head) {
                continue;
            }
        }
        // Point at `--help`, do NOT enumerate `allowed`. That list is a hand-kept duplicate of what the
        // parser accepts, and printing it tells the user, as a fact, what the verb takes - at the exact
        // moment they are already confused. If the list ever omits a spelling the parser honours, the
        // message does not merely refuse it, it asserts the verb has no such flag. `--help` is generated
        // from the parser and cannot drift, which is what the README already promises about it.
        return Err(Error::Cli(format!(
            "{verb}: unknown flag {s:?} - run `kern {verb} --help` for what it accepts"
        )));
    }
    Ok(())
}

/// Where the words of `rest` stop being kern's and are the command a box runs, as Docker reads them: past
/// the image of `run`, from the second word of `exec` (its first is the box), past the service of `compose
/// run` and `compose exec`. The length for every other line.
///
/// `df -h`, `ls -h` and `psql -h db` are the point. MEASURED before: `kern run alpine df -h` printed kern's
/// own help and exited 0.
fn command_starts(rest: &[&str]) -> usize {
    // The first word at or after `i` that is neither a flag nor the value of one.
    let word = |mut i: usize, takes: &dyn Fn(&str, Option<&str>) -> bool| {
        while let Some(a) = rest.get(i).filter(|a| a.starts_with('-')) {
            i += 1 + usize::from(takes(a, rest.get(i + 1).copied()));
        }
        i
    };
    let exec = |a: &str, _: Option<&str>| {
        EXEC_VALUE_FLAGS.contains(&a) || matches!(a, "-e" | "-u" | "-w" | "-l")
    };
    let end = match rest.first().copied() {
        Some("run") => {
            let mut i = word(1, &box_flag_takes);
            while rest
                .get(i)
                .is_some_and(|a| crate::config::classify(a).is_some())
            {
                i = word(i + 1, &box_flag_takes);
            }
            let has_image = rest.iter().take(i).any(|a| {
                let flag = a.split('=').next();
                matches!(flag, Some("--image" | "--rootfs"))
            });
            i + usize::from(!has_image)
        }
        Some("exec") => word(word(1, &exec) + 1, &exec),
        Some("compose") => match rest.iter().position(|a| matches!(*a, "run" | "exec")) {
            Some(verb) => {
                let takes = |a: &str, next: Option<&str>| {
                    exec(a, next)
                        || matches!(
                            a,
                            "-v" | "--volume" | "-t" | "--timeout" | "-p" | "--project-name"
                        )
                        || matches!(a, "--name" | "--entrypoint" | "--pull" | "--index")
                };
                word(verb + 1, &takes) + 1
            }
            None => rest.len(),
        },
        _ => rest.len(),
    };
    end.min(rest.len())
}

pub fn parse(args: &[String]) -> Result<(GlobalOpts, Command), Error> {
    let opts = GlobalOpts;
    let rest: Vec<&str> = args.iter().map(String::as_str).collect();
    // `kern <cmd> --help` / `-h` / `help` anywhere in the args → show the full reference, instead of
    // letting the per-command parser reject `--help` as an "unknown flag" (a bad first impression: the
    // universal `<tool> <cmd> --help` habit must not error). The bare/first-arg forms are handled below;
    // this catches the second-and-later positions for every command. `--` ends option scanning so a
    // `-- --help` inside a box/run command is NOT treated as a help request.
    if rest.len() > 1 {
        let mut saw_help = false;
        // A FLAG'S VALUE IS NOT A HELP REQUEST, and for these two flags a value that begins with a
        // dash is ORDINARY. Each carries ONE ARGV ELEMENT and is repeated to build a list, so
        // `-h`, `--help` or any other option of the program being described is a normal element:
        // `--health-cmd-argv pg_isready --health-cmd-argv -U --health-cmd-argv postgres
        // --health-cmd-argv -h --health-cmd-argv localhost` is Supabase's own database check.
        //
        // MEASURED, not anticipated: eight of the eleven Supabase services died within 150 ms of
        // starting, each `kern box` printing the box help instead of running, because the `-h` in
        // `pg_isready -h localhost` reached this scan as an argument of its own. The shell form
        // hid it - there the whole check is a single argv element, so `-h` never appears alone -
        // which is why it surfaced only when the exec form started being preserved.
        //
        // A LIST OF TWO, on a criterion rather than by enumeration of what has broken so far: a
        // flag belongs here exactly when its value is one element of somebody else's argv.
        const ARGV_ELEMENT_FLAGS: &[&str] = &["--health-cmd-argv", "--entrypoint"];
        let mut skip_value = false;
        for a in &rest[1..command_starts(&rest)] {
            if *a == "--" {
                break;
            }
            if std::mem::take(&mut skip_value) {
                continue;
            }
            if ARGV_ELEMENT_FLAGS.contains(a) {
                skip_value = true;
                continue;
            }
            if matches!(*a, "--help" | "-h") {
                saw_help = true;
                break;
            }
        }
        if saw_help {
            // The VERB's help, not the whole reference. `kern volume --help` printing 160 lines of
            // everything was the same answer `kern pod --help` and four others gave, and the reader
            // then has to find their verb in it. `help_for` falls back to the full page when the
            // verb has no lines of its own, so nothing becomes less discoverable than it was.
            //
            // BUT A VERB THAT DOES NOT EXIST IS STILL AN ERROR. `kern frobnicate --help` used to
            // print that same full page and exit 0, so a typo was indistinguishable from a real
            // verb with no section of its own, which is why "found no lines" cannot be the test.
            // (This named `install` and `docker` as two such verbs, and MEASURED on 2026-09-12 neither
            // is a verb at all: both answer `unknown command`. A comment that names a CLI surface has
            // to be checked like any other claim about it.) `kern frobnicate` without `--help` has
            // always said `unknown command`; asking for help about it should not be the one spelling
            // that hides the typo.
            //
            // THE PARSER IS ITS OWN ORACLE: parse the bare verb and look only for `UnknownCommand`.
            // A list of known verbs kept next to this line would be a second copy of the match below,
            // and copies drift. Any other parse error (a verb that needs arguments, a compose file
            // that is not in this directory) is not a spelling problem, so help is still the answer.
            // The recursion terminates because the argument vector it builds carries no `--help`.
            if let Some(v) = rest.first().copied().filter(|v| !v.starts_with('-')) {
                if let Err(Error::UnknownCommand(_)) = parse(&[v.to_string()]) {
                    return Err(Error::UnknownCommand(v.to_string()));
                }
                return Ok((opts, Command::HelpFor(v.to_string())));
            }
            return Ok((opts, Command::Help));
        }
    }
    let cmd = match rest.first().copied() {
        // Bare `kern` → the short banner; `--help`/`-h`/`help` → the full command reference.
        None => Command::Banner,
        Some("--help" | "-h" | "help") => Command::Help,
        Some("--version" | "-V" | "version") if rest.get(1) == Some(&"--json") => {
            reject_unknown_flags("version", &rest, &["--json"])?;
            Command::VersionJson
        }
        Some("--version" | "-V" | "version") => Command::Version,
        // `box`: `--plan` previews; `--rootfs <dir>`/`--image <ref>` [-d] [-- cmd] runs it.
        Some("box") => parse_box(&rest)?,
        // `exec <name> [opts] [-- cmd]`: run a command in an existing box.
        Some("exec") => parse_exec(&rest)?,
        // `search <query> [--json]`: search Docker Hub for images.
        Some("search") => {
            reject_unknown_flags("search", &rest, &["--json"])?;
            match rest.iter().skip(1).find(|a| !a.starts_with('-')) {
                Some(q) => Command::Search {
                    query: (*q).to_string(),
                    json: rest.contains(&"--json"),
                },
                None => return Err(Error::Usage("search <query> [--json]")),
            }
        }
        // `pod create <name> [-p …]` / `pod ls` / `pod rm <name>…`: shared-network pods.
        Some("pod") => parse_pod(&rest)?,
        Some("network" | "net") => parse_network(&rest)?,
        // `image <sub>`: the noun-verb grouping Docker moved its image commands into, mapped onto
        // the verbs kern already has.
        //
        // A REWRITE AND NOT A SECOND SET OF PARSERS. Each arm renames the first token and re-enters
        // this function, so `image ls --json` and `images --json` cannot come to accept different
        // flags or render different output: there is one parser per verb and this only chooses
        // which one. The cost of the alternative is measured elsewhere in this file, where two
        // paths answering one input differently is the divergence class treated as a defect.
        // `container <verb>`: Docker's grouping of the box verbs, onto kern's own (one parser each,
        // as `image <verb>`). `container ls|list|ps` is `ps`. Two differ from kern's verb of the same
        // name and are Docker's here: `top` needs a box (kern's bare `top` is the task manager), and
        // `prune` removes every stopped box (kern's `prune` removes ended boxes' leftovers).
        Some("container") => {
            let sub = rest.get(1).copied().unwrap_or_default();
            let mapped = match sub {
                "ls" | "list" | "ps" => "ps",
                "rm" | "remove" => "rm",
                v @ ("attach" | "commit" | "cp" | "create" | "diff" | "exec" | "export"
                | "inspect" | "kill" | "logs" | "pause" | "port" | "rename" | "restart"
                | "start" | "stats" | "stop" | "unpause" | "update" | "wait" | "run") => v,
                // `container top <name>` is `top <name>`, as `docker container top` is `docker top`;
                // with no name it is refused, because kern's bare `top` is the task manager.
                "top" => {
                    if rest.len() < 3 {
                        return Err(Error::Usage("container top <name>"));
                    }
                    "top"
                }
                // `container prune` is Docker's (every stopped box), which kern's `prune` is not.
                "prune" => {
                    let tail: Vec<&str> = rest.iter().skip(1).copied().collect();
                    // `--reclaimed-bytes` is kern's Docker API asking for the exact byte count it
                    // answers as `SpaceReclaimed`; not a Docker flag, and not in the help.
                    reject_unknown_flags(
                        "container prune",
                        &tail,
                        &["-f", "--force", "--reclaimed-bytes"],
                    )?;
                    reject_operands("container prune", &tail)?;
                    return Ok((
                        opts,
                        Command::ContainerPrune {
                            force: tail.iter().any(|a| matches!(*a, "-f" | "--force")),
                            bytes: tail.contains(&"--reclaimed-bytes"),
                        },
                    ));
                }
                "" => return Err(Error::Usage("container ls|run|create|start|stop|restart|rm|prune|exec|logs|top|cp|diff|commit|export|inspect|kill|pause|unpause|port|rename|stats|update|wait|attach")),
                other => {
                    return Err(Error::Cli(format!(
                        "container {other}: not a kern verb (`kern container` with no verb lists them)"
                    )))
                }
            };
            let mut rewritten: Vec<String> = vec![mapped.to_string()];
            rewritten.extend(args.iter().skip(2).cloned());
            return parse(&rewritten);
        }
        Some("image") => {
            let sub = rest.get(1).copied().unwrap_or_default();
            let mapped = match sub {
                "inspect" => "inspect",
                "ls" | "list" => "images",
                "rm" | "remove" => "rmi",
                "pull" => "pull",
                "push" => "push",
                "tag" => "tag",
                // NOT `history`, which is kern's list of recently run BOXES: `docker image history`
                // shows an image's layers, a different answer under the same words. MEASURED:
                // `kern image history alpine:3.21` printed the last boxes run, as if they were it.
                // So it is its own command, not a rewrite to a verb.
                "history" => {
                    let hrest: Vec<&str> = rest.iter().skip(1).copied().collect();
                    reject_unknown_flags("image history", &hrest, &["--json", "--no-trunc", "-q", "--quiet", "--platform"])?;
                    let platform = match flag_value(&hrest, "--platform") {
                        Some(want) => Some(
                            kern_oci::Platform::parse(&want)
                                .map_err(|e| Error::Oci(format!("--platform {want}: {e}")))?,
                        ),
                        None => None,
                    };
                    let value_of_platform = hrest
                        .iter()
                        .position(|a| *a == "--platform")
                        .map(|i| i + 1);
                    let mut names = hrest
                        .iter()
                        .enumerate()
                        .skip(1)
                        .filter(|(i, a)| !a.starts_with('-') && Some(*i) != value_of_platform)
                        .map(|(_, a)| a);
                    let (Some(image), None) = (names.next(), names.next()) else {
                        return Err(Error::Usage("image history <image> [--json] [--no-trunc] [-q] [--platform <os/arch>]"));
                    };
                    return Ok((
                        opts,
                        Command::ImageHistory {
                            image: (*image).to_string(),
                            json: hrest.contains(&"--json"),
                            no_trunc: hrest.contains(&"--no-trunc"),
                            quiet: hrest.iter().any(|a| *a == "-q" || *a == "--quiet"),
                            platform,
                        },
                    ));
                }
                "save" => "save",
                "load" => "load",
                "build" => "build",
                // `image prune` is NOT mapped to `gc --images`, which is the nearest thing kern
                // has and is not the same operation: Docker prunes DANGLING images by default and
                // `gc --images` clears what no box references. Aliasing them would delete more
                // than the caller asked for on a verb whose whole risk is deleting too much.
                "prune" => {
                    return Err(Error::Usage(
                        "image prune has no alias: `kern gc --images` frees images no box \
                         references, which is a wider sweep than Docker's dangling-only default. \
                         Run it deliberately, or `kern rmi <image>` for one",
                    ))
                }
                "" => return Err(Error::Usage("image ls|inspect|history|rm|pull|push|tag|save|load|build")),
                other => {
                    return Err(Error::Cli(format!(
                        "image {other}: not a kern verb (image ls|inspect|history|rm|pull|push|tag|save|load|build)"
                    )))
                }
            };
            let mut rewritten: Vec<String> = vec![mapped.to_string()];
            rewritten.extend(args.iter().skip(2).cloned());
            return parse(&rewritten);
        }
        // Hidden: the pod namespace holder (spawned by `pod create`).
        Some("__pod-holder") => Command::PodHolder,
        Some("__netpool-fill") => Command::NetpoolFill {
            kind: rest.get(1).map(|s| s.to_string()).unwrap_or_default(),
        },
        // Hidden: volume sizes for `kern top` (see `tui::VolumeSizer`).
        Some("__volume-sizes") => Command::VolumeSizes,
        // Hidden: the file operations of `kern compat opensandbox` (see `osbfs`).
        // Hidden: replace a running box's egress lists and secrets (`egress::set_live_verb`).
        Some("__egress-set") => Command::EgressSet {
            args: rest.iter().skip(1).map(|s| (*s).to_string()).collect(),
        },
        // Hidden: a connection inside a box, handed back over stdin (see `osbfs::connect_main`).
        Some("__osb-connect") => Command::OsbConnect {
            args: rest.iter().skip(1).map(|s| (*s).to_string()).collect(),
        },
        Some("__osb-fs") => Command::OsbFs {
            args: rest.iter().skip(1).map(|s| (*s).to_string()).collect(),
        },
        Some("__pasta-probe") => Command::PastaProbe,
        Some("__lima-notices") => Command::LimaNotices {
            args: rest.iter().skip(1).map(|s| (*s).to_string()).collect(),
        },
        Some("__verify-release") => Command::VerifyRelease {
            args: rest.iter().skip(1).map(|s| s.to_string()).collect(),
        },
        // Hidden: the relay holder (spawned by `compose up --no-pod`).
        // Hidden: the local router (spawned by `compose up`).
        Some("__local-router") => Command::LocalRouter,
        Some("__router-port") => Command::RouterPort,
        Some("__local-ca") => Command::LocalCa,
        Some("__launcher") => Command::Launcher,
        Some("__wait-removed") => match rest.get(1) {
            Some(n) if rest.len() == 2 && !n.starts_with('-') => Command::WaitRemoved {
                name: (*n).to_string(),
            },
            _ => return Err(Error::Usage("__wait-removed <name>")),
        },

        Some("proxy") => Command::Proxy {
            action: match (rest.get(1).copied(), rest.len()) {
                (Some("trust"), 2) => ProxyAction::Trust,
                (Some("untrust"), 2) => ProxyAction::Untrust,
                (Some("status"), 2) | (None, 1) => ProxyAction::Status,
                _ => return Err(Error::Usage("proxy trust|untrust|status")),
            },
        },
        Some("unshare") => {
            let tail = rest.get(1..).unwrap_or_default();
            let cmd: &[&str] = match tail.split_first() {
                Some((&"--", after)) => after,
                // No flags of its own: a word starting with `-` before the command is a mistake,
                // not something to pass along, and `--` is the way to start a command with one.
                Some((f, _)) if f.starts_with('-') => {
                    return Err(Error::Usage("unshare [--] [CMD...]"))
                }
                _ => tail,
            };
            Command::Unshare {
                cmd: cmd.iter().map(|w| (*w).to_string()).collect(),
            }
        }
        Some("compat") => Command::Compat {
            args: rest.iter().skip(1).map(|s| (*s).to_string()).collect(),
        },
        Some("__relay-holder") => Command::RelayHolder {
            dir: rest.get(1).map(|s| s.to_string()).unwrap_or_default(),
        },
        // Hidden: `__watch-dir <root> <rel> <0|1>` (spawned by the Node SDK's `watchDir`).
        Some("__watch-dir") => Command::WatchDir {
            root: rest.get(1).map(|s| s.to_string()).unwrap_or_default(),
            rel: rest.get(2).map(|s| s.to_string()).unwrap_or_default(),
            recursive: rest.get(3).is_some_and(|s| *s == "1"),
        },
        Some("__build-ssh-proxy") => Command::BuildSshProxy {
            listen: rest.get(1).map(|s| s.to_string()).unwrap_or_default(),
            upstream: rest.get(2).map(|s| s.to_string()).unwrap_or_default(),
        },
        Some("__egress-proxy") => Command::EgressProxy {
            sock: rest.get(1).map(|s| s.to_string()).unwrap_or_default(),
            allow: rest.get(2).map(|s| s.to_string()).unwrap_or_default(),
            // Absent from an older launcher: no deny list, the filter it asked for.
            deny: rest.get(3).map(|s| s.to_string()).unwrap_or_default(),
            secrets_fd: rest.get(4).and_then(|s| s.parse().ok()),
        },
        Some("__egress-pump") => Command::EgressPump {
            read_fd: rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(-1),
            box_port: rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(0),
            sock: rest.get(3).map(|s| s.to_string()).unwrap_or_default(),
            // `-1` when absent: an older launcher spawning a newer pump is not waiting for
            // the byte, so the pump skips it and the pair degrades to the old behaviour.
            ready_fd: rest.get(4).and_then(|s| s.parse().ok()).unwrap_or(-1),
        },
        // `build -t <name> [-f Dockerfile] [--build-arg K=V] [<context>]`: build a local image.
        Some("build") => parse_build(&rest)?,
        // `pull <image>`: fetch into the image cache; `--dest <dir>` extracts a rootfs instead.
        // An unknown flag used to be SKIPPED here, and the next token then became the image, because
        // `parse_pull` takes the first argument that is not a flag. One typo was enough:
        // `kern pull --platfrom linux/arm64 alpine:3.19` tried to pull an image literally named
        // `linux/arm64`, silently dropped the `alpine:3.19` the caller asked for, and failed with
        // "it may be private (run `kern login`)" - which sends the reader to authentication for a
        // spelling mistake. Thirty other verbs already refuse unknown flags; `pull` and `push` were
        // the two that did not.
        Some("pull") => {
            // `--quiet`/`-q` suppresses the progress output. Docker's own flag, accepted here
            // because the caller that passes it is asking for the one thing kern's progress writer
            // already knows how to not do; the image reference it prints on success is the point of
            // the verb and stays.
            reject_unknown_flags_attached(
                "pull",
                &rest,
                &["--dest", "--platform", "--quiet", "-q"],
                PULL_VALUE_FLAGS,
            )?;
            let cmd = parse_pull(&rest).ok_or(Error::Usage("pull <image> [--dest <dir>]"))?;
            if let Command::Pull { image, .. } = &cmd {
                check_reference(image, "pull")?;
            }
            cmd
        }
        // `push <local-ref> [as <remote-ref>]` - publish a cached image. `as` lets you retag on push
        // (e.g. `kern push myapp as ghcr.io/me/myapp:1.0`).
        Some("push") => {
            // Same shape as `pull`: the filter below drops anything starting with `-`, so an unknown
            // flag was discarded and ITS VALUE was read as the local ref. `push` takes no flags at
            // all, which makes the allowed list empty and the rule exact.
            reject_unknown_flags("push", &rest, &[])?;
            let args: Vec<&&str> = rest
                .iter()
                .skip(1)
                .filter(|a| !a.starts_with('-'))
                .collect();
            let local = args
                .first()
                .map(|s| s.to_string())
                .ok_or(Error::Usage("push <local-ref> [as <remote-ref>]"))?;
            // Optional `as <remote>` (or just a second positional). A DANGLING `as` with no ref after
            // it is a usage error, NOT a silent fall-through to the local ref - otherwise
            // `kern push myimg as` would push to Docker Hub as `library/myimg` unintentionally.
            let remote = match args.get(1) {
                Some(s) if **s == "as" => Some(args.get(2).map(|s| s.to_string()).ok_or(
                    Error::Usage("push <local-ref> as <remote-ref> (remote-ref missing)"),
                )?),
                Some(s) => Some(s.to_string()),
                None => None,
            };
            Command::Push { local, remote }
        }
        // `tag <src> <dst>`: give a cached image a second name.
        Some("tag") => {
            reject_unknown_flags("tag", &rest, &["--platform"])?;
            let platform = match flag_value(&rest, "--platform") {
                Some(want) => Some(
                    kern_oci::Platform::parse(&want)
                        .map_err(|e| Error::Oci(format!("--platform {want}: {e}")))?,
                ),
                None => None,
            };
            let value_of_platform = rest.iter().position(|a| *a == "--platform").map(|i| i + 1);
            let args: Vec<&&str> = rest
                .iter()
                .enumerate()
                .skip(1)
                .filter(|(i, a)| !a.starts_with('-') && Some(*i) != value_of_platform)
                .map(|(_, a)| a)
                .collect();
            let src = args
                .first()
                .map(|s| s.to_string())
                .ok_or(Error::Usage("tag <src> <dst> [--platform <os/arch>]"))?;
            let dst = args
                .get(1)
                .map(|s| s.to_string())
                .ok_or(Error::Usage("tag <src> <dst> [--platform <os/arch>]"))?;
            Command::Tag { src, dst, platform }
        }
        Some("commit") => {
            reject_unknown_flags("commit", &rest, &[])?;
            let args: Vec<&&str> = rest
                .iter()
                .skip(1)
                .filter(|a| !a.starts_with('-'))
                .collect();
            let box_ref = args
                .first()
                .map(|s| s.to_string())
                .ok_or(Error::Usage("commit <box> <image>"))?;
            let image = args
                .get(1)
                .map(|s| s.to_string())
                .ok_or(Error::Usage("commit <box> <image>"))?;
            Command::Commit { box_ref, image }
        }
        // `images`: list pulled (cached) images.
        Some("images") => {
            reject_unknown_flags(
                "images",
                &rest,
                &["--json", "--digests", "--filter", "--format"],
            )?;
            // `--filter` with the two keys a cache actually has an answer for. Docker's other keys
            // (`before=`, `since=`, `label=`) need per-image metadata kern's cache does not keep, so
            // they are refused BY NAME rather than accepted and ignored: a filter that silently
            // matches everything is a listing a script reads as "these are the ones that matched".
            let mut filters: Vec<(String, String)> = Vec::new();
            let mut i = 1;
            while i < rest.len() {
                if rest[i] == "--filter" {
                    let kv = rest
                        .get(i + 1)
                        .ok_or(Error::Usage("images --filter needs key=value"))?;
                    let (k, v) = kv.split_once('=').ok_or(Error::Usage(
                        "images --filter expects key=value (reference=alpine*, dangling=true)",
                    ))?;
                    match k {
                        "reference" | "dangling" | "label" | "before" | "since" => {}
                        other => {
                            return Err(Error::Cli(format!(
                                "images --filter {other}={v}: kern's image cache keeps no value for that key. It has reference= (a name pattern, `*` allowed), dangling= (true|false), label= (k or k=v), and before=/since= (another image's ref)"
                            )))
                        }
                    }
                    if k == "dangling" && !matches!(v, "true" | "false") {
                        return Err(Error::Usage("images --filter dangling=true|false"));
                    }
                    filters.push((k.to_string(), v.to_string()));
                    i += 1;
                }
                i += 1;
            }
            // `images REPO` is Docker's positional name filter, and it means exactly
            // `--filter reference=REPO`. Mapped onto that rather than given a field of its own, so
            // the two spellings cannot come to select different images. Giving both is refused:
            // `images alpine --filter reference=nginx` has named two different sets.
            // THE POSITIONAL IS FOUND BY SKIPPING FLAG VALUES, not by looking backwards from the
            // first bare token. The earlier version asked "is the token I found preceded by a
            // value-taking flag?" and, when the answer was yes, STOPPED instead of continuing:
            // `images --filter dangling=false alpine` and `images --format '{{.Tag}}' alpine`
            // both dropped `alpine` and listed the whole cache, with no error. One scan, the same
            // one `login` uses, so there is a single answer in this file to "which token is the
            // positional".
            let positionals: Vec<&str> = {
                let mut out = Vec::new();
                let mut i = 1;
                while i < rest.len() {
                    match rest[i] {
                        "--filter" | "--format" => i += 2,
                        a if a.starts_with('-') => i += 1,
                        a => {
                            out.push(a);
                            i += 1;
                        }
                    }
                }
                out
            };
            // Docker takes ONE repository here and refuses more. Two names are two listings.
            if positionals.len() > 1 {
                return Err(Error::Usage(
                    "images takes one <repo>; pass one name, or --filter reference= for a pattern",
                ));
            }
            if let Some(repo) = positionals.first() {
                if filters.iter().any(|(k, _)| k == "reference") {
                    return Err(Error::Usage(
                        "images <repo> and --filter reference= are the same filter; pass one",
                    ));
                }
                filters.push(("reference".to_string(), (*repo).to_string()));
            }
            Command::Images {
                json: rest.contains(&"--json"),
                digests: rest.contains(&"--digests"),
                filters,
                format: flag_value(&rest, "--format"),
            }
        }
        // `rmi <image>...`: delete cached images (the counterpart to `pull`).
        Some("rmi") => {
            reject_unknown_flags("rmi", &rest, &["-f", "--force"])?;
            Command::Rmi {
                images: rest
                    .iter()
                    .skip(1)
                    .filter(|s| !matches!(**s, "-f" | "--force"))
                    .map(|s| s.to_string())
                    .collect(),
                force: rest.iter().skip(1).any(|s| matches!(*s, "-f" | "--force")),
            }
        }
        Some("save") => {
            // Several images in one archive, as `docker save a b` writes them.
            let (mut images, mut out) = (Vec::new(), None);
            let mut it = rest.iter().skip(1);
            while let Some(a) = it.next() {
                match *a {
                    "-o" | "--output" => {
                        out = Some(
                            it.next()
                                .ok_or(Error::Usage("save <image>... -o <file>"))?
                                .to_string(),
                        )
                    }
                    s if !s.starts_with('-') => images.push(s.to_string()),
                    _ => return Err(Error::Usage("save <image>... [-o <file>]")),
                }
            }
            if images.is_empty() {
                return Err(Error::Usage("save <image>... [-o <file>]"));
            }
            Command::Save { images, out }
        }
        Some("load") => {
            let mut input = None;
            let mut from_docker: Vec<String> = Vec::new();
            let mut docker = false;
            let mut it = rest.iter().skip(1);
            while let Some(a) = it.next() {
                match *a {
                    "-i" | "--input" => {
                        input = Some(it.next().ok_or(Error::Usage("load -i <file>"))?.to_string())
                    }
                    // kern's own flag (Docker has no such one): the images from Docker's engine.
                    "--from-docker" => docker = true,
                    i if docker && !i.starts_with('-') => from_docker.push(i.to_string()),
                    _ => {
                        return Err(Error::Usage(
                            "load [-i <file>] | load --from-docker <image>...",
                        ))
                    }
                }
            }
            if docker {
                if from_docker.is_empty() || input.is_some() {
                    return Err(Error::Usage("load --from-docker <image>..."));
                }
                Command::LoadFromDocker {
                    images: from_docker,
                }
            } else {
                Command::Load { input }
            }
        }
        Some("builds") => {
            let mut json = false;
            let (mut filter, mut status, mut limit) = (None, None, None);
            let mut it = rest.iter().skip(1);
            while let Some(a) = it.next() {
                match *a {
                    "--json" => json = true,
                    "--status" => {
                        status = Some(
                            it.next()
                                .ok_or(Error::Usage(
                                    "builds --status <ok|warn|failed|interrupted>",
                                ))?
                                .to_string(),
                        )
                    }
                    "-n" | "--limit" => {
                        limit = Some(
                            it.next()
                                .and_then(|n| n.parse().ok())
                                .ok_or(Error::Usage("builds -n <N>"))?,
                        )
                    }
                    // The first bare word is a tag-substring filter (`kern builds web`).
                    s if !s.starts_with('-') && filter.is_none() => filter = Some(s.to_string()),
                    _ => return Err(Error::Usage("builds [<tag>] [--status S] [-n N] [--json]")),
                }
            }
            Command::Builds {
                json,
                filter,
                status,
                limit,
            }
        }
        // `kill [-s SIGNAL] <name>...`: Docker's `kill`. Without `-s` (or with `-s KILL`) the box is
        // killed AT ONCE: a stop with no grace, so its exit is recorded as 137 and its log closed as
        // `stop` closes them. With another signal, that signal goes to the box's init and nothing
        // else happens, as `docker kill -s HUP` reloads a server rather than stopping it.
        // MEASURED before: `kill` was `stop` under a second name, so it waited the box's grace
        // (10 s by default) for a workload that traps SIGTERM, where `docker kill` returns at once,
        // and `-s` was refused; docs/DOCKER-COMPAT.md said it was immediate.
        Some("kill") => parse_kill(&rest)?,
        // `stop <name>`: stop running box(es), the box's stop signal, then its grace, then the kill.
        Some(v @ "stop") => {
            // `-t/--timeout N` (and Docker's older `--time`) on `stop`: the grace before the kill.
            // MEASURED: `kern stop -t 0 web` answered `unknown flag "-t"`, which is the form every
            // Docker script uses; `kill` has no grace to set, as `docker kill` has none.
            let mut all = false;
            let mut grace: Option<u64> = None;
            let mut names: Vec<String> = Vec::new();
            let bad = || Error::Usage("stop [-t|--timeout SECONDS] <name>... | stop --all");
            let mut i = 1;
            while let Some(a) = rest.get(i).copied() {
                let (flag, inline) = match a.split_once('=') {
                    Some((f, val)) if f.starts_with('-') => (f, Some(val)),
                    _ => (a, None),
                };
                match flag {
                    "--all" | "-a" if inline.is_none() => all = true,
                    "-t" | "--timeout" | "--time" if v == "stop" => {
                        let val = match inline {
                            Some(val) => val,
                            None => {
                                i += 1;
                                rest.get(i).copied().ok_or_else(bad)?
                            }
                        };
                        grace = Some(val.parse::<u64>().map_err(|_| bad())?);
                    }
                    f if f.starts_with('-') => {
                        reject_unknown_flags(v, &[v, a], &["--all", "-a"])?;
                        return Err(bad());
                    }
                    name => names.push(name.to_string()),
                }
                i += 1;
            }
            if !all && names.is_empty() {
                return Err(Error::Usage("stop <name>... | stop --all"));
            }
            Command::Stop {
                names,
                all,
                grace,
                kill: false,
            }
        }
        // `killall`: every running box killed at once, `kill --all` under kern's own name for it.
        Some("killall") => {
            reject_unknown_flags("killall", &rest, &[])?;
            Command::Stop {
                names: Vec::new(),
                all: true,
                grace: Some(0),
                kill: true,
            }
        }
        // `pause`/`unpause` (aka `freeze`/`unfreeze`): freeze/thaw box(es) via the cgroup freezer.
        Some(v @ ("pause" | "freeze" | "unpause" | "unfreeze" | "resume")) => {
            let freeze = matches!(v, "pause" | "freeze");
            reject_unknown_flags(v, &rest, &["--all", "-a"])?;
            let all = rest.iter().any(|a| *a == "--all" || *a == "-a");
            let names: Vec<String> = rest
                .iter()
                .skip(1)
                .filter(|a| !a.starts_with('-'))
                .map(|s| (*s).to_string())
                .collect();
            if !all && names.is_empty() {
                return Err(Error::Usage(
                    "pause <name>... | pause --all (also: unpause)",
                ));
            }
            Command::Pause { names, all, freeze }
        }
        // `attach <name>`: follow a detached box's output live.
        Some("attach") => {
            reject_unknown_flags("attach", &rest, &[])?;
            match rest.get(1) {
                Some(n) if !n.starts_with('-') => Command::Attach {
                    name: (*n).to_string(),
                },
                _ => return Err(Error::Usage("attach <name>")),
            }
        }
        // `cp <src> <dst>`: copy a file host<->box (one side is `<box>:<path>`).
        Some("cp") => {
            // `-a`/`--archive` ASKS FOR WHAT ROOTLESS CANNOT GIVE, and saying so is the only honest
            // answer. Docker's flag preserves uid/gid across the copy; a rootless box's files are
            // owned through a subuid range, so a file the box sees as `postgres` (999) is 100998 on
            // the host and there is no uid to preserve on either side of the boundary. kern's `cp`
            // already preserves the MODE, which is the half that survives the mapping. Refused by
            // name rather than accepted as a no-op: a backup script passing `-a` and getting files
            // it cannot restore is the failure this refusal exists to prevent.
            if rest.iter().any(|a| *a == "-a" || *a == "--archive") {
                return Err(Error::Cli(
                    "cp -a/--archive preserves uid/gid, which a rootless copy cannot: the box's ids live in a subuid range and do not exist on the host (a box's uid 999 is the host's 100998). The mode IS preserved without the flag; for ownership, copy inside the box and set it there".to_string(),
                ));
            }
            reject_unknown_flags("cp", &rest, &["-L", "--follow-link"])?;
            let follow = rest.iter().any(|a| *a == "-L" || *a == "--follow-link");
            // `-` is a positional: the archive on stdin or stdout, as `docker cp` reads it.
            let pos: Vec<&str> = rest
                .iter()
                .skip(1)
                .filter(|a| !a.starts_with('-') || **a == "-")
                .copied()
                .collect();
            match pos.as_slice() {
                [src, dst] => Command::Cp {
                    src: (*src).to_string(),
                    dst: (*dst).to_string(),
                    follow,
                },
                _ => {
                    return Err(Error::Usage(
                        "cp <box>:<src> <hostdst>  |  cp <hostsrc> <box>:<dst>",
                    ))
                }
            }
        }
        // `ps [--json] [-q|--quiet] [--filter key=value]...`: list running boxes.
        Some("ps") => {
            reject_unknown_flags(
                "ps",
                &rest,
                &[
                    "--json",
                    "-q",
                    "--quiet",
                    "--filter",
                    "--format",
                    "-a",
                    "--all",
                    "--no-trunc",
                    "--last",
                    "-n",
                ],
            )?;
            let json = rest.contains(&"--json");
            let quiet = rest.iter().any(|a| *a == "-q" || *a == "--quiet");
            let mut all = rest.iter().any(|a| *a == "-a" || *a == "--all");
            let no_trunc = rest.contains(&"--no-trunc");
            let mut last: Option<usize> = None;
            let mut filters = Vec::new();
            let mut format = None;
            let mut i = 1;
            while i < rest.len() {
                if rest[i] == "--filter" {
                    let kv = rest
                        .get(i + 1)
                        .ok_or(Error::Usage("ps --filter needs key=value"))?;
                    let (k, v) = kv.split_once('=').ok_or(Error::Usage(
                        "ps --filter expects key=value (e.g. name=web, status=running)",
                    ))?;
                    filters.push((k.to_string(), v.to_string()));
                    i += 1;
                } else if rest[i] == "--format" {
                    let f = rest.get(i + 1).ok_or(Error::Usage(
                        "ps --format needs a template (e.g. '{{.Names}}')",
                    ))?;
                    format = Some((*f).to_string());
                    i += 1;
                } else if rest[i] == "--last" || rest[i] == "-n" {
                    let v = rest
                        .get(i + 1)
                        .ok_or(Error::Usage("ps --last/-n needs a count"))?;
                    last = Some(
                        v.parse::<usize>()
                            .map_err(|_| Error::Usage("ps --last/-n expects a whole number"))?,
                    );
                    // `--last` IMPLIES `-a`, as Docker's does: "the last N containers" means the
                    // last N, and a flag that silently skipped every finished one would answer a
                    // different question from the one it names.
                    all = true;
                    i += 1;
                }
                i += 1;
            }
            Command::Ps {
                json,
                quiet,
                all,
                filters,
                format,
                view: commands::PsView {
                    no_trunc,
                    last,
                    ..Default::default()
                },
            }
        }
        // `browser NAME`: Chromium in a box, CDP on the loopback (see `browsercli.rs`).
        Some("browser") => {
            Command::Browser(crate::browsercli::parse(rest.get(1..).unwrap_or_default())?)
        }
        // `sandbox ls|history|stats`: the SDK and MCP sandboxes, live and finished (see `history.rs`).
        Some("sandbox")
            if matches!(rest.get(1).copied(), Some("run" | "create" | "exec" | "rm")) =>
        {
            match crate::sandboxcli::parse(rest.get(1..).unwrap_or_default()) {
                Some(verb) => Command::SandboxCli(verb?),
                None => return Err(Error::Usage("sandbox run | create | exec | rm")),
            }
        }
        Some("sandbox") => {
            use crate::history::SandboxCmd;
            let json = rest.contains(&"--json");
            let all = rest.contains(&"--all");
            match rest.get(1).copied() {
                Some("ls") => {
                    reject_unknown_flags("sandbox ls", &rest[1..], &["--json"])?;
                    Command::Sandbox(SandboxCmd::Ls { json })
                }
                Some("history") => {
                    let mut n = 20usize;
                    let mut i = 2;
                    while i < rest.len() {
                        match rest[i] {
                            "-n" => {
                                i += 1;
                                n = rest
                                    .get(i)
                                    .and_then(|v| v.parse().ok())
                                    .filter(|v| *v > 0)
                                    .ok_or(Error::Usage("sandbox history -n <count>"))?;
                            }
                            "--json" | "--failed" | "--all" => {}
                            _ => return Err(Error::Usage(
                                "sandbox history [-n N] [--failed] [--all] [--json]",
                            )),
                        }
                        i += 1;
                    }
                    Command::Sandbox(SandboxCmd::History {
                        json,
                        n,
                        failed: rest.contains(&"--failed"),
                        all,
                    })
                }
                Some("stats") => {
                    reject_unknown_flags("sandbox stats", &rest[1..], &["--json", "--all"])?;
                    Command::Sandbox(SandboxCmd::Stats { json, all })
                }
                Some("keep") => match rest.get(2..).unwrap_or_default() {
                    [] => Command::Sandbox(SandboxCmd::Keep { to: None }),
                    [w] => Command::Sandbox(SandboxCmd::Keep {
                        to: Some(
                            crate::history::Keep::parse(w)
                                .ok_or(Error::Usage("sandbox keep [memory | disk | off]"))?,
                        ),
                    }),
                    _ => return Err(Error::Usage("sandbox keep [memory | disk | off]")),
                },
                Some("clear") if rest.len() == 2 => Command::Sandbox(SandboxCmd::Clear),
                Some("record") => {
                    let usage = "sandbox record <box> [--exit N] [--language L]  (stdin: v1 <code> <stdout> <stderr> bytes)";
                    let mut box_name = None;
                    let mut language = "python".to_string();
                    let mut exit = 0i32;
                    let mut i = 2;
                    while i < rest.len() {
                        match rest[i] {
                            "--exit" => {
                                i += 1;
                                exit = rest.get(i).and_then(|v| v.parse().ok()).ok_or(Error::Usage(usage))?;
                            }
                            "--language" => {
                                i += 1;
                                language = rest.get(i).map(|v| (*v).to_string()).ok_or(Error::Usage(usage))?;
                            }
                            w if !w.starts_with('-') && box_name.is_none() => box_name = Some(w.to_string()),
                            _ => return Err(Error::Usage(usage)),
                        }
                        i += 1;
                    }
                    Command::Sandbox(SandboxCmd::Record {
                        box_name: box_name.ok_or(Error::Usage(usage))?,
                        language,
                        exit,
                    })
                }
                Some("show") => {
                    let usage = "sandbox show [<box>] [-n N] [--json]";
                    let mut box_name = None;
                    let mut n = 5usize;
                    let mut i = 2;
                    while i < rest.len() {
                        match rest[i] {
                            "-n" => {
                                i += 1;
                                n = rest
                                    .get(i)
                                    .and_then(|v| v.parse().ok())
                                    .filter(|v| *v > 0)
                                    .ok_or(Error::Usage(usage))?;
                            }
                            "--json" => {}
                            w if !w.starts_with('-') && box_name.is_none() => box_name = Some(w.to_string()),
                            _ => return Err(Error::Usage(usage)),
                        }
                        i += 1;
                    }
                    Command::Sandbox(SandboxCmd::Show { box_name, n, json })
                }
                _ => {
                    return Err(Error::Usage(
                        "sandbox run [-l python|node|sh] <code | -> | sandbox create <name> | sandbox exec <name> <code | -> | sandbox rm <name> | sandbox ls [--json] | sandbox history [-n N] [--failed] [--all] [--json] | sandbox stats [--all] [--json] | sandbox show [<box>] [-n N] [--json] | sandbox keep [memory|disk|off] | sandbox clear",
                    ))
                }
            }
        }
        // `stats`: per-box memory + CPU.
        Some("stats") => {
            // `--no-stream` NAMES WHAT ALREADY HAPPENS. `docker stats` streams a live table and
            // `--no-stream` prints one snapshot and exits; kern's `stats` has only ever printed the
            // snapshot, because a daemonless runtime has no event stream to tail. Refusing the flag
            // sent a monitoring script that had it back to edit a line whose meaning kern already
            // honoured, so it is accepted; `kern top` is the live view.
            reject_unknown_flags("stats", &rest, &["--json", "--no-stream"])?;
            Command::Stats {
                json: rest.contains(&"--json"),
                names: rest[1..]
                    .iter()
                    .filter(|a| !a.starts_with('-'))
                    .map(|s| (*s).to_string())
                    .collect(),
            }
        }
        // `logs <name> [--tail N] [-f|--follow]`: a box's captured output.
        Some("logs") => {
            let (mut lname, mut tail, mut follow) = (None, None, false);
            let mut timestamps = false;
            let mut frames = false;
            let mut all = false;
            let (mut since, mut until) = (None, None);
            let now_nanos = log_clock_now();
            let mut i = 1;
            while i < rest.len() {
                match rest[i] {
                    "-f" | "--follow" => follow = true,
                    "-t" | "--timestamps" => timestamps = true,
                    // `--frames`: the Docker API server's reader, never typed by hand. See
                    // `Command::Logs::frames`.
                    "--frames" => frames = true,
                    // `--all`: every box's output in one stream, ordered by time (`kern top`'s
                    // Logs tab for a script). Docker has no CLI equivalent.
                    "-a" | "--all" => all = true,
                    // `--since`/`--until`: the flags a monitoring loop writes (`logs --since 30s`)
                    // and the ones an incident write-up writes (an RFC3339 pair). A value that does
                    // not parse is REFUSED with the three forms named: a silently misread time
                    // shows the wrong window, and wrong output that looks like output is the worst
                    // of the three outcomes.
                    "--since" | "--until" => {
                        let key = rest[i];
                        let v = rest.get(i + 1).ok_or(Error::Usage(
                            "logs --since/--until <10m|1h30m|1789730443|2026-09-18T12:00:00Z>",
                        ))?;
                        let t = parse_log_window(key, v, now_nanos)?;
                        if key == "--since" {
                            since = Some(t);
                        } else {
                            until = Some(t);
                        }
                        i += 1;
                    }
                    "--tail" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::Usage("logs: --tail needs a number"))?;
                        tail =
                            Some(v.parse::<usize>().map_err(|_| {
                                Error::Usage("logs: --tail expects a whole number")
                            })?);
                        i += 1;
                    }
                    s if !s.starts_with('-') => {
                        if lname.is_none() {
                            lname = Some(s.to_string());
                        }
                    }
                    _ => {
                        return Err(Error::Usage(
                            "logs <name> [--tail N] [-f|--follow] [-t|--timestamps]",
                        ))
                    }
                }
                i += 1;
            }
            // AN EMPTY WINDOW IS A TYPO, NOT A QUERY. `--since 5m --until 10m` asks for lines after
            // five minutes ago and before ten minutes ago, which is nothing: printing an empty log
            // reads as "the box said nothing" and sends the reader to look at the box.
            if let (Some(s), Some(u)) = (since, until) {
                if s > u {
                    return Err(Error::Cli(
                        "logs: --since is later than --until, so the window is empty (a duration counts BACK from now, so --since 10m --until 5m is the interval you want)"
                            .to_string(),
                    ));
                }
            }
            if all {
                if lname.is_some() {
                    return Err(Error::Usage(
                        "logs --all takes no box name: it is every box (`logs <name>` is one)",
                    ));
                }
                if frames {
                    return Err(Error::Usage(
                        "logs --frames reads one box's log (the Docker API's reader), not --all",
                    ));
                }
                Command::LogsAll {
                    tail,
                    follow,
                    timestamps,
                    window: (since, until),
                }
            } else {
                match lname {
                    Some(name) => Command::Logs {
                        name,
                        tail,
                        follow,
                        timestamps,
                        window: (since, until),
                        frames,
                    },
                    None => {
                        return Err(Error::Usage(
                            "logs <name>|--all [--tail N] [-f|--follow] [-t|--timestamps] [--since T] [--until T]",
                        ))
                    }
                }
            }
        }
        // `inspect <name> [--json] [--format <tmpl>]`: full detail for one box or image.
        //
        // `--format` IS DOCKER'S, AND IT IS WHAT SCRIPTS READ. A wait loop asking
        // `docker inspect --format '{{.State.Running}}' <name>` is the canonical way to poll a
        // container, and kern answered `unknown flag "--format"`: measured on Sentry's `install.sh`,
        // whose SeaweedFS migration polls exactly that. A field kern cannot answer truthfully is
        // refused BY NAME rather than guessed, which is the rule the `version`/`info` renderer
        // already follows.
        Some("inspect") => {
            // `-f` IS THE SPELLING PEOPLE ACTUALLY TYPE. `docker inspect -f '{{.State.Status}}' <c>`
            // is the line in every wait loop and every deploy script; `--format` was accepted and
            // `-f` was `unknown flag "-f"`, so a script ported across had to be edited for a flag
            // that does the same thing under a shorter name. Both spellings, one value.
            reject_unknown_flags(
                "inspect",
                &rest,
                &["--json", "--format", "-f", "--platform"],
            )?;
            let format = flag_value(&rest, "--format").or_else(|| flag_value(&rest, "-f"));
            let platform = match flag_value(&rest, "--platform") {
                Some(want) => Some(
                    kern_oci::Platform::parse(&want)
                        .map_err(|e| Error::Oci(format!("--platform {want}: {e}")))?,
                ),
                None => None,
            };
            // The NAME is the first positional that is not a flag's value. Walked explicitly,
            // because `--format '{{.State.Running}}' <name>` puts a non-flag token immediately after
            // a flag and a naive "first token without a dash" takes the template for the box.
            let mut name: Option<&str> = None;
            let mut skip_next = false;
            for a in rest.iter().skip(1) {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if *a == "--format" || *a == "-f" || *a == "--platform" {
                    skip_next = true;
                    continue;
                }
                if !a.starts_with('-') && name.is_none() {
                    name = Some(a);
                }
            }
            match name {
                Some(n) => Command::Inspect {
                    name: n.to_string(),
                    json: rest.contains(&"--json"),
                    format,
                    platform,
                },
                None => {
                    return Err(Error::Usage(
                        "inspect <name> [--json] [--format <template>] [--platform <os/arch>]",
                    ))
                }
            }
        }
        // `prune`: GC leftover logs/health/registry files of boxes no longer running.
        Some("prune") => {
            reject_unknown_flags("prune", &rest, &[])?;
            reject_operands("prune", &rest)?;
            Command::Prune
        }
        // `gc [--images]`: prune dead-box leftovers (+ the image cache with `--images`).
        Some("gc") => {
            reject_unknown_flags("gc", &rest, &["--images"])?;
            reject_operands("gc", &rest)?;
            Command::Gc {
                images: rest.contains(&"--images"),
            }
        }
        // `doctor`: environment preflight. `info`: runtime snapshot.
        Some("doctor") => {
            reject_unknown_flags("doctor", &rest, &["--apparmor-profile"])?;
            // Emitting the profile is a DIFFERENT command from diagnosing, so it is a different
            // variant: `doctor` must not write or print anything but its report, and the emitter
            // must not run the checks. The flag exists because the install line `doctor` prints
            // has to be runnable by someone who installed from a release tarball or
            // `cargo install`, neither of which carries the repo's `packaging/` directory.
            if rest.contains(&"--apparmor-profile") {
                Command::DoctorApparmorProfile
            } else {
                Command::Doctor
            }
        }
        Some("info") => {
            reject_unknown_flags("info", &rest, &[])?;
            Command::Info
        }
        // `probe`: a top-level alias for `config probe` - the short form a newcomer reaches for first.
        Some("probe") => {
            reject_unknown_flags("probe", &rest, &[])?;
            Command::Config {
                sub: "probe".into(),
                force: false,
                json: false,
            }
        }
        // `bench [--rootfs R] [--bind-rootfs] [-n N]`: measure box start→exit latency.
        Some("bench") => {
            reject_unknown_flags(
                "bench",
                &rest,
                &[
                    "--rootfs",
                    "--image",
                    "--bind-rootfs",
                    "-n",
                    "--count",
                    "--compare",
                    "--json",
                ],
            )?;
            let compare = flag_value(&rest, "--compare");
            if compare
                .as_deref()
                .is_some_and(|t| t != "docker" && t != "podman")
            {
                return Err(Error::Usage("bench --compare docker|podman"));
            }
            Command::Bench {
                rootfs: flag_value(&rest, "--rootfs"),
                image: flag_value(&rest, "--image"),
                bind_rootfs: rest.contains(&"--bind-rootfs"),
                // At least 5: the A/A interval and the percentiles mean nothing on fewer.
                count: flag_value(&rest, "-n")
                    .or_else(|| flag_value(&rest, "--count"))
                    .and_then(|v| v.parse().ok())
                    .filter(|n| *n >= 5)
                    .unwrap_or(20),
                compare,
                json: rest.contains(&"--json"),
            }
        }
        Some("recover") => {
            reject_unknown_flags("recover", &rest, &[])?;
            Command::Recover
        }
        // `start <name>...`: the other half of `box --keep`. No `--all`: starting every box somebody
        // once kept is not a thing to ask for in one word, and the names are what the operator means.
        Some("start") => {
            reject_unknown_flags("start", &rest, &["-a", "--attach"])?;
            let attach = rest.iter().skip(1).any(|a| *a == "-a" || *a == "--attach");
            let names: Vec<String> = rest
                .iter()
                .skip(1)
                .filter(|a| !a.starts_with('-'))
                .map(|s| (*s).to_string())
                .collect();
            if names.is_empty() {
                return Err(Error::Usage(
                    "start [-a] <name>...  (a box created with `box --keep` or `kern create`)",
                ));
            }
            Command::Start { names, attach }
        }
        // `restart [-t N] <name>...`: Docker's restart, on kept boxes. `-t`/`--time` is the grace
        // before the kill, in seconds, as Docker's.
        Some("restart") => {
            let split = split_equals_flags(&rest[1..], &["-t", "--time"], &[])?;
            let mut grace: Option<u64> = None;
            let mut names: Vec<String> = Vec::new();
            let mut it = split.iter();
            while let Some(a) = it.next() {
                match *a {
                    "-t" | "--time" => {
                        grace = Some(
                            it.next()
                                .and_then(|v| v.parse::<u64>().ok())
                                .ok_or(Error::Usage("restart -t <seconds> <name>..."))?,
                        );
                    }
                    f if f.starts_with('-') => {
                        return Err(Error::Cli(format!(
                            "restart: unknown flag \"{f}\" (it takes -t/--time)"
                        )))
                    }
                    n => names.push(n.to_string()),
                }
            }
            if names.is_empty() {
                return Err(Error::Usage("restart [-t N] <name>..."));
            }
            Command::Restart { names, grace }
        }
        // `create [OPTIONS] IMAGE [COMMAND] [ARG...]`, Docker's spelling: the options are `kern box`'s,
        // the first word that is not one (or the value of one) is the image, the rest is the command.
        // Recorded as `box <name> OPTIONS --image IMAGE --keep [-d] -- COMMAND`, detached unless the
        // options ask for a terminal, so `kern start` runs it as Docker's `start` runs a created one.
        Some("create") => {
            let split = split_equals_flags(&rest[1..], VALUE_FLAGS, NO_VALUE_FLAGS)?;
            const SHORT_VALUE: &[&str] = &["-e", "-l", "-p", "-v", "-w", "-u"];
            let mut opts: Vec<String> = Vec::new();
            let mut name: Option<String> = None;
            let mut image: Option<String> = None;
            let mut command: Vec<String> = Vec::new();
            let mut it = split.iter();
            while let Some(a) = it.next() {
                if image.is_some() {
                    command.push((*a).to_string());
                    continue;
                }
                match *a {
                    "--name" => {
                        name = Some(
                            it.next()
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage("create --name <name> IMAGE"))?,
                        );
                    }
                    "--" => {}
                    "--keep" | "-d" | "--detach" => {}
                    f if VALUE_FLAGS.contains(&f) || SHORT_VALUE.contains(&f) => {
                        opts.push(f.to_string());
                        if let Some(v) = it.next() {
                            opts.push((*v).to_string());
                        }
                    }
                    f if f.starts_with('-') => opts.push(f.to_string()),
                    img => image = Some(img.to_string()),
                }
            }
            let image = image.ok_or(Error::Usage("create [OPTIONS] IMAGE [COMMAND] [ARG...]"))?;
            if opts.iter().any(|o| o == "--image" || o == "--rootfs") {
                return Err(Error::Cli(
                    "create: the image is the first word after the options, as Docker's `create` \
                     takes it, not `--image`/`--rootfs`"
                        .to_string(),
                ));
            }
            let name = match name {
                Some(n) => n,
                None => generated_box_name(),
            };
            let interactive = opts.iter().any(|o| {
                matches!(
                    o.as_str(),
                    "-i" | "-t" | "-it" | "-ti" | "--tty" | "--interactive"
                )
            });
            let mut argv: Vec<String> = vec!["box".to_string(), name.clone()];
            argv.extend(opts);
            argv.extend(["--image".to_string(), image.clone(), "--keep".to_string()]);
            if !interactive {
                argv.push("-d".to_string());
            }
            if !command.is_empty() {
                argv.push("--".to_string());
                argv.extend(command);
            }
            Command::Create { name, image, argv }
        }
        Some("export") => {
            let split = split_equals_flags(&rest[1..], &["-o", "--output"], &[])?;
            let mut out: Option<String> = None;
            let mut name: Option<String> = None;
            let mut it = split.iter();
            while let Some(a) = it.next() {
                match *a {
                    "-o" | "--output" => {
                        out = Some(
                            it.next()
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage("export <box> -o <file>"))?,
                        );
                    }
                    f if f.starts_with('-') => {
                        return Err(Error::Cli(format!(
                            "export: unknown flag \"{f}\" (it takes -o/--output)"
                        )))
                    }
                    n => name = Some(n.to_string()),
                }
            }
            Command::Export {
                name: name.ok_or(Error::Usage("export <box> [-o file]"))?,
                out,
            }
        }
        // `rm <name>...`: removes a KEPT box. Deliberately not an alias of `stop`: Docker's `rm`
        // refuses a running container, and so does this, naming `stop` instead of killing anything.
        Some("rm") => {
            // `-v`/`--volumes` is ACCEPTED AND IS ALREADY WHAT kern DOES: a box's anonymous volumes
            // always go with it (see `remove_kept`), because their names are stable and the next
            // box of that name would find the old data. Refusing the flag made `docker rm -fv`
            // muscle memory fail and leave every box in place (MEASURED: `kern rm -f -v` on three
            // boxes, rc 1, all three still listed).
            reject_unknown_flags(
                "rm",
                &rest,
                &["-f", "--force", "-v", "--volumes", "-fv", "-vf"],
            )?;
            let force = rest
                .iter()
                .skip(1)
                .any(|a| matches!(*a, "-f" | "--force" | "-fv" | "-vf"));
            let names: Vec<String> = rest
                .iter()
                .skip(1)
                .filter(|a| !a.starts_with('-'))
                .map(|s| (*s).to_string())
                .collect();
            if names.is_empty() {
                return Err(Error::Usage(
                    "rm [-f] [-v] <name>...  (a stopped box: `kern run` without --rm, `create`, or `box --keep`)",
                ));
            }
            Command::Rm { names, force }
        }
        // `update <box> [--memory M] [--cpus N] [--pids-limit P] [--timeout S]`: change a running
        // box's caps live, and move its deadline.
        Some("update") => {
            reject_unknown_flags(
                "update",
                &rest,
                &["-m", "--memory", "--cpus", "--pids-limit", "--timeout"],
            )?;
            // THE BOX IS THE WORD THAT IS NEITHER A FLAG NOR A FLAG'S VALUE, so the flags may come
            // first, as Docker's `update --cpus 0.5 web` writes them. MEASURED: that line took `0.5`
            // for the box ("no running box named '0.5'").
            let mut name: Option<String> = None;
            let mut words = rest.iter().skip(1);
            while let Some(a) = words.next() {
                if matches!(
                    *a,
                    "-m" | "--memory" | "--cpus" | "--pids-limit" | "--timeout"
                ) {
                    words.next();
                } else if !a.starts_with('-') && name.is_none() {
                    name = Some((*a).to_string());
                }
            }
            let name = name.ok_or(Error::Usage(
                "update <box> [--memory M] [--cpus N] [--pids-limit P] [--timeout S]",
            ))?;
            let memory = match flag_value(&rest, "-m").or_else(|| flag_value(&rest, "--memory")) {
                Some(v) => {
                    let b = kern_common::parse_binary_size(&v).ok_or(Error::Usage(
                        "update: --memory expects a size (e.g. 512m, 1g)",
                    ))?;
                    // The SAME floor as `box`/`run`: lowering a live box's cap to 64 bytes would have
                    // the kernel OOM-kill it the moment the write lands, which is a box destroyed by a
                    // missing unit rather than a cap changed.
                    if kern_common::memory_cap_below_floor(b) {
                        return Err(Error::Cli(cap_below_floor("--memory", &v, b)));
                    }
                    Some(b)
                }
                None => None,
            };
            let cpus = match flag_value(&rest, "--cpus") {
                Some(v) => {
                    let c = v
                        .parse::<f64>()
                        .ok()
                        .filter(|c| *c > 0.0 && c.is_finite())
                        .ok_or(Error::Usage(
                            "update: --cpus expects a positive number (e.g. 1.5)",
                        ))?;
                    Some(c)
                }
                None => None,
            };
            let pids = match flag_value(&rest, "--pids-limit") {
                Some(v) => Some(
                    v.parse::<u64>()
                        .map_err(|_| Error::Usage("update: --pids-limit expects a whole number"))?,
                ),
                None => None,
            };
            let timeout = match flag_value(&rest, "--timeout") {
                Some(v) => Some(v.parse::<u64>().map_err(|_| {
                    Error::Usage(
                        "update: --timeout expects whole seconds from now (0: no deadline)",
                    )
                })?),
                None => None,
            };
            Command::Update {
                name,
                memory,
                cpus,
                pids,
                timeout,
            }
        }
        // `events`: stream box lifecycle events until Ctrl-C (Docker parity, best-effort/daemonless).
        Some("events") => {
            reject_unknown_flags("events", &rest, &[])?;
            Command::Events
        }
        // `diff <box>`: list filesystem changes vs the box's image (Docker parity).
        Some("diff") => {
            reject_unknown_flags("diff", &rest, &["--json"])?;
            match rest.iter().skip(1).find(|a| !a.starts_with('-')) {
                Some(n) => Command::Diff {
                    name: (*n).to_string(),
                    json: rest.contains(&"--json"),
                },
                None => return Err(Error::Usage("diff <box> [--json]")),
            }
        }
        // `wait <box>...`: block until each box exits, print its exit code (Docker parity).
        Some("wait") => {
            reject_unknown_flags("wait", &rest, &[])?;
            let names: Vec<String> = rest
                .iter()
                .skip(1)
                .filter(|a| !a.starts_with('-'))
                .map(|s| (*s).to_string())
                .collect();
            if names.is_empty() {
                return Err(Error::Usage("wait <box>..."));
            }
            Command::Wait { names }
        }
        // `rename <old> <new>`: give a running box a new name (Docker parity).
        Some("rename") => {
            reject_unknown_flags("rename", &rest, &[])?;
            let mut pos = rest.iter().skip(1).filter(|a| !a.starts_with('-'));
            match (pos.next(), pos.next()) {
                (Some(old), Some(new)) => Command::Rename {
                    old: (*old).to_string(),
                    new: (*new).to_string(),
                },
                _ => return Err(Error::Usage("rename <old> <new>")),
            }
        }
        // `port <box> [<container-port>]`: what the host serves for that box's port. Docker's verb,
        // for ONE box; `kern compose <file> port <service> <port>` is the same question for a stack
        // and reaches the same selection code.
        Some("port") => {
            reject_unknown_flags("port", &rest, &[])?;
            let mut pos = rest.iter().skip(1).filter(|a| !a.starts_with('-'));
            match pos.next() {
                Some(name) => Command::Port {
                    name: (*name).to_string(),
                    container_port: pos.next().map(|p| (*p).to_string()),
                },
                None => return Err(Error::Usage("port <box> [<container-port>[/tcp|/udp]]")),
            }
        }
        // `port-forward <box> [--address A] [LOCAL:]BOX_PORT...`: kubectl's verb for a running box.
        Some("port-forward") => {
            reject_unknown_flags("port-forward", &rest, &["--address"])?;
            let mut address = "127.0.0.1".to_string();
            let mut pos: Vec<String> = Vec::new();
            let mut i = 1;
            while i < rest.len() {
                if rest[i] == "--address" {
                    address = rest
                        .get(i + 1)
                        .ok_or(Error::Usage("port-forward --address <ip>"))?
                        .to_string();
                    i += 2;
                    continue;
                }
                pos.push(rest[i].to_string());
                i += 1;
            }
            match pos.split_first() {
                Some((name, specs)) if !specs.is_empty() => Command::PortForward {
                    name: name.clone(),
                    address,
                    specs: specs.to_vec(),
                },
                _ => {
                    return Err(Error::Usage(
                        "port-forward <box> [--address ADDR] [LOCAL:]BOX_PORT...",
                    ))
                }
            }
        }
        Some("history") => {
            reject_unknown_flags("history", &rest, &["-n"])?;
            // A NAME IS NOT A FILTER HERE, and it was dropped in silence: `kern history <image>`,
            // Docker's spelling for an image's layers, printed the last boxes run as if they were
            // its answer. A positional (anything but `-n` and its value) is refused by name.
            let n_value = rest.iter().position(|a| *a == "-n").map(|i| i + 1);
            if let Some(extra) = rest
                .iter()
                .enumerate()
                .skip(1)
                .find(|(i, a)| Some(*i) != n_value && **a != "-n")
                .map(|(_, a)| a)
            {
                return Err(Error::Cli(format!(
                    "history takes no name ('{extra}'): it lists recently run boxes, all of them; \
                     an image's layer history is `kern image history {extra}`"
                )));
            }
            Command::History {
                // A value that is not a count is refused, not read as "no -n": it printed the default.
                count: match n_value {
                    None => 20,
                    Some(i) => rest
                        .get(i)
                        .and_then(|v| v.parse().ok())
                        .filter(|n| *n >= 1)
                        .ok_or(Error::Usage("history -n <count>, a number from 1 up"))?,
                },
            }
        }
        // `login [registry] [--username U]` / `logout [registry]`: registry credentials.
        Some("login") => {
            // AN UNKNOWN FLAG IS REFUSED HERE, and it was not. `--password-stdin` was read by
            // nothing, and because the password is read from stdin anyway when stdin is not a
            // terminal, `kern login -u AWS --password-stdin` APPEARED to work: the flag was
            // discarded, the prompt was printed into the CI log, and the piped line was consumed as
            // the password. It happened to do the right thing; nothing said so, and a typo
            // (`--password-stidn`) would have done the same thing just as silently.
            reject_unknown_flags(
                "login",
                &rest,
                &["--username", "-u", "--password-stdin", "-p", "--password"],
            )?;
            let username = flag_value(&rest, "--username").or_else(|| flag_value(&rest, "-u"));
            // The positional registry is the first bare token that ISN'T the value of `--username`/`-u`.
            let registry = positional_after_flags(&rest, &["--username", "-u", "-p", "--password"]);
            // `-p/--password <value>` is Docker's, and Docker deprecates it in its own help for the
            // reason that applies here too: the value lands in argv, where any process on the host
            // reads it out of `/proc/<pid>/cmdline`. Accepted, because refusing a flag a script
            // already has helps nobody, and named for what it costs.
            let password = flag_value(&rest, "--password").or_else(|| flag_value(&rest, "-p"));
            Command::Login {
                registry,
                username,
                password,
                password_stdin: rest.contains(&"--password-stdin"),
            }
        }
        Some("logout") => Command::Logout {
            registry: positional_after_flags(&rest, &[]),
        },
        // `completions <bash|zsh|fish>`: print a shell-completion script.
        Some("completions") => {
            reject_unknown_flags("completions", &rest, &[])?;
            match rest.get(1) {
                Some(s) if !s.starts_with('-') => Command::Completions {
                    shell: (*s).to_string(),
                },
                _ => return Err(Error::Usage("completions <bash|zsh|fish>")),
            }
        }
        // `top`: live box monitor.
        // `--json` is what a program reads: one frame, or `--stream` one a line (NDJSON); `--tab`
        // adds the records of those tabs (the expensive ones are read only when asked, as on screen).
        // `kern top <name>`: one box's processes, Docker's `docker top`. A word that is not a flag
        // names a box; the TUI takes only flags, so the two cannot be confused.
        Some("top") if rest.get(1).is_some_and(|w| !w.starts_with('-')) => {
            if rest.len() > 2 {
                return Err(Error::Cli(
                    "top <name>: kern reads the box's processes itself and takes no `ps` options \
                     after the name (Docker hands them to `ps`)"
                        .to_string(),
                ));
            }
            Command::TopBox {
                name: rest.get(1).map(|w| (*w).to_string()).unwrap_or_default(),
            }
        }
        Some("top") => {
            let mut json = false;
            let mut stream = false;
            let mut tabs: Vec<usize> = Vec::new();
            let mut interval_ms: Option<u64> = None;
            let mut i = 1;
            while i < rest.len() {
                let a = rest[i];
                let (flag, inline) = match a.split_once('=') {
                    Some((f, v)) if f.starts_with("--") => (f, Some(v)),
                    _ => (a, None),
                };
                let mut value = |name: &'static str| -> Result<String, Error> {
                    match inline {
                        Some(v) => Ok(v.to_string()),
                        None => {
                            i += 1;
                            rest.get(i)
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage(name))
                        }
                    }
                };
                match flag {
                    "--json" => json = true,
                    "--stream" => stream = true,
                    "--tab" => {
                        for t in value("top --json --tab <overview|boxes|images|builds|profiles|storage|sandboxes|logs>[,...]")?
                            .split(',')
                            .map(str::trim)
                            .filter(|t| !t.is_empty())
                        {
                            tabs.push(crate::tui::json_tab(t).ok_or_else(|| {
                                Error::Cli(format!(
                                    "top --tab {t}: not a tab ({})",
                                    crate::tui::json_tab_names()
                                ))
                            })?);
                        }
                    }
                    "--interval" => {
                        let v = value("top --json --stream --interval <seconds> (0.2 or more)")?;
                        let secs: f64 = v.trim().parse().map_err(|_| {
                            Error::Cli(format!("top --interval {v}: not a number of seconds"))
                        })?;
                        if !secs.is_finite() || secs < 0.2 || secs > 3600.0 {
                            return Err(Error::Cli(format!(
                                "top --interval {v}: between 0.2 and 3600 seconds"
                            )));
                        }
                        interval_ms = Some((secs * 1000.0).round() as u64);
                    }
                    other => {
                        return Err(Error::Cli(format!(
                            "top: unknown flag {other:?} (top takes --json, --tab, --stream, --interval)"
                        )))
                    }
                }
                i += 1;
            }
            if !json && (stream || !tabs.is_empty() || interval_ms.is_some()) {
                return Err(Error::Usage(
                    "top --tab / --stream / --interval shape the JSON output: add --json",
                ));
            }
            if interval_ms.is_some() && !stream {
                return Err(Error::Usage(
                    "top --interval is the pace of --stream: add --stream",
                ));
            }
            if json {
                Command::TopJson {
                    tabs,
                    stream,
                    interval_ms: interval_ms.unwrap_or(1000),
                }
            } else {
                Command::Top
            }
        }
        // `compose <file> [up|down] [--no-pod]`: bring up / tear down a stack.
        Some("compose") => {
            // Verbs from COMPOSE_VERBS, so this message cannot list a set the parser does not
            // accept. It listed ten while the parser took eleven, so `systemd` was invisible here.
            // `Error::Usage` wants a `'static`: a `OnceLock` gives one without leaking, and the
            // string is built at most once per process, on an error path that ends it anyway.
            static COMPOSE_USAGE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            let usage: &'static str = COMPOSE_USAGE
                .get_or_init(|| {
                    format!(
                        "compose [<file>...] <{}> [-p NAME] [--env-file F] [--profile P] \
                         [--no-pod] [-d] [--tail N] [-f] [-a] [service...] - with no file, the \
                         directory is searched for {}",
                        crate::commands::compose_verbs_help(),
                        COMPOSE_FILE_NAMES.join(", ")
                    )
                })
                .as_str();
            let mut files: Vec<String> = Vec::new();
            let mut project: Option<String> = None;
            let mut env_file: Option<String> = None;
            let mut project_root: Option<String> = None;
            let mut profiles: Vec<String> = Vec::new();
            let mut file: Option<String> = None;
            let mut action: Option<commands::ComposeAction> = None;
            let mut no_pod = false;
            let mut force_pod = false;
            let mut bridge = false;
            let mut allow_privileged = false;
            let mut allow_device_grants = false;
            let mut pull: Option<String> = None;
            let mut stop_timeout: Option<u64> = None;
            let mut kill_signal: Option<i32> = None;
            let mut ignore_pull_failures = false;
            let mut build_args: Vec<String> = Vec::new();
            let mut build_policy = commands::BuildPolicy::default();
            let mut run_name: Option<String> = None;
            let mut run_entrypoint: Option<String> = None;
            let mut run_env: Vec<String> = Vec::new();
            let mut run_volumes: Vec<String> = Vec::new();
            let mut scale: Vec<String> = Vec::new();
            // `compose scale SERVICE=N...`: Docker's verb, read as `up -d --no-recreate --scale`
            // on the services it names (see where the words are split after the loop).
            let mut scale_verb = false;
            let mut index: Option<u32> = None;
            let mut run_user: Option<String> = None;
            // `Some(false)` = `--rmi local`, `Some(true)` = `--rmi all`.
            let mut rmi: Option<bool> = None;
            let mut tail: Option<usize> = None;
            let mut follow = false;
            let mut all = false;
            let mut detach = false;
            let mut remove_volumes = false;
            let mut wait_ready = false;
            let mut wait_timeout: Option<u64> = None;
            let mut exit_code_from: Option<String> = None;
            let mut abort_on_exit = false;
            let mut remove_orphans = false;
            let mut ps_quiet = false;
            let mut ps_services = false;
            let mut config_flags = commands::ConfigFlags::default();
            let mut ps_format: Option<String> = None;
            let mut run_cmd: Vec<String> = Vec::new();
            let mut run_rm = false;
            let mut no_deps = false;
            // `--force-recreate` / `--no-recreate`: tracked as two booleans rather than one policy
            // so the contradiction of writing BOTH can be refused by name, the way Docker refuses it.
            let mut force_recreate = false;
            let mut no_recreate = false;
            let mut renew_anon_volumes = false;
            let mut log_timestamps = false;
            let (mut log_since, mut log_until) = (None, None);
            let mut no_log_prefix = false;
            let log_now = log_clock_now();
            let mut services: Vec<String> = Vec::new();
            let mut it = rest.iter().skip(1).peekable();
            while let Some(a) = it.next() {
                // `run <service> <command…>`: ONCE THE SERVICE IS NAMED, THE REST IS THE COMMAND,
                // flags and all. Without this, `run web sh -c 'exit 7'` has `-c` read as a kern
                // flag and the invocation from every project README is a usage error.
                if matches!(
                    action,
                    Some(commands::ComposeAction::Run) | Some(commands::ComposeAction::Exec)
                ) && !services.is_empty()
                {
                    run_cmd.push((*a).to_string());
                    continue;
                }
                // `--flag=value` IS THE SAME FLAG. Docker accepts both spellings and real scripts
                // use both: Sentry's `install.sh` runs `docker compose … run --pull=never --rm`,
                // and kern answered `unknown flag '--pull=never'`, which stopped the official
                // installer of a stack this runtime claims to run. Normalised HERE and not before
                // the loop, because after `run <service>` every token belongs to the command and
                // `mycmd --opt=1` must reach it whole.
                let (key, inline) = match a.split_once('=') {
                    Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                    _ => (*a, None),
                };
                match key {
                    "--no-pod" => no_pod = true,
                    // `--bridge`: the third wiring, and the only one that is Docker's arrangement.
                    // Each service gets its own network namespace on a bridge the pod holds, so a
                    // port a service binds on its loopback is ITS OWN, two services may bind the
                    // same container port, and peers meet at addresses instead of through a relay.
                    "--bridge" => bridge = true,
                    // The explicit opt-OUT of the auto-selection below. Without it a file that
                    // expresses segregation is wired per service, which is what it asked for; with
                    // it the stack keeps one namespace and the segregation is dropped, which is what
                    // kern did before and is still the faster wiring.
                    "--pod" => force_pod = true,
                    // `--pull <policy>`: Docker's per-invocation override, mapped through the ONE
                    // table the `pull_policy:` key uses (`pull_policy_word`). A word neither
                    // vocabulary knows is REFUSED rather than ignored: silently pulling when the
                    // caller asked not to is the failure this flag exists to prevent.
                    "--pull" => {
                        let raw = inline_or_next(inline, &mut it)
                            .ok_or(Error::Usage("compose --pull <always|missing|never>"))?;
                        match kern_compose::pull_policy_word(&raw) {
                            Some(mapped) => pull = Some(mapped.to_string()),
                            None => {
                                return Err(Error::Usage(
                                    "compose --pull takes always, missing or never",
                                ))
                            }
                        }
                    }
                    // `-t` IS TWO FLAGS AND THE VERB DECIDES WHICH, exactly as it does under
                    // Docker: `compose logs -t` asks for timestamps, `compose down -t 30` for a stop
                    // grace. The guarded arm comes FIRST, so the verb is consulted before the
                    // fallback claims the token; written the other way round the compiler says so
                    // (`unreachable pattern`), which is how the ordering was found.
                    "-t" | "--timestamps" if action == Some(commands::ComposeAction::Logs) => {
                        log_timestamps = true
                    }
                    // `kill -s <SIGNAL>`: Docker's `compose kill -s`, on `kill` only.
                    "-s" | "--signal" if action == Some(commands::ComposeAction::Kill) => {
                        let raw = inline_or_next(inline, &mut it)
                            .ok_or(Error::Usage("compose kill -s <SIGNAL>"))?;
                        kill_signal = Some(parse_signal(&raw).map_err(|_| {
                            Error::Usage(
                                "compose kill -s <NAME|NUM>: a signal name (TERM, HUP, USR1, WINCH, KILL, ... with or without SIG) or a number",
                            )
                        })?);
                    }
                    // `-t/--timeout <secs>`: the stop grace for THIS teardown, replacing what each
                    // box recorded at start. `0` is a real value (Docker reads it as "kill now"), so
                    // a parse failure is refused rather than folded into the default.
                    "-t" | "--timeout" => {
                        let raw = inline_or_next(inline, &mut it)
                            .ok_or(Error::Usage("compose -t <seconds>"))?;
                        stop_timeout =
                            Some(raw.trim().parse::<u64>().map_err(|_| {
                                Error::Usage("compose -t <seconds> (a whole number)")
                            })?);
                    }
                    // `--ignore-pull-failures` is what `compose pull` ALREADY does for a service that
                    // declares `build:`, and the flag asks for it unconditionally: a registry that
                    // does not have an image is reported and the run continues.
                    "--ignore-pull-failures" => ignore_pull_failures = true,
                    // `run --name <n>` and `run --entrypoint <cmd>`: Docker's two one-off overrides.
                    // Sentry's installer uses both in one command to run a migration under a name it
                    // then waits on.
                    "--name" => {
                        run_name = Some(
                            inline_or_next(inline, &mut it)
                                .ok_or(Error::Usage("compose run --name <name>"))?,
                        )
                    }
                    "--entrypoint" => {
                        run_entrypoint = Some(
                            inline_or_next(inline, &mut it)
                                .ok_or(Error::Usage("compose run --entrypoint <command>"))?,
                        )
                    }
                    // `run -e KEY=VALUE`, repeatable: an environment entry for THIS one-off, on top
                    // of the service's own. Sentry's installer bootstraps its node store with three
                    // of them in one command.
                    "-e" | "--env" => run_env.push(
                        inline_or_next(inline, &mut it)
                            .ok_or(Error::Usage("compose run -e KEY=VALUE"))?,
                    ),
                    // `run -v SRC:DST[:ro]`, repeatable: Docker's per-run mount. MEASURED on a
                    // sandbox case written for both runtimes: `run --rm -v "$PWD/x.py:/tmp/x.py:ro"
                    // sandbox python /tmp/x.py` ran under Docker, and kern took the mount spec for
                    // the SERVICE name ("no service '/home/...:ro'").
                    // ONLY FOR `run`: `-v` on `down` is "remove the volumes", and the verb decides,
                    // as it does for `-t`.
                    // `port --index N` / `exec --index N`: which replica, as Docker counts them (1 is
                    // the first).
                    "--index" => {
                        index = Some(
                            inline_or_next(inline, &mut it)
                                .and_then(|v| v.parse::<u32>().ok())
                                .filter(|n| *n >= 1)
                                .ok_or(Error::Usage("compose port|exec --index N (1 or more)"))?,
                        )
                    }
                    // `up --scale SERVICE=NUM`: Docker's replica count, repeatable.
                    "--scale" => scale.push(
                        inline_or_next(inline, &mut it)
                            .ok_or(Error::Usage("compose up --scale SERVICE=NUM"))?,
                    ),
                    "-v" | "--volume" if action == Some(commands::ComposeAction::Run) => {
                        run_volumes.push(
                            inline_or_next(inline, &mut it)
                                .ok_or(Error::Usage("compose run -v SRC:DST[:ro]"))?,
                        )
                    }
                    // `run --user <uid[:gid]>`: Docker's per-invocation identity, which kern's box
                    // already takes as `--user`. Sentry's installer fixes a directory's ownership
                    // with `run --user 0 ... chown`.
                    "-u" | "--user" => {
                        run_user = Some(
                            inline_or_next(inline, &mut it)
                                .ok_or(Error::Usage("compose run --user <uid[:gid]>"))?,
                        )
                    }
                    // `compose build --build-arg K=V`, repeatable, forwarded to every service this
                    // invocation builds. Sentry's installer passes six of them (the proxy set) on
                    // every single build, so without this its `build` step could not run at all.
                    "--build-arg" => build_args.push(
                        inline_or_next(inline, &mut it)
                            .ok_or(Error::Usage("compose build --build-arg K=V"))?,
                    ),
                    // `--rmi <local|all>` on `down`: also remove the stack's images. `local` is
                    // Docker's "only the ones this file produced", which for kern is exactly the
                    // services that declare `build:`; `all` is every image the file names. A third
                    // word is refused rather than folded into one of the two, because the difference
                    // between them is other people's images.
                    "--rmi" => {
                        let raw = inline_or_next(inline, &mut it)
                            .ok_or(Error::Usage("compose down --rmi <local|all>"))?;
                        match raw.trim().to_ascii_lowercase().as_str() {
                            "local" => rmi = Some(false),
                            "all" => rmi = Some(true),
                            _ => return Err(Error::Usage("compose down --rmi takes local or all")),
                        }
                    }
                    // `--quiet-pull` only asks for less output, and kern's pull narration is already
                    // terminal-gated: accepted, with the same note the other no-effect flags get.
                    "--quiet-pull" => eprintln!(
                        "kern: warning: compose: '--quiet-pull' has no effect on kern - ignored"
                    ),
                    "--allow-device-grants" => allow_device_grants = true,
                    // The operator's half of `privileged: true`. Its own flag and not folded into
                    // `--allow-device-grants`: one grants access to named device nodes, the other
                    // relaxes the seccomp filter, and an operator who wants one has not asked for
                    // the other.
                    "--allow-privileged" => allow_privileged = true,
                    // `-f` IS DOCKER'S FILE FLAG BEFORE THE VERB AND ITS FOLLOW FLAG AFTER `logs`,
                    // and reading it as `--follow` everywhere is how `kern compose -f
                    // docker-compose.yml logs web` came to hang. MEASURED by a later pass,
                    // who lost half an hour to a job parked on it, and reproduced here in one pair:
                    // `compose docker-compose.yml logs a` prints and exits, `compose -f
                    // docker-compose.yml logs a` never returns. It is also the invocation in every
                    // project README, since that is how `docker compose` is written, which is why it
                    // silently "worked" for `up -d` (a harmless follow) and bit only on `logs`.
                    "-f" | "--file" if action.is_none() => {
                        let w = inline_or_next(inline, &mut it)
                            .ok_or(Error::Usage("compose -f <file>"))?;
                        // Same slots the positional form fills, so `-f a.yml -f b.yml` merges exactly
                        // as `compose a.yml b.yml` does.
                        if file.is_none() {
                            file = Some(w.clone());
                        }
                        files.push(w);
                    }
                    "-f" | "--follow" => follow = true,
                    "-a" | "--all" => all = true,
                    "-p" | "--project-name" => {
                        project = Some(
                            inline_or_next(inline, &mut it)
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage("compose -p <project-name>"))?,
                        );
                    }
                    "--env-file" => {
                        env_file = Some(
                            inline_or_next(inline, &mut it)
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage("compose --env-file <path>"))?,
                        );
                    }
                    // `--project-root <dir>`: THE OPERATOR WIDENS THE PROJECT, the file cannot.
                    // MEASURED on LLMSystems/vLLMux: its compose file is in `deploy/` and builds
                    // from `..`; docker runs it, kern refused "escapes the compose directory". The
                    // refusal stays the default, because a downloaded file must not reach
                    // `../../.ssh`; this names a directory that contains the file and lets its
                    // paths reach anywhere inside it. Paths still RESOLVE from the file's
                    // directory, as docker's do, so the meaning of every path is unchanged.
                    "--project-root" => {
                        project_root = Some(
                            inline_or_next(inline, &mut it)
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage("compose --project-root <dir>"))?,
                        );
                    }
                    "--profile" => {
                        profiles.push(
                            inline_or_next(inline, &mut it)
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage("compose --profile <name>"))?,
                        );
                    }
                    // Presentation/scheduling knobs with no semantic effect here: accepted so a Docker
                    // script runs unchanged, and NOTED so nobody believes they did something.
                    // `--parallel` is not silently honoured - kern has its own concurrency cap.
                    "--ansi" | "--progress" | "--parallel" => {
                        let v = inline_or_next(inline, &mut it).unwrap_or_default();
                        eprintln!(
                            "kern: warning: compose: '{a} {v}' has no effect on kern - ignored"
                        );
                    }
                    "--no-ansi" | "--compatibility" | "--dry-run" => {
                        eprintln!("kern: warning: compose: '{a}' has no effect on kern - ignored");
                    }
                    // `-d`/`--detach` is how almost every Docker user starts a stack. It now carries
                    // the meaning it names: WITH it `up` returns as soon as the stack is up, and
                    // WITHOUT it an interactive `up` streams the stack's logs like Docker's. It used
                    // to be a no-op, which made the two spellings indistinguishable.
                    "-d" | "--detach" => detach = true,
                    // `down -v` deletes this project's named volumes, as Docker's does. Refused
                    // before, with a usage dump that named no flag: MEASURED that kern DOES create
                    // named volumes (under its volumes dir) and never removed them, so a stack torn
                    // down and started fresh silently reused the old data.
                    "-v" | "--volumes" => remove_volumes = true,
                    // `up -d --wait`: hold until every service is ready, which is what a CI job
                    // needs before it runs anything against the stack. Docker's semantics,
                    // measured on 29.6.2 and reproduced here: a service with a healthcheck must
                    // reach `healthy`, one without must still be RUNNING, and a service that has
                    // already exited fails the wait even with status 0.
                    "--wait" => wait_ready = true,
                    // `run --rm`: the spelling every README uses. kern's foreground box leaves no
                    // running entry either way, so this is accepted and honoured rather than
                    // refused on a technicality.
                    "--rm" if action == Some(commands::ComposeAction::Run) => run_rm = true,
                    // `-T` disables the TTY under Docker. kern's `exec` allocates one only when it
                    // is asked to, so the flag names what already happens and is taken silently.
                    "-T" | "--no-TTY"
                        if matches!(
                            action,
                            Some(commands::ComposeAction::Run)
                                | Some(commands::ComposeAction::Exec)
                        ) => {}
                    "--no-deps" => no_deps = true,
                    // `up --force-recreate`: recreate every running service, drift or no drift. The
                    // line a deploy script writes after changing something the definition does not
                    // hash - a bind-mounted config file, a token injected into a shared volume by
                    // the step before. kern compares a fingerprint and leaves a matching service
                    // alone, which is right by default and wrong exactly here.
                    "--force-recreate" => force_recreate = true,
                    // `up --no-recreate`: start what is missing, touch nothing that is running, even
                    // where the file HAS moved.
                    "--no-recreate" => no_recreate = true,
                    // `up -V/--renew-anon-volumes`: discard the anonymous volumes of the services
                    // this `up` starts, instead of carrying the previous run's contents into them.
                    "-V" | "--renew-anon-volumes" => renew_anon_volumes = true,
                    "--no-log-prefix" => no_log_prefix = true,
                    // `logs --no-color` / `up --no-color`: kern never colours its output, so the flag
                    // asks for what already happens. It was refused as unknown, which stopped the CI
                    // scripts that pass it to get clean logs (measured on a day-2 case run against
                    // Docker, which accepts it).
                    "--no-color" => {}
                    "--since" | "--until" => {
                        let v = inline_or_next(inline, &mut it).ok_or(Error::Usage(
                            "compose logs --since/--until <10m|1h30m|1789730443|2026-09-18T12:00:00Z>",
                        ))?;
                        let t = parse_log_window(key, &v, log_now)?;
                        if key == "--since" {
                            log_since = Some(t);
                        } else {
                            log_until = Some(t);
                        }
                    }
                    // `up --exit-code-from S`: the CI line that turns a test service's status into
                    // the job's. MEASURED on Docker 29.6.2: it implies `--abort-on-container-exit`,
                    // the whole stack is torn down when ANY service exits, and the status reported
                    // is the NAMED service's, which is 137 when the abort is what killed it.
                    "--exit-code-from" => {
                        exit_code_from = Some(
                            inline_or_next(inline, &mut it)
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage("compose --exit-code-from <service>"))?,
                        );
                        abort_on_exit = true;
                    }
                    "--abort-on-container-exit" => abort_on_exit = true,
                    // `down --remove-orphans`: stop this project's boxes whose service the file no
                    // longer names, which is what a renamed service leaves behind.
                    "--remove-orphans" => remove_orphans = true,
                    // `ps` FORMATTING, threaded straight to `kern ps`, which is the renderer the
                    // compose view already uses. These are the three spellings a deploy script
                    // reaches for: `ps -q` for a loop over ids, `--services` for a loop over names,
                    // `--format json` for anything that parses.
                    "-q" | "--quiet" => ps_quiet = true,
                    "--services" => ps_services = true,
                    // `config`'s views, as `docker compose config` spells them.
                    "--images" => config_flags.images = true,
                    "--networks" => config_flags.networks = true,
                    "--profiles" => config_flags.profiles = true,
                    "--environment" => config_flags.environment = true,
                    "--variables" => config_flags.variables = true,
                    "--no-interpolate" => config_flags.no_interpolate = true,
                    "--hash" => {
                        config_flags.hash = Some(
                            inline_or_next(inline, &mut it)
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage("compose config --hash <service,...|*>"))?,
                        );
                    }
                    "-o" | "--output" => {
                        config_flags.output = Some(
                            inline_or_next(inline, &mut it)
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage("compose config -o <file>"))?,
                        );
                    }
                    "--format" => {
                        ps_format = Some(
                            inline_or_next(inline, &mut it)
                                .map(|v| (*v).to_string())
                                .ok_or(Error::Usage(
                                    "compose --format <template|json> (config: yaml|json)",
                                ))?,
                        );
                    }
                    "--wait-timeout" => {
                        wait_timeout = Some(
                            inline_or_next(inline, &mut it)
                                .and_then(|v| v.parse::<u64>().ok())
                                .ok_or(Error::Usage("compose --wait-timeout N (seconds)"))?,
                        );
                        wait_ready = true;
                    }
                    // `--build` and `--no-build` mean what they mean to docker for a service that
                    // names an image AND declares `build:` (see `commands::BuildPolicy`). A service
                    // with `build:` alone is rebuilt on every `up` regardless, from kern's layer
                    // cache: with the Dockerfile edited between two runs, docker without `--build`
                    // printed the OLD marker and kern the new one (measured).
                    "--build" => build_policy = commands::BuildPolicy::Always,
                    "--no-build" => build_policy = commands::BuildPolicy::Never,
                    "--tail" => {
                        // A non-numeric `--tail` is a typo, not "show everything": refuse it.
                        tail = Some(
                            inline_or_next(inline, &mut it)
                                .and_then(|v| v.parse::<usize>().ok())
                                .ok_or(Error::Usage("compose --tail N (a number of lines)"))?,
                        );
                    }
                    f if f.starts_with('-') => {
                        return Err(Error::Compose(unknown_compose_flag(f)));
                    }
                    // First bare word that names a verb IS the verb; the file is the first bare word
                    // that is not one (Docker puts the file behind `-f`, kern takes it positionally).
                    w => {
                        if action.is_none() && w == "scale" {
                            action = Some(commands::ComposeAction::Up);
                            detach = true;
                            no_recreate = true;
                            scale_verb = true;
                            continue;
                        }
                        if action.is_none() {
                            if let Some(act) = commands::ComposeAction::from_verb(w) {
                                action = Some(act);
                                continue;
                            }
                            // A DOCKER VERB KERN DOES NOT HAVE IS REFUSED BY NAME, before it can be
                            // read as something else. Without this, `kern compose f.yml create`
                            // parsed `create` as a SERVICE name and reported "no such service:
                            // create", which sends the reader to look at their file for a service
                            // they never wrote. The word is a verb; the answer has to be about the
                            // verb.
                            if let Some(why) = refused_compose_verb(w) {
                                return Err(Error::Compose(why));
                            }
                        }
                        // AFTER THE VERB A WORD IS A SERVICE, as docker reads it, unless it is
                        // plainly a compose file. MEASURED in the field: `kern compose up -d
                        // immich-machine-learning`, typed in a directory holding
                        // `docker-compose.yml` exactly as immich's docs write it, answered
                        // "reading immich-machine-learning: No such file or directory". kern's own
                        // positional file comes BEFORE the verb, and a file named after it still
                        // works when it looks like one.
                        // ⛔ AFTER `cp` A WORD IS A PATH, and an existing file is the ordinary case:
                        // `compose cp ask.py agent:/tmp/ask.py`, from the directory holding both,
                        // read `ask.py` as the compose file ("line 1: expected `key: value`").
                        let after_paths = matches!(action, Some(commands::ComposeAction::Cp));
                        let looks_like_a_file = w.ends_with(".yml")
                            || w.ends_with(".yaml")
                            || w.ends_with(".toml")
                            || (!after_paths && std::path::Path::new(w).is_file());
                        if file.is_none() && (action.is_none() || looks_like_a_file) {
                            file = Some(w.to_string());
                            files.push(w.to_string());
                        } else if action.is_none()
                            && (w.ends_with(".yml") || w.ends_with(".yaml") || w.ends_with(".toml"))
                        {
                            // Another compose FILE (kern takes them positionally; the shim turns each
                            // Docker `-f` into one of these). Anything else selects services.
                            files.push(w.to_string());
                        } else {
                            // Anything after the file and the verb selects services (`logs api web`).
                            services.push(w.to_string());
                        }
                    }
                }
            }
            // NO FILE NAMED IS `docker compose <verb>`, WHICH IS HOW THE COMMAND IS ACTUALLY
            // WRITTEN. Every README, every `npm start`, every `Makefile` runs `docker compose up -d`
            // from the directory holding the file, and kern answered a usage dump listing a
            // positional `<file>` it did not have to require: `kern up` and `kern down` have
            // discovered the file in the working directory since they existed, from the same four
            // names Docker looks for. The verb form now reaches the same discovery, so the two
            // spellings cannot disagree about which file a directory means.
            //
            // A BARE `kern compose` STILL PRINTS USAGE. Discovery answers "which file", not "which
            // verb", and a lone `kern compose` has named neither: guessing `up` there would start a
            // stack on a keystroke, which is the one outcome nobody would have wanted.
            // `scale web=3 api=2` IS `up --scale web=3 --scale api=2 web api`: the replica counts
            // of the services it names, and only those services (with their dependencies unless
            // `--no-deps`), left running in the background, as Docker's `compose scale` does.
            if scale_verb {
                let (counts, names): (Vec<String>, Vec<String>) =
                    services.drain(..).partition(|w| w.contains('='));
                if counts.is_empty() || !names.is_empty() {
                    return Err(Error::Usage("compose scale SERVICE=REPLICAS..."));
                }
                for c in counts {
                    let (svc, n) = c.split_once('=').unwrap_or_default();
                    if svc.is_empty() || n.parse::<u32>().is_err() {
                        return Err(Error::Usage("compose scale SERVICE=REPLICAS..."));
                    }
                    services.push(svc.to_string());
                    scale.push(c);
                }
            }
            // `compose ls` names no file: read as one, it answered "reading ls: No such file".
            if let [only] = files.as_slice() {
                if action.is_none() && !std::path::Path::new(only).exists() {
                    if let Some(why) = refused_compose_verb(only) {
                        return Err(Error::Compose(why));
                    }
                }
            }
            let mut files_from = commands::ComposeFilesFrom::Named;
            if files.is_empty() {
                if action.is_none() {
                    return Err(Error::Usage(usage));
                }
                let (found, from) = compose_files_for_no_file(env_file.as_deref())
                    .ok_or_else(no_compose_file_here)?;
                file = found.first().cloned();
                files.extend(found);
                files_from = from;
            }
            // `--` AFTER THE SERVICE IS A SEPARATOR, NOT THE PROGRAM TO RUN. The loop above sends
            // everything after the service name into the command, flags and all, which is what makes
            // `run web sh -c 'exit 7'` work. It also swallowed the `--` that people type out of habit
            // and that `docker compose` accepts and drops, so `exec -T web -- echo hi` tried to
            // execute a file called `--` and died with `execvp failed: No such file or directory`.
            // MEASURED before the fix: without `--` it printed `hi`, with it exit 127 and that error;
            // `kern exec <box> -- echo hi` has always worked, so the two verbs disagreed.
            //
            // ONLY THE FIRST TOKEN, and only when it is exactly `--`: a later one belongs to the
            // command (`sh -c 'git log --'`) and is none of kern's business.
            if run_cmd.first().is_some_and(|a| a == "--") {
                run_cmd.remove(0);
            }
            let _ = file;
            // THE TWO CONTRADICT EACH OTHER AND ARE REFUSED TOGETHER, by name, as Docker refuses
            // them. Picking one silently would recreate a stack somebody asked not to touch, or
            // leave one somebody asked to replace, and either way the command line said otherwise.
            let recreate =
                match (force_recreate, no_recreate) {
                    (true, true) => return Err(Error::Compose(
                        "--force-recreate and --no-recreate cannot be combined: one says recreate \
                         every running service, the other says recreate none"
                            .to_string(),
                    )),
                    (true, false) => commands::RecreatePolicy::Always,
                    (false, true) => commands::RecreatePolicy::Never,
                    (false, false) => commands::RecreatePolicy::OnDrift,
                };
            Command::Compose {
                files,
                action: action.unwrap_or(commands::ComposeAction::Up),
                pull,
                stop_timeout,
                kill_signal,
                ignore_pull_failures,
                build_args,
                build_policy,
                run_name,
                run_entrypoint,
                run_env,
                run_volumes,
                scale,
                index,
                run_user,
                rmi,
                recreate,
                renew_anon_volumes,
                log_timestamps,
                log_window: (log_since, log_until),
                no_log_prefix,
                no_pod,
                bridge,
                allow_privileged,
                force_pod,
                allow_device_grants,
                detach,
                remove_volumes,
                wait_ready,
                wait_timeout,
                run_cmd,
                run_rm,
                no_deps,
                exit_code_from,
                abort_on_exit,
                remove_orphans,
                ps_quiet,
                ps_services,
                ps_format,
                tail,
                follow,
                all,
                services,
                project,
                env_file,
                project_root,
                profiles,
                files_from,
                config_flags,
            }
        }
        // `up [--no-pod]` / `down`: Docker-familiar shorthands that DISCOVER a compose file in the CWD
        // (`docker-compose.yml`/`compose.yml`/…) and bring it up / tear it down. The whole point of the
        // compat surface: land in a dir with a compose file, type `kern up`, it just works.
        Some("up") | Some("down") => {
            let action = if rest.first().copied() == Some("down") {
                commands::ComposeAction::Down
            } else {
                commands::ComposeAction::Up
            };
            // EVERY WORD IS READ, ONCE, the way the explicit form reads it: a flag the shorthand took
            // without acting on (`kern up --exit-code-from tests` ran the stack and reported 0
            // whatever the tests did) is a CI job green by accident. The value flags mean what they
            // mean in `compose <file> up`; a flag neither form has is refused by name; a bare word
            // is a service, as in `docker compose up web`.
            let verb = rest.first().copied().unwrap_or("up");
            let (mut no_pod, mut bridge, mut force_pod) = (false, false, false);
            let (mut allow_device_grants, mut allow_privileged) = (false, false);
            let (mut force_recreate, mut no_recreate, mut renew_anon_volumes) =
                (false, false, false);
            let (mut detach, mut remove_volumes, mut wait_ready) = (false, false, false);
            let (mut no_deps, mut remove_orphans, mut abort_on_exit) = (false, false, false);
            let mut wait_timeout: Option<u64> = None;
            let mut exit_code_from: Option<String> = None;
            let mut build_policy = commands::BuildPolicy::default();
            let mut services: Vec<String> = Vec::new();
            let mut words = rest.iter().skip(1).peekable();
            while let Some(word) = words.next() {
                let (flag, inline) = match word.split_once('=') {
                    Some((f, v)) if f.starts_with("--") => (f, Some(v)),
                    _ => (*word, None),
                };
                let plain = inline.is_none();
                match flag {
                    "--wait-timeout" => {
                        wait_timeout = Some(
                            inline_or_next(inline, &mut words)
                                .and_then(|v| v.parse::<u64>().ok())
                                .ok_or(Error::Usage("up --wait-timeout N (seconds)"))?,
                        );
                        wait_ready = true;
                    }
                    "--exit-code-from" => {
                        exit_code_from = Some(
                            inline_or_next(inline, &mut words)
                                .filter(|v| !v.is_empty() && !v.starts_with('-'))
                                .ok_or(Error::Usage("up --exit-code-from <service>"))?,
                        );
                        abort_on_exit = true;
                    }
                    "--abort-on-container-exit" if plain => abort_on_exit = true,
                    "--build" if plain => build_policy = commands::BuildPolicy::Always,
                    "--no-build" if plain => build_policy = commands::BuildPolicy::Never,
                    "--no-pod" if plain => no_pod = true,
                    "--bridge" if plain => bridge = true,
                    "--pod" if plain => force_pod = true,
                    "--allow-device-grants" if plain => allow_device_grants = true,
                    "--allow-privileged" if plain => allow_privileged = true,
                    "--force-recreate" if plain => force_recreate = true,
                    "--no-recreate" if plain => no_recreate = true,
                    "-V" | "--renew-anon-volumes" if plain => renew_anon_volumes = true,
                    "-d" | "--detach" if plain => detach = true,
                    "-v" | "--volumes" if plain => remove_volumes = true,
                    "--wait" if plain => wait_ready = true,
                    "--no-deps" if plain => no_deps = true,
                    "--remove-orphans" if plain => remove_orphans = true,
                    f if f.starts_with('-') => {
                        return Err(Error::Compose(format!(
                            "kern {verb}: unknown flag '{f}'. The shorthand takes: -d/--detach, --wait, \
                             --wait-timeout N, --exit-code-from S, --abort-on-container-exit, --build, \
                             --no-build, --no-deps, --force-recreate, --no-recreate, -V/--renew-anon-volumes, \
                             --remove-orphans, -v/--volumes (on `down`), --no-pod, --pod, --bridge, \
                             --allow-privileged, --allow-device-grants, --progress MODE. Every other flag is \
                             the explicit form's: `kern compose <file> {verb} ...`"
                        )));
                    }
                    service => services.push(service.to_string()),
                }
            }
            let (files, files_from) =
                compose_files_for_no_file(None).ok_or_else(no_compose_file_here)?;
            Command::Compose {
                files,
                action,
                // The shorthand takes no `--pull`: it is `kern up` in a directory, and a policy
                // override belongs to the explicit form.
                pull: None,
                stop_timeout: None,
                kill_signal: None,
                ignore_pull_failures: false,
                build_args: Vec::new(),
                build_policy,
                run_name: None,
                run_entrypoint: None,
                run_env: Vec::new(),
                run_volumes: Vec::new(),
                scale: Vec::new(),
                index: None,
                run_user: None,
                rmi: None,
                // The shorthand carries the recreate overrides too: `kern up --force-recreate` in a
                // directory is the same habit as the explicit form, and a flag that parses on one
                // and not the other is a difference nobody can hold in their head.
                recreate: match (force_recreate, no_recreate) {
                    (true, true) => {
                        return Err(Error::Compose(
                            "--force-recreate and --no-recreate cannot be combined: one says \
                             recreate every running service, the other says recreate none"
                                .to_string(),
                        ))
                    }
                    (true, false) => commands::RecreatePolicy::Always,
                    (false, true) => commands::RecreatePolicy::Never,
                    (false, false) => commands::RecreatePolicy::OnDrift,
                },
                renew_anon_volumes,
                // The `kern up`/`kern down` shorthand has no `logs` verb, so the log flags cannot be
                // typed on it and carry their defaults rather than a parse nobody can reach.
                log_timestamps: false,
                log_window: (None, None),
                no_log_prefix: false,
                no_pod,
                bridge,
                allow_privileged,
                force_pod,
                allow_device_grants,
                // The shorthand takes `-d` too: `kern up -d` is the same habit as `docker compose
                // up -d`, and without it an interactive `kern up` streams like Docker's.
                detach,
                remove_volumes,
                wait_ready,
                wait_timeout,
                run_cmd: Vec::new(),
                run_rm: false,
                no_deps,
                exit_code_from,
                abort_on_exit,
                remove_orphans,
                ps_quiet: false,
                ps_services: false,
                ps_format: None,
                tail: None,
                follow: false,
                all: false,
                services,
                project: None,
                env_file: None,
                project_root: None,
                profiles: Vec::new(),
                files_from,
                config_flags: commands::ConfigFlags::default(),
            }
        }
        // `config`: list resource profiles from kern.toml.
        Some("config" | "cfg") => {
            let sub = rest
                .get(1)
                .filter(|s| !s.starts_with('-'))
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| "list".into());
            match sub.as_str() {
                "list" | "edit" | "setup" | "probe" | "clear" => {
                    // A flag these verbs do not take is REFUSED, never ignored: a script that asked
                    // for JSON and silently got prose could not tell, and the same held for any typo.
                    // `--json` is accepted by `list` ALONE, because `list` is the only read verb here;
                    // on `edit`/`setup`/`probe`/`clear` it stays an error rather than being tolerated,
                    // since those change things and a caller passing --json to them has the wrong verb.
                    let json = rest.contains(&"--json");
                    for a in rest.iter().skip(1) {
                        let s: &str = a;
                        let ok = matches!(s, "--force" | "--yes" | "-y")
                            || (s == "--json" && sub == "list");
                        if s.starts_with('-') && !ok {
                            return Err(Error::Cli(format!(
                                "config {sub}: unknown flag {s:?} - `config list` takes --json; `config setup`/`clear` take --force/--yes/-y"
                            )));
                        }
                    }
                    Command::Config {
                        force: rest
                            .iter()
                            .any(|a| *a == "--force" || *a == "--yes" || *a == "-y"),
                        json,
                        sub,
                    }
                }
                "add" => Command::ConfigAdd {
                    args: rest.iter().skip(2).map(|s| (*s).to_string()).collect(),
                },
                "rm" | "remove" | "delete" => Command::ConfigRm {
                    args: rest.iter().skip(2).map(|s| (*s).to_string()).collect(),
                },
                // The `[kern]` settings. `get` is the one read verb and the one that takes --json;
                // any other flag is refused rather than taken as a key or a value, so `set
                // log_max_size --force` cannot write "--force" anywhere.
                "set" | "get" | "unset" => {
                    let json = sub == "get" && rest.contains(&"--json");
                    let mut args: Vec<String> = Vec::new();
                    for a in rest.iter().skip(2) {
                        let s: &str = a;
                        if s == "--json" && sub == "get" {
                            continue;
                        }
                        if s.starts_with('-') {
                            return Err(Error::Cli(format!(
                                "config {sub}: unknown flag {s:?} - only `config get` takes --json"
                            )));
                        }
                        args.push(s.to_string());
                    }
                    match sub.as_str() {
                        "set" => Command::ConfigSet { args },
                        "get" => Command::ConfigGet { args, json },
                        _ => Command::ConfigUnset { args },
                    }
                }
                _ => return Err(Error::Usage(crate::commands::CONFIG_USAGE)),
            }
        }
        // `validate [path]`: parse a kern.toml and report OK or the offending line.
        // `uninstall`: the confirm flag is spelled as the other destructive verbs spell it
        // (`config clear`), and an unknown flag is refused rather than ignored, so `--dry-run` (which
        // does not exist, because a dry run IS the default) cannot be mistaken for a no-op switch.
        Some("uninstall") => {
            for a in rest.iter().skip(1) {
                let s: &str = a;
                if s.starts_with('-') && !matches!(s, "--yes" | "-y" | "--force" | "--keep-images")
                {
                    return Err(Error::Cli(format!(
                        "uninstall: unknown flag {s:?} - it takes --yes (or --force) and --keep-images"
                    )));
                }
            }
            Command::Uninstall {
                yes: rest
                    .iter()
                    .any(|a| *a == "--yes" || *a == "-y" || *a == "--force"),
                keep_images: rest.contains(&"--keep-images"),
            }
        }
        Some("self-update") => Command::SelfUpdate(parse_self_update(&rest[1..])?),
        Some("validate") => {
            reject_unknown_flags("validate", &rest, &[])?;
            Command::Validate {
                path: rest
                    .iter()
                    .skip(1)
                    .find(|a| !a.starts_with('-'))
                    .map(|s| (*s).to_string()),
            }
        }
        // `examples`: print an example kern.toml.
        Some("examples" | "example") => {
            reject_unknown_flags("examples", &rest, &[])?;
            Command::Examples
        }
        // `volume <sub> …`: manage named volumes.
        Some("volume" | "vol") => Command::Volume {
            args: rest.iter().skip(1).map(|s| (*s).to_string()).collect(),
        },
        // `run [--memory M] [--cpus N] [--] <cmd...>`: cap a command without a full sandbox.
        Some("run") => parse_run(&rest)?,
        Some("limit") => {
            let cmd = match rest.iter().position(|a| *a == "--") {
                Some(at) => shell_line(rest.get(at + 1..).unwrap_or_default()),
                None => shell_line(rest.get(1..).unwrap_or_default()),
            };
            let cmd = if cmd.is_empty() {
                "<command>".to_string()
            } else {
                cmd
            };
            return Err(Error::Cli(format!(
                "`kern limit` was removed in kern 0.61.0: kern runs containers, as Docker does, and \
                 a command of this host capped without one is not a container. systemd does it: {}",
                systemd_cap_line(&cmd)
            )));
        }
        Some(other) => return Err(Error::UnknownCommand(other.to_string())),
    };
    Ok((opts, cmd))
}

/// Parse the `box` subcommand. `--plan` previews the isolation sequence (no privileges);
/// `--rootfs <dir>` or `--image <ref>` runs the command (after `--`, default `/bin/sh`) in a
/// Resolve a Docker-style `--ulimit NAME=SOFT[:HARD]` into `(RLIMIT_*, soft, hard)`.
///
/// Only POSIX resources with a stable `RLIMIT_*` constant are accepted; an unknown name is REFUSED
/// rather than ignored, because a limit the workload believes is in force but is not is exactly the
/// silent-divergence class this codebase refuses. `unlimited`, `infinity` and `-1` mean
/// `RLIM_INFINITY`; a bare `NAME=N` sets soft and hard alike, as Docker does.
/// Resolve a signal written as a name (`SIGTERM`, `TERM`) or a number (`15`).
///
/// Only signals a stop contract can meaningfully use are accepted; an unknown name is REFUSED rather
/// than quietly falling back to SIGTERM, because a workload trapping SIGUSR1 that silently got
/// SIGTERM would shut down the wrong way and look like the trap never ran.
/// The same table, for a signal that came from an IMAGE rather than from a flag.
///
/// `None` RATHER THAN A REFUSAL, and the difference is who wrote the value. A flag is typed by the
/// person running kern, so an unknown name is their typo and must be refused before anything starts.
/// An image's `STOPSIGNAL` is written by whoever built the image, is read on a path where there is
/// no usage error to return, and a name kern does not know (`SIGPWR`, say) must not stop a box from
/// running: the caller falls back to `SIGTERM`, which is what kern did before it read the field at
/// all.
pub(crate) fn parse_signal_name(s: &str) -> Option<i32> {
    parse_signal(s).ok()
}

fn parse_signal(s: &str) -> Result<i32, Error> {
    const USAGE: &str = "--stop-signal <NAME|NUM>: a signal name (TERM, HUP, USR1, WINCH, KILL, ... with or without SIG) or a number";
    let t = s.trim();
    if let Ok(n) = t.parse::<i32>() {
        return if (1..=64).contains(&n) {
            Ok(n)
        } else {
            Err(Error::Usage(USAGE))
        };
    }
    let name = t.to_ascii_uppercase();
    let name = name.strip_prefix("SIG").unwrap_or(&name);
    Ok(match name {
        "TERM" => libc::SIGTERM,
        "INT" => libc::SIGINT,
        "QUIT" => libc::SIGQUIT,
        "HUP" => libc::SIGHUP,
        "USR1" => libc::SIGUSR1,
        "USR2" => libc::SIGUSR2,
        "KILL" => libc::SIGKILL,
        // The rest of Linux's standard names, as `docker kill -s` takes them. MEASURED: `kern kill -s
        // WINCH box` was a usage error while `-s 28` and `docker kill -s WINCH` both worked.
        "ABRT" | "IOT" => libc::SIGABRT,
        "ALRM" => libc::SIGALRM,
        "BUS" => libc::SIGBUS,
        "CHLD" | "CLD" => libc::SIGCHLD,
        "CONT" => libc::SIGCONT,
        "FPE" => libc::SIGFPE,
        "ILL" => libc::SIGILL,
        "IO" | "POLL" => libc::SIGIO,
        "PIPE" => libc::SIGPIPE,
        "PROF" => libc::SIGPROF,
        "PWR" => libc::SIGPWR,
        "SEGV" => libc::SIGSEGV,
        "STKFLT" => libc::SIGSTKFLT,
        "STOP" => libc::SIGSTOP,
        "SYS" => libc::SIGSYS,
        "TRAP" => libc::SIGTRAP,
        "TSTP" => libc::SIGTSTP,
        "TTIN" => libc::SIGTTIN,
        "TTOU" => libc::SIGTTOU,
        "URG" => libc::SIGURG,
        "VTALRM" => libc::SIGVTALRM,
        "WINCH" => libc::SIGWINCH,
        "XCPU" => libc::SIGXCPU,
        "XFSZ" => libc::SIGXFSZ,
        _ => return Err(Error::Usage(USAGE)),
    })
}

/// A whole number of seconds, written as kern writes it (`30`) or as Docker does (`30s`, `1m30s`,
/// `2h`, Go's duration syntax). MEASURED before: `--health-interval 30s`, the form `docker run`
/// requires (it refuses a bare `30`), was a usage error here. A duration that is not a whole number
/// of seconds (`500ms`) is refused rather than rounded: kern counts in seconds, and a value changed
/// in silence is one accepted and not honoured.
/// `v` as MILLISECONDS: a bare number is seconds (as `docker run --health-interval 10` is not, but as
/// this flag always took it), a duration is Docker's (`500ms`, `1m30s`). `None` for anything else.
/// The health cadence is the one time a compose file writes under a second (`interval: 500ms`), so it
/// is carried in milliseconds end to end: in whole seconds `500ms` was not a value, the field was
/// dropped and the box probed every 30 s.
fn millis_or_duration(v: &str) -> Option<u64> {
    let v = v.trim();
    if let Ok(n) = v.parse::<u64>() {
        return n.checked_mul(1000);
    }
    let ns = crate::dockerfile::parse_go_duration_ns(v)?;
    Some(ns / 1_000_000)
}

pub(crate) fn secs_or_duration(v: &str) -> Option<u64> {
    let v = v.trim();
    if let Ok(n) = v.parse::<u64>() {
        return Some(n);
    }
    let ns = crate::dockerfile::parse_go_duration_ns(v)?;
    (ns % 1_000_000_000 == 0).then_some(ns / 1_000_000_000)
}

/// `kill [-s|--signal SIGNAL] <name>... | kill --all`. See the `kill` arm of [`parse`].
fn parse_kill(rest: &[&str]) -> Result<Command, Error> {
    const USAGE: &str = "kill [-s|--signal SIGNAL] <name>... | kill --all";
    let (mut names, mut all, mut signal) = (Vec::new(), false, libc::SIGKILL);
    let mut i = 1;
    while let Some(a) = rest.get(i).copied() {
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with('-') => (f, Some(v)),
            _ => (a, None),
        };
        match flag {
            "--all" | "-a" if inline.is_none() => all = true,
            "-s" | "--signal" => {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        rest.get(i).copied().ok_or(Error::Usage(USAGE))?
                    }
                };
                signal = parse_signal(v).map_err(|_| {
                    Error::Usage(
                        "kill -s <NAME|NUM>: a signal name (TERM, HUP, USR1, WINCH, KILL, ... with or without SIG) or a number",
                    )
                })?;
            }
            f if f.starts_with('-') => {
                reject_unknown_flags("kill", &["kill", a], &["--all", "-a", "-s", "--signal"])?;
                return Err(Error::Usage(USAGE));
            }
            name => names.push(name.to_string()),
        }
        i += 1;
    }
    if !all && names.is_empty() {
        return Err(Error::Usage(USAGE));
    }
    Ok(if signal == libc::SIGKILL {
        Command::Stop {
            names,
            all,
            grace: Some(0),
            kill: true,
        }
    } else {
        Command::Signal { names, all, signal }
    })
}

fn parse_ulimit(spec: &str) -> Result<(i32, u64, u64), Error> {
    const USAGE: &str =
        "--ulimit NAME=SOFT[:HARD] where NAME is one of: core cpu data fsize locks \
                         memlock msgqueue nice nofile nproc rss rtprio rttime sigpending stack";
    let (name, bounds) = spec.split_once('=').ok_or(Error::Usage(USAGE))?;
    // ONE table for the whole binary, and it is the sandbox's: the CLI resolves a name to a number
    // here, and a diagnostic from inside the box resolves that number back to this same name. The
    // copy that used to live in this function was the reason a clamped limit was reported as
    // `--ulimit resource 8`. See `kern_isolation::ULIMITS`.
    let wanted = name.trim().to_ascii_lowercase();
    let resource: i32 = kern_isolation::ULIMITS
        .iter()
        .find(|(n, _, _, _)| *n == wanted)
        .map(|(_, r, _, _)| *r)
        .ok_or(Error::Usage(USAGE))?;
    let one = |v: &str| -> Result<u64, Error> {
        let v = v.trim();
        match v {
            "unlimited" | "infinity" | "-1" => Ok(libc::RLIM_INFINITY),
            _ => v.parse::<u64>().map_err(|_| Error::Usage(USAGE)),
        }
    };
    let (soft, hard) = match bounds.split_once(':') {
        Some((s, h)) => (one(s)?, one(h)?),
        None => {
            let both = one(bounds)?;
            (both, both)
        }
    };
    // The kernel refuses soft > hard with EINVAL; catching it here names the actual mistake.
    if soft > hard {
        return Err(Error::Usage(
            "--ulimit: the soft limit cannot exceed the hard limit (NAME=SOFT:HARD)",
        ));
    }
    Ok((resource, soft, hard))
}

/// A loadable AppArmor profile name, validated at the CLI edge with the SAME charset the SDK
/// bindings enforce (`APPARMOR_RE`): `[A-Za-z0-9_.]` first, `[A-Za-z0-9_.-]` after, 1..=128 bytes.
/// The CLI does NOT go through the bindings, so without this a name with a newline/space/`=` would
/// reach the registry record's `key=value` line format (only `one_line`'s flattening keeps it from
/// forging a field today) and, worse, a name AppArmor cannot load would start the box only to fail
/// the transition later with a baffling EACCES. Reject it here, where the error is actionable.
fn valid_apparmor_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 {
        return false;
    }
    let ok_first = b[0].is_ascii_alphanumeric() || matches!(b[0], b'_' | b'.');
    ok_first
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// What one `--mount` spec turned into: the `-v` string it is equivalent to, or a `--tmpfs` one.
///
/// TWO OUTPUTS AND NOT ONE, because `--mount` spans two of kern's flags. `type=bind` and
/// `type=volume` are both `-v` (the source tells them apart, which is [`crate::volume::classify`]'s
/// job and not this function's); `type=tmpfs` has no source at all and is `--tmpfs`. Collapsing
/// them into one string would put a tmpfs spec through the volume resolver, which would read the
/// empty source as a named volume and create a directory on disk for it.
#[derive(Debug, PartialEq, Eq)]
enum MountSpec {
    /// A mount by FIELDS: source, target, read-only.
    ///
    /// It used to be a `src:dst[:ro]` STRING, re-split by the `-v` parser further down. So a source
    /// containing a `:` - the one thing `--mount` exists to be able to carry - was destroyed by the
    /// form meant to carry it: `--mount type=bind,src=/tmp/a:b,dst=/data` came back as
    /// `bad -v '/tmp/a:b:/data'`. Same lesson as the overlay layer chain: a list of fields does not
    /// become one string until something needs one string, and nothing here does.
    Volume {
        source: String,
        target: String,
        read_only: bool,
    },
    /// A `type=bind` mount, whose SOURCE the caller requires to exist.
    ///
    /// THE DISTINCTION IS THE WHOLE REASON `--mount` EXISTS. `-v` creates a missing bind source;
    /// `--mount` refuses it. MEASURED on Docker 29.1.3: `-v /tmp/typo:/m` creates `/tmp/typo` and
    /// runs, while `--mount type=bind,src=/tmp/typo,dst=/m` fails with `bind source path does not
    /// exist`. Collapsing both onto the `-v` path made kern create the directory and start a box
    /// whose mount was empty, which is exactly the typo `--mount` is reached for to catch.
    Bind {
        source: String,
        target: String,
        read_only: bool,
    },
    /// A `--tmpfs` spec: `dst` or `dst:size`.
    Tmpfs(String),
}

/// Split a `--mount` spec into its comma-separated fields, with the reference's CSV grammar.
///
/// A TOGGLER IS NOT A CSV PARSER, and the difference is not academic: it silently changed the path
/// being mounted. The reference parses this value with Go's `encoding/csv` at its default strictness
/// (no lazy quotes), and the four rules below were each MEASURED on Docker 29.1.3 rather than read:
///
/// ```text
///   type=bind,"src=/d/a""b",dst=/m    ACCEPTED, mounts `/d/a"b`   ("" is one literal quote)
///   type=bind,"src=/d"junk,dst=/m     REFUSED  (text after a closing quote)
///   type=bind,"src=/d,dst=/m          REFUSED  (quote never closed)
///   type=bind,src=/d",dst=/m          REFUSED  (bare quote in an unquoted field)
///   type=bind,,src=/d,dst=/m          REFUSED  (an empty field is not a key=value pair)
///   type=bind,src=/d,dst=/m,          REFUSED  (so is a trailing one)
/// ```
///
/// The previous toggler answered the first case with `/d/ab`, a DIFFERENT PATH, and accepted the
/// next three. Three of the four are refusals kern was not making, and the first is the one that
/// matters: a caller wrote one path and got another, with no error anywhere.
///
/// The empty-field rule lives in the caller, which knows what a field must look like; everything
/// here is purely the quoting grammar. Returns `Err` rather than a partial parse, because a spec
/// this function cannot read is one whose meaning it must not guess at.
///
/// Char-by-char rather than byte indexing: `,` and `"` are ASCII, but a path is not, and slicing a
/// `&str` at a computed byte offset is a panic this function has no reason to risk. Allocation is
/// acceptable here because argument parsing runs once per process, not on a box-start path.
pub(crate) fn csv_fields(spec: &str) -> Result<Vec<String>, Error> {
    const UNCLOSED: Error = Error::Usage(
        "--mount: a double quote is never closed. A field may be quoted to carry a comma \
         (`\"src=/a,b\"`), and the quote has to be closed before the field ends",
    );
    const AFTER_QUOTE: Error = Error::Usage(
        "--mount: text after a closing double quote. A quoted field must be followed by a comma \
         or the end of the spec; to put a quote INSIDE a quoted field, write it twice",
    );
    const BARE_QUOTE: Error = Error::Usage(
        "--mount: a double quote inside an unquoted field. Quote the WHOLE field \
         (`\"src=/a\"b\"`) so the quote can be escaped by doubling it",
    );
    let mut out: Vec<String> = Vec::new();
    let mut it = spec.chars().peekable();
    loop {
        let mut cur = String::new();
        if it.peek() == Some(&'"') {
            // QUOTED FIELD. The opening quote is consumed and not stored; a doubled quote inside is
            // one literal quote; the first single quote ends the field.
            let _ = it.next();
            loop {
                match it.next() {
                    None => return Err(UNCLOSED),
                    Some('"') => {
                        if it.peek() == Some(&'"') {
                            let _ = it.next();
                            cur.push('"');
                        } else {
                            break;
                        }
                    }
                    Some(c) => cur.push(c),
                }
            }
            // Only a separator or the end may follow a closing quote.
            match it.next() {
                None => {
                    out.push(cur);
                    return Ok(out);
                }
                Some(',') => out.push(cur),
                Some(_) => return Err(AFTER_QUOTE),
            }
        } else {
            // UNQUOTED FIELD. A quote here is a malformed spec, not data: the reference reports it
            // rather than accepting a field whose quoting is ambiguous.
            loop {
                match it.next() {
                    None => {
                        out.push(cur);
                        return Ok(out);
                    }
                    Some(',') => break,
                    Some('"') => return Err(BARE_QUOTE),
                    Some(c) => cur.push(c),
                }
            }
            out.push(cur);
        }
        // Every arm above consumed at least the separator, so the loop cannot spin.
    }
}

/// Parse one Docker `--mount type=…,src=…,dst=…` spec into the `-v`/`--tmpfs` spec it means.
///
/// WHY THIS EXISTS AS A TRANSLATION AND NOT A SECOND MOUNT PATH. Everything `--mount` can express,
/// `-v` and `--tmpfs` already express; what it has that they do not is a NAME for each field, which
/// is why generated command lines and orchestrators emit this form. Parsing it into the existing
/// spec strings means the mount reaches exactly one resolver, so a `--mount` and the `-v` it is
/// equivalent to cannot start to behave differently.
///
/// GRAMMAR, comma-separated `key=value` pairs, Docker's own key aliases accepted:
///
/// ```text
///   type=bind|volume|tmpfs     default volume, as Docker's
///   src=|source=               the host path or volume name
///   dst=|destination=|target=  the path inside the box
///   ro|readonly|readonly=true  read-only
///   tmpfs-size=<size>          type=tmpfs only
/// ```
///
/// ⛔ THE ONE CASE THAT IS REFUSED RATHER THAN TRANSLATED, and it is the reason this is not a
/// three-line `split(',')`: `type=bind,src=data,dst=/app`. `-v data:/app` is a NAMED VOLUME, because
/// the source is not absolute and does not start with `./`. Passed through, a caller who wrote
/// `bind` and meant "the `data` directory next to me" would get an empty auto-created volume, the
/// box would start, and the mount would be empty with no error anywhere. Docker refuses the same
/// input. The check is `volume::classify`, so the rule that decides it is the same one the resolver
/// applies later and the two cannot drift.
fn parse_mount_spec(spec: &str) -> Result<MountSpec, Error> {
    const USAGE: Error = Error::Usage(
        "--mount type=bind|volume|tmpfs,src=<source>,dst=<path>[,ro][,volume-subpath=<dir>] \
         (e.g. --mount type=bind,src=/srv/app,dst=/app,ro)",
    );
    let (mut kind, mut src, mut dst, mut ro, mut size) = (
        String::from("volume"),
        String::new(),
        String::new(),
        false,
        String::new(),
    );
    // `volume-subpath=` (Docker 26): a directory INSIDE the named volume is what is mounted.
    let mut subpath = String::new();
    for field in csv_fields(spec)? {
        let field = field.trim();
        // AN EMPTY FIELD IS NOT A KEY=VALUE PAIR, and skipping it was wrong in both directions:
        // `type=bind,,src=/a,dst=/b` and a trailing `dst=/b,` are both refused by the reference
        // (measured), and both were accepted here. A spec with a stray comma is a spec whose author
        // meant something, and guessing which half to drop is the guess this parser exists to avoid.
        if field.is_empty() {
            return Err(Error::Usage(
                "--mount: an empty field. Every field is a `key=value` pair (or a bare `ro`); a \
                 doubled or trailing comma is a typo, not an omitted option",
            ));
        }
        // A bare `ro`/`readonly` is a flag, not a pair. The reference accepts both spellings and
        // also the `readonly=true` pair form, so all three land here.
        //
        // THE KEY IS CASE-INSENSITIVE, the value is NOT. Measured: `TYPE=BIND,SRC=/d,DST=/m` mounts
        // on the reference, and kern refused it as an unknown key. A path, by contrast, is
        // case-sensitive on every filesystem this runs on, so `src=` keeps its value verbatim; only
        // `type=` has its value folded, because `BIND` is accepted there too.
        let (raw_key, value) = match field.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (field, ""),
        };
        let lowered = raw_key.to_ascii_lowercase();
        let key = lowered.as_str();
        match key {
            "type" => kind = value.to_ascii_lowercase(),
            "src" | "source" => src = value.to_string(),
            "dst" | "destination" | "target" => dst = value.to_string(),
            // THE VALUE IS A Go BOOLEAN, AND READING ONLY `true` WAS A SILENT READ-ONLY BYPASS.
            //
            // MEASURED on Docker 29.1.3: `readonly=1`, `readonly=t`, `readonly=TRUE` and a bare
            // `readonly` all mount READ-ONLY, `readonly=false` mounts writable, and `readonly=yes`
            // is refused outright (`invalid argument`). kern compared against the literal `true`,
            // so a caller who wrote `readonly=1` got a WRITABLE mount and no error at all. That is
            // the worst shape a compatibility gap can take: the flag that asks for less privilege
            // is the one that silently grants more.
            //
            // Go's `strconv.ParseBool` set, and anything outside it is REFUSED rather than read as
            // false, because a value this parser does not understand is a value whose intent it
            // cannot honour.
            "ro" | "readonly" | "read-only" => {
                ro = match value {
                    "" | "1" | "t" | "T" | "TRUE" | "true" | "True" => true,
                    "0" | "f" | "F" | "FALSE" | "false" | "False" => false,
                    other => {
                        return Err(Error::Cli(format!(
                            "--mount readonly={other}: not a boolean. Use true/false (or 1/0), \
                             or `ro` on its own; anything else would be read as writable, which \
                             is the opposite of what the key asks for"
                        )))
                    }
                }
            }
            "tmpfs-size" => size = value.to_string(),
            "volume-subpath" => subpath = value.to_string(),
            // A REAL DOCKER KEY WITH NOWHERE TO GO. `volume-label=` labels the volume at creation,
            // and kern's volumes carry a quota and a creation time and nothing else. Refused BY
            // NAME rather than by the generic unknown-key error, because the caller wrote something
            // valid and deserves to be told which half kern lacks; and refused rather than dropped,
            // because a label silently discarded is a label a later `--filter` will never match.
            "volume-label" => {
                return Err(Error::Usage(
                    "--mount volume-label=: kern's named volumes carry no labels (only a size \
                     quota), so this would be silently discarded. Drop the key, or label the BOX \
                     with --label, which kern does record and filter on",
                ))
            }
            // THE REST OF DOCKER'S `--mount` KEYS, REFUSED BY NAME AND NOT BY THE TYPO ERROR.
            //
            // Each of these is valid where the caller copied it from, and kern has no knob behind
            // any of them. They were already refused, by the generic usage message, which is the
            // right OUTCOME reached with the wrong sentence: the reader is told the whole grammar
            // and left to diff it by eye against what they wrote, exactly the failure the compose
            // flag messages elsewhere in this file were rewritten to stop doing. A refusal that
            // does not name what it refused reads as "one of these nine things is wrong".
            //
            // Kept separate from the unknown-key arm below so a genuine typo (`dest=`) still gets
            // the grammar, which is what a typo needs.
            "bind-propagation" | "bind-nonrecursive" | "volume-nocopy" | "volume-driver"
            | "volume-opt" | "tmpfs-mode" | "consistency" => {
                return Err(Error::Cli(format!(
                    "--mount {key}=: a real Docker key that kern has no equivalent for, so it is \
                     refused rather than ignored (a mount option silently dropped is one the \
                     caller believes is in force). kern's --mount carries type=, src=, dst= and \
                     ro; `kern box --help` lists what shapes the mount instead"
                )))
            }
            // An unknown key is refused, not skipped: `type=bind,src=/a,dest=/b` (a real typo, the
            // key is `dst` or `destination`) would otherwise parse as a mount with NO destination.
            _ => return Err(USAGE),
        }
    }
    if dst.is_empty() {
        return Err(USAGE);
    }
    match kind.as_str() {
        "tmpfs" => {
            if !src.is_empty() {
                return Err(Error::Usage(
                    "--mount type=tmpfs takes no src= (a tmpfs is empty by definition)",
                ));
            }
            // A READ-ONLY TMPFS IS HONOURED BY DOCKER AND DROPPED HERE, so it is refused.
            // MEASURED: `--mount type=tmpfs,dst=/x,readonly` mounts read-only on Docker 29.1.3,
            // and kern's `--tmpfs` spec is `path[:size]` with no read-only form, so the flag was
            // parsed and thrown away. This file's own rule for `volume-label=` applies here and
            // was not applied: a mount option silently dropped is one the caller believes is in
            // force. It can be accepted the day `--tmpfs` grows `:ro`, and not before.
            if ro {
                return Err(Error::Usage(
                    "--mount type=tmpfs with ro/readonly: kern's --tmpfs has no read-only form, \
                     so this would be silently dropped. Drop the key, or mount a read-only bind \
                     instead",
                ));
            }
            Ok(MountSpec::Tmpfs(if size.is_empty() {
                dst.to_string()
            } else {
                format!("{dst}:{size}")
            }))
        }
        "bind" | "volume" => {
            if src.is_empty() {
                // AN ANONYMOUS VOLUME IS A REAL DOCKER SHAPE, not a malformed spec: `type=volume`
                // with no `src` gives the container a fresh volume with a generated name. kern's
                // volumes are named by the caller and nothing generates one, so this is refused
                // BY NAME rather than through the grammar dump, which would leave the reader
                // hunting for which of nine fields was wrong.
                if kind == "volume" {
                    return Err(Error::Usage(
                        "--mount type=volume with no src=: kern has no anonymous volumes (every \
                         volume is named and outlives the box). Name one, or use type=tmpfs for \
                         scratch space that goes with the box",
                    ));
                }
                return Err(USAGE);
            }
            if !size.is_empty() {
                return Err(Error::Usage(
                    "--mount tmpfs-size= applies to type=tmpfs only",
                ));
            }
            // THE REFUSAL DOCUMENTED ABOVE. Asked of the resolver's own classifier, both ways: a
            // `bind` whose source is not a path would become a volume, and a `volume` whose source
            // is a path would become a bind. Either way the caller named one thing and would get
            // the other, silently.
            let named = crate::volume::classify(&src) == crate::volume::SourceKind::Named;
            if kind == "bind" && named {
                return Err(Error::Usage(
                    "--mount type=bind needs an absolute or ./-relative src (a bare name is a \
                     named volume, which would mount an empty directory instead)",
                ));
            }
            if kind == "volume" && !named {
                return Err(Error::Usage(
                    "--mount type=volume needs a volume NAME as src, not a path (use type=bind)",
                ));
            }

            if !subpath.is_empty() && kind != "volume" {
                return Err(Error::Usage(
                    "--mount volume-subpath= applies to type=volume only",
                ));
            }
            if kind == "bind" {
                Ok(MountSpec::Bind {
                    source: src,
                    target: dst,
                    read_only: ro,
                })
            } else {
                // The sub-path travels as `<name>/<sub>`: a source no volume name can be (a name
                // has no `/`), resolved and confined inside the volume by `resolve_volume`.
                let sub = subpath.trim_matches('/');
                if sub
                    .split('/')
                    .any(|c| c.is_empty() || c == "." || c == "..")
                    && !sub.is_empty()
                {
                    return Err(Error::Usage(
                        "--mount volume-subpath= is a relative path inside the volume, without '.' or '..'",
                    ));
                }
                Ok(MountSpec::Volume {
                    source: if sub.is_empty() {
                        src
                    } else {
                        format!("{src}/{sub}")
                    },
                    target: dst,
                    read_only: ro,
                })
            }
        }
        _ => Err(USAGE),
    }
}

/// What `kern box --ipc <mode>` does, as one sentence: a box always has its own IPC namespace.
pub(crate) fn ipc_flag_note(mode: &str) -> String {
    match mode
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "private" | "" => {
            format!("--ipc {mode} is what every box already has: its own IPC namespace")
        }
        "host" => format!(
            "--ipc {mode} is NOT applied: the box keeps its own IPC namespace, a kernel boundary \
             kern does not hand back. If the point was a large /dev/shm (docker's --ipc=host gives \
             the host's), the box has its own, sized to its --memory cap; --shm-size sets it"
        ),
        _ => format!(
            "--ipc {mode} is NOT applied: the modes are private, shareable, container:<box> and \
             host, so this box keeps its own IPC namespace"
        ),
    }
}

/// real sandbox. Without a rootfs/image it still routes to `BoxRun` (which reports the missing
/// source); `--plan` previews instead of running.
/// The `box` flags that take a value, which is the set `--flag=value` may be split on.
///
/// DERIVED FROM THE PARSER, not written beside it: every entry is a match arm in [`parse_box`] whose
/// body consumes the next argument, and `every_value_flag_really_takes_a_value` re-derives the set
/// from this file's own source so a flag added without updating this list fails a test rather than a
/// user. Short flags are deliberately absent: `--flag=value` is the long form's shape in docker and
/// in pflag, and `-m=512m` is not a spelling either accepts.
const VALUE_FLAGS: &[&str] = &[
    "--add-host",
    "--apparmor",
    "--build-ssh-agent",
    "--cap-add",
    "--cap-drop",
    "--config",
    "--cpu-weight",
    "--cpus",
    "--cpuset-cpus",
    "--def-hash",
    "--device",
    "--dns",
    "--dns-option",
    "--dns-search",
    "--egress-allow",
    "--egress-deny",
    "--egress-secret",
    "--entrypoint",
    "--env",
    "--env-file",
    "--env-file-compose",
    "--gpus",
    "--group-add",
    "--health-action",
    "--health-cmd",
    "--health-cmd-argv",
    "--health-interval",
    "--health-retries",
    "--health-start-interval",
    "--health-start-period",
    "--health-timeout",
    "--hostname",
    "--image",
    "--io-weight",
    "--ip",
    "--ipc",
    "--label",
    "--landlock-rw",
    "--log-driver",
    "--log-max-file",
    "--log-max-size",
    "--memory",
    "--memory-reservation",
    "--memory-swap",
    "--memory-swap-max",
    "--mount",
    "--name",
    "--net",
    "--network",
    "--nice",
    "--overlay-lower",
    "--overlay-upper",
    "--layer-of",
    "--pids-limit",
    "--network-alias",
    "--net-alias",
    "--copy-in",
    "--platform",
    "--pod",
    "--pod-bridge",
    "--publish",
    "--pull",
    "--restart",
    "--restart-max",
    "--rootfs",
    "--runtime",
    "--secret",
    "--secret-env",
    "--secret-mode",
    "--security-opt",
    "--security-profile",
    "--shm-size",
    "--ssh",
    "--ssh-key",
    "--stop-signal",
    "--stop-timeout",
    "--sysctl",
    "--timeout",
    "--tmpfs",
    "--ulimit",
    "--user",
    "--volume",
    "--volumes-from",
    "--workdir",
];

/// The `box` flags that take NO value, so `--flag=x` on one of them is a usage error with a name
/// rather than the "unknown flag" it used to be.
const NO_VALUE_FLAGS: &[&str] = &[
    "--allow-uncapped",
    "--bind-rootfs",
    "--detach",
    "--idle",
    "--init",
    "--interactive",
    "--keep",
    "--log-streams",
    "--no-uid-range",
    "--oom-group",
    "--plan",
    "--privileged",
    "--quiet",
    "--read-only",
    "--require-limits",
    "--rm",
    "--ro",
    "--show-config",
    "--tty",
    "--tun",
    "--uid-range",
    "--verbose",
];

/// Rewrite `--flag=value` into two arguments, which is the form docker takes for every long flag.
///
/// MEASURED 2026-11-12, and this is not a corner: `--memory=512m`, `--env=A=1`, `--pids-limit=64`,
/// `--gpus=1` and `--gpus=all` all answered `error: usage: kern box: unknown flag (see --help)`,
/// while the same flags with a space worked. The flag EXISTS, so that message is false twice: it
/// says the flag is unknown and it sends the reader to `--help`, which lists it. NVIDIA's own Triton
/// quickstart is `docker run --gpus=1 --rm --shm-size=1g --ulimit memlock=-1 ...`, so the shape
/// people copy is exactly the one that failed.
///
/// NOTHING AFTER `--` IS TOUCHED: past the separator every token is the workload's, and a workload
/// argument that looks like a flag is still an argument. That is the one property a split like this
/// can get catastrophically wrong, so it is the first thing the loop below checks.
///
/// ONLY FLAGS THAT TAKE A VALUE ARE SPLIT. A boolean split into two tokens would leave the value
/// where the box NAME is read and start a box called `true`, which is a silent misparse and far
/// worse than the error it replaced. Those are refused by name instead.
///
/// NO ALLOCATION OF STRINGS: both halves are slices of the argument that was already there, so the
/// returned vector borrows from the caller's argv exactly as the input did.
/// The other parsers that have flags, read from their own arms rather than derived: `box` spells a
/// value `i += 1` and these do not all agree. `build` takes its values through a helper closure,
/// and `exec`'s `--interactive` arm is empty.
const EXEC_VALUE_FLAGS: &[&str] = &["--env", "--isolate-workspace", "--user", "--workdir"];
const EXEC_NO_VALUE_FLAGS: &[&str] = &[
    "--detach",
    "--interactive",
    "--isolate",
    "--isolate-share-net",
    "--tty",
];
const PULL_VALUE_FLAGS: &[&str] = &["--dest", "--platform"];
const BUILD_VALUE_FLAGS: &[&str] = &[
    "--build-arg",
    "--build-context",
    "--file",
    "--platform",
    "--tag",
    "--target",
];
const BUILD_NO_VALUE_FLAGS: &[&str] = &["--check", "--quiet"];

fn split_equals_flags<'a>(
    rest: &[&'a str],
    value_flags: &[&str],
    no_value_flags: &[&str],
) -> Result<Vec<&'a str>, Error> {
    let mut out: Vec<&'a str> = Vec::with_capacity(rest.len() + 4);
    let mut after_dd = false;
    for arg in rest {
        if after_dd || !arg.starts_with("--") {
            if *arg == "--" {
                after_dd = true;
            }
            out.push(arg);
            continue;
        }
        if *arg == "--" {
            after_dd = true;
            out.push(arg);
            continue;
        }
        match arg.split_once('=') {
            Some((flag, value)) if value_flags.contains(&flag) => {
                out.push(flag);
                out.push(value);
            }
            Some((flag, _)) if no_value_flags.contains(&flag) => {
                return Err(Error::Cli(format!(
                    "{flag} takes no value, so {arg:?} is not a setting: write {flag} on its own"
                )));
            }
            _ => out.push(arg),
        }
    }
    Ok(out)
}

/// The hosts one `--egress-allow` value names: comma-separated, spaces trimmed, empty entries between
/// commas skipped. A VALUE THAT NAMES NO HOST IS REFUSED, NOT DROPPED: it left the list empty, and an
/// empty list is no restriction. MEASURED: `--egress-allow ""` (or " ", or ",") gave the box the whole
/// network, the opposite of what was asked. `kern browser` checks its own with this too.
pub(crate) fn egress_allow_hosts(v: &str) -> Result<Vec<String>, Error> {
    let hosts: Vec<String> = v
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if hosts.is_empty() {
        return Err(Error::Cli(format!(
            "--egress-allow {v:?} names no host; give at least one (--egress-allow pypi.org), or \
             turn the network off with --network none"
        )));
    }
    Ok(hosts)
}

fn parse_box(rest: &[&str]) -> Result<Command, Error> {
    // `--flag=value` FIRST, so every arm below sees the two-token form it was written for.
    let split = split_equals_flags(rest, VALUE_FLAGS, NO_VALUE_FLAGS)?;
    // DOCKER'S CLUSTERS OF `-d`, `-i` and `-t` (`-dit`, `-di`, `-td`, ...), as separate flags, before
    // the `--` and in no other position: `docker run -dit alpine sh` is the line that starts a shell
    // a later `attach` enters. `-it`/`-ti` keep their own arm.
    let mut clustered: Vec<&str> = Vec::with_capacity(split.len());
    let mut past_dd = false;
    for t in split.iter().copied() {
        past_dd |= t == "--";
        let letters = t.strip_prefix('-').filter(|l| {
            !past_dd
                && (2..=3).contains(&l.len())
                && l.bytes().all(|b| matches!(b, b'd' | b'i' | b't'))
                && l.bytes().collect::<std::collections::BTreeSet<_>>().len() == l.len()
                && !matches!(*l, "it" | "ti")
        });
        match letters {
            Some(l) => clustered.extend(l.bytes().map(|b| match b {
                b'd' => "-d",
                b'i' => "-i",
                _ => "-t",
            })),
            None => clustered.push(t),
        }
    }
    let rest: &[&str] = &clustered;
    let mut rm = false;
    let mut name: Option<&str> = None;
    let mut rootfs: Option<String> = None;
    let mut image: Option<String> = None;
    let mut pull = commands::PullPolicy::default();
    let mut platform: Option<kern_oci::Platform> = None;
    let mut copy_in: Vec<String> = Vec::new();
    let mut seccomp_deny_kill: Option<bool> = None;
    let mut seccomp_deny_extra: Vec<String> = Vec::new();
    let mut nested_userns = false;
    let mut plan = false;
    let mut detached = false;
    let mut read_only = false;
    let mut share_net = false;
    let mut net_none = false;
    let mut network_aliases: Vec<String> = Vec::new();
    let mut pod: Option<String> = None;
    let mut net_container: Option<String> = None;
    let mut ipc: Option<String> = None;
    let mut pod_bridges: Vec<kern_isolation::BridgeAttach> = Vec::new();
    let mut uid_range = false;
    let mut no_uid_range = false;
    let mut bind_rootfs = false;
    let mut privileged = false;
    let mut require_limits = false;
    let mut oom_group = false;
    let mut allow_uncapped = false;
    let mut security_profile: Option<commands::SecurityProfile> = None;
    let mut overlay_lower: Vec<String> = Vec::new();
    let mut overlay_upper: Option<String> = None;
    let mut layer_of: Option<String> = None;
    let mut keep = false;
    let mut tty = false;
    let mut interactive = false;
    let mut restart = commands::RestartPolicy::No;
    let mut health_cmd: Option<String> = None;
    let mut health_cmd_argv: Vec<String> = Vec::new();
    let mut health_interval_ms = 30_000u64;
    let mut health_retries = 3u32;
    let mut health_start_period = 0u64;
    let mut health_start_interval_ms = 0u64;
    let mut health_timeout = 0u64;
    let mut health_action: Option<String> = None;
    let mut env_file: Vec<String> = Vec::new();
    let mut env_file_compose: Vec<String> = Vec::new();
    let mut timeout = 0u64;
    let mut nice: Option<i64> = None;
    let mut io_weight: Option<u64> = None;
    let mut config: Option<String> = None;
    let mut show_config = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut ports: Vec<kern_isolation::PortMap> = Vec::new();
    let mut add_hosts: Vec<(String, String)> = Vec::new();
    let mut dns: Vec<String> = Vec::new();
    let mut dns_search: Vec<String> = Vec::new();
    let mut dns_options: Vec<String> = Vec::new();
    let mut log_max_size: Option<u64> = None;
    let mut log_max_file: Option<u32> = None;
    let mut log_none = false;
    let mut log_journald = false;
    let mut log_driver_given = false;
    let mut log_streams = false;
    let mut memory_reservation: Option<u64> = None;
    let mut cpu_weight: Option<u64> = None;
    let mut secrets: Vec<String> = Vec::new();
    let mut secret_envs: Vec<String> = Vec::new();
    let mut ssh_port: Option<u16> = None;
    let mut ssh_key: Option<String> = None;
    let mut hostname: Option<String> = None;
    let mut gpus: Option<String> = None;
    let mut device: Option<String> = None;
    let mut runtime_nvidia = false;
    let mut build_ssh_agents: Vec<(String, String)> = Vec::new();
    let mut no_new_privs = false;
    let mut tun = false;
    let mut init = false;
    let mut idle = false;
    let mut pids_limit: Option<u64> = None;
    let mut tmpfs: Vec<String> = Vec::new();
    let mut shm_size: Option<u64> = None;
    let mut ulimits: Vec<(i32, u64, u64)> = Vec::new();
    let mut sysctls: Vec<(String, String)> = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    let mut restart_max: u32 = 0;
    let mut def_hash: Option<String> = None;
    // `None` = the flag was NOT given, which is a different fact from "given as SIGTERM".
    //
    // An image may declare its own `STOPSIGNAL` (nginx `SIGQUIT`, apache `SIGWINCH`), and Docker
    // uses it when the caller names none. Stored as `SIGTERM` outright, the two cases were the same
    // value and the image's signal could only be honoured by ignoring an explicit `--stop-signal
    // SIGTERM`, which is somebody's deliberate choice.
    let mut secret_mode: libc::mode_t = crate::secret::DEFAULT_SECRET_MODE;
    let mut stop_signal: Option<i32> = None;
    let mut stop_grace: u64 = 10;
    let mut run_as: Option<String> = None;
    let mut group_add: Vec<String> = Vec::new();
    let mut cap_add: Vec<String> = Vec::new();
    let mut cap_drop: Vec<String> = Vec::new();
    let mut memory: Option<u64> = None;
    let mut memory_swap_max: Option<u64> = None;
    let mut cpus: Option<f64> = None;
    let mut cpuset: Option<String> = None;
    let mut volumes: Vec<String> = Vec::new();
    let mut volumes_from: Vec<String> = Vec::new();
    // `--mount`'s mounts, ALREADY SPLIT INTO FIELDS. Kept apart from `volumes` because that one holds
    // `-v` STRINGS, and putting a `--mount` back into that form is exactly the defect being fixed: a
    // source containing a `:` cannot survive the round trip.
    let mut mounts: Vec<(String, String, bool)> = Vec::new();
    let mut env: Vec<String> = Vec::new();
    let mut egress_allow: Vec<String> = Vec::new();
    let mut egress_deny: Vec<String> = Vec::new();
    let mut egress_secret: Vec<crate::egress::SecretSpec> = Vec::new();
    let mut egress_secret_raw: Vec<String> = Vec::new();
    let mut landlock_rw: Vec<String> = Vec::new();
    let mut net_ips: Vec<std::net::Ipv4Addr> = Vec::new();
    let mut apparmor: Option<String> = None;
    let mut workdir: Option<String> = None;
    let mut entrypoint: Option<Vec<String>> = None;
    let mut command: Vec<String> = Vec::new();
    let mut profiles: Vec<String> = Vec::new();
    let mut after_dd = false;
    let mut i = 1; // rest[0] == "box"
    while i < rest.len() {
        let a = rest[i];
        if after_dd {
            command.push(a.to_string());
        } else {
            match a {
                "--" => after_dd = true,
                "--plan" => plan = true,
                "-d" | "--detach" => detached = true,
                "--read-only" | "--ro" => read_only = true,
                // `--net` is Docker-shaped and value-OPTIONAL: bare `--net` shares the host network
                // (back-compat), and `--net host`/`--net none` are honored too. Before, `--net none`
                // set share=true and silently dropped the `none` token - a Docker user's muscle-memory
                // isolation request produced a LESS-isolated box with no error.
                "--net" => match rest.get(i + 1).copied() {
                    Some("host") => {
                        share_net = true;
                        net_none = false;
                        i += 1;
                    }
                    Some("none") => {
                        share_net = false;
                        net_none = true;
                        i += 1;
                    }
                    // A non-flag token that isn't host|none is a Docker network mode kern has no
                    // concept of (`bridge`, a named network, …): reject it with the same message
                    // `--network` gives, instead of sharing the host net and swallowing it as the box
                    // name - the box name goes FIRST (`kern box NAME --net`).
                    Some(v) if !v.starts_with('-') => {
                        return Err(Error::Usage(
                            "--net <host|none> (host = share host net; none = isolated)",
                        ));
                    }
                    // Bare `--net`, or `--net` before another flag / `--` / end-of-args = share host net.
                    _ => {
                        share_net = true;
                        net_none = false;
                    }
                },
                "--pod" => {
                    i += 1;
                    pod = Some(rest.get(i).ok_or(Error::Usage("--pod <name>"))?.to_string());
                }
                // Docker's network-scoped alias: another name the box is reached by on its network.
                "--network-alias" | "--net-alias" => {
                    i += 1;
                    let a = rest
                        .get(i)
                        .ok_or(Error::Usage("--network-alias <name>"))?
                        .to_string();
                    if a.is_empty()
                        || a.starts_with(['-', '.'])
                        || !a
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
                    {
                        return Err(Error::Cli(format!(
                            "--network-alias {a:?}: a name is letters, digits, `-`, `_` and `.`"
                        )));
                    }
                    network_aliases.push(a);
                }
                // `--pod-bridge <ip>/<prefix>`: join the pod through its bridge with this address,
                // instead of sharing the pod's network namespace. Parsed here so a value that is
                // not an address and a prefix is refused before a box exists.
                "--pod-bridge" => {
                    i += 1;
                    let v = rest.get(i).copied().ok_or(Error::Usage(
                        "--pod-bridge <ip>/<prefix>[@<bridge>] (e.g. 10.89.0.2/24)",
                    ))?;
                    let bad = || {
                        Error::Cli(format!(
                            "--pod-bridge '{v}' is not an address and a prefix. Write it like \
                             10.89.0.2/24, inside the network the pod was created with, and \
                             `@1` after it for the pod's second bridge"
                        ))
                    };
                    // `@<n>`: which of the pod's bridges, for a pod with one per network.
                    let (addr, bridge) = match v.split_once('@') {
                        Some((a, n)) => (a, n.trim().parse::<u8>().map_err(|_| bad())?),
                        None => (v, 0u8),
                    };
                    if pod_bridges.iter().any(|b| b.bridge == bridge) {
                        return Err(Error::Cli(format!(
                            "--pod-bridge '{v}': this box already has an address on bridge {bridge}"
                        )));
                    }
                    let (ip, prefix) = addr.split_once('/').ok_or_else(bad)?;
                    let ip: std::net::Ipv4Addr = ip.trim().parse().map_err(|_| bad())?;
                    let prefix: u8 = prefix.trim().parse().map_err(|_| bad())?;
                    if !(8..=30).contains(&prefix) {
                        return Err(bad());
                    }
                    pod_bridges.push(kern_isolation::BridgeAttach { ip, prefix, bridge });
                }
                // `--network host|none`: the Docker-style spelling. `host` shares the host network
                // (= `--net`); `none` is the default isolated loopback-only namespace, made explicit.
                // A NAME IS A POD, which is the thing a compose stack IS. `docker run --rm --network
                // <stack-net> <img> <cmd>` is how a one-off talks to a running stack - generating a
                // token, seeding a database, running a migration - and kern answered
                // `--network <host|none>`, a usage line naming neither of the two joinable things it
                // has. A stack brought up by `kern compose` is a pod whose members resolve each
                // other by name, so joining it by name is the same operation under a second
                // spelling, and `--pod` keeps working unchanged.
                //
                // AN EXTERNAL `kern network` IS NOT THE SAME OBJECT and is not accepted here. It is
                // built from per-pair relays planned across a whole project, which a standalone box
                // has no part in; claiming to join one and wiring nothing would be the "accepted it
                // and did something else" failure. The refusal says which of the two it found and
                // what to run instead, rather than repeating the two words `host` and `none`.
                "--network" => {
                    i += 1;
                    match rest.get(i).copied() {
                        Some("host") => {
                            share_net = true;
                            net_none = false;
                        }
                        Some("none") => {
                            share_net = false;
                            net_none = true;
                        }
                        // Docker's own network names: its default bridge, which is kern's default
                        // too (a NAT of the box's own), so they name no pod.
                        Some("bridge" | "default") => {
                            share_net = false;
                            net_none = false;
                        }
                        // `container:<box>`: Docker's way to put a container in another's network
                        // namespace, and what compose's `network_mode: service:` becomes. The name is
                        // recorded like a pod's, and resolved at start.
                        Some(v) if v.starts_with("container:") => {
                            match v.strip_prefix("container:").filter(|n| !n.is_empty()) {
                                Some(n) => net_container = Some(n.to_string()),
                                None => {
                                    return Err(Error::Usage("--network container:<box name>"))
                                }
                            }
                        }
                        // THE NAME IS RECORDED, NOT RESOLVED. Whether it names a running pod, a
                        // `kern network` or nothing is a question about runtime state, and a parser
                        // that answers it is a parser whose result depends on which boxes happen to
                        // be running - untestable without a live registry, and different on two
                        // machines given one command line. `join_pod_and_bind_its_files` already
                        // asks that question for `--pod` and now answers it for both flags.
                        // REPEATED, a box on several networks of one compose stack, as a container
                        // on several Docker networks: the names travel as one comma-separated list
                        // (no pod name has a comma) and `stack_network_join` reads it; anything
                        // but networks of one stack on a bridge is refused there by name.
                        Some(name) if !name.starts_with('-') => {
                            pod = Some(match pod.take() {
                                Some(prev) if prev != name => format!("{prev},{name}"),
                                _ => name.to_string(),
                            })
                        }
                        _ => {
                            return Err(Error::Usage(
                                "--network <host|none|container:BOX|pod-name> (host = share host net; none = isolated; container:BOX = BOX's network)",
                            ))
                        }
                    }
                }
                // `--tun`: expose /dev/net/tun so a WireGuard / userspace-VPN workload can create a
                // tunnel inside the box's own network namespace.
                "--tun" => tun = true,
                // `--gpus <spec>`: one NVIDIA card, from native discovery. The value is kept
                // verbatim and validated where the grant is built, so the parser stays a parser
                // and the one place that knows what a card index means stays one place.
                "--gpus" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => gpus = Some((*v).to_string()),
                        None => return Err(Error::Usage("--gpus <index|device=N>")),
                    }
                }
                // `--device vendor/class=name`: the CDI spelling of the same request. Kept
                // verbatim and resolved where the spec is read, so the parser stays a parser.
                // ⛔ REPEATABLE, as in docker and podman: `--device nvidia.com/gpu=0 --device
                // nvidia.com/gpu=1` is two cards. This kept the LAST one only, so the box got one
                // card and nothing said so (measured against both runtimes, which gave two). The
                // names travel as one comma-separated list; a CDI name cannot contain a comma.
                "--device" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => {
                            device = Some(match device.take() {
                                Some(prev) => format!("{prev},{v}"),
                                None => (*v).to_string(),
                            })
                        }
                        None => return Err(Error::Usage("--device <vendor/class=name>")),
                    }
                }
                // `--runtime NAME`, docker's flag. `nvidia` is honoured with NVIDIA's meaning: the box
                // gets the GPUs its own `NVIDIA_VISIBLE_DEVICES` names (the image's `ENV`, or `-e`),
                // decided once the image is known. MEASURED in the field on a WSL2 guest: a compose
                // file with `runtime: nvidia` and no reservation (devflowinc/trieve's TEI services)
                // got the GPU under docker, from the CUDA image's `NVIDIA_VISIBLE_DEVICES=all`, and
                // none under kern. Any other runtime is refused: kern IS the runtime.
                "--runtime" => {
                    i += 1;
                    match rest.get(i).map(|v| v.trim()) {
                        Some(v) if v.eq_ignore_ascii_case("nvidia") => runtime_nvidia = true,
                        Some(v) => {
                            return Err(Error::Cli(format!(
                                "--runtime {v}: kern IS the runtime and cannot hand the box to \
                                 another one. `--runtime nvidia` is the one name it reads, with \
                                 NVIDIA's meaning: the GPUs the box's NVIDIA_VISIBLE_DEVICES names"
                            )))
                        }
                        None => return Err(Error::Usage("--runtime nvidia")),
                    }
                }
                // INTERNAL, and only inside a build: the one way a socket reaches a box as a bind,
                // which `-v` refuses on purpose (it is how a control socket is handed over). The
                // socket is kern's own agent proxy (see `buildmounts`), and `kern build` is the only
                // caller; anywhere else the flag does not exist.
                "--build-ssh-agent" if crate::global_env("KERN_BUILD_STEP").is_some() => {
                    i += 1;
                    let v = rest
                        .get(i)
                        .ok_or(Error::Usage("--build-ssh-agent <socket>:<target>"))?;
                    let (src, dst) = v
                        .split_once(":/")
                        .ok_or(Error::Usage("--build-ssh-agent <socket>:<target>"))?;
                    build_ssh_agents.push((src.to_string(), format!("/{dst}")));
                }
                "--init" => init = true,
                "--idle" => idle = true,
                // `--keep`: see `crate::keepbox`. One flag, no value: where the layer lives is kern's
                // to choose, under `$XDG_DATA_HOME/kern/boxes/<name>`, so two boxes of the same name
                // cannot be handed the same directory by accident and `kern rm <name>` knows where to
                // look. A caller that wants to place the layer itself still has `--overlay-upper`.
                "--keep" => keep = true,
                // `--hostname NAME`: override the box's UTS hostname (default: the box name).
                "--hostname" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => hostname = Some((*v).to_string()),
                        None => return Err(Error::Usage("--hostname <name>")),
                    }
                }
                // `--pids-limit N`: cap the box's task count (`pids.max`) - fork-bomb containment.
                "--pids-limit" => {
                    i += 1;
                    // Floor of 2, not 1: the box needs one slot for its own PID 1 and at least one more
                    // for the workload it execs. Measured, `--pids-limit 1` fails the box's setup fork
                    // with EAGAIN and surfaces only a generic "fork failed" that never names the cap.
                    // Reject it here, by name, before the fork. Fork-bomb containment starts at 2.
                    match rest
                        .get(i)
                        .and_then(|v| v.parse::<u64>().ok())
                        .filter(|n| *n >= 2)
                    {
                        Some(n) => pids_limit = Some(n),
                        None => {
                            return Err(Error::Usage(
                                "--pids-limit <N> (>= 2: the box needs a process slot for its own PID 1 \
                                 plus the workload; 1 cannot start the box, e.g. use 256)",
                            ))
                        }
                    }
                }
                // `--ulimit NAME=SOFT[:HARD]`: a POSIX resource limit, Docker's spelling. Resolved
                // here (name → RLIMIT_*, bounds → u64) so the sandbox layer never parses strings.
                "--ulimit" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => ulimits.push(parse_ulimit(v)?),
                        None => {
                            return Err(Error::Usage(
                                "--ulimit NAME=SOFT[:HARD] (e.g. --ulimit nofile=1024:2048)",
                            ))
                        }
                    }
                }
                // `--stop-signal NAME|NUM` / `--stop-timeout SECS`: Docker's shutdown contract. A
                // hard kill makes redis lose unsaved data and postgres do crash recovery on the next
                // start, so the default is SIGTERM with a 10 s grace, exactly like Docker.
                // `--restart-max N`: how many times the on-failure supervisor retries before giving
                // up. Compose's `on-failure:N` maps here; 0 keeps kern's built-in cap.
                // `--def-hash <hex>`: written by `kern compose`, never typed by hand. Recorded in the
                // registry so a later `up` can tell a running service apart from the file that
                // describes it now.
                "--def-hash" => {
                    i += 1;
                    def_hash = match rest.get(i) {
                        Some(v) => Some((*v).to_string()),
                        None => return Err(Error::Usage("--def-hash <hex>")),
                    };
                }
                "--restart-max" => {
                    i += 1;
                    restart_max = match rest.get(i).and_then(|v| v.parse::<u32>().ok()) {
                        Some(v) => v,
                        None => return Err(Error::Usage("--restart-max <n>")),
                    };
                }
                "--secret-mode" => {
                    i += 1;
                    // OCTAL AND BOUNDED. A mode is written in octal everywhere it appears (the
                    // specification says "in octal notation"), and a value above 0o777 would carry
                    // setuid/setgid/sticky bits into a file kern creates for a workload.
                    secret_mode =
                        match rest.get(i).and_then(|v| {
                            libc::mode_t::from_str_radix(v, 8)
                                .ok()
                                .filter(|m| *m <= 0o777)
                        }) {
                            Some(m) => m,
                            None => return Err(Error::Usage(
                                "--secret-mode <OCTAL>: three or four octal digits, at most 777 \
                                 (e.g. 400 owner-only, 444 world-readable)",
                            )),
                        };
                }
                "--stop-signal" => {
                    i += 1;
                    stop_signal = match rest.get(i) {
                        Some(v) => Some(parse_signal(v)?),
                        None => {
                            return Err(Error::Usage("--stop-signal <NAME|NUM> (e.g. SIGTERM, 15)"))
                        }
                    };
                }
                "--stop-timeout" => {
                    i += 1;
                    stop_grace = match rest.get(i).and_then(|v| v.parse::<u64>().ok()) {
                        Some(v) => v,
                        None => return Err(Error::Usage("--stop-timeout <seconds>")),
                    };
                }
                // `-l/--label k=v`, or a BARE KEY for an empty value.
                //
                // THE COMMENT HERE USED TO SAY THE `=` WAS "Docker's own rule", AND IT IS NOT.
                // MEASURED on the reference implementation: `--label noequals` is accepted and
                // renders `{"noequals":""}` in `inspect --format '{{json .Config.Labels}}'`.
                // kern refused it, so a command line that works everywhere else failed here with
                // a message citing a rule that does not exist. What IS refused is a leading `=`
                // (an empty key), which names nothing and no filter can match.
                "-l" | "--label" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) if !v.is_empty() && !v.starts_with('=') => {
                            labels.push((*v).to_string())
                        }
                        _ => return Err(Error::Usage(
                            "--label k=v (e.g. --label app=web), or a bare key for an empty value",
                        )),
                    }
                }
                // `--sysctl KEY=VALUE`: a namespaced kernel knob, Docker's spelling.
                "--sysctl" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => {
                            match v.split_once('=') {
                                Some((k, val)) if !k.trim().is_empty() => {
                                    sysctls.push((k.trim().to_string(), val.trim().to_string()))
                                }
                                _ => return Err(Error::Usage(
                                    "--sysctl KEY=VALUE (e.g. --sysctl net.core.somaxconn=1024)",
                                )),
                            }
                        }
                        None => {
                            return Err(Error::Usage(
                                "--sysctl KEY=VALUE (e.g. --sysctl net.core.somaxconn=1024)",
                            ))
                        }
                    }
                }
                // `--tmpfs PATH[:size]`: mount a fresh tmpfs inside the box (repeatable).
                // `--shm-size SIZE`: cap `/dev/shm`. Without it the cap comes from `--memory`.
                "--shm-size" => {
                    i += 1;
                    match rest.get(i).and_then(|v| parse_size(v)) {
                        Some(b) => shm_size = Some(b),
                        None => return Err(Error::Usage("--shm-size SIZE (e.g. 64m, 1g)")),
                    }
                }
                // `--ipc MODE`, docker's flag, which NVIDIA's own examples carry (`--ipc=host`).
                // MEASURED: it ended `kern box` at "unknown flag", so a command pasted from those
                // pages never started. A box always has its own IPC namespace, as compose's `ipc:`
                // key already says: `private`/`shareable` are that, and `host` is accepted and NOT
                // applied, out loud. What `--ipc=host` buys those examples is the host's large
                // /dev/shm (measured 16G under docker, against 64M by default); a box's is sized to
                // its `--memory` cap (512M measured with no flag) and `--shm-size` sets it.
                "--ipc" => {
                    i += 1;
                    let Some(v) = rest.get(i) else {
                        return Err(Error::Usage("--ipc <private|shareable|container:BOX|host>"));
                    };
                    let head = v.split(':').next().unwrap_or("").to_ascii_lowercase();
                    match head.as_str() {
                        "shareable" | "container" => ipc = Some((*v).to_string()),
                        _ => eprintln!("kern: note: {}", ipc_flag_note(v)),
                    }
                }
                "--tmpfs" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => tmpfs.push((*v).to_string()),
                        None => return Err(Error::Usage("--tmpfs /path[:size] (e.g. /tmp:64m)")),
                    }
                }
                // `--user UID[:GID]` / `-u`: run the box command as this uid/gid.
                "--user" | "-u" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => run_as = Some((*v).to_string()),
                        None => {
                            return Err(Error::Usage("--user <uid[:gid]> (e.g. 1000 or 1000:1000)"))
                        }
                    }
                }
                // `--group-add <name|gid>` (repeatable): docker's flag, resolved against the IMAGE's
                // `/etc/group` when the box starts.
                "--group-add" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => group_add.push((*v).to_string()),
                        None => return Err(Error::Usage("--group-add <name|gid>")),
                    }
                }
                // `--cap-add CAP` / `--cap-drop CAP` (repeatable; CAP name or ALL).
                "--cap-add" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => cap_add.push((*v).to_string()),
                        None => {
                            return Err(Error::Usage("--cap-add <CAP> (e.g. NET_ADMIN, or ALL)"))
                        }
                    }
                }
                "--cap-drop" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => cap_drop.push((*v).to_string()),
                        None => {
                            return Err(Error::Usage("--cap-drop <CAP> (e.g. NET_RAW, or ALL)"))
                        }
                    }
                }
                "--uid-range" => uid_range = true,
                // Opt OUT of the range mapping, which an `--image` box gets by default (see
                // `box_run`). Single-uid is tighter isolation; it is a deliberate choice, not one to
                // arrive at by accident when an official image fails to start.
                "--no-uid-range" => no_uid_range = true,
                "--bind-rootfs" => bind_rootfs = true,
                "--privileged" => privileged = true,
                "--require-limits" => require_limits = true,
                "--oom-group" => oom_group = true,
                "--allow-uncapped" => allow_uncapped = true,
                "--security-profile" => {
                    i += 1;
                    security_profile = match rest
                        .get(i)
                        .copied()
                        .and_then(commands::SecurityProfile::parse)
                    {
                        Some(p) => Some(p),
                        None => {
                            return Err(Error::Usage("--security-profile: expected `untrusted`"))
                        }
                    };
                }
                // Internal build-layer flags (see the Command::BoxRun docs) - take a value.
                "--overlay-lower" => {
                    i += 1;
                    // One layer per occurrence, kept whole: see the field's docs for why no split.
                    overlay_lower.push(
                        rest.get(i)
                            .ok_or(Error::Usage("--overlay-lower <dir>"))?
                            .to_string(),
                    );
                }
                "--overlay-upper" => {
                    i += 1;
                    overlay_upper = Some(
                        rest.get(i)
                            .ok_or(Error::Usage("--overlay-upper <dir>"))?
                            .to_string(),
                    );
                }
                "--layer-of" => {
                    i += 1;
                    layer_of = Some(
                        rest.get(i)
                            .ok_or(Error::Usage("--layer-of <box>"))?
                            .to_string(),
                    );
                }
                // `--restart [policy]`: no | on-failure | always | unless-stopped. `always`/
                // `unless-stopped` persist via a systemd user unit (survive reboot); `on-failure`
                // uses kern's in-process supervisor. A bare `--restart` = on-failure (back-compat) -
                // an unrecognized next token is left for the parser, not swallowed.
                // Docker's `on-failure:N` is `on-failure` with `--restart-max N`, as compose's
                // `restart: on-failure:N` already is. MEASURED before: `--restart on-failure:3` was
                // refused as an unexpected argument.
                "--restart" => match rest.get(i + 1).copied() {
                    Some(v) if v.starts_with(RESTART_ON_FAILURE_MAX) => {
                        restart = commands::RestartPolicy::OnFailure;
                        restart_max = match v
                            .strip_prefix(RESTART_ON_FAILURE_MAX)
                            .and_then(|n| n.parse::<u32>().ok())
                        {
                            Some(n) => n,
                            None => return Err(Error::Usage("--restart on-failure:<n>")),
                        };
                        i += 1;
                    }
                    Some(v) => match commands::RestartPolicy::parse(v) {
                        Some(p) => {
                            restart = p;
                            i += 1;
                        }
                        None => restart = commands::RestartPolicy::OnFailure,
                    },
                    None => restart = commands::RestartPolicy::OnFailure,
                },
                // `--health-cmd <cmd>`: shell command run periodically in the box; exit 0 = healthy.
                "--health-cmd" => {
                    i += 1;
                    match rest.get(i) {
                        Some(c) => health_cmd = Some((*c).to_string()),
                        None => return Err(Error::Usage("--health-cmd <shell command>")),
                    }
                }
                // `--health-cmd-argv <arg>` (repeatable): the same check WITHOUT a shell - Docker's
                // `CMD` exec form, one argv element per occurrence. Repeatable rather than one
                // string, because a string would have to be split and splitting on spaces is the
                // very loss this flag exists to avoid.
                "--health-cmd-argv" => {
                    i += 1;
                    match rest.get(i) {
                        Some(c) => health_cmd_argv.push((*c).to_string()),
                        None => return Err(Error::Usage("--health-cmd-argv <argv element>")),
                    }
                }
                // `--health-interval <sec>`: seconds between health checks (default 30).
                "--health-interval" => {
                    i += 1;
                    match rest
                        .get(i)
                        .and_then(|v| millis_or_duration(v))
                        .filter(|ms| *ms > 0)
                    {
                        Some(ms) => health_interval_ms = ms,
                        None => return Err(Error::Usage(
                            "--health-interval <seconds or duration> (e.g. 10, 30s, 500ms, 1m30s)",
                        )),
                    }
                }
                // `--health-retries <n>`: consecutive failures before "unhealthy" (default 3).
                "--health-retries" => {
                    i += 1;
                    match rest
                        .get(i)
                        .and_then(|v| v.parse::<u32>().ok())
                        .filter(|n| *n >= 1)
                    {
                        Some(n) => health_retries = n,
                        None => return Err(Error::Usage("--health-retries <n> (>= 1, e.g. 3)")),
                    }
                }
                // `--health-start-interval <sec>`: cadence INSIDE the start period. Separate from
                // `--health-interval` because Docker 25+ separates them, and reading only the steady
                // one made the first probe land a whole interval in: a database ready in ten seconds
                // reported `starting` for five minutes.
                "--health-start-interval" => {
                    i += 1;
                    match rest.get(i).and_then(|v| millis_or_duration(v)) {
                        Some(ms) => health_start_interval_ms = ms,
                        None => {
                            return Err(Error::Usage(
                                "--health-start-interval <seconds or duration> (e.g. 5, 5s, 200ms)",
                            ))
                        }
                    }
                }
                // `--health-start-period <sec>`: grace period where failures keep "starting".
                "--health-start-period" => {
                    i += 1;
                    match rest.get(i).and_then(|v| secs_or_duration(v)) {
                        Some(s) => health_start_period = s,
                        None => {
                            return Err(Error::Usage(
                                "--health-start-period <seconds or duration> (e.g. 5, 1m)",
                            ))
                        }
                    }
                }
                // `--health-timeout <sec>`: kill a single check that exceeds this (0 = no timeout).
                "--health-timeout" => {
                    i += 1;
                    match rest.get(i).and_then(|v| secs_or_duration(v)) {
                        Some(s) => health_timeout = s,
                        None => {
                            return Err(Error::Usage(
                                "--health-timeout <seconds or duration> (e.g. 5, 5s)",
                            ))
                        }
                    }
                }
                // `--health-action <restart|stop|none>`: action when the box turns unhealthy.
                "--health-action" => {
                    i += 1;
                    match rest.get(i).copied() {
                        Some(a @ ("restart" | "stop" | "none")) => {
                            health_action = Some(a.to_string())
                        }
                        _ => return Err(Error::Usage("--health-action <restart|stop|none>")),
                    }
                }
                // `--env-file <file>` (repeatable): read K=V lines into the environment.
                "--env-file" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => env_file.push((*v).to_string()),
                        None => return Err(Error::Usage("--env-file <file>")),
                    }
                }
                // A compose service's `env_file:`, which the `.env` rules read (quotes stripped,
                // ` #` comments, `${VAR}`); `--env-file` is the Docker CLI's, read as written.
                "--env-file-compose" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => env_file_compose.push((*v).to_string()),
                        None => return Err(Error::Usage("--env-file-compose <file>")),
                    }
                }
                // `--timeout <sec>`: auto-stop the box after N seconds.
                "--timeout" => {
                    i += 1;
                    match rest.get(i).and_then(|v| secs_or_duration(v)) {
                        Some(s) => timeout = s,
                        None => {
                            return Err(Error::Usage(
                                "--timeout <seconds or duration> (e.g. 60, 90s, 2h)",
                            ))
                        }
                    }
                }
                // `--nice <n>`: scheduling niceness (-20..19).
                "--nice" => {
                    i += 1;
                    match rest
                        .get(i)
                        .and_then(|v| v.parse::<i64>().ok())
                        .filter(|n| (-20..=19).contains(n))
                    {
                        Some(n) => nice = Some(n),
                        None => return Err(Error::Usage("--nice <n> (-20..19)")),
                    }
                }
                // `--io-weight <n>`: cgroup io.weight (1..10000).
                "--io-weight" => {
                    i += 1;
                    match rest
                        .get(i)
                        .and_then(|v| v.parse::<u64>().ok())
                        .filter(|n| (1..=10000).contains(n))
                    {
                        Some(n) => io_weight = Some(n),
                        None => return Err(Error::Usage("--io-weight <n> (1..10000)")),
                    }
                }
                // `--config <path>`: a specific kern.toml for this invocation.
                "--config" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => config = Some((*v).to_string()),
                        None => return Err(Error::Usage("--config <path-to-kern.toml>")),
                    }
                }
                "--show-config" => show_config = true,
                "-q" | "--quiet" => quiet = true,
                "--verbose" => verbose = true,
                // `-it`/`-ti`/`-t`: allocate an interactive PTY for the box (shells, REPLs).
                //
                // `-i` IS A DIFFERENT FLAG AND DOES NOT ALLOCATE ONE, for the reason measured on
                // `exec` (see [`parse_exec`]): a PTY echoes its input, rewrites `\n` as `\r\n`, and
                // never receives EOF from a redirected file, so `docker run -i img < file` - the
                // shape a build or seeding script uses - would hang and corrupt its own output.
                // kern's box inherits stdin either way, so `-i` names what already happens.
                "-it" | "-ti" => {
                    tty = true;
                    interactive = true;
                }
                "-t" | "--tty" => tty = true,
                "-i" | "--interactive" => interactive = true,
                "--rootfs" => {
                    i += 1;
                    rootfs = rest.get(i).map(|v| (*v).to_string());
                }
                "--image" => {
                    i += 1;
                    image = rest.get(i).map(|v| (*v).to_string());
                }
                // `--pull missing|never|always` (Docker parity). `missing` (default) = pull only if
                // absent; `never` = fail if not already cached, never touch the network; `always` =
                // force a fresh network pull with an atomic cache swap.
                // `--platform <os/arch>` (Docker parity): the image of that platform, from its own
                // cache entry, the one `kern pull --platform` and `kern build --platform` fill.
                "--copy-in" => {
                    i += 1;
                    copy_in.push(
                        rest.get(i)
                            .ok_or(Error::Usage("--copy-in <archive>"))?
                            .to_string(),
                    );
                }
                "--platform" => {
                    i += 1;
                    let want = rest
                        .get(i)
                        .ok_or(Error::Usage("--platform <os/arch> (e.g. linux/arm64)"))?;
                    platform = Some(
                        kern_oci::Platform::parse(want)
                            .map_err(|e| Error::Oci(format!("--platform {want}: {e}")))?,
                    );
                }
                "--pull" => {
                    i += 1;
                    pull = match rest.get(i).copied() {
                        Some("never") => commands::PullPolicy::Never,
                        Some("always") => commands::PullPolicy::Always,
                        Some("missing") => commands::PullPolicy::Missing,
                        _ => {
                            return Err(Error::Usage(
                                "--pull: expected `missing`, `never`, or `always`",
                            ))
                        }
                    };
                }
                "-v" | "--volume" => {
                    i += 1;
                    if let Some(v) = rest.get(i) {
                        volumes.push((*v).to_string());
                    }
                }
                // Docker's `--volumes-from BOX[:ro|:rw]`: resolved when the box starts (the parser
                // reads no state).
                "--volumes-from" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) if !v.is_empty() => volumes_from.push((*v).to_string()),
                        _ => return Err(Error::Usage("--volumes-from <box>[:ro|:rw]")),
                    }
                }
                // `--mount type=…,src=…,dst=…`: the long form of `-v`/`--tmpfs`, translated into
                // them by `parse_mount_spec` so one resolver serves both spellings.
                "--mount" => {
                    i += 1;
                    let Some(v) = rest.get(i) else {
                        return Err(Error::Usage("--mount type=…,src=…,dst=… (see --help)"));
                    };
                    match parse_mount_spec(v)? {
                        MountSpec::Volume {
                            source,
                            target,
                            read_only,
                        } => mounts.push((source, target, read_only)),
                        MountSpec::Tmpfs(s) => tmpfs.push(s),
                        // THE SOURCE MUST ALREADY BE THERE. Checked here rather than inside
                        // `parse_mount_spec`, which stays pure and therefore testable without a
                        // filesystem. The `-v` path is untouched: it still creates what it can,
                        // which is what `-v` means on every runtime.
                        MountSpec::Bind {
                            source,
                            target,
                            read_only,
                        } => {
                            if !std::path::Path::new(&source).exists() {
                                return Err(Error::Cli(format!(
                                    "--mount type=bind,src={source}: the source does not exist. \
                                     `--mount` refuses a missing bind source (that is what it is \
                                     for: catching the typo); `-v {source}:...` creates it where it \
                                     can. Create the path, or use -v if you meant that"
                                )));
                            }
                            mounts.push((source, target, read_only));
                        }
                    }
                }
                // `--name <box>`: Docker's spelling for the name kern takes positionally. The SAME
                // field, so giving both is refused rather than resolved by a precedence rule nobody
                // would remember: `kern box web --name api` has said two things about one box, and
                // silently picking either would name it something the command line also denies.
                // `--rm`: drop the exit breadcrumb too. See `Command::BoxRun::rm` for why this is
                // the only thing left for the flag to do.
                "--rm" => rm = true,
                "--name" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) if !v.is_empty() && !v.starts_with('-') => {
                            if name.is_some() {
                                return Err(Error::Usage(
                                    "--name and the positional name are the same field; pass one",
                                ));
                            }
                            name = Some(v);
                        }
                        _ => return Err(Error::Usage("--name <box> (e.g. --name web)")),
                    }
                }
                "-e" | "--env" => {
                    i += 1;
                    if let Some(v) = rest.get(i) {
                        env.push((*v).to_string());
                    }
                }
                // `--entrypoint <arg>`, repeatable: one argv element per occurrence. See the field
                // docs on `Command::BoxRun::entrypoint` for why it is repeatable and why an empty
                // value is a distinct state rather than a missing one.
                "--entrypoint" => {
                    i += 1;
                    match rest.get(i) {
                        // An EMPTY value CLEARS the entrypoint (`--entrypoint ""`, compose's
                        // `entrypoint: []`), and only as the FIRST occurrence: a later empty
                        // argument is a legitimate empty argv element for the program named before
                        // it, and reading that as "clear everything" would silently discard the
                        // override the caller had just built.
                        Some(v) if v.is_empty() && entrypoint.is_none() => {
                            entrypoint = Some(Vec::new());
                        }
                        // A LEADING DASH IS REFUSED ON THE FIRST OCCURRENCE ONLY.
                        //
                        // `--entrypoint --privileged` is a typo, not a program: the value is taken
                        // as the executable and the box then fails with `cannot start
                        // '--privileged'`, which names the symptom and not the mistake. The `docker`
                        // shim already refuses this shape (`reject_leading_dash`), and two paths
                        // answering one input differently is the divergence class this codebase
                        // treats as a defect.
                        //
                        // ONLY the first, because a later occurrence is an ARGUMENT to the program
                        // named before it: `--entrypoint /bin/sh --entrypoint -c` is the exec-form
                        // list this flag is repeatable for, and refusing `-c` there would break the
                        // form the repetition exists to express.
                        Some(v) if v.starts_with('-') && entrypoint.is_none() => {
                            return Err(Error::Usage(
                                "--entrypoint: the first value is the program to run and cannot start with '-'",
                            ))
                        }
                        Some(v) => entrypoint
                            .get_or_insert_with(Vec::new)
                            .push((*v).to_string()),
                        // The flag with nothing after it. An override of nothing is not an override,
                        // and ignoring it would run the image's own entrypoint while the caller
                        // believed they had replaced it.
                        None => {
                            return Err(Error::Usage(
                                "--entrypoint needs a value (repeat it for an exec-form list; \
                                 `--entrypoint \"\"` clears the image's entrypoint)",
                            ))
                        }
                    }
                }
                "--egress-allow" => {
                    i += 1;
                    if let Some(v) = rest.get(i) {
                        egress_allow.extend(egress_allow_hosts(v)?);
                    }
                }
                // READ NOW, RESOLVED AT THE START: a mistyped rule stops the command here, and the
                // value is read from kern's environment only when the box starts.
                "--egress-secret" => {
                    i += 1;
                    let v = rest
                        .get(i)
                        .copied()
                        .ok_or(Error::Usage(crate::egress::SECRET_USAGE))?;
                    let spec = crate::egress::SecretSpec::parse(v).map_err(Error::Cli)?;
                    if egress_secret.iter().any(|s| s.host == spec.host) {
                        return Err(Error::Cli(format!(
                            "--egress-secret: {} has a rule already; one key per host",
                            spec.host
                        )));
                    }
                    egress_secret.push(spec);
                    egress_secret_raw.push(v.to_string());
                }
                "--egress-deny" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => egress_deny.extend(
                            v.split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(String::from),
                        ),
                        None => {
                            return Err(Error::Usage(
                                "--egress-deny <domain|address|cidr>[,...] (e.g. --egress-deny 10.0.0.0/8)",
                            ))
                        }
                    }
                }
                // `--ip <addr>`: an extra address this box's loopback answers on. REFUSED AT THE
                // BOUNDARY rather than carried as a string, so a value that is not an IPv4 literal
                // cannot reach a box and fail there with nothing to point at. Repeatable: a service
                // may sit on more than one network.
                "--ip" => {
                    i += 1;
                    match rest.get(i).map(|v| v.trim()) {
                        Some(v) if !v.is_empty() => match v.parse::<std::net::Ipv4Addr>() {
                            Ok(ip) => {
                                if !net_ips.contains(&ip) {
                                    net_ips.push(ip);
                                }
                            }
                            Err(_) => {
                                return Err(Error::Cli(format!(
                                    "--ip '{v}' is not an IPv4 address. A compose file's \
                                     `ipv4_address:` under a service's `networks:` reaches this \
                                     flag, so this may be a value your compose file wrote"
                                )))
                            }
                        },
                        _ => return Err(Error::Usage("--ip <address> (e.g. 172.20.0.5)")),
                    }
                }
                "--landlock-rw" => {
                    i += 1;
                    if let Some(v) = rest.get(i) {
                        // one absolute path per flag; repeatable.
                        let p = v.trim();
                        if !p.is_empty() {
                            landlock_rw.push(p.to_string());
                        }
                    }
                }
                "--apparmor" => {
                    i += 1;
                    match rest.get(i).map(|v| v.trim()) {
                        Some(v) if valid_apparmor_name(v) => apparmor = Some(v.to_string()),
                        _ => return Err(Error::Usage(
                            "--apparmor <profile> (letters, digits, '.', '_', '-'; no leading '-')",
                        )),
                    }
                }
                "-w" | "--workdir" => {
                    i += 1;
                    workdir = rest.get(i).map(|v| (*v).to_string());
                }
                "-p" | "--publish" => {
                    i += 1;
                    match rest.get(i).and_then(|v| crate::ports::parse(v)) {
                        Some(p) => ports.extend(p), // one mapping, or many for a port range
                        // The reason compose already names: an IPv6 or empty bind address is a
                        // feature kern lacks, not a typo, and the generic usage line said typo.
                        // Docker's reason, in Docker's words: an address that is not one (`::8080:80`
                        // has the address `:`) is not a typo in the ports.
                        None if rest
                            .get(i)
                            .is_some_and(|v| crate::ports::written_address(v).is_err()) =>
                        {
                            return Err(Error::Usage(
                                "-p with an invalid IP address: write it as [ip:]host:box, an IPv6 \
                                 address in brackets ([::1]:8080:80)",
                            ))
                        }
                        None if rest.get(i).is_some_and(|v| crate::ports::too_big(v).is_some()) => {
                            let spec = rest.get(i).copied().unwrap_or_default();
                            return Err(Error::Cli(format!(
                                "-p {spec}: {} is not a port, the highest is 65535",
                                crate::ports::too_big(spec).unwrap_or_default()
                            )));
                        }
                        None => {
                            return Err(Error::Usage(
                                "-p [ip:]<hostport>:<boxport>[/tcp|/udp] (e.g. 8080:80, 8000-8010:8000-8010, or 8080-8095:80 for a free port of the range)",
                            ))
                        }
                    }
                }
                "--add-host" => {
                    i += 1;
                    // `NAME:IP` - the name has no colon, so split on the first `:` (IP is v4 or the
                    // `host-gateway` keyword). Both halves must be non-empty.
                    match rest.get(i).and_then(|v| v.split_once(':')) {
                        Some((n, ip)) if !n.is_empty() && !ip.is_empty() => {
                            add_hosts.push((n.to_string(), ip.to_string()))
                        }
                        _ => {
                            return Err(Error::Usage(
                                "--add-host <name>:<ip> (ip may be host-gateway)",
                            ))
                        }
                    }
                }
                // AN IP LITERAL, REFUSED HERE RATHER THAN WRITTEN AND IGNORED. `resolv.conf` takes
                // an address, never a name: a resolver cannot resolve the address of its own
                // resolver. glibc silently skips a `nameserver` line it cannot parse, so a typo
                // would leave a box with no DNS and no message anywhere - the exact silent
                // degradation this project refuses. `IpAddr` accepts v4 and v6 and nothing else.
                "--dns" => {
                    i += 1;
                    match rest
                        .get(i)
                        .filter(|v| v.parse::<std::net::IpAddr>().is_ok())
                    {
                        Some(v) => dns.push((*v).to_string()),
                        None => {
                            return Err(Error::Usage(
                                "--dns <ip> (an IPv4 or IPv6 address, e.g. 1.1.1.1; resolv.conf takes no hostnames)",
                            ))
                        }
                    }
                }
                // A DOMAIN AND AN OPTION ARE FREE-FORM, so the only gate is the one that keeps the
                // file line-oriented: no whitespace (a newline would forge a directive, a space
                // would split the field) and no control characters. The same predicate runs again
                // in the box, deliberately: this one gives the caller a message, that one holds
                // even if a future caller reaches the spec by another route.
                "--dns-search" => {
                    i += 1;
                    match rest.get(i).filter(|v| {
                        !v.is_empty() && !v.chars().any(|c| c.is_whitespace() || c.is_control())
                    }) {
                        Some(v) => dns_search.push((*v).to_string()),
                        None => {
                            return Err(Error::Usage(
                                "--dns-search <domain> (one domain, no spaces; repeat the flag for more)",
                            ))
                        }
                    }
                }
                "--dns-option" => {
                    i += 1;
                    match rest.get(i).filter(|v| {
                        !v.is_empty() && !v.chars().any(|c| c.is_whitespace() || c.is_control())
                    }) {
                        Some(v) => dns_options.push((*v).to_string()),
                        None => return Err(Error::Usage(
                            "--dns-option <opt> (a resolv.conf option, e.g. ndots:2 or timeout:2)",
                        )),
                    }
                }
                // ZERO IS REFUSED, not clamped. A zero-byte cap makes every write rotate and the
                // log store nothing, which is a silently broken box rather than a small one; a
                // caller who wants no log has `>/dev/null` in their command.
                "--log-max-size" => {
                    i += 1;
                    match rest.get(i).and_then(|v| parse_size(v)).filter(|n| *n > 0) {
                        Some(n) => log_max_size = Some(n),
                        None => {
                            return Err(Error::Usage(
                                "--log-max-size <size> (e.g. 10m, 1g; binary units, must be > 0)",
                            ))
                        }
                    }
                }
                // COUNTS THE ACTIVE FILE, like Docker's `max-file`, so `1` means no rotated
                // generation at all (the active file is truncated when it fills) and `3` means the
                // active file plus `.1` and `.2`. The bound a caller gets is `max-size * max-file`.
                "--log-max-file" => {
                    i += 1;
                    match rest
                        .get(i)
                        .and_then(|v| v.parse::<u32>().ok())
                        .filter(|n| *n > 0)
                    {
                        Some(n) => log_max_file = Some(n),
                        None => {
                            return Err(Error::Usage(
                                "--log-max-file <n> (how many log files to keep, active one included; 1 or more)",
                            ))
                        }
                    }
                }
                // DOCKER'S DRIVERS, THE ONES WITH A LOCAL MEANING. `json-file` and `local` write the
                // output to a file on the host, which is what kern always does; `none` keeps nothing,
                // and `kern logs` then says so as `docker logs` does. Every other driver ships the
                // output elsewhere (syslog, journald, fluentd, a cloud service), which kern does not
                // do: refused by name rather than accepted and ignored.
                // `--log-streams`: written by `kern compat docker` for the boxes it creates, never typed
                // by hand. The pump reads stdout and stderr on two pipes and records which stream each
                // stretch of the log came from (`<log>.streams`), which `kern logs --frames` reads.
                "--log-streams" => log_streams = true,
                "--log-driver" => {
                    i += 1;
                    log_driver_given = true;
                    let v = rest.get(i).map(|v| v.to_string());
                    (log_none, log_journald) = log_driver_flags(
                        v.as_deref()
                            .ok_or(Error::Usage("--log-driver <json-file|local|journald|none>"))?,
                    )
                    .map_err(|e| Error::Cli(format!("--log-driver {e}")))?;
                }
                // A SIZE, AND NOT ZERO. `memory.low = 0` is the kernel's default (no protection), so
                // accepting a `0` would let a file ask for something and get nothing, which reads as
                // applied and is not.
                "--memory-reservation" => {
                    i += 1;
                    match rest.get(i).and_then(|v| parse_size(v)).filter(|n| *n > 0) {
                        Some(n) => memory_reservation = Some(n),
                        None => return Err(Error::Usage(
                            "--memory-reservation <size> (e.g. 256m, 1g; a soft floor, not a cap)",
                        )),
                    }
                }
                // The cgroup v2 range, refused outside it rather than clamped: a caller who wrote
                // Docker's `cpu_shares` scale (1024) by hand into this flag means something different
                // from 1024/10000, and silently clamping would hide that. The compose parser converts
                // the Docker scale explicitly.
                "--cpu-weight" => {
                    i += 1;
                    match rest
                        .get(i)
                        .and_then(|v| v.parse::<u64>().ok())
                        .filter(|n| (1..=10_000).contains(n))
                    {
                        Some(n) => cpu_weight = Some(n),
                        None => {
                            return Err(Error::Usage(
                                "--cpu-weight <n> (1-10000, cgroup v2 cpu.weight; relative share under contention)",
                            ))
                        }
                    }
                }
                // `--secret-env <name>`: the content comes from `KERN_SECRET_<name>` in this
                // process's environment, so it never appears in `argv`. This is what a compose
                // file's `secrets: {x: {environment: VAR}}` becomes.
                "--secret-env" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => secret_envs.push((*v).to_string()),
                        None => return Err(Error::Usage("--secret-env <name>")),
                    }
                }
                "--secret" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => secrets.push((*v).to_string()),
                        None => {
                            return Err(Error::Usage(
                                "--secret SRC[:NAME] | NAME=value | NAME=- (from stdin)",
                            ))
                        }
                    }
                }
                "--ssh" => {
                    i += 1;
                    match rest
                        .get(i)
                        .and_then(|v| v.parse::<u16>().ok())
                        .filter(|p| *p > 0)
                    {
                        Some(p) => ssh_port = Some(p),
                        None => return Err(Error::Usage("--ssh <host-port> (1-65535, e.g. 2222)")),
                    }
                }
                "--ssh-key" => {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => ssh_key = Some((*v).to_string()),
                        None => return Err(Error::Usage("--ssh-key <public-key-file>")),
                    }
                }
                "-m" | "--memory" => {
                    i += 1;
                    match rest.get(i) {
                        None => return Err(Error::Usage(USAGE_MEMORY)),
                        Some(v) => match parse_size(v) {
                            Some(b) if kern_common::memory_cap_below_floor(b) => {
                                return Err(Error::Cli(cap_below_floor("--memory", v, b)))
                            }
                            Some(b) => memory = Some(b),
                            None => return Err(Error::Cli(bad_size("--memory", v))),
                        },
                    }
                }
                "--cpus" => {
                    i += 1;
                    match rest
                        .get(i)
                        .and_then(|v| v.parse::<f64>().ok())
                        .filter(|c| *c > 0.0 && c.is_finite())
                    {
                        Some(c) => cpus = Some(c),
                        None => return Err(Error::Usage(USAGE_CPUS)),
                    }
                }
                "--cpuset-cpus" => {
                    i += 1;
                    match rest.get(i).filter(|v| is_cpu_list(v)) {
                        Some(v) => cpuset = Some((*v).to_string()),
                        None => return Err(Error::Usage(USAGE_CPUSET)),
                    }
                }
                "--memory-swap-max" => {
                    i += 1;
                    match rest.get(i).and_then(|v| parse_size_z(v)) {
                        Some(b) => memory_swap_max = Some(b),
                        None => return Err(Error::Usage(USAGE_SWAP_MAX)),
                    }
                }
                // Docker's and podman's `--security-opt` is three different requests wearing one
                // flag, and kern answers each by name instead of calling the flag unknown.
                //
                // MEASURED 2026-11-12: `--security-opt label=disable`, which every podman GPU guide
                // prints for SELinux, answered `unknown flag "--security-opt"` while this binary's
                // own `--help` says, in the `--apparmor` line, that `--apparmor` IS "Docker's
                // --security-opt apparmor=". The flag the help names was the flag the parser
                // refused, with nothing pointing from one to the other.
                "--security-opt" => {
                    i += 1;
                    let v = rest.get(i).copied().unwrap_or("");
                    // `no-new-privileges`, docker's spellings: bare or `:true`/`=true` turns the
                    // block on, `:false`/`=false` off. Off is docker's default and kern's for a box;
                    // see `kern_isolation::SandboxSpec::no_new_privs`.
                    if let Some(rest_of) = v.strip_prefix("no-new-privileges") {
                        match rest_of {
                            "" | ":true" | "=true" => no_new_privs = true,
                            ":false" | "=false" => no_new_privs = false,
                            _ => {
                                return Err(Error::Cli(format!(
                                    "--security-opt {v:?}: no-new-privileges takes :true or :false"
                                )))
                            }
                        }
                        i += 1;
                        continue;
                    }
                    // kern's own: a namespace made WITH a new user namespace is allowed (a
                    // browser's own sandbox); see `kern_isolation::set_seccomp_nested_userns`.
                    if v == "nested-userns" {
                        nested_userns = true;
                        i += 1;
                        continue;
                    }
                    // kern's own: what a denied syscall gets. `eperm` is Docker's answer and the
                    // default; `kill` ends the caller with SIGSYS, a verdict a supervisor can read.
                    // kern's own: syscalls this box refuses with EPERM on top of its filter, by
                    // name (repeatable, comma-separated). A name kern does not know is refused.
                    if let Some(names) = v.strip_prefix("seccomp-deny-extra=") {
                        for n in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                            if kern_isolation::syscall_number(n).is_none() {
                                return Err(Error::Cli(format!(
                                    "--security-opt {v:?}: {n:?} is not a syscall kern can deny by \
                                     name on this architecture"
                                )));
                            }
                            if !seccomp_deny_extra.iter().any(|x| x == n) {
                                seccomp_deny_extra.push(n.to_string());
                            }
                        }
                        i += 1;
                        continue;
                    }
                    if let Some(verdict) = v.strip_prefix("seccomp-deny=") {
                        seccomp_deny_kill = Some(match verdict {
                            "kill" => true,
                            "eperm" => false,
                            _ => {
                                return Err(Error::Cli(format!(
                                    "--security-opt {v:?}: seccomp-deny takes kill or eperm"
                                )))
                            }
                        });
                        i += 1;
                        continue;
                    }
                    let (key, val) = v.split_once('=').unwrap_or((v, ""));
                    return Err(Error::Cli(match key {
                        "apparmor" => format!(
                            "--security-opt apparmor={val} is `--apparmor {val}` here: same \
                             profile, same fail-closed behaviour, one flag of its own"
                        ),
                        "seccomp" => format!(
                            "--security-opt seccomp={val}: kern's filter is a deny-by-default \
                             allowlist and is not chosen per box. The one opt-out is the wider \
                             denylist posture, KERN_SECCOMP=denylist in the environment, and even \
                             there eleven syscalls still answer ENOSYS"
                        ),
                        "label" => format!(
                            "--security-opt label={val}: kern applies no SELinux label to a box, so \
                             there is none to disable. If SELinux on the host denies a device a box \
                             was granted, that is the host's policy and `getenforce` is where to \
                             look"
                        ),
                        _ => format!(
                            "--security-opt {v:?}: kern has no such flag. The ones with an \
                             equivalent are apparmor= (`--apparmor`), seccomp= (the KERN_SECCOMP \
                             environment variable) and no-new-privileges[:true|:false]; kern's \
                             own are seccomp-deny=kill|eperm, seccomp-deny-extra=NAME,... and \
                             nested-userns"
                        ),
                    }));
                }
                // Reject Docker's `--memory-swap` explicitly (don't alias it): on pure cgroup v2 the
                // swap limit is a SEPARATE knob (`memory.swap.max`), not Docker's combined mem+swap
                // total - aliasing would silently mean something different. Point to the honest flag.
                "--memory-swap" => return Err(Error::Usage(REJECT_MEMORY_SWAP)),
                // Reject an unknown flag rather than silently ignoring it: a typo'd `--read-only`
                // must NOT quietly run a writable box. (Flags after `--` are part of the command.)
                // AND IT QUOTES THE FLAG. MEASURED 2026-11-12 on a WSL2 host, pasting the
                // compute variant NVIDIA prints: `--ipc=host --ulimit memlock=-1 --ulimit
                // stack=67108864` answered "usage: kern box: unknown flag (see --help)" and
                // named none of the three, so the reader had to bisect their own command line.
                // `pull` has quoted the offending flag since the day it stopped ignoring them.
                s if s.starts_with('-') => {
                    return Err(Error::Cli(format!(
                        "{verb}: unknown flag {s:?} - run `kern {verb} --help` for what it accepts",
                        verb = if run_verb() { "run" } else { "box" }
                    )))
                }
                // A `vcpu:`/`vgpio:`/`vdisk:`/`vgpu:` token is a resource profile, not the box name.
                s if crate::config::classify(s).is_some() => profiles.push(s.to_string()),
                s if name.is_none() => name = Some(s),
                // A SECOND bare token (name already set, not a flag, not a profile) is junk - almost
                // always a command the user forgot to put after `--`. Reject it rather than silently
                // dropping it (same anti-footgun rule as the unknown-flag arm above).
                _ => {
                    return Err(Error::Usage(
                        "box: unexpected argument (did you forget `--` before the command?)",
                    ))
                }
            }
        }
        i += 1;
    }
    // Two `-p` mappings can't share the same host address+port (one host port → one box port). Catch
    // this impossible config here rather than let the second forwarder silently fail to bind.
    for a in 0..ports.len() {
        for b in (a + 1)..ports.len() {
            // Keyed on protocol too: TCP and UDP are SEPARATE host ports, so `-p 53:53/tcp -p 53:53/udp`
            // (the common DNS shape) is NOT a duplicate - only two mappings of the SAME proto+addr+port
            // collide on one bind.
            // HOST PORT 0 IS "ANY FREE ONE", picked at start for each mapping: `-p 80 -p 81` is two
            // ports of the host, and was refused here as one. A range is not that: it is one pool,
            // and two mappings of the same one are still refused.
            let any_free = ports[a].host == 0
                && ports[a].host_pool.is_none()
                && ports[a].box_port != ports[b].box_port;
            if !any_free
                && ports[a].bind == ports[b].bind
                && ports[a].host == ports[b].host
                && ports[a].udp == ports[b].udp
            {
                return Err(Error::Usage(
                    "duplicate -p host port (one host port maps to a single box port)",
                ));
            }
        }
    }
    // NOTE: the `--require-limits` / `--allow-uncapped` contradiction is rejected in `build_spec`, on
    // the RESOLVED values (flag || env), not here on the raw flags - so the mix with `KERN_*` env is
    // caught too. A parse-time flag-only check would silently miss `--require-limits` + `KERN_ALLOW_UNCAPPED`.
    //
    // `--cap-add ALL` under `--security-profile untrusted`, by contrast, IS a parse-time flag-only
    // check (neither has an env form): it NEGATES the profile's cap-drop, leaving a box labelled
    // `untrusted` that holds every capability - a contradiction, not the override of a single cap that
    // `--cap-add NET_BIND_SERVICE` is. Reject it by name, as with require/allow.
    if security_profile.is_some() && cap_add.iter().any(|a| a.eq_ignore_ascii_case("ALL")) {
        return Err(Error::Usage(
            "--cap-add ALL cancels the cap-drop of --security-profile untrusted; these are \
             contradictory. Drop the profile, or add the specific capabilities you need.",
        ));
    }
    // `--privileged` under `--security-profile untrusted`: same shape as `--cap-add ALL`. `--privileged`
    // relaxes the seccomp filter (it re-allows the namespace/mount syscalls for nesting), which negates
    // the profile's `allowlist` constituent. A box that says `untrusted` and then relaxes seccomp is a
    // contradiction, not the override of one setting. Reject it by name.
    if security_profile.is_some() && privileged {
        return Err(Error::Usage(
            "--privileged relaxes the seccomp filter that --security-profile untrusted tightens; \
             these are contradictory. Drop the profile, or drop --privileged.",
        ));
    }
    // ONE HEALTH CHECK, IN ONE FORM. The two flags are the two Docker forms of the same check
    // (`CMD-SHELL` and `CMD`), so a command line carrying both has said two different things about
    // one probe and there is no reading of it that is not a guess. Refusing costs a retyped line;
    // picking one silently would run a check the caller did not write.
    // `--rm` AND `--restart` ARE A CONTRADICTION, and until this check they both applied: a box
    // was supervised to restart forever AND asked to leave no trace of ever having exited.
    // MEASURED on the reference implementation, which refuses the pair:
    // `the --rm option conflicts with --restart, when the restartPolicy is not "" and "no"`.
    // kern accepted `box --rm -d --restart always` and printed `restart=always - survives reboot`,
    // which is the opposite of what `--rm` asks for.
    if rm && !matches!(restart, commands::RestartPolicy::No) {
        return Err(Error::Usage(
            "--rm and --restart are contradictory: one says throw the box away when it ends, the \
             other says bring it back. Pass one of them.",
        ));
    }
    if health_cmd.is_some() && !health_cmd_argv.is_empty() {
        return Err(Error::Usage(
            "--health-cmd and --health-cmd-argv are the two forms of ONE check (shell and exec); \
             pass one of them, not both",
        ));
    }
    // A SIZE FOR A LOG THAT IS NOT KEPT is refused, with the reference's words: MEASURED, `docker run
    // --log-driver none --log-opt max-size=1m alpine true` answers `invalid logging opts for driver
    // none` and exits 125. Accepting it would print nothing and apply nothing.
    if log_none && (log_max_size.is_some() || log_max_file.is_some()) {
        return Err(Error::Cli(
            "invalid logging opts for driver none: --log-driver none keeps no log, so \
             --log-max-size and --log-max-file have nothing to apply to; drop them, or the driver"
                .to_string(),
        ));
    }
    // Always route to the real command; missing name → BoxName rejects it, missing rootfs/image
    // → box_run reports it. `--plan` wins (non-destructive preview).
    let cmd = if plan {
        Command::BoxPlan {
            // THE SAME DEFAULT AS THE RUN BELOW, `box-<pid>`: `kern run --plan alpine` named no box
            // and was refused as "box name is empty" while `kern run alpine` ran (found from the
            // field, writing the site's example).
            name: name
                .map(str::to_string)
                .unwrap_or_else(|| format!("box-{}", std::process::id())),
            profiles: profiles.clone(),
            config: config.clone(),
            gpus: gpus.clone(),
            device: device.clone(),
        }
    } else {
        // A DENY LIST ALONE MEANS "EVERYTHING PUBLIC BUT THESE": the filter is the one
        // `--egress-allow '*'` starts, so every check that asks "is egress filtered" agrees.
        if !egress_deny.is_empty() && egress_allow.is_empty() {
            egress_allow.push("*".to_string());
        }
        // A host with a key is a host the box may reach: added AFTER the line above, so a deny list
        // alone keeps meaning "everything public but these".
        for s in &egress_secret {
            if !egress_allow.iter().any(|a| a == &s.host) {
                egress_allow.push(s.host.clone());
            }
        }
        // The name is optional (Docker-style): omit it and kern assigns `box-<pid>`, so a quick
        // `kern box --image alpine -- sh` needs no invented name.
        let box_name = name
            .map(str::to_string)
            .unwrap_or_else(|| format!("box-{}", std::process::id()));
        // `-v /data`, ONE FIELD: an anonymous volume at /data, as `docker run -v /data` makes one. It
        // was refused as "1 `:`-separated fields" (MEASURED against Docker 29.1.3: `run --name r -v
        // /dati alpine sh -c 'echo vol > /dati/x'` then `run --rm --volumes-from r alpine cat
        // /dati/x` printed `vol` there). It becomes the anonymous volume an image's `VOLUME /data`
        // gets ([`crate::volume::anon_name`]): the same name at every start of this box, removed
        // with it by `--rm` and `rm -v`.
        let volumes: Vec<String> = volumes
            .into_iter()
            .map(|v| {
                if v.starts_with('/') && !v.contains(':') {
                    let dest = match v.trim_end_matches('/') {
                        "" => "/".to_string(),
                        d => d.to_string(),
                    };
                    format!("{}:{dest}", crate::volume::anon_name(&box_name, &dest))
                } else {
                    v
                }
            })
            .collect();
        // A SANDBOX FROM AN SDK THAT DID NOT SAY: no network. Before this version a box had none
        // unless asked, and the SDKs up to 0.3.0 relied on that for `network=False`, passing nothing;
        // a box now gets a NAT by default, as Docker's does, so the same call from those SDKs got the
        // internet. MEASURED by an external round (Grok 21): kern-sandbox 0.3.0 with
        // `network=False` reached example.com. A box named as the SDKs name theirs (`pysbx-`,
        // `jssbx-`, `kern-sbx-`) that asks for no network in any way keeps the old default. The
        // SDKs of this version pass `--network none` themselves; `--net`, `--network`, `--pod` and
        // `--egress-*` still decide when given.
        let net_asked = rest.iter().take_while(|a| **a != "--").any(|a| {
            matches!(*a, "--net" | "--network" | "--pod")
                || a.starts_with("--net=")
                || a.starts_with("--network=")
                || a.starts_with("--egress-")
        });
        if !net_asked && crate::history::offline_by_default(&box_name) {
            net_none = true;
            share_net = false;
        }
        Command::BoxRun {
            rm,
            name_given: name.is_some(),
            name: box_name,
            rootfs,
            image,
            pull,
            platform,
            copy_in,
            seccomp_deny_kill,
            seccomp_deny_extra,
            nested_userns,
            command,
            entrypoint,
            detached,
            read_only,
            volumes,
            volumes_from,
            mounts,
            env,
            egress_allow,
            egress_deny,
            egress_secret: egress_secret_raw,
            landlock_rw,
            net_ips,
            pod_bridges,
            apparmor,
            workdir,
            share_net,
            pod,
            net_container,
            ipc,
            uid_range,
            no_uid_range,
            bind_rootfs,
            privileged,
            require_limits,
            oom_group,
            net_none,
            network_aliases,
            allow_uncapped,
            security_profile,
            overlay_lower,
            overlay_upper,
            layer_of,
            keep,
            memory,
            memory_swap_max,
            cpus,
            cpuset,
            tty,
            interactive,
            ports,
            add_hosts,
            dns,
            dns_search,
            dns_options,
            log_max_size,
            log_max_file,
            log_none,
            log_journald,
            log_driver_given,
            log_streams,
            memory_reservation,
            cpu_weight,
            secrets,
            secret_envs,
            secret_mode,
            ssh_port,
            ssh_key,
            hostname,
            tun,
            gpus,
            device,
            runtime_nvidia,
            build_ssh_agents,
            no_new_privs,
            init,
            idle,
            pids_limit,
            tmpfs,
            shm_size,
            ulimits,
            sysctls,
            labels,
            restart_max,
            def_hash,
            stop_signal,
            stop_grace,
            run_as,
            group_add,
            cap_add,
            cap_drop,
            restart,
            health_cmd,
            health_cmd_argv,
            health_interval_ms,
            health_retries,
            health_start_period,
            health_start_interval_ms,
            health_timeout,
            health_action,
            env_file,
            env_file_compose,
            timeout,
            nice,
            io_weight,
            config,
            show_config,
            quiet,
            verbose,
            profiles,
        }
    };
    Ok(cmd)
}

/// The `box` flags written short that take a value, which the long [`VALUE_FLAGS`] do not list.
const BOX_SHORT_VALUE_FLAGS: &[&str] = &["-e", "-l", "-m", "-p", "-v", "-w"];

/// Docker's `--restart on-failure:<n>`: the prefix before the retry count.
const RESTART_ON_FAILURE_MAX: &str = "on-failure:";

/// Whether the `box` flag `flag` takes `next` as its value. Most of [`VALUE_FLAGS`] always do; two
/// take one only when it is one, as `parse_box` reads them: `--restart` (a bare one is
/// `on-failure`) and `--net` (a bare one, or one before another flag, shares the host's network).
/// MEASURED before: `kern run --restart --restart-max 3 alpine sh` gave the policy `--restart-max`
/// and ran `3` as the image.
fn box_flag_takes(flag: &str, next: Option<&str>) -> bool {
    match flag {
        "--restart" => next.is_some_and(|v| {
            v.starts_with(RESTART_ON_FAILURE_MAX) || commands::RestartPolicy::parse(v).is_some()
        }),
        "--net" => next.is_some_and(|v| !v.starts_with('-')),
        _ => VALUE_FLAGS.contains(&flag) || BOX_SHORT_VALUE_FLAGS.contains(&flag),
    }
}

/// A `kern run <word> ...` whose image is a bare word (no registry, tag or digest): the word and
/// the whole command line, for a failed run to ask whether the word is a program of this host
/// (what `kern run` ran before 0.61.0, now [`systemd_cap_line`]). Only asked on a failure, so a
/// run that works pays nothing for it.
static RUN_BARE_IMAGE: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();

/// See [`RUN_BARE_IMAGE`]: `(word, command line)`.
pub(crate) fn run_bare_image() -> Option<(&'static str, &'static str)> {
    RUN_BARE_IMAGE.get().map(|(w, c)| (w.as_str(), c.as_str()))
}

/// The command line that caps a program of this host WITHOUT a container: systemd's, not kern's.
///
/// `kern limit` (before 0.61.0 `kern run [opts] -- CMD`) did this and was removed in 0.61.0: it is
/// not a container, Docker and Podman have no such verb, and it confused what `kern run` is. Every
/// answer to its old forms names this one line, from here, so they cannot drift apart. MEASURED on
/// this desktop: `systemd-run --user --scope -q -p MemoryMax=64M -p CPUQuota=50% -- sh -c ...` read
/// `67108864` from its own `memory.max` and `50000 100000` from `cpu.max`.
pub(crate) fn systemd_cap_line(cmd: &str) -> String {
    format!("systemd-run --user --scope -p MemoryMax=1G -p CPUQuota=200% -- {cmd}")
}

/// `kern run [OPTIONS] IMAGE [COMMAND [ARG...]]`, as the `kern box` command line it is: `docker
/// run`'s shape onto `kern box`. The one translation, for the parser and for a kept box's record.
///
/// ONE PARSER, NOT TWO. The options are `box`'s own, read by `parse_box`, so a flag means here
/// exactly what it means there, and a Docker-named flag is one `box` already gives Docker's
/// meaning; nothing is translated, so nothing can be translated wrong. This only finds the image
/// (the first word that is not an option, an option's value or a `vcpu:` profile) and hands the
/// rest to `box` as `--image IMAGE [-- COMMAND...]`; everything after the image is the command, as
/// `docker run` reads it. The name is `--name`, or `box`'s own `box-<pid>`.
///
/// `kern run` capped a HOST process before 0.61.0. That is not a container and kern no longer does
/// it (see [`systemd_cap_line`]); its old forms are answered with the systemd line that does:
/// `kern run [opts] -- CMD` (an option list then `--`, no image) and an image that is a path.
pub(crate) fn run_to_box(rest: &[&str]) -> Result<Vec<String>, Error> {
    let split = split_equals_flags(rest, VALUE_FLAGS, NO_VALUE_FLAGS)?;
    let rest: &[&str] = &split;
    let mut argv: Vec<&str> = vec!["box"];
    // `--image`/`--rootfs` written as options: then there is no positional image.
    let mut source_given = false;
    let mut image: Option<&str> = None;
    let mut i = 1; // rest[0] == "run"
    while i < rest.len() {
        let a = rest[i];
        if a == "--" {
            if source_given {
                break;
            }
            let cmd = shell_line(&rest[i + 1..]);
            return Err(Error::Cli(format!(
                "`kern run` runs an image, as `docker run` does: kern run [options] <image> \
                 [command...]. `kern run -- {cmd}` capped a command of this host before kern \
                 0.61.0, which is not a container; systemd does it: {}",
                systemd_cap_line(&cmd)
            )));
        }
        if a.len() > 1 && a.starts_with('-') {
            argv.push(a);
            source_given |= a == "--image" || a == "--rootfs";
            if box_flag_takes(a, rest.get(i + 1).copied()) {
                i += 1;
                // A missing value is `box`'s to name, with the usage line of that flag.
                if let Some(v) = rest.get(i) {
                    argv.push(v);
                }
            }
            i += 1;
            continue;
        }
        if crate::config::classify(a).is_some() {
            argv.push(a);
            i += 1;
            continue;
        }
        if !source_given {
            image = Some(a);
            i += 1;
        }
        break;
    }
    let command = rest.get(i..).unwrap_or_default();
    // A CONTAINER OF `docker run` STAYS UNTIL `rm`, and so does a box of `kern run` now: without `--rm`
    // it is kept, so `start`, `restart`, `cp`, `rename`, `--volumes-from` and its name outlive the
    // process, as they do for Docker's container. MEASURED before (an external run on WSL2 against
    // Docker 29.2.1, 10 tries each): `restart` of a `run -d` box failed 10/10 ("is not a kept box"),
    // `start` after it exited failed 10/10 ("no kept box"), the name was free again for a second
    // `run --name`, and `--volumes-from` could not find it once it had exited; `create` + `start` did
    // all of it 10/10, because `create` keeps. Only before the command, where options end.
    if !argv.iter().any(|a| *a == "--rm" || *a == "--keep") {
        argv.push("--keep");
    }
    match image {
        Some(img) if img.starts_with('/') || img.starts_with("./") || img.starts_with("../") => {
            return Err(Error::Cli(format!(
                "'{img}' is a path, not an image: `kern run` runs an image (kern run alpine:3.21 \
                 sh). A program of this host, capped and without a container, is systemd's: {}",
                systemd_cap_line(&shell_line(&rest[i - 1..]))
            )));
        }
        Some(img) => {
            if !img.contains(['/', ':', '@']) {
                let _ = RUN_BARE_IMAGE.set((img.to_string(), shell_line(&rest[i - 1..])));
            }
            argv.push("--image");
            argv.push(img);
        }
        None if source_given => {}
        None => return Err(Error::Usage("run [options] <image> [command...]")),
    }
    if !command.is_empty() {
        argv.push("--");
        argv.extend_from_slice(command);
    }
    Ok(argv.iter().map(|a| (*a).to_string()).collect())
}

/// Set by `kern run`. See [`run_verb`].
static RUN_VERB: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Was this `kern run`? Then a detached box's name goes to stdout, as `docker run -d` prints the id
/// it made: `kern run` may pick the name itself, so `id=$(kern run -d nginx)` is the only way a
/// script learns it. `kern box` takes the name as an argument and keeps its stdout empty.
pub(crate) fn run_verb() -> bool {
    RUN_VERB.load(std::sync::atomic::Ordering::Relaxed)
}

/// [`run_to_box`], parsed as the `box` it is.
fn parse_run(rest: &[&str]) -> Result<Command, Error> {
    RUN_VERB.store(true, std::sync::atomic::Ordering::Relaxed);
    let argv = run_to_box(rest)?;
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    parse_box(&refs)
}

/// `words` as one command line a reader can paste into a shell: a word with anything but plain
/// characters single-quoted.
fn shell_line(words: &[&str]) -> String {
    words
        .iter()
        .map(|w| {
            if !w.is_empty()
                && w.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./:=,@%+".contains(c))
            {
                (*w).to_string()
            } else {
                commands::shell_quote_single(w)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Like [`parse_size`] but accepts an explicit `0`. Used for `--memory-swap-max`, where `0` is a
/// meaningful, valid value (zero swap allowance = swap off - the default) rather than a nonsense cap.
fn parse_size_z(s: &str) -> Option<u64> {
    match s.trim() {
        "0" => Some(0),
        // `max` IS A SIZE HERE, and the only way to say "not capped". cgroup v2 spells an absent
        // limit exactly that way, and a compose `memswap_limit: -1` has to reach it: the largest
        // finite byte count is still a cap, which is a different statement. `-1` is accepted as the
        // spelling the compose file uses, so the two layers do not need a translation table.
        "max" | "-1" => Some(u64::MAX),
        other => parse_size(other),
    }
}

/// Parse a memory size like `512m`, `1g`, `512mb`, `2t`, or a bare `268435456` (= bytes) into bytes.
/// Units are binary (k = 1024). Returns `None` on a malformed value - the caller turns that into a
/// usage error. Delegates to the shared [`kern_common::parse_binary_size`] so `--memory`, `--size`
/// and profile size fields can never disagree on what `512m` means.
fn parse_size(s: &str) -> Option<u64> {
    kern_common::parse_binary_size(s)
}

/// A valid `--cpuset-cpus` list (`0-3`, `0,2,4`, `1-2,5`): the SAME rule the profile `cpus` field
/// uses, so the flag and the profiles can't disagree. See [`crate::config::is_cpu_list`]. Validating
/// at the parse boundary means a typo can't silently produce an *unpinned* box, and only digits/`,`/`-`
/// survive the numeric parse - no arbitrary string reaches the kernel's `cpuset.cpus`.
fn is_cpu_list(s: &str) -> bool {
    crate::config::is_cpu_list(s)
}

/// Parse `exec <name> [-u <user>] [--env K=V] [--workdir <dir>] [--] [cmd...]`. Missing name →
/// usage error. The `--` is OPTIONAL: trailing words are the command, as `docker exec <c> ls` reads.
fn parse_exec(rest: &[&str]) -> Result<Command, Error> {
    let split = split_equals_flags(rest, EXEC_VALUE_FLAGS, EXEC_NO_VALUE_FLAGS)?;
    let rest: &[&str] = &split;
    let mut name: Option<&str> = None;
    let mut env: Vec<String> = Vec::new();
    let mut workdir: Option<String> = None;
    let mut user: Option<String> = None;
    let mut command: Vec<String> = Vec::new();
    let mut tty = false;
    let mut detach = false;
    let mut isolate = false;
    let mut share_net = false;
    let mut workspace: Option<String> = None;
    let mut after_dd = false;
    let mut i = 1; // rest[0] == "exec"
    while i < rest.len() {
        let a = rest[i];
        if after_dd {
            command.push(a.to_string());
        } else {
            match a {
                "--" => after_dd = true,
                "-e" | "--env" => {
                    i += 1;
                    if let Some(v) = rest.get(i) {
                        env.push((*v).to_string());
                    }
                }
                "-w" | "--workdir" => {
                    i += 1;
                    workdir = rest.get(i).map(|v| (*v).to_string());
                }
                // `-u <user[:group]>`, Docker's `exec --user`. A missing or empty value is a usage
                // error: read as "no user" it would run the command as box root, the identity the
                // caller just asked to leave.
                "-u" | "--user" => {
                    i += 1;
                    match rest.get(i).filter(|v| !v.is_empty()) {
                        Some(v) => user = Some((*v).to_string()),
                        None => return Err(Error::Usage(
                            "exec -u <user[:group]> (a name or uid of the box, e.g. node or 1000)",
                        )),
                    }
                }
                // `-t` ALLOCATES A PTY. `-i` DOES NOT, and treating them as one flag was a defect
                // with a very large blast radius, because `docker exec -i <c> psql … < file.sql` is
                // how every seeding and migration script in existence talks to a database.
                //
                // MEASURED before the fix, against a running box: `kern exec -i box cat < file`
                // never returned (killed at 120 s), and what it had written was `line1\r\nline2\r\n`
                // followed by the ECHO of its own input - a PTY's line discipline adding carriage
                // returns and echoing, and never delivering EOF because a redirected file is not a
                // terminal that can send one. The same command without `-i` exited 0 and wrote the
                // file back byte for byte.
                //
                // Docker's two flags are two different things: `-t` allocates the pseudo-terminal,
                // `-i` keeps stdin attached. kern's exec inherits stdin unconditionally, so `-i`
                // names what already happens and is taken without side effects; only `-t` may reach
                // for a PTY. `-it`/`-ti` ask for both and get both.
                "-it" | "-ti" | "-t" | "--tty" => tty = true,
                "-i" | "--interactive" => {}
                "-d" | "--detach" => detach = true,
                // An ISOLATED SESSION inside the box: its own mount, pid and (unless shared) network
                // namespaces and a private /tmp, nested in the box's and confined by everything the
                // box is confined by. `--isolate-workspace P[:ro|:overlay]` gives it one directory of
                // the box, read-write, read-only or copy-on-write (its writes are thrown away).
                "--isolate" => isolate = true,
                "--isolate-share-net" => {
                    isolate = true;
                    share_net = true;
                }
                "--isolate-workspace" => {
                    i += 1;
                    match rest.get(i).filter(|v| !v.is_empty()) {
                        Some(v) => {
                            isolate = true;
                            workspace = Some((*v).to_string());
                        }
                        None => {
                            return Err(Error::Usage(
                                "exec --isolate-workspace <path>[:ro|:overlay]",
                            ))
                        }
                    }
                }
                s if s.starts_with('-') => {
                    return Err(Error::Cli(format!(
                        "exec: unknown flag {s:?} - run `kern exec --help` for what it accepts"
                    )))
                }
                s if name.is_none() => name = Some(s),
                // The command WITHOUT the `--`, which is how `docker exec <c> ls` reads and how
                // people type it. This arm used to be `_ => {}`: the words were parsed, dropped on
                // the floor, and the empty command then defaulted to an interactive shell - so
                // `kern exec box echo hi` printed NOTHING, exited 0, and looked like the command had
                // run and produced no output. MEASURED that way before the fix. Taking arguments and
                // silently doing something else is the one thing this codebase refuses to do; the
                // separator stays supported and is still what the help shows for an ambiguous
                // command, but omitting it can no longer lose what you typed.
                //
                // `after_dd` is set with the first word so the REST of the command is taken
                // verbatim - `kern exec box ls -la` passes `-la` to `ls` rather than failing on an
                // unknown kern flag, which is again what the same line does under docker.
                s => {
                    command.push(s.to_string());
                    after_dd = true;
                }
            }
        }
        i += 1;
    }
    match name {
        Some(n) => Ok(Command::Exec {
            name: n.to_string(),
            command,
            env,
            workdir,
            tty,
            user,
            detach,
            isolate: if isolate {
                Some(crate::nestedplan::isolate_json(
                    workspace.as_deref(),
                    share_net,
                )?)
            } else {
                None
            },
        }),
        None => Err(Error::Usage("exec <name> [--] [cmd...]")),
    }
}

/// Parse `pull <image> [--dest <dir>] [--platform os/arch]`. `None` if no image was given.
/// Value following a `--flag` token in `rest` (e.g. `--username alice`), or `None`.
/// The value of a flag written either way: `--flag value` or `--flag=value`.
///
/// `inline` is the right-hand side when the caller split one off the token; otherwise the value is
/// the next argument. ONE function, so a flag cannot accept one spelling and not the other - which is
/// what `--pull=never` did, and it stopped Sentry's official installer.
fn inline_or_next<'a, I: Iterator<Item = &'a &'a str>>(
    inline: Option<&str>,
    it: &mut std::iter::Peekable<I>,
) -> Option<String> {
    match inline {
        Some(v) => Some(v.to_string()),
        None => it.next().map(|v| (*v).to_string()),
    }
}

fn flag_value(rest: &[&str], flag: &str) -> Option<String> {
    rest.iter()
        .position(|a| *a == flag)
        .and_then(|i| rest.get(i + 1))
        .map(|s| (*s).to_string())
}

/// The first bare positional token in `rest[1..]` that is neither an option nor the *value* consumed
/// by one of `value_flags` (so `login --username alice` doesn't read `alice` as the registry).
fn positional_after_flags(rest: &[&str], value_flags: &[&str]) -> Option<String> {
    let mut i = 1; // rest[0] == the verb
    while i < rest.len() {
        let a = rest[i];
        if value_flags.contains(&a) {
            i += 2; // skip the flag and its value
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(a.to_string());
    }
    None
}

/// Refuse an image reference the OCI grammar cannot represent, AT THE MOMENT THE USER SUPPLIES IT.
///
/// `kern build -t Foo-BAR:latest` used to succeed and put that name in the local cache, which no
/// registry will accept, so the refusal arrived at `kern push` long after the build was paid for.
/// `kern pull Foo-BAR:latest` was worse: it went to the network and came back `registry: no layers
/// in manifest`, which names nothing about the actual problem. Docker refuses the same input before
/// doing any work, with `repository name must be lowercase`; measured against Docker 29.6.2 on the
/// same host as kern, where kern accepted `dd-A:latest` and docker would not build it at all.
///
/// The rule itself is `kern_oci::valid_reference`, which already rejected uppercase: it simply was
/// not consulted on this path. Nothing here is a new restriction, it is an existing one applied
/// where it can still be acted on.
fn check_reference(spec: &str, flag: &str) -> Result<(), Error> {
    if kern_oci::valid_reference(spec) {
        return Ok(());
    }
    // Name the fix when the fix is mechanical. A spec that becomes valid by lowercasing is the
    // common case (a directory named `Foo` used as a tag), and printing the exact string the user
    // should have typed is worth more than restating the grammar.
    let lower = spec.to_ascii_lowercase();
    let remedy = if lower != spec && kern_oci::valid_reference(&lower) {
        format!(" - OCI repository names are lowercase: use `{lower}`")
    } else {
        String::new()
    };
    Err(Error::Cli(format!(
        "{flag}: '{spec}' is not a valid image reference{remedy}"
    )))
}

fn parse_pull(rest: &[&str]) -> Option<Command> {
    // UNREACHABLE ERROR, and it is named rather than hidden: the only thing this call can refuse
    // is a no-value flag written with a value, and `pull` has none. Falling back to the argv as
    // typed keeps this verb total, which its `Option` return already promises.
    let split = split_equals_flags(rest, PULL_VALUE_FLAGS, &[]).unwrap_or_else(|_| rest.to_vec());
    let rest: &[&str] = &split;
    let mut image: Option<&str> = None;
    let mut dest: Option<String> = None;
    let mut platform: Option<String> = None;
    let mut i = 1; // rest[0] == "pull"
    while i < rest.len() {
        match rest[i] {
            "--dest" => {
                i += 1;
                dest = rest.get(i).map(|v| (*v).to_string());
            }
            "--platform" => {
                i += 1;
                platform = rest.get(i).map(|v| (*v).to_string());
            }
            s if s.starts_with('-') => {}
            s if image.is_none() => image = Some(s),
            _ => {}
        }
        i += 1;
    }
    image.map(|img| Command::Pull {
        image: img.to_string(),
        dest,
        platform,
        quiet: rest.contains(&"--quiet") || rest.contains(&"-q"),
    })
}

/// `kern pod create <name> [-p [ip:]host:pod]…` | `pod ls` | `pod rm <name>…`.
fn parse_pod(rest: &[&str]) -> Result<Command, Error> {
    // A port is published on the BOX that serves it, never on the pod: the pod owns the network
    // namespace, the box owns the listener. `pod create -p 8080:80` used to exit 0 with the flag
    // dropped, so the pod came up and nothing was published, which reads exactly like a kern bug
    // until you find the port was never asked for. The usage line advertised `-p` as well, so the
    // CLI documented a flag it did not implement.
    if let Some(p) = rest.iter().skip(2).find(|a| {
        **a == "-p" || **a == "--publish" || a.starts_with("-p=") || a.starts_with("--publish=")
    }) {
        return Err(Error::Cli(format!(
            "pod: {p:?} belongs on the box, not the pod - publish with `kern box <name> --pod <pod> -p 8080:80`"
        )));
    }
    match rest.get(1).copied() {
        Some("create" | "new" | "up") => {
            reject_unknown_flags(
                "pod create",
                &rest[1..],
                &["--no-outbound", "--uid-range", "--no-uid-range", "--bridge"],
            )?;
            let name = rest
                .iter()
                .skip(2)
                .find(|a| !a.starts_with('-'))
                .ok_or(Error::Usage(
                    "pod create <name> [--no-outbound] [--no-uid-range] [--bridge <cidr>]",
                ))?;
            Ok(Command::PodCreate {
                name: name.to_string(),
                bridges: rest
                    .windows(2)
                    .filter(|w| w[0] == "--bridge")
                    .map(|w| w[1].to_string())
                    .collect(),
                outbound: !rest.contains(&"--no-outbound"),
                // A subordinate uid range is mapped into the pod's shared user namespace BY DEFAULT,
                // so member OCI images that drop privilege or chown to a fixed uid (postgres, mysql)
                // work inside a pod the way they work in a standalone `--image` box, which has had
                // the range by default for as long as it has had images. These two flags only move
                // off that default: `--uid-range` turns a silent attempt into a reported request,
                // `--no-uid-range` asks for the single-uid map instead.
                uid_range: rest.contains(&"--uid-range"),
                no_uid_range: rest.contains(&"--no-uid-range"),
            })
        }
        // `pod __record <pod> <network> <bridge> <prefix> [internal]`, the hosts of that network on
        // stdin (`<ip> <name>` a line): kern's Docker API keeping a compose project's network record
        // as its containers are created, the record `kern compose` writes at `up`. Hidden: no person
        // types it.
        Some("__record") => {
            let (Some(pod), Some(network), Some(bridge), Some(prefix)) =
                (rest.get(2), rest.get(3), rest.get(4), rest.get(5))
            else {
                return Err(Error::Usage("pod __record <pod> <network> <bridge> <prefix> [internal]"));
            };
            let (Ok(bridge), Ok(prefix)) = (bridge.parse::<u8>(), prefix.parse::<u8>()) else {
                return Err(Error::Usage("pod __record <pod> <network> <bridge> <prefix> [internal]"));
            };
            let internal = match rest.get(6).copied() {
                None => false,
                Some("internal") if rest.len() == 7 => true,
                _ => {
                    return Err(Error::Usage(
                        "pod __record <pod> <network> <bridge> <prefix> [internal]",
                    ))
                }
            };
            Ok(Command::PodRecord {
                pod: (*pod).to_string(),
                network: (*network).to_string(),
                bridge,
                prefix,
                internal,
            })
        }
        Some("ls" | "list" | "ps") => {
            reject_unknown_flags("pod ls", &rest[1..], &["--json"])?;
            Ok(Command::PodList {
                json: rest[1..].contains(&"--json"),
            })
        }
        Some("rm" | "remove" | "down") => {
            reject_unknown_flags("pod rm", &rest[1..], &[])?;
            let names: Vec<String> = rest
                .iter()
                .skip(2)
                .filter(|a| !a.starts_with('-'))
                .map(|s| (*s).to_string())
                .collect();
            if names.is_empty() {
                return Err(Error::Usage("pod rm <name>..."));
            }
            Ok(Command::PodRemove { names })
        }
        _ => Err(Error::Usage(
            "pod create <name> [--no-outbound] [--no-uid-range] [--bridge <cidr>] | pod ls | pod rm <name>",
        )),
    }
}

/// `kern network create|ls|rm`: the object behind an `external: true` compose network.
///
/// THE SHAPE IS `kern pod`'s, DELIBERATELY. The two are the same kind of thing to an operator - a
/// named object a stack joins - and giving them different verb spellings would be a second grammar
/// to learn for no reason. `net` is accepted as well because `docker network` has no short form and
/// people type one anyway.
fn parse_network(rest: &[&str]) -> Result<Command, Error> {
    match rest.get(1).copied() {
        Some("create" | "new") => {
            reject_unknown_flags("network create", &rest[1..], &[])?;
            let name = rest
                .iter()
                .skip(2)
                .find(|a| !a.starts_with('-'))
                .ok_or(Error::Usage("network create <name>"))?;
            Ok(Command::NetworkCreate {
                name: (*name).to_string(),
            })
        }
        Some("ls" | "list") => {
            // `--format json` IS THE SPELLING DOCKER USES for the same request `--json` makes here,
            // and a script ported across carries it. Mapped onto the one renderer rather than
            // growing a second output path; any OTHER template is refused by name, because kern has
            // no per-network fields to render and a silently ignored template would print the human
            // table to a caller that asked for something else.
            reject_unknown_flags("network ls", &rest[1..], &["--json", "--format"])?;
            let fmt = flag_value(&rest[1..], "--format");
            if let Some(f) = fmt.as_deref() {
                if !f.eq_ignore_ascii_case("json") {
                    return Err(Error::Cli(format!(
                        "network ls --format '{f}': only `json` is supported here (kern's networks carry a name and its members, and no template fields beyond them)"
                    )));
                }
            }
            Ok(Command::NetworkList {
                json: rest[1..].contains(&"--json") || fmt.is_some(),
            })
        }
        // `network inspect <name>`: the verb a script ported from Docker reaches for to learn a
        // network's subnet. Only the keys kern holds a true value for are rendered; see
        // `network::print_inspect` for what is deliberately absent and why.
        Some("inspect") => {
            reject_unknown_flags("network inspect", &rest[1..], &["--json", "--format", "-f"])?;
            // FLAG-FIRST IS AN ORDER DOCKER ACCEPTS, and the bare `find` read the template as the
            // network: `network inspect -f '{{.Name}}' proxy` inspected a network called
            // `{{.Name}}` and failed with "no network", which names the wrong thing entirely.
            let name = positional_after_flags(&rest[1..], &["--format", "-f"])
                .ok_or(Error::Usage("network inspect <name> [--json] [-f T]"))?;
            Ok(Command::NetworkInspect {
                name,
                json: rest[1..].contains(&"--json"),
                format: flag_value(&rest[1..], "--format").or_else(|| flag_value(&rest[1..], "-f")),
            })
        }
        // `network connect [--alias A] <network> <box>` / `network disconnect <network> <box>`: a
        // running box onto, or off, another network of its pod (see `network::connect`).
        Some(v @ ("connect" | "disconnect")) => {
            let mut aliases: Vec<String> = Vec::new();
            let mut words: Vec<String> = Vec::new();
            let mut it = rest.iter().skip(2);
            while let Some(a) = it.next() {
                match *a {
                    "--alias" if v == "connect" => match it.next() {
                        Some(x) => aliases.push((*x).to_string()),
                        None => {
                            return Err(Error::Usage("network connect [--alias A] <network> <box>"))
                        }
                    },
                    f if f.starts_with("--alias=") && v == "connect" => {
                        aliases.push(f.trim_start_matches("--alias=").to_string())
                    }
                    f if f.starts_with('-') => {
                        return Err(Error::Cli(format!(
                            "network {v}: unknown flag {f:?} (connect takes --alias)"
                        )))
                    }
                    w => words.push(w.to_string()),
                }
            }
            let [network, name] = <[String; 2]>::try_from(words)
                .map_err(|_| Error::Usage("network connect|disconnect <network> <box>"))?;
            Ok(if v == "connect" {
                Command::NetworkConnect {
                    network,
                    name,
                    aliases,
                }
            } else {
                Command::NetworkDisconnect { network, name }
            })
        }
        Some("rm" | "remove") => {
            reject_unknown_flags("network rm", &rest[1..], &[])?;
            let names: Vec<String> = rest
                .iter()
                .skip(2)
                .filter(|a| !a.starts_with('-'))
                .map(|s| (*s).to_string())
                .collect();
            if names.is_empty() {
                return Err(Error::Usage("network rm <name>..."));
            }
            Ok(Command::NetworkRemove { names })
        }
        _ => Err(Error::Usage(
            "network create <name> | network ls [--json] | network inspect <name> [--json] [-f T] \
             | network rm <name> | network connect|disconnect <network> <box>",
        )),
    }
}

/// What to say about a flag `kern compose` does not accept.
///
/// IT USED TO SAY NOTHING. Every unknown flag returned the same usage dump, which does not contain
/// the flag that was rejected: `kern compose x.yml down -v` printed the full verb list and left the
/// reader to diff it by eye. MEASURED across the Docker habits a switcher arrives with -
/// `--remove-orphans`, `--wait`, `--exit-code-from`, `--format`, `--services`, `-q` - all six
/// produced that same dump.
///
/// Each clause below states only what has been measured about kern, and says nothing about flags
/// whose kern-side answer has not been. A flag with no entry gets the accurate general sentence
/// rather than an invented equivalence.
fn unknown_compose_flag(flag: &str) -> String {
    // The `docker compose` flags kern DOES NOT take, each with what it does instead.
    //
    // THIS TABLE IS PRUNED WHENEVER A FLAG IS IMPLEMENTED, and the pruning is the point. It used to
    // carry an entry for every flag a switcher might type, including ones kern had since grown:
    // `--no-deps` was still described as something kern "cannot be asked" to do, `--wait` as a flag
    // with no equivalent, `--build` as a separate verb. Those sentences were unreachable - the
    // parser accepts all three above, so this function is never called for them - which is exactly
    // what makes a stale entry dangerous: it cannot fail a test, and it is read only by a person
    // who has just hit the error, at the moment they are most likely to believe it.
    let known: &[(&str, &str)] = &[
        (
            "--project-directory",
            "kern resolves a service's relative paths against the FILE's directory, as docker \
             does by default; `-p/--project-name` sets the name the pod and the volumes are \
             scoped by, and `--project-root <dir>` lets the file's paths reach a wider directory \
             that contains it",
        ),
        (
            "--attach-dependencies",
            "an attached `kern compose <file> up` streams every service it started, dependencies \
             included; there is nothing narrower to opt out of",
        ),
    ];
    let extra = known
        .iter()
        .find(|(f, _)| *f == flag)
        .map(|(_, what)| format!(" {what}."))
        .unwrap_or_default();
    format!(
        "unknown flag '{flag}'.{extra} `kern compose` takes: -p/--project-name, \
         --env-file, --profile, --no-pod, --pod, --bridge, --allow-privileged, \
         --allow-device-grants, -d/--detach, -v/--volumes (on `down`), --tail N, -f/--follow, \
         -a/--all, --build, --no-deps, --force-recreate, --no-recreate, -V/--renew-anon-volumes, \
         --wait, --wait-timeout, --exit-code-from, --abort-on-container-exit, --remove-orphans, \
         --pull, -t/--timeout, --rmi, --format, --services, -q/--quiet, -T, --rm, --no-color, \
         -v/--volume (on `run`), --no-log-prefix, --since, --until, --scale, --index, \
         --no-build, --project-root, --build-arg, and on `config` --images, --networks, \
         --profiles, --environment, --variables, --no-interpolate, --hash, -o/--output"
    )
}

/// What to say about a `docker compose` verb kern does not implement.
///
/// EACH ONE IS A DECISION, not a gap waiting to be filled, and the sentence says which decision:
/// a stack is created by `up`. Answering either with the generic verb list
/// leaves the reader to work out which of sixteen words they should have typed, for a question whose
/// answer is that the concept is absent.
fn refused_compose_verb(verb: &str) -> Option<String> {
    let why = match verb {
        "create" => {
            "a stack is created by `up`. `kern create` makes one box that is not started; for a \
             stack, `kern compose <file> pull` fetches the images and `kern compose <file> build` \
             builds what the file builds"
        }
        "ls" => {
            "`kern ps` lists the running containers of every stack, under the stack's name, and \
             `kern compose ps` those of the file in this directory"
        }
        "alpha" | "beta" => {
            "that is Docker's staging area for unreleased subcommands, and kern implements the \
             released surface"
        }
        _ => return None,
    };
    Some(format!("`compose {verb}` is not implemented: {why}."))
}

/// "Now" in unix nanoseconds, for a `--since`/`--until` measured back from it.
///
/// Read ONCE per invocation and passed down, so `--since 10m --until 5m` describes one interval
/// rather than two windows read from two instants five minutes apart.
fn log_clock_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// One `--since`/`--until` value, for either verb that takes them, with the refusal that names what
/// IS accepted.
///
/// ONE FUNCTION FOR TWO CALL SITES, because it is one grammar: `kern logs` and
/// `kern compose <file> logs` both take these flags, and the sentence describing the three forms was
/// written out at each of them. Two copies of a grammar's description drift, and the copy that
/// drifts is the one a reader is holding at the moment their value was refused.
///
/// A value that does not parse is REFUSED rather than approximated: a misread time shows the wrong
/// window, and wrong output that looks like output is the worst of the three outcomes.
fn parse_log_window(flag: &str, v: &str, now: u64) -> Result<u64, Error> {
    crate::commands::boxlog::parse_log_time(v, now).ok_or_else(|| {
        Error::Cli(format!(
            "logs {flag} '{v}': expected a duration back from now (10m, 90s, 1h30m, 2d), unix seconds (1789730443), or RFC3339 UTC (2026-09-18T12:00:00Z)"
        ))
    })
}

/// The file names a stack is discovered under, in the order they are tried: Docker's canonical four
/// (so an existing project just works), then kern's own.
///
/// ONE ARRAY, because the refusal has to name exactly what was looked for. The sentence used to be
/// written out by hand at the one call site and had already drifted: it listed four of these five,
/// omitting `docker-compose.yaml`, so a directory holding that exact file was told kern had looked
/// for it under a name it does not use. A list that is not the list is worse than no list.
const COMPOSE_FILE_NAMES: [&str; 5] = [
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "kern.toml",
];

/// Discover a compose file for `kern up`/`down` and for a `kern compose` invocation that named a verb
/// but no file: the first of [`COMPOSE_FILE_NAMES`] in the working directory, else the first of
/// Docker's four names in the nearest parent directory holding one, as Docker looks. MEASURED on
/// Docker Compose 2.40.3: from three levels below a `compose.yml` it ran that file under the project
/// named after its directory, and a nearer `docker-compose.yml` one level up won over it.
///
/// ⛔ A PARENT'S FILE MUST BE THE INVOKING USER'S, and so must the link when the name is a symlink.
/// This is where kern does less than Docker, on purpose: `kern up` typed in `/tmp/work`, where the
/// user forgot to create the file, would otherwise run whatever `compose.yml` another user left in
/// `/tmp`, with the invoking user's rights. A file in the working directory is the one the user is
/// looking at and is taken as it is, as before. A foreign file in a parent ends the search with a
/// note naming it and its owner, so the refusal that follows is not a mystery.
fn discover_compose_file() -> Option<String> {
    if let Some(name) = COMPOSE_FILE_NAMES
        .iter()
        .find(|name| std::path::Path::new(name).is_file())
    {
        return Some((*name).to_string());
    }
    use std::os::unix::fs::MetadataExt;
    let cwd = std::env::current_dir().ok()?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    for dir in cwd.ancestors().skip(1) {
        // DOCKER'S FOUR NAMES ONLY: Docker's search is what is being matched, and `kern.toml` is
        // kern's own name, which a parent (a home directory) may hold for another reason.
        for name in COMPOSE_FILE_NAMES.iter().filter(|n| !n.ends_with(".toml")) {
            let path = dir.join(name);
            let Ok(link) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !path.is_file() {
                continue;
            }
            let target_uid = std::fs::metadata(&path).map(|m| m.uid()).ok();
            // The link's owner first: a foreign symlink to the user's own file is still foreign.
            let foreign = [Some(link.uid()), target_uid]
                .into_iter()
                .find(|uid| *uid != Some(me));
            if let Some(owner) = foreign {
                let owner = owner.map_or_else(
                    || "an owner kern could not read".to_string(),
                    |uid| format!("uid {uid}"),
                );
                eprintln!(
                    "kern: note: not using {}: it belongs to {owner}, not to you (uid {me}); a \
                     compose file found in a parent directory must be yours. Name it with \
                     `kern compose <file> <verb>` to run it anyway",
                    path.display(),
                );
                return None;
            }
            return path.to_str().map(str::to_string);
        }
    }
    None
}

/// The working directory's `.env` as Docker reads it BEFORE it knows which file it runs, for its own
/// variables: `COMPOSE_FILE` and `COMPOSE_PATH_SEPARATOR`. `--env-file` replaces it, as it replaces
/// the project's. MEASURED on Docker Compose 2.40.3: `.env` holding `COMPOSE_FILE=a.yml:b.yml` ran
/// both files merged, `--env-file other.env` holding `COMPOSE_FILE=c.yml` ran `c.yml`, a quoted
/// value had its quotes removed and `${X}` was interpolated from an earlier line. Absent or
/// unreadable: an empty table, so discovery runs as it did.
fn working_dir_dotenv(env_file: Option<&str>) -> crate::compose::DotEnv {
    std::fs::read_to_string(env_file.unwrap_or(".env"))
        .map(|t| crate::compose::parse_dotenv(&t))
        .unwrap_or_default()
}

/// The files an invocation that named none means, and where they came from: `COMPOSE_FILE` when it
/// is set, from the environment or else from the working directory's `.env` (see
/// [`working_dir_dotenv`]), split on `COMPOSE_PATH_SEPARATOR` from the same two places (`:` when
/// neither sets it) and merged in order like repeated `-f`; else the one [`discover_compose_file`]
/// finds. MEASURED against Docker: `COMPOSE_FILE=base.yml:override.yml docker compose --profile
/// frontend up -d` started the merged service, the shell's value won over the `.env`'s, and `-f`
/// won over both; kern ignored the `.env`'s value.
///
/// An EMPTY value counts as unset, in either place, and discovery runs: Docker answered an empty
/// `COMPOSE_FILE=` in the `.env` with `read <dir>: is a directory`, which names no file to fix.
fn compose_files_for_no_file(
    env_file: Option<&str>,
) -> Option<(Vec<String>, commands::ComposeFilesFrom)> {
    let dotenv = working_dir_dotenv(env_file);
    // The shell first, then the `.env`; `set` says what counts as a value for that variable.
    let var = |key: &str, set: fn(&str) -> bool| -> Option<String> {
        crate::global_env_str(key)
            .ok()
            .filter(|v| set(v))
            .or_else(|| dotenv.get(key).filter(|v| set(v)).map(str::to_string))
    };
    let from_var = var("COMPOSE_FILE", |v| !v.trim().is_empty()).and_then(|v| {
        // A separator is any non-empty string, a space included, so it is not trimmed.
        let sep =
            var("COMPOSE_PATH_SEPARATOR", |v| !v.is_empty()).unwrap_or_else(|| ":".to_string());
        let files: Vec<String> = v
            .split(sep.as_str())
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .map(str::to_string)
            .collect();
        (!files.is_empty()).then_some((files, commands::ComposeFilesFrom::ComposeFileVar))
    });
    from_var.or_else(|| {
        discover_compose_file().map(|f| (vec![f], commands::ComposeFilesFrom::Discovered))
    })
}

/// A name for a box `create` was given none for, as Docker names an unnamed container: `box-` and
/// eight hex digits from the kernel's random source, so two creates cannot pick one name.
fn generated_box_name() -> String {
    let mut b = [0u8; 4];
    // SAFETY: `getrandom` writes at most `b.len()` bytes into the buffer it is given.
    let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
    if n != 4 {
        // No random source: the pid and the time, which are unique enough for one host.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        return format!("box-{:04x}{:04x}", std::process::id() & 0xffff, t & 0xffff);
    }
    format!("box-{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
}

/// The refusal when discovery found nothing, naming every name it tried and both ways to say it
/// explicitly.
fn no_compose_file_here() -> Error {
    // ON A MAC, A DIRECTORY THE VM DOES NOT SHARE. The macOS shim starts kern in the VM's home when the
    // Mac's current directory is outside what the VM shares, and passes the Mac's one as
    // `KERN_HOST_CWD`: "no compose file in this directory" was false there, the file was in a directory
    // kern could not see. MEASURED on a Mac mini, `kern compose up` from /tmp with compose.yml in it.
    if let Some(cwd) = crate::global_env("KERN_HOST_CWD") {
        let shared = crate::global_env("KERN_HOST_SHARED")
            .map(|s| s.to_string_lossy().replace(':', ", "))
            .unwrap_or_default();
        return Error::Compose(format!(
            "this directory on the Mac ({}) is outside what kern's VM shares with it ({shared}), so \
             kern cannot read a compose file here: `cd` to a folder under your home and run it there",
            cwd.to_string_lossy()
        ));
    }
    Error::Compose(format!(
        "no compose file in this directory (looked for {}) - name one with \
         `kern compose <file> <verb>` or `-f <file>`",
        COMPOSE_FILE_NAMES.join(", ")
    ))
}

/// `kern build -t <name[:tag]> [-f <Dockerfile>] [--build-arg K=V]... [-q] [<context>]`.
fn parse_build(rest: &[&str]) -> Result<Command, Error> {
    let split = split_equals_flags(rest, BUILD_VALUE_FLAGS, BUILD_NO_VALUE_FLAGS)?;
    let rest: &[&str] = &split;
    // `build <sub> …` - build-history management subcommands. A bare `build … -t <name>` (an actual
    // build) never starts with one of these verbs, so the dispatch is unambiguous.
    //
    // `--json` may sit anywhere after the verb OF A SUBCOMMAND THAT EMITS JSON, which is `inspect`.
    // This line used to say "anywhere after the verb" without that qualification, and `prune` now
    // refuses the flag, so the sentence promised something the code no longer does. Prose and code
    // disagreeing about a predicate is the shape of today's other defect, where the comment above
    // the line-folding rule already said `- ` with the space and the code tested for a bare `-`.
    let json = rest.contains(&"--json");
    let first_id = || -> Result<String, Error> {
        rest.iter()
            .skip(2)
            .find(|a| !a.starts_with('-'))
            .map(|s| (*s).to_string())
            .ok_or(Error::Usage("build <logs|inspect|rm> <id>"))
    };
    match rest.get(1).copied() {
        Some("logs") => return Ok(Command::BuildLogs { id: first_id()? }),
        Some("inspect") => {
            return Ok(Command::BuildInspect {
                id: first_id()?,
                json,
            })
        }
        Some("rm" | "remove" | "delete") => {
            let ids: Vec<String> = rest
                .iter()
                .skip(2)
                .filter(|a| !a.starts_with('-'))
                .map(|s| (*s).to_string())
                .collect();
            if ids.is_empty() {
                return Err(Error::Usage("build rm <id>..."));
            }
            return Ok(Command::BuildRm { ids });
        }
        Some("prune") => {
            // `--keep N` (default 20): how many newest records to retain.
            let mut keep = 20usize;
            let mut it = rest.iter().skip(2);
            while let Some(a) = it.next() {
                if *a == "--keep" {
                    keep = it
                        .next()
                        .and_then(|n| n.parse().ok())
                        .ok_or(Error::Usage("build prune --keep <N>"))?;
                } else if *a == "--json" {
                    // `--json` is READ AT THE TOP OF THIS FUNCTION for every `build` subcommand, but
                    // `Command::BuildPrune` has no field for it and prune has never emitted JSON, so
                    // it was accepted and did nothing. Refusing it is the same rule as the branch
                    // below, but the reason is different and the message has to say which: telling
                    // someone who typed `--json` that "the count needs --keep" is a WRONG
                    // explanation, and a wrong explanation costs more than a vague one because it
                    // sends them to look at the wrong argument.
                    return Err(Error::Usage(
                        "build prune has no JSON output (drop --json; `build inspect` has it)",
                    ));
                } else {
                    // Anything else was SILENTLY IGNORED, and that is worse than refusing it: the
                    // obvious guess is a positional count, so `kern build prune 0` read as "keep
                    // nothing", ran with the default 20, and reported "kept the 20 newest" - a line
                    // nobody re-reads after asking for zero. Measured live: the caller believed the
                    // cache was empty and debugged the next failure against that belief.
                    return Err(Error::Usage(
                        "build prune [--keep <N>] (the count needs --keep)",
                    ));
                }
            }
            return Ok(Command::BuildPrune { keep });
        }
        _ => {}
    }
    // EVERY `-t`, in the order written. The first names the build, the rest are applied to it.
    let mut tags: Vec<String> = Vec::new();
    // `--check`: parse and report, build nothing. See [`commands::build_check`].
    let mut check = false;
    let mut file: Option<String> = None;
    let mut context: Option<String> = None;
    let mut build_args: Vec<String> = Vec::new();
    let mut target: Option<String> = None;
    let mut quiet = false;
    let mut secrets: Vec<String> = Vec::new();
    let mut ssh: Vec<String> = Vec::new();
    let mut build_contexts: Vec<String> = Vec::new();
    let mut no_cache = false;
    let mut platforms: Vec<String> = Vec::new();
    let mut i = 1; // rest[0] == "build"
    while i < rest.len() {
        // `--flag=value` IS THE SAME FLAG HERE TOO, and a build is where scripts use it most:
        // `docker build --platform=linux/amd64 --build-arg=K=V`. The split takes the FIRST `=` only,
        // so `--build-arg=K=V` keeps `K=V` whole.
        let (key, inline) = match rest[i].split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (rest[i], None),
        };
        // The value of the flag just matched, from the token itself or from the next argument.
        let mut value = |usage: &'static str| -> Result<String, Error> {
            match inline {
                Some(v) => Ok(v.to_string()),
                None => {
                    i += 1;
                    rest.get(i)
                        .map(|v| (*v).to_string())
                        .ok_or(Error::Usage(usage))
                }
            }
        };
        match key {
            // REPEATABLE, as docker's is. Each name is validated as it arrives, so an invalid
            // fourth `-t` is refused before any work starts rather than after the build has run.
            "-t" | "--tag" => {
                let t = value("-t <name[:tag]>")?;
                check_reference(&t, "build -t")?;
                tags.push(t);
            }
            "-f" | "--file" => {
                file = Some(value("-f <Dockerfile>")?);
            }
            "--build-arg" => {
                build_args.push(value("--build-arg K=V")?);
            }
            // `--platform <os/arch>[,<os/arch>...]`, repeatable, buildx's grammar. This machine's own
            // platform is a native build; another one runs its RUN steps through the kernel's binfmt
            // handler (qemu-user), and several build one image per platform under one name, which
            // `kern push` publishes as a manifest list. MEASURED first: an arm64 alpine rootfs ran in a
            // kern box on this amd64 host (`uname -m` = aarch64, `apk add` from the network). Sentry's
            // `install.sh` builds every image with `--platform=linux/amd64`, the host here.
            "--platform" => {
                let want = value("--platform <os/arch>[,<os/arch>] (e.g. linux/amd64,linux/arm64)")?;
                for one in want.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                    kern_oci::Platform::parse(one)
                        .map_err(|e| Error::Build(format!("--platform {want}: {e}")))?;
                    platforms.push(one.to_string());
                }
            }
            // `--target <stage>`: stop at that stage of a multi-stage Dockerfile. Compose spells the
            // same thing `build.target:`, and the builder refuses a name the file does not define
            // rather than falling back to the last stage, which would build the wrong image quietly.
            "--target" => {
                let t = value("--target <stage> (a name from a `FROM … AS <name>`)")?;
                if t.trim().is_empty() {
                    return Err(Error::Usage(
                        "--target <stage> (a name from a `FROM … AS <name>`)",
                    ));
                }
                target = Some(t);
            }
            "-q" | "--quiet" => quiet = true,
            "--check" => check = true,
            // `RUN --mount=type=secret|ssh` and `--no-cache`, docker's grammar (see `buildmounts`).
            "--secret" => secrets.push(value("--secret id=<id>[,src=<file>|,env=<VAR>]")?),
            "--ssh" => ssh.push(value("--ssh default|<id>[=<socket>|<key>]")?),
            "--no-cache" => no_cache = true,
            // `--build-context name=<dir>|docker-image://<ref>`: buildx's named contexts, read by
            // `COPY --from=name`, `RUN --mount=from=name` and `FROM name` (see `buildmounts`).
            "--build-context" => build_contexts
                .push(value("--build-context <name>=<dir>|docker-image://<ref>")?),
            // NAMED, because "unknown build flag" sent a reader to re-read their whole command line
            // to find which word kern meant.
            s if s.starts_with('-') && s != "-" => {
                return Err(Error::Build(format!(
                    "unknown build flag '{s}' - `kern build` takes -t/--tag, -f/--file, --build-arg, --build-context, --target, --platform, --secret, --ssh, --no-cache, -q/--quiet, --check"
                )))
            }
            s if context.is_none() => context = Some(s.to_string()),
            _ => return Err(Error::Usage("build takes a single context directory")),
        }
        i += 1;
    }
    // One pass, no clone: the first name is the build's, the remainder are its aliases.
    let mut named = tags.into_iter();
    let tag = named.next();
    let extra_tags: Vec<String> = named.collect();
    // `--check` NEEDS NO `-t`: requiring a name for an image that is not going to exist would make
    // the dry run harder to type than the build it is standing in for.
    Ok(Command::Build {
        check,
        tag,
        extra_tags,
        file,
        context: context.unwrap_or_else(|| ".".to_string()),
        build_args,
        quiet,
        target,
        secrets,
        ssh,
        no_cache,
        platforms,
        build_contexts,
    })
}

/// A build whose Dockerfile or context comes from stdin, as `docker build` takes them:
/// - `kern build -t x -`: stdin is the Dockerfile, with an empty context; or a tar (plain or gzip,
///   told by its first bytes) that IS the context, its Dockerfile inside;
/// - `kern build -t x -f - <dir>`: stdin is the Dockerfile, the context is `<dir>`.
///
/// Both at once is refused, as Docker refuses it. MEASURED before: `kern build -t x -` answered
/// "unknown build flag '-'", the form scripts and the docs of most projects use for a one-off image.
///
/// Stdin is copied to a private directory under kern's CACHE, on disk and not in the runtime
/// directory, which is RAM: a context can be large. Streamed, never held in memory whole. The
/// directory goes when this is dropped, whatever the build did.
struct StdinBuild {
    dir: std::path::PathBuf,
    context: String,
    file: Option<String>,
}

impl StdinBuild {
    fn from(context: &str, file: Option<&str>) -> Result<Option<StdinBuild>, Error> {
        let (ctx_stdin, file_stdin) = (context == "-", file == Some("-"));
        if !ctx_stdin && !file_stdin {
            return Ok(None);
        }
        if ctx_stdin && file_stdin {
            return Err(Error::Build(
                "the context and the Dockerfile cannot both come from stdin (`-` and `-f -`)"
                    .into(),
            ));
        }
        let root = crate::kern_xdg_root("XDG_CACHE_HOME", ".cache")
            .ok_or_else(|| Error::Build("no cache directory for a build from stdin".into()))?
            .join("build-stdin");
        std::fs::create_dir_all(&root)
            .map_err(|e| Error::Build(format!("build from stdin: {}: {e}", root.display())))?;
        let dir = root.join(format!("{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| Error::Build(format!("build from stdin: {}: {e}", dir.display())))?;
        }
        let mut guard = StdinBuild {
            dir: dir.clone(),
            context: String::new(),
            file: None,
        };
        let input = dir.join("stdin");
        {
            let mut out = std::fs::File::create(&input)
                .map_err(|e| Error::Build(format!("build from stdin: {e}")))?;
            std::io::copy(&mut std::io::stdin().lock(), &mut out)
                .map_err(|e| Error::Build(format!("build from stdin: reading stdin: {e}")))?;
        }
        if file_stdin {
            let df = dir.join("Dockerfile");
            std::fs::rename(&input, &df)
                .map_err(|e| Error::Build(format!("build from stdin: {e}")))?;
            guard.context = context.to_string();
            guard.file = Some(df.to_string_lossy().into_owned());
            return Ok(Some(guard));
        }
        let ctx = dir.join("context");
        std::fs::create_dir(&ctx).map_err(|e| Error::Build(format!("build from stdin: {e}")))?;
        let head = {
            use std::io::Read as _;
            let mut h = [0u8; 512];
            let n = std::fs::File::open(&input)
                .and_then(|mut f| f.read(&mut h))
                .unwrap_or(0);
            h[..n].to_vec()
        };
        let gzip = head.starts_with(&[0x1f, 0x8b]);
        let tar = head.len() >= 262 && &head[257..262] == b"ustar";
        if gzip || tar {
            // A context archive: unpacked by the system `tar`, which kern already needs for images,
            // without the archive's owners (`--no-same-owner`) and refusing members that climb out.
            let st = std::process::Command::new("tar")
                .arg(if gzip { "-xzf" } else { "-xf" })
                .arg(&input)
                .args(["--no-same-owner", "--no-same-permissions", "-C"])
                .arg(&ctx)
                .stdin(std::process::Stdio::null())
                .status()
                .map_err(|e| Error::Build(format!("build from stdin: tar: {e}")))?;
            if !st.success() {
                return Err(Error::Build(
                    "build from stdin: the archive on stdin could not be unpacked as a context"
                        .into(),
                ));
            }
            let _ = std::fs::remove_file(&input);
        } else {
            std::fs::rename(&input, ctx.join("Dockerfile"))
                .map_err(|e| Error::Build(format!("build from stdin: {e}")))?;
        }
        guard.context = ctx.to_string_lossy().into_owned();
        Ok(Some(guard))
    }
}

impl Drop for StdinBuild {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Parse and run.
pub fn run(args: &[String]) -> Result<(), Error> {
    let (_opts, cmd) = parse(args)?;
    match cmd {
        Command::Version => commands::version(),
        Command::VersionJson => {
            println!(
                "{{\"version\":{},\"json_schema\":{}}}",
                kern_common::json_str(kern_common::VERSION),
                crate::tui::JSON_SCHEMA
            );
            Ok(())
        }
        Command::Banner => commands::banner(),
        Command::Help => commands::help(),
        Command::HelpFor(verb) => commands::help_for(&verb),
        Command::BoxPlan {
            name,
            profiles,
            config,
            gpus,
            device,
        } => commands::box_plan(
            &name,
            &profiles,
            config.as_deref(),
            gpus.as_deref(),
            device.as_deref(),
        ),
        Command::BoxRun {
            name,
            name_given,
            rootfs,
            image,
            pull,
            platform,
            copy_in,
            seccomp_deny_kill,
            seccomp_deny_extra,
            nested_userns,
            command,
            entrypoint,
            detached,
            read_only,
            volumes,
            volumes_from,
            mounts,
            env,
            egress_allow,
            egress_deny,
            egress_secret,
            landlock_rw,
            net_ips,
            pod_bridges,
            apparmor,
            workdir,
            share_net,
            pod,
            net_container,
            ipc,
            uid_range,
            no_uid_range,
            bind_rootfs,
            privileged,
            require_limits,
            oom_group,
            net_none,
            network_aliases,
            allow_uncapped,
            security_profile,
            overlay_lower,
            overlay_upper,
            layer_of,
            keep,
            memory,
            memory_swap_max,
            cpus,
            cpuset,
            tty,
            interactive,
            ports,
            add_hosts,
            dns,
            dns_search,
            dns_options,
            log_max_size,
            log_max_file,
            log_none,
            log_journald,
            log_driver_given,
            log_streams,
            memory_reservation,
            cpu_weight,
            secrets,
            secret_envs,
            secret_mode,
            ssh_port,
            ssh_key,
            hostname,
            tun,
            gpus,
            device,
            runtime_nvidia,
            build_ssh_agents,
            no_new_privs,
            init,
            idle,
            pids_limit,
            tmpfs,
            shm_size,
            ulimits,
            sysctls,
            labels,
            restart_max,
            def_hash,
            stop_signal,
            stop_grace,
            run_as,
            group_add,
            cap_add,
            cap_drop,
            restart,
            health_cmd,
            health_cmd_argv,
            health_interval_ms,
            health_retries,
            health_start_period,
            health_start_interval_ms,
            health_timeout,
            health_action,
            env_file,
            env_file_compose,
            timeout,
            nice,
            io_weight,
            config,
            show_config,
            quiet,
            verbose,
            profiles,
            rm,
        } => {
            // `-q` is also Docker's `run -q`: no pull progress for an image not yet cached.
            crate::progress::quiet_flag(quiet);
            // `--network <project>_<network>` onto a running stack: see `stack_network_join`.
            let (pod, pod_bridges, add_hosts, stack_outbound) =
                commands::stack_network_join(pod, pod_bridges, add_hosts, &name)?;
            // ITS RESOLVERS WITH ITS NAT, as `compose up` hands them to each service it gives one:
            // the host's, reachable through the NAT. A `--dns` the caller gave is theirs and is
            // not appended to.
            // DOCKER'S DEFAULT NETWORK: a box that named none gets a NAT of its own and the host's
            // resolvers. MEASURED before (owner's decision, 22/11): `kern run alpine wget
            // example.com` had no interface but `lo` and no `/etc/resolv.conf`; Docker's printed the
            // page. `--net none` is the isolated box it used to be by default.
            let own_outbound = !share_net
                && !net_none
                && pod.is_none()
                && net_container.is_none()
                && egress_allow.is_empty()
                && egress_secret.is_empty()
                // A LAUNCHER THAT HOLDS THE BOX'S GATE WIRES ITS NETWORK ITSELF (`compose up`), the
                // rule `HeldNat::arm` already keeps. Decided here too, because the `-d` launcher reads
                // `own_outbound` as "this box gates itself" and waits past the prepared report the
                // compose launcher waits for: MEASURED, a `--no-pod` stack's boxes hung at start for
                // ten minutes, each side waiting on the other.
                && crate::global_env("KERN_GATE_FD").is_none();
            if !network_aliases.is_empty() && pod.is_none() {
                return Err(Error::Cli(
                    "--network-alias: an alias names the box on a network it shares, so it needs \
                     one (`--network <pod or stack>`), as Docker's needs a user-defined network"
                        .into(),
                ));
            }
            let dns: Vec<String> = if (stack_outbound || own_outbound) && dns.is_empty() {
                crate::pod::host_nameservers()
            } else {
                dns
            };
            // The host's search domains too, as Docker copies them, unless the caller named some.
            let dns_search: Vec<String> =
                if (stack_outbound || own_outbound) && dns_search.is_empty() {
                    crate::pod::host_search_domains()
                } else {
                    dns_search
                };
            // `--platform` of another machine: the kernel must run its binaries, asked BEFORE
            // anything is pulled, and the image is that platform's own cache entry for the whole
            // run, the way `kern build --platform` resolves it.
            if let Some(p) = &platform {
                commands::build::check_run_emulation(p)?;
            }
            commands::with_image_platform(platform, || {
                commands::box_run(commands::BoxRunArgs {
                    rm,
                    name: &name,
                    name_given,
                    rootfs: rootfs.as_deref(),
                    image: image.as_deref(),
                    pull,
                    command: &command,
                    entrypoint: entrypoint.as_deref(),
                    detached,
                    read_only,
                    volumes: &volumes,
                    volumes_from: &volumes_from,
                    mounts: &mounts,
                    env: &env,
                    egress_allow: &egress_allow,
                    egress_deny: &egress_deny,
                    egress_secrets: &egress_secret,
                    landlock_rw: &landlock_rw,
                    net_ips: &net_ips,
                    pod_bridges: pod_bridges.clone(),
                    apparmor: apparmor.as_deref(),
                    workdir: workdir.as_deref(),
                    share_net,
                    pod: pod.as_deref(),
                    net_container: net_container.as_deref(),
                    ipc: ipc.as_deref(),
                    uid_range,
                    no_uid_range,
                    bind_rootfs,
                    privileged,
                    require_limits,
                    oom_group,
                    allow_uncapped,
                    security_profile,
                    overlay_lower: &overlay_lower,
                    overlay_upper: overlay_upper.as_deref(),
                    layer_of: layer_of.as_deref(),
                    keep,
                    memory,
                    memory_swap_max,
                    cpus,
                    cpuset: cpuset.as_deref(),
                    tty,
                    interactive,
                    ports: &ports,
                    secrets: &secrets,
                    copy_in: &copy_in,
                    seccomp_deny_kill,
                    seccomp_deny_extra: &seccomp_deny_extra,
                    nested_userns,
                    network_aliases: &network_aliases,
                    secret_envs: &secret_envs,
                    secret_mode,
                    ssh_port,
                    ssh_key: ssh_key.as_deref(),
                    hostname: hostname.as_deref(),
                    tun,
                    gpus: gpus.as_deref(),
                    device: device.as_deref(),
                    runtime_nvidia,
                    build_ssh_agents: &build_ssh_agents,
                    no_new_privs,
                    init,
                    idle,
                    pids_limit,
                    tmpfs: &tmpfs,
                    shm_size,
                    ulimits: &ulimits,
                    sysctls: &sysctls,
                    labels: &labels,
                    restart_max,
                    def_hash: def_hash.as_deref().unwrap_or(""),
                    stop_signal,
                    stop_grace,
                    run_as: run_as.as_deref(),
                    group_add: &group_add,
                    cap_add: &cap_add,
                    cap_drop: &cap_drop,
                    restart,
                    health_cmd: health_cmd.as_deref(),
                    health_cmd_argv: &health_cmd_argv,
                    health_interval_ms,
                    health_retries,
                    health_start_period,
                    health_start_interval_ms,
                    health_timeout,
                    health_action: health_action.as_deref(),
                    env_file: &env_file,
                    env_file_compose: &env_file_compose,
                    timeout,
                    nice,
                    io_weight,
                    config: config.as_deref(),
                    show_config,
                    quiet,
                    verbose,
                    profiles: &profiles,
                    add_hosts: &add_hosts,
                    dns: &dns,
                    stack_outbound,
                    own_outbound,
                    dns_search: &dns_search,
                    dns_options: &dns_options,
                    log_max_size,
                    log_max_file,
                    log_none,
                    log_journald,
                    log_driver_given,
                    log_streams,
                    memory_reservation,
                    cpu_weight,
                })
            })
        }
        Command::Exec {
            name,
            command,
            env,
            workdir,
            user,
            detach: true,
            isolate,
            ..
        } => commands::exec_detached(
            &name,
            &command,
            &env,
            workdir.as_deref(),
            user.as_deref(),
            isolate.as_deref(),
        ),
        Command::Exec {
            name,
            command,
            env,
            workdir,
            tty,
            user,
            detach: false,
            isolate,
        } => {
            if let Some(j) = isolate {
                commands::set_exec_isolate(j);
            }
            commands::exec(
                &name,
                &command,
                &env,
                workdir.as_deref(),
                tty,
                // THE BOX'S OWN USER BY DEFAULT, as `docker exec` uses the container's (the image's `USER`,
                // `--user`): it entered as box root, so `kern exec app id` said uid 0 for a box whose
                // workload runs as 1234 (MEASURED on 0.51.3). `-u root` is the way in as root.
                user.as_deref()
                    .map_or(commands::ExecAs::Workload, commands::ExecAs::User),
            )
        }
        Command::Build {
            check,
            tag,
            extra_tags,
            file,
            context,
            build_args,
            quiet,
            target,
            secrets,
            ssh,
            no_cache,
            platforms,
            build_contexts,
        } => {
            // `-` as the context or the `-f`: stdin, as `docker build` reads it. The guard keeps the
            // directory it was written to until the build is done, and removes it after.
            let stdin_dir = StdinBuild::from(&context, file.as_deref())?;
            let (context, file) = match &stdin_dir {
                Some(sb) => (sb.context.clone(), sb.file.clone().or(file)),
                None => (context, file),
            };
            let a = commands::BuildArgs {
                tag: tag.as_deref(),
                extra_tags: &extra_tags,
                file: file.as_deref(),
                context: &context,
                build_args: &build_args,
                quiet,
                target: target.as_deref(),
                secrets: &secrets,
                ssh: &ssh,
                no_cache,
                platforms: &platforms,
                build_contexts: &build_contexts,
            };
            // ONE ARGUMENT STRUCT FOR BOTH, so `--check` resolves the Dockerfile, the context and
            // the build args through exactly the fields a real build does: a report about a
            // different file from the one that would be built would be worse than no report.
            if check {
                commands::build_check(a)
            } else {
                commands::build(a)
            }
        }
        Command::PodRecord {
            pod,
            network,
            bridge,
            prefix,
            internal,
        } => {
            use std::io::Read as _;
            let mut text = String::new();
            std::io::stdin()
                .lock()
                .take(4 << 20)
                .read_to_string(&mut text)
                .map_err(|e| Error::Cli(format!("pod __record: reading the hosts: {e}")))?;
            let hosts = text
                .lines()
                .filter_map(|l| {
                    let (ip, name) = l.split_once(' ')?;
                    // A host name, as a hosts file holds one: letters, digits, `.`, `_`, `-`.
                    let name = name.trim();
                    (!name.is_empty()
                        && name.len() <= 253
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
                    .then_some(())?;
                    Some((ip.parse().ok()?, name.to_string()))
                })
                .collect();
            crate::pod::write_bridge_network(
                &pod,
                &crate::pod::BridgeNetwork {
                    network,
                    bridge,
                    prefix,
                    hosts,
                    internal,
                },
            )
            .map_err(|e| Error::Cli(format!("pod __record: {e}")))
        }
        Command::PodCreate {
            name,
            outbound,
            uid_range,
            no_uid_range,
            bridges,
        } => crate::pod::create_with_range(
            &name,
            outbound,
            // THE DEFAULT MAPS THE RANGE, which is the same default a standalone `--image` box has.
            // A pod that did not was the shape of a trap: the range costs nothing inside a pod, since
            // the holder maps it once for every member, and a member without it fails a `chown` to a
            // non-root uid silently until something chowns. There is no latency argument for the old
            // default and there never was one.
            //
            // `--no-uid-range` WINS over `--uid-range` when both are given. The two contradict, and a
            // contradiction resolves toward the tighter map rather than the wider one: a caller who
            // typed both gets the single uid and can see they did, where the other order would hand
            // them 65536 mapped ids off a flag they also tried to switch off.
            if no_uid_range {
                kern_isolation::UidRange::Off
            } else if uid_range {
                kern_isolation::UidRange::Requested
            } else {
                kern_isolation::UidRange::ImageDefault
            },
            &bridges.iter().map(String::as_str).collect::<Vec<_>>(),
            // NAMED: the operator typed `kern pod create`. It changes one thing, in `stop`: a pod
            // named into existence is not torn down merely because its last member stopped, the way
            // a stack's derived pod is. `kern pod rm` is the verb that removes it.
            crate::pod::PodOrigin::Named,
        ),
        Command::PodList { json } => {
            if json {
                crate::pod::list_json()
            } else {
                crate::pod::list()
            }
        }
        Command::PodRemove { names } => crate::pod::remove(&names),
        Command::NetworkCreate { name } => {
            crate::network::create(&name)?;
            println!("created network '{name}'");
            Ok(())
        }
        Command::NetworkList { json } => crate::network::print_list(json),
        Command::NetworkInspect { name, json, format } => {
            crate::network::print_inspect(&name, json, format.as_deref())
        }
        Command::NetworkRemove { names } => crate::network::remove_many(&names),
        Command::NetworkConnect {
            network,
            name,
            aliases,
        } => crate::network::connect(&network, &name, &aliases),
        Command::NetworkDisconnect { network, name } => crate::network::disconnect(&network, &name),
        Command::PodHolder => crate::pod::run_holder(),
        Command::NetpoolFill { kind } => std::process::exit(crate::netpool::fill_verb(&kind)),
        Command::VolumeSizes => crate::volume::print_sizes(),
        // Its exit status and its stdout line ARE the answer the server reads.
        Command::OsbFs { args } => std::process::exit(crate::osbfs::main(&args)),
        Command::OsbConnect { args } => std::process::exit(crate::osbfs::connect_main(&args)),
        Command::EgressSet { args } => std::process::exit(crate::egress::set_live_verb(&args)),
        // A hidden verb whose exit status IS its answer, and which has already cleaned up after itself.
        Command::PastaProbe => std::process::exit(crate::pod::pasta_probe_verb()),
        Command::LimaNotices { args } => std::process::exit(crate::limanotices::run(&args)),
        Command::VerifyRelease { args } => {
            std::process::exit(crate::selfupdate::verify_release_verb(&args))
        }
        Command::RelayHolder { dir } => crate::relayhold::run_holder(&dir),
        Command::LocalRouter => crate::localrouter::run(),
        Command::RouterPort => std::process::exit(crate::localrouter::port_verb()),
        Command::LocalCa => std::process::exit(crate::localtls::print_authority()),
        Command::Launcher => crate::launch::serve(),
        Command::WaitRemoved { name } => commands::wait_removed(&name),

        Command::Proxy { action } => match action {
            ProxyAction::Trust => crate::localtls::trust(),
            ProxyAction::Untrust => crate::localtls::untrust(),
            ProxyAction::Status => crate::localtls::status(),
        },
        Command::Compat { args } => crate::dockershim::compat(&args),
        Command::Unshare { cmd } => crate::unshare::run(&cmd),
        Command::WatchDir {
            root,
            rel,
            recursive,
        } => crate::dirwatch::run(&root, &rel, recursive),
        Command::EgressProxy {
            sock,
            allow,
            deny,
            secrets_fd,
        } => crate::egress::proxy_reexec(&sock, &allow, &deny, secrets_fd),
        Command::BuildSshProxy { listen, upstream } => {
            commands::ssh_agent_proxy(&listen, &upstream)
        }
        Command::EgressPump {
            read_fd,
            box_port,
            sock,
            ready_fd,
        } => crate::egress::pump_reexec(read_fd, box_port, &sock, ready_fd),
        Command::Search { query, json } => commands::search(&query, json),
        Command::Images {
            json,
            digests,
            filters,
            format,
        } => commands::images(json, digests, &filters, format.as_deref()),
        Command::ImageHistory {
            image,
            json,
            no_trunc,
            quiet,
            platform,
        } => commands::with_image_platform(platform, || {
            commands::image_history(&image, json, no_trunc, quiet)
        }),
        Command::Rmi { images, force } => commands::image_rm_with(&images, force),
        Command::Save { images, out } => commands::save(&images, out.as_deref()),
        Command::Load { input } => commands::load(input.as_deref()),
        Command::LoadFromDocker { images } => commands::load_from_docker(&images),
        Command::Builds {
            json,
            filter,
            status,
            limit,
        } => commands::builds_list(json, filter.as_deref(), status.as_deref(), limit),
        Command::BuildLogs { id } => commands::build_logs(&id),
        Command::BuildInspect { id, json } => commands::build_inspect(&id, json),
        Command::BuildRm { ids } => commands::build_rm(&ids),
        Command::BuildPrune { keep } => commands::build_prune(keep),
        Command::Pull {
            image,
            dest,
            platform,
            quiet,
        } => commands::pull(&image, dest.as_deref(), platform.as_deref(), quiet),
        Command::Push { local, remote } => commands::push(&local, remote.as_deref()),
        Command::Tag { src, dst, platform } => {
            commands::with_image_platform(platform, || commands::tag(&src, &dst))
        }
        Command::Commit { box_ref, image } => commands::commit(&box_ref, &image),
        Command::Stop {
            names,
            all,
            grace,
            kill,
        } => match grace {
            _ if kill && !all => {
                // `docker kill` OF A CONTAINER THAT IS NOT RUNNING FAILS, where `docker stop` of
                // one succeeds: kept boxes made `kern kill` of an exited one answer 0 and print
                // its name (MEASURED against Docker 29.1.3, which exits 1).
                let ended = crate::registry::list_exited();
                if let Some(n) = names.iter().find(|n| {
                    crate::registry::find_ref(n).is_none()
                        && (crate::keepbox::dir_of(n).is_some_and(|d| d.join("box.rec").is_file())
                            || ended.iter().any(|e| e.name == **n))
                }) {
                    return Err(Error::NotRunning(format!(
                        "cannot kill box '{n}': it is not running"
                    )));
                }
                commands::inspect::stop_with_grace(
                    &names,
                    all,
                    grace,
                    commands::DeafInit::WaitGrace,
                )
            }
            None => commands::stop(&names, all),
            Some(_) => commands::inspect::stop_with_grace(
                &names,
                all,
                grace,
                commands::DeafInit::WaitGrace,
            ),
        },
        Command::Signal { names, all, signal } => {
            commands::inspect::signal_boxes(&names, all, signal)
        }
        Command::Pause { names, all, freeze } => commands::pause(&names, all, freeze),
        Command::Attach { name } => commands::attach(&name),
        Command::Cp { src, dst, follow } => crate::boxcp::cp(&src, &dst, follow),
        Command::Ps {
            json,
            quiet,
            all,
            filters,
            format,
            view,
        } => commands::ps(
            if json {
                commands::JsonShape::Array
            } else {
                commands::JsonShape::No
            },
            quiet,
            all,
            &filters,
            format.as_deref(),
            view,
        ),
        Command::Stats { json, names } => commands::stats(json, &names),
        Command::Sandbox(cmd) => crate::history::sandbox_cmd(&cmd),
        Command::Browser(verb) => {
            let code = crate::browsercli::run(&verb)?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Command::SandboxCli(verb) => {
            let code = crate::sandboxcli::run(&verb)?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Command::Logs {
            name,
            tail,
            follow,
            timestamps,
            window,
            frames,
        } => commands::logs(&name, tail, follow, timestamps, window, frames),
        Command::LogsAll {
            tail,
            follow,
            timestamps,
            window,
        } => crate::logview::print_all(tail, follow, timestamps, window),
        Command::Inspect {
            name,
            json,
            format,
            platform,
        } => commands::with_image_platform(platform, || {
            commands::inspect_formatted(&name, json, format.as_deref())
        }),
        Command::Prune => commands::prune(),
        Command::ContainerPrune { force, bytes } => commands::container_prune(force, bytes),
        Command::Gc { images } => commands::gc(images),
        Command::Doctor => crate::doctor::doctor(),
        Command::DoctorApparmorProfile => crate::doctor::print_apparmor_profile(),
        Command::Info => crate::doctor::info(),
        Command::Bench {
            rootfs,
            image,
            bind_rootfs,
            count,
            compare,
            json,
        } => commands::bench(
            rootfs.as_deref(),
            image.as_deref(),
            bind_rootfs,
            count,
            compare.as_deref(),
            json,
        ),
        Command::Recover => commands::recover(),
        Command::Start { names, attach } => commands::start_kept(&names, attach),
        Command::Restart { names, grace } => commands::restart(&names, grace),
        Command::Create { name, image, argv } => commands::create(&name, &image, &argv),
        Command::Export { name, out } => commands::export(&name, out.as_deref()),
        Command::Rm { names, force } => commands::remove_kept(&names, force),
        Command::Rename { old, new } => commands::rename(&old, &new),
        Command::Port {
            name,
            container_port,
        } => commands::port(&name, container_port.as_deref()),
        Command::PortForward {
            name,
            address,
            specs,
        } => crate::portfwd::port_forward(&name, &address, &specs),
        Command::Update {
            name,
            memory,
            cpus,
            pids,
            timeout,
        } => commands::update(&name, memory, cpus, pids, timeout),
        Command::Wait { names } => commands::wait(&names),
        Command::Diff { name, json } => commands::diff(&name, json),
        Command::Events => commands::events(),
        Command::History { count } => commands::history(count),
        Command::Login {
            registry,
            username,
            password,
            password_stdin,
        } => crate::auth::login(
            registry.as_deref(),
            username.as_deref(),
            password.as_deref(),
            password_stdin,
        ),
        Command::Logout { registry } => crate::auth::logout(registry.as_deref()),
        Command::Completions { shell } => crate::completions::completions(&shell),
        Command::Top => commands::top(),
        Command::TopBox { name } => commands::top_box(&name),
        Command::TopJson {
            tabs,
            stream,
            interval_ms,
        } => crate::tui::json(&tabs, stream, std::time::Duration::from_millis(interval_ms)),
        Command::Compose {
            files,
            action,
            pull,
            stop_timeout,
            kill_signal,
            ignore_pull_failures,
            build_args,
            build_policy,
            run_name,
            run_entrypoint,
            run_env,
            run_volumes,
            scale,
            index,
            run_user,
            rmi,
            recreate,
            renew_anon_volumes,
            log_timestamps,
            log_window,
            no_log_prefix,
            no_pod,
            bridge,
            allow_privileged,
            force_pod,
            allow_device_grants,
            detach,
            remove_volumes,
            wait_ready,
            wait_timeout,
            run_cmd,
            run_rm,
            no_deps,
            exit_code_from,
            abort_on_exit,
            remove_orphans,
            ps_quiet,
            ps_services,
            ps_format,
            tail,
            follow,
            all,
            services,
            project,
            env_file,
            project_root,
            profiles,
            files_from,
            config_flags,
        } => commands::compose(commands::ComposeOpts {
            files: &files,
            action,
            pull: pull.as_deref(),
            stop_timeout,
            kill_signal,
            ignore_pull_failures,
            build_args: &build_args,
            build_policy,
            run_name: run_name.as_deref(),
            run_entrypoint: run_entrypoint.as_deref(),
            recreate,
            renew_anon_volumes,
            log_timestamps,
            log_window,
            no_log_prefix,
            run_env: &run_env,
            run_volumes: &run_volumes,
            scale: &scale,
            index,
            run_user: run_user.as_deref(),
            rmi,
            no_pod,
            bridge,
            allow_privileged,
            force_pod,
            allow_device_grants,
            detach,
            remove_volumes,
            wait_ready,
            wait_timeout,
            run_cmd: &run_cmd,
            run_rm,
            no_deps,
            exit_code_from: exit_code_from.as_deref(),
            abort_on_exit,
            remove_orphans,
            ps_quiet,
            ps_services,
            ps_format: ps_format.as_deref(),
            tail,
            follow,
            all,
            services: &services,
            project: project.as_deref(),
            env_file: env_file.as_deref(),
            project_root: project_root.as_deref(),
            profiles: &profiles,
            files_from,
            config_flags: &config_flags,
        }),
        Command::Config { sub, force, json } => commands::config_cmd(&sub, force, json),
        Command::ConfigAdd { args } => commands::config_add(&args),
        Command::ConfigRm { args } => commands::config_rm(&args),
        Command::ConfigSet { args } => commands::config_set(&args),
        Command::ConfigGet { args, json } => commands::config_get(&args, json),
        Command::ConfigUnset { args } => commands::config_unset(&args),
        Command::Validate { path } => commands::validate(path.as_deref()),
        Command::Uninstall { yes, keep_images } => commands::uninstall(yes, keep_images),
        Command::SelfUpdate(req) => crate::selfupdate::run(&req),
        Command::Examples => commands::examples(),
        Command::Volume { args } => crate::volume::run(&args),
    }
}

/// `self-update [--check [--json]] [--to X.Y.Z] [--rollback]`. The three modes exclude each other,
/// and an unknown flag is refused: `--dry-run` would otherwise read as a switch and replace the
/// binary. `--check` IS the dry run.
fn parse_self_update(args: &[&str]) -> Result<crate::selfupdate::Request, Error> {
    use crate::selfupdate::{Request, Version};
    let usage = "self-update takes --check [--json], --to X.Y.Z, or --rollback";
    let (mut check, mut json, mut rollback, mut to) = (false, false, false, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match *a {
            "--check" => check = true,
            "--json" => json = true,
            "--rollback" => rollback = true,
            "--to" => {
                let Some(v) = it.next() else {
                    return Err(Error::Cli(format!(
                        "self-update: --to needs a version - {usage}"
                    )));
                };
                to = Some(Version::parse(v).ok_or_else(|| {
                    Error::Cli(format!(
                        "self-update: --to {v:?} is not a release version (X.Y.Z)"
                    ))
                })?);
            }
            other => {
                return Err(Error::Cli(format!(
                    "self-update: unknown argument {other:?} - {usage}"
                )))
            }
        }
    }
    match (check, rollback, to) {
        (false, false, to) if !json => Ok(Request::Install { to }),
        (true, false, None) => Ok(Request::Check { json }),
        (false, true, None) if !json => Ok(Request::Rollback),
        _ => Err(Error::Cli(format!(
            "self-update: those flags do not combine - {usage}"
        ))),
    }
}

/// A log driver's name as the two switches a box carries: `(keep nothing, also to the journal)`.
/// The drivers Docker has and kern keeps a local file for (`json-file`, `local`), `journald` (that
/// file too, and the journal), and `none`. Shipping elsewhere (`syslog`, `fluentd`, ...) is refused by
/// name, not dropped.
pub(crate) fn log_driver_flags(d: &str) -> Result<(bool, bool), String> {
    match d {
        "none" => Ok((true, false)),
        "json-file" | "local" => Ok((false, false)),
        "journald" => Ok((false, true)),
        other => Err(format!(
            "{other}: kern keeps a box's output in a local file (`kern logs`), also sends it to the \
             systemd journal with journald, or with none keeps nothing; it does not ship it to another \
             place. Accepted: json-file, local, journald, none"
        )),
    }
}

#[cfg(test)]
mod tests {

    /// The log drivers a box takes, and the one way to ship output elsewhere refused by name.
    #[test]
    fn log_drivers_map_to_keep_and_journal() {
        assert_eq!(log_driver_flags("json-file"), Ok((false, false)));
        assert_eq!(log_driver_flags("local"), Ok((false, false)));
        assert_eq!(log_driver_flags("journald"), Ok((false, true)));
        assert_eq!(log_driver_flags("none"), Ok((true, false)));
        assert!(log_driver_flags("syslog").is_err_and(|e| e.contains("journald")));
    }

    use super::*;

    /// Every `--ulimit` name the usage line advertises resolves, and nothing else does.
    ///
    /// The usage text and the table used to be two lists in one function; they are now a list and a
    /// table in two crates, which is exactly the shape that drifts. This compares one against the
    /// other, so adding a limit to the sandbox's table without advertising it (or the reverse) is a
    /// red test rather than a name that parses but is undocumented.
    #[test]
    fn every_advertised_ulimit_name_resolves_and_nothing_else_does() {
        let usage = match parse_ulimit("nonsense") {
            Err(Error::Usage(u)) => u,
            other => panic!("a spec with no '=' must be a usage error, got {other:?}"),
        };
        let advertised: Vec<&str> = usage
            .split_once("one of:")
            .map(|(_, tail)| tail.split_whitespace().collect())
            .unwrap_or_default();
        assert_eq!(advertised.len(), 15, "usage list: {advertised:?}");
        for name in &advertised {
            let (res, soft, hard) = parse_ulimit(&format!("{name}=1:2"))
                .unwrap_or_else(|_| panic!("advertised name `{name}` does not parse"));
            assert_eq!((soft, hard), (1, 2));
            assert_eq!(
                kern_isolation::ulimit_named(res).map(|(n, _, _)| n),
                Some(*name),
                "`{name}` resolves to {res}, which the sandbox names differently"
            );
        }
        let table: Vec<&str> = kern_isolation::ULIMITS.iter().map(|(n, ..)| *n).collect();
        assert_eq!(advertised, table, "usage line and table disagree");
        // Nothing outside the table parses, including a near-miss and a bare RLIMIT number.
        for bad in ["nofiles=1", "mem lock=1", "8=1", "=1"] {
            assert!(
                parse_ulimit(bad).is_err(),
                "`{bad}` must not resolve to a limit"
            );
        }
        // The name is case-insensitive and space-tolerant, as it was before the table moved.
        let mixed = parse_ulimit(" MemLock =-1").expect("case and spaces are tolerated");
        // COMPARED THROUGH i64, not `as i32`, because the constant's TYPE differs between libcs: an
        // unsigned `__rlimit_resource_t` on glibc, a plain `c_int` on musl. Any conversion to `i32` is
        // redundant on exactly one of them, and `-D warnings` against the musl target - which is what
        // kern actually SHIPS - turned that redundancy into the only error in the tree. Widening both
        // sides is correct on both, and says what the comparison is about: the resource NUMBER.
        assert_eq!(i64::from(mixed.0), libc::RLIMIT_MEMLOCK as i64);
        assert_eq!(mixed.1, libc::RLIM_INFINITY);
        assert_eq!(mixed.2, libc::RLIM_INFINITY);
    }

    /// A flag the read-only config verbs do not take must be REFUSED. `kern config list --json`
    /// printed the human listing and exited 0, so a script that asked for JSON got prose and had no
    /// way to tell; the same held for any typo. `--force`/`--yes`/`-y` stay accepted (setup/clear
    /// need a confirm), and `config add`/`rm` are untouched: their flags are the profile fields.
    /// `--platform` cannot reach the image cache: the cache key is the reference alone, with no
    /// platform component, and the cache path fetches the host architecture. Writing a foreign-arch
    /// rootfs under a host-arch key is cache poisoning, a class already fixed once here. Since a bare
    /// `pull` now fills the cache, the combination must be REFUSED rather than silently falling back
    /// to a directory, which would be a third behaviour for one verb.
    /// A mistyped flag on `pull`/`push` must be REFUSED, not skipped with its value read as the ref.
    ///
    /// `parse_pull` takes the first argument that does not start with `-`, and the old arm skipped
    /// anything that did, so `kern pull --platfrom linux/arm64 alpine:3.19` (one transposition) took
    /// `linux/arm64` as the image, dropped `alpine:3.19` entirely, and reported
    /// "cannot access 'linux/arm64' ... it may be private (run `kern login`)". The user is then told
    /// to authenticate because of a spelling mistake, and the image they named never appears in any
    /// message. `push` had the same shape through its `filter(|a| !a.starts_with('-'))`.
    ///
    /// ASKING FOR HELP ABOUT A VERB THAT DOES NOT EXIST IS STILL AN ERROR.
    ///
    /// `kern frobnicate --help` printed the whole 180-line reference and exited 0, so a typo was
    /// indistinguishable from a real verb that has no section of its own, while `kern frobnicate`
    /// on its own had always said `unknown command`. Asking for help was the one spelling that hid
    /// the mistake.
    ///
    /// "found no lines in the reference" cannot be the test, and that is measured, not assumed:
    /// `install` and `docker` also fall through to the full page, and both are genuinely NOT verbs
    /// (`kern install` and `kern docker` each answer `unknown command`; the docker shim is argv0
    /// only). The parser is its own oracle instead, so there is no second list of verbs to drift.
    #[test]
    fn help_for_a_verb_that_does_not_exist_is_an_error_not_the_whole_reference() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());

        for typo in ["frobnicate", "bx", "puul", "install", "docker"] {
            match p(&[typo, "--help"]) {
                Err(Error::UnknownCommand(v)) => {
                    assert_eq!(v, typo, "the error must name the typo")
                }
                other => panic!("`kern {typo} --help` must be an unknown command: {other:?}"),
            }
        }

        // POSITIVE CONTROLS, and the second one is the one that matters: `wait` has no section of
        // its own in the reference, so a fix that keyed on "no lines found" would have broken it.
        assert_eq!(
            p(&["box", "--help"]).unwrap().1,
            Command::HelpFor("box".to_string())
        );
        assert_eq!(
            p(&["wait", "--help"]).unwrap().1,
            Command::HelpFor("wait".to_string())
        );
        // A verb that needs arguments is not a spelling problem: help is still the answer.
        assert_eq!(
            p(&["exec", "--help"]).unwrap().1,
            Command::HelpFor("exec".to_string())
        );
        // And a bare `--help` is still the whole reference.
        assert_eq!(p(&["--help"]).unwrap().1, Command::Help);
    }

    /// A REFERENCE NO REGISTRY WILL ACCEPT IS REFUSED WHERE THE USER TYPED IT.
    ///
    /// `kern build -t Foo-BAR:latest` used to succeed and put that name in the local cache, so the
    /// refusal arrived at `kern push`, after the build was paid for. `kern pull Foo-BAR:latest` was
    /// worse: it dialled the registry and returned `registry: no layers in manifest`, which names
    /// nothing about the real problem. The rule is `kern_oci::valid_reference`, which already
    /// rejected uppercase; it was simply not consulted on either path.
    ///
    /// Measured against Docker 29.6.2 on one host: docker refuses `dd-A:latest` at build with
    /// `repository name must be lowercase`, and kern built it.
    #[test]
    fn an_image_reference_the_oci_grammar_cannot_hold_is_refused_before_any_work() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());

        let err = p(&["build", "-t", "Foo-BAR:latest", "."])
            .expect_err("an uppercase tag is not a valid OCI reference");
        let msg = format!("{err}");
        assert!(
            msg.contains("Foo-BAR:latest"),
            "the error must quote what was typed: {msg}"
        );
        assert!(
            msg.contains("foo-bar:latest"),
            "and must name the exact string to type instead, since the fix is mechanical: {msg}"
        );

        let err = p(&["pull", "NotInCache-UPPER:latest"])
            .expect_err("pull must refuse before it dials a registry");
        assert!(
            format!("{err}").contains("notincache-upper:latest"),
            "pull's refusal carries the same remedy: {err}"
        );

        // A reference invalid for a reason lowercasing does NOT fix must not carry a false remedy:
        // telling someone to retype the same broken string in lower case is worse than saying
        // nothing. `a..b` is a path traversal component, rejected by `valid_repo_path` either way.
        let err = p(&["build", "-t", "a..b:latest", "."]).expect_err("`..` is never a valid path");
        let msg = format!("{err}");
        assert!(
            !msg.contains("lowercase"),
            "no lowercase remedy when lowercasing changes nothing: {msg}"
        );

        // POSITIVE CONTROL, both verbs: a valid reference still parses, so the three refusals above
        // are about the grammar and not about the arm rejecting everything it is given.
        assert!(
            p(&["build", "-t", "foo-bar:latest", "."]).is_ok(),
            "a lowercase tag must still build"
        );
        assert!(
            p(&["pull", "ghcr.io/owner/name:1.2.3"]).is_ok(),
            "a fully qualified reference must still pull"
        );
    }

    /// EVERY `-t` SURVIVES, and only the LAST one used to.
    ///
    /// `docker build -t repo:$VERSION -t repo:latest .` is how a release pipeline names an image it
    /// is about to promote: one build, two names, a `push` of each. kern parsed both flags, kept the
    /// second, and said nothing - so `repo:$VERSION` never existed and the `push repo:$VERSION` on
    /// the next line failed on a name nothing had created. MEASURED before the fix:
    /// `kern build -t probeone:1 -t probetwo:2 ctx` printed `built 'probetwo:2'` and `kern images`
    /// listed `probetwo:2` alone.
    #[test]
    fn every_build_tag_is_kept_and_the_first_names_the_build() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let built = |a: &[&str]| match p(a) {
            Ok((
                _,
                Command::Build {
                    tag, extra_tags, ..
                },
            )) => (tag, extra_tags),
            other => panic!("expected a Build command, got {other:?}"),
        };

        // The reported shape: the FIRST name is the build's, the rest are applied to it.
        let (tag, extra) = built(&["build", "-t", "repo:1.2.3", "-t", "repo:latest", "."]);
        assert_eq!(tag.as_deref(), Some("repo:1.2.3"));
        assert_eq!(extra, ["repo:latest"]);

        // Three names, order preserved, and `--tag` is the same flag.
        let (tag, extra) = built(&["build", "-t", "a:1", "--tag", "b:2", "-t", "c:3", "ctx"]);
        assert_eq!(tag.as_deref(), Some("a:1"));
        assert_eq!(extra, ["b:2", "c:3"]);

        // One name is unchanged: no extras, and nothing about the single-tag path moved.
        let (tag, extra) = built(&["build", "-t", "only:1", "."]);
        assert_eq!(tag.as_deref(), Some("only:1"));
        assert!(extra.is_empty(), "a single -t must produce no aliases");

        // An invalid LATER name is refused at parse time, before the build is paid for.
        assert!(
            p(&["build", "-t", "ok:1", "-t", "Bad-NAME:2", "."]).is_err(),
            "the grammar applies to every -t, not only the first"
        );
    }

    /// THE RECREATE OVERRIDES PARSE ON BOTH SPELLINGS OF `up`, AND CONTRADICT EACH OTHER LOUDLY.
    ///
    /// `up -d --build --force-recreate --no-deps <svc>` is one line out of a real rebuild script,
    /// and `--force-recreate` was the one word in it kern refused, so the whole invocation died on a
    /// flag whose meaning kern's reconciler could express exactly. `kern up` (the directory
    /// shorthand) takes them too: a flag that parses on one spelling and not the other is a
    /// difference nobody can hold in their head.
    /// AFTER `cp` AN EXISTING FILE IS A PATH, not the compose file: `compose cp ask.py agent:/x`
    /// from the directory holding both read `ask.py` as the stack.
    #[test]
    fn a_local_file_after_cp_is_a_path_not_the_compose_file() {
        // A verb with no file reads `COMPOSE_FILE`, process-global state.
        let _g = crate::env_guard();
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let local = std::env::temp_dir().join(format!("kern-cp-arg-{}.py", std::process::id()));
        std::fs::write(&local, b"print(1)\n").unwrap();
        let l = local.to_string_lossy().into_owned();
        // With the file named, the two words are the copy's paths.
        match p(&["compose", "f.yml", "cp", &l, "agent:/tmp/x.py"]) {
            Ok((
                _,
                Command::Compose {
                    files, services, ..
                },
            )) => {
                assert_eq!(files, vec!["f.yml".to_string()]);
                assert_eq!(services, vec![l.clone(), "agent:/tmp/x.py".to_string()]);
            }
            other => panic!("{other:?}"),
        }
        // Without it, the local file is still not taken for the stack.
        let r = p(&["compose", "cp", &l, "agent:/tmp/x.py"]);
        let _ = std::fs::remove_file(&local);
        assert!(
            !matches!(&r, Ok((_, Command::Compose { files, .. })) if files.contains(&l)),
            "the copy's source was read as the compose file: {r:?}"
        );
    }

    #[test]
    fn the_recreate_overrides_parse_and_refuse_their_own_contradiction() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let policy = |a: &[&str]| match p(a) {
            Ok((
                _,
                Command::Compose {
                    recreate,
                    renew_anon_volumes,
                    ..
                },
            )) => (recreate, renew_anon_volumes),
            other => panic!("expected a Compose command, got {other:?}"),
        };

        // The reported line, whole.
        assert_eq!(
            policy(&[
                "compose",
                "f.yml",
                "up",
                "-d",
                "--build",
                "--force-recreate",
                "--no-deps",
                "worker",
            ]),
            (commands::RecreatePolicy::Always, false)
        );
        assert_eq!(
            policy(&["compose", "f.yml", "up", "--no-recreate"]),
            (commands::RecreatePolicy::Never, false)
        );
        assert_eq!(
            policy(&["compose", "f.yml", "up"]),
            (commands::RecreatePolicy::OnDrift, false),
            "the comparison stays the default"
        );
        // `-V` and its long spelling, which are one flag.
        for v in ["-V", "--renew-anon-volumes"] {
            assert_eq!(
                policy(&["compose", "f.yml", "up", v]),
                (commands::RecreatePolicy::OnDrift, true),
                "{v} must set the renewal without touching the recreate policy"
            );
        }

        // BOTH AT ONCE IS REFUSED BY NAME rather than resolved by precedence: whichever kern picked,
        // half the readers would expect the other.
        let err = p(&[
            "compose",
            "f.yml",
            "up",
            "--force-recreate",
            "--no-recreate",
        ])
        .expect_err("the two contradict each other");
        let msg = format!("{err}");
        assert!(
            msg.contains("--force-recreate") && msg.contains("--no-recreate"),
            "the refusal must name both flags: {msg}"
        );
    }

    /// EVERY COMPOSE VERB THE HELP LISTS PARSES, AND EVERY ONE KERN REFUSES IS REFUSED BY NAME.
    ///
    /// The verb table is the single list behind `from_verb`, the help line and the usage error, so a
    /// verb can never work while being absent from what the CLI says about itself. What that table
    /// cannot catch is the OTHER direction: a Docker verb kern does not have used to fall through to
    /// the bare-word arm and be read as a SERVICE name, so `compose f.yml create` answered "no such
    /// service: create" and sent the reader to look at their file for a service nobody wrote.
    #[test]
    fn every_compose_verb_parses_and_the_absent_ones_are_refused_by_name() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        // The seven verbs added as thin scopings of a box-level verb, plus `kill`, Docker's kill
        // with no grace (or the signal `-s` names).
        for (verb, want) in [
            ("wait", commands::ComposeAction::Wait),
            ("events", commands::ComposeAction::Events),
            ("images", commands::ComposeAction::Images),
            ("push", commands::ComposeAction::Push),
            ("rm", commands::ComposeAction::Rm),
            ("top", commands::ComposeAction::Top),
            ("version", commands::ComposeAction::Version),
            ("kill", commands::ComposeAction::Kill),
        ] {
            match p(&["compose", "f.yml", verb]) {
                Ok((_, Command::Compose { action, .. })) => {
                    assert_eq!(action, want, "compose {verb}")
                }
                other => panic!("compose {verb}: expected a Compose command, got {other:?}"),
            }
        }
        // `scale web=3 api=2` IS `up -d --no-recreate --scale ...` on those services only; a bare
        // service name or a count that is not a number is refused, the control.
        match p(&["compose", "f.yml", "scale", "web=3", "api=2"]) {
            Ok((
                _,
                Command::Compose {
                    action,
                    scale,
                    services,
                    detach,
                    ..
                },
            )) => {
                assert_eq!(action, commands::ComposeAction::Up);
                assert_eq!(scale, ["web=3", "api=2"]);
                assert_eq!(services, ["web", "api"]);
                assert!(
                    detach,
                    "scale leaves the services running in the background"
                );
            }
            other => panic!("compose scale: {other:?}"),
        }
        for bad in [
            &["compose", "f.yml", "scale", "web"][..],
            &["compose", "f.yml", "scale", "web=x"],
            &["compose", "f.yml", "scale"],
        ] {
            assert!(p(bad).is_err(), "{bad:?} must be refused");
        }
        // REFUSED BY NAME, with the reason rather than a verb list: the concept is absent, so
        // "did you mean one of these sixteen" answers a question nobody asked.
        {
            let (verb, word) = ("create", "started");
            let err = p(&["compose", "f.yml", verb]).expect_err("{verb} must be refused");
            let msg = format!("{err}");
            assert!(msg.contains(verb), "the refusal must name the verb: {msg}");
            assert!(
                msg.contains(word),
                "and say WHY kern has no such thing: {msg}"
            );
        }
    }

    /// `compose wait` RETURNS THE STATUS; `kern wait` PRINTS IT. Two verbs, two contracts, on
    /// purpose.
    ///
    /// A CI job writes `docker compose wait tests` and branches on the exit code - that is the whole
    /// use of the verb, and Docker documents it as the status of the first container to stop. The
    /// first version of this printed the numbers and exited 0, which reports every failing suite as
    /// a pass. `kern wait <box>` keeps printing and exiting 0: it is older, its contract is frozen
    /// with the CLI, and a script already reading its stdout is correct.
    ///
    /// This test pins the SHAPES rather than the runtime behaviour (which needs live boxes and is
    /// measured against them): that both verbs parse, and that the compose one carries the services
    /// it was given.
    #[test]
    fn compose_wait_is_a_distinct_verb_from_the_box_level_wait() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        match p(&["compose", "f.yml", "wait", "tests"]).unwrap().1 {
            Command::Compose {
                action, services, ..
            } => {
                assert_eq!(action, commands::ComposeAction::Wait);
                assert_eq!(services, ["tests"], "the named service reaches the verb");
            }
            other => panic!("expected Compose, got {other:?}"),
        }
        // The box-level verb is untouched and still takes bare names.
        match p(&["wait", "boxa", "boxb"]).unwrap().1 {
            Command::Wait { names } => assert_eq!(names, ["boxa", "boxb"]),
            other => panic!("expected Wait, got {other:?}"),
        }
    }

    /// `compose logs -t` IS TIMESTAMPS AND `compose down -t 30` IS A TIMEOUT, on one flag.
    ///
    /// Docker overloads `-t` exactly this way and the verb is what disambiguates it. The guarded arm
    /// has to be tried FIRST or the timeout arm claims every `-t`; written the other way round the
    /// compiler says `unreachable pattern`, which is how the ordering was found rather than guessed.
    #[test]
    fn dash_t_is_timestamps_on_logs_and_a_timeout_everywhere_else() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        match p(&["compose", "f.yml", "logs", "-t"]) {
            Ok((
                _,
                Command::Compose {
                    log_timestamps,
                    stop_timeout,
                    ..
                },
            )) => {
                assert!(log_timestamps, "logs -t asks for the time column");
                assert_eq!(stop_timeout, None, "and not for a stop grace");
            }
            other => panic!("expected Compose, got {other:?}"),
        }
        match p(&["compose", "f.yml", "down", "-t", "30"]) {
            Ok((
                _,
                Command::Compose {
                    log_timestamps,
                    stop_timeout,
                    ..
                },
            )) => {
                assert_eq!(stop_timeout, Some(30), "down -t is the stop grace");
                assert!(!log_timestamps);
            }
            other => panic!("expected Compose, got {other:?}"),
        }
        // `--since`/`--until` reach the window, and an unparseable value is refused rather than
        // silently showing a different window.
        match p(&["compose", "f.yml", "logs", "--since", "10m"]) {
            Ok((_, Command::Compose { log_window, .. })) => {
                assert!(log_window.0.is_some() && log_window.1.is_none())
            }
            other => panic!("expected Compose, got {other:?}"),
        }
        assert!(p(&["compose", "f.yml", "logs", "--since", "domani"]).is_err());
    }

    /// `kern port <box> [<port>]` EXISTS, and the compose form is not the only way to ask.
    #[test]
    fn port_parses_with_and_without_a_container_port() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        assert_eq!(
            p(&["port", "web", "80"]).unwrap().1,
            Command::Port {
                name: "web".to_string(),
                container_port: Some("80".to_string()),
            }
        );
        // No port is the listing form, as `docker port <container>` is.
        assert_eq!(
            p(&["port", "web"]).unwrap().1,
            Command::Port {
                name: "web".to_string(),
                container_port: None,
            }
        );
        // A protocol suffix reaches the command rather than being refused by the parser.
        assert_eq!(
            p(&["port", "web", "53/udp"]).unwrap().1,
            Command::Port {
                name: "web".to_string(),
                container_port: Some("53/udp".to_string()),
            }
        );
        assert!(p(&["port"]).is_err(), "a box is required");
    }

    /// `docker inspect -f …` IS THE SPELLING IN EVERY WAIT LOOP, and only `--format` was accepted.
    #[test]
    fn inspect_takes_both_spellings_of_format() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        for flag in ["-f", "--format"] {
            match p(&["inspect", flag, "{{.State.Status}}", "web"]).unwrap().1 {
                Command::Inspect { name, format, .. } => {
                    assert_eq!(
                        name, "web",
                        "{flag}: the template must not be read as the box"
                    );
                    assert_eq!(format.as_deref(), Some("{{.State.Status}}"), "{flag}");
                }
                other => panic!("{flag}: expected Inspect, got {other:?}"),
            }
        }
    }

    /// `login` REFUSES A FLAG IT DOES NOT READ, and `--password-stdin` is now one it does.
    ///
    /// Nothing checked login's flags, so `--password-stdin` was discarded and the command still
    /// happened to work: the password is read from stdin anyway when stdin is not a terminal. A
    /// misspelling would have been discarded just as quietly, and the prompt it printed into a CI
    /// log was the only sign either way.
    #[test]
    fn login_reads_the_password_flags_and_refuses_what_it_cannot() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        match p(&["login", "ghcr.io", "--username", "u", "--password-stdin"])
            .unwrap()
            .1
        {
            Command::Login {
                registry,
                username,
                password,
                password_stdin,
            } => {
                assert_eq!(registry.as_deref(), Some("ghcr.io"));
                assert_eq!(username.as_deref(), Some("u"));
                assert_eq!(password, None);
                assert!(password_stdin);
            }
            other => panic!("expected Login, got {other:?}"),
        }
        // The username's VALUE is not the registry, and neither is the password's.
        match p(&["login", "-u", "alice", "-p", "secret"]).unwrap().1 {
            Command::Login {
                registry,
                username,
                password,
                ..
            } => {
                assert_eq!(registry, None, "'alice'/'secret' are flag values");
                assert_eq!(username.as_deref(), Some("alice"));
                assert_eq!(password.as_deref(), Some("secret"));
            }
            other => panic!("expected Login, got {other:?}"),
        }
        assert!(
            p(&["login", "--password-stidn"]).is_err(),
            "a misspelling must be refused, not discarded"
        );
    }

    /// `docker compose up -d` IS THE MOST COMMON WAY ANYONE STARTS A STACK, AND IT MUST PARSE.
    ///
    /// It used to be a usage error: the flag loop rejected every unknown `-x`, and `-d` was not in
    /// the list. Found while running kern's own acceptance battery, which reached for the Docker
    /// habit without thinking, which is the point.
    ///
    /// IT ALSO USED TO MEAN NOTHING. `up` always returned as soon as the stack was started, so `-d`
    /// was accepted as a name for what already happened, and the two spellings were
    /// indistinguishable: MEASURED by diffing the output of `up` against `up -d` on the same file,
    /// which differed only in a pid. `up` now streams the stack on a terminal, as Docker's does,
    /// and `-d` is what turns that off - so the flag is asserted here to REACH the command, not
    /// merely to parse. A no-op flag cannot be tested for its effect; that was the defect.
    #[test]
    fn compose_up_accepts_the_detach_flag_and_carries_it() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());

        for flag in ["-d", "--detach"] {
            let (_, cmd) = p(&["compose", "stack.yml", "up", flag])
                .unwrap_or_else(|e| panic!("`compose up {flag}` must parse: {e}"));
            match cmd {
                Command::Compose {
                    files,
                    action,
                    detach,
                    ..
                } => {
                    assert_eq!(files, vec!["stack.yml".to_string()]);
                    assert_eq!(action, crate::commands::ComposeAction::Up);
                    assert!(detach, "`{flag}` must reach the command, not be swallowed");
                }
                other => panic!("`compose up {flag}` must stay a compose up: {other:?}"),
            }
        }

        // THE DISCRIMINATOR. Without the flag the same command must arrive with `detach` false, or
        // the assertion above passes on a parser that hardcodes it and `-d` means nothing again.
        let (_, plain) = p(&["compose", "stack.yml", "up"]).unwrap_or_else(|e| panic!("{e}"));
        match plain {
            Command::Compose { detach, .. } => {
                assert!(!detach, "a bare `up` must not arrive pre-detached")
            }
            other => panic!("`compose up` must stay a compose up: {other:?}"),
        }

        // The `kern up` shorthand carries the same flag, and is NOT asserted here: it discovers its
        // file in the process CWD, which a test cannot pin without mutating global state that the
        // other tests in this binary read concurrently.

        // POSITIVE CONTROL: an unknown flag is STILL refused, so the arm above did not open the
        // gate for everything. A parser that accepts any `-x` cannot report a typo.
        assert!(
            p(&["compose", "stack.yml", "up", "--detatch"]).is_err(),
            "a typo must still be a usage error"
        );
    }

    /// AFTER `run <service>`, EVERYTHING IS THE COMMAND, flags included.
    ///
    /// `docker compose run --rm web sh -c 'exit 7'` is the line in nearly every project README, and
    /// a parser that kept reading flags past the service name would take `-c` for one of its own
    /// and answer with a usage error. The service is the LAST thing the parser decides; the rest is
    /// handed over verbatim.
    #[test]
    fn run_hands_everything_after_the_service_to_the_command() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let (_, cmd) = p(&[
            "compose",
            "stack.yml",
            "run",
            "--rm",
            "web",
            "sh",
            "-c",
            "exit 7",
        ])
        .unwrap_or_else(|e| panic!("the README line must parse: {e}"));
        match cmd {
            Command::Compose {
                action,
                services,
                run_cmd,
                run_rm,
                ..
            } => {
                assert_eq!(action, crate::commands::ComposeAction::Run);
                assert!(run_rm, "--rm before the service is still a kern flag");
                assert_eq!(services, vec!["web".to_string()], "one service, not three");
                assert_eq!(
                    run_cmd,
                    vec!["sh".to_string(), "-c".to_string(), "exit 7".to_string()],
                    "`-c` belongs to the command, not to kern"
                );
            }
            other => panic!("must be a compose run: {other:?}"),
        }

        // POSITIVE CONTROL: for any OTHER verb the same words are service selectors, and a stray
        // flag is still refused. Without this the test passes on a parser that stopped reading
        // flags everywhere.
        assert!(
            p(&["compose", "stack.yml", "logs", "web", "-c", "x"]).is_err(),
            "outside `run`, an unknown flag is still a usage error"
        );
    }

    /// `--exit-code-from` implies the abort, and both reach the command.
    ///
    /// MEASURED on Docker 29.6.2 before it was written: `--exit-code-from tests` and
    /// `--abort-on-container-exit` both exit 3 on a stack whose `tests` exits 3, and both leave no
    /// container running, so the first flag cannot be the second one's weaker cousin.
    #[test]
    fn exit_code_from_implies_the_abort() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let (_, cmd) = p(&["compose", "s.yml", "up", "--exit-code-from", "tests"])
            .unwrap_or_else(|e| panic!("{e}"));
        match cmd {
            Command::Compose {
                exit_code_from,
                abort_on_exit,
                ..
            } => {
                assert_eq!(exit_code_from.as_deref(), Some("tests"));
                assert!(
                    abort_on_exit,
                    "naming a service implies aborting on an exit"
                );
            }
            other => panic!("must be a compose up: {other:?}"),
        }
        // The abort ALONE names nobody, and that is the difference between the two flags.
        let (_, alone) = p(&["compose", "s.yml", "up", "--abort-on-container-exit"])
            .unwrap_or_else(|e| panic!("{e}"));
        match alone {
            Command::Compose {
                exit_code_from,
                abort_on_exit,
                ..
            } => {
                assert!(abort_on_exit);
                assert_eq!(exit_code_from, None);
            }
            other => panic!("must be a compose up: {other:?}"),
        }
        assert!(
            p(&["compose", "s.yml", "up", "--exit-code-from"]).is_err(),
            "the flag needs a service name"
        );
    }

    /// A `--` AFTER THE SERVICE IS THE SEPARATOR EVERY DOCKER USER TYPES, and it must not become the
    /// program to run.
    ///
    /// FOUND BY TESTING ON A HOST THIS ONE IS NOT, executing: `compose f.yml exec -T web -- echo hi` died with
    /// `execvp failed: No such file or directory` and exit 127, while the same line without `--`
    /// printed `hi`. `docker compose` accepts it and drops it, and `kern exec <box> -- cmd` has
    /// always worked, so the two kern verbs disagreed with each other and with the reference.
    ///
    /// The last case is the one that makes this a rule rather than a strip: only the FIRST token,
    /// and only when it is exactly `--`. A later one belongs to the command.
    #[test]
    fn compose_run_and_exec_drop_a_leading_double_dash_before_the_command() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let cmd = |args: &[&str]| match p(args).unwrap_or_else(|e| panic!("{e}")).1 {
            Command::Compose { run_cmd, .. } => run_cmd,
            other => panic!("must be a compose command: {other:?}"),
        };
        assert_eq!(
            cmd(&["compose", "s.yml", "exec", "-T", "web", "--", "echo", "hi"]),
            vec!["echo", "hi"]
        );
        assert_eq!(
            cmd(&["compose", "s.yml", "run", "--rm", "web", "--", "echo", "hi"]),
            vec!["echo", "hi"]
        );
        // CONTROL: without the separator nothing changes, or the assertions above would hold for a
        // parser that drops the first token whatever it is.
        assert_eq!(
            cmd(&["compose", "s.yml", "exec", "-T", "web", "echo", "hi"]),
            vec!["echo", "hi"]
        );
        // And a `--` the COMMAND owns survives, at the front of its own argv and in the middle.
        assert_eq!(
            cmd(&["compose", "s.yml", "exec", "web", "sh", "-c", "git log --"]),
            vec!["sh", "-c", "git log --"]
        );
        assert_eq!(
            cmd(&["compose", "s.yml", "exec", "web", "--", "--", "x"]),
            vec!["--", "x"],
            "only the separator goes: a second one is the command's own"
        );
    }

    /// The three `ps` spellings a deploy script reaches for all arrive, and none of them turns on
    /// either of the others.
    #[test]
    fn compose_ps_carries_quiet_services_and_format() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let got = |args: &[&str]| match p(args).unwrap_or_else(|e| panic!("{e}")).1 {
            Command::Compose {
                ps_quiet,
                ps_services,
                ps_format,
                ..
            } => (ps_quiet, ps_services, ps_format),
            other => panic!("must be a compose command: {other:?}"),
        };
        assert_eq!(got(&["compose", "s.yml", "ps", "-q"]), (true, false, None));
        assert_eq!(
            got(&["compose", "s.yml", "ps", "--services"]),
            (false, true, None)
        );
        assert_eq!(
            got(&["compose", "s.yml", "ps", "--format", "json"]),
            (false, false, Some("json".to_string()))
        );
        // DISCRIMINATOR: a plain `ps` turns none of them on, or the assertions above would pass on
        // a parser that hardcodes all three.
        assert_eq!(got(&["compose", "s.yml", "ps"]), (false, false, None));
        assert!(
            p(&["compose", "s.yml", "ps", "--format"]).is_err(),
            "--format needs its argument"
        );
    }

    /// `--no-deps` reaches `up`, not only `run`.
    ///
    /// It arrived with `run` and was honoured only there, which made `up --no-deps web` a flag that
    /// parsed and changed nothing. MEASURED once it was wired: `up -d web` starts two boxes,
    /// `up -d --no-deps web` starts one.
    #[test]
    fn no_deps_reaches_up_and_not_only_run() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        for verb in ["up", "run"] {
            let (_, cmd) = p(&["compose", "s.yml", verb, "--no-deps", "web"])
                .unwrap_or_else(|e| panic!("`{verb} --no-deps` must parse: {e}"));
            match cmd {
                Command::Compose { no_deps, .. } => {
                    assert!(no_deps, "`{verb} --no-deps` must carry the flag")
                }
                other => panic!("must stay a compose command: {other:?}"),
            }
        }
        // DISCRIMINATOR: without the flag the same command must arrive with it unset.
        let (_, plain) = p(&["compose", "s.yml", "up", "web"]).unwrap_or_else(|e| panic!("{e}"));
        match plain {
            Command::Compose { no_deps, .. } => assert!(!no_deps),
            other => panic!("must stay a compose up: {other:?}"),
        }
    }

    /// `--wait-timeout N` implies `--wait`, because a bound with nothing to bound is a typo that
    /// would otherwise return instantly and look like success.
    /// `kern box --ipc` IS ACCEPTED, as docker's commands carry it, and says what it does: a box has
    /// its own IPC namespace, `host` is not applied, and the /dev/shm remedy is named.
    #[test]
    fn the_ipc_flag_is_accepted_and_says_what_it_does() {
        let parsed = parse(
            &["box", "x", "--image", "alpine", "--ipc=host", "--", "true"]
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        );
        assert!(parsed.is_ok(), "{parsed:?}");
        assert!(ipc_flag_note("private").contains("already has"));
        let host = ipc_flag_note("host");
        assert!(
            host.contains("NOT applied") && host.contains("--shm-size"),
            "{host}"
        );
        assert!(ipc_flag_note("bogus").contains("NOT applied"));
        // `shareable` and `container:<box>` are modes the box takes, not notes.
        for mode in ["shareable", "container:db"] {
            let a = ["box", "x", "--image", "alpine", "--ipc", mode, "--", "true"];
            match parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()) {
                Ok((_, Command::BoxRun { ipc, .. })) => assert_eq!(ipc.as_deref(), Some(mode)),
                other => panic!("--ipc {mode} must be carried to the box: {other:?}"),
            }
        }
    }

    #[test]
    fn wait_timeout_implies_wait_and_takes_seconds() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let (_, cmd) = p(&["compose", "s.yml", "up", "-d", "--wait-timeout", "8"])
            .unwrap_or_else(|e| panic!("{e}"));
        match cmd {
            Command::Compose {
                wait_ready,
                wait_timeout,
                ..
            } => {
                assert!(wait_ready, "a timeout implies the wait");
                assert_eq!(wait_timeout, Some(8));
            }
            other => panic!("must be a compose up: {other:?}"),
        }
        assert!(
            p(&["compose", "s.yml", "up", "--wait-timeout", "soon"]).is_err(),
            "a non-numeric bound is a typo, not a default"
        );
    }

    /// Asserted on the exact typo that produced it, plus the positive control that the correctly
    /// spelled flag still parses, so this cannot pass on a build that refuses everything.
    #[test]
    fn a_mistyped_flag_on_pull_or_push_is_refused_instead_of_eating_the_image() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());

        let err = p(&["pull", "--platfrom", "linux/arm64", "alpine:3.19"])
            .expect_err("a mistyped flag must not parse");
        let msg = format!("{err}");
        assert!(
            msg.contains("--platfrom"),
            "the error must name the flag that was not understood: {msg}"
        );

        let err = p(&["push", "--bogus", "x", "alpine:3.19"]).expect_err("push takes no flags");
        assert!(
            format!("{err}").contains("--bogus"),
            "push must name the unknown flag: {err}"
        );

        // Positive control: the correctly spelled flags still reach the command intact.
        let cmd = p(&[
            "pull",
            "--platform",
            "linux/arm64",
            "--dest",
            "/tmp/x",
            "alpine:3.19",
        ])
        .expect("the documented spelling still parses")
        .1;
        assert!(
            matches!(&cmd, Command::Pull { image, dest: Some(d), platform: Some(pl), .. }
                     if image == "alpine:3.19" && d == "/tmp/x" && pl == "linux/arm64"),
            "the correct spelling must be unaffected: {cmd:?}"
        );
        let cmd = p(&["push", "myimg", "as", "ghcr.io/me/myimg:1"])
            .expect("push still parses")
            .1;
        assert!(
            matches!(&cmd, Command::Push { local, remote: Some(r) }
                     if local == "myimg" && r == "ghcr.io/me/myimg:1"),
            "push's positional form must be unaffected: {cmd:?}"
        );
    }

    /// `kern run --platform linux/arm64 alpine uname -m` was "unknown flag", and Docker prints
    /// `aarch64` there. Both spellings reach the box, `box` takes it too, and after the image it is
    /// the command's word, as `docker run` reads it.
    /// `--network-alias` / `--net-alias`, repeatable, Docker's spellings; a name that could be a flag
    /// or a path is refused; without a network to share it is refused at the dispatch, not here.
    #[test]
    fn box_takes_dockers_network_alias() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let cmd = p(&[
            "run",
            "--network",
            "shop",
            "--network-alias",
            "web",
            "--net-alias",
            "w2",
            "alpine",
        ])
        .map(|(_, c)| c);
        assert!(
            matches!(&cmd, Ok(Command::BoxRun { network_aliases, .. }) if network_aliases == &["web", "w2"]),
            "{cmd:?}"
        );
        assert!(p(&["run", "--network-alias", "-x", "alpine"]).is_err());
        assert!(p(&["run", "--network-alias", "a/b", "alpine"]).is_err());
    }

    #[test]
    fn run_and_box_take_dockers_platform() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let arm = |c: &Command| {
            matches!(c, Command::BoxRun { platform: Some(pl), .. }
                     if pl.os == "linux" && pl.arch == "arm64")
        };
        for argv in [
            &["run", "--platform", "linux/arm64", "alpine", "uname", "-m"][..],
            &["run", "--platform=linux/arm64", "alpine", "uname", "-m"],
            &[
                "box",
                "b",
                "--image",
                "alpine",
                "--platform",
                "linux/arm64",
                "--",
                "uname",
            ],
        ] {
            let cmd = p(argv).map(|(_, c)| c);
            assert!(cmd.as_ref().is_ok_and(arm), "{argv:?}: {cmd:?}");
        }
        let cmd = p(&["run", "alpine", "echo", "--platform", "x"]).map(|(_, c)| c);
        assert!(
            matches!(&cmd, Ok(Command::BoxRun { platform: None, command, .. })
                     if command.iter().any(|w| w == "--platform")),
            "after the image it is the command's: {cmd:?}"
        );
        let cmd = p(&["run", "alpine", "true"]).map(|(_, c)| c);
        assert!(matches!(cmd, Ok(Command::BoxRun { platform: None, .. })));
        assert!(p(&["box", "b", "--image", "alpine", "--platform"]).is_err());
    }

    #[test]
    fn platform_without_dest_is_refused_because_the_cache_is_host_arch() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        // The parse itself accepts it; the refusal is the command's, so assert the SHAPE reaches it.
        let cmd = p(&["pull", "alpine", "--platform", "linux/arm64"])
            .expect("parses")
            .1;
        assert!(
            matches!(&cmd, Command::Pull { image, dest: None, platform: Some(pl), .. }
                     if image == "alpine" && pl == "linux/arm64"),
            "platform without dest must reach the command layer intact: {cmd:?}"
        );
        // With --dest it is the long-standing, supported combination.
        let cmd = p(&[
            "pull",
            "alpine",
            "--platform",
            "linux/arm64",
            "--dest",
            "/tmp/x",
        ])
        .expect("parses")
        .1;
        assert!(
            matches!(&cmd, Command::Pull { dest: Some(d), platform: Some(_), .. } if d == "/tmp/x"),
            "platform WITH dest stays supported: {cmd:?}"
        );
        // And a bare pull carries neither, which is the case that now fills the cache.
        assert!(matches!(
            p(&["pull", "alpine"]).expect("parses").1,
            Command::Pull {
                dest: None,
                platform: None,
                ..
            }
        ));
    }

    #[test]
    fn a_flag_the_config_verbs_do_not_take_is_refused_not_ignored() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        for bad in [
            vec!["config", "list", "--zzzz"],
            vec!["config", "probe", "-x"],
            // `--json` is a READ flag, so it stays refused on the four verbs that change something.
            // Tolerating it there would let `kern config clear --json` look like a query and delete
            // the profiles.
            vec!["config", "setup", "--json"],
            vec!["config", "clear", "--json"],
            vec!["config", "edit", "--json"],
            vec!["config", "probe", "--json"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?} should be refused");
        }
        for good in [
            vec!["config"],
            vec!["config", "list"],
            // `config list --json` was refused until every read verb gained JSON: a script that
            // asked for it got an error, and before that it got the human listing with exit 0.
            vec!["config", "list", "--json"],
            // Bare `config` IS `list`, so the flag has to work in that spelling too, or the reader
            // has to know which of two identical commands takes it.
            vec!["config", "--json"],
            vec!["config", "setup", "--force"],
            vec!["config", "clear", "-y"],
            // `add`/`rm` parse their own flags - the guard must not reach them.
            vec!["config", "add", "vcpu:x", "--cpus", "1"],
            vec!["config", "rm", "vcpu:x"],
        ] {
            assert!(p(&good).is_ok(), "{good:?} should parse");
        }
    }

    #[test]
    fn version_help_and_banner_resolve() {
        assert_eq!(parse(&["--version".into()]).unwrap().1, Command::Version);
        assert_eq!(parse(&["--help".into()]).unwrap().1, Command::Help);
        assert_eq!(parse(&["help".into()]).unwrap().1, Command::Help);
        // Bare `kern` → the short banner, not the full help.
        assert_eq!(parse(&[]).unwrap().1, Command::Banner);
        // `kern <cmd> --help` / `-h` (any command, any position before `--`) → the help FOR THAT
        // COMMAND, NOT an "unknown flag" error. This is the universal `<tool> <cmd> --help` habit.
        //
        // It used to resolve to `Command::Help`, the whole 160-line reference, for every verb. That
        // was better than an error and worse than an answer: six subcommands replied to a question
        // about one verb by printing everything. `HelpFor` carries the verb; `commands::help_for`
        // filters the single reference text and falls back to all of it when a verb has no lines,
        // so nothing became less discoverable.
        for c in [
            vec!["box", "--help"],
            vec!["run", "-h"],
            vec!["pull", "--help"],
            vec!["push", "--help"],
            vec!["compose", "f.yml", "--help"],
            vec!["exec", "name", "-h"],
        ] {
            let argv: Vec<String> = c.iter().map(|s| s.to_string()).collect();
            assert_eq!(
                parse(&argv).unwrap().1,
                Command::HelpFor(c[0].to_string()),
                "`kern {}` should show the help for `{}`",
                c.join(" "),
                c[0]
            );
        }
        // But a `--help` AFTER `--` is part of the box command, not a help request.
        let argv: Vec<String> = ["box", "n", "--rootfs", "/r", "--", "prog", "--help"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(
            !matches!(parse(&argv).map(|(_, c)| c), Ok(Command::Help)),
            "`--help` after `--` is the command's arg, not a help request"
        );
    }

    /// `-h` AND `--help` OF THE PROGRAM IN THE BOX ARE THE PROGRAM'S, as Docker reads them; before the image,
    /// the box or the service they are kern's.
    #[test]
    fn the_help_flag_of_the_command_in_a_box_is_not_kerns() {
        // `compose` with no file looks for one through the environment.
        let _g = crate::env_guard();
        let help = |line: &str| {
            let argv: Vec<String> = line.split(' ').map(str::to_string).collect();
            matches!(parse(&argv).map(|(_, c)| c), Ok(Command::HelpFor(_)))
        };
        for line in [
            "run alpine df -h",
            "run --rm --memory 1g alpine ls -h",
            "run --memory=1g -it alpine ls --help",
            "run --image alpine ls -h",
            "run alpine -h",
            "exec db psql -h localhost",
            "exec -it -u postgres db psql -h localhost",
            "exec db -e A=b psql --help",
            "compose exec db psql -h localhost",
            "compose -f x.yml run --rm -e A=b web npm --help",
        ] {
            assert!(!help(line), "`kern {line}` must run the command");
        }
        for line in [
            "run -h",
            "run --memory 1g --help",
            "run --memory 1g -h alpine",
            "exec -h",
            "exec db -h",
            "exec -u postgres --help",
            "compose exec -h",
            "compose run --rm --help",
            "compose up -h",
            "stop web -h",
        ] {
            assert!(help(line), "`kern {line}` asks for help");
        }
    }

    /// A FLAG'S VALUE IS NOT A HELP REQUEST. `--health-cmd-argv` and `--entrypoint` each carry one
    /// element of somebody else's argv, where a leading dash is ordinary.
    ///
    /// MEASURED FIRST, on the real thing: eight of the eleven Supabase self-hosted services died
    /// within 150 ms of starting, every `kern box` printing the box help instead of running,
    /// because `pg_isready -U postgres -h localhost` sends `-h` through as an argument of its own.
    #[test]
    fn an_argv_element_that_looks_like_help_is_not_a_help_request() {
        let argv = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_string()).collect() };
        for c in [
            vec!["box", "n", "--image", "i", "--health-cmd-argv", "-h"],
            vec!["box", "n", "--image", "i", "--health-cmd-argv", "--help"],
            vec![
                "box",
                "n",
                "--image",
                "i",
                "--health-cmd-argv",
                "pg_isready",
                "--health-cmd-argv",
                "-h",
                "--health-cmd-argv",
                "localhost",
            ],
            // `--entrypoint` refuses a leading dash on its FIRST occurrence (a typo guard, see its
            // parse arm), so the element that can legitimately look like a flag is a later one.
            vec![
                "box",
                "n",
                "--image",
                "i",
                "--entrypoint",
                "prog",
                "--entrypoint",
                "-h",
            ],
        ] {
            assert!(
                matches!(parse(&argv(&c)).map(|(_, c)| c), Ok(Command::BoxRun { .. })),
                "`kern {}` must RUN, not print help",
                c.join(" ")
            );
        }
        // POSITIVE CONTROL, twice over: skipping a value must not deafen the scan. A `-h` that is
        // NOT a value is still a help request, both after such a flag has taken its own value and
        // before one appears at all.
        for c in [
            vec!["box", "n", "--health-cmd-argv", "true", "-h"],
            vec!["box", "n", "-h", "--health-cmd-argv", "true"],
            vec!["box", "n", "--entrypoint", "sh", "--help"],
        ] {
            assert_eq!(
                parse(&argv(&c)).unwrap().1,
                Command::HelpFor("box".to_string()),
                "`kern {}` asks for help",
                c.join(" ")
            );
        }
        // And the two forms of one check are refused together rather than one being picked.
        let both = argv(&[
            "box",
            "n",
            "--image",
            "i",
            "--health-cmd",
            "true",
            "--health-cmd-argv",
            "true",
        ]);
        assert!(
            matches!(parse(&both), Err(Error::Usage(_))),
            "the shell and exec forms of one check cannot both be given"
        );
    }

    #[test]
    fn box_dispatch_and_plan() {
        // `box <name> --plan` → BoxPlan.
        let plan = parse(&["box".into(), "web".into(), "--plan".into()])
            .unwrap()
            .1;
        assert_eq!(
            plan,
            Command::BoxPlan {
                name: "web".into(),
                profiles: vec![],
                config: None,
                gpus: None,
                device: None,
            }
        );
        // A `--plan` that carries profiles keeps them: the preview resolves the device grants, so
        // dropping them here would show three mounts and stay silent about `/dev/i2c-5`.
        assert_eq!(
            parse(&[
                "box".into(),
                "web".into(),
                "vgpio:sensor".into(),
                "--plan".into()
            ])
            .unwrap()
            .1,
            Command::BoxPlan {
                name: "web".into(),
                profiles: vec!["vgpio:sensor".into()],
                config: None,
                gpus: None,
                device: None,
            }
        );
        // `--config` reaches the preview. Without this the plan resolved profiles against a
        // different kern.toml than the launch and denied one that was declared in the file passed.
        assert_eq!(
            parse(&[
                "box".into(),
                "web".into(),
                "--config".into(),
                "/tmp/k.toml".into(),
                "vcpu:slim".into(),
                "--plan".into()
            ])
            .unwrap()
            .1,
            Command::BoxPlan {
                name: "web".into(),
                profiles: vec!["vcpu:slim".into()],
                config: Some("/tmp/k.toml".into()),
                gpus: None,
                device: None,
            }
        );
        // `box <name>` with no rootfs/image still routes to BoxRun (box_run reports the missing
        // source) - NOT a misleading "not implemented".
        assert!(matches!(
            parse(&["box".into(), "web".into()]).unwrap().1,
            Command::BoxRun { name, rootfs: None, image: None, .. } if name == "web"
        ));
    }

    #[test]
    fn parse_size_units() {
        assert_eq!(parse_size("512"), Some(512));
        assert_eq!(parse_size("512m"), Some(512 * 1024 * 1024));
        assert_eq!(parse_size("1g"), Some(1024 * 1024 * 1024));
        assert_eq!(parse_size("512mb"), Some(512 * 1024 * 1024));
        assert_eq!(parse_size("1024k"), Some(1024 * 1024));
        assert_eq!(parse_size("0"), None); // zero is not a useful cap
        assert_eq!(parse_size("pippo"), None);
        assert_eq!(parse_size(""), None);
        // `--memory-swap-max` accepts an explicit 0 (swap off), unlike `--memory`.
        assert_eq!(parse_size_z("0"), Some(0));
        assert_eq!(parse_size_z(" 0 "), Some(0));
        assert_eq!(parse_size_z("512m"), Some(512 * 1024 * 1024));
        assert_eq!(parse_size_z("bad"), None);
    }

    /// `--overlay-lower` is ONE LAYER PER OCCURRENCE, kept whole, in the order given.
    ///
    /// It was one `:`-joined value that the child cut apart again, so a layer under a cache path with
    /// a `:` (`colon:cache`) became two layers that did not exist. The value with a `:` below is the
    /// discriminating row: this covers the PARSER only, which is the first of the hops that value
    /// makes; the mount end is covered by `overlay_option_tests` in kern-isolation and the whole
    /// journey by the integration test that runs a build under such a path.
    #[test]
    fn overlay_lower_is_one_whole_layer_per_occurrence_in_order() {
        let got = |args: &[&str]| -> Vec<String> {
            let mut v = vec!["box", "b"];
            v.extend_from_slice(args);
            v.extend_from_slice(&["--", "true"]);
            match parse_box(&v) {
                Ok(Command::BoxRun { overlay_lower, .. }) => overlay_lower,
                other => panic!("must parse as a box: {other:?}"),
            }
        };
        assert_eq!(
            got(&[]),
            Vec::<String>::new(),
            "absent means not a build step"
        );
        assert_eq!(
            got(&[
                "--overlay-lower",
                "/c/colon:cache/top",
                "--overlay-lower",
                "/c/a,b/base"
            ]),
            vec!["/c/colon:cache/top".to_string(), "/c/a,b/base".to_string()],
            "each occurrence is one layer, top first, never split"
        );
    }

    /// `--entrypoint` PARSES INTO THE THREE STATES IT HAS, and refuses the fourth.
    ///
    /// Absent, an override, and CLEARED are three different things, which is why the field is an
    /// `Option<Vec<_>>` and not a `Vec<_>`: `--entrypoint ""` means "the image has no entrypoint",
    /// and a bare `Vec` cannot tell that from "the flag was never given".
    #[test]
    fn entrypoint_parses_absent_override_cleared_and_refuses_a_leading_dash() {
        let ep = |args: &[&str]| -> Result<Option<Vec<String>>, Error> {
            let mut v = vec!["box", "b", "--image", "alpine"];
            v.extend_from_slice(args);
            match parse_box(&v)? {
                Command::BoxRun { entrypoint, .. } => Ok(entrypoint),
                _ => Ok(None),
            }
        };

        // Absent: the image's own entrypoint stands.
        assert_eq!(ep(&[]).expect("parses"), None);
        // One occurrence: Docker's form.
        assert_eq!(
            ep(&["--entrypoint", "/bin/sh"]).expect("parses"),
            Some(vec!["/bin/sh".to_string()])
        );
        // Repeated: the exec-form list, in order.
        assert_eq!(
            ep(&["--entrypoint", "/bin/sh", "--entrypoint", "-c"]).expect("parses"),
            Some(vec!["/bin/sh".to_string(), "-c".to_string()]),
            "a later value may start with '-': it is an ARGUMENT to the program named first"
        );
        // Cleared: distinct from absent.
        assert_eq!(ep(&["--entrypoint", ""]).expect("parses"), Some(Vec::new()));

        // A LEADING DASH ON THE FIRST VALUE is a typo, not a program. Without this the value is
        // taken as the executable and the box fails later with `cannot start '--privileged'`, which
        // names the symptom and not the mistake. The `docker` shim already refuses the same shape.
        assert!(
            ep(&["--entrypoint", "--privileged"]).is_err(),
            "the first value must not be a flag"
        );
        // And the flag with nothing after it is refused rather than silently ignored, which would
        // run the image's own entrypoint while the caller believed they had replaced it.
        assert!(ep(&["--entrypoint"]).is_err());
    }

    #[test]
    fn box_parses_memory_and_cpus() {
        let cmd = parse(&[
            "box".into(),
            "x".into(),
            "--memory".into(),
            "256m".into(),
            "--cpus".into(),
            "1.5".into(),
        ])
        .unwrap()
        .1;
        assert!(matches!(
            cmd,
            Command::BoxRun { memory: Some(m), cpus: Some(c), .. }
                if m == 256 * 1024 * 1024 && (c - 1.5).abs() < 1e-9
        ));
        // Malformed values are refused, never silently ignored. THE ERROR CARRIES THE VALUE now:
        // `Error::Usage` holds a `&'static str` and could only print the flag's grammar, which is
        // what a compose user saw when their file wrote a size kern did not parse. `Error::Cli`
        // carries an owned message and gets the same `--help` hint.
        let bad = parse(&["box".into(), "x".into(), "--memory".into(), "nope".into()]);
        match bad {
            Err(Error::Cli(msg)) => {
                assert!(
                    msg.contains("'nope'"),
                    "the message must quote the value: {msg}"
                );
                assert!(
                    msg.contains("mem_limit"),
                    "and say a compose file reaches it: {msg}"
                );
            }
            other => panic!("a malformed --memory must be refused with the value named: {other:?}"),
        }
        // A BARE NUMBER IS BYTES, and a cap of 64 bytes cannot start a box. MEASURED before this
        // refusal existed: `--memory 64` exits 137 in 3 ms on every box, with kern's own OOM message
        // advising a bigger cap - so a reader who writes `128` next gets the identical failure, and the
        // output never mentions the unit. The refusal names it.
        for v in ["64", "4096", "65536", "131071"] {
            match parse(&["box".into(), "x".into(), "--memory".into(), v.into()]) {
                Err(Error::Cli(msg)) => {
                    assert!(msg.contains(v), "the message must quote the value: {msg}");
                    assert!(
                        msg.contains("BARE NUMBER IS BYTES"),
                        "and name the actual mistake: {msg}"
                    );
                    assert!(msg.contains("64m"), "and show the unit it wants: {msg}");
                }
                other => panic!("--memory {v} (bytes) must be refused: {other:?}"),
            }
        }
        // POSITIVE CONTROL, and it is what keeps this from becoming docker's 6 MiB minimum: every cap
        // at or above the floor still parses, including the 384 KiB at which a real shell was measured
        // to run and the bare byte counts a compose file writes.
        for (v, want) in [
            ("131072", 131_072_u64),
            ("393216", 393_216),
            ("384k", 384 * 1024),
            ("268435456", 268_435_456),
            ("512m", 512 * 1024 * 1024),
        ] {
            let cmd = parse(&["box".into(), "x".into(), "--memory".into(), v.into()])
                .map(|p| p.1)
                .unwrap_or_else(|e| panic!("--memory {v} must be accepted: {e:?}"));
            assert!(
                matches!(cmd, Command::BoxRun { memory: Some(m), .. } if m == want),
                "--memory {v} must parse to {want} bytes"
            );
        }
        // And the floor is not applied to sizes that are legitimately small: a 64 KiB tmpfs or
        // shm-size is a size, not a cap, and only a CAP is impossible at that value.
        assert!(parse(&[
            "box".into(),
            "x".into(),
            "--shm-size".into(),
            "65536".into()
        ])
        .is_ok());
        // `--ip` IS REFUSED AT THE BOUNDARY, WITH THE VALUE AND ITS ORIGIN NAMED. The value comes
        // from a compose file's `ipv4_address:` far more often than from a keyboard, so an error
        // that only printed the flag's grammar would be addressed to the wrong person.
        match parse(&[
            "box".into(),
            "x".into(),
            "--ip".into(),
            "172.28.1.999".into(),
        ]) {
            Err(Error::Cli(msg)) => {
                assert!(msg.contains("'172.28.1.999'"), "quote the value: {msg}");
                assert!(
                    msg.contains("ipv4_address"),
                    "name where it comes from: {msg}"
                );
            }
            other => panic!("a malformed --ip must be refused with the value named: {other:?}"),
        }
        // A good one parses, repeats, and de-duplicates: a service on two networks may name the
        // same address twice and the box has no use for it twice.
        let (_, cmd) = parse(&[
            "box".into(),
            "x".into(),
            "--image".into(),
            "alpine".into(),
            "--ip".into(),
            "172.28.1.10".into(),
            "--ip".into(),
            "10.5.0.7".into(),
            "--ip".into(),
            "172.28.1.10".into(),
        ])
        .expect("parses");
        match cmd {
            Command::BoxRun { net_ips, .. } => assert_eq!(
                net_ips,
                vec![
                    "172.28.1.10"
                        .parse::<std::net::Ipv4Addr>()
                        .expect("literal"),
                    "10.5.0.7".parse::<std::net::Ipv4Addr>().expect("literal"),
                ]
            ),
            other => panic!("expected BoxRun, got {other:?}"),
        }
        // `--pod-bridge` IS AN ADDRESS AND A PREFIX, refused at the boundary like every other
        // network value. A box that reached the sandbox with a malformed one would fail where
        // nothing can point at the flag.
        match parse(&[
            "box".into(),
            "x".into(),
            "--pod-bridge".into(),
            "10.89.0.2".into(),
        ]) {
            Err(Error::Cli(msg)) => assert!(msg.contains("10.89.0.2"), "{msg}"),
            other => panic!("an address with no prefix must be refused: {other:?}"),
        }
        for bad in ["10.89.0.2/31", "10.89.0.2/7", "nope/24", "10.89.0.2/x"] {
            assert!(
                matches!(
                    parse(&["box".into(), "x".into(), "--pod-bridge".into(), bad.into()]),
                    Err(Error::Cli(_))
                ),
                "{bad} must be refused"
            );
        }
        let (_, cmd) = parse(&[
            "box".into(),
            "x".into(),
            "--image".into(),
            "alpine".into(),
            "--pod-bridge".into(),
            "10.89.0.2/24".into(),
        ])
        .expect("parses");
        match cmd {
            Command::BoxRun { pod_bridges, .. } => assert_eq!(
                pod_bridges,
                vec![kern_isolation::BridgeAttach {
                    ip: "10.89.0.2".parse().expect("literal"),
                    prefix: 24,
                    bridge: 0,
                }]
            ),
            other => panic!("expected BoxRun, got {other:?}"),
        }
        // One `--pod-bridge` per network, each naming its bridge with `@<n>`; two on one bridge is
        // a contradiction and is refused.
        let (_, two) = parse(&[
            "box".into(),
            "x".into(),
            "--image".into(),
            "alpine".into(),
            "--pod-bridge".into(),
            "10.89.0.2/24".into(),
            "--pod-bridge".into(),
            "172.30.0.5/16@1".into(),
        ])
        .expect("parses");
        match two {
            Command::BoxRun { pod_bridges, .. } => assert_eq!(
                pod_bridges
                    .iter()
                    .map(|b| (b.ip.to_string(), b.prefix, b.bridge))
                    .collect::<Vec<_>>(),
                vec![
                    ("10.89.0.2".to_string(), 24, 0),
                    ("172.30.0.5".to_string(), 16, 1)
                ]
            ),
            other => panic!("expected BoxRun, got {other:?}"),
        }
        assert!(parse(&[
            "box".into(),
            "x".into(),
            "--image".into(),
            "alpine".into(),
            "--pod-bridge".into(),
            "10.89.0.2/24@1".into(),
            "--pod-bridge".into(),
            "10.89.0.3/24@1".into(),
        ])
        .is_err());
        // A flag with NO value at all is still the flag's own usage error: there is no value to name.
        assert!(matches!(
            parse(&["box".into(), "x".into(), "--memory".into()]),
            Err(Error::Usage(_))
        ));
        assert!(matches!(
            parse(&["box".into(), "x".into(), "--cpus".into(), "0".into()]),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn box_apparmor_name_is_validated_at_the_cli_edge() {
        // The CLI never passes through the SDK bindings, so it enforces the SAME charset here
        // (mirrors `APPARMOR_RE`): a valid name reaches the parsed command trimmed and verbatim.
        let (_, cmd) = parse(&[
            "box".into(),
            "x".into(),
            "--apparmor".into(),
            "  kern-demo.deny_1  ".into(),
        ])
        .unwrap();
        assert!(
            matches!(cmd, Command::BoxRun { apparmor: Some(p), .. } if p == "kern-demo.deny_1"),
            "a valid profile name is accepted, trimmed"
        );

        // The validator on the vectors that matter: letters/digits/`._-` (not leading `-`),
        // 1..=128 bytes. A space/`=`/newline would otherwise reach the registry record's `key=value`
        // line format; an unloadable name would start the box only to fail the transition later.
        for ok in [
            "a".to_string(),
            "_x".into(),
            ".x".into(),
            "K3rn-d.e_m-o".into(),
            "a".repeat(128),
        ] {
            assert!(valid_apparmor_name(&ok), "should accept {ok:?}");
        }
        for bad in [
            "".to_string(),
            "-x".into(),
            "a b".into(),
            "a=b".into(),
            "a\nb".into(),
            "a\tb".into(),
            "a/b".into(),
            "a".repeat(129),
        ] {
            assert!(!valid_apparmor_name(&bad), "should reject {bad:?}");
        }

        // End to end: a bad name is a usage error, never a silently-accepted profile the box would
        // later fail to enter.
        for bad in ["a b", ""] {
            assert!(
                matches!(
                    parse(&["box".into(), "x".into(), "--apparmor".into(), bad.into()]),
                    Err(Error::Usage(_))
                ),
                "parse must reject --apparmor {bad:?}"
            );
        }
    }

    /// Two box ports with no host port written are two ports of the host, each picked at start.
    #[test]
    fn two_ports_with_no_host_number_are_not_a_duplicate() {
        let run = |a: &str, b: &str| {
            parse(&["box", "x", "-p", a, "-p", b].map(String::from)).map(|(_, c)| match c {
                Command::BoxRun { ports, .. } => ports.iter().filter(|p| !p.implicit).count(),
                _ => 0,
            })
        };
        assert_eq!(run("80", "81").ok(), Some(2));
        assert_eq!(run("127.0.0.1::80", "127.0.0.1::81").ok(), Some(2));
        for (a, b) in [
            ("8080:80", "8080:81"),
            ("80", "80"),
            ("9000-9003:80", "9000-9003:81"),
        ] {
            assert!(run(a, b).is_err(), "{a} and {b}");
        }
    }

    #[test]
    fn box_publish_ports() {
        let (_, cmd) = parse(&[
            "box".into(),
            "x".into(),
            "-p".into(),
            "8080:80".into(), // default → 0.0.0.0 and its IPv6 twin, tcp
            "-p".into(),
            "0.0.0.0:443:443".into(), // explicit all-interfaces
            "-p".into(),
            "53:53/udp".into(), // explicit udp
        ])
        .unwrap();
        let Command::BoxRun { ports, .. } = cmd else {
            panic!("expected BoxRun")
        };
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        const ANY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        const ANY6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let pm = |bind, implicit, host, box_port, udp| kern_isolation::PortMap {
            bind,
            implicit,
            host,
            box_port,
            udp,
            host_pool: None,
        };
        assert_eq!(
            ports,
            vec![
                pm(ANY, false, 8080, 80, false),
                pm(ANY6, true, 8080, 80, false),
                pm(ANY, false, 443, 443, false),
                pm(ANY, false, 53, 53, true),
                pm(ANY6, true, 53, 53, true),
            ]
        );
        // Malformed mappings are usage errors, never silently dropped.
        for bad in ["abc", "80:0", "999.0.0.1:8080:80"] {
            assert!(
                matches!(
                    parse(&["box".into(), "x".into(), "-p".into(), bad.to_string()]),
                    Err(Error::Usage(_))
                ),
                "-p {bad}"
            );
        }
        // IPv6 addresses are accepted as Docker accepts them, and the one Docker refuses (`::H:B`,
        // address `:`) is refused as an invalid address rather than as a typo in the ports.
        for v6 in [
            "[::1]:8080:80",
            "[::]:443:443/udp",
            "::1:8080:80",
            ":8080:80",
        ] {
            assert!(
                parse(&["box".into(), "x".into(), "-p".into(), v6.to_string()]).is_ok(),
                "-p {v6}"
            );
        }
        assert!(matches!(
            parse(&["box".into(), "x".into(), "-p".into(), "::443:443".into()]),
            Err(Error::Usage(m)) if m.contains("invalid IP address")
        ));
        assert!(matches!(
            parse(&["box".into(), "x".into(), "-p".into(), "abc".into()]),
            Err(Error::Usage(m)) if !m.contains("invalid IP address")
        ));
        // The same host address+port can't map to two box ports (would silently fail to bind twice).
        assert!(matches!(
            parse(&[
                "box".into(),
                "x".into(),
                "-p".into(),
                "19000:80".into(),
                "-p".into(),
                "19000:81".into(),
            ]),
            Err(Error::Usage(_))
        ));
        // …but the same port on DIFFERENT bind addresses is fine.
        assert!(parse(&[
            "box".into(),
            "x".into(),
            "-p".into(),
            "127.0.0.1:19000:80".into(),
            "-p".into(),
            "0.0.0.0:19000:81".into(),
        ])
        .is_ok());
        // …and TCP + UDP on the SAME host port is fine (the DNS shape): they are separate host ports,
        // so the duplicate check must key on protocol, not just address+port.
        assert!(parse(&[
            "box".into(),
            "x".into(),
            "-p".into(),
            "53:53/tcp".into(),
            "-p".into(),
            "53:53/udp".into(),
        ])
        .is_ok());
        // Same proto twice on one host port is still a duplicate.
        assert!(matches!(
            parse(&[
                "box".into(),
                "x".into(),
                "-p".into(),
                "53:53/udp".into(),
                "-p".into(),
                "53:54/udp".into(),
            ]),
            Err(Error::Usage(_))
        ));
    }

    /// `-t` ALLOCATES A PTY AND `-i` DOES NOT, which is Docker's split and was not kern's.
    ///
    /// The two used to set the same flag, so `-i` reached for a pseudo-terminal. MEASURED against a
    /// running box before the fix: `kern exec -i box cat < file` never returned (killed at 120 s)
    /// and wrote `line1\r\nline2\r\n` plus the echo of its own input - the line discipline adding
    /// carriage returns, echoing, and never seeing the EOF a redirected file cannot send. That is
    /// the exact shape of `docker exec -i <c> psql … < seed.sql`, which is how database seeding is
    /// written everywhere.
    #[test]
    fn t_allocates_a_pty_and_i_only_keeps_stdin() {
        for f in ["-it", "-ti", "-t", "--tty"] {
            let (_, cmd) = parse(&["box".into(), "x".into(), f.to_string()]).unwrap();
            assert!(matches!(cmd, Command::BoxRun { tty: true, .. }), "flag {f}");
            let (_, cmd) = parse(&["exec".into(), "x".into(), f.to_string()]).unwrap();
            assert!(matches!(cmd, Command::Exec { tty: true, .. }), "exec {f}");
        }
        // `-i` IS ACCEPTED AND ALLOCATES NOTHING: stdin is inherited either way, so the flag names
        // what already happens and a redirected file reaches the workload byte for byte.
        for f in ["-i", "--interactive"] {
            let (_, cmd) = parse(&["box".into(), "x".into(), f.to_string()]).unwrap();
            assert!(
                matches!(cmd, Command::BoxRun { tty: false, .. }),
                "box {f} must not allocate a PTY"
            );
            let (_, cmd) = parse(&["exec".into(), "x".into(), f.to_string()]).unwrap();
            assert!(
                matches!(cmd, Command::Exec { tty: false, .. }),
                "exec {f} must not allocate a PTY"
            );
        }
        // `-i -t` written apart is still both, which is what a script that spells them out types.
        let (_, cmd) = parse(&["exec".into(), "x".into(), "-i".into(), "-t".into()]).unwrap();
        assert!(matches!(cmd, Command::Exec { tty: true, .. }));
        // off by default, on both verbs
        let (_, cmd) = parse(&["box".into(), "x".into()]).unwrap();
        assert!(matches!(cmd, Command::BoxRun { tty: false, .. }));
        let (_, cmd) = parse(&["exec".into(), "x".into()]).unwrap();
        assert!(matches!(cmd, Command::Exec { tty: false, .. }));
    }

    /// `-dit` AND ITS KIN ARE DOCKER'S CLUSTERS of `-d`, `-i` and `-t`, read as the three flags (a
    /// detached box `kern attach` enters); after `--` the same letters are the command's.
    #[test]
    fn short_clusters_of_d_i_t_are_their_flags() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        for (f, d, i, t) in [
            ("-dit", true, true, true),
            ("-itd", true, true, true),
            ("-di", true, true, false),
            ("-dt", true, false, true),
            ("-it", false, true, true),
        ] {
            let (_, cmd) = p(&["box", "x", f, "--image", "alpine"]).unwrap();
            match cmd {
                Command::BoxRun {
                    detached,
                    interactive,
                    tty,
                    ..
                } => assert_eq!((detached, interactive, tty), (d, i, t), "{f}"),
                other => panic!("{f}: {other:?}"),
            }
        }
        let (_, cmd) = p(&["box", "x", "--image", "alpine", "--", "ls", "-dit"]).unwrap();
        assert!(
            matches!(cmd, Command::BoxRun { ref command, detached: false, .. } if command.last().map(String::as_str) == Some("-dit")),
            "after `--` the letters are the command's"
        );
    }

    /// `--network <name>` IS A POD JOIN, and it used to be a usage error.
    ///
    /// `docker run --rm --network <stack-net> <img> <cmd>` is how a one-off talks to a running stack
    /// (generate a token, seed a database, run a migration), and kern answered
    /// `--network <host|none>`, a usage line naming neither of the two joinable things it has. A
    /// stack brought up by `kern compose` IS a pod, so the name joins it; whether the name exists is
    /// decided at bring-up, where the registry is already being read, and is measured against a live
    /// pod rather than asserted here.
    /// `logs --no-color` and `up --no-color` are accepted, as Docker accepts them: kern never colours
    /// its output, and refusing the flag stopped CI scripts that pass it.
    #[test]
    fn compose_accepts_no_color() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        assert!(p(&["compose", "f.yml", "logs", "--no-color"]).is_ok());
        assert!(p(&["compose", "f.yml", "up", "-d", "--no-color"]).is_ok());
    }

    /// A box named as the SDKs name theirs keeps no network unless it asks: the SDKs up to 0.3.0
    /// relied on that for `network=False`. Any other box gets the NAT, and an SDK box that asks
    /// gets what it asks.
    #[test]
    fn an_sdk_named_box_that_asks_no_network_has_none() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let net = |a: &[&str]| match p(a).unwrap().1 {
            Command::BoxRun {
                net_none,
                share_net,
                ..
            } => (net_none, share_net),
            _ => panic!("not a box"),
        };
        assert_eq!(
            net(&["box", "pysbx-0123456789ab", "--image", "alpine"]),
            (true, false)
        );
        assert_eq!(
            net(&["box", "jssbx-0123456789ab", "--image", "alpine"]),
            (true, false)
        );
        assert_eq!(
            net(&["box", "kern-sbx-k0", "--image", "alpine"]),
            (true, false)
        );
        assert_eq!(
            net(&["box", "pysbx-0123456789ab", "--image", "alpine", "--net"]),
            (false, true)
        );
        assert_eq!(net(&["box", "web", "--image", "alpine"]), (false, false));
    }

    #[test]
    fn a_network_name_is_carried_as_a_pod_join() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let (_, cmd) = p(&["box", "x", "--image", "alpine", "--network", "mystack"]).unwrap();
        match cmd {
            Command::BoxRun { pod, share_net, .. } => {
                assert_eq!(pod.as_deref(), Some("mystack"));
                assert!(!share_net, "a named network is not the host's network");
            }
            other => panic!("expected BoxRun, got {other:?}"),
        }
        // `container:<box>` is Docker's other meaning of the flag: that box's network, never a pod.
        let (_, cmd) = p(&[
            "box",
            "x",
            "--image",
            "alpine",
            "--network",
            "container:vpn",
        ])
        .unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun { ref net_container, pod: None, .. } if net_container.as_deref() == Some("vpn")
        ));
        assert!(p(&["box", "x", "--image", "alpine", "--network", "container:"]).is_err());
        // `--pod` is the same slot, so the two spellings cannot diverge.
        let (_, cmd) = p(&["box", "x", "--image", "alpine", "--pod", "mystack"]).unwrap();
        assert!(matches!(cmd, Command::BoxRun { pod: Some(ref n), .. } if n == "mystack"));

        // THE TWO WORDS STILL MEAN WHAT THEY MEANT, and `none` especially: a Docker user's isolation
        // request must never fall through to sharing the host's network.
        let (_, cmd) = p(&["box", "x", "--image", "alpine", "--network", "host"]).unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                share_net: true,
                ..
            }
        ));
        let (_, cmd) = p(&["box", "x", "--image", "alpine", "--network", "none"]).unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                share_net: false,
                pod: None,
                ..
            }
        ));
        // A FLAG IS NOT A NETWORK NAME: `--network --detach` must be a usage error, not a box that
        // tries to join a pod called `--detach` while `--detach` is silently eaten.
        assert!(p(&["box", "x", "--image", "alpine", "--network", "-d"]).is_err());
        assert!(p(&["box", "x", "--image", "alpine", "--network"]).is_err());
    }

    #[test]
    fn box_privileged_flag_parses_and_defaults_off() {
        let (_, cmd) = parse(&["box".into(), "x".into(), "--privileged".into()]).unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                privileged: true,
                ..
            }
        ));
        // off by default - nesting stays blocked unless explicitly requested
        let (_, cmd) = parse(&["box".into(), "x".into()]).unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                privileged: false,
                ..
            }
        ));
    }

    #[test]
    fn box_require_limits_and_allow_uncapped_parse_default_off() {
        // --require-limits parses, off by default.
        let (_, cmd) = parse(&["box".into(), "x".into(), "--require-limits".into()]).unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                require_limits: true,
                allow_uncapped: false,
                ..
            }
        ));
        // --allow-uncapped parses, off by default.
        let (_, cmd) = parse(&["box".into(), "x".into(), "--allow-uncapped".into()]).unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                allow_uncapped: true,
                require_limits: false,
                ..
            }
        ));
        // Neither set on a bare box: current best-effort behaviour is preserved.
        let (_, cmd) = parse(&["box".into(), "x".into()]).unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                require_limits: false,
                allow_uncapped: false,
                ..
            }
        ));
        // The contradiction (both set, in any flag/env combination) is rejected in `build_spec` on the
        // resolved values, not at parse - see `commands::limit_policy_tests`.
    }

    #[test]
    fn box_security_profile_parses_untrusted_and_rejects_unknown() {
        let (_, cmd) = parse(&[
            "box".into(),
            "x".into(),
            "--security-profile".into(),
            "untrusted".into(),
        ])
        .unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                security_profile: Some(commands::SecurityProfile::Untrusted),
                ..
            }
        ));
        // None by default: no profile is applied unless asked.
        let (_, cmd) = parse(&["box".into(), "x".into()]).unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                security_profile: None,
                ..
            }
        ));
        // A closed set: an unknown name is a usage error that names the accepted value.
        let err = parse(&[
            "box".into(),
            "x".into(),
            "--security-profile".into(),
            "paranoid".into(),
        ])
        .unwrap_err();
        assert!(
            matches!(&err, Error::Usage(m) if m.contains("untrusted")),
            "unknown profile must be a usage error naming `untrusted`, got {err:?}"
        );
    }

    #[test]
    fn box_security_profile_untrusted_rejects_cap_add_all() {
        // `--cap-add ALL` negates the profile's cap-drop: a box labelled untrusted that holds every
        // capability is a contradiction, rejected by name (flag-only, so parse is the complete site).
        let err = parse(&[
            "box".into(),
            "x".into(),
            "--security-profile".into(),
            "untrusted".into(),
            "--cap-add".into(),
            "ALL".into(),
        ])
        .unwrap_err();
        assert!(
            matches!(&err, Error::Usage(m) if m.contains("cancels") && m.contains("untrusted")),
            "cap-add ALL under the profile must be a usage error, got {err:?}"
        );
        // Case-insensitive on the cap name.
        assert!(parse(&[
            "box".into(),
            "x".into(),
            "--security-profile".into(),
            "untrusted".into(),
            "--cap-add".into(),
            "all".into(),
        ])
        .is_err());
        // A SPECIFIC `--cap-add` under the profile is fine: it overrides ONE cap, not the whole drop.
        let (_, cmd) = parse(&[
            "box".into(),
            "x".into(),
            "--security-profile".into(),
            "untrusted".into(),
            "--cap-add".into(),
            "NET_BIND_SERVICE".into(),
        ])
        .unwrap();
        assert!(matches!(
            cmd,
            Command::BoxRun {
                security_profile: Some(commands::SecurityProfile::Untrusted),
                ..
            }
        ));
        // `--cap-add ALL` WITHOUT the profile stays valid (no contradiction).
        let ok = parse(&["box".into(), "x".into(), "--cap-add".into(), "ALL".into()]);
        assert!(ok.is_ok());
        // Evasion D1: `CAP_ALL` is NOT the special `ALL` token; it resolves as a capability NAME, which
        // is unknown, so it is rejected downstream in `caps::resolve` (an error either way, no silent
        // cap-add-all). `ALL,NET_ADMIN` is one unknown name, likewise rejected. Neither slips through.
        assert!(parse(&[
            "box".into(),
            "x".into(),
            "--security-profile".into(),
            "untrusted".into(),
            "--cap-add".into(),
            "CAP_ALL".into(),
        ])
        .and_then(|(_, c)| match c {
            Command::BoxRun { cap_add, .. } => crate::caps::resolve(&cap_add, &[]).map(|_| ()),
            _ => Ok(()),
        })
        .is_err());
    }

    #[test]
    fn box_security_profile_untrusted_rejects_privileged() {
        // D8: `--privileged` relaxes the seccomp filter the profile tightens - a contradiction on the
        // same axis, rejected by name like `--cap-add ALL`.
        let err = parse(&[
            "box".into(),
            "x".into(),
            "--security-profile".into(),
            "untrusted".into(),
            "--privileged".into(),
        ])
        .unwrap_err();
        assert!(
            matches!(&err, Error::Usage(m) if m.contains("privileged") && m.contains("contradictory")),
            "privileged under the profile must be a usage error, got {err:?}"
        );
        // `--privileged` alone stays valid.
        assert!(parse(&["box".into(), "x".into(), "--privileged".into()]).is_ok());
    }

    /// `kern limit` is gone (0.61.0): it answers with systemd's line for the command it was given,
    /// and with a placeholder when none was.
    #[test]
    fn kern_limit_is_refused_with_the_systemd_line() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        match p(&["limit", "--memory", "256m", "--", "echo", "hi"]) {
            Err(Error::Cli(m)) => {
                assert!(m.contains("removed in kern 0.61.0"), "{m}");
                assert!(
                    m.contains(
                        "systemd-run --user --scope -p MemoryMax=1G -p CPUQuota=200% -- echo hi"
                    ),
                    "{m}"
                );
            }
            other => panic!("kern limit must be refused: {other:?}"),
        }
        match p(&["limit"]) {
            Err(Error::Cli(m)) => assert!(m.contains("-- <command>"), "{m}"),
            other => panic!("kern limit must be refused: {other:?}"),
        }
    }

    /// A value-OPTIONAL `box` flag takes the next word only when it is one, in `kern run` as in
    /// `kern box`: a bare `--restart` before another flag or the image eats neither, and Docker's
    /// `on-failure:N` is `on-failure` with `--restart-max N`. MEASURED before: `kern run --restart
    /// --restart-max 3 alpine sh` ran `3` as the image, and `--restart on-failure:3` was refused.
    #[test]
    fn run_and_box_read_an_optional_flag_value_alike() {
        use commands::RestartPolicy;
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let restart_of = |a: &[&str]| match p(a) {
            Ok((
                _,
                Command::BoxRun {
                    image,
                    command,
                    restart,
                    restart_max,
                    ..
                },
            )) => Some((image, command, restart, restart_max)),
            _ => None,
        };
        let sh = vec!["sh".to_string()];
        let alpine = Some("alpine:3.21".to_string());
        for argv in [
            &[
                "run",
                "--restart",
                "--restart-max",
                "3",
                "alpine:3.21",
                "sh",
            ][..],
            &["run", "--restart", "on-failure:3", "alpine:3.21", "sh"],
            &["run", "--restart=on-failure:3", "alpine:3.21", "sh"],
            &[
                "box",
                "b",
                "--restart",
                "on-failure:3",
                "--image",
                "alpine:3.21",
                "--",
                "sh",
            ],
        ] {
            assert_eq!(
                restart_of(argv),
                Some((alpine.clone(), sh.clone(), RestartPolicy::OnFailure, 3)),
                "{argv:?}"
            );
        }
        // A bare `--restart` before the image is on-failure, and the image stays the image.
        assert_eq!(
            restart_of(&["run", "--restart", "alpine:3.21", "sh"]),
            Some((alpine.clone(), sh.clone(), RestartPolicy::OnFailure, 0))
        );
        assert_eq!(
            restart_of(&["run", "--restart", "always", "alpine:3.21", "sh"]),
            Some((alpine.clone(), sh.clone(), RestartPolicy::Always, 0))
        );
        assert!(matches!(
            p(&["run", "--restart", "on-failure:x", "alpine:3.21"]),
            Err(Error::Usage(_))
        ));
        // A bare `--net` before another flag shares the host's network and leaves that flag alone.
        let Ok((
            _,
            Command::BoxRun {
                image,
                share_net,
                memory,
                ..
            },
        )) = p(&["run", "--net", "--memory", "64m", "alpine:3.21"])
        else {
            panic!("--net before another flag")
        };
        assert_eq!(image, alpine);
        assert!(share_net && memory == Some(64 * 1024 * 1024));
    }

    /// `kern run` IS `kern box` in `docker run`'s shape: the options are box's (short ones with a
    /// value included), a `vcpu:` profile is a profile, the first other word is the image and
    /// everything after it the command, flags included; `--image` as an option leaves no image
    /// word. `container run` is the same verb.
    #[test]
    fn run_is_box_in_docker_runs_shape() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let Ok((
            _,
            Command::BoxRun {
                name,
                image,
                command,
                rm,
                env,
                memory,
                profiles,
                ..
            },
        )) = p(&[
            "run",
            "--rm",
            "-e",
            "X=1",
            "--name",
            "w",
            "-m",
            "64m",
            "vcpu:heavy",
            "alpine:3.21",
            "sh",
            "-c",
            "echo --not-a-flag",
        ])
        else {
            panic!("run must parse as a box")
        };
        assert_eq!(name, "w");
        assert_eq!(image.as_deref(), Some("alpine:3.21"));
        assert_eq!(command, ["sh", "-c", "echo --not-a-flag"]);
        assert!(rm && env == ["X=1"] && memory == Some(64 * 1024 * 1024));
        assert_eq!(profiles, ["vcpu:heavy"]);
        let Ok((
            _,
            Command::BoxRun {
                image,
                command,
                name,
                ..
            },
        )) = p(&["run", "-p", "8080:80", "-v", "/a:/b", "nginx"])
        else {
            panic!("run with short value flags")
        };
        assert!(
            image.as_deref() == Some("nginx") && command.is_empty() && name.starts_with("box-")
        );
        let Ok((_, Command::BoxRun { command, .. })) = p(&["run", "alpine", "--version"]) else {
            panic!("a flag after the image is the command's")
        };
        assert_eq!(command, ["--version"]);
        let Ok((_, Command::BoxRun { image, command, .. })) =
            p(&["run", "--image", "alpine", "echo", "hi"])
        else {
            panic!("--image as an option")
        };
        assert!(image.as_deref() == Some("alpine") && command == ["echo", "hi"]);
        assert_eq!(
            format!(
                "{:?}",
                p(&["container", "run", "--rm", "alpine", "true"])
                    .map(|(_, c)| c)
                    .ok()
            )
            .replace(char::is_numeric, ""),
            format!(
                "{:?}",
                p(&["run", "--rm", "alpine", "true"]).map(|(_, c)| c).ok()
            )
            .replace(char::is_numeric, ""),
        );
    }

    /// `kern run`'s old forms answer with systemd's line and the command already written for it:
    /// options then `--` (no image), a path where the image goes; and nothing at all is a usage.
    #[test]
    fn run_s_old_forms_point_at_systemd() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        for old in [
            &["run", "--", "sh", "-c", "echo $HOME"][..],
            &["run", "--memory", "1g", "--", "sh", "-c", "echo $HOME"],
        ] {
            match p(old) {
                Err(Error::Cli(m)) => assert!(
                    m.contains("systemd-run --user --scope -p MemoryMax=1G -p CPUQuota=200% -- sh -c 'echo $HOME'"),
                    "{m}"
                ),
                other => panic!("{old:?} must point at systemd: {other:?}"),
            }
        }
        match p(&["run", "./job.sh", "x"]) {
            Err(Error::Cli(m)) => assert!(m.contains("CPUQuota=200% -- ./job.sh x"), "{m}"),
            other => panic!("a path is not an image: {other:?}"),
        }
        assert!(matches!(p(&["run"]), Err(Error::Usage(_))));
        assert!(matches!(p(&["run", "-d"]), Err(Error::Usage(_))));
    }

    /// The match arms of [`parse_box`], read out of this file's own source, with whether each one
    /// consumes the next argument.
    ///
    /// The parser spells that consumption one way, `i += 1` inside the arm, which is what makes the
    /// derivation possible at all. Nested matches (`Some("host") =>`) and guards (`Some(v) if …`)
    /// do not start with a string literal, so they are not arms for this purpose.
    #[cfg(test)]
    fn parse_box_arms() -> Vec<(Vec<String>, bool)> {
        let src = include_str!("cli.rs");
        let start = src.find("fn parse_box").expect("parse_box exists");
        let rest = &src[start..];
        let end = rest[12..]
            .find("\nfn ")
            .map(|i| i + 12)
            .unwrap_or(rest.len());
        let body = &rest[..end];

        let mut arms: Vec<(usize, Vec<String>)> = Vec::new();
        let mut offset = 0usize;
        for line in body.lines() {
            let t = line.trim();
            if t.starts_with('"') {
                if let Some(cut) = t.find("=>") {
                    let head = &t[..cut];
                    let flags: Vec<String> = head
                        .split('"')
                        .skip(1)
                        .step_by(2)
                        .map(|s| s.to_string())
                        .collect();
                    if !flags.is_empty() {
                        arms.push((offset, flags));
                    }
                }
            }
            offset += line.len() + 1;
        }
        let mut out = Vec::new();
        for (i, (pos, flags)) in arms.iter().enumerate() {
            let next = arms.get(i + 1).map(|(p, _)| *p).unwrap_or(body.len());
            let takes = body[*pos..next].contains("i += 1");
            out.push((flags.clone(), takes));
        }
        out
    }

    /// ⛔ THE TWO LISTS BEHIND `--flag=value` ARE RE-DERIVED HERE, both ways.
    ///
    /// [`split_equals_flags`] may only split a flag that takes a value: splitting a boolean would
    /// put its value where the box NAME is read and start a box called `true`, which is a silent
    /// misparse and worse than the error it replaces. So a flag that stops taking a value, or a new
    /// flag that takes one, has to fail HERE rather than in somebody's terminal.
    #[test]
    fn every_value_flag_really_takes_a_value_and_every_boolean_really_does_not() {
        let arms = parse_box_arms();
        assert!(
            arms.len() > 40,
            "the arm extraction found {} arms, so it stopped working and this test proves nothing",
            arms.len()
        );
        let long = |f: &String| f.starts_with("--") && f.len() > 2;

        let derived_value: Vec<String> = arms
            .iter()
            .filter(|(_, takes)| *takes)
            .flat_map(|(fs, _)| fs.iter().filter(|f| long(f)).cloned())
            .collect();
        let derived_bool: Vec<String> = arms
            .iter()
            .filter(|(_, takes)| !*takes)
            .flat_map(|(fs, _)| fs.iter().filter(|f| long(f)).cloned())
            .collect();

        for f in &derived_value {
            assert!(
                VALUE_FLAGS.contains(&f.as_str()),
                "{f} takes a value in the parser and is missing from VALUE_FLAGS, so --{}=x \
                 would not be split",
                f.trim_start_matches('-')
            );
        }
        for f in VALUE_FLAGS {
            assert!(
                derived_value.iter().any(|d| d == f),
                "VALUE_FLAGS names {f}, which the parser does not read a value for: splitting it \
                 would hand the value to the next positional"
            );
        }
        for f in &derived_bool {
            if *f == "--" {
                continue;
            }
            assert!(
                NO_VALUE_FLAGS.contains(&f.as_str()),
                "{f} takes no value and is missing from NO_VALUE_FLAGS, so {f}=x would say \
                 'unknown flag' about a flag that exists"
            );
        }
        for f in NO_VALUE_FLAGS {
            assert!(
                derived_bool.iter().any(|d| d == f),
                "NO_VALUE_FLAGS names {f}, which the parser DOES read a value for"
            );
        }
    }

    /// THE GATE AND THE PARSER MUST AGREE ABOUT `--flag=value`, in both directions.
    ///
    /// The gate refuses the attached form by default, and the comment on it carries the measurement
    /// that bought that rule: `kern images --json=1` was accepted at the gate, ignored by the
    /// parser, and printed the human table with exit 0 to a script asking for JSON. That must not
    /// come back. What changed is that five parsers now honour the form for their value-taking
    /// flags, so for those the gate has to let it through or it contradicts them.
    #[test]
    fn the_gate_accepts_the_attached_form_only_where_the_parser_splits_it() {
        // PULL: its parser splits `--dest=` and `--platform=`, so the gate must pass them.
        for arg in ["--dest=/tmp/x", "--platform=linux/amd64"] {
            assert!(
                reject_unknown_flags_attached(
                    "pull",
                    &["pull", arg, "alpine"],
                    &["--dest", "--platform", "--quiet", "-q"],
                    PULL_VALUE_FLAGS,
                )
                .is_ok(),
                "{arg} is honoured by the pull parser and must pass the gate"
            );
        }
        // AND A FLAG THAT IS NOT IN THE ATTACHED LIST IS STILL REFUSED, even on the same verb: the
        // parser reads `--quiet` as a boolean, so `--quiet=1` would be accepted here and ignored
        // there, which is the whole defect this gate exists to prevent.
        assert!(
            reject_unknown_flags_attached(
                "pull",
                &["pull", "--quiet=1", "alpine"],
                &["--dest", "--platform", "--quiet", "-q"],
                PULL_VALUE_FLAGS,
            )
            .is_err(),
            "--quiet=1 is not honoured by the parser and must not pass"
        );
        // AND THE DEFAULT IS UNCHANGED for every verb that passes no attached list: these two are
        // the cases the comment on the gate was written for.
        for (verb, arg, allowed) in [
            ("images", "--json=1", &["--json"][..]),
            ("gc", "--images=no", &["--images"][..]),
        ] {
            assert!(
                reject_unknown_flags(verb, &[verb, arg], allowed).is_err(),
                "{verb} {arg} must stay refused: its parser does not read the attached form"
            );
        }
    }

    /// WHAT THE SPLIT DOES AND WHAT IT REFUSES TO TOUCH.
    ///
    /// MEASURED 2026-11-12 before it existed: `--memory=512m`, `--env=A=1`, `--pids-limit=64`,
    /// `--gpus=1` and `--gpus=all` each answered "unknown flag (see --help)" while the same flag
    /// with a space worked, and NVIDIA's Triton quickstart is written `--gpus=1 --shm-size=1g`.
    #[test]
    fn the_equals_form_is_split_and_the_workloads_own_arguments_are_not() {
        fn v<'a>(args: &[&'a str]) -> Vec<&'a str> {
            split_equals_flags(args, VALUE_FLAGS, NO_VALUE_FLAGS).expect("accepted")
        }

        assert_eq!(
            v(&["box", "x", "--memory=512m"]),
            vec!["box", "x", "--memory", "512m"]
        );
        // THE VALUE'S OWN `=` SURVIVES, because the split is on the FIRST one only.
        assert_eq!(
            v(&["box", "x", "--env=A=1"]),
            vec!["box", "x", "--env", "A=1"]
        );
        assert_eq!(
            v(&["box", "x", "--device=nvidia.com/gpu=0"]),
            vec!["box", "x", "--device", "nvidia.com/gpu=0"]
        );
        // ⛔ NOTHING AFTER `--`: past the separator a token that looks like a flag is the
        // workload's argument, and splitting it would change the program's own command line.
        //
        // THE TOKEN AFTER `--` MUST ITSELF START WITH `--`, or this case proves nothing. The first
        // version used `echo --env=A=1`, one argument beginning with "echo", which the function
        // skips on the "not a flag" branch before the separator is ever consulted: deleting the
        // `after_dd` guard left this test GREEN. These arguments ARE flag-shaped.
        assert_eq!(
            v(&["box", "x", "--rm", "--", "sh", "-c", "echo --env=A=1"]),
            vec!["box", "x", "--rm", "--", "sh", "-c", "echo --env=A=1"]
        );
        assert_eq!(
            v(&["box", "x", "--", "python3", "--env=A=1", "--memory=512m"]),
            vec!["box", "x", "--", "python3", "--env=A=1", "--memory=512m"],
            "a workload argument that IS a known flag with a value must survive untouched"
        );
        // And a boolean-shaped one after the separator must not be refused either: it is not a
        // flag of kern's at all down there.
        assert_eq!(
            v(&["box", "x", "--", "myprog", "--rm=true"]),
            vec!["box", "x", "--", "myprog", "--rm=true"]
        );
        // A flag nobody has is left exactly as written, so the unknown-flag message still quotes
        // what was typed.
        assert_eq!(
            v(&["box", "x", "--nonesuch=1"]),
            vec!["box", "x", "--nonesuch=1"]
        );
        // A SHORT FLAG IS NOT THE LONG FORM'S SHAPE: `-m=512m` is not a spelling docker takes
        // either, and splitting it would invent one.
        assert_eq!(v(&["box", "x", "-m=512m"]), vec!["box", "x", "-m=512m"]);
        // AND A BOOLEAN IS REFUSED BY NAME rather than split or called unknown.
        let err = split_equals_flags(&["box", "x", "--rm=true"], VALUE_FLAGS, NO_VALUE_FLAGS)
            .expect_err("must refuse");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("--rm"),
            "the refusal must name the flag: {msg}"
        );
        assert!(
            msg.contains("takes no value"),
            "and say what is wrong with it: {msg}"
        );
    }

    // `--mount` is a TRANSLATION into `-v`/`--tmpfs`, so what it must be pinned against is the spec
    // string it produces: if the two ever stopped agreeing, a `--mount` and the `-v` it is
    // documented to equal would resolve differently and nothing else would notice.
    #[test]
    fn mount_spec_translates_to_the_volume_flag() {
        let v = |s: &str| parse_mount_spec(s).unwrap();
        // The two `-v` shapes, by both key spellings Docker accepts.
        // THE FIELDS, not a `src:dst` string: the string is what destroyed a source with a `:`.
        let bind = |src: &str, dst: &str, ro: bool| MountSpec::Bind {
            source: src.into(),
            target: dst.into(),
            read_only: ro,
        };
        assert_eq!(
            v("type=bind,src=/srv/app,dst=/app"),
            bind("/srv/app", "/app", false)
        );
        assert_eq!(
            v("type=bind,source=/srv/app,target=/app"),
            bind("/srv/app", "/app", false)
        );
        assert_eq!(
            v("type=volume,src=data,destination=/data"),
            MountSpec::Volume {
                source: "data".into(),
                target: "/data".into(),
                read_only: false,
            }
        );
        // `type=` DEFAULTS to volume, as Docker's does.
        assert_eq!(
            v("src=data,dst=/data"),
            MountSpec::Volume {
                source: "data".into(),
                target: "/data".into(),
                read_only: false,
            }
        );
        // Read-only, in all three spellings, and `readonly=false` is an explicit NO.
        for ro in ["ro", "readonly", "readonly=true", "read-only"] {
            assert_eq!(
                v(&format!("type=bind,src=/a,dst=/b,{ro}")),
                bind("/a", "/b", true),
                "{ro} should be read-only"
            );
        }
        assert_eq!(
            v("type=bind,src=/a,dst=/b,readonly=false"),
            bind("/a", "/b", false),
            "readonly=false must NOT make the mount read-only"
        );
        // tmpfs is the other flag, and `--tmpfs`'s own `path[:size]` grammar.
        assert_eq!(v("type=tmpfs,dst=/run"), MountSpec::Tmpfs("/run".into()));
        assert_eq!(
            v("type=tmpfs,dst=/run,tmpfs-size=64m"),
            MountSpec::Tmpfs("/run:64m".into())
        );
    }

    // THE CSV GRAMMAR, every rule measured on Docker 29.1.3 and asserted in both directions. The
    // toggler this replaced answered the first case with a DIFFERENT PATH and accepted the next
    // four, so three of these are refusals kern was not making and one is a silent misread.
    #[test]
    fn a_quoted_mount_field_reads_back_as_one_field_whatever_the_path_holds() {
        // The build step writes its binds with `quoted_mount_field`; a path with a comma, a quote or
        // a `src=` inside must come back as the ONE field it was, never as a second `src=`.
        let src = r#"/ctx/p,src=/home/alex"#;
        let dst = r#"/x"y,readonly"#;
        let spec = format!(
            "type=bind,{},{}",
            crate::commands::quoted_mount_field("src", src),
            crate::commands::quoted_mount_field("dst", dst)
        );
        assert_eq!(
            csv_fields(&spec).unwrap_or_default(),
            vec![
                "type=bind".to_string(),
                format!("src={src}"),
                format!("dst={dst}")
            ]
        );
    }

    #[test]
    fn csv_fields_follows_the_reference_grammar() {
        let f = |s: &str| csv_fields(s);
        let ok = |s: &str| f(s).unwrap_or_else(|_| vec!["<ERR>".into()]);
        // Plain fields.
        assert_eq!(ok("a,b,c"), vec!["a", "b", "c"]);
        // A quoted field carries the separator, and the quotes are not part of the value.
        assert_eq!(ok(r#"a,"b,c",d"#), vec!["a", "b,c", "d"]);
        assert_eq!(ok(r#""a","b""#), vec!["a", "b"]);
        // `""` INSIDE A QUOTED FIELD IS ONE LITERAL QUOTE. This is the case that silently changed
        // the mounted path: the toggler produced `ab`.
        assert_eq!(ok(r#""a""b""#), vec![r#"a"b"#]);
        assert_eq!(ok(r#""src=/d/a""b""#), vec![r#"src=/d/a"b"#]);
        // A quoted field may be empty, and a doubled quote may be the whole value.
        assert_eq!(ok(r#""""#), vec![""]);
        assert_eq!(ok(r#""""""#), vec!["\""]);
        // Empty fields are PRODUCED here and refused by the caller, which knows what a field must
        // look like; this function is only the quoting grammar.
        assert_eq!(ok("a,,b"), vec!["a", "", "b"]);
        assert_eq!(ok("a,"), vec!["a", ""]);
        assert_eq!(ok(""), vec![""]);
        // THE FOUR REFUSALS.
        assert!(f(r#""a"junk"#).is_err(), "text after a closing quote");
        assert!(f(r#""a"#).is_err(), "quote never closed");
        assert!(
            f(r#""a,b"#).is_err(),
            "quote never closed, separator inside"
        );
        assert!(f(r#"a"b"#).is_err(), "bare quote in an unquoted field");
        assert!(f(r#"a,b"c"#).is_err(), "bare quote in a later field");
        // Non-ASCII survives: the scan is by char, so a multi-byte path cannot be split mid-char.
        assert_eq!(ok("src=/d/caffè,dst=/m"), vec!["src=/d/caffè", "dst=/m"]);
        assert_eq!(
            ok(r#""src=/d/caffè,x",dst=/m"#),
            vec!["src=/d/caffè,x", "dst=/m"]
        );
    }

    // The key is case-insensitive and the `type` value with it; a PATH is not, on every filesystem
    // this runs on. Measured: `TYPE=BIND,SRC=/d,DST=/m` mounts on the reference and kern refused it
    // as an unknown key.
    #[test]
    fn mount_keys_are_case_insensitive_but_paths_are_not() {
        // THE FIELDS, not a `src:dst` string: the string is what destroyed a source with a `:`.
        let bind = |src: &str, dst: &str, ro: bool| MountSpec::Bind {
            source: src.into(),
            target: dst.into(),
            read_only: ro,
        };
        assert_eq!(
            parse_mount_spec("TYPE=BIND,SRC=/A,DST=/b").unwrap(),
            bind("/A", "/b", false),
            "the key folds, the path does not"
        );
        assert_eq!(
            parse_mount_spec("Type=Bind,Source=/A,Target=/b,ReadOnly=TRUE").unwrap(),
            bind("/A", "/b", true)
        );
        // An empty field is a typo, in either position.
        assert!(parse_mount_spec("type=bind,,src=/a,dst=/b").is_err());
        assert!(parse_mount_spec("type=bind,src=/a,dst=/b,").is_err());
        assert!(parse_mount_spec("").is_err());
    }

    // CSV, NOT `split(',')`. The reference implementation parses this value as CSV, so a field may
    // quote itself to carry a comma; MEASURED on Docker 29.1.3, `--mount 'type=bind,"src=/a,b",
    // dst=/x'` is accepted there. kern split on every comma and answered the generic usage error,
    // so a path with a comma could not be mounted through this flag at all.
    #[test]
    fn mount_spec_parses_quoted_fields() {
        // THE FIELDS, not a `src:dst` string: the string is what destroyed a source with a `:`.
        let bind = |src: &str, dst: &str, ro: bool| MountSpec::Bind {
            source: src.into(),
            target: dst.into(),
            read_only: ro,
        };
        assert_eq!(
            parse_mount_spec(r#"type=bind,"src=/tmp/a,b",dst=/x"#).unwrap(),
            bind("/tmp/a,b", "/x", false)
        );
        // The quote wraps the whole `key=value`, so it is stripped before the `=` split.
        assert_eq!(
            parse_mount_spec(r#""type=bind","source=/a","target=/b""#).unwrap(),
            bind("/a", "/b", false)
        );
        // An unquoted comma still separates: the quoting must not swallow ordinary specs.
        assert_eq!(
            parse_mount_spec("type=bind,src=/a,dst=/b,ro").unwrap(),
            bind("/a", "/b", true)
        );
        // And the NEGATIVE: a comma inside quotes is NOT a separator, so this is one field with a
        // bad key rather than two fields, and it is refused instead of half-parsed.
        assert!(parse_mount_spec(r#"type=bind,"nope=/a,dst=/b""#).is_err());
    }

    // THE READ-ONLY VALUE, WHICH WAS A SILENT BYPASS. Comparing against the literal `true` meant
    // `readonly=1` produced a WRITABLE mount and no error: the flag that asks for less privilege
    // silently granted more. Measured against Docker 29.1.3, value by value.
    #[test]
    fn mount_readonly_parses_the_whole_boolean_set() {
        let ro = |v: &str| {
            parse_mount_spec(&format!("type=bind,src=/a,dst=/b,{v}")).map(|m| {
                m == MountSpec::Bind {
                    source: "/a".into(),
                    target: "/b".into(),
                    read_only: true,
                }
            })
        };
        // Read-only, every spelling the reference honours.
        for v in [
            "ro",
            "readonly",
            "readonly=1",
            "readonly=t",
            "readonly=TRUE",
            "readonly=true",
        ] {
            assert!(ro(v).unwrap(), "{v} must be read-only");
        }
        // THE NEGATIVES: an explicit false must not become read-only.
        for v in [
            "readonly=0",
            "readonly=f",
            "readonly=FALSE",
            "readonly=false",
        ] {
            assert!(!ro(v).unwrap(), "{v} must NOT be read-only");
        }
        // AND THE REFUSAL: a value outside the set is refused, never read as writable. The
        // reference errors on `readonly=yes` too.
        for v in ["readonly=yes", "readonly=no", "readonly=2", "ro=maybe"] {
            assert!(ro(v).is_err(), "{v} must be refused, not read as writable");
        }
        // A read-only TMPFS is honoured by the reference and has no form in `--tmpfs`, so it is
        // refused rather than dropped.
        assert!(parse_mount_spec("type=tmpfs,dst=/x,readonly").is_err());
        assert!(parse_mount_spec("type=tmpfs,dst=/x").is_ok());
        // An anonymous volume is a real Docker shape kern has no answer for.
        assert!(parse_mount_spec("type=volume,dst=/data").is_err());
    }

    // `-q` PRINTS THE REFERENCE AND NOTHING ELSE. Measured: the reference prints one line with the
    // resolved ref and no status word, on a miss and a hit alike. The flag must reach the command
    // as a fact, because the decision it drives is two files away.
    #[test]
    fn pull_quiet_reaches_the_command() {
        let quiet_of = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            match parse(&owned).map(|(_, c)| c) {
                Ok(Command::Pull { quiet, .. }) => quiet,
                other => panic!("expected Pull, got {other:?}"),
            }
        };
        assert!(quiet_of(&["pull", "--quiet", "alpine"]));
        assert!(quiet_of(&["pull", "-q", "alpine"]));
        assert!(quiet_of(&["pull", "alpine", "-q"]));
        // THE NEGATIVE: without the flag the orientation lines stay, which is what a person wants.
        assert!(!quiet_of(&["pull", "alpine"]));
    }

    // `--mount type=bind` REFUSES A MISSING SOURCE WHERE `-v` CREATES IT, and that distinction is
    // the whole reason the named form exists. Measured on Docker 29.1.3: `-v /tmp/typo:/m` creates
    // the directory and runs; `--mount type=bind,src=/tmp/typo,dst=/m` fails. kern created it and
    // started a box whose mount was empty, which is exactly the typo `--mount` is reached for.
    //
    // ⚠️ AN EARLIER ROUND "FALSIFIED" THIS REPORT AND WAS WRONG. It probed `/nonexistent-xyz`,
    // directly under `/`, where kern cannot create anything, and read the resulting refusal as a
    // policy decision. It was a permission failure wearing a policy's clothes. The probe has to be
    // somewhere the process CAN write, or it measures the filesystem instead of the code.
    #[test]
    fn mount_bind_requires_its_source_to_exist_where_v_would_create_it() {
        let run = |flag: &str, spec: &str| {
            let owned: Vec<String> = ["box", "w", "--image", "alpine", flag, spec, "--", "true"]
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            parse(&owned)
        };
        let missing = format!("{}/kern-mount-probe-absent", std::env::temp_dir().display());
        assert!(
            !std::path::Path::new(&missing).exists(),
            "the probe path must not exist"
        );
        // WRITABLE PARENT: the refusal here is the policy, not the filesystem.
        assert!(
            run("--mount", &format!("type=bind,src={missing},dst=/m")).is_err(),
            "--mount must refuse a missing bind source"
        );
        // THE NEGATIVE, and the half that must NOT change: `-v` still accepts it, because creating
        // a missing source is what `-v` means on every runtime.
        assert!(
            run("-v", &format!("{missing}:/m")).is_ok(),
            "-v must keep accepting a missing source"
        );
        // A source that DOES exist passes `--mount`, or the check is just a blanket refusal.
        let there = std::env::temp_dir();
        assert!(
            run(
                "--mount",
                &format!("type=bind,src={},dst=/m", there.display())
            )
            .is_ok(),
            "--mount must accept a source that is there"
        );
        // And a named volume is not a path, so it is not subject to the check at all.
        assert!(run("--mount", "type=volume,src=data,dst=/m").is_ok());
    }

    // THE POSITIONAL MUST NOT BE A FLAG'S VALUE. `images --filter dangling=false alpine` listed
    // the entire cache, silently, because the scan stopped at the first bare token instead of
    // skipping past the flag that consumed it.
    #[test]
    fn images_positional_survives_a_flag_before_it() {
        let filters = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            parse(&owned).map(|(_, c)| match c {
                Command::Images { filters, .. } => filters,
                other => panic!("expected Images, got {other:?}"),
            })
        };
        let has_ref = |args: &[&str]| {
            filters(args)
                .unwrap()
                .iter()
                .any(|(k, v)| k == "reference" && v == "alpine")
        };
        assert!(has_ref(&["images", "alpine"]));
        assert!(has_ref(&["images", "--filter", "dangling=false", "alpine"]));
        assert!(has_ref(&["images", "--format", "{{.Tag}}", "alpine"]));
        assert!(has_ref(&["images", "alpine", "--format", "{{.Tag}}"]));
        // THE NEGATIVES: a flag's value is never mistaken for the positional, and two names are
        // two listings.
        assert!(!filters(&["images", "--format", "{{.Tag}}"])
            .unwrap()
            .iter()
            .any(|(k, _)| k == "reference"));
        assert!(parse(&["images", "alpine", "nginx"].map(String::from)).is_err());
        assert!(
            parse(&["images", "alpine", "--filter", "reference=nginx"].map(String::from)).is_err()
        );
    }

    // Flag-first is an order the reference accepts, and the bare scan read the TEMPLATE as the
    // network: `network inspect -f '{{.Name}}' proxy` inspected a network called `{{.Name}}`.
    #[test]
    fn network_inspect_name_survives_a_flag_before_it() {
        let name_of = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            parse(&owned).map(|(_, c)| match c {
                Command::NetworkInspect { name, .. } => name,
                other => panic!("expected NetworkInspect, got {other:?}"),
            })
        };
        for args in [
            vec!["network", "inspect", "proxy", "-f", "{{.Name}}"],
            vec!["network", "inspect", "-f", "{{.Name}}", "proxy"],
            vec!["network", "inspect", "--format", "{{.Name}}", "proxy"],
            vec!["network", "inspect", "--json", "proxy"],
        ] {
            assert_eq!(name_of(&args).unwrap(), "proxy", "{args:?}");
        }
        // THE NEGATIVE: with only a flag and its value, there is no network named and it is a
        // usage error rather than an inspection of the template.
        assert!(name_of(&["network", "inspect", "-f", "{{.Name}}"]).is_err());
    }

    // `--rm` and `--restart` are a contradiction, and until this check both applied: a box
    // supervised to restart forever AND asked to leave no trace of having exited. The reference
    // implementation refuses the pair; kern printed `restart=always - survives reboot`.
    #[test]
    fn rm_and_restart_are_refused_together() {
        let cmd = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            parse(&owned).map(|(_, c)| c)
        };
        assert!(cmd(&[
            "box",
            "w",
            "-d",
            "--rm",
            "--restart",
            "always",
            "--image",
            "alpine",
            "--",
            "true"
        ])
        .is_err());
        assert!(cmd(&[
            "box",
            "w",
            "-d",
            "--rm",
            "--restart",
            "on-failure",
            "--image",
            "alpine",
            "--",
            "true"
        ])
        .is_err());
        // THE NEGATIVES, so the refusal is not just "anything with --rm": each alone is fine, and
        // `--restart no` is the absence of a policy rather than one.
        assert!(cmd(&["box", "w", "--rm", "--image", "alpine", "--", "true"]).is_ok());
        assert!(cmd(&[
            "box",
            "w",
            "-d",
            "--restart",
            "always",
            "--image",
            "alpine",
            "--",
            "true"
        ])
        .is_ok());
        assert!(cmd(&[
            "box",
            "w",
            "--rm",
            "--restart",
            "no",
            "--image",
            "alpine",
            "--",
            "true"
        ])
        .is_ok());
    }

    // A BARE KEY is a label with an empty value, measured on the reference implementation
    // (`--label noequals` renders `{"noequals":""}`). kern refused it while citing a rule it
    // attributed to Docker, and Docker has no such rule.
    #[test]
    fn label_accepts_a_bare_key_and_refuses_an_empty_one() {
        let labels_of = |arg: &str| {
            let owned: Vec<String> = ["box", "w", "--label", arg, "--image", "alpine"]
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            parse(&owned).map(|(_, c)| match c {
                Command::BoxRun { labels, .. } => labels,
                other => panic!("expected BoxRun, got {other:?}"),
            })
        };
        assert_eq!(labels_of("noequals").unwrap(), vec!["noequals".to_string()]);
        assert_eq!(labels_of("a=b,c=d").unwrap(), vec!["a=b,c=d".to_string()]);
        // THE NEGATIVES: an empty key names nothing and no filter can match it.
        assert!(labels_of("=v").is_err());
        assert!(labels_of("").is_err());
    }

    // THE REFUSALS, which are the reason this is a parser and not a `split(',')`. Each of these
    // would otherwise start a box whose mounts are not the ones the caller wrote.
    #[test]
    fn mount_spec_refuses_what_it_cannot_translate_faithfully() {
        for bad in [
            // A `bind` whose source is a bare name: `-v data:/app` is a NAMED VOLUME, so this would
            // silently mount an empty auto-created directory instead of the caller's data.
            "type=bind,src=data,dst=/app",
            // And the mirror: a `volume` whose source is a path would become a bind mount.
            "type=volume,src=/srv/data,dst=/data",
            // A typo'd key would parse as a mount with no destination at all.
            "type=bind,src=/a,dest=/b",
            // Missing halves.
            "type=bind,src=/a",
            "type=bind,dst=/b",
            "",
            // A tmpfs has no source, and a size belongs only to a tmpfs.
            "type=tmpfs,src=/a,dst=/b",
            "type=bind,src=/a,dst=/b,tmpfs-size=64m",
            // An unknown type.
            "type=nfs,src=/a,dst=/b",
        ] {
            assert!(
                parse_mount_spec(bad).is_err(),
                "--mount {bad:?} should be refused, not translated"
            );
        }
        // DOCKER'S OTHER KEYS ARE REFUSED BY NAME, NOT BY THE TYPO ERROR. Each is valid where it
        // was copied from and kern has no knob behind it; a mount option silently dropped is one
        // the caller believes is in force. The test that matters is that the message NAMES the
        // key, because the generic grammar dump was already a refusal and was not an answer.
        for key in [
            "bind-propagation=rslave",
            "bind-nonrecursive=true",
            "volume-nocopy=true",
            "volume-driver=local",
            "volume-opt=o=bind",
            "tmpfs-mode=1777",
            "consistency=cached",
            "volume-label=a=b",
        ] {
            let name = key.split('=').next().unwrap();
            let err = parse_mount_spec(&format!("type=bind,src=/a,dst=/b,{key}"))
                .expect_err("must be refused");
            assert!(
                format!("{err}").contains(name),
                "the refusal of {key:?} must name {name:?}, got: {err}"
            );
        }
        // AND THE NEGATIVE: a genuine typo still gets the grammar, which is what a typo needs.
        let typo = parse_mount_spec("type=bind,src=/a,dest=/b").expect_err("must be refused");
        assert!(
            format!("{typo}").contains("type=bind|volume|tmpfs"),
            "a typo should get the grammar, got: {typo}"
        );
    }

    // `--name` is the SAME field as the positional name, and the parser must treat it as one: both
    // spellings land in the same place, and a command line carrying both is refused.
    #[test]
    fn name_flag_is_the_positional_name() {
        let named = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            parse(&owned).map(|(_, c)| match c {
                Command::BoxRun { name, .. } => name,
                other => panic!("expected BoxRun, got {other:?}"),
            })
        };
        assert_eq!(
            named(&["box", "--name", "web", "--image", "alpine", "--", "true"]).unwrap(),
            "web"
        );
        assert_eq!(
            named(&["box", "web", "--image", "alpine", "--", "true"]).unwrap(),
            "web"
        );
        assert!(
            named(&["box", "web", "--name", "api", "--image", "alpine", "--", "true"]).is_err(),
            "the positional name and --name are one field; both is a contradiction"
        );
    }

    // `image <sub>` is a REWRITE onto the verb kern already has, so what must hold is that it
    // reaches the SAME command the direct spelling reaches. If the two ever parsed differently,
    // there would be two grammars for one operation and only one of them under test.
    #[test]
    fn image_group_rewrites_onto_the_existing_verbs() {
        let cmd = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            parse(&owned).map(|(_, c)| format!("{c:?}"))
        };
        for (grouped, direct) in [
            (
                vec!["image", "inspect", "alpine"],
                vec!["inspect", "alpine"],
            ),
            (vec!["image", "ls", "--json"], vec!["images", "--json"]),
            (vec!["image", "rm", "alpine"], vec!["rmi", "alpine"]),
            (vec!["image", "pull", "alpine"], vec!["pull", "alpine"]),
            (vec!["image", "tag", "a", "b"], vec!["tag", "a", "b"]),
        ] {
            assert_eq!(
                cmd(&grouped).unwrap(),
                cmd(&direct).unwrap(),
                "`kern {}` must reach the same command as `kern {}`",
                grouped.join(" "),
                direct.join(" ")
            );
        }
        // `image prune` is NOT aliased onto `gc --images`: Docker prunes DANGLING images by
        // default and `gc --images` clears what no box references, which is a wider sweep. On a
        // verb whose whole risk is deleting too much, the nearest thing is not the same thing.
        assert!(cmd(&["image", "prune"]).is_err());
        assert!(cmd(&["image", "frobnicate"]).is_err());
        assert!(cmd(&["image"]).is_err());
    }

    /// `image history` is the image's own steps, its own command; `history <name>` (kern's recently
    /// run boxes) refuses the name and points at it.
    #[test]
    fn image_history_is_its_own_command_and_history_points_at_it() {
        let cmd = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            parse(&owned).map(|(_, c)| c)
        };
        assert!(matches!(
            cmd(&["image", "history", "--no-trunc", "alpine:3.20", "--json"]),
            Ok(Command::ImageHistory { image, json: true, no_trunc: true, quiet: false, platform: None })
                if image == "alpine:3.20"
        ));
        // `--platform`'s value is not the image.
        assert!(matches!(
            cmd(&["image", "history", "--platform", "linux/arm64", "alpine:3.20"]),
            Ok(Command::ImageHistory { image, platform: Some(p), .. })
                if image == "alpine:3.20" && p.arch == "arm64"
        ));
        assert!(matches!(
            cmd(&["image", "history", "-q", "a"]),
            Ok(Command::ImageHistory {
                quiet: true,
                json: false,
                ..
            })
        ));
        assert!(cmd(&["image", "history"]).is_err(), "no image");
        assert!(cmd(&["image", "history", "a", "b"]).is_err(), "two images");
        assert!(cmd(&["image", "history", "--format", "x", "a"]).is_err());
        match cmd(&["history", "alpine:3.20"]) {
            Err(Error::Cli(m)) => assert!(m.contains("kern image history alpine:3.20"), "{m}"),
            other => panic!("history <name> must be refused: {other:?}"),
        }
    }

    // `--rm` must reach the command as a FACT, because everything it does happens far from here:
    // the foreground sweep and the supervisor's skipped write both read this one field.
    #[test]
    fn rm_flag_reaches_the_command() {
        let rm_of = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            match parse(&owned).map(|(_, c)| c) {
                Ok(Command::BoxRun { rm, .. }) => rm,
                other => panic!("expected BoxRun, got {other:?}"),
            }
        };
        assert!(rm_of(&[
            "box", "w", "--rm", "--image", "alpine", "--", "true"
        ]));
        assert!(rm_of(&[
            "box", "w", "-d", "--rm", "--image", "alpine", "--", "true"
        ]));
        assert!(!rm_of(&["box", "w", "--image", "alpine", "--", "true"]));
    }

    // `network inspect` carries its name and its two output knobs. `-f` and `--format` are the same
    // field, as they are on `inspect`.
    #[test]
    fn network_inspect_parses_its_knobs() {
        let cmd = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            parse(&owned).map(|(_, c)| c)
        };
        assert!(matches!(
            cmd(&["network", "inspect", "proxy"]),
            Ok(Command::NetworkInspect { ref name, json: false, format: None }) if name == "proxy"
        ));
        assert!(matches!(
            cmd(&["network", "inspect", "proxy", "--json"]),
            Ok(Command::NetworkInspect { json: true, .. })
        ));
        for spelling in [["--format"], ["-f"]] {
            assert!(
                matches!(
                    cmd(&["network", "inspect", "proxy", spelling[0], "{{.Name}}"]),
                    Ok(Command::NetworkInspect { format: Some(ref f), .. }) if f == "{{.Name}}"
                ),
                "{} must carry the template",
                spelling[0]
            );
        }
        // A network is named, never defaulted: `network inspect` with nothing to inspect is a
        // usage error and not an inspection of some implicit network.
        assert!(cmd(&["network", "inspect"]).is_err());
    }

    // The 0.5 CPU/RAM knob set is frozen: `--cpuset-cpus` (pinning) and `--memory-swap-max` (swap
    // allowance) parse on `box` (and so on `run`), and Docker's `--memory-swap` (mem+swap total,
    // ambiguous on pure v2) is REJECTED, not silently aliased. These assert the surface stays put.
    #[test]
    fn cpu_ram_flag_freeze() {
        let (_, cmd) = parse(&[
            "box".into(),
            "x".into(),
            "--cpuset-cpus".into(),
            "0,2,4".into(),
            "--memory-swap-max".into(),
            "512m".into(),
        ])
        .unwrap();
        let Command::BoxRun {
            cpuset,
            memory_swap_max,
            ..
        } = cmd
        else {
            panic!("expected BoxRun")
        };
        assert_eq!(cpuset.as_deref(), Some("0,2,4"));
        assert_eq!(memory_swap_max, Some(512 * 1024 * 1024));

        // A cpuset list must be structurally valid: injection chars, non-numeric tokens, empty
        // tokens, dangling/reversed ranges are all refused at the parse boundary - so a typo can't
        // silently yield an unpinned box (and nothing arbitrary reaches the kernel's cpuset file).
        for bad in ["0;rm", "bad", "0-", "-", "1,,2", "3-1", "", "0-3-5", " 0"] {
            assert!(
                matches!(
                    parse(&["box".into(), "x".into(), "--cpuset-cpus".into(), bad.into(),]),
                    Err(Error::Usage(_))
                ),
                "cpuset {bad:?} must be rejected"
            );
        }
        // ...while the well-formed forms are accepted.
        for good in ["0", "0-3", "0,2,4", "1-2,5", "7"] {
            let (_, cmd) = parse(&[
                "box".into(),
                "x".into(),
                "--cpuset-cpus".into(),
                good.into(),
            ])
            .unwrap();
            assert!(
                matches!(cmd, Command::BoxRun { cpuset: Some(ref c), .. } if c == good),
                "cpuset {good:?} must parse"
            );
        }

        // Docker's `--memory-swap` is explicitly rejected (not aliased).
        assert!(matches!(
            parse(&[
                "box".into(),
                "x".into(),
                "--memory-swap".into(),
                "1g".into()
            ]),
            Err(Error::Usage(_))
        ));
    }

    /// `tag --platform`: its value is neither the source nor the destination.
    #[test]
    fn tag_takes_a_platform_whose_value_is_not_a_name() {
        let owned: Vec<String> = ["tag", "--platform", "linux/arm64", "a:1", "b:2"]
            .map(str::to_string)
            .to_vec();
        match parse(&owned).unwrap().1 {
            Command::Tag { src, dst, platform } => {
                assert_eq!((src.as_str(), dst.as_str()), ("a:1", "b:2"));
                assert_eq!(platform.map(|p| p.arch), Some("arm64".to_string()));
            }
            other => panic!("expected Tag, got {other:?}"),
        }
    }

    #[test]
    fn inspect_and_prune_parse() {
        // `inspect <name>` captures the name; `--json` is picked up regardless of position.
        assert_eq!(
            parse(&["inspect".into(), "web".into()]).unwrap().1,
            Command::Inspect {
                name: "web".into(),
                json: false,
                format: None,
                platform: None
            }
        );
        assert_eq!(
            parse(&["inspect".into(), "--json".into(), "web".into()])
                .unwrap()
                .1,
            Command::Inspect {
                name: "web".into(),
                json: true,
                format: None,
                platform: None
            }
        );
        // `--platform` takes a value, which is not the name; a bad one is refused.
        match parse(&[
            "inspect".into(),
            "--platform".into(),
            "linux/arm64".into(),
            "alpine:3.20".into(),
        ])
        .unwrap()
        .1
        {
            Command::Inspect { name, platform, .. } => {
                assert_eq!(name, "alpine:3.20");
                assert_eq!(platform.map(|p| p.arch), Some("arm64".to_string()));
            }
            other => panic!("expected Inspect, got {other:?}"),
        }
        assert!(parse(&[
            "inspect".into(),
            "--platform".into(),
            "a/b/c/d".into(),
            "x".into()
        ])
        .is_err());
        // Missing name → usage error (a lone `--json` is not a name).
        assert!(matches!(parse(&["inspect".into()]), Err(Error::Usage(_))));
        assert!(matches!(
            parse(&["inspect".into(), "--json".into()]),
            Err(Error::Usage(_))
        ));
        // `prune` takes no args.
        assert_eq!(parse(&["prune".into()]).unwrap().1, Command::Prune);
        // `load --from-docker` takes images, and only images.
        let p = |v: &[&str]| parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(matches!(
            p(&["load", "--from-docker", "a:1", "b:2"]).map(|r| r.1),
            Ok(Command::LoadFromDocker { images }) if images == ["a:1", "b:2"]
        ));
        assert!(p(&["load", "--from-docker"]).is_err());
        assert!(p(&["load", "--from-docker", "a", "-i", "f.tar"]).is_err());
        assert!(matches!(
            p(&["image", "load", "--from-docker", "a"]).map(|r| r.1),
            Ok(Command::LoadFromDocker { .. })
        ));
        // ...and refuses a name rather than sweeping every ended box for it.
        for verb in ["prune", "gc"] {
            match parse(&[verb.into(), "web".into()]) {
                Err(Error::Cli(m)) => assert!(m.contains("accepts no arguments ('web')"), "{m}"),
                other => panic!("{verb} web must be refused: {other:?}"),
            }
        }
    }

    /// `bench` was the one verb that neither refused an unknown flag nor carried `--bind-rootfs`
    /// through: it took the flag, dropped it, and printed an overlay number under a header naming
    /// the run the user asked for. On the Arduino UNO Q the overlay mount alone is 22 ms against
    /// 0.1 ms on x86, so the two paths are not close and the silence was worth ~20 ms of wrong
    /// answer. Asserted on the PARSED command rather than on the process output, because the old
    /// code also exited 0 for this invocation: only the parsed value distinguishes "accepted and
    /// honoured" from "accepted and discarded", which is the whole defect.
    #[test]
    fn bench_carries_bind_rootfs_and_refuses_unknown_flags() {
        let cmd = parse(&[
            "bench".into(),
            "--rootfs".into(),
            "/x".into(),
            "--bind-rootfs".into(),
        ])
        .unwrap()
        .1;
        assert_eq!(
            cmd,
            Command::Bench {
                rootfs: Some("/x".into()),
                image: None,
                bind_rootfs: true,
                count: 20,
                compare: None,
                json: false,
            }
        );
        // A comparison is asked by name, docker or podman, and nothing else.
        assert!(matches!(
            parse(&["bench".into(), "--image".into(), "alpine".into(), "--compare".into(), "docker".into()]),
            Ok((_, Command::Bench { compare: Some(ref t), .. })) if t == "docker"
        ));
        assert!(parse(&[
            "bench".into(),
            "--image".into(),
            "alpine".into(),
            "--compare".into(),
            "lxc".into()
        ])
        .is_err());

        // Absent means absent: the default must not quietly become the bind path either.
        let cmd = parse(&["bench".into(), "--rootfs".into(), "/x".into()])
            .unwrap()
            .1;
        assert!(matches!(
            cmd,
            Command::Bench {
                bind_rootfs: false,
                ..
            }
        ));

        // And a typo is refused rather than ignored, the rule the other verbs already follow.
        assert!(matches!(
            parse(&[
                "bench".into(),
                "--rootfs".into(),
                "/x".into(),
                "--bnid-rootfs".into()
            ]),
            Err(Error::Usage(_)) | Err(Error::Cli(_))
        ));
    }

    #[test]
    fn stop_takes_multiple_names_or_all() {
        // Multiple names are ALL captured (the old parser silently kept only the first).
        let cmd = parse(&["stop".into(), "a".into(), "b".into(), "c".into()])
            .unwrap()
            .1;
        assert_eq!(
            cmd,
            Command::Stop {
                names: vec!["a".into(), "b".into(), "c".into()],
                all: false,
                grace: None,
                kill: false,
            }
        );
        // `-t N` / `--timeout N` / `--timeout=N` / `--time N`: Docker's grace, on `stop` only.
        for args in [
            &["stop", "-t", "0", "web"][..],
            &["stop", "--timeout", "0", "web"][..],
            &["stop", "--timeout=0", "web"][..],
            &["stop", "web", "--time", "0"][..],
        ] {
            let v: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(
                parse(&v).unwrap().1,
                Command::Stop {
                    names: vec!["web".into()],
                    all: false,
                    grace: Some(0),
                    kill: false,
                },
                "{args:?}"
            );
        }
        assert!(parse(&["stop".into(), "-t".into(), "x".into(), "web".into()]).is_err());
        assert!(parse(&["kill".into(), "-t".into(), "0".into(), "web".into()]).is_err());
        // `--all` sets the flag; names may be empty.
        assert_eq!(
            parse(&["stop".into(), "--all".into()]).unwrap().1,
            Command::Stop {
                names: vec![],
                all: true,
                grace: None,
                kill: false,
            }
        );
        // Flags are not captured as names: `stop --all x` keeps all=true and name x.
        assert_eq!(
            parse(&["stop".into(), "--all".into(), "x".into()])
                .unwrap()
                .1,
            Command::Stop {
                names: vec!["x".into()],
                all: true,
                grace: None,
                kill: false,
            }
        );
    }

    /// The `--health-*` times and `--timeout` take kern's seconds or Docker's durations; a duration
    /// that is not a whole number of seconds is refused, not rounded.
    #[test]
    fn duration_flags_take_seconds_or_dockers_durations() {
        for (v, want) in [
            ("30", Some(30)),
            ("30s", Some(30)),
            ("1m30s", Some(90)),
            ("2h", Some(7200)),
            ("0", Some(0)),
            ("0s", Some(0)),
            ("1000ms", Some(1)),
            ("500ms", None),
            ("1.5s", None),
            ("x", None),
            ("-5", None),
            ("", None),
        ] {
            assert_eq!(secs_or_duration(v), want, "{v:?}");
        }
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        assert!(p(&[
            "run",
            "--health-cmd",
            "true",
            "--health-interval",
            "30s",
            "--health-timeout",
            "5s",
            "--health-start-period",
            "1m",
            "--timeout",
            "90s",
            "alpine:3.21"
        ])
        .is_ok());
        // THE CADENCE TAKES MILLISECONDS (`interval: 500ms` is common in compose files for
        // development); the other health times stay whole seconds.
        for (v, want) in [
            ("30", Some(30_000)),
            ("500ms", Some(500)),
            ("1s500ms", Some(1_500)),
            ("0.5s", Some(500)),
            ("x", None),
            ("-5", None),
        ] {
            assert_eq!(millis_or_duration(v), want, "{v:?}");
        }
        assert!(p(&[
            "run",
            "--health-cmd",
            "true",
            "--health-interval",
            "500ms",
            "--health-start-interval",
            "200ms",
            "alpine:3.21"
        ])
        .is_ok());
        assert!(p(&[
            "run",
            "--health-cmd",
            "true",
            "--health-interval",
            "0s",
            "alpine:3.21"
        ])
        .is_err());
    }

    /// `kill` IS DOCKER'S: the box killed at once (a stop with no grace), or with `-s` a signal
    /// to its init and nothing else. MEASURED before: it was `stop` under a second name, waiting the
    /// box's grace, and `-s` was refused.
    #[test]
    fn kill_is_dockers_kill_at_once_or_the_signal_named() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        let now = |names: &[&str], all: bool| Command::Stop {
            names: names.iter().map(|s| (*s).to_string()).collect(),
            all,
            grace: Some(0),
            kill: true,
        };
        for argv in [
            &["kill", "web"][..],
            &["kill", "-s", "KILL", "web"],
            &["kill", "--signal=SIGKILL", "web"],
            &["kill", "-s", "9", "web"],
        ] {
            assert_eq!(
                p(argv).map(|(_, c)| c).ok(),
                Some(now(&["web"], false)),
                "{argv:?}"
            );
        }
        assert_eq!(p(&["killall"]).map(|(_, c)| c).ok(), Some(now(&[], true)));
        assert_eq!(
            p(&["kill", "--all"]).map(|(_, c)| c).ok(),
            Some(now(&[], true))
        );
        for (argv, sig) in [
            (&["kill", "-s", "HUP", "web"][..], libc::SIGHUP),
            (&["kill", "--signal", "SIGUSR1", "web"], libc::SIGUSR1),
            (&["kill", "-s=TERM", "web"], libc::SIGTERM),
        ] {
            assert_eq!(
                p(argv).map(|(_, c)| c).ok(),
                Some(Command::Signal {
                    names: vec!["web".into()],
                    all: false,
                    signal: sig,
                }),
                "{argv:?}"
            );
        }
        for bad in [
            &["kill"][..],
            &["kill", "-s"],
            &["kill", "-s", "BOGUS", "web"],
            &["kill", "-t", "0", "web"],
        ] {
            assert!(p(bad).is_err(), "{bad:?} must be refused");
        }
        match p(&["compose", "f.yml", "kill", "-s", "HUP", "web"]) {
            Ok((
                _,
                Command::Compose {
                    action,
                    kill_signal,
                    ..
                },
            )) => {
                assert_eq!(action, commands::ComposeAction::Kill);
                assert_eq!(kill_signal, Some(libc::SIGHUP));
            }
            other => panic!("compose kill -s: {other:?}"),
        }
    }

    #[test]
    fn missing_required_args_are_usage_errors() {
        // `pull`/`compose`/`stop` without their argument → a usage error, not "not implemented".
        for argv in [vec!["pull"], vec!["compose"], vec!["stop"]] {
            let args: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
            assert!(matches!(parse(&args), Err(Error::Usage(_))), "{argv:?}");
        }
    }

    #[test]
    fn unknown_command_errors() {
        assert!(matches!(
            parse(&["frobnicate".into()]),
            Err(Error::UnknownCommand(_))
        ));
    }

    /// A command typed WITHOUT the `--` is the command, not silence.
    ///
    /// It used to be dropped: `kern exec box echo hi` parsed the words, discarded them, and the empty
    /// command then defaulted to an interactive shell - so the line printed nothing, exited 0, and
    /// read exactly like a command that had run and produced no output. Measured that way. This is the
    /// assertion that keeps the drop from coming back, and it covers the part that makes the feature
    /// usable rather than merely present: everything after the first word goes to the COMMAND, flags
    /// included, so `ls -la` reaches `ls` instead of failing on an unknown kern flag.
    #[test]
    fn exec_takes_the_command_with_or_without_the_separator() {
        let cases: [(&[&str], &[&str]); 5] = [
            (&["exec", "svc", "echo", "hi"], &["echo", "hi"]),
            (&["exec", "svc", "--", "echo", "hi"], &["echo", "hi"]),
            (&["exec", "svc", "ls", "-la"], &["ls", "-la"]),
            (
                &["exec", "svc", "-it", "sh", "-c", "id"],
                &["sh", "-c", "id"],
            ),
            (&["exec", "svc"], &[]), // no command at all is still the interactive default
        ];
        for (argv, want) in cases {
            let args: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
            match parse(&args).unwrap().1 {
                Command::Exec { name, command, .. } => {
                    assert_eq!(name, "svc", "{argv:?}");
                    assert_eq!(command, want, "{argv:?}");
                }
                other => panic!("expected Exec for {argv:?}, got {other:?}"),
            }
        }
    }

    /// `exec -u <user>` takes the next word whatever it looks like, refuses a missing or empty one
    /// rather than reading it as box root, and a `-u` AFTER the command belongs to the command:
    /// `kern exec box id -u` runs `id -u` as box root, which is what the same line does under docker.
    #[test]
    fn exec_parses_user_and_leaves_a_later_u_to_the_command() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        for (argv, want) in [
            (&["exec", "svc", "-u", "node", "id"][..], Some("node")),
            (
                &["exec", "svc", "--user", "1000:0", "--", "id"][..],
                Some("1000:0"),
            ),
            (&["exec", "-u", "node:staff", "svc"][..], Some("node:staff")),
            (&["exec", "svc", "id", "-u"][..], None),
            (&["exec", "svc", "--", "-u", "x"][..], None),
        ] {
            match p(argv).unwrap().1 {
                Command::Exec { name, user, .. } => {
                    assert_eq!(name, "svc", "{argv:?}");
                    assert_eq!(user.as_deref(), want, "{argv:?}");
                }
                other => panic!("expected Exec for {argv:?}, got {other:?}"),
            }
        }
        match p(&["exec", "svc", "id", "-u"]).unwrap().1 {
            Command::Exec { command, .. } => assert_eq!(command, vec!["id", "-u"]),
            other => panic!("expected Exec, got {other:?}"),
        }
        for argv in [&["exec", "svc", "-u"][..], &["exec", "svc", "-u", ""][..]] {
            assert!(
                matches!(p(argv), Err(Error::Usage(_))),
                "{argv:?} must be a usage error, not box root"
            );
        }
    }

    #[test]
    fn exec_parses_it_flag() {
        let argv: Vec<String> = ["exec", "svc", "-it", "--", "sh"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        match parse(&argv).unwrap().1 {
            Command::Exec {
                name, tty, command, ..
            } => {
                assert_eq!(name, "svc");
                assert!(tty, "-it should set tty");
                assert_eq!(command, vec!["sh".to_string()]);
            }
            other => panic!("expected Exec, got {other:?}"),
        }
        // Without -it, tty is false.
        let argv: Vec<String> = ["exec", "svc"].iter().map(|s| s.to_string()).collect();
        assert!(matches!(
            parse(&argv).unwrap().1,
            Command::Exec { tty: false, .. }
        ));
    }

    #[test]
    fn stats_captures_names_and_json() {
        // Regression: `stats <name>` used to drop the name and print every box.
        let p = |a: &[&str]| {
            parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap()
                .1
        };
        assert!(
            matches!(p(&["stats"]), Command::Stats { json: false, ref names } if names.is_empty())
        );
        match p(&["stats", "web", "db"]) {
            Command::Stats { json: false, names } => assert_eq!(names, vec!["web", "db"]),
            other => panic!("expected Stats, got {other:?}"),
        }
        match p(&["stats", "--json", "web"]) {
            Command::Stats { json: true, names } => assert_eq!(names, vec!["web"]),
            other => panic!("expected Stats, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod no_verb_swallows_a_flag_it_does_not_take {
    use super::*;

    fn parse_v(argv: &[&str]) -> Result<(GlobalOpts, Command), Error> {
        parse(&argv.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn a_typo_in_a_format_flag_is_refused_not_ignored() {
        // The shape that made this worth fixing: `--jsn` printed the human table and exited 0, so a
        // script that asked for JSON got prose with no way to notice.
        for argv in [
            vec!["ps", "--jsn"],
            vec!["images", "--jsonn"],
            vec!["stats", "--jso"],
            vec!["gc", "--image"],
            vec!["history", "--count", "5"],
            vec!["doctor", "--json"],
            vec!["info", "--verbose"],
            vec!["probe", "--all"],
            vec!["prune", "-f"],
            vec!["recover", "--dry-run"],
            // `top --json` is a flag since 2026-11-20; a misspelling of it is still refused.
            vec!["top", "--jsno"],
            vec!["top", "--json", "--stram"],
            vec!["validate", "--strict"],
            vec!["examples", "--toml"],
        ] {
            let r = parse_v(&argv);
            assert!(
                matches!(r, Err(Error::Cli(_))),
                "{argv:?} must be refused, got {r:?}"
            );
        }
    }

    #[test]
    fn every_flag_the_help_advertises_still_parses() {
        // The other half: a refusal that also refuses the real flags would be worse than the defect.
        for argv in [
            vec!["ps", "--json"],
            vec!["ps", "-q"],
            vec!["ps", "--quiet"],
            vec!["ps", "--filter", "name=x"],
            vec!["ps", "--format", "{{.Name}}"],
            vec!["images", "--json"],
            vec!["stats", "--json"],
            vec!["stats", "mybox"],
            vec!["history", "-n", "5"],
            // NOT `-n5`: the attached form was accepted by the flag check and then ignored by the
            // parser (`history -n 3` prints 3 rows, `history -n3` printed all of them). Asserting it
            // "must parse" was asserting that a silently-ignored flag is fine, which is the defect
            // this module exists to refuse. `-n 5` is the documented form and the one that works.
            vec!["gc", "--images"],
            vec!["validate", "/tmp/kern.toml"],
            vec!["doctor"],
            vec!["examples"],
        ] {
            let r = parse_v(&argv);
            assert!(r.is_ok(), "{argv:?} must still parse, got {r:?}");
        }
    }

    #[test]
    fn the_refusal_names_the_verb_and_lists_the_real_flags() {
        // The message must NAME the verb and the offending flag, and must NOT enumerate the allowed
        // list. That list is a hand-kept duplicate of what the parser accepts; printing it states, to
        // the user, as a fact, what the verb takes - and if it ever omits a spelling the parser
        // honours, the message does not merely refuse it, it asserts the verb has no such flag.
        // `--help` is generated from the parser and cannot drift. This test used to assert the
        // OPPOSITE (that the message listed --json, -q, --filter, --format), which enshrined the
        // defect: it would have passed against a message that lied.
        let Err(Error::Cli(msg)) = parse_v(&["ps", "--nope"]) else {
            panic!("ps --nope was not refused");
        };
        assert!(msg.starts_with("ps:"), "does not name the verb: {msg}");
        assert!(
            msg.contains("--nope"),
            "does not name the offending flag: {msg}"
        );
        assert!(
            msg.contains("--help"),
            "does not point at the one source that cannot drift: {msg}"
        );
        for f in ["--json", "-q", "--filter", "--format"] {
            assert!(
                !msg.contains(f),
                "the message enumerates {f} from the hand-kept list: {msg}"
            );
        }
        let Err(Error::Cli(msg)) = parse_v(&["examples", "--nope"]) else {
            panic!("examples --nope was not refused");
        };
        assert!(
            msg.contains("--help"),
            "the no-flag verb must point at --help too: {msg}"
        );
    }
}
