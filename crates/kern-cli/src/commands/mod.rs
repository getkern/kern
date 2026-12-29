//! Subcommand implementations. One responsibility per function; the roadmap splits each verb
//! (box/run/pull/compose) into its own module here as the surface grows.

use crate::error::Error;
use crate::registry;
use crate::sandbox::SandboxCtx;
use kern_common::{json_str, BoxName};
use kern_isolation::{
    exec_in_box, run_in_sandbox_with, MountMode, OverlayDirs, SandboxSpec, UidRange, Volume,
};
use std::io::IsTerminal;
use std::path::PathBuf;

/// A copy of `s` with ANSI escape sequences and control characters removed.
///
/// One pass, one allocation, and it does not need to know the palette: a CSI sequence is `ESC [`
/// followed by parameter/intermediate bytes and terminated by a final byte in `@`..`~`, and any
/// other `ESC x` form is two bytes. Anything a palette can produce is covered, so this cannot go
/// stale when a colour is added.
///
/// Deliberately not `ui::scrub`: scrub DELETES the ESC and leaves the `[1m` tail as printable text,
/// which is right for its job (an error message must not repaint a terminal, and what remains is
/// inert) and wrong for matching, where the residue is indistinguishable from content.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            match it.next() {
                // CSI (`ESC [ … final`) and OSC (`ESC ] … BEL/ST`): consume up to the terminator.
                // Every colour kern emits is a CSI SGR, so this is the branch that matters.
                Some('[') => {
                    for n in it.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&n) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    for n in it.by_ref() {
                        // BEL, or the ST introducer whose ESC was already eaten by this loop.
                        if n == '\u{7}' || n == '\\' {
                            break;
                        }
                    }
                }
                // Charset designation (`ESC ( B`, `ESC ) 0`, …): one intermediate, one final. Nothing
                // in kern emits these; they are handled because leaving the final byte behind turns
                // an escape into a stray letter that reads as content, which is the failure mode this
                // whole function exists to avoid.
                Some('(') | Some(')') | Some('*') | Some('+') | Some('#') => {
                    let _ = it.next();
                }
                // Any other two-byte form (`ESC 7`, `ESC =`, …) is fully consumed by the `next()`
                // above. Out of scope, and stated rather than assumed: a form not listed here loses
                // its ESC and keeps its payload.
                Some(_) | None => {}
            }
            continue;
        }
        if !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// Bare `kern`: a short, friendly banner - the logo, the tagline, and the handful of commands most
/// people reach for first. The full command + flag reference is `kern --help`.
pub fn banner() -> Result<(), Error> {
    let p = crate::ui::Palette::detect();
    let (b, c, d, z) = (p.b, p.c, p.d, p.z);
    println!("{}", crate::ui::logo(&p));
    println!(
        "\
  {b}kern {ver}{z}{d}: {tag}{z}

  {c}Containers{z}
    {b}kern run -it alpine sh{z}                    {d}a shell in a container{z}
    {b}kern run -d -p 8080:80 nginx{z}              {d}a service, on http://localhost:8080{z}
    {b}kern build -t app .{z}                       {d}an image from the Dockerfile here{z}
    {b}kern compose up -d{z}                        {d}the compose.yaml here{z}
    {b}kern ps{z}                                   {d}the containers running{z}
  {c}Sandboxes for AI agents{z}
    {b}kern sandbox run 'print(6 * 7)'{z}           {d}code in a one-off sandbox: no network, read-only{z}
    {b}kern sandbox create dev{z}                   {d}one that stays up: kern sandbox exec dev '...'{z}
    {b}kern sandbox ls{z}                           {d}the sandboxes running; history for the finished{z}
    {b}pip install kern-sandbox{z}                  {d}the Python SDK (npm install kern-sandbox: Node){z}
    {b}kern-mcp{z}                                  {d}kern MCP: how to add it to your MCP client{z}
  {c}This host{z}
    {b}kern top{z}                                  {d}live: host, GPUs, containers, sandboxes, logs{z}
    {b}kern doctor{z}                               {d}what works here, and the fix for what does not{z}

  {b}kern --help{z} {d}all commands ·{z} {c}https://getkern.dev{z} {d}·{z} {c}https://github.com/getkern/kern{z}",
        ver = kern_common::VERSION,
        tag = kern_common::TAGLINE
    );
    Ok(())
}

/// `--restart [policy]` - what to do when a detached box exits. `no` (default) leaves it dead;
/// `on-failure` re-runs it on a non-zero exit via kern's own in-process supervisor (dies with the
/// host); `always`/`unless-stopped` hand supervision to the user's **systemd** (a generated
/// `~/.config/systemd/user/kern-<name>.service` + linger) so the box restarts on ANY exit AND
/// survives reboot - all WITHOUT a kern daemon. Exception: a `--pod` MEMBER with `always`/
/// `unless-stopped` is supervised in-process for the stack's lifetime instead (it needs the pod
/// holder's shared namespace, which a standalone systemd unit could not re-join).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RestartPolicy {
    #[default]
    No,
    OnFailure,
    Always,
    UnlessStopped,
}

impl RestartPolicy {
    /// Parse a `--restart` value; `None` if unrecognized (so a bare `--restart` can fall back to
    /// `on-failure` without swallowing the next token).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "no" => Some(Self::No),
            "on-failure" => Some(Self::OnFailure),
            "always" => Some(Self::Always),
            "unless-stopped" => Some(Self::UnlessStopped),
            _ => None,
        }
    }

    /// Human name (matches the CLI value + Docker's).
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::OnFailure => "on-failure",
            Self::Always => "always",
            Self::UnlessStopped => "unless-stopped",
        }
    }

    /// Does this policy persist across reboot (→ hand off to a systemd user unit)?
    fn persistent(self) -> bool {
        matches!(self, Self::Always | Self::UnlessStopped)
    }
}

/// `--pull <policy>` - when an `--image` names a registry ref, decide whether to hit the network.
/// `Missing` (Docker's default) pulls only when the image is not already cached; `Never` fails closed
/// if it is not local (never touches the network); `Always` forces a fresh pull with an atomic cache
/// swap. A locally-built (`.layers`/`.base`) or `scratch` image is used as-is under every policy -
/// kern has nothing to re-pull for it, so those resolve before the network decision is ever reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PullPolicy {
    #[default]
    Missing,
    Never,
    Always,
}

/// `--security-profile <name>`: a named bundle of opt-in hardening applied as a BASE that explicit
/// flags override. A CLOSED set (one value today); a registry stays premature until a second profile
/// and an external request exist. The resolved constituents are printed (at start and by `--plan`), so
/// the macro is visible and a future change to a constituent surfaces rather than shifting silently.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecurityProfile {
    /// `untrusted`: seccomp ALLOWLIST + `--cap-drop ALL` + `--read-only`, for running code nobody has
    /// read. Explicit flags/env override it (`--cap-add X`, `KERN_SECCOMP=...`). Deliberately does NOT
    /// touch Landlock (a write-allowlist needs the workload's real paths, which a profile cannot guess:
    /// build it from a `--landlock-rw` audit run) and does NOT set `--require-limits` (which would break
    /// a host with no cgroup delegation, exactly what an opt-in hardening profile must not do).
    Untrusted,
}

impl SecurityProfile {
    /// Parse the flag value; `None` on an unknown name so the caller emits a usage error naming the set.
    pub fn parse(v: &str) -> Option<Self> {
        match v {
            "untrusted" => Some(Self::Untrusted),
            _ => None,
        }
    }
}

/// Resolve the box's seccomp mode WITHOUT touching the process environment. Precedence, explicit first:
/// a non-empty `KERN_SECCOMP` (a valid token parses as [`kern_isolation::SeccompFilter::parse`] does),
/// then the security profile, then the default (allowlist). Pure and total: the caller passes the env
/// value read once, so there is no `env::set_var` - which is a data race on the un-locked `environ` in a
/// multi-threaded process and a process-global side effect that would leak into a later box in the same
/// process. Unlike `from_env`, a SET-but-unrecognised (or non-UTF-8) value is a FAIL-LOUD usage error,
/// not a silent fall to the default: a malformed security control must stop, never downgrade a profile
/// silently. Only an ABSENT or EMPTY value falls through to the profile, then the default.
fn resolve_seccomp_mode(
    env: Option<&std::ffi::OsStr>,
    profile: Option<SecurityProfile>,
) -> Result<kern_isolation::SeccompFilter, Error> {
    use kern_isolation::SeccompFilter;
    if let Some(v) = env {
        if !v.is_empty() {
            // A SET-but-unrecognised value is a FAIL-LOUD usage error, not a silent fall to the
            // default. Silently defaulting would let a typo (`allowlist-audi`) downgrade a
            // `--security-profile untrusted` box from the allowlist to the denylist while the box
            // still advertises `untrusted`: the label would lie. A malformed security control must stop.
            return match v.to_str().and_then(SeccompFilter::parse) {
                Some(f) => Ok(f),
                None => Err(Error::Usage(
                    "KERN_SECCOMP: unrecognised value (expected `denylist`, `allowlist`, or \
                     `allowlist-audit`)",
                )),
            };
        }
    }
    Ok(match profile {
        Some(SecurityProfile::Untrusted) => SeccompFilter::Allowlist,
        None => SeccompFilter::default(),
    })
}

/// Arguments for [`box_run`]. A struct (not a long parameter list) keeps the call site readable
/// as box options grow (`-v`, `--env`, `--workdir`, `--net`).
pub struct BoxRunArgs<'a> {
    /// `--rm`: leave no exit record behind. See `cli::Command::BoxRun::rm`.
    pub rm: bool,
    pub name: &'a str,
    /// The command line named the box; see `cli::Command::BoxRun::name_given`.
    pub name_given: bool,
    pub rootfs: Option<&'a str>,
    pub image: Option<&'a str>,
    /// `--pull <missing|never|always>`: registry-image fetch policy (see [`PullPolicy`]).
    pub pull: PullPolicy,
    pub command: &'a [String],
    /// `--entrypoint` (repeatable): REPLACE the image's `ENTRYPOINT`, per Docker.
    ///
    /// `None` = absent, the image's entrypoint stands. `Some(list)` replaces it AND discards the
    /// image's `CMD`, because that default belonged to the entrypoint being replaced.
    /// `Some(empty)` clears it. See [`crate::commands::resolve_image_command`].
    pub entrypoint: Option<&'a [String]>,
    pub detached: bool,
    pub read_only: bool,
    pub volumes: &'a [String],
    /// `--volumes-from BOX[:ro|:rw]`, resolved into `volumes` and `mounts` when the box starts.
    pub volumes_from: &'a [String],
    /// `--mount` mounts, ALREADY split into (source, target, read_only).
    ///
    /// Separate from `volumes` because that one holds `-v` STRINGS. Re-joining a mount into that form
    /// is what destroyed a source containing a `:`, which is the one thing `--mount` exists to carry.
    pub mounts: &'a [(String, String, bool)],
    pub env: &'a [String],
    /// `--egress-allow d1,d2`: outbound network restricted to these domains (+ subdomains) via a
    /// kern-run filtering proxy; empty = the default (no outbound unless `--net`/`--pod`).
    pub egress_allow: &'a [String],
    /// `--egress-deny`: destinations refused even when `egress_allow` covers them (deny wins).
    pub egress_deny: &'a [String],
    /// `--egress-secret` rules as written (no value): resolved from kern's environment when the box
    /// starts, handed to the egress proxy over a pipe (`egress::secret`).
    pub egress_secrets: &'a [String],
    /// `--landlock-rw <path>` (repeatable): a Landlock (LSM) write-allowlist; the box root is read+exec
    /// and writes are confined to these paths (+ box scratch dirs). Empty = no Landlock. Each path must
    /// EXIST at box start (typically a `-v` volume or a dir the image ships): the box root is read-only
    /// under Landlock, so the workload cannot `mkdir` a missing allowlist dir, and a path absent at start
    /// is skipped (fail-safe, so the box is only ever MORE confined, never less).
    pub landlock_rw: &'a [String],
    /// `--ip <addr>` (repeatable): extra IPv4 addresses this box's loopback answers on.
    pub net_ips: &'a [std::net::Ipv4Addr],
    /// `--pod-bridge <ip>/<prefix>[@n]`: this box's place on each of the pod's bridges it joins.
    pub pod_bridges: Vec<kern_isolation::BridgeAttach>,
    /// `--apparmor <profile>`: a pre-loaded AppArmor profile the box enters on exec, or None.
    pub apparmor: Option<&'a str>,
    pub workdir: Option<&'a str>,
    pub share_net: bool,
    /// `--pod <name>`: join this pod's shared network (created by `kern pod create`).
    pub pod: Option<&'a str>,
    /// `--network container:<box>`: live in that running box's network namespace.
    pub net_container: Option<&'a str>,
    /// `--ipc shareable` / `--ipc container:<box>`: see `share_ipc` in `start.rs`.
    pub ipc: Option<&'a str>,
    pub uid_range: bool,
    /// `--no-uid-range`: opt OUT of the range mapping an `--image` box gets by default.
    pub no_uid_range: bool,
    pub bind_rootfs: bool,
    /// `--privileged`: relax the seccomp filter to allow a NESTED `kern box` (rootless-only; see
    /// [`kern_isolation::SandboxSpec::privileged`]).
    pub privileged: bool,
    /// `--require-limits`: refuse to start (non-zero exit) if a resource cap cannot be enforced here,
    /// instead of running best-effort UNCAPPED (see [`kern_isolation::SandboxSpec::require_limits`]).
    pub require_limits: bool,
    /// `--allow-uncapped`: accept running uncapped silently on a host with no cgroup delegation (see
    /// [`kern_isolation::SandboxSpec::allow_uncapped`]). Mutually exclusive with `require_limits`.
    pub allow_uncapped: bool,
    /// `--security-profile <untrusted>`: opt-in hardening bundle applied as a base (see
    /// [`SecurityProfile`]). `None` = no profile.
    pub security_profile: Option<SecurityProfile>,
    /// INTERNAL (build): the base's overlay layers, TOP first, one path each, used instead of
    /// `--rootfs`/`--image` and paired with `overlay_upper` to run a build's RUN step against the
    /// base. Empty = not a build step. A list and never a `:`-joined string: a layer path may
    /// contain a `:`.
    pub overlay_lower: &'a [String],
    /// INTERNAL (build): a persistent overlay upper (the build layer) instead of ephemeral scratch.
    pub overlay_upper: Option<&'a str>,
    /// INTERNAL `--layer-of <box>`: run on that KEPT box's layer, as `kern cp` does to reach a kept box
    /// that is not running. The layer is HELD for the run (no run of the owner can mount it
    /// meanwhile), the image VOLUMEs mount the owner's anonymous volumes, the root is the image the
    /// owner was created from (its pin when the tag has moved), and no record is written for either
    /// name. Only with `--idle`.
    pub layer_of: Option<&'a str>,
    /// `--keep`: this box's writable layer is the kept one for its name, and its command line is
    /// recorded so `kern start` can run it again. See [`crate::keepbox`]. The layer's path is not a
    /// field: it is `keepbox::dir_of(name)`, so nothing can point two boxes of one name at two
    /// directories or leave a record beside a layer that is not its own.
    pub keep: bool,
    /// `--memory`/`-m`: hard memory ceiling in bytes (default cap if `None`).
    pub memory: Option<u64>,
    /// `--memory-swap-max`: swap allowance in bytes → `memory.swap.max` (`None` → `0`, swap off).
    pub memory_swap_max: Option<u64>,
    /// `--cpus`: CPU cap in cores, K8s semantics (uncapped if `None`).
    pub cpus: Option<f64>,
    /// `--cpuset-cpus`: pin to specific CPUs (e.g. `"0-3"`; `None` → no pinning).
    pub cpuset: Option<&'a str>,
    /// `-it`/`-t`: allocate a PTY so the box gets an interactive controlling terminal.
    pub tty: bool,
    /// `-i`: keep stdin open; a detached box's is the one `kern attach` writes to.
    pub interactive: bool,
    /// `-p host:box` (repeatable): publish a box TCP port on a host port.
    pub ports: &'a [kern_isolation::PortMap],
    /// `--secret SRC[:NAME]` / `NAME=value` / `NAME=-` (repeatable): deliver a secret as
    /// `/run/secrets/NAME` (mode 0400) without it hitting the image or the workload env.
    pub secrets: &'a [String],
    /// INTERNAL `--copy-in <archive>` (repeatable): a tar the Docker API kept for a container that
    /// had not started, extracted into the box's root at the directory named in `<archive>.dir`.
    pub copy_in: &'a [String],
    /// `--security-opt seccomp-deny=kill|eperm`: what a denied syscall gets. `None`: EPERM, Docker's,
    /// or the kill under `--security-profile untrusted`.
    pub seccomp_deny_kill: Option<bool>,
    /// `--security-opt seccomp-deny-extra=NAME,...`: syscalls answered EPERM in this box on top of
    /// its filter, by PID 1 and by every `kern exec` (recorded beside the box, as the kill verdict).
    pub seccomp_deny_extra: &'a [String],
    /// `--security-opt nested-userns`: the box may make namespaces WITH a new user namespace (and only
    /// so), which a browser's own sandbox needs; recorded beside the box, as the kill verdict, so every
    /// `kern exec` gets the filter PID 1 got. `kern browser` sets it.
    pub nested_userns: bool,
    /// `--oom-group`: an OOM kills the whole box (the SDKs' sandboxes); by default, one process.
    pub oom_group: bool,
    /// `--network-alias NAME` (repeatable): more names for the box in its pod's hosts file.
    pub network_aliases: &'a [String],
    /// `--secret-env <name>`: content from `KERN_SECRET_<name>` rather than from argv.
    pub secret_envs: &'a [String],
    /// `--secret-mode <octal>`: the file mode every `--secret` of this box is created with.
    ///
    /// PER BOX AND NOT PER SECRET, deliberately and measurably: `mode:` under a service's `secrets:`
    /// does not appear ONCE in 259 real compose files nor in any of Docker's own eight samples that
    /// use secrets, so a per-secret channel would be machinery for a case that does not occur. A
    /// file that does declare two DIFFERENT modes for one service is REFUSED by the compose driver
    /// rather than silently given one of them.
    pub secret_mode: libc::mode_t,
    /// `--ssh PORT`: run an in-box sshd and publish it on host `PORT` (→ box `:22`). `None` → no SSH.
    pub ssh_port: Option<u16>,
    /// `--ssh-key FILE`: authorize this public key file instead of generating a throwaway keypair.
    pub ssh_key: Option<&'a str>,
    /// `--hostname NAME`: the box's UTS hostname (default: the box name).
    pub hostname: Option<&'a str>,
    /// `--tun`: expose `/dev/net/tun` in the box (WireGuard / userspace VPN).
    pub tun: bool,
    /// `--gpus <spec>`: one NVIDIA card, resolved from native discovery. See
    /// `cli::Command::BoxRun::gpus` for why `all` is not accepted at this phase.
    pub gpus: Option<&'a str>,
    /// `--device <vendor/class=name>`: the CDI spelling of the same request.
    pub device: Option<&'a str>,
    /// `--runtime nvidia`: the GPUs the box's own `NVIDIA_VISIBLE_DEVICES` names, decided once the
    /// image is known (see `decide_gpu_grant`).
    pub runtime_nvidia: bool,
    /// INTERNAL (build steps): SSH agent sockets a `RUN --mount=type=ssh` reaches, `(socket, target)`.
    pub build_ssh_agents: &'a [(String, String)],
    /// `--security-opt no-new-privileges`: see `kern_isolation::SandboxSpec::no_new_privs`.
    pub no_new_privs: bool,
    /// `--init`: run a built-in reaping init as box PID 1 (no zombies; forwards SIGTERM/SIGINT).
    pub init: bool,
    /// INTERNAL `--idle`; see `cli::Command::BoxRun::idle`.
    pub idle: bool,
    /// `--pids-limit N`: cap the box's task count (`pids.max`) - fork-bomb containment.
    pub pids_limit: Option<u64>,
    /// `--tmpfs PATH[:size]` (repeatable): mount a fresh tmpfs at PATH inside the box.
    pub tmpfs: &'a [String],
    /// `--shm-size SIZE`: an explicit cap for `/dev/shm`, in bytes. `None` derives one from `--memory`.
    pub shm_size: Option<u64>,
    /// `--ulimit` limits, pre-resolved to `(RLIMIT_*, soft, hard)` by the CLI.
    pub ulimits: &'a [(i32, u64, u64)],
    /// `--sysctl KEY=VALUE` pairs, applied inside the box's namespaces.
    pub sysctls: &'a [(String, String)],
    /// `--label k=v` metadata (repeatable). Descriptive only: it does not change how the box runs,
    /// but it is recorded in the registry so `kern ps --filter label=` and `kern inspect` can use it.
    pub labels: &'a [String],
    /// `--restart-max <n>`: retry cap for the on-failure supervisor (0 = kern's default).
    pub restart_max: u32,
    /// `--stop-signal <name|num>`: signal sent before the SIGKILL. `None` = the flag was not given,
    /// which is NOT the same as `Some(SIGTERM)`: absent, the image's own `STOPSIGNAL` decides, and
    /// only if the image declares none does it fall back to `SIGTERM`.
    pub stop_signal: Option<i32>,
    /// `--stop-timeout <secs>`: grace given to the workload before the SIGKILL.
    pub stop_grace: u64,
    /// `--def-hash <hex>`: fingerprint of the compose definition this box comes from, recorded so a
    /// later `up` can tell whether the file still describes the running service.
    pub def_hash: &'a str,
    /// `--user UID[:GID]`: drop to this uid/gid inside the box before the command runs.
    pub run_as: Option<&'a str>,
    /// `--group-add <name|gid>`: extra supplementary groups, resolved in the image's `/etc/group`.
    pub group_add: &'a [String],
    /// `--cap-add CAP` (repeatable): keep a capability kern would otherwise drop (or `ALL`).
    pub cap_add: &'a [String],
    /// `--cap-drop CAP` (repeatable): drop an extra capability (or `ALL`).
    pub cap_drop: &'a [String],
    /// `--restart [policy]`: what to do when the detached box exits (see [`RestartPolicy`]).
    pub restart: RestartPolicy,
    /// `--health-cmd <cmd>`: shell command run periodically in the box (exit 0 = healthy).
    pub health_cmd: Option<&'a str>,
    /// `--health-cmd-argv <arg>` (repeatable): the SAME check in Docker's `CMD` exec form - one
    /// argv element per occurrence, exec'd directly with no shell. The form an image without a
    /// shell needs, and the form compose's `test: ["CMD", …]` means.
    pub health_cmd_argv: &'a [String],
    /// `--health-interval <sec|duration>`: MILLISECONDS between health checks.
    pub health_interval_ms: u64,
    /// `--health-retries <n>`: consecutive failures before "unhealthy".
    pub health_retries: u32,
    /// `--health-start-period <sec>`: grace period where a failing check keeps "starting".
    pub health_start_period: u64,
    /// `--health-start-interval <sec|duration>`: probe cadence (MILLISECONDS) INSIDE the start
    /// period (0 = steady interval).
    pub health_start_interval_ms: u64,
    /// `--health-timeout <sec>`: kill a single check that exceeds this (0 = no timeout).
    pub health_timeout: u64,
    /// `--health-action <restart|stop|none>`: what to do when a box turns unhealthy.
    pub health_action: Option<&'a str>,
    /// `--env-file <file>` (repeatable): read `K=V` lines into the box environment, as the Docker
    /// CLI reads them (see [`parse_cli_env_files`]).
    pub env_file: &'a [String],
    /// `--env-file-compose <file>`: a compose service's `env_file:`, read with the `.env` rules.
    pub env_file_compose: &'a [String],
    /// `--timeout <sec>`: auto-stop the box after this many seconds (0 = no timeout).
    pub timeout: u64,
    /// `--nice <n>`: scheduling niceness for the box workload.
    pub nice: Option<i64>,
    /// `--io-weight <n>`: cgroup v2 `io.weight` (relative I/O priority).
    pub io_weight: Option<u64>,
    /// `--config <path>`: a specific `kern.toml` for this invocation.
    pub config: Option<&'a str>,
    /// `--show-config`: print the resolved box configuration and exit.
    pub show_config: bool,
    /// `--quiet`: suppress the foreground status panel.
    pub quiet: bool,
    /// `--verbose`: expand the one-line summary into the full isolation posture panel.
    pub verbose: bool,
    /// Resource-profile tokens (`vcpu:name` …) applied to the box's caps.
    pub profiles: &'a [String],
    /// `--add-host NAME:IP` extra `/etc/hosts` entries; the IP may be the keyword `host-gateway`
    /// (resolved to the host's reachable address at build time).
    pub add_hosts: &'a [(String, String)],
    /// `--dns IP`: the box's `nameserver` lines (already validated as IP literals by the CLI).
    pub dns: &'a [String],
    /// A box joining a compose stack's bridge network gets its own NAT, attached while it waits
    /// at its pre-exec gate, as each of the stack's services does. See `stack_network_join`.
    pub stack_outbound: bool,
    /// The box's OWN NAT and the host's resolvers, Docker's default network: a box that named no
    /// network (`--net`, `--network`, `--pod`, `--egress-allow`) and was not told `none`.
    pub own_outbound: bool,
    /// `--dns-search DOMAIN`: the `search` line of the box's `/etc/resolv.conf`.
    pub dns_search: &'a [String],
    /// `--dns-option OPT`: the `options` line of the box's `/etc/resolv.conf`.
    pub dns_options: &'a [String],
    /// `--log-max-size`: the captured log's rotation threshold in bytes; `None` = kern's default.
    pub log_max_size: Option<u64>,
    /// `--log-max-file`: how many log files to keep, active one included; `None` = kern's default.
    pub log_max_file: Option<u32>,
    /// `--log-driver none`: keep no log of the box's output.
    pub log_none: bool,
    /// `--log-driver journald`: every line also goes to the systemd journal.
    pub log_journald: bool,
    /// A `--log-driver` was given; without one, `[kern] log_driver` decides.
    pub log_driver_given: bool,
    /// `--log-streams` (internal, the Docker API server's): keep stdout and stderr apart in the log.
    pub log_streams: bool,
    /// `--memory-reservation`: cgroup `memory.low`, a soft floor.
    pub memory_reservation: Option<u64>,
    /// `--cpu-weight`: cgroup `cpu.weight`, a relative share.
    pub cpu_weight: Option<u64>,
}

/// Resolve `--add-host` entries: the `host-gateway` keyword becomes the host's reachable address -
/// `127.0.0.1` when the box shares the host network, else the host's PRIMARY address. Other values
/// pass through verbatim.
///
/// THE HOST'S OWN ADDRESS, as Docker's `host-gateway` is the host's bridge address: the box reaches
/// what the host serves on its interfaces (a published `-p`/`ports:`, which binds every interface by
/// default) and not what it keeps on `127.0.0.1`. This used to be the default GATEWAY, which pasta
/// mapped to the host's loopback, so `host.docker.internal` reached loopback-only services too; that
/// mapping is gone (see `pasta_args` in `pod.rs`), and the gateway is now a real router.
///
/// MEASURED before: valiantlynx's open-webui, configured for `http://host.docker.internal:7869`
/// (ollama's published port), got `connection refused` through the host's address on a WSL2 guest.
/// That was the copied address: the box held the host's address itself, so the connection went
/// to the box. With an address of its own the host's address is the host.
fn resolve_add_hosts(raw: &[(String, String)], share_net: bool) -> Vec<(String, String)> {
    let gateway = || -> String {
        // ON A MAC THE HOST IS THE MAC, not the VM kern runs in: see `mac_host_address`.
        if let Some(mac) = mac_host_address() {
            return mac.to_string();
        }
        if share_net {
            return "127.0.0.1".to_string();
        }
        host_primary_ipv4().unwrap_or_else(|| "127.0.0.1".to_string())
    };
    raw.iter()
        .map(|(name, ip)| {
            let ip = if ip.eq_ignore_ascii_case("host-gateway") {
                gateway() // resolved lazily, only for host-gateway entries
            } else {
                ip.clone()
            };
            (name.clone(), ip)
        })
        .collect()
}

/// The Mac's address as kern's VM reaches it, when kern runs in the Mac's VM: Lima writes it into the
/// VM's `/etc/hosts` as `host.lima.internal` (192.168.5.2 by default, Lima's own setting). It is what
/// `host-gateway` and `host.docker.internal` mean there, as they mean the Mac under Docker Desktop.
/// MEASURED before: `host-gateway` gave the VM's own address on the Mac (192.168.5.15), and a box
/// asking `host.docker.internal:8080` for the Mac's model server was refused. `None` off a Mac.
pub(crate) fn mac_host_address() -> Option<&'static str> {
    static A: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    A.get_or_init(|| {
        if !crate::localtls::in_the_macs_vm() {
            return None;
        }
        let hosts = std::fs::read_to_string("/etc/hosts").ok()?;
        hosts.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            let ip = f.next()?;
            (!ip.starts_with('#') && f.any(|n| n == "host.lima.internal")).then(|| ip.to_string())
        })
    })
    .as_deref()
}

/// The host's primary IPv4 (the source address the default route would use), found by `connect()`ing a
/// UDP socket to a public address - no packet is sent; the kernel just picks the route's source IP. So
/// it works offline as long as a default route exists. `None` if there's no usable route.
fn host_primary_ipv4() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:53").ok()?;
    match s.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => {
            Some(v4.to_string())
        }
        _ => None,
    }
}

/// The host's online CPU count (`processor` lines in `/proc/cpuinfo`), floored at 1. Memoized - the
/// single reader, so a box passing BOTH `--cpus` and `--cpuset-cpus` reads `/proc/cpuinfo` once, not
/// twice. (Counts online CPUs on purpose: `available_parallelism()` respects kern's own affinity mask
/// and would undercount the `0..host` pin range if kern were itself pinned.)
fn host_cpu_count() -> usize {
    use std::sync::OnceLock;
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| {
        std::fs::read_to_string("/proc/cpuinfo")
            .map(|s| s.lines().filter(|l| l.starts_with("processor")).count())
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or(1)
    })
}

/// Where a CPU value came from, for the refusal to name it: the flag, or a `vcpu:` profile (a flag
/// wins over a profile, so a value is one or the other).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CpuSource {
    Flag,
    Profile,
}

/// Is a `--cpus` request above what the machine has?
///
/// Extracted so the boundary can be asserted on its own: equality is NOT above, asking for exactly
/// the machine is asking for the machine, and a `>=` here refuses `--cpus 28` on a 28-CPU host.
fn cpus_exceed_host(requested: f64, host: f64) -> bool {
    requested > host
}

/// `--cpus` above the host is REFUSED, as Docker refuses it, with Docker's words.
///
/// IT USED TO BE CLAMPED to the host count with a warning. That is a different contract on a flag
/// Docker defines, and kern's rule for its Docker surface is the same flag with the same semantics:
/// `docker run --cpus 64` on a 28-CPU host answers "Range of CPUs is from 0.01 to 28.00, as there are
/// only 28 CPUs available" and starts nothing. A compose file or a script written against Docker
/// that relies on that refusal gets it here too.
pub(crate) fn check_cpus(cpus: Option<f64>, from: CpuSource) -> Result<Option<f64>, Error> {
    let Some(c) = cpus else {
        return Ok(None);
    };
    let host = host_cpu_count();
    if cpus_exceed_host(c, host as f64) {
        let what = match from {
            CpuSource::Flag => format!("--cpus {c}"),
            CpuSource::Profile => format!("the profile's cpus = {c}"),
        };
        return Err(Error::Cli(format!(
            "{what}: range of CPUs is from 0.01 to {host}.00, as there are only {host} CPUs available"
        )));
    }
    Ok(Some(c))
}

/// A kernel CPU list (`0-3,6`, `5`) as inclusive ranges, MERGED and sorted, or `None` when an item
/// is not a CPU number or a range of them. A reversed range (`6-4`) is read as the same range, as
/// the CLI's own validator reads it.
fn cpu_list_ranges(list: &str) -> Option<Vec<(u32, u32)>> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for part in list.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?);
                (a.min(b), a.max(b))
            }
            None => {
                let n = part.parse::<u32>().ok()?;
                (n, n)
            }
        };
        out.push((lo, hi));
    }
    out.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(out.len());
    for (lo, hi) in out {
        match merged.last_mut() {
            // Overlapping or adjacent (`0-3` then `4-5`): one range.
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    Some(merged)
}

/// Is every CPU of `requested` in `available`? Both are kernel CPU lists. `None` when `requested`
/// does not parse, which the caller leaves to the backend: the CLI boundary vetted the form, so a
/// disagreement here is a parser of ours, not the caller's input.
///
/// Interval containment on the merged lists, never a walk over the ids: `0-4294967295` costs what
/// `0` costs.
fn cpus_all_available(requested: &str, available: &str) -> Option<bool> {
    let want = cpu_list_ranges(requested)?;
    let have = cpu_list_ranges(available).unwrap_or_default();
    Some(want.iter().all(|&(lo, hi)| {
        // The merged ranges are disjoint and not adjacent, so ONE of them must hold the whole span.
        have.iter().any(|&(a, b)| a <= lo && hi <= b)
    }))
}

/// The CPUs this host has online, as the kernel lists them (`/sys/devices/system/cpu/online`, e.g.
/// `0-27`, or `0-3,6` with CPUs 4 and 5 offline). Read, not derived from a count: a count numbers
/// the CPUs `0..n` and is wrong wherever one in the middle is offline. Where the file cannot be
/// read, the count is the fallback.
fn online_cpu_list() -> String {
    match std::fs::read_to_string("/sys/devices/system/cpu/online") {
        Ok(t) if cpu_list_ranges(t.trim()).is_some_and(|r| !r.is_empty()) => t.trim().to_string(),
        _ => match host_cpu_count() {
            1 => "0".to_string(),
            n => format!("0-{}", n - 1),
        },
    }
}

/// Which [`CpuSource`] a value has: the flag when the flag was given, a profile otherwise.
pub(crate) fn cpu_source(flag_given: bool) -> CpuSource {
    if flag_given {
        CpuSource::Flag
    } else {
        CpuSource::Profile
    }
}

/// `--cpuset-cpus` naming any CPU this host does not have online is REFUSED, as Docker refuses it,
/// with Docker's words: "Requested CPUs are not available - requested 0,2,4-6, available: 0-5".
///
/// IT USED TO BE CLAMPED to the CPUs that exist, with a warning, and refused only when NONE existed.
/// That kept the box confined to a subset the caller never named, on a flag Docker defines with a
/// refusal; kern's Docker surface takes the same flag with the same semantics. The case that made the
/// all-missing refusal necessary still holds and is covered: measured on a 28-CPU machine,
/// `--cpuset-cpus 28` reached systemd, which accepted it, applied nothing, printed nothing and exited
/// 0 with the process free to use every CPU. A cap that cannot be applied is never handed on.
pub(crate) fn check_cpuset(set: Option<String>, from: CpuSource) -> Result<Option<String>, Error> {
    let Some(s) = set else {
        return Ok(None);
    };
    let available = online_cpu_list();
    match cpus_all_available(&s, &available) {
        Some(false) => {
            let what = match from {
                CpuSource::Flag => format!("--cpuset-cpus {s}"),
                CpuSource::Profile => format!("the profile's cpuset = {s}"),
            };
            Err(Error::Cli(format!(
                "{what}: requested CPUs are not available - requested {s}, available: {available}"
            )))
        }
        Some(true) | None => Ok(Some(s)),
    }
}

/// `kern box <name> (--rootfs <dir> | --image <ref>) [-d] [-v ...] [--env ...] [-- cmd...]` - run
/// a command in a real sandbox: a fresh user + PID + (net) + UTS + IPC + mount namespace, the
/// rootfs pivoted in, seccomp-filtered, cgroup-capped. `--image` pulls an OCI image (cached).
/// Defaults to `/bin/sh`. Foreground propagates the exit code; `-d` detaches (track via `kern ps`).
/// Enforce deployment-level FLEET limits from the environment before a box starts.
///
///  * `KERN_MAX_CONCURRENT=N`: a COOPERATIVE ceiling on the number of running boxes. Refuses the N+1th
///    box so a runaway (an agent spawning `box fn` in a loop) can't exhaust the host. Counts LIVE boxes
///    via the registry, which prunes dead entries on read, so a crashed box frees its slot. First-party
///    and cooperative (a caller can unset the env): NOT a security boundary. The check HERE is a fast-
///    fail advisory; the AUTHORITATIVE count is race-free - `claim_name_capped` re-counts and refuses
///    under the same lock it takes the name claim under (see `box_run`), so a parallel burst
///    (`kern compose up`, `xargs -P kern box`) can no longer overshoot N. For a HARD bound on total
///    fleet RESOURCES (not box count) use `KERN_FLEET_PIDS_MAX` / `KERN_FLEET_MEMORY_MAX` below
///    (cgroup-enforced on the shared slice, so the kernel caps the SUM no matter how boxes are started).
///  * `KERN_FLEET_MEMORY_MAX` / `KERN_FLEET_PIDS_MAX`: a REAL, kernel-enforced budget on kern's shared
///    `kern.slice`, bounding the SUM of all boxes' memory / pids. This is the hard backstop the counter
///    lacks: even past the cooperative ceiling, the kernel caps total fleet memory. Best-effort (needs
///    systemd-user delegation); engages once the slice exists (from the first box onward).
///
/// Returns an error only for the max-concurrent refusal; the budget is best-effort and never fails a box.
/// `KERN_MAX_CONCURRENT` parsed to a ceiling, or `None` (unset/unparseable). The single reader, shared
/// by the advisory fast-fail here and the authoritative under-lock check in `box_run`, so the env key
/// and its parse rule live once.
fn fleet_max() -> Option<usize> {
    crate::global_env_str("KERN_MAX_CONCURRENT")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
}

/// The one refusal message for the fleet ceiling, shared by both checks so the wording can't drift.
fn fleet_limit_error(live: usize, max: usize) -> Error {
    Error::Sandbox(format!(
        "fleet limit reached: {} already running (KERN_MAX_CONCURRENT={max}); \
         stop one, or raise/unset the limit",
        crate::ui::containers(live)
    ))
}

fn fleet_gate_and_budget() -> Result<(), Error> {
    if let Some(max) = fleet_max() {
        let live = registry::list().len(); // prunes dead entries as a side effect (crash-safe count)
        if live >= max {
            return Err(fleet_limit_error(live, max));
        }
    }
    let mem = crate::global_env_str("KERN_FLEET_MEMORY_MAX")
        .ok()
        .and_then(|v| kern_common::parse_binary_size(v.trim()));
    let pids = crate::global_env_str("KERN_FLEET_PIDS_MAX")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    if mem.is_some() || pids.is_some() {
        kern_isolation::set_fleet_caps(mem, pids);
        // The fleet SUM cap lives on kern's delegated `kern.slice` and only bounds boxes that actually
        // run INSIDE it (the direct-cap path). Where kern falls back to per-box systemd scopes (the
        // common ROOTLESS case: verified on Jetson/Pi5, boxes land in `app.slice/run-*.scope`), the boxes
        // are NOT under kern.slice, so the SUM is unbounded even though `set_fleet_caps` wrote the limit.
        // Do NOT silently no-op a security-relevant cap: warn once (same posture as the `--memory`
        // not-enforced warning). Per-box `--memory`/`--pids` still enforce; those are the reliable knob.
        if !kern_isolation::choose_direct_cap_path() {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                eprintln!(
                    "kern: warning: KERN_FLEET_MEMORY_MAX / KERN_FLEET_PIDS_MAX bound the SUM across boxes \
                     ONLY when boxes share kern's delegated kern.slice, which this host does not use (boxes \
                     run in per-box systemd scopes). The fleet SUM is NOT enforced here; per-box \
                     --memory / --pids still are. For a hard fleet bound, run kern as root, or cap each box."
                );
            });
        }
    }
    Ok(())
}

/// The supervision decision for a detached box: `(use_systemd_unit, in_process_restart_always)`, from
/// its flags and whether a `systemd --user` manager exists. A STANDALONE persistent box
/// (`always`/`unless-stopped`, detached, no pod) is supervised by a systemd unit where a manager exists
/// (survives reboot), and FALLS BACK to the in-process supervisor where none does (restart on any exit
/// for this process's lifetime, no reboot-survival) - without which a systemd-less host (WSL2 without
/// systemd, a minimal container) could not run `--restart always` at all. A pod member ALWAYS uses the
/// in-process supervisor (it needs the holder's namespace, which a standalone unit could not re-join).
/// Pure, so the systemd-absent fallback is testable without a live systemd.
fn persistent_supervision(
    detached: bool,
    persistent: bool,
    has_pod: bool,
    systemd_present: bool,
) -> (bool, bool) {
    let standalone = detached && persistent && !has_pod;
    let use_systemd = standalone && systemd_present;
    let restart_always = persistent && (has_pod || (standalone && !use_systemd));
    (use_systemd, restart_always)
}

/// The `KERN_STARTED_FD` write end an SDK passes to receive the unforgeable "box started" byte, or
/// `None`. VALIDATES the fd (`> 2`, never stdin/stdout/stderr, and a live descriptor) but does NOT set
/// FD_CLOEXEC - that is deferred to [`cloexec_started_fd`], called AFTER the `systemd-run --scope`
/// re-exec. A CLOEXEC fd is DROPPED by that re-exec (a plain one is inherited), so marking it here
/// would lose the channel on every host that takes the scope path. Called ONCE, EARLY in `box_run`
/// (before the box is forked). Fail-closed: a fd we cannot even stat is dropped (`None`), since no
/// signal beats a forgeable one. Mirrors [`ready_fd_to_signal`]'s `> 2` discipline.
fn started_signal_fd() -> Option<i32> {
    let fd = crate::global_env_str("KERN_STARTED_FD")
        .ok()?
        .trim()
        .parse::<i32>()
        .ok()?;
    if fd <= 2 {
        return None;
    }
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return None;
    }
    Some(fd)
}

/// The `KERN_ALIVE_FD` write end a caller passes to learn WHEN the box stopped being a setup and
/// started being a workload, or `None`.
///
/// WHAT IT ANSWERS, AND WHY THE OTHER SIGNALS CANNOT. `KERN_STARTED_FD` is written at TEARDOWN, so it
/// says "the box ran" only once the box is over; an SDK whose own deadline fires first kills kern
/// before that write and reads nothing. So a call that overran has two indistinguishable causes: the
/// workload was slow, or kern never reached `execvp` because its setup blocked. MEASURED through the
/// Python binding: a box whose volume source was a FIFO sat in `wait_for_partner` past 404 seconds and
/// surfaced as `fault=timeout`, a TRANSIENT class an agent retries forever. That FIFO is refused by
/// type now, and the class behind it is not: an `lstat` on a dead NFS mount or a FUSE whose daemon is
/// gone blocks the same way and is not a FIFO.
///
/// THIS IS THE READINESS PIPE, not a new protocol: it becomes the box's `ready_fd`, which already
/// carries three states the `-d` launcher has used since it existed - EOF when the workload `execvp`s
/// (the child marks it `FD_CLOEXEC`), one byte when setup or exec failed, and a `READY_PREPARED` byte
/// for a gated box. A reader that sees NEITHER by its own deadline is looking at a box still in setup,
/// which is the fact nothing could observe before.
///
/// Validated exactly like [`started_signal_fd`] (`> 2`, a live descriptor) and NOT marked CLOEXEC
/// here: the box child needs to inherit it and sets `FD_CLOEXEC` itself post-fork, which is also why a
/// `systemd-run --scope` re-exec (which drops CLOEXEC descriptors) must not find it marked.
/// The byte kern writes to `KERN_ALIVE_FD` as soon as it has accepted the descriptor, before any box
/// setup begins.
///
/// IT EXISTS BECAUSE SILENCE IS AMBIGUOUS, and the first version of this shipped without it. An OLDER
/// kern does not know the variable, so it never closes the descriptor either: the pipe stays open and
/// silent for the whole life of the box. A reader that took "open and silent" for "still in setup" would
/// report `startup_failed` for an ordinary slow workload on every older binary. This byte is the
/// difference between "the setup has not finished" and "nobody is speaking this protocol", which are the
/// same observation without it.
pub(crate) const ALIVE_ACK: u8 = b'A';

/// The `KERN_ALIVE_FD` write end a caller passes to learn WHEN the box stopped being a setup and
/// started being a workload, or `None`.
///
/// WHAT IT ANSWERS, AND WHY THE OTHER SIGNALS CANNOT. `KERN_STARTED_FD` is written at TEARDOWN, so it
/// says "the box ran" only once the box is over; an SDK whose own deadline fires first kills kern
/// before that write and reads nothing. So a call that overran has two indistinguishable causes: the
/// workload was slow, or kern never reached `execvp` because its setup blocked. MEASURED through the
/// Python binding: a box whose volume source was a FIFO sat in `wait_for_partner` past 404 seconds and
/// surfaced as `fault=timeout`, a TRANSIENT class an agent retries forever. That FIFO is refused by
/// type now, and the class behind it is not: an `lstat` on a dead NFS mount or a FUSE whose daemon is
/// gone blocks the same way and is not a FIFO.
///
/// THIS IS THE READINESS PIPE, not a new protocol: it becomes the box's `ready_fd`, which already
/// carries the states the `-d` launcher has used since it existed - EOF when the workload `execvp`s
/// (the box child marks it `FD_CLOEXEC`), and one byte when setup or exec failed. [`ALIVE_ACK`] is
/// written here, first, so a reader can tell those states from an older binary that says nothing at
/// all. Four states, one descriptor: `A` then nothing = still building, `A` then EOF = the workload
/// ran, `A` then a byte = setup failed, nothing = a kern that predates this.
///
/// Validated exactly like [`started_signal_fd`] (`> 2`, a live descriptor) and NOT marked CLOEXEC
/// here: the box child needs to inherit it and sets `FD_CLOEXEC` itself post-fork, which is also why a
/// `systemd-run --scope` re-exec (which drops CLOEXEC descriptors) must not find it marked.
///
/// A FAILED ACK DROPS THE CHANNEL (`None`), fail-closed in the direction of the old behaviour: a reader
/// that gets no `A` keeps its previous verdict, where a half-open channel would have it guess.
fn alive_signal_fd() -> Option<i32> {
    let fd = crate::global_env_str("KERN_ALIVE_FD")
        .ok()?
        .trim()
        .parse::<i32>()
        .ok()?;
    if fd <= 2 {
        return None;
    }
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return None;
    }
    // EINTR-safe, like the started-fd write: a lost ack would read as "an older kern" and cost the
    // caller the very distinction this descriptor exists to make.
    let buf = [ALIVE_ACK];
    loop {
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), 1) };
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if n != 1 {
            return None;
        }
        break;
    }
    Some(fd)
}

/// Mark the started-fd **FD_CLOEXEC** in the FINAL process - after the `systemd-run --scope` re-exec,
/// which inherits a plain fd but drops a CLOEXEC one. From here the box's execvp closes it, so the
/// workload can never inherit or write it (a byte it wrote would spoof or suppress the signal).
/// Fail-closed: a fd we cannot protect is dropped (`None`), so the SDK reads EOF and falls back to its
/// stderr heuristic (which only ever over-reports a failure, never masks one) rather than trusting a
/// descriptor the workload might reach.
fn cloexec_started_fd(fd: Option<i32>) -> Option<i32> {
    let fd = fd?;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return None;
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return None;
    }
    Some(fd)
}

/// Print the `kern box` status panel (aligned isolation + resource posture, actionable warnings)
/// to stderr - but ONLY when stderr is a terminal, so pipes/scripts/`kern logs` stay clean. `cpus`
/// is the already-clamped value, so the panel shows the cap that's actually enforced.
fn print_box_status(args: &BoxRunArgs, cpus: Option<f64>) {
    if !std::io::stderr().is_terminal() {
        return;
    }
    let (source, cmd) = display_source_cmd(args);
    let status = crate::ui::BoxStatus {
        name: args.name,
        source,
        cmd: &cmd,
        read_only: args.read_only,
        bind_rootfs: args.bind_rootfs,
        net: if args.share_net {
            crate::ui::Net::Host
        } else if args.own_outbound || args.stack_outbound {
            crate::ui::Net::Nat
        } else if !args.egress_allow.is_empty() {
            crate::ui::Net::Egress
        } else if args.pod.is_some() || args.net_container.is_some() {
            crate::ui::Net::Joined
        } else {
            crate::ui::Net::Loopback
        },
        memory: args.memory,
        cpus,
        volumes: args.volumes.len(),
        tty: args.tty,
        seccomp_syscalls: kern_isolation::denied_syscall_count(nesting_active(args.privileged)),
    };
    let p = crate::ui::Palette::detect_stderr();
    let gl = crate::ui::Glyphs::detect();
    // Concise by default - a beginner running `kern box … -- cmd` wants their command's output, not a
    // six-line posture panel. One line ("▸ box 'x' · alpine  ✔ isolated"); `--verbose` expands it to
    // the full panel (with the once-per-session wordmark, which would only be noise on the one-liner).
    if !args.verbose {
        eprint!("{}", crate::ui::box_line(&status, &p, &gl));
        return;
    }
    let w = crate::ui::term_width(libc::STDERR_FILENO);
    if first_box_of_session() {
        eprintln!("{}\n", crate::ui::logo(&p));
    }
    eprint!("{}", crate::ui::box_banner(&status, &p, &gl, w));
}

/// Render an optional value for `--show-config`: the value, or `-` when absent.
fn or_dash<T: std::fmt::Display>(o: Option<T>) -> String {
    o.map_or_else(|| "-".to_string(), |v| v.to_string())
}

/// The box's display source (`--image`, else `--rootfs`) and effective command (defaults to
/// `/bin/sh` when none is given, like docker's COMMAND column). Shared by the status panel and the
/// `--show-config` dry run so the two can't drift.
fn display_source_cmd<'a>(args: &'a BoxRunArgs) -> (&'a str, String) {
    let source = args.image.or(args.rootfs).unwrap_or("");
    let cmd = if args.command.is_empty() {
        "/bin/sh".to_string()
    } else {
        args.command.join(" ")
    };
    (source, cmd)
}

/// What a box's resource profiles GRANT beyond cgroup numbers: the device nodes and sysfs trees a
/// `vgpio:` profile binds in, and the disks a `vdisk:` profile attaches. Carried into
/// `--show-config` as one value rather than three more arguments.
pub(crate) struct ResolvedGrants<'a> {
    pub devs: &'a [String],
    pub sysfs: &'a [String],
    pub vdisk: &'a [crate::config::ResolvedVdisk],
}

/// A grant list in a canonical form: sorted, deduplicated, `-` when empty. SORTED because the line
/// describes the SET of things the box is given, and `uart = ["/dev/ttyS1", "/dev/ttyS0"]` grants
/// exactly what the reverse order does - a reordering in kern.toml must not read as a different box.
fn grant_list(items: &[String]) -> String {
    let mut v: Vec<&str> = items.iter().map(String::as_str).collect();
    v.sort_unstable();
    v.dedup();
    if v.is_empty() {
        "-".to_string()
    } else {
        v.join(",")
    }
}

/// `--show-config`: print the resolved box configuration (after profiles, clamps and flag merges) to
/// stdout as plain `key: value` lines, then the caller exits. A dry run - unlike the status panel it
/// always prints (it's the whole point of the command) and goes to stdout so it can be captured.
fn print_resolved_config(
    args: &BoxRunArgs,
    name: &str,
    memory: Option<u64>,
    cpus: Option<f64>,
    cpuset: Option<&str>,
    nice: Option<i32>,
    grants: &ResolvedGrants<'_>,
) {
    let (source, cmd) = display_source_cmd(args);
    println!("name: {name}");
    println!("source: {source}");
    println!("command: {cmd}");
    println!("read_only: {}", args.read_only);
    println!("bind_rootfs: {}", args.bind_rootfs);
    println!("share_net: {}", args.share_net);
    println!("memory: {}", or_dash(memory));
    println!("memory_swap_max: {}", or_dash(args.memory_swap_max));
    println!("cpus: {}", or_dash(cpus));
    println!("cpuset: {}", cpuset.unwrap_or("-"));
    println!("pids_limit: {}", or_dash(args.pids_limit));
    println!("nice: {}", or_dash(nice));
    println!("io_weight: {}", or_dash(args.io_weight));
    println!("volumes: {}", args.volumes.len());
    println!("ports: {}", args.ports.len());
    println!("secrets: {}", args.secrets.len());
    println!("cap_add: {}", args.cap_add.join(","));
    println!("cap_drop: {}", args.cap_drop.join(","));
    println!("hostname: {}", args.hostname.unwrap_or("-"));
    println!("user: {}", args.run_as.unwrap_or("-"));
    // Report the range AND where it came from. The bare boolean stays a bare boolean (scripts parse
    // these lines), so the provenance is its own key: a caller can see that kern, not they, turned it
    // on, which is the difference between a default one may opt out of and a request one asked for.
    // The dry run runs before the image is resolved, so an image that declares a non-root USER can
    // still promote this to `request` at run time; `image-default` is a floor, never a ceiling.
    let asked = uid_range_asked_by_args(args);
    let by_image = image_default_uid_range(args);
    println!("uid_range: {}", asked || by_image);
    println!(
        "uid_range_source: {}",
        match (asked, by_image) {
            (true, _) => "request",
            (false, true) => "image-default",
            (false, false) => "-",
        }
    );
    println!("tun: {}", args.tun);
    println!("tty: {}", args.tty);
    println!("detached: {}", args.detached);
    println!(
        "timeout: {}",
        or_dash((args.timeout != 0).then_some(args.timeout))
    );
    println!(
        "seccomp_denied_syscalls: {}",
        kern_isolation::denied_syscall_count(nesting_active(args.privileged))
    );
    println!("privileged: {}", nesting_active(args.privileged));
    // 🚨 WHAT THE PROFILES GRANT, which this dry run used to resolve and then not print.
    //
    // `--show-config` is "the resolved box configuration", and the SDKs fingerprint a box from it
    // when deciding whether one built earlier may be reused. It printed the cgroup numbers a `vcpu:`
    // profile produces and nothing a `vgpio:` or `vdisk:` profile produces - the device list was
    // computed a few lines before the call and dropped. MEASURED: one `[[vgpio]]` with
    // `uart = ["/dev/ttyS0"]` and the same profile with `uart = ["/dev/ttyS0", "/dev/ttyS1"]` printed
    // byte-identical output, so a resident sandbox or a prewarmed box created under the first was
    // adopted under the second. `vgpio:` is the only way to give a box a hardware device, so that
    // was a silent change of DEVICE GRANT, the case the fingerprint work was meant to cover first.
    //
    // Only what the BOX is given. `pins` are deliberately absent: they are exported as
    // `KERN_VGPIO_PINS` on the no-sandbox `run` path only and never reach a box, where they select
    // devices and nothing else - and those devices are already on the `devices` line.
    println!("devices: {}", grant_list(grants.devs));
    println!("sysfs: {}", grant_list(grants.sysfs));
    let mut disks: Vec<String> = grants
        .vdisk
        .iter()
        .map(|d| {
            format!(
                "{}(size={},iops={},bandwidth={},persistent={},backend={})",
                d.name,
                or_dash(d.size),
                or_dash(d.iops),
                or_dash(d.bandwidth),
                d.persistent,
                d.backend_dir.as_deref().unwrap_or("-"),
            )
        })
        .collect();
    disks.sort_unstable();
    println!(
        "vdisks: {}",
        if disks.is_empty() {
            "-".to_string()
        } else {
            disks.join(";")
        }
    );
}

/// Whether a `--privileged` request will ACTUALLY relax seccomp for nesting: only rootless (as real
/// host root the flag is refused earlier, but keep the display honest if that path is ever reached).
fn nesting_active(privileged: bool) -> bool {
    privileged && unsafe { libc::geteuid() } != 0
}

/// True the first time a foreground box runs in this login session, recording a marker under
/// `$XDG_RUNTIME_DIR` (tmpfs → cleared on logout, so "once per session") so the wordmark prints
/// once and not before every box. Best-effort: with no runtime dir (can't track) it returns false,
/// better to skip the logo than to reprint it every time. A lost race (two boxes at once) just
/// prints the logo twice, which is harmless.
fn first_box_of_session() -> bool {
    let Some(dir) = crate::xdg_var("XDG_RUNTIME_DIR") else {
        return false;
    };
    let marker = std::path::Path::new(&dir).join("kern").join(".greeted");
    if marker.exists() {
        return false;
    }
    if let Some(parent) = marker.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&marker, b"").is_ok()
}

/// Foreground `-it`: allocate a PTY, hand its slave to the box as a controlling terminal, put the
/// host terminal in raw mode, and let `run_in_sandbox_with` pump bytes between them until the box
/// exits - then restore the terminal and propagate the exit code.
fn run_box_interactive(
    mut spec: SandboxSpec,
    scratch: Option<PathBuf>,
    ports: &[kern_isolation::PortMap],
    timeout: u64,
    egress: Option<&EgressPlan>,
    // The kept box's name, when `kern run` keeps it: its last exit is recorded as the other paths
    // record it, so `kern ps -a` and `kern top` show `exited (N)`.
    keep: Option<&str>,
    // The box's registry entry and its file, as the foreground path registered it: PID 1 is recorded
    // in it once the box exists (`kern exec` reads it) and it is removed when the box is over.
    mut reg: Option<(crate::registry::Instance, Option<PathBuf>)>,
) -> Result<(), Error> {
    let pty = crate::pty::open().map_err(|e| Error::Sandbox(format!("openpty: {e}")))?;
    spec.tty_slave = Some(pty.slave);
    // THE BOX GETS TO BUILD ITS OWN TERMINAL, and this channel is how its master comes back. The
    // host pair above is opened anyway and stays the fallback: if the box cannot make one (no
    // devpts, a `--rootfs` kern did not populate, a kernel that refused the mount) nothing here
    // changes and the box behaves as it did before. See `kern_isolation::ptybox`.
    let chan = kern_isolation::fd_channel();
    if let Some((parent, child)) = chan {
        spec.pty_sock = Some(child);
        spec.pty_sock_parent = Some(parent);
    }
    let saved = crate::pty::raw_with_resize(pty.master);
    // The master the pump ends up using, so it is closed exactly once at the end whichever pair won.
    let live_master = std::cell::Cell::new(pty.master);
    // `--timeout N`: same host-namespace watchdog as the non-tty path (forked here, before the
    // unshare), so a hung interactive session is force-stopped after N seconds.
    let timeout_wd = (timeout > 0)
        .then(|| spawn_foreground_timeout(timeout))
        .flatten();
    // `--egress-allow`: armed here, before the fork, as the foreground box arms it (the helpers must
    // be this process's children in the host pid namespace), delivered PID 1 below, and the
    // workload held at its gate until the pump listens.
    let mut egress_pending = egress.and_then(EgressPlan::arm);
    let mut egress_guard: Option<crate::egress::EgressFilter> = None;
    let mut egress_failed: Option<String> = None;
    let mut egress_gate = egress_pending.as_ref().and_then(|_| EgressGate::arm());
    let result = run_in_sandbox_with(
        &spec,
        None,
        |pid1| {
            feed_timeout_pid(timeout_wd, pid1);
            if let Some(dir) = keep.and_then(crate::keepbox::dir_of) {
                crate::keepbox::set_exit(&dir, crate::keepbox::RUNNING_EXIT);
            }
            if let Some((inst, Some(_))) = reg.as_mut() {
                inst.record_pid1(pid1);
                (inst.cgroup, inst.cgroup_id) = crate::registry::box_cgroup_record(pid1);
                if let Err(e) = crate::registry::register(inst) {
                    eprintln!(
                        "kern: warning: could not record the box's PID 1 in the registry: {e} - \
                         `kern exec` on this box will not find it"
                    );
                }
            }
            if let Some(e) = deliver_egress(&mut egress_pending, &mut egress_guard, pid1) {
                egress_failed = Some(e);
            } else if let Some(gate) = egress_gate.as_mut() {
                gate.release();
            }
            // The child sends at most once and closes; `recv_fd` answers `None` on EOF, so a box
            // that never got there costs one non-blocking-ish read and the host pty stays in charge.
            let m = spec.pty_sock_parent.and_then(kern_isolation::recv_fd)?;
            // The window size was copied onto the HOST master before the fork and `SIGWINCH` was
            // pointed at it. Both have to follow the terminal that is actually in use, or an
            // interactive box would start at the wrong size and never learn about a resize.
            crate::pty::retarget_resize(m);
            live_master.set(m);
            Some(m)
        },
        Some(pty.master),
        ports,
        // `-it`: leave the box tied to the controlling terminal/session, not to a launcher PDEATHSIG -
        // the terminal owns the session and the pty pump already ends the box when the tty closes.
        false,
    );
    cancel_foreground_timeout(timeout_wd);
    // The box is over: out of the registry, with what sits beside its entry, as the foreground path
    // leaves it (this one exits through `process::exit`, before that path's teardown).
    if let Some((inst, Some(path))) = reg.as_ref() {
        crate::commands::boxlog::finish_log_pump();
        crate::registry::unregister(path);
        crate::registry::clear_box_env(&inst.name, inst.pid);
        crate::registry::clear_box_dirs(&inst.name);
    }
    drop(egress_gate);
    // The box is over: its egress helpers go now (this path leaves through `process::exit`).
    drop(egress_guard);
    if let Some(ref prev) = saved {
        crate::pty::restore(0, prev);
    }
    if let Some(msg) = egress_failed.take() {
        return Err(Error::Sandbox(msg));
    }
    unsafe {
        libc::close(pty.master);
        // The box's master, when it won, is a DIFFERENT fd and closing only the host one would leak
        // a terminal per interactive box.
        let live = live_master.get();
        if live != pty.master {
            libc::close(live);
        }
        // Both ends of the handover channel: the child end was inherited across the fork and the
        // child closes its copy, but this process holds one too.
        if let Some((parent, child)) = chan {
            libc::close(parent);
            libc::close(child);
        }
    }
    cleanup_scratch(scratch.as_deref());
    match result {
        Ok(code) => {
            // THE INTERACTIVE PATH RECORDED NO EXIT, so a kept `-it` box that ran and left with 5
            // read `never ran` in `kern ps -a` (measured): the foreground path writes this line and
            // this one leaves through `process::exit` before reaching it.
            if let Some(dir) = keep.and_then(crate::keepbox::dir_of) {
                crate::keepbox::set_exit(&dir, code);
            }
            std::process::exit(code)
        }
        Err(e) => Err(Error::Setup(e.to_string())), // genuine sandbox-start failure → userns hint
    }
}

/// The effective resources a set of resource profiles contributes. `memory`/`cpus`/`cpuset`/`nice`
/// are pre-seeded from the CLI flags and a `vcpu:` fills only the ones left unset (explicit flags
/// win); `vgpio`/`vdisk` accumulate the resolved device/disk profiles the caller then applies.
#[derive(Default)]
struct AppliedProfiles {
    memory: Option<u64>,
    cpus: Option<f64>,
    cpuset: Option<String>,
    nice: Option<i32>,
    vgpio: Vec<crate::config::ResolvedVgpio>,
    vdisk: Vec<crate::config::ResolvedVdisk>,
}

/// Resolve resource-profile tokens (`vcpu:`/`vgpio:`/`vdisk:`) into `out`. Shared by `run` and `box`;
/// `kern.toml` (the `--config` path, else the default / `KERN_CONFIG`) is loaded once, lazily.
fn apply_profile_list(
    profiles: &[String],
    config: Option<&str>,
    out: &mut AppliedProfiles,
) -> Result<(), Error> {
    use crate::config::ProfileRef;
    if profiles.is_empty() {
        return Ok(());
    }
    // Memoised: this runs once per box, and a large stack made it a per-service disk read.
    let cfg = crate::config::load_cached(config).map_err(Error::Config)?;
    // Multiple `vcpu:` profiles on one box do NOT merge: the FIRST to set each field wins (documented),
    // so a second `vcpu:` is a silent no-op on every field the first already set. That is almost always a
    // typo, so name it - which profile is in force, which are ignored - rather than pick one quietly.
    // Only `vcpu:` needs this: `vgpio:`/`vdisk:` STACK (each adds its own devices/disks), so several are
    // legitimate. Runs once, on the warning path only, so its allocations never touch a normal start.
    let vcpu_names: Vec<&str> = profiles
        .iter()
        .filter_map(|t| match crate::config::classify(t) {
            Some(ProfileRef::Vcpu(n)) => Some(n),
            _ => None,
        })
        .collect();
    if vcpu_names.len() > 1 {
        let all = vcpu_names
            .iter()
            .map(|n| format!("vcpu:{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        eprintln!(
            "kern: warning: {} vcpu: profiles given ({all}); only the first (vcpu:{}) sets each cap it \
             defines - the others are ignored on any field it already set (first-wins). Merge them into \
             one profile with `extends` if you meant to layer them.",
            vcpu_names.len(),
            vcpu_names[0]
        );
    }
    for tok in profiles {
        match crate::config::classify(tok) {
            Some(ProfileRef::Vcpu(name)) => {
                let r = crate::config::resolve_vcpu(&cfg, name).map_err(Error::Config)?;
                out.memory = out.memory.or(r.memory);
                out.cpus = out.cpus.or(r.cpus);
                out.cpuset = out.cpuset.take().or(r.cpuset);
                out.nice = out.nice.or(r.nice);
            }
            Some(ProfileRef::Vgpio(name)) => {
                out.vgpio
                    .push(crate::config::resolve_vgpio(&cfg, name).map_err(Error::Config)?);
            }
            Some(ProfileRef::Vdisk(name)) => {
                out.vdisk
                    .push(crate::config::resolve_vdisk(&cfg, name).map_err(Error::Config)?);
            }
            None => {} // not a profile token - ignored (callers pass only classified tokens)
        }
    }
    Ok(())
}

/// A quota'd named volume couldn't get its ext4-loop backing (unprivileged, or `-d`/`-it`): bind the
/// plain data dir and say the quota isn't enforced - never silently.
fn quota_fallback(name: &str) -> Result<String, Error> {
    eprintln!(
        "kern: volume '{name}' has a quota but it isn't enforced here - the ext4-loop backend needs \
         a plain foreground box as root (or `disk` group); mounted as a plain directory. Note the \
         enforced (ext4 image) and unenforced (data dir) backends hold data separately."
    );
    crate::volume::resolve_named(name)
}

/// Turn a resolved vDisk into a box mount. Rootless (the default): a `size=`-capped `tmpfs` - the box
/// gets a real size quota with no privilege (RAM-backed, ephemeral). `iops`/`bandwidth`/`persistent`
/// need a disk-backed ext4-on-loop backend (root); rather than silently drop them, we say so. (The
/// ext4-loop backend is the next increment; the tmpfs path means a `vdisk:` profile always works.)
fn prepare_vdisk(
    vd: crate::config::ResolvedVdisk,
    ext4_ok: bool,
    work: &std::path::Path,
    handles: &mut Vec<crate::vdisk::Ext4Vdisk>,
    io_max: &mut Vec<String>,
) -> kern_isolation::VdiskMount {
    // Preferred: a real ext4-on-loop disk (needs privilege). Only for a plain foreground box, where
    // the handle's teardown is bounded to `box_run`. `prepare` returns `None` unprivileged → tmpfs.
    if ext4_ok {
        if let Some(size) = vd.size {
            if let Some(h) = crate::vdisk::prepare(
                &vd.name,
                size,
                vd.persistent,
                vd.backend_dir.as_deref(),
                work,
            ) {
                // `--iops`/`--bandwidth` → a cgroup `io.max` line for the loop device backing this
                // vdisk (`MAJ:MIN riops=… wiops=… rbps=… wbps=…`). The box's `apply_limits` writes it;
                // it takes effect only where the `io` controller is delegated (else a no-op, reported).
                if vd.iops.is_some() || vd.bandwidth.is_some() {
                    match h.loop_dev_num() {
                        Some((maj, min)) => {
                            io_max.push(io_max_line(maj, min, vd.iops, vd.bandwidth))
                        }
                        None => eprintln!(
                            "kern: vdisk:{} - could not resolve the loop device for iops/bandwidth",
                            vd.name
                        ),
                    }
                }
                let host_dir = h.mount.to_string_lossy().into_owned();
                handles.push(h);
                return kern_isolation::VdiskMount {
                    name: vd.name,
                    size: vd.size,
                    host_dir: Some(host_dir),
                };
            }
        }
    }
    // `backend = "disk:<pool>"` is an explicit request for a DISK, and this is the path where it did
    // not happen. Until now it only got a message if the profile ALSO set `iops`/`bandwidth`/
    // `persistent`, or asked for >= 1 GiB - so the ordinary case (a disk pool, a modest size) was told
    // nothing at all and got RAM. Found on a root VPS on 2026-08-01: `backend = "disk:pool"`,
    // `size = "64m"`, `mkfs.ext4` present, `/dev/loop-control` writable, and `df` inside the box said
    // `tmpfs`, because the box was `--detach`ed. Name the reason, since the two are fixed differently.
    if vd.backend_dir.is_some() {
        let why = if !ext4_ok {
            "the ext4-loop backend is only used for a FOREGROUND box (its teardown is bounded to the \
             box's run); drop -d / -it to get the disk-backed quota"
        } else {
            "the ext4-loop backend needs privilege: root (or the `disk` group) for /dev/loop-control, \
             plus mkfs.ext4 on the PATH"
        };
        eprintln!(
            "kern: vdisk:{} asked for a disk backend but is RAM-backed (tmpfs) here: {}. The size cap \
             is still enforced; the data is EPHEMERAL and counts against the box's memory.",
            vd.name, why
        );
    }
    // Rootless fallback: a size-capped tmpfs. Be honest about what it can't do.
    if vd.iops.is_some() || vd.bandwidth.is_some() || vd.persistent {
        eprintln!(
            "kern: vdisk:{} - iops/bandwidth/persistent need the ext4-loop backend (root, foreground \
             box); the rootless tmpfs backend applies only the size cap",
            vd.name
        );
    }
    // The tmpfs is RAM-backed, so `size` counts against RAM (correctly charged to the box's memory
    // cgroup - a write past `--memory` OOM-kills the box, exit 137; verified) AND its data is
    // EPHEMERAL - gone when the box exits. Say both, so a large scratch isn't mistaken for a disk.
    if vd.size.is_some_and(|b| b >= 1 << 30) {
        eprintln!(
            "kern: vdisk:{} is RAM-backed (tmpfs) rootless - its data is EPHEMERAL (gone when the box \
             exits) and its size counts against RAM; pair a large vdisk with --memory (or run a \
             foreground box as root for the persistent ext4 backend)",
            vd.name
        );
    }
    kern_isolation::VdiskMount {
        name: vd.name,
        size: vd.size,
        host_dir: None,
    }
}

/// Build a cgroup v2 `io.max` line for a device: `MAJ:MIN` + read/write IOPS (from `--iops`) and
/// read/write bytes-per-second (from `--bandwidth`), applied symmetrically to reads and writes.
fn io_max_line(maj: u32, min: u32, iops: Option<u64>, bandwidth: Option<u64>) -> String {
    let mut s = format!("{maj}:{min}");
    if let Some(n) = iops {
        s.push_str(&format!(" riops={n} wiops={n}"));
    }
    if let Some(b) = bandwidth {
        s.push_str(&format!(" rbps={b} wbps={b}"));
    }
    s
}

/// Parsed inputs for [`build_spec`].
struct BuildSpec<'a> {
    name: &'a BoxName,
    /// The root's layers, TOP first, one path each: `--rootfs` and a pulled image are one entry, a
    /// built image is several. Kept a list until the mount, where [`kern_isolation::overlay_lowerdir`]
    /// escapes and joins it; a `:`-joined string broke on the first `:` in a host path.
    lower: Vec<String>,
    cmd: Vec<String>,
    read_only: bool,
    landlock_rw: Vec<String>,
    net_ips: Vec<std::net::Ipv4Addr>,
    /// See [`kern_isolation::SandboxSpec::box_addr`].
    box_addr: bool,
    pod_bridges: Vec<kern_isolation::BridgeAttach>,
    apparmor: Option<String>,
    volumes: Vec<Volume>,
    env: Vec<(String, String)>,
    workdir: Option<String>,
    share_net: bool,
    /// `--pod`: the pod holder PID whose user+net ns this box joins (`None` = its own).
    pod_holder: Option<i32>,
    /// `--ipc container:<box>`: that box's PID 1, whose IPC namespace this box enters.
    ipc_from: Option<i32>,
    /// The host directory bound at `/dev/shm` (`--ipc shareable`, or the one joined).
    shm_dir: Option<String>,
    /// The box's own `/etc` files' directory (`kern_isolation::SandboxSpec::etc_dir`).
    etc_dir: Option<String>,
    uid_range: UidRange,
    bind_rootfs: bool,
    /// `--privileged`: relax seccomp for a nested `kern box` (rootless-only).
    privileged: bool,
    /// `--require-limits`: fail-closed if a resource cap cannot be enforced (else best-effort uncapped).
    require_limits: bool,
    /// `--allow-uncapped`: accept running uncapped silently (no best-effort notice). XOR require_limits.
    allow_uncapped: bool,
    /// The box's seccomp filter, RESOLVED by the caller (explicit `KERN_SECCOMP` > profile > default)
    /// into a value, not read from the environment here - see [`resolve_seccomp_mode`].
    seccomp_mode: kern_isolation::SeccompFilter,
    /// INTERNAL (build): a persistent overlay upper dir; overlays `lower` and keeps writes there.
    overlay_upper: Option<String>,
    memory: Option<u64>,
    /// `--shm-size`: an explicit `/dev/shm` cap in bytes. `None` derives one from `memory`.
    shm_size: Option<u64>,
    memory_swap_max: Option<u64>,
    cpus: Option<f64>,
    cpuset: Option<String>,
    vgpio_devs: Vec<String>,
    vgpio_sysfs: Vec<String>,
    /// See `kern_isolation::SandboxSpec::gpu_sysfs`.
    gpu_sysfs: Vec<String>,
    gpu_enumeration: kern_isolation::GpuEnumeration,
    refresh_ldcache: bool,
    /// See `kern_isolation::SandboxSpec::ldconfig_dirs`.
    ldconfig_dirs: Vec<String>,
    /// The host-path binds to present with docker's ownership: see `kern_isolation`'s
    /// `prepare_idmapped_binds` and [`idmap_bind_candidates`].
    idmap_binds: Vec<(String, String)>,
    /// Box targets where a SOCKET may be bound: a build step's SSH agents, nothing else.
    socket_binds: Vec<String>,
    /// See `kern_isolation::SandboxSpec::own_volume_targets`.
    own_volume_targets: Vec<String>,
    /// `--security-opt no-new-privileges`.
    no_new_privs: bool,
    vdisks: Vec<kern_isolation::VdiskMount>,
    secrets: Vec<kern_isolation::Secret>,
    copy_in: Vec<kern_isolation::CopyIn>,
    ssh: Option<kern_isolation::SshSetup>,
    hostname: Option<String>,
    tun: bool,
    init: bool,
    idle: bool,
    tmpfs: Vec<kern_isolation::TmpfsMount>,
    run_as: Option<(u32, u32)>,
    /// The supplementary groups the image puts that user in. See
    /// [`crate::commands::supplementary_gids`] for why they are resolved and when they are not.
    extra_gids: Vec<u32>,
    /// A GPU grant whose nodes open only through a group: see `kern_isolation::SandboxSpec::keep_groups`.
    keep_groups: bool,
    pids_max: Option<u64>,
    caps: kern_isolation::CapSpec,
    io_max: Vec<String>,
    io_weight: Option<u64>,
    /// `--add-host NAME:IP` entries (`host-gateway` already resolved to a concrete address).
    extra_hosts: Vec<(String, String)>,
    /// See [`kern_isolation::SandboxSpec::user_etc_files`].
    user_etc_files: Vec<String>,
    memory_low: Option<u64>,
    cpu_weight: Option<u64>,
    dns: Vec<String>,
    dns_search: Vec<String>,
    dns_options: Vec<String>,
    /// `--ulimit`, pre-resolved to `(RLIMIT_*, soft, hard)`.
    ulimits: Vec<(i32, u64, u64)>,
    /// `--sysctl KEY=VALUE`, applied inside the box's namespaces.
    sysctls: Vec<(String, String)>,
}

/// Build the sandbox spec. **Always an overlay** (the image/rootfs is the read-only lower; a
/// private upper takes writes) over a scratch tree under the runtime dir, removed after the box
/// exits. `--read-only` then remounts that overlay read-only.
///
/// Why overlay even for `--read-only` (rather than a plain bind + remount-ro): on some kernels a
/// **bind** mount cannot be remounted read-only inside a user namespace (e.g. Android-kernel
/// boards return EPERM - the bind inherits a lock from a host mount the child userns doesn't own),
/// whereas an **overlay** has its own superblock created in the namespace and *can* be remounted
/// read-only. Using overlay for both modes makes `--read-only` work everywhere and keeps the
/// image immutable (writes, when allowed, only ever hit the discarded upper).
///
/// When `--net` shares the host network, the host's `/etc/resolv.conf` is copied into the upper
/// so DNS works out of the box.
/// Resolve the resource-cap posture from the two flags and their env fallbacks, in ONE place, and
/// reject the contradiction on the RESOLVED values rather than on the raw flags. This is what catches
/// the mixed forms a flag-only parse check misses: `--require-limits` paired with `KERN_ALLOW_UNCAPPED`
/// (or `--allow-uncapped` with `KERN_REQUIRE_LIMITS`). `require`/`allow` are `flag || env`, so an env
/// can only ENABLE, never override an explicit flag - the safe direction for a fail-closed control.
/// Pure and total: it reads no environment itself (the caller passes the two resolved env booleans),
/// so it unit-tests every combination without touching the process state.
fn resolve_limit_policy(
    require_flag: bool,
    require_env: bool,
    allow_flag: bool,
    allow_env: bool,
) -> Result<(bool, bool), Error> {
    let require = require_flag || require_env;
    let allow = allow_flag || allow_env;
    if require && allow {
        return Err(Error::Usage(
            "--require-limits and --allow-uncapped are mutually exclusive (one refuses an \
             unenforceable cap, the other accepts it); this also holds when either is set through \
             KERN_REQUIRE_LIMITS or KERN_ALLOW_UNCAPPED",
        ));
    }
    Ok((require, allow))
}

/// The host's resolver as `--dns`, `--dns-search` and `--dns-option` would state it: the
/// `nameserver` lines, `search` (or `domain`) and `options`. Comments and other directives are not
/// carried. Empty when the host has no readable `/etc/resolv.conf`.
fn parse_resolv(text: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let (mut ns, mut search, mut options) = (Vec::new(), Vec::new(), Vec::new());
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut words = line.split_whitespace();
        match words.next() {
            Some("nameserver") => ns.extend(words.next().map(str::to_string)),
            Some("search" | "domain") => search = words.map(str::to_string).collect(),
            Some("options") => options.extend(words.map(str::to_string)),
            _ => {}
        }
    }
    (ns, search, options)
}

/// The mounts in the order they can all be seen: a parent before what is mounted under it, whatever
/// order they were written in, as Docker orders them. STABLE, so mounts at one depth keep the order
/// they were given. MEASURED (Grok's round 17, case y10): `-v a:/data/sub -v b:/data` mounted `/data`
/// over `/data/sub`, and a write to `/data/sub` failed with "nonexistent directory".
fn mount_order(mut volumes: Vec<Volume>) -> Vec<Volume> {
    volumes.sort_by_key(|v| std::path::Path::new(&v.target).components().count());
    volumes
}

fn build_spec(b: BuildSpec) -> Result<(SandboxSpec, Option<PathBuf>), Error> {
    // A `--net` box with its own `/etc` directory, in an overlay, and no resolver of its own asked
    // for: it gets the host's, BOUND from that directory (`setup_resolv_conf`) rather than copied into
    // the upper, which a `kern commit` would keep. A `--bind-rootfs` box is left as it was: kern does
    // not write into a user's rootfs for DNS, by design (see the note further down).
    let host_resolver_bound = b.share_net
        && b.etc_dir.is_some()
        && !b.bind_rootfs
        && b.dns.is_empty()
        && b.dns_search.is_empty()
        && b.dns_options.is_empty();
    let (dns, dns_search, dns_options) = if host_resolver_bound {
        parse_resolv(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
    } else {
        (b.dns.clone(), b.dns_search.clone(), b.dns_options.clone())
    };
    // Hostname: `--hostname` wins, else the box name (the box's own UTS namespace, so it's private).
    let hostname = b
        .hostname
        .clone()
        .unwrap_or_else(|| b.name.as_str().to_string());

    // `--bind-rootfs`: skip the overlay and bind the rootfs directly. On kernels with a slow
    // overlayfs mount (some Android-kernel boards: ~31 ms for an overlay vs ~8 ms for a bind) this
    // is the difference between winning and losing on raw start. The trade-off - accepted by the
    // explicit flag - is that the source is mutable and shared: writes land in the rootfs dir and
    // boxes sharing one rootfs are not isolated from each other. There is no overlay scratch.
    //
    // Unlike the overlay path, we deliberately do NOT inject `/etc/resolv.conf` here even with
    // `--net`: that would be a host-side, privileged write into the user-supplied rootfs, and a
    // symlink there (e.g. `/etc/resolv.conf -> ../../host/file`) would make it clobber a file
    // *outside* the rootfs. A bind-mode box uses whatever `/etc/resolv.conf` its rootfs already
    // ships (`--net` still gives outbound networking; add a resolv.conf to the rootfs if needed).
    // The rootfs strategy is the ONLY thing that differs between bind and overlay: pick
    // `(root, mode, overlay, cleanup)` here, then build the one shared SandboxSpec below (its ~27
    // other fields were duplicated field-for-field in both branches - a silent-drift hazard).
    let (root, mode, overlay, eph): (String, MountMode, Option<OverlayDirs>, Option<PathBuf>) = if b
        .bind_rootfs
    {
        // A BIND MOUNT IS ONE DIRECTORY, and a layered root is several: binding the joined string
        // named a path that did not exist, and the mount failed with a bare `ENOENT`. `--rootfs` and a
        // pulled image are one layer, which is the only case a bind can serve.
        let one = match b.lower.as_slice() {
            [one] => one.clone(),
            [] => {
                return Err(Error::Sandbox(
                    "--bind-rootfs: the root has no directory to bind".into(),
                ))
            }
            layers => {
                return Err(Error::Sandbox(format!(
                "--bind-rootfs binds ONE directory and this root has {} layers (a locally built \
                     image); drop --bind-rootfs to mount it as an overlay",
                layers.len()
            )))
            }
        };
        (one, MountMode::Bind, None, None)
    } else {
        // The writable overlay upper. Normally an ephemeral scratch (discarded on exit). Where
        // `overlay_upper` is set the UPPER persists there instead, and two callers set it: a `kern
        // build` RUN step, so successive RUN/COPY steps accumulate into the build layer, and a
        // `--keep` box, whose layer is its own directory under `$XDG_DATA_HOME` (see
        // [`crate::keepbox`]) so `kern start` finds it again by name. overlayfs requires upperdir and
        // workdir on the SAME filesystem, so both live under that root (work is cleared at every
        // start - overlay wants a fresh workdir); only `merged`, a bare mountpoint, stays ephemeral.
        let eph = scratch_dir().join(format!("{}-{}", b.name.as_str(), std::process::id()));
        // Create the ephemeral parent once (0700) so the per-leaf creates below (`upper`/`work`/`merged`,
        // all under `eph` in the common case) are a single bare mkdir each instead of each re-walking
        // and re-stat-ing the shared parent chain - a few fewer serial pre-fork syscalls per box.
        // Name the directory. `overlay scratch: Permission denied (os error 13)` was the whole
        // message, and a reader cannot act on it: the path is derived from `$XDG_RUNTIME_DIR` when
        // that is set, so the fix is usually to unset or correct a variable the message never
        // mentioned. `scratch_dir` now falls back when that variable is unusable, so reaching this
        // error means the fallback failed too - which makes the path the only useful thing to say.
        own_only_dir(&eph)
            .map_err(|e| Error::Sandbox(format!("overlay scratch {}: {e}", eph.display())))?;
        let merged = eph.join("merged");
        let (upper, work) = match &b.overlay_upper {
            Some(dir) => {
                let root = PathBuf::from(dir);
                let w = root.join("work");
                // A SYMLINK OR A FILE AT `upper`/`work` IS REFUSED, NEVER FOLLOWED, and this comes
                // before the clearing below because the clearing would otherwise empty whatever the
                // link points at. `own_only_dir` creates the directory and accepts one that is
                // already there, so a symlink at that name sends the box's whole writable layer
                // wherever it points: MEASURED, with a kept box's `upper` replaced by a link to a
                // host directory, the box's `etc`, `root` and `sys` deltas were written into that
                // directory. Both names live in a 0700 directory of the user's own, so this is
                // defence in depth and not a boundary - but the kept-box store is a sibling tree an
                // operator may hand to a box on purpose, and a box that was given it could plant one
                // for a LATER `kern start` to write through.
                for (what, path) in [("upper", build_upper_dir(&root)), ("work", w.clone())] {
                    if let Ok(m) = std::fs::symlink_metadata(&path) {
                        if !m.is_dir() {
                            return Err(Error::Sandbox(format!(
                                "overlay {what} {}: it is {}, not a directory, so kern will not \
                                 write a box's layer through it. Remove it, or `kern rm <name>` \
                                 and create the box again",
                                path.display(),
                                if m.file_type().is_symlink() {
                                    "a symlink"
                                } else {
                                    "a file"
                                }
                            )));
                        }
                    }
                }
                // overlayfs REQUIRES an empty workdir, so this is a precondition, not tidying. Left
                // discarded, a refused removal surfaced later as a bare `mount: invalid argument` with
                // no way to connect it to the leftover directory that caused it.
                //
                // THROUGH THE FORCE REMOVER, because the thing to remove is one overlayfs made. A
                // used workdir holds `work/work` at mode 000, which `remove_dir_all` cannot even
                // traverse: MEASURED, a box started twice on the same `--overlay-upper` failed the
                // second time with "cannot clear it ... Permission denied (os error 13)", so a
                // persistent writable layer could be written once and never reused. `remove_build_tree`
                // chmods the directories it walks and falls back to a removal inside an id-mapped user
                // namespace for anything owned by a subordinate uid, which is what a `--uid-range`
                // box leaves. It is best effort, so the emptiness is checked afterwards and the
                // refusal, when it comes, still names the directory.
                remove_build_tree(&w);
                // Afterwards, because the removal is best effort: either it is gone, or it is there
                // and empty (which overlayfs accepts), or the refusal names it.
                let cleared = match std::fs::read_dir(&w) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
                    Ok(mut entries) => Ok(entries.next().is_none()),
                    Err(e) => Err(e),
                };
                match cleared {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(Error::Sandbox(format!(
                            "overlay work dir {}: it is not empty and could not be cleared, and \
                             overlayfs requires it empty",
                            w.display()
                        )))
                    }
                    Err(e) => {
                        return Err(Error::Sandbox(format!(
                            "overlay work dir {}: cannot read it to check it is empty, which \
                             overlayfs requires: {e}",
                            w.display()
                        )))
                    }
                }
                (build_upper_dir(&root), w)
            }
            None => (eph.join("upper"), eph.join("work")),
        };
        own_only_dir(&upper).map_err(|e| Error::Sandbox(format!("overlay upper: {e}")))?;
        // overlayfs presents the merged root's mode as the UPPER dir's mode. The upper is 0700 (own-only)
        // by default, which makes the box's `/` un-traversable by ANY dropped, cap-less non-root uid →
        // exec/read fails EACCES on `/` itself (the first path component). A `--user` uid hits this, but
        // so does the far more common case: an OCI image whose ENTRYPOINT drops privilege internally
        // (postgres/redis/mysql/nginx `setpriv`/`gosu` to a service uid) - there is no `--user`, yet the
        // workload still ends up non-root and needs a world-traversable `/`. So give the box a normal
        // 0755 root (exactly like a real rootfs) whenever privilege MIGHT be dropped: an explicit
        // non-root `--user`, OR a `--uid-range` box (which exists precisely to run such images). This is
        // the fix for the "official images don't start" gap. It's safe: the HOST scratch dir is still
        // 0700 (no other host user can enter), and root=0755 is the norm for every real filesystem -
        // it's the in-box view only, and the box's isolation is the namespace, not the root's mode.
        //
        // A POD MEMBER (`pod_holder` set) gets the same treatment: it joins a shared user namespace that
        // may map a subordinate uid range (`pod create --uid-range`), and its image may drop privilege to
        // a service uid - but the box's own `uid_range` flag is false there (the range lives on the pod
        // holder, not this box), so it must be included explicitly or postgres/redis/… in a pod hit the
        // exact EACCES-on-`/` gap this whole block fixes. Harmless for a single-uid pod (no other uid to
        // traverse). Found via a live python+postgres pod stack: the entrypoint's `gosu postgres` drop
        // could not traverse the 0700 `/`, so every PATH lookup failed "not found".
        let root_traversable = matches!(b.run_as, Some((u, _)) if u != 0)
            || b.uid_range.is_on()
            || b.pod_holder.is_some();
        if root_traversable {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&upper, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| Error::Sandbox(format!("overlay upper perms: {e}")))?;
        }
        for d in [&work, &merged] {
            std::fs::create_dir_all(d).map_err(|e| Error::Sandbox(format!("scratch dir: {e}")))?;
        }
        // With `--net` sharing the host network, the box needs the host's resolver. Given through the
        // box's own `/etc` directory when it has one (see `host_resolver_bound` below), a bind like
        // `/etc/hosts`, so `kern commit` never bakes the host's DNS into an image. MEASURED before:
        // the copy written HERE, into the upper, was a change of the box like any other, and a commit
        // of a `--net host` box carried the host's systemd-resolved stub. The copy stays only for a
        // box with no such directory. (Best-effort: no host resolv.conf → IPs still work.)
        if b.share_net && b.etc_dir.is_none() {
            if let Ok(conf) = std::fs::read("/etc/resolv.conf") {
                let etc = upper.join("etc");
                // Best-effort, and now audible. A box whose `resolv.conf` could not be written still
                // runs and still reaches every literal IP, so this must not fail the box - but silence
                // turned "DNS does not resolve in here" into a symptom with no stated cause.
                let placed = std::fs::create_dir_all(&etc)
                    .and_then(|()| std::fs::write(etc.join("resolv.conf"), conf));
                if let Err(e) = placed {
                    eprintln!(
                        "kern: warning: could not place /etc/resolv.conf in the box: {e} - \
                         name resolution will not work inside it (literal IPs still do)"
                    );
                }
            }
        }
        (
            merged.to_string_lossy().into_owned(),
            MountMode::Overlay,
            Some(OverlayDirs {
                lower: b.lower,
                upper: upper.to_string_lossy().into_owned(),
                work: work.to_string_lossy().into_owned(),
                // Volatile only where the upper is the box's ephemeral scratch: a `--overlay-upper`
                // (a kept box's layer, a build step's, a copy of a stopped box) persists. The caller
                // turns it off for a box that restarts in place (see `mount_overlay`).
                volatile: b.overlay_upper.is_none(),
            }),
            // Clean up work/merged (and, when the upper is ephemeral, the upper too) after the box
            // exits; a build's persistent upper lives outside `eph`, owned by the build driver.
            Some(eph),
        )
    };

    // Resolve the cap posture from flags + env in ONE place, and reject the contradiction on the
    // RESOLVED values (so `--require-limits` + `KERN_ALLOW_UNCAPPED`, and every other mix, is caught -
    // a flag-only parse check would miss the env combinations).
    let (require_limits, allow_uncapped) = resolve_limit_policy(
        b.require_limits,
        kern_common::env_flag("KERN_REQUIRE_LIMITS"),
        b.allow_uncapped,
        kern_common::env_flag("KERN_ALLOW_UNCAPPED"),
    )?;

    let spec = SandboxSpec {
        root,
        mode,
        overlay,
        volumes: mount_order(b.volumes),
        read_only: b.read_only,
        landlock_rw: b.landlock_rw,
        net_ips: b.net_ips,
        box_addr: b.box_addr,
        pod_bridges: b.pod_bridges,
        apparmor: b.apparmor,
        command: b.cmd,
        hostname,
        env: b.env,
        workdir: b.workdir,
        share_net: b.share_net,
        pod_holder: b.pod_holder,
        // Set by the caller once a prepared network is claimed for this box (see `netpool`).
        net_slot: false,
        ipc_from: b.ipc_from,
        shm_dir: b.shm_dir,
        etc_dir: b.etc_dir,
        uid_range: b.uid_range,
        memory_max: b.memory,
        // `--shm-size` when given, else the cap that is ACTUALLY in force: `--memory` when the operator
        // set one, and kern's own 512 MiB default when they did not. Resolved here because this is
        // where that default lives - `SandboxSpec::memory_max` carries the raw flag, so deriving from
        // it inside the isolation crate left the common case (no `--memory`) unsized, which is the
        // exact case that was reporting half the HOST's RAM to a box the cgroup holds at 512 MiB.
        shm_max: Some(
            b.shm_size
                .unwrap_or_else(|| b.memory.unwrap_or(SCOPE_MEMORY_MAX_BYTES)),
        ),
        memory_swap_max: b.memory_swap_max,
        cpuset: b.cpuset,
        cpus: b.cpus,
        tty_slave: None,
        pty_sock: None,
        pty_sock_parent: None,
        vgpio_devs: b.vgpio_devs,
        vgpio_sysfs: b.vgpio_sysfs,
        gpu_sysfs: b.gpu_sysfs,
        gpu_enumeration: b.gpu_enumeration,
        // The loader caches a GPU box's `ldconfig` produced, kept beside the image cache for the
        // next box of the same image and grant: see `kern_isolation`'s `ldcache_key`.
        ldcache_dir: if b.refresh_ldcache {
            crate::kern_xdg_root("XDG_CACHE_HOME", ".cache")
                .map(|r| r.join("ldcache").to_string_lossy().into_owned())
        } else {
            None
        },
        refresh_ldcache: b.refresh_ldcache,
        ldconfig_dirs: b.ldconfig_dirs,
        idmap_binds: b.idmap_binds,
        socket_binds: b.socket_binds,
        own_volume_targets: b.own_volume_targets,
        no_new_privs: b.no_new_privs,
        vdisks: b.vdisks,
        secrets: b.secrets,
        copy_in: b.copy_in,
        ssh: b.ssh,
        tun: b.tun,
        init: b.init,
        idle: b.idle,
        tmpfs: b.tmpfs,
        run_as: b.run_as,
        extra_gids: b.extra_gids,
        keep_groups: b.keep_groups,
        pids_max: b.pids_max,
        caps: b.caps,
        io_max: b.io_max,
        io_weight: b.io_weight,
        extra_hosts: b.extra_hosts,
        user_etc_files: b.user_etc_files,
        memory_low: b.memory_low,
        cpu_weight: b.cpu_weight,
        dns,
        dns_search,
        dns_options,
        ulimits: b.ulimits,
        sysctls: b.sysctls,
        privileged: b.privileged,
        // Resolved above (flag || env, contradiction rejected). `--require-limits`/`KERN_REQUIRE_LIMITS`
        // fail-closed; `--allow-uncapped`/`KERN_ALLOW_UNCAPPED` accept-uncapped; mutually exclusive.
        require_limits,
        allow_uncapped,
        // The seccomp filter, RESOLVED ONCE by the caller (`resolve_seccomp_mode`: explicit
        // `KERN_SECCOMP` > `--security-profile` > default) into `b.seccomp_mode` - a value, never a
        // re-read of the environment here. PID 1 installs it and the instance record carries it, so
        // `kern exec` reproduces the box's filter (a profile-set allowlist reproduces as allowlist, not
        // as the wider denylist). Single point of resolution for the box's whole lifetime.
        seccomp_mode: b.seccomp_mode,
    };
    // Audit mode is a validation aid, deliberately LESS confined than the shipped denylist (its
    // log-and-run default lets clone3/io_uring RUN instead of returning ENOSYS). Warn loudly, once per
    // box, so it can never be mistaken for a production posture on an operator who set the env by habit.
    if spec.seccomp_mode == kern_isolation::SeccompFilter::AllowlistAudit {
        eprintln!(
            "kern: warning: KERN_SECCOMP=allowlist-audit is a VALIDATION mode - it records the syscalls a \
             real allowlist would refuse but LETS THEM RUN (clone3, io_uring, and every other \
             ENOSYS-denied call), so the box is LESS confined than the default allowlist. The kill set \
             still kills; do NOT use this as a production posture."
        );
    }
    Ok((spec, eph))
}

/// The third field of a `-v` spec: mount options kern reads, and options it accepts and does not act
/// on.
///
/// `z` AND `Z` ARE SELINUX RELABEL REQUESTS, and refusing them cost a whole stack. Docker relabels
/// the host path so a confined container may read it; kern sets no SELinux label on anything, so the
/// request is satisfied by there being nothing to relabel. MEASURED on Supabase's own
/// `docker-compose.yml`, 587 lines and 11 services: three of its binds carry `:z`/`:Z` and the first
/// box refused to start with `bad -v … (expected src:dst[:ro])`, which named the wrong thing - the
/// spec was not malformed, it was Docker's.
///
/// THE macOS PERFORMANCE HINTS ARE THE SAME SHAPE: `cached`, `delegated` and `consistent` describe
/// how a bind is synchronised through a VM that does not exist on Linux, and Docker itself ignores
/// them there. `nocopy` asks that a named volume NOT be seeded from the image, which kern reads.
///
/// AN UNKNOWN OPTION IS STILL AN ERROR. The table is a list of things kern has decided about; a
/// value nobody has decided about must not be silently dropped, because the next one may be a
/// boundary.
fn volume_option(opt: &str) -> Option<VolumeOpt> {
    match opt {
        "ro" => Some(VolumeOpt::ReadOnly),
        "rw" => Some(VolumeOpt::ReadWrite),
        "nocopy" => Some(VolumeOpt::NoCopy),
        // SELinux relabelling and the macOS consistency hints: accepted, acted on by nobody here.
        "z" | "Z" | "cached" | "delegated" | "consistent" => Some(VolumeOpt::Inert),
        _ => None,
    }
}

/// What one `-v` option means to kern.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VolumeOpt {
    ReadOnly,
    ReadWrite,
    /// Do not seed an empty named volume from the image.
    NoCopy,
    /// Recognised, and there is nothing for kern to do about it.
    Inert,
}

/// The binds of a box that get docker's ownership (see `kern_isolation`'s `prepare_idmapped_binds`):
/// the caller's own HOST PATHS, and only when kern is real root, where docker's identity is the
/// thing a docker user prepared their directories for.
///
/// NOT A NAMED VOLUME: its directory is kern's storage, written by the box under kern's own map since
/// the volume was made, and docker's volumes are not the user's to `chown` either. NOT kern's own
/// binds (the GPU driver files and device nodes), which are added after this is computed and are
/// root's, the one id both mappings agree on. NOT rootless: there the host directory belongs to the
/// caller, who is the box's root, exactly as under rootless docker.
pub(crate) fn idmap_bind_candidates(
    volumes: &[Volume],
    initial_root: bool,
) -> Vec<(String, String)> {
    if !initial_root {
        return Vec::new();
    }
    let named_root = crate::volume::volumes_dir();
    volumes
        .iter()
        .filter(|v| {
            crate::volume::name_of_data_dir_under(&named_root, std::path::Path::new(&v.source))
                .is_none()
        })
        .map(|v| (v.source.clone(), v.target.clone()))
        .collect()
}
/// Parse `-v src:dst[:opt,opt…]` specs into [`Volume`]s. The target must be absolute; the source is a
/// volume name, an absolute path, or a `./`-style path relative to the current directory, and must
/// exist on the host. The options are read by [`volume_option`].
pub(crate) fn parse_volumes(specs: &[String]) -> Result<Vec<Volume>, Error> {
    let mut out = Vec::with_capacity(specs.len());
    for s in specs {
        let (source, target, read_only) = split_volume_spec(s)?;
        out.push(resolve_volume(
            &source,
            &target,
            read_only,
            &format!("-v '{s}'"),
        )?);
    }
    Ok(out)
}

/// Split one `-v src:dst[:opt,opt…]` spec into its three fields.
///
/// DOCKER'S GRAMMAR, INCLUDING ITS LIMIT: the fields are separated by `:`, so a SOURCE containing a
/// `:` cannot be written in this form at all, here or on the reference. What changed is the refusal:
/// a spec with four fields was reported as `unknown mount option '/data'`, which names the TARGET the
/// caller asked for and says nothing about the real cause. `--mount type=bind,src=…,dst=…` carries
/// each field separately and takes a source with a `:` (and, quoted, one with a `,`), so the message
/// points there.
pub(crate) fn split_volume_spec(s: &str) -> Result<(String, String, bool), Error> {
    let parts: Vec<&str> = s.split(':').collect();
    let (source, target, read_only) = match parts.as_slice() {
        [src, dst] => (*src, *dst, false),
        // THE OPTION FIELD IS A COMMA-SEPARATED LIST, which is what Docker accepts: `:ro,z` is
        // one field with two options, and splitting on `:` alone made it a fourth part and an
        // error. The last of `ro`/`rw` wins, as it does for a mount option list.
        [src, dst, opts] => {
            let mut ro = false;
            for opt in opts.split(',').filter(|o| !o.is_empty()) {
                match volume_option(opt) {
                    Some(VolumeOpt::ReadOnly) => ro = true,
                    Some(VolumeOpt::ReadWrite) => ro = false,
                    Some(VolumeOpt::NoCopy | VolumeOpt::Inert) => {}
                    None => {
                        // AN ABSOLUTE PATH IN THE OPTION FIELD IS ALMOST ALWAYS A `:` IN THE
                        // SOURCE, not a typo in an option name. `-v /tmp/a:b:/data` split into
                        // three, so kern reported `/data` - the TARGET the caller asked for - as
                        // an unknown mount option, and said nothing about the real cause. The
                        // option field is never a path, so this is safe to name.
                        if opt.starts_with('/') {
                            return Err(Error::Sandbox(format!(
                                    "bad -v '{s}': '{opt}' is where the mount OPTIONS go, and it \
                                     looks like a path, so the source almost certainly contains a \
                                     `:`. This form separates its fields with `:` and cannot carry \
                                     one - use `--mount type=bind,src=<source>,dst={opt}` instead, \
                                     which carries each field separately (quote a source containing \
                                     a comma: src=\"/a,b\")"
                                )));
                        }
                        return Err(Error::Sandbox(format!(
                            "bad -v '{s}': unknown mount option '{opt}' (kern reads ro, rw and \
                                 nocopy, and accepts z, Z, cached, delegated and consistent)"
                        )));
                    }
                }
            }
            (*src, *dst, ro)
        }
        _ => {
            return Err(Error::Sandbox(format!(
                "bad -v '{s}': it has {} `:`-separated fields and this form takes two or three \
                     (src:dst[:opts]). A source path containing a `:` cannot be written as `-v` - \
                     use `--mount type=bind,src=<source>,dst=<target>[,ro]`, which carries each \
                     field separately (quote a source containing a comma: src=\"/a,b\")",
                parts.len()
            )))
        }
    };
    Ok((source.to_string(), target.to_string(), read_only))
}

/// Say so when a writable bind's source is a directory another user owns on this host: a box's root
/// is the caller here, so it can neither chown nor chmod what is in it, and a service that does
/// (a database setting up its data directory) fails, repeatedly, with `Operation not permitted`.
///
/// MEASURED on 0.51.3 (alpine, `chown 70:70` + `chmod 700` from box root): a bind of a folder on C:\
/// under WSL (drvfs, uid=0) and a bind of a root-owned Linux directory both refused; a directory the
/// caller owns and a named volume both worked. Supabase's database restarted for hours on the first.
/// As root there is nothing to say: a box's root is the host's. Once per path per process.
///
/// NOT FOR A FOLDER OF THE MAC. The VM shows it as uid 0's, and `chown` and `chmod` from a box work
/// there: MEASURED, both exit 0. The note was false on every `-v` of one.
fn note_unownable_bind(shown: &str, canon: &std::path::Path) {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: getuid takes no arguments.
    let me = unsafe { libc::getuid() };
    if me == 0 {
        return;
    }
    if ["/tmp", "/dev", "/run", "/proc", "/sys"]
        .iter()
        .any(|p| canon.starts_with(p))
    {
        return;
    }
    let Ok(meta) = std::fs::metadata(canon) else {
        return;
    };
    if !meta.is_dir() || meta.uid() == me {
        return;
    }
    if crate::localtls::in_the_macs_vm() && on_fuse(canon) {
        return; // a folder of the Mac: see the doc
    }
    static SAID: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());
    let mut said = SAID
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if said.iter().any(|p| p == canon) {
        return;
    }
    said.push(canon.to_path_buf());
    let wsl_drive = canon.starts_with("/mnt/") && canon.components().count() >= 3;
    eprintln!(
        "kern: note: {shown}: {} is owned by uid {} on this host, not by you, so the box's root \
         cannot chown or chmod what is in it; a service that does (a database setting up its data \
         directory) fails there. A named volume does not have this limit{}",
        canon.display(),
        meta.uid(),
        if wsl_drive {
            "; on WSL, `kern doctor` says how C:\\ is mounted and install.ps1 sets it right"
        } else {
            ""
        }
    );
}

/// Is `path` on a FUSE filesystem, which virtiofs, the Mac's shared folders in its VM, is one of?
#[allow(clippy::unnecessary_cast)] // `f_type` is not the same integer on every target
fn on_fuse(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `statfs` is integers, for which all-zero is a valid value.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated and outlives the call; `st` is a live `statfs` only written here.
    unsafe { libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_type as i64 == 0x6573_5546 }
}

/// Turn one mount's FIELDS into a [`Volume`]: validate the target, resolve a named volume or a host
/// path, and refuse the registry. `shown` names the spec in every error, so `-v` and `--mount` each
/// report themselves.
///
/// SPLIT FROM THE PARSING SO `--mount` NEED NOT RE-JOIN. `parse_mount_spec` read its fields out of a
/// `key=value` list and then built a `src:dst:ro` string for this function to split again, so a
/// source with a `:` was destroyed by the very form that exists to carry it: `--mount
/// type=bind,src=/tmp/a:b,dst=/data` failed with `bad -v '/tmp/a:b:/data'`. The fields now travel as
/// fields, which is the same lesson as the overlay layer chain.
pub(crate) fn resolve_volume(
    source: &str,
    target: &str,
    read_only: bool,
    shown: &str,
) -> Result<Volume, Error> {
    {
        let s = shown;
        // The target is always an absolute, `.`/`..`-free, NUL-free path inside the box.
        if !target.starts_with('/') {
            return Err(Error::Sandbox(format!("{s}: target must be absolute")));
        }
        if target.contains('\0') {
            return Err(Error::Sandbox(format!("{s}: target has a NUL byte")));
        }
        if target.split('/').any(|c| c == "." || c == "..") {
            return Err(Error::Sandbox(format!(
                "{s}: target must not contain '.' or '..'"
            )));
        }
        // Refuse to shadow the box's own essential mounts: a `-v` exactly over `/`, `/proc`, `/sys` or
        // `/dev` would hide the sandbox's isolation setup (masked proc/sys, minimal dev). A SUBPATH
        // (e.g. `/dev/foo`, `/data`) is fine - only these exact roots are protected. Normalize the way
        // the mount actually resolves it (`open_in_root` splits on '/' and drops empty components), so
        // a leading-double-slash target like `//dev` - which trims to a non-matching string but still
        // resolves to `/dev` at mount time - can't slip past this guard.
        let comps: Vec<&str> = target.split('/').filter(|c| !c.is_empty()).collect();
        if comps.is_empty() || matches!(comps.as_slice(), ["proc"] | ["sys"] | ["dev"]) {
            let over = if comps.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", comps.join("/"))
            };
            return Err(Error::Sandbox(format!(
                "{s}: cannot mount over {over} (a box essential mount)"
            )));
        }
        // A NAMED volume resolves to its data dir (auto-created on first use); a PATH is
        // canonicalized symlink-free, so a missing source is rejected here rather than as an opaque
        // post-fork mount failure. `canonicalize` resolves a relative path (`.`, `./src`,
        // `../shared`) against the current directory, which is what makes `-v .:/app` work. No
        // containment guard on purpose: unlike compose, which confines binds under the project dir,
        // a direct CLI invocation can already name any absolute path, so resolving a relative one
        // grants nothing new and refusing `../shared:/x` would only break a legitimate call.
        // `volume::classify` owns the name-or-path decision so this site cannot disagree with it.
        let source = match crate::volume::classify(source) {
            // `<name>/<sub>`: a directory inside the named volume (`--mount volume-subpath=`).
            crate::volume::SourceKind::Named if source.contains('/') => {
                crate::volume::resolve_named_subpath(source)?
            }
            crate::volume::SourceKind::Named => crate::volume::resolve_named(source)?,
            crate::volume::SourceKind::Path => {
                // BEFORE THE CREATION BELOW: on a Mac it would make the VM's empty directory where
                // the Mac's files were meant to be (see `mac_unshared_source`).
                if let Some(msg) = mac_unshared_source(s, source) {
                    return Err(Error::Sandbox(msg));
                }
                // A MISSING SOURCE IS CREATED, WHICH IS WHAT DOCKER DOES and what compose files are
                // written against: "if you bind-mount a directory that does not yet exist, Docker
                // creates it on the host for you". kern refused, and a file that relies on it
                // stopped with a bare errno. MEASURED on two of Docker's own samples in one sitting:
                // `pihole-cloudflared-DoH` binds `/etc/pihole/` and `wireguard` binds
                // `/usr/share/appdata/wireguard/config`.
                //
                // CREATED ONLY WHERE THE CALLER ALREADY COULD, which is the whole difference between
                // this and Docker's daemon: `create_dir_all` runs as the user, so a path under
                // `/etc` or `/usr` fails with EACCES and is reported instead of being made. kern is
                // rootless, so the rule needs no policy of its own - the kernel is the policy.
                //
                // THE REGISTRY IS CHECKED BEFORE ANYTHING IS CREATED, on the nearest ancestor that
                // exists. The guard below runs on the canonical path and cannot run before the path
                // is there, so creating first would let a compose file plant empty directories
                // inside the registry and have the mount refused afterwards - the refusal would be
                // correct and the directories would still be there.
                if !std::path::Path::new(source).exists() {
                    // ⛔ A DEVICE IS NOT A DIRECTORY, AND THIS BRANCH USED TO TREAT IT AS ONE.
                    // Checked BEFORE anything is created, because creation is the risk: a root
                    // caller (the WSL distro tested today runs as root) could get an empty
                    // DIRECTORY made under /dev and bound where the workload expects a node.
                    // See `missing_device_source` for what was measured and what follows.
                    if let Some(msg) = missing_device_source(s, source) {
                        return Err(Error::Sandbox(msg));
                    }
                    if let Some(planned) = planned_bind_source(source) {
                        if !crate::registry::path_overlaps_trusted_state(&planned) {
                            // 0755, the mode Docker's daemon creates a missing bind source with
                            // (MEASURED: `root:root 755` under Docker, `775` under kern with the
                            // user's umask 002); the umask still applies on top.
                            use std::os::unix::fs::DirBuilderExt;
                            let _ = std::fs::DirBuilder::new()
                                .recursive(true)
                                .mode(0o755)
                                .create(source);
                        }
                    }
                }
                let canon = std::fs::canonicalize(source).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        Error::Sandbox(format!(
                            "{s}: source {source} does not exist and kern could not create it. \
                             Docker's daemon creates a missing bind source as root; kern is \
                             rootless, so it can only create one where you could yourself. Create \
                             it first, or point the mount at a path you own"
                        ))
                    } else {
                        Error::Sandbox(format!("{s}: source {source}: {e}"))
                    }
                })?;
                // A box that can WRITE the kern registry can forge a PEER box's recorded capability/
                // seccomp posture and elevate that peer's `kern exec` (proven, adversarial pass).
                // Refuse to bind a trust-bearing registry dir - or a parent that contains one - into
                // any box. Named volumes resolve in the SIBLING branch above and are unaffected.
                // ⛔ IT NAMES THE STATE, NOT THE PATH THE CALLER WROTE. The old wording was
                // "refusing to mount the kern registry ({canon})", which asserts that the path
                // asked for IS the registry. MEASURED on a WSLg host, where `XDG_RUNTIME_DIR` is
                // `/mnt/wslg/runtime-dir`: `-v /mnt/wslg:/mnt/wslg`, the mount Microsoft's own
                // container sample prints for a GUI app, was refused as "the kern registry
                // (/mnt/wslg)" while the registry is `/mnt/wslg/runtime-dir/kern`. The reader was
                // sent to look for a kern directory where their doc told them to find a display
                // socket, and the two paths are now both in the sentence.
                if let Some(state) = crate::registry::trusted_state_overlap(&canon) {
                    // The volumes and the history, when set on a disk of their own, are parts of the
                    // data root and carry its reason, not the registry's.
                    let data_part = ["volumes_dir", "history_dir"].iter().any(|k| {
                        crate::config::dir_setting(k)
                            .map(|d| std::fs::canonicalize(&d).unwrap_or(d))
                            .as_deref()
                            == Some(state.as_path())
                    });
                    let root = if data_part
                        || crate::keepbox::boxes_dir().parent() == Some(state.as_path())
                    {
                        StateRoot::Data
                    } else if crate::registry::config_root().as_deref() == Some(state.as_path()) {
                        StateRoot::Config
                    } else if crate::registry::mac_shim_dirs().contains(&state) {
                        StateRoot::MacShim
                    } else {
                        StateRoot::Registry
                    };
                    return Err(Error::Sandbox(kern_state_refusal(s, &canon, &state, root)));
                }
                if let Some(state) = crate::registry::image_cache_overlap(&canon) {
                    return Err(Error::Sandbox(kern_state_refusal(
                        s,
                        &canon,
                        &state,
                        StateRoot::Images,
                    )));
                }
                if let Some(msg) = host_ipc_source_refusal(s, &canon) {
                    return Err(Error::Sandbox(msg));
                }
                if !read_only {
                    note_unownable_bind(s, &canon);
                }
                canon.to_string_lossy().into_owned()
            }
            crate::volume::SourceKind::Neither => {
                return Err(Error::Sandbox(format!(
                    "{s}: source must be a volume name or a path (absolute, or ./ or ../)"
                )))
            }
        };
        // `:ro` ON A DEVICE NODE CANNOT DO WHAT THE READER THINKS, and it was accepted in silence.
        // `MS_RDONLY` governs the FILESYSTEM of the bind, not writes through the node to the
        // driver. Measured 2026-11-12: a write to a `:ro`-bound `/dev/null` is ACCEPTED and reaches
        // the driver, `O_RDWR` on a `:ro`-bound device node OPENS, and the control, a regular file
        // bound `:ro`, gives EROFS. So a caller writing `-v /dev/x:/dev/x:ro` to keep a box from
        // writing to a device got nothing of the kind and no sign of it.
        //
        // A WARNING AND NOT A REFUSAL: the bind is still the one the caller asked for and the node
        // still arrives, so refusing would break a working command to correct a belief. The flag
        // is not dropped either, because on a bind whose source is a DIRECTORY of nodes the
        // read-only mount still stops the box creating entries in it.
        if read_only {
            use std::os::unix::fs::FileTypeExt;
            if let Ok(meta) = std::fs::metadata(&source) {
                let kind = meta.file_type();
                if kind.is_char_device() || kind.is_block_device() {
                    eprintln!(
                        "kern: warning: {shown} asks for `:ro` on a device node. Read-only governs \
                         the bind's filesystem, not the device: the box can still open {source} \
                         read-write and write through it to the driver. To keep a device out of a \
                         box, do not bind it."
                    );
                }
            }
        }
        Ok(Volume {
            source,
            target: target.to_string(),
            read_only,
        })
    }
}

/// What an OOM line says about GPU memory on a device whose GPU shares the host's RAM. ONE spelling
/// for the box and `kern run`, which said it twice.
///
/// ⛔ "COUNTS AGAINST THE SAME CAP" WAS TRUE ONLY UNTIL THE DRIVER'S POOL WAS WARM. MEASURED on a
/// Jetson Orin Nano: after any process freed GPU memory, nvmap zeroed the pages into its page pool
/// (about 950 MiB within 30 s), and a box capped at 256 MiB then allocated and wrote 1 GiB from that
/// pool, charged to no cgroup; with `enable_page_pools=N` the same box was stopped every time.
pub(crate) const UNIFIED_MEMORY_NOTE: &str = "On a device with unified memory, GPU allocations \
     count against the same cap, except, on a Jetson, those the driver serves from its page pool \
     (`kern doctor` says whether it is on)";

/// The command a box/exec runs when none is given.
const DEFAULT_SHELL: &str = "/bin/sh";

/// `command` if non-empty, else a one-element argv of [`DEFAULT_SHELL`].
fn default_if_empty(command: &[String]) -> Vec<String> {
    if command.is_empty() {
        vec![DEFAULT_SHELL.to_string()]
    } else {
        command.to_vec()
    }
}

/// Parse the OPERATOR's `--env` specs: `K=V` (the value may contain `=`, the key may not be empty),
/// and `K` alone, which takes `K` from kern's own environment as docker's `-e K` does (and passes
/// nothing when it is not set, as docker passes nothing). The bare form is how a build step receives
/// a secret's value without it ever being on a command line: see `buildmounts`. An image's `Env` is
/// read by [`image_envs`], never here.
fn parse_envs(specs: &[String]) -> Result<Vec<(String, String)>, Error> {
    let mut out = Vec::with_capacity(specs.len());
    for s in specs {
        match s.split_once('=') {
            Some((k, v)) if !k.is_empty() => out.push((k.to_string(), v.to_string())),
            None if !s.is_empty() && !s.contains(char::is_whitespace) => {
                if let Ok(v) = crate::global_env_str(s) {
                    out.push((s.to_string(), v));
                }
            }
            _ => {
                return Err(Error::Sandbox(format!(
                    "bad --env '{s}' (expected K=V or K)"
                )))
            }
        }
    }
    Ok(out)
}

/// An IMAGE's `Env`, or a base image's in a build: `K=V` entries only, and an entry without `=` is
/// dropped. The bare form belongs to the OPERATOR (`-e K` takes `K` from kern's own environment, as
/// docker's does); read from an image, it handed the image the caller's value. FOUND BY AUDIT,
/// reproduced rootless: an image whose config listed `KERN_AUDIT_FAKE_TOKEN` and `HOME` received
/// the operator's token and home. Docker never fills an image's Env from the client.
pub(crate) fn image_envs(specs: &[String]) -> Vec<(String, String)> {
    specs
        .iter()
        .filter_map(|s| s.split_once('='))
        .filter(|(k, _)| !k.is_empty())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Parse `--env-file PATH` as the DOCKER CLI does (`opts.ParseEnvFile`), which is not the `.env`
/// format: each line is `KEY=value` with the value AS WRITTEN (quotes, ` #` and trailing spaces
/// kept), a bare `KEY` takes kern's own environment and is dropped when unset, leading whitespace,
/// blank lines and `#` lines are skipped, a BOM opens the file, and a name that is empty or holds a
/// space or tab is refused with Docker's sentence. MEASURED on Docker 29.1.3: `Q="quote"` gives
/// `"quote"`, which kern gave as `quote`, applying the compose rules to the CLI flag.
fn parse_cli_env_files(paths: &[String]) -> Result<Vec<(String, String)>, Error> {
    let mut out = Vec::new();
    for p in paths {
        let bytes = crate::secret::read_host_file_for_box(p, "--env-file")?;
        let body = String::from_utf8(bytes)
            .map_err(|_| Error::Sandbox(format!("--env-file '{p}' is not valid UTF-8")))?;
        let body = body.strip_prefix('\u{feff}').unwrap_or(&body);
        for raw in body.lines() {
            let line = raw.trim_start();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, value) = match line.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (line, None),
            };
            if name.is_empty() {
                return Err(Error::Sandbox(format!(
                    "invalid env file ({p}): no variable name on line '{line}'"
                )));
            }
            if name.contains([' ', '\t']) {
                return Err(Error::Sandbox(format!(
                    "invalid env file ({p}): variable '{name}' contains whitespaces"
                )));
            }
            match value {
                Some(v) => out.push((name.to_string(), v.to_string())),
                None => {
                    if let Ok(v) = crate::global_env_str(name) {
                        out.push((name.to_string(), v));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Parse a compose service's `env_file:` (`--env-file-compose`) with Docker's `.env` rules, through
/// the compose crate's reader - the ONE implementation of that format. Later files (and `--env`) override earlier keys by list
/// order; a line that binds nothing is refused by name rather than skipped.
fn parse_env_files(paths: &[String]) -> Result<Vec<(String, String)>, Error> {
    let mut out = Vec::new();
    for p in paths {
        // Route through the ONE guarded host-file reader: `--env-file` delivers a file's K=V lines into
        // the box's env, so `--env-file <runtime>/kern/instances/<peer>` would inject a peer's posture
        // record (`capdropall=`, `seccompmode=`, …) - the same class `--secret` and `-v` are guarded for.
        let bytes = crate::secret::read_host_file_for_box(p, "--env-file")?;
        let body = String::from_utf8(bytes)
            .map_err(|_| Error::Sandbox(format!("--env-file '{p}' is not valid UTF-8")))?;
        // A LINE THAT BINDS NOTHING IS STILL AN ERROR, and it is checked here rather than left to
        // the reader below: `parse_dotenv` is deliberately total (it skips what it cannot read, so
        // one stray line cannot take a whole stack down), and a `--env-file` the caller named
        // explicitly deserves to be told instead. Both properties, one pass each.
        for (n, raw) in body.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !line.contains('=') && !line.contains(':') {
                return Err(Error::Sandbox(format!(
                    "bad line {} in --env-file '{p}' (expected K=V): {line}",
                    n + 1
                )));
            }
        }
        // ONE READER OF THE `.env` FORMAT, and it is the compose crate's, which implements Docker's
        // rules: `export ` tolerated, `K:V` as well as `K=V`, quotes stripped with single-quoted
        // values left literal, an inline ` #` comment removed, and `${VAR}` interpolated for
        // unquoted and double-quoted values. This function used to be a second, cruder reader -
        // split on the first `=`, keep the rest verbatim - and the two disagreed about the same
        // file. MEASURED on Zabbix, whose `.env_srv` ends a line with ` # Available since 6.0.0`:
        // the comment reached the box as part of the value and `zabbix_server` exited with
        // `invalid "NodeAddress" configuration parameter`, naming a config key nobody had written
        // that way.
        out.extend(crate::compose::parse_dotenv(&body).into_pairs());
    }
    Ok(out)
}

/// Validate a `--hostname` before it reaches `sethostname`: a DNS-label-ish name (letters/digits/`.`/
/// `-`, no leading/trailing `-`/`.`, ≤ 64, no `/` or NUL). `None` → keep the default (the box name).
fn validate_hostname(h: Option<&str>) -> Result<Option<String>, Error> {
    let Some(h) = h else { return Ok(None) };
    let ok = !h.is_empty()
        && h.len() <= 64
        && !h.starts_with(['-', '.'])
        && !h.ends_with(['-', '.'])
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if ok {
        Ok(Some(h.to_string()))
    } else {
        Err(Error::Sandbox(format!(
            "invalid --hostname '{h}' (letters/digits/-/. only, no leading/trailing -/., ≤64)"
        )))
    }
}

/// Is this path `/dev/pts`, however it is spelled?
///
/// Split out so the refusal above and the test below read the SAME predicate: a message that fires on
/// the wrong path is worse than the generic one it replaces, so both directions have to be pinned to
/// one definition rather than to two that can drift.
///
/// Empty components are dropped exactly as the mount resolves them, so `//dev/pts`, `/dev//pts` and a
/// trailing slash all fold onto the same answer, while `/dev/ptsx` and `/dev/pts/x` do not.
fn is_dev_pts_path(path: &str) -> bool {
    is_dev_leaf(path, "pts")
}

/// Is this path exactly `/dev/<leaf>`, however it is spelled?
///
/// One predicate for the two places that need it (`/dev/pts` and `/dev/shm`), because they are the
/// same rule with a different word and two copies of it would drift on the next spelling anyone
/// thinks of.
fn is_dev_leaf(path: &str, leaf: &str) -> bool {
    let mut parts = path.split('/').filter(|c| !c.is_empty());
    parts.next() == Some("dev") && parts.next() == Some(leaf) && parts.next().is_none()
}

/// Mount option names kern RECOGNISES in a `--tmpfs` suffix but does not act on.
///
/// Recognised and not honoured are different things, and the caller says which: kern mounts every
/// `--tmpfs` with `MS_NOSUID | MS_NODEV` and `mode=1777`, read-write, so `rw`/`nosuid`/`nodev` are
/// already true and `ro`/`noexec`/`suid`/`dev`/`mode=` are not. Listing them here means a compose
/// file written for Docker parses instead of dying, and the warning below means nobody believes the
/// flag took effect. An option NOT in this list is refused by name rather than dropped, because a
/// typo silently ignored is how `--tmpfs /run:sze=64m` becomes an unsized tmpfs.
const TMPFS_KNOWN_OPTS: [&str; 22] = [
    "rw",
    "ro",
    "exec",
    "noexec",
    "suid",
    "nosuid",
    "dev",
    "nodev",
    "sync",
    "async",
    "atime",
    "noatime",
    "diratime",
    "nodiratime",
    "relatime",
    "norelatime",
    "strictatime",
    "lazytime",
    "nolazytime",
    "mand",
    "nomand",
    "remount",
];

/// Key=value tmpfs options kern recognises and does not forward. `size` is handled separately: it is
/// the one kern implements.
const TMPFS_KNOWN_KEYS: [&str; 5] = ["mode", "uid", "gid", "nr_blocks", "nr_inodes"];

/// Is `t` a bare tmpfs size, kern's own `PATH:64m` spelling?
fn is_bare_tmpfs_size(t: &str) -> bool {
    let core = t
        .strip_suffix(['k', 'm', 'g', 't', 'K', 'M', 'G', 'T'])
        .unwrap_or(t);
    !core.is_empty() && core.bytes().all(|b| b.is_ascii_digit())
}

/// Parse `--tmpfs PATH[:opts]` specs into `(path, size)` - `size` a tmpfs `size=` token (`"64m"`),
/// empty for the kernel default. The path must be absolute, `.`/`..`/NUL-free, and not shadow a
/// hardened mount (`/proc`, `/sys`, `/dev`).
///
/// THE SUFFIX IS A COMMA-SEPARATED OPTION LIST, WHICH IS DOCKER'S GRAMMAR, and it is parsed here
/// because parsing it in two places is what broke. kern's own spelling is `PATH:64m`; Docker's is
/// `PATH:size=64m,mode=1770,uid=1000`. `kern-compose` used to pre-chew the second into the first and
/// decided which it had by asking whether the suffix contained an `=` at all, so an option list with
/// no `=` in it was read as a size:
///
///     compose  tmpfs /run:size=64m                  accepted
///     compose  tmpfs /run:rw,noexec,nosuid,size=64m accepted
///     compose  tmpfs /run:rw                        REFUSED, "bad size 'rw'"
///     compose  tmpfs /run:exec                       REFUSED, "bad size 'exec'"
///     box --tmpfs /run:size=64m                      REFUSED, "bad size 'size=64m'"
///     box --tmpfs /run:64m                           accepted
///
/// The last two are the same binary disagreeing with itself: the CLI refused the spelling compose
/// accepted, and accepted the one compose could not produce. Two grammars, one of them reachable
/// only through the other. Now there is one, here, and `tmpfs_value` forwards the entry untouched.
///
/// Found by running 245 real `docker-compose.yml` files from public repositories through
/// `compose config`; `scripts/compose-corpus-gate.py` keeps it found.
fn parse_tmpfs(specs: &[String]) -> Result<Vec<kern_isolation::TmpfsMount>, Error> {
    let mut out = Vec::with_capacity(specs.len());
    for s in specs {
        let (path, suffix) = match s.split_once(':') {
            Some((p, sz)) => (p, sz),
            None => (s.as_str(), ""),
        };
        // Split the suffix into what kern APPLIES (size, mode, noexec, ro) and what it only
        // RECOGNISES. An unknown token is an error rather than a drop: dropping a typo is how a cap
        // goes missing.
        //
        // THE RECOGNISED LIST SHRANK, and what left it is now enforced rather than announced. `mode`
        // sets the mount's mode, `noexec` and `ro` set `MS_NOEXEC` and `MS_RDONLY`, and their
        // opposites (`exec`, `rw`) are the defaults so they are satisfied by doing nothing. What
        // stays in the list is what kern will not do: `suid` and `dev` ask for a weaker mount than
        // kern's floor, and the timestamp/sync knobs have no effect on a RAM-backed filesystem this
        // process mounts for one box.
        let mut size = String::new();
        let mut mode = String::new();
        let (mut uid, mut gid) = (String::new(), String::new());
        let (mut noexec, mut read_only) = (false, false);
        let mut recognised: Vec<&str> = Vec::new();
        for tok in suffix.split(',').filter(|t| !t.is_empty()) {
            match tok.split_once('=') {
                Some(("size", v)) => size = v.to_string(),
                // AN OCTAL MODE, CHECKED HERE, because it travels to `mount(2)` as text: a value
                // the kernel cannot parse makes the whole mount fail, and the box would then be
                // missing a `/tmp` with nothing said about why.
                Some(("mode", v)) => {
                    let ok = !v.is_empty()
                        && v.len() <= 4
                        && v.bytes().all(|b| (b'0'..=b'7').contains(&b));
                    if !ok {
                        return Err(Error::Sandbox(format!(
                            "--tmpfs '{s}': mode '{v}' is not octal (e.g. 1777, 0755)"
                        )));
                    }
                    mode = v.to_string();
                }
                // `uid=`/`gid=` ARE APPLIED NOW. They are the tmpfs mount's own options, the box
                // sets them at mount time, and the sandbox retries without them when the user
                // namespace does not map the id - so asking for an ownership kern cannot give costs
                // the ownership and never the mount. Validated here as digits: the value travels to
                // `mount(2)` as text, and one the kernel cannot parse fails the whole mount.
                Some((k @ ("uid" | "gid"), v)) => {
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(Error::Sandbox(format!(
                            "--tmpfs '{s}': {k} '{v}' is not a numeric id"
                        )));
                    }
                    if k == "uid" {
                        uid = v.to_string();
                    } else {
                        gid = v.to_string();
                    }
                }
                Some((k, _)) if TMPFS_KNOWN_KEYS.contains(&k) => recognised.push(tok),
                Some(_) => {
                    return Err(Error::Sandbox(format!(
                        "--tmpfs '{s}': unknown option '{tok}' (kern implements size=, mode=, \
                         noexec and ro, and recognises the usual mount flags)"
                    )))
                }
                None if tok == "noexec" => noexec = true,
                None if tok == "ro" => read_only = true,
                // `exec` and `rw` are kern's defaults, so they are honoured by not acting.
                None if tok == "exec" || tok == "rw" => {}
                // `nosuid` AND `nodev` ARE ALREADY APPLIED, so asking for them is not a loss and
                // must not be reported as one. MEASURED on a running box:
                // `tmpfs /scratch tmpfs rw,nosuid,nodev,relatime,...`. The sentence below even says
                // kern "mounts every --tmpfs nosuid and nodev, which it will not relax", and it was
                // printed for files that asked for exactly that: on the corpus, 6 files carried
                // this as their ONLY difference from Docker.
                None if tok == "nosuid" || tok == "nodev" => {}
                None if TMPFS_KNOWN_OPTS.contains(&tok) => recognised.push(tok),
                None if is_bare_tmpfs_size(tok) => size = tok.to_string(),
                None => {
                    return Err(Error::Sandbox(format!(
                        "--tmpfs '{s}': bad size or unknown option '{tok}' (a size is digits + \
                         optional k/m/g/t, e.g. 64m)"
                    )))
                }
            }
        }
        if !recognised.is_empty() {
            // Say it once per entry, and say what kern DOES rather than only what it ignores: the
            // reader's next question after "ignored" is always "so what did I get".
            eprintln!(
                "kern: --tmpfs '{path}': option(s) {} recognised but not applied - kern applies \
                 size=, mode=, noexec and ro, and mounts every --tmpfs nosuid and nodev, which it \
                 will not relax",
                recognised.join(",")
            );
        }
        if !path.starts_with('/')
            || path.contains('\0')
            || path.split('/').any(|c| c == "." || c == "..")
        {
            return Err(Error::Sandbox(format!(
                "--tmpfs '{s}': path must be absolute, without '.'/'..'/NUL"
            )));
        }
        // Normalize like the mount resolves it (drop empty components) so a leading-double-slash path
        // (`//proc`) can't slip past. Block the hardened roots AND anything under them: the first real
        // path component being proc/sys/dev is the test.
        let first = path.split('/').find(|c| !c.is_empty());
        if matches!(first, Some("proc") | Some("sys") | Some("dev")) {
            // `/dev/pts` GETS ITS OWN SENTENCE, because the generic refusal sends the reader to the
            // wrong conclusion at the one place they are most likely to hit it. Issue #8 is
            // `forkpty(3)` failing in a box with no devpts; the reporter's workaround was
            // `tmpfs: /dev/pts`, and that spelling now lives in a public issue thread. Someone who
            // arrives there, copies the compose as written and retries on a FIXED binary gets
            // "refused" and concludes kern still does not work - when their problem is already
            // solved and the fix is to delete two lines.
            //
            // The refusal itself stays: a tmpfs over `/dev/pts` would cover the private devpts the
            // box now mounts and reintroduce exactly the failure. What changes is that the message
            // states the mount is already there, which is what makes the refusal actionable instead
            // of terminal.
            if is_dev_pts_path(path) {
                return Err(Error::Sandbox(
                    "--tmpfs '/dev/pts' is refused: the box already mounts a private devpts there \
                     (so forkpty/openpty work), and a tmpfs over it would break exactly that. \
                     Remove the entry."
                        .to_string(),
                ));
            }
            // `/dev/shm` GETS ITS OWN SENTENCE for the same reason `/dev/pts` does, and it is the
            // single most common `tmpfs:` entry in real compose files: `tmpfs: - /dev/shm` is the
            // standard workaround for Docker's 64 MB `/dev/shm`, which breaks Postgres and Chrome
            // under load. Someone carrying that idiom to kern reads the generic refusal and concludes
            // the shared-memory problem is unsolved here, when it never existed.
            //
            // ⛔ THE MESSAGE MUST NOT POINT AT `shm_size:`. kern-compose RECOGNISES that key and
            // ignores it on purpose, with its reason written beside it, so naming it would send the
            // reader to write a line that does nothing.
            //
            // WHAT IT SAYS INSTEAD IS MEASURED, because the first draft of this sentence claimed
            // `/dev/shm` is mounted UNSIZED and that is false. `df -h /dev/shm` inside a box:
            //
            //     --memory 32M     32.0M          --memory 256M    256.0M
            //     no flags        512.0M          --shm-size 8m      8.0M
            //
            // It IS sized, and the size TRACKS the memory cap unless `--shm-size` overrides it. That
            // is the fact worth telling someone carrying Docker's idiom over, and it is a different
            // fact from "there is no limit".
            if is_dev_leaf(path, "shm") {
                return Err(Error::Sandbox(
                    "--tmpfs '/dev/shm' is refused, and the entry is not needed: kern already sizes \
                     /dev/shm to the box's memory cap, so there is no 64 MB default to work around. \
                     Remove the entry; set it explicitly with --shm-size, or raise --memory \
                     (compose: `mem_limit`)."
                        .to_string(),
                ));
            }
            return Err(Error::Sandbox(format!(
                "--tmpfs '{path}' is refused (it would shadow the sandbox's hardened /proc, /sys or /dev)"
            )));
        }
        // A `size=` VALUE still has to be a size: `size=wat` reached here as a recognised key with a
        // value nobody checked, and an unchecked cap is no cap.
        if !size.is_empty() && !is_bare_tmpfs_size(&size) {
            return Err(Error::Sandbox(format!(
                "--tmpfs '{s}': bad size '{size}' (digits + optional k/m/g/t, e.g. 64m)"
            )));
        }
        out.push(kern_isolation::TmpfsMount {
            path: path.to_string(),
            size: size.to_ascii_lowercase(),
            mode,
            uid,
            gid,
            noexec,
            read_only,
        });
    }
    Ok(out)
}

/// Parse `--user UID[:GID]` into `(uid, gid)` (a bare `UID` uses `UID` for the gid too). Numeric only
/// - a user namespace maps ids, not names. `None` → keep the box's namespace root.
fn parse_user(spec: Option<&str>) -> Result<Option<(u32, u32)>, Error> {
    let Some(s) = spec else { return Ok(None) };
    let bad = || Error::Sandbox(format!("--user '{s}': expected UID or UID:GID (numeric)"));
    let (uid, gid) = match s.split_once(':') {
        Some((u, g)) => (
            u.parse::<u32>().map_err(|_| bad())?,
            g.parse::<u32>().map_err(|_| bad())?,
        ),
        None => {
            let u = s.parse::<u32>().map_err(|_| bad())?;
            (u, u)
        }
    };
    Ok(Some((uid, gid)))
}

// Subuid/subgid range resolution and the trusted id-map helper lookup are the ONE authoritative
// implementation in kern-isolation (`sub_range` / `trusted_helper` / `username`), reused here so the
// cleanup path can't drift from the box-start path.

/// Human-readable summary of `-p` mappings for `kern ps`, always showing the bind address so the
/// exposure is visible at a glance (e.g. `127.0.0.1:8080->80, 0.0.0.0:443->443`).
/// Comma-joined **named volumes** a box mounts (from its `-v name:/dst` specs) - recorded in the
/// registry so `kern volume rm` can refuse to delete a volume still in use. Host paths and network
/// URLs are skipped (only named volumes matter here).
fn mounted_named_volumes(specs: &[String]) -> String {
    let mut names: Vec<String> = specs
        .iter()
        .filter(|s| !crate::volume::is_network(s))
        .filter_map(|s| {
            let src = s.split(':').next().unwrap_or("");
            crate::volume::is_named(src).then(|| src.to_string())
        })
        .collect();
    names.sort();
    names.dedup();
    names.join(",")
}

fn ports_summary(ports: &[kern_isolation::PortMap]) -> String {
    ports
        .iter()
        .map(crate::ports::fmt)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The sentence a `-v` onto kern's own state is refused with: how the path relates to the state
/// (it IS it, is INSIDE it, or CONTAINS it) and what a box able to write that state could do.
///
/// TWO ROOTS, TWO REASONS. Under the runtime registry a writer could forge another box's recorded
/// capability and seccomp posture and elevate its own `kern exec`. Under the data root
/// (`$XDG_DATA_HOME/kern`) it could choose the command line a later `kern start` replays, reach every
/// named volume, and read or forge the sandbox history. One sentence used to give the registry's
/// reason for both, and said "contains" for a path that is inside: MEASURED, `-v
/// ~/.local/share/kern/history:/h` was refused as "contains kern's own state (~/.local/share/kern)
/// ... elevate its own `kern exec`".
/// Which root of kern's own state a refused `-v` touches, for the reason the refusal gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateRoot {
    /// `$XDG_RUNTIME_DIR/kern`: the box registry.
    Registry,
    /// `$XDG_DATA_HOME/kern`: kept boxes, volumes, history.
    Data,
    /// `$XDG_CONFIG_HOME/kern`: `kern.toml` and the registry credentials.
    Config,
    /// The image cache: the layers every later box of an image runs.
    Images,
    /// On a Mac, `~/.cache/kern` there: the file that carries each command's environment to the VM.
    MacShim,
}

fn kern_state_refusal(
    spec: &str,
    canon: &std::path::Path,
    state: &std::path::Path,
    root: StateRoot,
) -> String {
    let relation = if canon == state {
        "IS"
    } else if canon.starts_with(state) {
        "is inside"
    } else {
        "contains"
    };
    let why = match root {
        StateRoot::Data => {
            "a box able to write that could choose the command line a later `kern start` replays, \
             reach every named volume, and read or forge the sandbox history"
        }
        StateRoot::Config => {
            "a box able to read that could take the registry credentials, and one able to write it \
             could set the profiles and grants kern applies to later boxes"
        }
        StateRoot::Images => {
            "a box able to write that could change the files every later box of that image runs"
        }
        StateRoot::Registry => {
            "a box able to write that could forge another box's recorded capability/seccomp posture \
             and elevate its own `kern exec`"
        }
        StateRoot::MacShim => {
            "a box able to read that would see the Mac's environment of every kern command, and one \
             able to write it could run code in the VM outside every box"
        }
    };
    format!(
        "{spec}: refusing it - {} {relation} kern's own state ({}), and {why}. Bind a path that \
         does not contain it",
        canon.display(),
        state.display()
    )
}

/// The user's systemd unit directory (`$XDG_CONFIG_HOME/systemd/user`, else `~/.config/systemd/user`).
fn user_systemd_dir() -> Result<PathBuf, Error> {
    crate::xdg_base("XDG_CONFIG_HOME", ".config")
        .map(|b| b.join("systemd/user"))
        .ok_or_else(|| Error::Sandbox("HOME not set - cannot locate the systemd user dir".into()))
}

/// Run `systemctl --user <args>` quietly; `true` on success. Used for the persistent-box unit.
fn systemctl_user(args: &[&str]) -> bool {
    std::process::Command::new("systemctl")
        .envs(kern_isolation::manager_envs())
        .arg("--user")
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// A unit's `ActiveState` (`active`, `activating`, `failed`, ...), `None` when systemctl could not say.
fn unit_active_state(unit: &str) -> Option<String> {
    std::process::Command::new("systemctl")
        .envs(kern_isolation::manager_envs())
        .args(["--user", "show", "-p", "ActiveState", "--value", unit])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Does `name` have a unit kern wrote (`--restart always|unless-stopped`)? One `stat` and a read.
pub(crate) fn has_managed_unit(name: &str) -> bool {
    managed_unit_path(name).is_some_and(|p| is_kern_managed_unit(&p))
}

/// The arguments of a unit's `ExecStart=` value as written, each with its quotes: what
/// [`systemd_quote`] produced, or a bare word. A backslash escapes the next character inside quotes.
/// PURE.
fn exec_tokens(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for c in value.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => {
                cur.push(c);
                escaped = true;
            }
            '"' => {
                cur.push(c);
                quoted = !quoted;
            }
            ' ' if !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The unit kern wrote for the box `old`, rewritten for the same box named `new`: its
/// description, its marker, and the name in its `ExecStart` (`--name <old>`, `--name=<old>`, or
/// the name `kern box` takes after the verb). Every other line, the policy and the caps included,
/// is kept as written. `None` when the text is not a unit kern wrote for `old`. PURE.
fn unit_text_renamed(text: &str, old: &str, new: &str) -> Option<String> {
    if !text.lines().any(|l| {
        l.strip_prefix(MANAGED_MARKER)
            .and_then(|r| r.strip_prefix('='))
            == Some(old)
    }) {
        return None;
    }
    let (q_old, q_new) = (systemd_quote(old), systemd_quote(new));
    let (q_eq_old, q_eq_new) = (
        systemd_quote(&format!("--name={old}")),
        systemd_quote(&format!("--name={new}")),
    );
    let mut out = String::with_capacity(text.len() + new.len() * 3);
    for line in text.lines() {
        if line == format!("Description=kern box {old}") {
            out.push_str(&format!("Description=kern box {new}"));
        } else if line == format!("{MANAGED_MARKER}={old}") {
            out.push_str(&format!("{MANAGED_MARKER}={new}"));
        } else if let Some(value) = line.strip_prefix("ExecStart=") {
            let mut toks = exec_tokens(value);
            for i in 0..toks.len() {
                let after_name = i > 0 && toks[i - 1] == systemd_quote("--name");
                // `box <name>`: the verb is the binary's next word, or the one after `container`, and
                // the name follows it, or the `--keep` a unit pins right after the verb.
                let box_at = |j: usize| (1..=3).contains(&j) && toks[j] == systemd_quote("box");
                let after_box = i > 0
                    && (box_at(i - 1)
                        || (i > 1 && toks[i - 1] == systemd_quote("--keep") && box_at(i - 2)));
                if (after_name || after_box) && toks[i] == q_old {
                    toks[i] = q_new.clone();
                } else if toks[i] == q_eq_old {
                    toks[i] = q_eq_new.clone();
                }
            }
            out.push_str("ExecStart=");
            out.push_str(&toks.join(" "));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    Some(out)
}

/// How a handover unit ([`unit_text_handover`]) describes itself, followed by the unit it starts.
const HANDOVER_DESCRIPTION: &str = "kern: hand a renamed box over to ";

/// Whether the unit file `text` is a handover, and to which unit.
fn handover_target(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|l| l.strip_prefix("Description="))
        .and_then(|d| d.strip_prefix(HANDOVER_DESCRIPTION))
}

/// Whether a handover to `name`'s unit is waiting to run: the box is between two runs, about to be
/// started under that name (`managed_unit_runs` answers `restarting` for it).
fn handover_pending_to(name: &str) -> bool {
    !handovers_to(name).is_empty()
}

/// The unit that takes over from a running box's unit when the box is renamed: systemd runs it
/// in place of the old one at the box's next exit (the policy restarts it, a crash included), and
/// it removes itself and starts the box's unit under the new name. Not a kern box's unit (no
/// marker, another description), so no list shows it. `systemctl` is named by its path, since a
/// user manager's `PATH` is not the caller's. PURE.
fn unit_text_handover(old_path: &str, new_unit: &str, systemctl: &str) -> String {
    let sh = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    // `; exit 0`, NOT `exec`: the new unit may be gone by then (a `kern rm` of the renamed box),
    // and a failed start made this unit `failed`, a ghost in `systemctl --user --failed`.
    let script = format!(
        "rm -f -- {path}; {sc} --user daemon-reload; {sc} --user --no-block start {unit}; exit 0",
        path = sh(old_path),
        sc = sh(systemctl),
        unit = sh(new_unit),
    );
    format!(
        "[Unit]\nDescription={HANDOVER_DESCRIPTION}{new_unit}\nStartLimitIntervalSec=0\n\n\
         [Service]\nType=simple\nExecStart=/bin/sh -c {}\nRestart=always\nRestartSec=1\n\
         KillMode=mixed\nTimeoutStopSec=10\n",
        systemd_quote(&script)
    )
}

/// `systemctl`'s path for a unit's command line: the first on `PATH`, else where distributions put
/// it.
fn systemctl_path() -> String {
    crate::global_env("PATH")
        .and_then(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join("systemctl"))
                .find(|c| c.is_file())
        })
        .map_or_else(
            || "/usr/bin/systemctl".to_string(),
            |c| c.to_string_lossy().into_owned(),
        )
}

/// `kern rename` of a box a `--restart` unit runs: the unit follows the name, as Docker's renamed
/// container keeps its policy. MEASURED before: the layer took the new name and the unit went on
/// running the old one, so `ps -a` had two rows (`<old> Restarting`, `<new> Exited`) and the box
/// under the old name started again from an empty layer.
///
/// BETWEEN TWO RUNS (`live` false) the old unit is stopped and removed before the caller moves the
/// layer, and [`start_renamed_unit`] starts the new one after: no process is cut short, there is
/// none. A RUNNING box is not stopped, as Docker does not stop it: the new unit is written and
/// enabled but not started, and the old unit's file becomes [`unit_text_handover`], which systemd
/// runs instead when the box next exits. MEASURED on this desktop: a unit whose file is gone is not
/// restarted when its process exits, so the old name cannot come back. Returns the new unit's
/// text for [`start_renamed_unit`], `None` when `old` has no unit kern wrote.
pub(crate) fn rename_managed_unit(
    old: &str,
    new: &str,
    live: bool,
) -> Result<Option<String>, Error> {
    let Some(old_path) = managed_unit_path(old) else {
        return Ok(None);
    };
    if !is_kern_managed_unit(&old_path) {
        return Ok(None);
    }
    let Some(new_path) = managed_unit_path(new) else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(&old_path)
        .map_err(|e| Error::Sandbox(format!("rename: cannot read {}: {e}", old_path.display())))?;
    let Some(renamed) = unit_text_renamed(&text, old, new) else {
        return Ok(None);
    };
    let (old_unit, new_unit) = (unit_file_name(old), unit_file_name(new));
    // A HANDOVER ALREADY AT THE NEW NAME is what a rename BACK finds: the box was renamed away from
    // `new` while it ran, and the file of `new`'s unit became the handover. MEASURED before: the
    // rename back answered "name already in use". While that unit is ACTIVE it is still the one the
    // box's process runs under, so the rename back gives it its unit again in place (its next exit
    // restarts the box as `new`) and the unit made for `old`, enabled and never started, goes. An
    // inactive one is stale: removed, and the rename goes on as any other.
    if let Ok(existing) = std::fs::read_to_string(&new_path) {
        if handover_target(&existing) == Some(old_unit.as_str()) {
            if live && unit_active_state(&new_unit).as_deref() == Some("active") {
                std::fs::write(&new_path, &renamed).map_err(|e| {
                    Error::Sandbox(format!("rename: cannot write {}: {e}", new_path.display()))
                })?;
                systemctl_user(&["disable", &old_unit]);
                let _ = std::fs::remove_file(&old_path);
                systemctl_user(&["daemon-reload"]);
                systemctl_user(&["enable", &new_unit]);
                return Ok(Some(renamed));
            }
            systemctl_user(&["reset-failed", &new_unit]);
            let _ = std::fs::remove_file(&new_path);
            systemctl_user(&["daemon-reload"]);
        } else {
            return Err(Error::AlreadyRunning(format!(
                "a unit for a box named '{new}' exists already ({})",
                new_path.display()
            )));
        }
    }
    if live {
        std::fs::write(&new_path, &renamed).map_err(|e| {
            Error::Sandbox(format!("rename: cannot write {}: {e}", new_path.display()))
        })?;
        let handover =
            unit_text_handover(&old_path.to_string_lossy(), &new_unit, &systemctl_path());
        // The boot link goes first, so a reboot before the box exits starts the new name.
        systemctl_user(&["disable", &old_unit]);
        std::fs::write(&old_path, handover).map_err(|e| {
            Error::Sandbox(format!("rename: cannot write {}: {e}", old_path.display()))
        })?;
        systemctl_user(&["daemon-reload"]);
        systemctl_user(&["enable", &new_unit]);
        return Ok(Some(renamed));
    }
    systemctl_user(&["disable", "--now", &old_unit]);
    systemctl_user(&["reset-failed", &old_unit]);
    let _ = std::fs::remove_file(&old_path);
    systemctl_user(&["daemon-reload"]);
    Ok(Some(renamed))
}

/// The second half of [`rename_managed_unit`] for a box between two runs: the new unit is written
/// and started once the caller has moved the box's layer and records to the new name.
pub(crate) fn start_renamed_unit(new: &str, text: &str) -> Result<(), Error> {
    let Some(path) = managed_unit_path(new) else {
        return Err(Error::Sandbox(format!("rename: '{new}' is not a box name")));
    };
    std::fs::write(&path, text)
        .map_err(|e| Error::Sandbox(format!("rename: cannot write {}: {e}", path.display())))?;
    systemctl_user(&["daemon-reload"]);
    if systemctl_user(&["enable", "--now", &unit_file_name(new)]) {
        Ok(())
    } else {
        Err(Error::Sandbox(format!(
            "rename: the unit {} did not start; `systemctl --user status {}` says why",
            unit_file_name(new),
            unit_file_name(new)
        )))
    }
}

/// The restart policy a kept box's RECORDED command line asks for: `--restart <p>[:N]`,
/// `--restart=<p>`, a bare `--restart` (`on-failure`), and `no` when it asks for none, which the
/// record can say because it is the whole command line `kern start` replays. Among kern's flags
/// only, before the `--` of the workload. PURE.
pub(crate) fn recorded_policy(argv: &[std::ffi::OsString]) -> RestartPolicy {
    let words: Vec<&str> = argv
        .iter()
        .map(|a| a.to_str().unwrap_or_default())
        .take_while(|a| *a != "--")
        .collect();
    let policy_of = |v: &str| RestartPolicy::parse(v.split(':').next().unwrap_or_default());
    for (i, w) in words.iter().enumerate() {
        if let Some(v) = w.strip_prefix("--restart=") {
            return policy_of(v).unwrap_or(RestartPolicy::OnFailure);
        }
        if *w == "--restart" {
            return words
                .get(i + 1)
                .and_then(|v| policy_of(v))
                .unwrap_or(RestartPolicy::OnFailure);
        }
    }
    RestartPolicy::No
}

/// The policy of the unit kern wrote for `name` (its `X-KernRestart=`), `always` for a unit
/// written before the key existed; `None` without a kern unit. The same reading kern's Docker API
/// makes for `HostConfig.RestartPolicy`.
pub(crate) fn managed_unit_policy(name: &str) -> Option<&'static str> {
    let path = managed_unit_path(name)?;
    if !is_kern_managed_unit(&path) {
        return None;
    }
    let text = std::fs::read_to_string(&path).ok()?;
    Some(
        match text.lines().find_map(|l| l.strip_prefix("X-KernRestart=")) {
            Some("unless-stopped") => "unless-stopped",
            _ => "always",
        },
    )
}

/// What systemd says of the unit a `--restart` box runs under ([`managed_unit_runs`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct UnitRuns {
    /// Between two runs: Docker's `restarting`.
    pub restarting: bool,
    /// How many times systemd ran it again: Docker's `RestartCount`, which the box's own supervisor
    /// cannot count (each run is a new one).
    pub restarts: u32,
    /// The code the last run exited with, while systemd still holds it (between two runs; the next
    /// run's process replaces it). A unit runs `kern run` in the foreground, which leaves no exit
    /// record, so this is the only place the code of a unit-only box is kept.
    pub last_code: Option<i32>,
}

/// The code a kept row shows: its own record's, else the one its unit still holds.
pub(crate) fn kept_last_exit(k: &crate::keepbox::KeptBox, unit: Option<&UnitRuns>) -> Option<i32> {
    k.meta.last_exit.or(unit.and_then(|u| u.last_code))
}

/// [`UnitRuns`] from `systemctl show -p ActiveState,NRestarts,ExecMainCode,ExecMainStatus`. PURE.
fn parse_unit_runs(text: &str) -> UnitRuns {
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix('=')))
            .unwrap_or_default()
            .trim()
    };
    let state = field("ActiveState");
    // `active` IS THE SAME GAP for every caller, which asks this of a box its own snapshot saw not
    // live: systemd has started the next supervisor and the box is not up yet. MEASURED before,
    // kern's Docker API listed a `--restart always` box as `exited` for that instant between two
    // `restarting` samples, and a re-read of the registry here raced the box registering.
    let restarting = matches!(state, "activating" | "deactivating" | "active");
    // `ExecMainCode` 1 is CLD_EXITED; a signal (2, 3) is not an exit code, and `kern run` turns a
    // box's signal into 128+N itself, so a kill of the `kern` process is not the box's code.
    let last_code = (field("ExecMainCode") == "1")
        .then(|| field("ExecMainStatus").parse().ok())
        .flatten();
    UnitRuns {
        restarting,
        restarts: field("NRestarts").parse().unwrap_or(0),
        last_code,
    }
}

/// What systemd says of the unit a `--restart` box runs under, asked of a box the caller saw NOT
/// live (`restarting` reads `active` as the gap before the next run). `None` for a name with no kern
/// unit, which costs one `stat`; one `systemctl show` otherwise (about 3.4 ms, measured).
pub(crate) fn managed_unit_runs(name: &str) -> Option<UnitRuns> {
    let path = managed_unit_path(name)?;
    if !is_kern_managed_unit(&path) {
        return None;
    }
    let out = std::process::Command::new("systemctl")
        .envs(kern_isolation::manager_envs())
        .args([
            "--user",
            "show",
            "-p",
            "ActiveState,NRestarts,ExecMainCode,ExecMainStatus",
            &unit_file_name(name),
        ])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let mut runs = parse_unit_runs(&String::from_utf8_lossy(&out.stdout));
    // An enabled unit that is not running yet, with a handover to it waiting: the box was renamed
    // while it ran and is between that run and its first under the new name (Docker: restarting).
    if !runs.restarting && handover_pending_to(name) {
        runs.restarting = true;
    }
    Some(runs)
}

/// Did a freshly started unit come up? `active`, or `activating`, which is also where a
/// `Restart=always` service waits between two runs (`activating (auto-restart)`), or `reloading`.
/// `Some(false)` for `failed` or `inactive`; `None` for a state on the way somewhere else
/// (`deactivating`, which a `Restart=always` service also passes between two runs). PURE.
fn unit_came_up(state: &str) -> Option<bool> {
    match state {
        "active" | "activating" | "reloading" => Some(true),
        "failed" | "inactive" => Some(false),
        _ => None,
    }
}

/// Wait (2 s at most) for a freshly started unit to say whether it came up; a state still in
/// transition at the end counts as up, since only `failed` and `inactive` say it did not.
fn wait_unit_came_up(unit: &str) -> (bool, String) {
    let mut last = String::new();
    for _ in 0..20 {
        last = unit_active_state(unit).unwrap_or_default();
        if let Some(up) = unit_came_up(&last) {
            return (up, last);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    (true, last)
}

/// Quote one argv element for a systemd `ExecStart=` line: wrap in double quotes and escape the
/// characters systemd would otherwise act on - `"`/`\` (C-escapes), `$` (env expansion → `$$`), and
/// `%` (specifier → `%%`). Keeps arbitrary box names/commands/paths intact when systemd re-runs us.
/// A NEWLINE or a carriage return is the C escape `\n` / `\r`, which systemd decodes inside quotes:
/// a raw one would end the line and start a directive. MEASURED before: a `--restart always` box
/// whose command was a two-line `python -c` was refused, where Docker runs it.
fn systemd_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for c in arg.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '$' => out.push_str("$$"),
            '%' => out.push_str("%%"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One `ExecStart=` argument as [`systemd_quote`] wrote it, back to the argument: the inverse, for
/// a reader of a unit kern wrote. A bare word is returned as it is. PURE.
fn systemd_unquote(tok: &str) -> String {
    let Some(inner) = tok.strip_prefix('"').and_then(|t| t.strip_suffix('"')) else {
        return tok.to_string();
    };
    let mut out = String::with_capacity(inner.len());
    let mut it = inner.chars().peekable();
    while let Some(c) = it.next() {
        match (c, it.peek().copied()) {
            ('\\', Some('n')) => {
                it.next();
                out.push('\n');
            }
            ('\\', Some('r')) => {
                it.next();
                out.push('\r');
            }
            ('\\', Some(n)) => {
                it.next();
                out.push(n);
            }
            ('$', Some('$')) | ('%', Some('%')) => {
                it.next();
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Memory + task ceilings for a sandbox scope. `MemorySwapMax=0` makes `MemoryMax` a HARD total
/// cap - without it, a workload over the RAM cap just swaps (on a host with swap) instead of OOM.
/// In BYTES, because the scope's ceiling is the box's cap plus `SCOPE_SUPERVISOR_HEADROOM` (kern's own
/// supervisor lives in the scope, in its own leaf, and must not eat into what the workload asked for).
const SCOPE_MEMORY_MAX_BYTES: u64 = 512 * 1024 * 1024;
const SCOPE_SWAP_MAX: &str = "MemorySwapMax=0";
const SCOPE_TASKS_MAX: &str = "TasksMax=512";

/// Where the "this host cannot enforce resource caps" notice records that it has been shown.
///
/// Persistent user data, so it survives a reboot: the host property it records does too, since it
/// comes from the kernel command line. Mirrors [`crate::volume::volumes_dir`] and
/// [`crate::builds::builds_dir`] rather than inventing a fourth location rule.
fn uncapped_notice_path() -> PathBuf {
    crate::keepbox::data_root().map_or_else(
        || {
            PathBuf::from(format!("/tmp/kern-uncapped-notice-{}", unsafe {
                libc::getuid()
            }))
        },
        |r| r.join("uncapped-notice"),
    )
}

/// True the first time this host is told its resource caps are not enforceable, false afterwards.
///
/// `create_new` is `O_CREAT|O_EXCL`, so two boxes starting at the same instant race in the kernel
/// and exactly one of them prints. A `Once` alone would not do: it is per PROCESS, and every box is
/// a new process, which is precisely how this ends up on every line.
///
/// FAILURE MODES, each decided rather than left to chance:
///   * marker already there  -> `AlreadyExists` -> false. The steady state, one `openat` that fails.
///   * parent dir missing    -> created, then retried once. A first run has no `~/.local/share/kern`.
///   * cannot create at all  -> TRUE, every time. A read-only HOME with no writable `/tmp` is rare;
///     an unbounded box is worth a repeated line more than it is worth silence, so this fails loud.
///   * host later fixed      -> the marker is stale and the notice stays quiet, which is correct:
///     `memory_cap_enforceable()` is checked FIRST, so a host that now enforces never reaches here.
fn claim_uncapped_host_notice() -> bool {
    claim_notice_at(&uncapped_notice_path())
}

/// Testable core of [`claim_uncapped_host_notice`]. Split for the same reason `config::load_impl` is:
/// the wrapper reads `XDG_DATA_HOME`/`HOME`, and a test that set those would be mutating
/// process-global state under a parallel test runner.
fn claim_notice_at(path: &std::path::Path) -> bool {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    match opts.open(path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(_) => {
            if let Some(parent) = path.parent() {
                if std::fs::create_dir_all(parent).is_err() {
                    return true;
                }
            }
            match opts.open(path) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(_) => true,
            }
        }
    }
}

/// If a systemd user manager is available and we aren't already inside a kern scope, re-exec
/// the whole `kern` invocation under `systemd-run --user --scope` with cgroup caps, so the
/// sandbox (and any fork bomb in it) is hard-limited. This replaces the process on success; on
/// any failure it returns and the caller falls back to the best-effort cgroup path.
/// Parameters for [`reexec_in_scope_if_possible`], grouped into one value (the caps plus the three
/// posture bits) so the call is a single argument rather than an 8-wide positional list.
struct ScopeReexec<'a> {
    memory: Option<u64>,
    memory_swap_max: Option<u64>,
    cpuset: Option<&'a str>,
    cpus: Option<f64>,
    pids_max: Option<u64>,
    /// May this invocation take the direct `kern.slice` path and skip the per-box systemd scope?
    ///
    /// Granted by a caller that leaves a process behind to `rmdir` the leaf afterwards: `kern box`,
    /// whose supervisor forks the box, and `kern run`, which forks its workload on that path for
    /// exactly this reason (`run_forked_under_direct_caps`). A caller that `exec()`s in place with
    /// nothing left behind must NOT grant it - the scope's `--collect` is then the only cleanup there
    /// is.
    allow_direct: bool,
    /// A FOREGROUND box dies with its launcher (arm PDEATHSIG across the exec into systemd-run).
    die_with_parent: bool,
    /// `--allow-uncapped`/`KERN_ALLOW_UNCAPPED`: suppress the once-per-host "not enforced" notice.
    allow_uncapped: bool,
}

/// Should `kern exec` replace itself with a copy running inside a transient user scope?
///
/// A PURE DECISION OVER FOUR FACTS, separated from the world so it can be tested on a host that does
/// not have the shape it is about. Every machine that runs this suite is INSIDE the user manager's
/// tree, which is the branch where nothing happens, so the branch that matters would otherwise be
/// asserted by nobody.
///
/// * `inside_user_tree` - the only fact that makes an exec impossible rather than merely slower. A
///   box's cgroup lives under the user's delegated tree; from outside `user@<uid>.service` the common
///   ancestor of this process and that cgroup is the ROOT, and cgroup v2 delegation containment needs
///   write access THERE to move a process across. No implementation can grant itself that.
/// * `manager_present` - a scope has to be created by someone, and that someone is the user manager.
///   Without one there is no way in, and the refusal stands.
/// * `already_scoped` - the recursion guard. The scope kern creates re-runs this same argv.
/// * `scope_opted_out` - `KERN_NO_SCOPE`, which already means "skip the systemd round trip" for
///   `kern box` and `kern run`; it means the same thing here, with the same consequence stated.
fn exec_wants_scope(
    inside_user_tree: bool,
    already_scoped: bool,
    scope_opted_out: bool,
    manager_present: impl FnOnce() -> bool,
) -> bool {
    // ⛔ THE ORDER IS THE COST, and the manager probe is LAST because it is the only one that is not
    // free. The first two read an environment variable, the third reads one procfs file, and the
    // fourth opens a socket to the user manager. Passed as a value, that probe would run on EVERY
    // `kern exec` on EVERY host - including the overwhelming majority, which are inside the tree and
    // will not take a scope whatever it answers. A closure costs nothing when it is not called, and
    // `manager_live_from` in the isolation crate already takes its expensive halves this way.
    !already_scoped && !scope_opted_out && !inside_user_tree && manager_present()
}

/// The ceiling the per-box SCOPE gets, in bytes: the box's own `--memory` (or the default) plus kern's
/// supervisor headroom.
///
/// The scope holds kern's bookkeeping AND the box; the box itself is capped at EXACTLY what was asked
/// for, by the inner `kern-box-*` child (see `prepare_delegated_scope`). The two ceilings must not be
/// equal: charges are counted at every level, so an equal outer one is reached FIRST - by exactly the
/// supervisor's share - and the box would be killed by the scope's OOM, which takes the supervisor with
/// it and loses the exit code. A pure function so that arithmetic is checked on every run, including
/// the `saturating_add`: a `--memory` near `u64::MAX` must not wrap the scope's ceiling down to a tiny
/// number and make every box OOM instantly.
fn scope_memory_max(memory: Option<u64>) -> u64 {
    memory
        .unwrap_or(SCOPE_MEMORY_MAX_BYTES)
        .saturating_add(kern_isolation::SCOPE_SUPERVISOR_HEADROOM)
}

/// The scope re-exec parent (proxy). Blocks on `read_fd` until the re-exec'd kern signals the scope is
/// up (one byte) or the child chain closes the pipe (EOF = `systemd-run` failed before the box started).
/// On a byte: forward the catchable fatal signals to `child` (`systemd-run`), wait for it, and `exit`
/// with its code - never returns. On EOF: reap `child` and RETURN, so the caller falls back.
fn scope_reexec_proxy(child: libc::pid_t, read_fd: i32) {
    let mut byte = [0u8; 1];
    let n = loop {
        let r = unsafe { libc::read(read_fd, byte.as_mut_ptr().cast(), 1) };
        if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break r;
    };
    unsafe { libc::close(read_fd) };
    if n <= 0 {
        // `systemd-run` died before the scope existed. Reap the child, then fall back.
        reap(child);
        return;
    }
    // THE BASELINE, read here rather than before the wait, and from the CHILD rather than from us.
    //
    // The byte means the re-exec'd kern reached `main` inside the scope, so the box's cgroup exists
    // and the workload has not run yet: the first moment the right directory can be named, and still
    // before anything can allocate.
    //
    // From the child because kern's own ancestors answer for the box only when the two share one.
    // Measured on a root VPS: kern sits in `/user.slice/user-0.slice/session-N.scope` and the box
    // lands in `/system.slice/kern-box-N.scope`, whose only common ancestor is the cgroup root, which
    // never exposes `memory.events`. The kill happened and this message never printed, on precisely
    // the hosts where the cap binds. `systemd-run --scope` puts the child INSIDE the scope, so its
    // cgroup is the box's and the parent of that is the slice that outlives it.
    let oom_dir = kern_isolation::oom_kill_dir_for_pid(child);
    // Nothing to overlap here: on this path the box's own launcher sweeps after it spawns
    // (`sweep_orphans_off_hot_path`), and this process is only a proxy in front of `systemd-run`.
    std::process::exit(proxy_child_to_exit(child, oom_dir.as_deref(), || {}));
}

/// Become a transparent proxy for `child` and return the code the caller must exit with: forward the
/// catchable fatal signals to it, wait, and translate its status (`128 + signal` when it was killed).
///
/// `oom_dir` is the cgroup whose `memory.events` answers "did the kernel's OOM killer fire while this
/// ran": the box's own leaf where the caller knows it exactly (`kern run`'s direct path), or the
/// nearest ancestor that survives the child where it does not (the scope path, where `--collect`
/// removes the box's own cgroup before this can read it). `None` disables the message rather than
/// guessing.
///
/// SPLIT OUT OF [`scope_reexec_proxy`] rather than copied, because it now has two callers and the part
/// that is easy to get subtly wrong is not the waiting: it is reading the OOM counter from the SAME
/// directory before and after. Measured on a root VPS, an earlier version that read the "after" from
/// kern's own ancestors instead compared two unrelated subtrees and printed the message on one run and
/// not the next two, which reads as a kernel race and is a wrong line of code.
///
/// `while_it_runs` is work that must happen in this process AFTER the fatal-signal handlers are armed
/// and BEFORE the wait, and it exists for one job: garbage collection that overlaps the workload
/// instead of preceding it. Putting it before the arming would widen the window in which a Ctrl-C
/// takes the proxy's default action and orphans the workload; putting it before the fork would put its
/// cost on the start path, which is the mistake `sweep_orphans_off_hot_path` was written to undo. The
/// scope caller passes a no-op.
///
/// THE WINDOW IS NOT CLOSED, only kept at its floor: between the caller's `fork` and the `sigaction`
/// below, a SIGINT still kills this process by default and leaves the workload running with no parent
/// to reap it. Blocking the signals across the fork would close it and would put the burden on the
/// CHILD to restore the mask before `execve` - an inherited block is a workload that ignores Ctrl-C,
/// which is a worse and far more likely failure than a race of a few microseconds. The scope path has
/// carried the same window since it grew this proxy, and there it is LONGER (it waits on the readiness
/// pipe first).
///
/// Never returns to a caller that intends to keep running: the code it hands back is an exit status.
pub(crate) fn proxy_child_to_exit(
    child: libc::pid_t,
    oom_dir: Option<&std::path::Path>,
    while_it_runs: impl FnOnce(),
) -> i32 {
    // THE BASELINE, read before the wait and from the directory the caller resolved. On the scope path
    // the readiness byte has arrived, so the box's cgroup exists and the workload has not run yet; on
    // the direct path the leaf was created moments ago and is empty. Both are the first instant at
    // which the right directory can be named.
    let oom_before = oom_dir.and_then(kern_isolation::oom_kill_count_at);
    // The scope is up and the box runs under `systemd-run` (our child). Forward the catchable fatal
    // signals so Ctrl-C and a SIGTERM reach `systemd-run` (which relays them to the box) and the proxy
    // does not die first and orphan the wait. This path is `!die_with_parent` (detached / `kern run`):
    // there is no PDEATHSIG, and an uncatchable proxy SIGKILL simply leaves `systemd-run` and the box
    // running - correct for a detached box, and matching `kern run`'s no-die-with-launcher contract.
    SCOPE_PROXY_CHILD.store(child, std::sync::atomic::Ordering::SeqCst);
    // Install via `sigaction` (the codebase convention, not `signal`): explicit persistent-handler
    // semantics with no SysV one-shot reset, `SA_RESTART` so the `waitpid` below resumes instead of
    // failing with EINTR, and an `sa_mask` blocking the sibling fatal signals so one forward cannot
    // interrupt another mid-`kill`.
    unsafe {
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = scope_proxy_forward as extern "C" fn(libc::c_int) as libc::sighandler_t;
        act.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut act.sa_mask);
        for &sig in &[libc::SIGINT, libc::SIGTERM, libc::SIGQUIT, libc::SIGHUP] {
            libc::sigaddset(&mut act.sa_mask, sig);
        }
        for &sig in &[libc::SIGINT, libc::SIGTERM, libc::SIGQUIT, libc::SIGHUP] {
            libc::sigaction(sig, &act, std::ptr::null_mut());
        }
    }
    while_it_runs();
    let status = reap(child);
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    };
    // A BOX KILLED BY ITS OWN MEMORY CAP MUST NOT VANISH IN SILENCE.
    //
    // 137 is `128 + SIGKILL` and SIGKILL has many senders, so on its own it tells an operator
    // nothing. Measured before this: `kern run -- python3 -c "bytearray(900*1024*1024)"` against the
    // default cap exits 137 with EMPTY output and the workload simply disappears. kern applied the
    // limit, the limit fired, and kern said nothing, which is the failure this codebase calls the
    // expensive one. It costs more on a device with UNIFIED memory, where GPU allocations are
    // charged to the same cap: on a Jetson Orin Nano the vgpu probe was killed this way on every run
    // until the cap was raised, and the only symptom was an empty screen.
    //
    // The claim is kept to what was measured, and how much it can claim depends on which directory
    // the caller resolved. On the scope path the box's own cgroup is gone (`--collect`), so this reads
    // a hierarchical ANCESTOR counter before and after, which says the OOM killer fired in this
    // subtree and not which process it took; `kern run`'s direct path passes the leaf itself, where the
    // counter is the workload's own. One wording covers both, and it is the weaker one - "fired in
    // kern's cgroup while it ran" is true in either case, and claiming more on the path that could
    // support it would mean two messages to keep honest instead of one.
    if code == 128 + libc::SIGKILL {
        // THE SAME DIRECTORY AS THE BEFORE, which is the whole point of resolving it once. Reading
        // the after with `oom_kill_count()` compares the box's slice against KERN's OWN ancestors:
        // two unrelated counters, so `b > a` is decided by whichever subtree happened to be busier.
        // Measured on a root VPS, where those are different branches entirely: the same binary
        // printed the message on one run and stayed silent on the next two. That intermittency was
        // this line, not a kernel race.
        let after = oom_dir.and_then(kern_isolation::oom_kill_count_at);
        if let (Some(a), Some(b)) = (oom_before, after) {
            if b > a {
                eprintln!(
                    "kern: the workload was killed by the kernel's OOM killer, which fired in \
                     kern's cgroup while it ran. The command was given a memory cap it cannot \
                     exceed; raise it \
                     with `--memory <size>` (or `memory = \"<size>\"` in a vcpu: profile) if the \
                     workload needs more. {UNIFIED_MEMORY_NOTE}."
                );
            }
        }
    }
    code
}

/// The `systemd-run` child pid, for the async-signal-safe forwarding handler in the scope proxy.
static SCOPE_PROXY_CHILD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Async-signal-safe: relay a catchable fatal signal from the proxy to `systemd-run` (`kill` and an
/// atomic load are both async-signal-safe).
extern "C" fn scope_proxy_forward(sig: libc::c_int) {
    let child = SCOPE_PROXY_CHILD.load(std::sync::atomic::Ordering::SeqCst);
    if child > 0 {
        unsafe { libc::kill(child, sig) };
    }
}

/// The fd `main` should write the scope-readiness byte to, resolved from the environment. Returns
/// `Some(fd)` ONLY for a legitimate scope re-exec: `KERN_SCOPE` must be set (the outer parent sets both
/// it and `KERN_SCOPE_READY_FD` on the `systemd-run` command, so they always arrive together), AND the
/// value must be a real, NON-STANDARD descriptor (> 2). This refuses a `KERN_SCOPE_READY_FD` planted in
/// the environment by a caller without the matching re-exec, so kern never writes a stray byte to or
/// closes its own std streams (0/1/2), or an arbitrary descriptor, on an env var's say-so.
pub(crate) fn ready_fd_to_signal(scope_set: bool, val: Option<&std::ffi::OsStr>) -> Option<i32> {
    if !scope_set {
        return None;
    }
    let fd = val?.to_str()?.trim().parse::<i32>().ok()?;
    (fd > 2).then_some(fd)
}

/// Max bytes moved per `splice` in the pump: large enough to amortise the syscall across a flood, small
/// enough that one call can't monopolise the pump or overshoot the rotation boundary by much.
const PUMP_SPLICE_CHUNK: usize = 1 << 20;

/// Open `path` for log writing (`O_WRONLY|O_CREAT|O_CLOEXEC`, mode 0600), with `O_APPEND` iff `append`.
/// Returns the fd, or `-1` on error. The capped pump opens WITHOUT `O_APPEND` - it is the sole writer and
/// drives the offset itself via `splice`, whose interaction with `O_APPEND` is not guaranteed across
/// kernels - while the uncapped `open_log_direct` fallback opens WITH `O_APPEND` because the box writes
/// to it directly and its two inherited stdio streams stay ordered only through the append flag.
fn open_log(path: &std::path::Path, append: bool) -> i32 {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return -1;
    };
    let flags =
        libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC | if append { libc::O_APPEND } else { 0 };
    unsafe { libc::open(c.as_ptr(), flags, 0o600) }
}

impl Drop for CappedLog {
    fn drop(&mut self) {
        self.close_sidecars();
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
        }
    }
}

/// True if the LIVE box `b` satisfies every `--filter` (AND semantics). Keys are pre-validated by
/// [`ps`]. `name` is a substring match (like `docker ps --filter name=`), `id` is an exact host-pid
/// match, `status` is running/paused/orphaned. `status=exited`/`dead` is answered by [`exited_matches`]
/// against the `waitexit` breadcrumb, not here, so a live box correctly fails those.
fn ps_matches(b: &registry::Instance, filters: &[(String, String)]) -> bool {
    filters.iter().all(|(k, v)| match k.as_str() {
        "name" => b.name.contains(v.as_str()),
        // Exact pod match - the grouping key `compose ps` scopes on. Exact, not substring: two stacks
        // whose pod names share a prefix must never be listed as one.
        "pod" => b.pod == *v,
        // `label=k=v` matches an exact pair; `label=k` matches the key whatever its value - the two
        // forms Docker supports. Matching is over the comma-joined field, so a bare key must not be
        // satisfied by a mere substring of another key (`app` must not match `apple=1`): compare the
        // key segment up to its `=`.
        // TWO READERS OF ONE GRAMMAR MUST USE ONE EQUALITY. This compared the raw stored segment,
        // while every renderer goes through `label_pairs`, which normalises a BARE KEY to `(k, "")`.
        // The two disagreed on exactly one input: a box labelled `--label noequals` was found by
        // `--filter label=noequals` and NOT by `--filter label=noequals=`, though its own document
        // says `"noequals":""`. MEASURED: docker 29.1.3 and podman both match it under both
        // spellings. Asked of the same pairs the document is built from, so the filter and the
        // renderer can no longer answer differently about one label.
        "label" => label_filter_matches(&b.labels, v),
        "id" => b.pid.to_string() == *v,
        // `health=` READS THE VERDICT, not the merged status column: a paused box with a passing
        // healthcheck is `paused` there and still `healthy` here, and a readiness loop wants the
        // second answer. `none` is the box that declares no healthcheck, which is the one value an
        // empty string cannot express in a `k=v` filter.
        // AN ORPHAN MATCHES NO `health=`: its checker ended with its supervisor, so it is neither
        // healthy nor a box that declares no check. `status=orphaned` is what selects it.
        "health" if b.orphaned => false,
        "health" => {
            let h = registry::health_of_box(b);
            match v.as_str() {
                "none" => h.is_empty(),
                want => h == want,
            }
        }
        // Mirror `box_status`'s priority so the filter never drifts from the STATUS column: orphaned
        // wins, and a `running`/`paused` query must therefore EXCLUDE an orphaned box (its supervisor
        // is dead - it is not simply running).
        "status" => match v.as_str() {
            "orphaned" => b.orphaned,
            "running" => !b.orphaned && !registry::is_paused(b.cgroup_pid()),
            "paused" => !b.orphaned && registry::is_paused(b.cgroup_pid()),
            _ => false,
        },
        _ => false, // unreachable: keys are validated in `ps` before this runs (fail closed anyway)
    })
}

/// The `ps_matches` twin for an EXITED box (`kern ps -a`). Same filter keys, but an exited box has no
/// live cgroup to read `paused`/`orphaned` from and did not keep its `labels`: a `status=running`
/// query therefore correctly excludes it, and `label=` matches nothing. Only `status=exited` accepts
/// it - kern has no `dead` state, so `status=dead` matches nothing (Docker's `dead` is a failed
/// removal kern cannot produce).
/// `--filter label=k=v` (the exact pair, `label=k=` an empty value) or `label=k` (the key, whatever
/// its value) against a box's comma-joined labels: ONE reading for a running box and an exited one.
fn label_filter_matches(labels: &str, v: &str) -> bool {
    let pairs = inspect::label_pairs(labels);
    match v.split_once('=') {
        Some((k, val)) => pairs.iter().any(|(pk, pv)| pk == k && pv == val),
        None => pairs.iter().any(|(pk, _)| pk == v),
    }
}

fn exited_matches(e: &registry::ExitedBox, filters: &[(String, String)]) -> bool {
    filters.iter().all(|(k, v)| match k.as_str() {
        "name" => e.name.contains(v.as_str()),
        // Its labels are in its exit record since 0.61.0; a record from before has none.
        "label" => label_filter_matches(&e.labels, v),
        "pod" => e.pod == *v,
        "id" => e.pid.to_string() == *v,
        // An exited box kept no health verdict, so it is `none` and nothing else - the same answer
        // `label=` gives for the same reason, and the honest one: the record does not hold it.
        "health" => v == "none",
        "status" => v == "exited",
        _ => false,
    })
}

/// One RUNNING box's LIFECYCLE status, in the vocabulary Docker's `.State.Status` uses: is the
/// process there, and is it moving? Health is a different question and a different field.
///
/// THE TWO QUESTIONS WERE ANSWERED BY TWO DIFFERENT PIECES OF CODE, and one of them was wrong.
/// `box_status` below reads the cgroup freezer, which is the only thing that knows a box is paused;
/// `inspect --format '{{.State.Status}}'` tested `health == "paused"` instead, and `health_of`
/// never returns that word. MEASURED on a frozen box: `kern ps --format '{{.Status}}'` printed
/// `paused` while `kern inspect -f '{{.State.Status}}'` printed `running`, about the same box in the
/// same second. `orphaned` was invisible to it for the same reason.
///
/// `orphaned` is kern's own word and has no Docker equivalent; it is reported as itself rather than
/// mapped onto `running`, because the supervisor being dead is exactly what a caller comparing
/// against `running` needs to not be told.
fn box_lifecycle_status(b: &registry::Instance) -> &'static str {
    // ORPHANED wins over every other status: the supervisor is dead but the box's PID 1 / `-p` forwarder
    // are still running (and still holding the host port). Surfacing it is the whole point - the box used
    // to vanish from `ps` here - and `kern stop <name>` reaps it via `cgroup.kill`.
    if b.orphaned {
        return "orphaned";
    }
    if registry::is_paused(b.cgroup_pid()) {
        return "paused";
    }
    "running"
}

/// One box's display status: `paused` (frozen by `kern pause`), else its health-check verdict, else
/// `empty` when no health check is configured. The single source of truth for `ps`'s HEALTH column,
/// `ps --json`'s `status`, and `--filter status=` - so they never drift on what "paused" means.
///
/// Built ON [`box_lifecycle_status`] rather than beside it: this column MERGES two questions (what
/// is it doing, and is it well), which is right for a table with one column for both, and every
/// other surface needs them apart.
/// A running box's Docker `State`, the ONE answer for `{{.State}}` and `--format json`: `paused`
/// when frozen, else `running`. Docker has no word for kern's `orphaned` (the workload runs, its
/// supervisor is gone), so that box is `running` here and says `(orphaned)` in `.Status`.
fn docker_state(b: &registry::Instance) -> &'static str {
    if box_lifecycle_status(b) == "paused" {
        "paused"
    } else if current_run(b).1.is_some() {
        "restarting"
    } else {
        "running"
    }
}

/// The box's CURRENT run, read ONCE from its supervisor's record: `(since, Some(code))` while a
/// `--restart` box is between an exit (`since`, Unix seconds) and its next run, `(since, None)` while
/// a run started at `since` goes on, and the box's own start when nothing was recorded. `Up N` counts
/// from here, as Docker's does: a box run again by `--restart` is up since that run.
pub(crate) fn current_run(b: &registry::Instance) -> (u64, Option<i32>) {
    match registry::box_attempt(&b.name, b.pid) {
        Some(registry::Attempt::Running { since_ms, .. }) => {
            ((since_ms / 1000).max(b.started), None)
        }
        Some(registry::Attempt::Restarting { since_ms, code, .. }) => (since_ms / 1000, Some(code)),
        None => (b.started, None),
    }
}

fn box_status(b: &registry::Instance, empty: &str) -> String {
    match box_lifecycle_status(b) {
        "running" => {
            let h = registry::health_of_box(b);
            if h.is_empty() {
                empty.to_string()
            } else {
                h
            }
        }
        other => other.to_string(),
    }
}

/// Append `s` to `out`, turning the two-char escapes `\t`/`\n` into a tab / newline (the docker
/// `--format` convention); any other backslash is kept verbatim. Pure.
fn push_unescaped(out: &mut String, s: &str) {
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.peek() {
                Some('t') => {
                    out.push('\t');
                    it.next();
                }
                Some('n') => {
                    out.push('\n');
                    it.next();
                }
                _ => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
}

/// The fields `ps --format` reads, so ONE template renderer serves both a live [`registry::Instance`]
/// and an exited [`registry::ExitedBox`] (Docker's `ps -a --format`). An exited box has no live
/// rootfs/ports left to report; those render empty rather than as a stale value.
trait PsRow {
    fn ps_name(&self) -> &str;
    /// `None` FOR A ROW THAT IS NOT A PROCESS. A kept box (`kern box --keep`) is a layer on disk
    /// and a recorded command, so `{{.ID}}` renders `-` there, which is what the table prints in
    /// the same column. `0` would read as a pid.
    fn ps_pid(&self) -> Option<i32>;
    fn ps_image(&self) -> String;
    fn ps_command(&self) -> String;
    fn ps_ports(&self) -> &str;
    fn ps_pod(&self) -> &str;
    /// Docker's `.RunningFor`: how long ago the box was created, `5 seconds ago`.
    fn ps_running_for(&self, now: u64) -> String;
    /// Docker's `.State`: `running`, `paused`, `exited`, `created`, and kern's `orphaned`.
    fn ps_state(&self) -> String;
    /// Docker's `.Status`, moby's `State.String()`: `Up 4 seconds (healthy)`, `Up 4 seconds
    /// (Paused)`, `Exited (3) 4 seconds ago`, `Created`.
    fn ps_status(&self, now: u64) -> String;
    /// Docker's `.Health`: `healthy`, `unhealthy`, `starting`, or empty with no health check.
    fn ps_health(&self) -> String;
    /// Docker's `.ExitCode`: the last exit, `0` for a box that has not exited.
    fn ps_exit_code(&self) -> i32;
    /// The registry's comma-joined `k=v` label field, EMPTY for an exited box.
    ///
    /// Empty there is a fact and not a placeholder: the labels lived in the instance record, which
    /// is pruned at exit, and the `waitexit` breadcrumb carries only name/pod/command. `ps -a
    /// --filter label=` already prints a note saying so, and `{{.Label …}}` on an exited row
    /// prints nothing for the same reason rather than pretending the key was absent.
    fn ps_labels(&self) -> &str;
}

impl PsRow for registry::Instance {
    fn ps_name(&self) -> &str {
        &self.name
    }
    fn ps_labels(&self) -> &str {
        &self.labels
    }
    fn ps_pid(&self) -> Option<i32> {
        Some(self.pid)
    }
    /// The image the box was started from, as named (`alpine`), as Docker's IMAGE column shows it;
    /// the rootfs for a box started from a directory.
    fn ps_image(&self) -> String {
        if self.image.is_empty() {
            crate::ui::scrub(&self.rootfs)
        } else {
            crate::ui::scrub(&self.image)
        }
    }
    fn ps_command(&self) -> String {
        crate::ui::scrub(&self.command)
    }
    fn ps_ports(&self) -> &str {
        &self.ports
    }
    fn ps_pod(&self) -> &str {
        &self.pod
    }
    fn ps_running_for(&self, now: u64) -> String {
        format!("{} ago", human_duration(now.saturating_sub(self.started)))
    }
    fn ps_state(&self) -> String {
        docker_state(self).to_string()
    }
    fn ps_status(&self, now: u64) -> String {
        // Docker's words for a box between two runs: `Restarting (1) 3 seconds ago`.
        let (since, restarting) = current_run(self);
        if let Some(code) = restarting {
            return format!(
                "Restarting ({code}) {} ago",
                human_duration(now.saturating_sub(since))
            );
        }
        let up = format!("Up {}", human_duration(now.saturating_sub(since)));
        match box_lifecycle_status(self) {
            "paused" => format!("{up} (Paused)"),
            "orphaned" => format!("{up} (orphaned)"),
            _ => match self.ps_health().as_str() {
                "" => up,
                "starting" => format!("{up} (health: starting)"),
                h => format!("{up} ({h})"),
            },
        }
    }
    fn ps_health(&self) -> String {
        let h = registry::health_of_box(self);
        if h == "none" {
            String::new()
        } else {
            h
        }
    }
    fn ps_exit_code(&self) -> i32 {
        0
    }
}

impl PsRow for registry::ExitedBox {
    fn ps_name(&self) -> &str {
        &self.name
    }
    fn ps_labels(&self) -> &str {
        &self.labels
    }
    fn ps_pid(&self) -> Option<i32> {
        Some(self.pid)
    }
    fn ps_image(&self) -> String {
        self.image.clone()
    }
    fn ps_command(&self) -> String {
        crate::ui::scrub(&self.command)
    }
    fn ps_ports(&self) -> &str {
        ""
    }
    fn ps_pod(&self) -> &str {
        &self.pod
    }
    /// From the pid's start time, which is when the box was created; a box whose start time cannot
    /// be read says how long ago it EXITED instead, which is the clock it still has.
    fn ps_running_for(&self, now: u64) -> String {
        let since = started_unix(self.starttime).map_or(self.exited_ago, |s| now.saturating_sub(s));
        format!("{} ago", human_duration(since))
    }
    fn ps_state(&self) -> String {
        "exited".to_string()
    }
    fn ps_status(&self, _now: u64) -> String {
        format!(
            "Exited ({}) {} ago",
            self.code,
            human_duration(self.exited_ago)
        )
    }
    fn ps_health(&self) -> String {
        String::new()
    }
    fn ps_exit_code(&self) -> i32 {
        self.code
    }
}

/// A KEPT BOX RENDERS THROUGH THE SAME TEMPLATE, so `ps -a --format` cannot forget the row kind the
/// way a hand-written arm would. It is the one row with no pid and no ports; its image is the one
/// recorded when it was created, and its "running for" is its age, because a kept box's only clock
/// is when it was made.
///
/// `--json` DOES NOT COME THROUGH HERE, and neither does the table: each has its own register, the
/// same way an exited row does. `--json` says the token (`exited`, `kept`) with the code in its own
/// `exit_code` field, `--format` says Docker's (`Exited (0) 2 minutes ago`, `Created`), and the
/// table says `exit 0` under a section header that already carries the row kind. Three registers of
/// one fact is not the drift the note in `ps` is about: that one was `--json` saying NOTHING while
/// the table said `paused`.
impl PsRow for crate::keepbox::KeptBox {
    fn ps_name(&self) -> &str {
        &self.name
    }
    fn ps_labels(&self) -> &str {
        ""
    }
    fn ps_pid(&self) -> Option<i32> {
        None
    }
    fn ps_image(&self) -> String {
        crate::ui::scrub(&self.meta.image)
    }
    fn ps_command(&self) -> String {
        crate::ui::scrub(&self.command)
    }
    fn ps_ports(&self) -> &str {
        ""
    }
    fn ps_pod(&self) -> &str {
        ""
    }
    fn ps_running_for(&self, now: u64) -> String {
        format!(
            "{} ago",
            human_duration(now.saturating_sub(self.meta.created))
        )
    }
    /// `restarting` between two runs of its `--restart` policy, as the table, `--json` and kern's
    /// Docker API say. MEASURED before: `--format '{{.State}}'` said `exited` for that row while the
    /// table beside it said `restarting (1)`.
    fn ps_state(&self) -> String {
        if self.unit.is_some_and(|u| u.restarting) {
            return "restarting".to_string();
        }
        match self.meta.last_exit {
            Some(_) => "exited",
            None => "created",
        }
        .to_string()
    }
    /// A kept box that has run is a stopped container (`Exited (0) 2 minutes ago`), one never
    /// started is `Created`, one between two runs of its policy `Restarting (1) ...` as Docker
    /// writes it. The time is the record's: it is rewritten when a run ends, and also by `update`,
    /// so after an `update` it is the time of the update.
    fn ps_status(&self, now: u64) -> String {
        let code = kept_last_exit(self, self.unit.as_ref());
        let restarting = self.unit.is_some_and(|u| u.restarting);
        let ago = || {
            let written = crate::keepbox::dir_of(&self.name)
                .and_then(|d| std::fs::metadata(d.join("box.rec")).ok())
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(self.meta.created, |d| d.as_secs());
            human_duration(now.saturating_sub(written))
        };
        match (restarting, code) {
            (true, Some(c)) => format!("Restarting ({c}) {} ago", ago()),
            (true, None) => "Restarting".to_string(),
            (false, Some(c)) => format!("Exited ({c}) {} ago", ago()),
            (false, None) => "Created".to_string(),
        }
    }
    fn ps_health(&self) -> String {
        String::new()
    }
    fn ps_exit_code(&self) -> i32 {
        kept_last_exit(self, self.unit.as_ref()).unwrap_or(0)
    }
}

/// The name `docker compose logs` prefixes a service's lines with: its container's name without the
/// project, `<service>-<n>`, or the `container_name:` itself.
///
/// READ FROM THE BOX'S NAME, the one place it is decided (`resolve_box_names`), as Docker reads it
/// from the container's: a stack still running under kern's earlier names gets `web` for its
/// `<project>-web`, and nothing here restates the numbering rule.
fn docker_log_label(b: &crate::compose::ComposeBox, pod: &str) -> String {
    b.name
        .strip_prefix(&format!("{pod}-"))
        .filter(|rest| !rest.is_empty())
        .unwrap_or(&b.name)
        .to_string()
}

/// A box's service when only its name is known: the name less `<project>-` and, for Docker's
/// `<project>-<service>-<n>`, less `-<n>`. The ONE string fallback, for `{{.Service}}` and for
/// `--format json`; a listing that has the file asks it instead.
pub(crate) fn service_of_box_name(name: &str, pod: &str) -> String {
    let short = if pod.is_empty() {
        name
    } else {
        name.strip_prefix(&format!("{pod}-")).unwrap_or(name)
    };
    match short.rsplit_once('-') {
        Some((svc, n))
            if !svc.is_empty() && !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) =>
        {
            svc.to_string()
        }
        _ => short.to_string(),
    }
}

/// go-units' `HumanDuration`, the words of Docker's `Up 4 seconds` and `5 seconds ago`.
pub(crate) fn human_duration(secs: u64) -> String {
    let minutes = secs / 60;
    // `int(d.Hours() + 0.5)`.
    let hours = (secs + 1800) / 3600;
    match secs {
        0 => "Less than a second".to_string(),
        1 => "1 second".to_string(),
        2..=59 => format!("{secs} seconds"),
        _ if minutes == 1 => "About a minute".to_string(),
        _ if minutes < 60 => format!("{minutes} minutes"),
        _ if hours == 1 => "About an hour".to_string(),
        _ if hours < 48 => format!("{hours} hours"),
        _ if hours < 24 * 7 * 2 => format!("{} days", hours / 24),
        _ if hours < 24 * 30 * 2 => format!("{} weeks", hours / 24 / 7),
        _ if hours < 24 * 365 * 2 => format!("{} months", hours / 24 / 30),
        _ => format!("{} years", secs / 3600 / 24 / 365),
    }
}

/// The Unix time a process started, from its `/proc/<pid>/stat` start time in clock ticks.
///
/// The boot time and the tick are read ONCE per process: `/proc/stat` is regenerated across every
/// CPU at each read, and `ps -a` asks for every exited row.
fn started_unix(start_ticks: u64) -> Option<u64> {
    static CLOCK: std::sync::OnceLock<Option<(u64, u64)>> = std::sync::OnceLock::new();
    let (boot, tick) = (*CLOCK.get_or_init(|| {
        // SAFETY: sysconf has no preconditions; a failure answers -1, folded to Linux's usual 100.
        let tick = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) })
            .ok()
            .filter(|t| *t > 0)
            .unwrap_or(100);
        let boot = std::fs::read_to_string("/proc/stat").ok().and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("btime "))
                .and_then(|v| v.trim().parse::<u64>().ok())
        })?;
        Some((boot, tick))
    }))?;
    Some(boot + start_ticks / tick)
}

/// The header `ps --format 'table ...'` prints for one field, as Docker prints it: `docker ps`'s
/// words, or `docker compose ps`'s when `compose` (which has no header for `.Names`, `.Health` and
/// `.ExitCode` and prints `<no value>` there: MEASURED on Docker Compose 5.3.1). A label's header is
/// its key. `.Pid`, `.Pod` and `.Rootfs` are kern's.
fn ps_header(field: &str, compose: bool) -> String {
    if let Some(key) = field
        .strip_prefix(".Label ")
        .map(str::trim)
        .and_then(|a| a.strip_prefix('"'))
        .and_then(|a| a.strip_suffix('"'))
    {
        return key.to_string();
    }
    match field {
        ".Names" | ".Health" | ".ExitCode" if compose => "<no value>",
        ".Names" => "NAMES",
        ".Name" => "NAME",
        ".ID" => "CONTAINER ID",
        ".Pid" => "PID",
        ".Image" => "IMAGE",
        ".Service" => "SERVICE",
        ".Rootfs" => "ROOTFS",
        ".Command" => "COMMAND",
        ".Ports" => "PORTS",
        ".URL" => "URL",
        ".Pod" => "POD",
        ".RunningFor" => "CREATED",
        ".Status" => "STATUS",
        ".State" => "STATE",
        ".Health" => "HEALTH",
        ".ExitCode" => "EXIT CODE",
        ".Labels" => "LABELS",
        _ => "",
    }
    .to_string()
}

/// A `table` template's header line: the template with each field replaced by its header.
fn render_ps_header(tmpl: &str, compose: bool) -> Result<String, Error> {
    let mut out = String::with_capacity(tmpl.len());
    let mut rest = tmpl;
    while let Some(open) = rest.find("{{") {
        push_unescaped(&mut out, &rest[..open]);
        let after = &rest[open + 2..];
        let close = after
            .find("}}")
            .ok_or(Error::Usage("ps --format: unterminated `{{`"))?;
        out.push_str(&ps_header(after[..close].trim(), compose));
        rest = &after[close + 2..];
    }
    push_unescaped(&mut out, rest);
    Ok(out)
}

/// Go's `text/tabwriter` as Docker's formatter builds it (`NewWriter(out, 10, 1, 3, ' ', 0)`): every
/// tab-terminated cell padded to its column's widest cell plus 3, and to at least 10; the last cell
/// of a line is not aligned. Widths count characters.
fn tabwrite(lines: &[String]) -> String {
    let rows: Vec<Vec<&str>> = lines
        .iter()
        .flat_map(|l| l.split('\n'))
        .map(|l| l.split('\t').collect())
        .collect();
    let mut widths: Vec<usize> = Vec::new();
    for r in &rows {
        for (i, cell) in r.iter().enumerate().take(r.len().saturating_sub(1)) {
            let w = cell.chars().count();
            match widths.get_mut(i) {
                Some(m) => *m = (*m).max(w),
                None => widths.push(w),
            }
        }
    }
    let mut out = String::new();
    for r in &rows {
        let last = r.len().saturating_sub(1);
        for (i, cell) in r.iter().enumerate() {
            out.push_str(cell);
            if i < last {
                let col = widths
                    .get(i)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(3)
                    .max(10);
                let pad = col.saturating_sub(cell.chars().count());
                out.extend(std::iter::repeat_n(' ', pad));
            }
        }
        out.push('\n');
    }
    out
}

/// A lookup by box name, given by the listing that knows the answer.
type NameLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// What a `--format` row needs beyond the row itself.
struct PsCtx<'a> {
    now: u64,
    /// `{{.Service}}`: the compose service of a box, when the listing knows it (`compose ps`); the
    /// box name less its `<pod>-` otherwise.
    service: Option<NameLookup<'a>>,
    /// `{{.Image}}` for a row that records none (an exited box), when the listing knows it.
    image: Option<NameLookup<'a>>,
    /// `{{.Command}}` as Docker prints it, quoted (`"sleep 60"`), and cut to 20 characters with `…`
    /// when `Some(true)` (no `--no-trunc`). `None` prints kern's command as it is.
    docker_command: Option<bool>,
}

/// Docker's COMMAND cell: `strconv.Quote` of the command, cut to 20 characters (19 and `…`) unless
/// `--no-trunc`. MEASURED on Docker Compose 5.3.1: `"sh -c 'echo hello-w…"`.
fn docker_command_cell(command: &str, trunc: bool) -> String {
    let shown = if trunc && command.chars().count() > 20 {
        let mut s: String = command.chars().take(19).collect();
        s.push('…');
        s
    } else {
        command.to_string()
    };
    crate::compose::schema::go_quote(&shown)
}

/// Docker's PORTS cell from kern's published-port field: `0.0.0.0:8080->80/tcp`, comma-joined.
fn docker_ports_cell(ports: &str) -> String {
    crate::ports::parse_display_list(ports)
        .iter()
        .map(|p| {
            let ip = match p.bind {
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
                std::net::IpAddr::V4(v4) => v4.to_string(),
            };
            format!(
                "{ip}:{}->{}/{}",
                p.host,
                p.box_port,
                if p.udp { "udp" } else { "tcp" }
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// [`render_ps_format`] with a [`PsCtx`].
/// One row as `docker ps --format json` writes it: an object per line with Docker's keys, each
/// value the string `--format '{{.Key}}'` renders for the same row, so the two cannot disagree.
/// Only the keys kern has a true value for; `Size`, `Mounts`, `Networks` and `LocalVolumes` are
/// left out rather than invented (a script reading one fails loudly instead of reading a blank).
fn render_ps_docker_json<R: PsRow>(b: &R, ctx: &PsCtx<'_>) -> Result<String, Error> {
    const KEYS: [&str; 9] = [
        "Command",
        "ID",
        "Image",
        "Labels",
        "Names",
        "Ports",
        "RunningFor",
        "State",
        "Status",
    ];
    let mut out = String::from("{");
    for (i, key) in KEYS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let value = render_ps_format_ctx(&format!("{{{{.{key}}}}}"), b, ctx)?;
        out.push_str(&json_str(key));
        out.push(':');
        out.push_str(&json_str(&value));
    }
    out.push('}');
    Ok(out)
}

/// A `kern ps --format` row: the template, or Docker's JSON line for `--format json`.
fn render_ps_row<R: PsRow>(
    docker_json: bool,
    tmpl: &str,
    b: &R,
    ctx: &PsCtx<'_>,
) -> Result<String, Error> {
    if docker_json {
        render_ps_docker_json(b, ctx)
    } else {
        render_ps_format_ctx(tmpl, b, ctx)
    }
}

fn render_ps_format_ctx<R: PsRow>(tmpl: &str, b: &R, ctx: &PsCtx<'_>) -> Result<String, Error> {
    let now = ctx.now;
    let mut out = String::with_capacity(tmpl.len());
    let mut rest = tmpl;
    while let Some(open) = rest.find("{{") {
        push_unescaped(&mut out, &rest[..open]);
        let after = &rest[open + 2..];
        let close = after
            .find("}}")
            .ok_or(Error::Usage("ps --format: unterminated `{{`"))?;
        match after[..close].trim() {
            ".Names" | ".Name" => out.push_str(b.ps_name()),
            ".ID" | ".Pid" => match b.ps_pid() {
                Some(pid) => out.push_str(&pid.to_string()),
                None => out.push('-'),
            },
            ".Image" | ".Rootfs" => {
                let own = b.ps_image();
                match ctx
                    .image
                    .and_then(|f| f(b.ps_name()))
                    .filter(|_| own.is_empty())
                {
                    Some(i) => out.push_str(&crate::ui::scrub(&i)),
                    None => out.push_str(&own),
                }
            }
            ".Command" => match ctx.docker_command {
                Some(trunc) => out.push_str(&docker_command_cell(&b.ps_command(), trunc)),
                None => out.push_str(&b.ps_command()),
            },
            ".Ports" => match ctx.docker_command {
                Some(_) => out.push_str(&docker_ports_cell(b.ps_ports())),
                None => out.push_str(b.ps_ports()),
            },
            ".Service" => {
                let svc = ctx
                    .service
                    .and_then(|f| f(b.ps_name()))
                    .unwrap_or_else(|| service_of_box_name(b.ps_name(), b.ps_pod()));
                out.push_str(&svc);
            }
            ".Pod" => out.push_str(b.ps_pod()),
            // The `.localhost` URL a published port answers at; empty without one.
            ".URL" => {
                if let Some(u) = crate::localrouter::url_of(b.ps_name(), b.ps_pod(), b.ps_ports()) {
                    out.push_str(&u);
                }
            }
            ".RunningFor" => out.push_str(&b.ps_running_for(now)),
            ".Status" => out.push_str(&b.ps_status(now)),
            ".State" => out.push_str(&b.ps_state()),
            ".Health" => out.push_str(&b.ps_health()),
            ".ExitCode" => out.push_str(&b.ps_exit_code().to_string()),
            // `{{.Labels}}`: every label, Docker's comma-joined `k=v` rendering, which is what the
            // registry already holds. Scrubbed like the other untrusted columns: a label value is
            // caller-supplied text heading for a terminal.
            // DECODED, not the stored field: the storage escapes its own separator, and printing
            // it raw would show a caller `a=b\,c=d` for a label they wrote as `a=b,c=d`. Rendered
            // as Docker renders it, `k=v` joined by commas, which carries Docker's own ambiguity
            // for a value containing one and is the shape a reader expects.
            ".Labels" => {
                let pairs = inspect::label_pairs(b.ps_labels());
                let joined: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
                out.push_str(&crate::ui::scrub(&joined.join(",")));
            }
            // `{{.Label "key"}}`: ONE label, and the only token here that takes an argument.
            //
            // An ABSENT key prints the empty string rather than erroring, which is the one place
            // this renderer is deliberately permissive and it is Docker's behaviour: the whole
            // point of the token is `ps --filter label=x --format '{{.Label "x"}}'`, where the
            // filter has already guaranteed the key is there, and a box legitimately carrying an
            // empty value must render the same as Docker renders it. A MALFORMED token (no quotes)
            // is still an error, because that is a typo and not an absent label.
            t if t.starts_with(".Label ") => {
                let arg = t[".Label ".len()..].trim();
                let Some(key) = arg
                    .strip_prefix('"')
                    .and_then(|k| k.strip_suffix('"'))
                    .filter(|k| !k.is_empty())
                else {
                    return Err(Error::Usage(
                        "ps --format: {{.Label \"key\"}} needs a quoted key (e.g. '{{.Label \"app\"}}')",
                    ));
                };
                if let Some(v) = inspect::label_value(b.ps_labels(), key) {
                    out.push_str(&crate::ui::scrub(&v));
                }
            }
            _ => {
                return Err(Error::Usage(
                    "ps --format: unsupported token (supported: {{.Names}} {{.Pid}} {{.Image}} \
                     {{.Command}} {{.Ports}} {{.URL}} {{.Pod}} {{.Status}} {{.State}} {{.Health}} \
                     {{.ExitCode}} {{.Service}} {{.RunningFor}} {{.Labels}} \
                     {{.Label \"key\"}}; prefix `table ` for a header row; use --json for more)",
                ))
            }
        }
        rest = &after[close + 2..];
    }
    push_unescaped(&mut out, rest);
    Ok(out)
}

/// A JSON number field, or `null` when the value is absent (`stats`/`inspect`). One definition so the
/// two emitters render a missing metric the same way.
fn json_num(v: Option<u64>) -> String {
    v.map_or_else(|| "null".to_string(), |n| n.to_string())
}

/// Human-readable byte size - the shared [`kern_common::fmt_bytes`] convention (`ps`/`stats` columns).
pub(crate) fn human_bytes(b: u64) -> String {
    kern_common::fmt_bytes(b)
}

/// `remove_dir_all` that can also delete an extracted OCI image.
///
/// An image ships directories with their original modes, and real images ship read-only ones: alpine's
/// `/proc` is `r-xr-xr-x`, amazonlinux adds `/root`, `/boot` and `/sbin`. Unlinking a child needs WRITE
/// on its parent directory, so `std::fs::remove_dir_all` stops at the first of them with EACCES, and so
/// does `rm -rf`, which leaves the tree too - but `rm` REPORTS it and exits 1. kern's defect was the
/// other half: it printed to stderr and returned Ok, so `kern gc --images && echo cleaned` printed
/// "cleaned" over an untouched cache while `rm -rf ... && echo cleaned` prints nothing. An earlier
/// version of this comment claimed `rm` exits 0, measured by reading `$?` after a pipe - which reads
/// the exit of `head`, not of `rm`. The rule against that is written down in this project, and it was
/// broken in the act of producing the false claim. 62 such directories sat in this machine's cache,
/// which is why `kern gc --images` had never actually cleared it.
///
/// Also called by `doctor` on overlayfs workdirs, a different shape of tree entirely: their
/// `work/work` is mode 000, created by uid 0 inside a user namespace that maps to the caller's
/// real uid, so the chmod reaches it. The paragraph above describes only the OCI-image caller.
///
/// We own these directories, so the fix is to restore write permission on the way down and then remove.
/// Only ever applied to a path kern created inside its own cache, and only to DIRECTORIES: file modes
/// are irrelevant to unlinking and are left alone. Symlinks are unlinked, never followed, so a link
/// pointing out of the tree cannot lead the chmod anywhere.
pub(crate) fn remove_tree_forced(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    // Every failure names the path AND why. "Permission denied" on its own sent me hunting through 3 GB
    // of cache for the one directory that blocked it: it was owned by uid 100999, a subuid left by a
    // layer built with `--uid-range`. An unprivileged user cannot chmod what it does not own, so that
    // case is genuinely unremovable from here, and the message says so rather than leaving it to be
    // discovered.
    let annotate = |e: std::io::Error, at: &std::path::Path| -> std::io::Error {
        let me = unsafe { libc::getuid() };
        let owner = std::fs::symlink_metadata(at).map(|m| m.uid()).ok();
        let why = match owner {
            Some(u) if u != me => format!(
                "{} is owned by uid {u}, not you - a layer built with --uid-range leaves subuid-owned files that an unprivileged user cannot remove",
                at.display()
            ),
            _ => at.display().to_string(),
        };
        std::io::Error::new(e.kind(), format!("{e} at {why}"))
    };
    let md = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(annotate(e, path)),
    };
    if !md.is_dir() {
        return std::fs::remove_file(path).map_err(|e| annotate(e, path));
    }
    // u+rwx on this directory first, or its own entries cannot be listed or unlinked. An extracted OCI
    // image ships read-only directories with their original modes (alpine's `/proc` is r-xr-xr-x;
    // amazonlinux adds `/root`, `/boot`, `/sbin`), and unlinking a child needs WRITE on its parent, so
    // `std::fs::remove_dir_all` stops at the first one with EACCES. So does `rm -rf`, which leaves the
    // tree, but `rm` reports it and exits 1; kern's defect was printing to stderr and returning Ok.
    // 62 such directories sat in this machine's cache, which is why
    // `kern gc --images` had never actually cleared it.
    let mode = md.permissions().mode();
    if mode & 0o700 != 0o700 {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o700));
    }
    for entry in std::fs::read_dir(path).map_err(|e| annotate(e, path))? {
        let entry = entry.map_err(|e| annotate(e, path))?;
        remove_tree_forced(&entry.path())?;
    }
    std::fs::remove_dir(path).map_err(|e| annotate(e, path))
}

/// [`remove_tree_forced`], and then the same thing again as root of an id-mapped namespace if the
/// first attempt could not finish.
///
/// A SUBUID-OWNED DIRECTORY IS UNREMOVABLE FROM HERE, and now it is the normal case. Layers are
/// unpacked with the image's own ownership preserved (that is what lets a service write its own data
/// directory), so an image built around a non-root user leaves directories this process does not own
/// and cannot chmod - and unlinking inside a directory needs write permission ON THAT DIRECTORY.
/// MEASURED before this existed: `kern rmi kibana:7.16.1` printed "removed image, freed 1.1G" and
/// left 85 entries behind, four of them subuid-owned.
///
/// Inside the mapped namespace those ids are ours and `CAP_DAC_OVERRIDE` applies, so the retry can
/// finish what the first pass started. The first pass is kept, and runs first, because it needs no
/// fork at all and handles every ordinary tree.
pub(crate) fn remove_tree_mapped(path: &std::path::Path) -> std::io::Result<()> {
    let first = remove_tree_forced(path);
    if first.is_ok() {
        return first;
    }
    let owned = path.to_path_buf();
    match kern_isolation::with_id_mapped_userns(move |_| {
        i32::from(remove_tree_forced(&owned).is_err())
    }) {
        Ok(0) => Ok(()),
        // The retry ran and still could not finish, or no namespace could be mapped: report the
        // FIRST error, which names the path and the owner that blocked it. The second attempt's
        // failure would say the same thing with less context.
        _ => first,
    }
}

/// cgroup v2 CPU period (µs) for `cpu.max` (`cpu.max = "<quota> <period>"`, cores = quota/period).
/// Matches the value the isolation layer uses at box start so a live update stays consistent.
const CPU_PERIOD_US: u64 = 100_000;

/// Write one cgroup v2 control file for [`update`]. On failure returns a short reason string. The
/// delegation hint is appended ONLY for the delegation-shaped errnos (EACCES/EPERM/ENOENT/ENODEV); a
/// value the kernel rejects (e.g. EINVAL) is left to speak for itself rather than misattributed to
/// delegation.
fn write_cgroup(cg: &std::path::Path, file: &str, val: &str) -> Result<(), String> {
    std::fs::write(cg.join(file), val).map_err(|e| {
        let delegation = matches!(
            e.raw_os_error(),
            Some(libc::EACCES | libc::EPERM | libc::ENOENT | libc::ENODEV)
        );
        let ctrl = file.split('.').next().unwrap_or(file);
        if delegation {
            format!("{file}: {e} (the {ctrl} controller may not be delegated here)")
        } else {
            format!("{file}: {e}")
        }
    })
}

/// Bounds for [`walk_diff`] against a box that fills its own overlay upper to exhaust the host `kern
/// diff` process. `DIFF_MAX_DEPTH` caps recursion (a box can't stack-overflow the walker); paths are
/// already ~PATH_MAX-bounded, so this is generous belt-and-suspenders. `DIFF_MAX_ENTRIES` caps the
/// collected output against an inode-bomb upper (millions of files) that would otherwise OOM the Vec.
const DIFF_MAX_DEPTH: usize = 4096;
const DIFF_MAX_ENTRIES: usize = 1_000_000;

/// Recursively classify overlay-upper entries into Docker `diff` markers, appending `(marker, in-box
/// absolute path)`. A whiteout (a char device with rdev 0:0) is a deletion `D`; every other entry
/// present in the upper is a change `C` (a changed dir is also recursed). Best-effort: an unreadable
/// subdir is skipped rather than aborting the whole diff. `metadata()` on a `DirEntry` does NOT follow
/// symlinks, so a whiteout or a symlink is classified by its own type, never its target's. Each
/// directory's fd is released (the `ReadDir` is dropped) BEFORE recursing, so open fds don't grow with
/// depth - otherwise a deep tree hits EMFILE and the diff silently truncates.
fn walk_diff(
    root: &std::path::Path,
    dir: &std::path::Path,
    depth: usize,
    out: &mut Vec<(char, String)>,
) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if depth > DIFF_MAX_DEPTH || out.len() >= DIFF_MAX_ENTRIES {
        return;
    }
    let mut subdirs: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if out.len() >= DIFF_MAX_ENTRIES {
                break;
            }
            let path = e.path();
            let Ok(md) = e.metadata() else { continue };
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let inbox = format!("/{}", rel.to_string_lossy());
            let ft = md.file_type();
            if ft.is_char_device() && md.rdev() == 0 {
                out.push(('D', inbox)); // overlayfs whiteout = deleted in the box
            } else if ft.is_dir() {
                out.push(('C', inbox));
                subdirs.push(path); // defer: recurse AFTER this dir's fd is released below
            } else {
                out.push(('C', inbox));
            }
        }
    } // `rd` dropped here -> this level's directory fd is freed before we descend
    for sub in subdirs {
        walk_diff(root, &sub, depth + 1, out);
    }
}

/// The paths kern's OWN box setup writes into the overlay upper, which are not the box's changes.
///
/// MEASURED, and the number is the argument: a box whose entire workload was `touch /tmp/mio.txt`
/// produced 41 diff lines, **none of them that file**. Thirty-eight were
/// `/sys/devices/system/cpu/cpu0` through `cpu27` plus `online`/`possible`/`present`, written by
/// `setup_cpu_topology` on every start; the rest were `/dev`, `/etc/hostname`, `/etc/hosts` and the
/// `/sys` parents. The one real write went to a tmpfs and never reached the upper at all. A verb whose
/// whole job is "what did this box change" answered with 100% noise and 0% signal.
///
/// PREFIXES FOR WHAT KERN OWNS ENTIRELY, exact paths for what it writes INTO a directory the image
/// also owns. `/etc` is not a prefix: a workload writing `/etc/passwd` is a real change and must
/// still appear, so only the two files kern itself writes are named.
fn is_kern_scaffolding(inbox: &str) -> bool {
    const OWNED: [&str; 2] = ["/dev", "/sys"];
    const WRITTEN: [&str; 3] = ["/etc/hostname", "/etc/hosts", "/etc/resolv.conf"];
    OWNED
        .iter()
        .any(|p| inbox == *p || inbox.starts_with(&format!("{p}/")))
        || WRITTEN.contains(&inbox)
}

/// Drop kern's scaffolding from a collected diff, then drop any directory left childless BY THAT
/// REMOVAL.
///
/// THE SECOND HALF IS WHY THIS IS NOT A FILTER. Removing `/etc/hostname` and `/etc/hosts` leaves a
/// bare `C /etc` with nothing under it, which is the same noise one level up. A directory is pruned
/// only when it HAD children and every one of them was scaffolding: a workload's own empty `mkdir
/// /foo` had none to begin with and survives, which is the case a blunter rule would have eaten.
fn strip_scaffolding(out: Vec<(char, String)>) -> Vec<(char, String)> {
    let dropped: Vec<&String> = out
        .iter()
        .filter(|(_, p)| is_kern_scaffolding(p))
        .map(|(_, p)| p)
        .collect();
    let kept: Vec<(char, String)> = out
        .iter()
        .filter(|(_, p)| !is_kern_scaffolding(p))
        .cloned()
        .collect();
    kept.iter()
        .filter(|(_, p)| {
            let prefix = format!("{p}/");
            let had_dropped_child = dropped.iter().any(|d| d.starts_with(&prefix));
            let has_kept_child = kept.iter().any(|(_, k)| k.starts_with(&prefix));
            !had_dropped_child || has_kept_child
        })
        .cloned()
        .collect()
}

/// Print one `kern events` line: `<unix-seconds> box <action> <name> (pid <pid>)`, with `from <old>`
/// appended for a rename. Unix seconds (not a localized clock) keeps it timezone-unambiguous and
/// dependency-free.
fn emit_event(action: &str, name: &str, pid: i32, from: Option<&str>) {
    let t = registry::now_unix();
    match from {
        Some(old) => println!("{t} box {action} {name} (pid {pid}, from {old})"),
        None => println!("{t} box {action} {name} (pid {pid})"),
    }
}

/// `kern images [--json]` - list OCI images pulled into the local cache. Each completed pull leaves
/// a `<sanitized>.ok` sentinel whose *content* is the original image ref, next to the `<sanitized>/`
/// rootfs dir - so we recover the real name, the on-disk size, and when it was pulled.
/// One cached OCI image as shown by `kern images` and the `kern top` Images tab.
pub(crate) struct ImageEntry {
    /// The original ref (`repository:tag`), recovered from the `.ok` sentinel's content.
    pub name: String,
    /// On-disk size in bytes (0 for an empty build - a valid image that added no files).
    pub size: u64,
    /// When it was pulled/built (unix seconds).
    pub pulled: u64,
    /// The image can't be assembled: a multi-layer build whose `.layers` manifest names an `L/` layer
    /// dir that is GONE (swept/deleted), or a sentinel with no payload at all. It would FAIL to run, so
    /// callers show a distinct `dangling` marker rather than a misleading `0 B` (which reads as "empty").
    pub dangling: bool,
    /// `os/arch` of an entry for ANOTHER platform (`run`/`pull`/`build --platform`), read from its
    /// cache stem; `None` for this machine's. Without it `alpine:3.20` pulled for three platforms was
    /// three identical rows.
    pub platform: Option<String>,
    /// The entry's name in the cache, which `kern rmi` also takes: the one handle that tells two
    /// platforms' entries of one tag apart (`images --json` prints it as `cache`).
    pub stem: String,
}

/// The `os/arch` of a cache entry for another platform: its stem ends in `platform_suffix`
/// (`__linux_arm64`) while its reference does not, since the reference is the one the user named.
/// A `build --platform` variant TAG (`app:1__linux_arm64`) carries the suffix in its name already.
fn other_platform_of(stem: &str, name: &str) -> Option<String> {
    let (_, suffix) = stem.rsplit_once("__")?;
    if name.contains("__") {
        return None;
    }
    let (os, arch) = suffix.split_once('_')?;
    (!os.is_empty() && !arch.is_empty()).then(|| format!("{os}/{arch}"))
}

/// [`image_entries`], with the per-image work under the caller's control.
///
/// MEASURED COST: on a host with 316 cached images this reads one `.ok` sentinel per image for the
/// display name and then sizes each one, which costs one sidecar read per LAYER REFERENCE - 889 of
/// them, because layers are shared and the on-disk memo is stamped per layer, not per image. All of
/// that is 889 `open` calls for a pane the TUI draws on one tab out of seven. The COUNT, which the
/// tab bar needs on every frame, falls out of the `read_dir` extension filter for free: `Skip`
/// leaves the vec empty and reports the same total. See [`crate::listing`].
pub(crate) fn image_entries_with(
    detail: crate::listing::Detail,
) -> crate::listing::Listing<ImageEntry> {
    image_entries_in(&cache_dir(), detail).0
}

/// [`image_entries_with`], against an explicit cache root and reporting what those images hold
/// with a SHARED LAYER COUNTED ONCE.
///
/// WHY THIS IS NOT THE SUM OF THE ROWS. `image_stat` charges a layered image for every layer it
/// references, which is the right number for one row: it is what that image costs you. Adding the
/// rows up is not, because `L/` is shared - on this machine 316 images resolved through 364 distinct
/// layers over 889 references, so the column summed to far more than the cache could possibly hold.
/// A total a reader can compare against `df` has to see each layer once, and the sweep's memo is
/// already exactly that: one entry per distinct layer, sized.
///
/// WHAT IT DOES NOT COUNT, decomposed against `du` rather than assumed. On a 40-image cache the
/// directory held 3379.7 MB: **2954.2** in the images' own dirs, **417.5** in `V/` and **8.0** in
/// `L/`, which add back to the byte. This number is the first plus the referenced part of the third,
/// so two things sit outside it: an `L/` layer no image names any more, which is what `kern gc`
/// reclaims, and all of `V/`, which held 35 sparse `.ext4` files with `.fast`/`.lock`/`.ok`
/// siblings. No image names those and `kern images` does not list them, which is why they are out;
/// WHAT writes them was not established, and this comment says so rather than guessing.
///
/// The path is a parameter so a test can build a cache with two images over one shared layer and
/// assert the total counts it once. Reading `cache_dir()` inside would have made that test set
/// `XDG_CACHE_HOME`, which is process-global while the test binary runs its cases on threads: the
/// assertion would then depend on which other test was running beside it.
pub(crate) fn image_entries_in(
    cache: &std::path::Path,
    detail: crate::listing::Detail,
) -> (crate::listing::Listing<ImageEntry>, u64) {
    let cache = cache.to_path_buf();
    let mut rows: Vec<ImageEntry> = Vec::new();
    let mut total = 0usize;
    let mut own_bytes = 0u64;
    // One layer size per PROCESS-CALL, not per referring image. `image_stat` memoises each layer on
    // disk already, but that memo is keyed by the layer, so an image that shares a base with 12
    // others re-reads the same sidecar 13 times in one sweep. This map is the in-process half: it
    // lives exactly as long as this listing, so a layer that changes between two frames is still
    // re-read on the next one.
    let mut layers: std::collections::HashMap<std::path::PathBuf, Option<u64>> =
        std::collections::HashMap::new();
    if let Ok(entries) = std::fs::read_dir(&cache) {
        for e in entries.flatten() {
            let path = e.path();
            if path.extension().and_then(|s| s.to_str()) != Some("ok") {
                continue; // skip the `<name>/` dirs, `.lock` files, `scratch/`
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()).map(String::from) else {
                continue;
            };
            // THE SAME GUARD `remove_image` APPLIES, and for the same reason: a file named `...ok`
            // has the file stem `..`, so `cache.join(stem)` resolves to the cache's PARENT. The
            // remover refused such a stem as a delete target; this path did not, so the listing
            // showed it as an image and `dir_size` walked the parent tree into the total. Measured:
            // a 3 MB file beside the cache was counted.
            if !crate::commands::imagecache::is_safe_stem(&stem) {
                continue;
            }
            // A KEPT BOX'S PIN IS NOT AN IMAGE OF THE USER'S: kern made it so the box keeps the
            // content it was created from (`imagecache::pin_image`), and it goes with the last box
            // that uses it. Every pin's stem starts so (`/` is written `_`); the sentinel says which.
            if stem.starts_with("kern-pin_")
                && std::fs::read_to_string(&path)
                    .is_ok_and(|r| crate::commands::imagecache::is_pin_ref(r.trim()))
            {
                continue;
            }
            total += 1;
            if detail == crate::listing::Detail::Skip {
                continue;
            }
            // Shown with its implied tag, so every row is a reference you can paste straight back
            // into `--image` or `rmi`. The sentinel records the ref as first written (`alpine` from
            // a pull, `alpine:latest` from a load), and listing the two spellings side by side made
            // one image look like two.
            let name = std::fs::read_to_string(&path)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(|s| kern_oci::normalize_ref(&s))
                .unwrap_or_else(|| stem.clone());
            let (size, dangling) = image_stat_memo(&cache, &stem, &mut layers);
            // OWN BYTES ONLY. `image_stat_memo` returns early for a flat or single-diff image and
            // touches no layer, so that size belongs to this image alone and is added here. A
            // layered image contributes nothing at this point: its bytes are in `layers`, where a
            // base shared with twelve others is one entry, not thirteen.
            if cache.join(&stem).is_dir() || cache.join(format!("{stem}.diff")).is_dir() {
                own_bytes = own_bytes.saturating_add(size);
            }
            let pulled = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            let platform = other_platform_of(&stem, &name);
            rows.push(ImageEntry {
                name,
                size,
                pulled,
                dangling,
                platform,
                stem,
            });
        }
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    // `flatten()` drops the `None`s, which are the layers a manifest names and the disk no longer
    // has. They are why an image reads `dangling`, and charging the cache for bytes that are not
    // there would make the total unfalsifiable against `du`.
    let layer_bytes: u64 = layers.values().flatten().copied().sum();
    (
        crate::listing::Listing {
            records: rows,
            total,
        },
        own_bytes.saturating_add(layer_bytes),
    )
}

/// Reclaim orphaned build layers (`L/` dirs referenced by no image). Safe and non-destructive: every
/// tagged image is kept; only dangling layers are freed. Invoked from the `kern top` Images tab (`p`);
/// the CLI equivalent is `kern gc` (which also prunes dead-box sidecars).
pub(crate) fn image_prune() -> Result<(), Error> {
    let swept = sweep_orphan_layers(&cache_dir());
    let p = crate::ui::Palette::detect();
    if swept.removed == 0 {
        println!("{}nothing to prune - no orphaned layers{}", p.d, p.z);
    } else {
        println!(
            "{}pruned{} {} orphaned layer{}, freed {}",
            p.g,
            p.z,
            swept.removed,
            if swept.removed == 1 { "" } else { "s" },
            human_bytes(swept.freed)
        );
    }
    // The same sentence `gc` prints, for the same reason: a layer the sweep could not remove is
    // bytes nobody will reclaim, and saying nothing about it is how it stays unfound. This path is
    // reached from the `kern top` Images tab, where "nothing to prune" over a cache that did not
    // shrink is exactly the report a reader cannot argue with and should not have to.
    if let Some(note) = swept.stuck_note("layer") {
        eprintln!("{note}");
    }
    Ok(())
}

/// Compact build duration for the `kern builds` table (`ms` / `s` / `m` `s`).
fn fmt_dur(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{}m{}s", ms / 60_000, (ms % 60_000) / 1000)
    }
}

/// Compact relative age for a duration in seconds (`s`/`m`/`h`/`d`).
fn fmt_age(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

/// Prepare an **untrusted** string for a terminal table: first strip control/escape characters
/// (so a crafted registry name/description or cached image ref can't inject ANSI sequences into the
/// user's terminal), then truncate to at most `max` characters with an `…`.
fn truncate(s: &str, max: usize) -> String {
    let clean = crate::ui::scrub(s); // single definition of "strip terminal escapes"
    if clean.chars().count() <= max {
        return clean;
    }
    let mut t: String = clean.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

/// The current contents of a box's newest log, for the `kern top` log overlay (`Enter`). `None` if the
/// box has produced no log yet; errors are swallowed (the TUI shows an empty pane rather than blowing
/// up mid-frame).
/// The last `max` bytes of a box's newest log, from the first whole line in them.
pub(crate) fn box_log_tail(name: &str, max: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let path = newest_log(name).ok().flatten()?;
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let from = len.saturating_sub(max);
    f.seek(SeekFrom::Start(from)).ok()?;
    let mut buf = Vec::with_capacity(usize::try_from(len - from).unwrap_or(0));
    f.take(max).read_to_end(&mut buf).ok()?;
    let start = if from > 0 {
        buf.iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |i| i + 1)
    } else {
        0
    };
    Some(String::from_utf8_lossy(&buf[start..]).into_owned())
}

/// Uptime as `Xh YYm` / `Xm YYs` / `Xs` (matches the `kern top` style).
pub(crate) fn fmt_uptime(s: u64) -> String {
    if s >= 3600 {
        format!("{}h {:02}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

/// One thing `kern uninstall` would remove: where it is, how big, and whether it is user DATA.
struct Removable {
    path: PathBuf,
    what: &'static str,
    /// Data the user made (named volumes, a hand-written config) as opposed to a cache kern can
    /// refetch. The plan lists these separately because losing them is not the same as losing bytes
    /// that a `pull` restores.
    is_user_data: bool,
    bytes: u64,
    /// The path itself is a symlink. `dir_bytes` deliberately does not follow one, so the size reads 0 and
    /// the plan claimed there was nothing there while a real tree sat on the other side. Removing the link
    /// is still the right act (following it would delete outside what kern owns), but reporting 0 B is not:
    /// it tells the reader the cache is empty when it is merely elsewhere.
    is_symlink: bool,
}

/// Recursive DISK USAGE of a tree, following no symlinks. Best-effort: an unreadable subtree
/// contributes 0 rather than aborting the plan, because this number exists to inform a decision.
///
/// Two details, both measured on a real cache of 85302 files:
///
/// - **Each inode counts once.** 4434 of those files were hardlinks, which the layer store creates for
///   blobs shared between images. Summing `len()` per directory entry reported **5.22 GiB** where
///   removing the tree actually freed **3.38 GiB**: a 55% overstatement on the one figure a reader uses
///   to decide whether this is worth doing.
/// - **Allocated blocks, not apparent length.** `du` agrees with allocation, and on 85k mostly-small
///   files the rounding is not noise (it added 0.26 GiB here). It also makes a sparse file count as what
///   it occupies rather than what it claims.
///
/// Two limits it has by construction, and does not hide:
///
/// - **Copy-on-write.** On btrfs or ZFS, blocks whose extents are shared with a snapshot are not freed by
///   removing the file, so on those filesystems this is an upper bound rather than a measurement.
/// - **Per item, not per plan.** Each row's size stands on its own, which is what a reader comparing rows
///   wants; the consequence is that an inode hardlinked ACROSS two rows is counted in both, so the total
///   can overstate. Within a row (the layer store, where sharing actually happens) it cannot.
fn dir_bytes(p: &std::path::Path) -> u64 {
    let mut seen = std::collections::HashSet::new();
    disk_usage(p, &mut seen)
}

fn disk_usage(p: &std::path::Path, seen: &mut std::collections::HashSet<(u64, u64)>) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let Ok(md) = std::fs::symlink_metadata(p) else {
        return 0;
    };
    if md.file_type().is_symlink() {
        return 0;
    }
    // A hardlink already counted contributes nothing more: the blocks are the same blocks.
    if md.nlink() > 1 && !seen.insert((md.dev(), md.ino())) {
        return 0;
    }
    let own = md.blocks() * 512;
    if !md.is_dir() {
        return own;
    }
    let Ok(rd) = std::fs::read_dir(p) else {
        return own;
    };
    own + rd
        .flatten()
        .map(|e| disk_usage(&e.path(), seen))
        .sum::<u64>()
}

/// Are we the kern inside a WSL2 distro? `WSL_DISTRO_NAME` is set by WSL for every process it starts;
/// the osrelease check catches a process that inherited a stripped environment.
///
/// It matters to `uninstall`: on Windows the pieces a user sees (`kern.exe`, the PATH entry) live
/// OUTSIDE this filesystem, so removing the Linux binary from in here leaves a shim pointing at a distro
/// with no kern. Recoverable - the shim says how - but not something to discover afterwards. And to
/// `doctor`, whose sentence about a `kern.exe` on the Windows side only exists inside WSL.
pub(crate) fn in_wsl() -> bool {
    if crate::global_env("WSL_DISTRO_NAME").is_some() {
        return true;
    }
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| {
            let s = s.to_ascii_lowercase();
            s.contains("microsoft") || s.contains("wsl")
        })
        .unwrap_or(false)
}

/// Is `exe` a kern that an installer put where an installer puts it? Only then is deleting it this
/// verb's business: a kern built in a source tree, or one somebody dropped in `/opt`, is not.
///
/// Compares FILE IDENTITY, `(st_dev, st_ino)`, not path strings. `current_exe()` resolves symlinks, so a
/// packaged install where `/usr/bin/kern` is a symlink into `/usr/lib/kern/` reports the resolved target,
/// which matches none of the candidate paths as text: string comparison refused to remove a perfectly
/// legitimate install. Measured, with `~/.local/bin/kern` symlinked at a copy elsewhere. Identity also
/// absorbs the harmless spellings that broke the string form: a trailing slash, `bin/../bin`, `~`.
///
/// A build output in a source tree still answers false, because no candidate path points at it.
fn is_installed_binary(exe: &std::path::Path, home: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(me) = std::fs::metadata(exe) else {
        return false;
    };
    [
        home.join(".local/bin/kern"),
        PathBuf::from("/usr/local/bin/kern"),
        PathBuf::from("/usr/bin/kern"),
    ]
    .iter()
    .any(|cand| {
        std::fs::metadata(cand)
            .map(|c| c.dev() == me.dev() && c.ino() == me.ino())
            .unwrap_or(false)
    })
}

/// `kern save <image> [-o file]` - export a cached image to a `docker load`-compatible tar (offline /
/// air-gapped transfer). Materializes the image to one rootfs (like `push`), then writes the archive.
/// Normalise an image ref to a `repo:tag` that `docker load` accepts: append `:latest` when the ref
/// carries no tag. A registry port (`localhost:5000/img`) is not a tag - only a `:` in the LAST path
/// component (after the final `/`) counts, so `localhost:5000/app` → `localhost:5000/app:latest`.
fn ensure_repo_tag(image: &str) -> String {
    let last = image.rsplit('/').next().unwrap_or(image);
    if last.contains(':') {
        image.to_string()
    } else {
        format!("{image}:latest")
    }
}

/// Copy the `user.*` extended attributes from `src_fd` to `dst_fd`, best-effort (application
/// metadata). The file capability is [`copy_capability`]'s, after the owner is set, because a chown
/// removes it. `system.*`/`trusted.*` need privilege we don't have. Failures are ignored (xattrs are
/// best-effort like `cp --preserve=all`; a filesystem without xattr support must not fail the copy).
unsafe fn copy_xattrs(src_fd: libc::c_int, dst_fd: libc::c_int) {
    // List the source's xattr names into a buffer. `flistxattr(_, NULL, 0)` returns the needed size.
    let need = libc::flistxattr(src_fd, std::ptr::null_mut(), 0);
    if need <= 0 {
        return; // no xattrs (0) or not supported (<0)
    }
    let mut names = vec![0u8; need as usize];
    let got = libc::flistxattr(src_fd, names.as_mut_ptr() as *mut libc::c_char, names.len());
    if got <= 0 {
        return;
    }
    let mut val = vec![0u8; 4096];
    // Names are a NUL-separated, NUL-terminated list.
    for name in names[..got as usize]
        .split(|&b| b == 0)
        .filter(|n| !n.is_empty())
    {
        // ONLY `user.*`: NOT `system.*`/`trusted.*` (need privilege, not ours to move), and the file
        // capability is set later (`copy_capability`).
        if !name.starts_with(b"user.") {
            continue;
        }
        let Ok(name_c) = std::ffi::CString::new(name) else {
            continue;
        };
        let vlen = libc::fgetxattr(
            src_fd,
            name_c.as_ptr(),
            val.as_mut_ptr() as *mut libc::c_void,
            val.len(),
        );
        if vlen < 0 {
            continue;
        }
        libc::fsetxattr(
            dst_fd,
            name_c.as_ptr(),
            val.as_ptr() as *const libc::c_void,
            vlen as usize,
            0,
        );
    }
}

/// Copy `security.capability` from `src_fd` to `dst_fd`, best-effort, AFTER the owner is set: the
/// kernel removes a file's capability on `chown` (as it clears setuid), so set before it, it was gone.
/// MEASURED: a built image's `newuidmap` kept `cap_setuid=ep` in its layer and lost it in the merged
/// copy `kern save` exports. A file capability travels as the setuid bit does, which kern keeps as
/// docker keeps it (see `kern_oci::SetuidBits`); it is no wider: the kernel bounds it by the box's
/// capability set, and `no-new-privileges` disables both. Written in a user namespace it becomes a v3
/// capability of that namespace's root, inert on the host. No allocation (a stack buffer: a
/// capability is 20 or 24 bytes).
pub(crate) unsafe fn copy_capability(src_fd: libc::c_int, dst_fd: libc::c_int) {
    let name = c"security.capability";
    let mut val = [0u8; 64];
    let n = libc::fgetxattr(src_fd, name.as_ptr(), val.as_mut_ptr().cast(), val.len());
    let Ok(n) = usize::try_from(n) else {
        return;
    };
    let Some(v) = val.get(..n) else {
        return;
    };
    libc::fsetxattr(dst_fd, name.as_ptr(), v.as_ptr().cast(), v.len(), 0);
}

/// `write(open(path), val)` - async-signal-safe (no allocation). `true` on full write.
unsafe fn write_proc_self(path: &[u8], val: &[u8]) -> bool {
    let fd = libc::open(path.as_ptr() as *const libc::c_char, libc::O_WRONLY);
    if fd < 0 {
        return false;
    }
    let n = libc::write(fd, val.as_ptr() as *const libc::c_void, val.len());
    libc::close(fd);
    n == val.len() as isize
}

/// Write a single-uid map line `0 <id> 1` to `path` (uid_map/gid_map), async-signal-safe. Formats the
/// number into a stack buffer (no allocation) to stay fork-safe.
unsafe fn write_proc_self_map(path: &[u8], id: u32) -> bool {
    let mut buf = [0u8; 32];
    let mut i = 0;
    buf[i] = b'0';
    i += 1;
    buf[i] = b' ';
    i += 1;
    let mut digits = [0u8; 10];
    let mut d = 0;
    let mut v = id;
    if v == 0 {
        digits[d] = b'0';
        d += 1;
    }
    while v > 0 {
        digits[d] = b'0' + (v % 10) as u8;
        v /= 10;
        d += 1;
    }
    while d > 0 {
        d -= 1;
        buf[i] = digits[d];
        i += 1;
    }
    buf[i] = b' ';
    i += 1;
    buf[i] = b'1';
    i += 1;
    write_proc_self(path, &buf[..i])
}

/// Create `dir` (and parents) private to this user (mode 0700). Mitigates a local-user symlink/
/// clobber attack on a predictable cache path: another user can't pre-create or enter it.
/// Size of the caller's subordinate-uid range from `/etc/subuid` (box uids 1..count map here, so the
/// box can use uids 0..count-1). `0` if there's no allocation (single-uid only). Best-effort, matching
/// how `newuidmap` resolves the row - a name match wins, else a numeric-uid row. Used only to warn (F1)
/// when an image's declared uid exceeds what `--uid-range` can map; never to clamp.
/// Size of the caller's `/etc/subuid` range (box uids 0..count usable), or 0 if none. Delegates to the
/// ONE authoritative parser in kern-isolation (`sub_range`: `count>1`, name-row-wins) so the box path,
/// the cleanup path, and this F1 warning can't drift apart.
fn mapped_uid_count() -> u32 {
    let uid = unsafe { libc::getuid() };
    let name = kern_isolation::username(uid);
    kern_isolation::sub_range("/etc/subuid", name.as_deref(), uid)
        .map(|(_start, count)| count)
        .unwrap_or(0)
}

/// Arguments for [`build`] (`kern build`).
#[derive(Clone, Copy)]
pub struct BuildArgs<'a> {
    /// `-t <name[:tag]>`: the local image name to store the result under. Required.
    pub tag: Option<&'a str>,
    /// Every `-t` AFTER the first, applied to the finished image as an additional name.
    ///
    /// Docker's `-t` is repeatable and every name it is given ends up on the image. kern kept the
    /// LAST one only, in silence: `build -t repo:1.2.3 -t repo:latest .` left `repo:1.2.3`
    /// non-existent, so the `push repo:1.2.3` that every release pipeline runs next failed on a
    /// name nothing had ever created. Applied through [`tag`], which shares layers rather than
    /// copying them, so N names cost one build and N manifest writes.
    pub extra_tags: &'a [String],
    /// `-f <file>`: the Dockerfile path. `None` → `<context>/Dockerfile`.
    pub file: Option<&'a str>,
    /// The build context directory (default `.`) - the root COPY/ADD sources resolve against.
    pub context: &'a str,
    /// `--build-arg K=V` (repeatable): values for `ARG` substitution.
    pub build_args: &'a [String],
    /// `--secret id=...` (repeatable): see `buildmounts::parse_secret_spec`.
    pub secrets: &'a [String],
    /// `--ssh <id>[=...]` (repeatable): see `buildmounts::parse_ssh_spec`.
    pub ssh: &'a [String],
    /// `--no-cache`: reuse no layer and start every cache mount empty.
    pub no_cache: bool,
    /// `--platform`, as given: the platforms to build for, none for this machine's.
    pub platforms: &'a [String],
    /// `--quiet`: suppress per-step progress.
    pub quiet: bool,
    /// `--target <stage>`: stop at the named stage of a multi-stage Dockerfile and tag THAT.
    ///
    /// Compose spells it `build.target:`, and it is how a project selects between the `development`
    /// and `production` stages of one Dockerfile. Building the last stage instead produces a working
    /// image that is the WRONG image, with nothing said, so the name is resolved against the file's
    /// stage names and an unknown one is refused rather than approximated.
    pub target: Option<&'a str>,
    /// `--build-context name=<dir>|docker-image://<ref>` (buildx's named contexts).
    pub build_contexts: &'a [String],
}

/// Execute a MULTI-STAGE build. Each stage is built in order via the ordinary single-stage `build_run`
/// under an internal temp tag (`.stage-<pid>-<idx>`), so every stage reuses the proven, byte-identical
/// single-stage path (RUN batching, layer cache, config handling). Only the LAST stage is built under
/// the user's real `tag`; the temp stage images are dropped at the end.
///
/// `COPY --from=<stage>` (the multi-stage feature) is made safe by REUSE, not by a hand-rolled overlay
/// mount: the source stage is materialized to a single merged rootfs dir (`materialize_image`, which
/// already resolves the overlay chain + whiteouts correctly), and the copy runs through the SAME
/// `copy_into_rootfs` guards as a context COPY - it canonicalizes the source under the stage rootfs and
/// rejects any `..`/symlink escape, so `COPY --from=build /etc/../../host` fails exactly like a hostile
/// context COPY. The `--from` COPY is rewritten to a plain COPY whose "context" is that merged rootfs.
///
/// Non-final stages build under an internal tag prefixed with [`STAGE_TAG_PREFIX`]; that prefix is the
/// single source of truth for both creating those tags and suppressing their "built …" line
/// ([`announce_built`]). A leading `.` never appears in a user ref, so the two can't collide.
const STAGE_TAG_PREFIX: &str = ".stage-";

/// Print the "built '<tag>'" success line - UNLESS `tag` is an internal multi-stage stage tag (prefixed
/// [`STAGE_TAG_PREFIX`]), which the user shouldn't see. Single-sourced so the create/suppress contract
/// can't drift.
fn announce_built(tag: &str) {
    if kern_common::progress_mode() == kern_common::ProgressMode::Json {
        if !tag.starts_with(STAGE_TAG_PREFIX) {
            kern_common::progress_event(
                "build_done",
                &format!("\"image\":{},\"ok\":true", kern_common::json_str(tag)),
            );
        }
        return;
    }
    if !tag.starts_with(STAGE_TAG_PREFIX) {
        // NOT `println!`: this runs while the build ignores SIGPIPE (see `build_one`), and a
        // `println!` to a closed stdout panics. A reader that went away misses the line; the
        // build, its record and its image are not affected by that.
        use std::io::Write as _;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "built '{tag}'");
        // The `run:` hint is for an image someone built by hand; one built for a stack is run by it,
        // and `--progress quiet` asked for the result alone.
        if crate::global_env("KERN_BUILD_FOR_COMPOSE").is_none()
            && kern_common::progress_mode() != kern_common::ProgressMode::Quiet
        {
            let _ = writeln!(out, "  run: kern run {tag}");
        }
        let _ = out.flush();
    }
}

/// A stage's rewritten instruction list plus the two flags that pick its build context.
struct StagePrep {
    stage_instrs: Vec<crate::dockerfile::Instr>,
    /// This stage's `FROM` named an EARLIER STAGE and was rewritten to that stage's temp tag.
    ///
    /// The caller needs it because the consequence outlives this function: the built image's overlay
    /// chain then rests on a tag that gets deleted, so the FINAL image has to be materialised before
    /// the temp tags go. Returning the fact is cheaper and harder to get wrong than re-deriving it
    /// from the instruction slice at the call site.
    from_stage: bool,
}

/// Rewrite a stage's instruction slice, turning every `COPY --from=<stage|image>` into a plain COPY
/// whose source is the referenced stage's built rootfs - OR, for an external `--from=<image>`, the
/// image's pulled rootfs (`resolve_image`, the same path `FROM`/`--image` use). Files are grafted into
/// `subctx` through the SAME confine guards as a context COPY (`copy_from_stage_chain`), so an external
/// image's `srcs` can't `..`/symlink-escape its rootfs any more than a stage's can. Each distinct
/// source stage/image is resolved AT MOST ONCE (perf) so the caller sees a straight `?`.
fn prepare_stage(
    slice: &[crate::dockerfile::Instr],
    stage_tags: &[String],
    stage_names: &[Option<String>],
    si: usize,
    subctx: &std::path::Path,
) -> Result<StagePrep, Error> {
    use crate::dockerfile::{resolve_from, CopyFrom, Instr};
    let mut stage_instrs: Vec<Instr> = Vec::with_capacity(slice.len());
    let mut taken = 0usize;
    let mut from_stage = false;
    // Resolve each SOURCE STAGE's overlay chain at most once per stage. We copy files DIRECTLY from the
    // chain (no full-rootfs squash) - the squash only happens as a fallback for a directory source,
    // inside copy_from_stage_chain. Caching the chain dedups N `COPY --from=X`.
    let mut chains: std::collections::HashMap<usize, Vec<String>> =
        std::collections::HashMap::new();
    // Same idea for external `COPY --from=<image>`: pull+resolve each distinct image AT MOST ONCE.
    let mut image_chains: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut build = || -> Result<(), Error> {
        for ins in slice {
            match ins {
                Instr::Copy {
                    srcs,
                    dst,
                    from: Some(cf),
                    chmod,
                    chown,
                    unpack: _,
                    pick,
                } => {
                    // Resolve the source's overlay chain (top-first list of layer dirs), pulling an
                    // external image on demand. A build STAGE takes precedence over an image of the same
                    // spelling - already decided by the parser, which only emits `CopyFrom::Image` when
                    // the token names NO earlier stage. Both paths feed the SAME confined copy helper
                    // (`copy_from_stage_chain` → single-layer `starts_with` guard, or ≥2-layer
                    // `merged_view_extract` with `openat2(RESOLVE_IN_ROOT)`), so an external image's
                    // `srcs` are confined to its rootfs exactly like a stage's - no `..`/symlink escape.
                    let (chain, label): (Vec<String>, String) = match cf {
                        // Only this function makes one, and of an instruction it is not given again.
                        CopyFrom::Taken(_) => {
                            return Err(Error::Build("COPY --from: taken twice (internal)".into()))
                        }
                        CopyFrom::Stage(fref) => {
                            let src_idx = resolve_from(fref, stage_names, si).ok_or_else(|| {
                                Error::Build(format!(
                                    "COPY --from='{fref}' does not name an earlier stage"
                                ))
                            })?;
                            if let std::collections::hash_map::Entry::Vacant(slot) =
                                chains.entry(src_idx)
                            {
                                // Already a top-first list of layer dirs; nothing to split.
                                let (lower, _cfg) = resolve_image(&stage_tags[src_idx])?;
                                slot.insert(lower);
                            }
                            // The LABEL names the source the way the Dockerfile does, for the
                            // error a missing path gets (the stage's internal tag means nothing to
                            // the reader).
                            (chains[&src_idx].clone(), format!("stage '{fref}'"))
                        }
                        CopyFrom::Image(img) => {
                            if let std::collections::hash_map::Entry::Vacant(slot) =
                                image_chains.entry(img.clone())
                            {
                                // Pull (if not cached) + resolve the external image's overlay chain -
                                // the SAME path `FROM`/`--image` use (`resolve_image` → `pull_to_cache`),
                                // or the `--build-context` of that name (a directory is a chain of one,
                                // so the same confined copy reads it). Runs synchronously on the
                                // single-threaded build main, so the copy keeps the fork-safety invariant.
                                slot.insert(buildmounts::chain_of(img)?);
                            }
                            let label = match buildmounts::named_context(img) {
                                Some(_) => format!("build context '{img}'"),
                                None => format!("image '{img}'"),
                            };
                            (image_chains[img].clone(), label)
                        }
                    };
                    // A DIRECTORY OF ITS OWN FOR EACH COPY. They all went into one, and that over the
                    // build context: `COPY --from=a /out/app /a` and `COPY --from=b /out/app /b` both
                    // gave b's file, `COPY app /x` gave a stage's `app`, and a `dist` of a stage was
                    // empty because the context's `.dockerignore` names one.
                    let own = subctx.join(taken.to_string());
                    taken += 1;
                    std::fs::create_dir_all(&own)
                        .map_err(|e| Error::Build(format!("COPY --from: {e}")))?;
                    // Rewrite to a plain COPY from the sub-context (same dst-side guards downstream),
                    // each source under the NAME IT WAS COPIED AS. The source's own spelling was used
                    // before, and for `/` or `.` that is the sub-context's root: `COPY --from=ctx . /k`
                    // put the directory itself under /k, and `/` made the copy read `/` (see
                    // `rootfs::context_path`). Docker copies a root's CONTENTS.
                    let mut names: Vec<String> = Vec::with_capacity(srcs.len());
                    let mut owners = crate::dockerfile::Owners::new();
                    // `at` is where in `own` the source `s` is. `--chown` gives its own.
                    let owners_of = |at: &str, s: &str, owners: &mut _| match chown {
                        None => rootfs::owners_in_image(&chain, s, &own, at, owners),
                        Some(_) => Ok(()),
                    };
                    let mut found = Vec::with_capacity(srcs.len());
                    let mut nothing = None;
                    for s in srcs {
                        if !has_glob_meta(s) {
                            found.push(s.clone());
                            continue;
                        }
                        let look = subctx.join(format!("{taken}-names"));
                        let names = rootfs::names_in_image(&chain, s, pick.parents, &look)?;
                        if names.is_empty() {
                            nothing = Some(s);
                        }
                        found.extend(names);
                    }
                    if let Some(s) = nothing.filter(|_| found.is_empty()) {
                        return Err(Error::Build(format!(
                            "{}no file of {label} matches '{s}'",
                            rootfs::COPY_FROM_PREFIX
                        )));
                    }
                    for s in &found {
                        if is_root_source(s) {
                            let name = fresh_entry(&own, "kern-from-root");
                            copy_root_from_stage_chain(&chain, &own.join(&name))?;
                            owners_of(&name, s, &mut owners)?;
                            // Under `--parents` a root keeps nothing of its path.
                            names.push(if pick.parents {
                                format!("{name}/./")
                            } else {
                                name
                            });
                        } else if pick.parents {
                            let up = s
                                .trim_end_matches('/')
                                .rsplit_once('/')
                                .map_or("", |(d, _)| d);
                            let up = rootfs::sanitize_rootfs_rel(s, up)?;
                            taken_parents(&chain, &own, &up, &mut owners)?;
                            copy_from_stage_chain(&chain, s, &own.join(&up), &label)?;
                            let at = rootfs::collapse_dot_segments(s);
                            owners_of(at.trim_start_matches('/'), s, &mut owners)?;
                            names.push(s.trim_end_matches('/').to_string());
                        } else {
                            let mut name = std::path::Path::new(s.trim_end_matches('/'))
                                .file_name()
                                .map(|b| b.to_string_lossy().into_owned())
                                .unwrap_or_else(|| s.clone());
                            let mut to = own.clone();
                            // `/a/x /b/x` are two, though of one name.
                            if own.join(&name).symlink_metadata().is_ok() {
                                let apart = fresh_entry(&own, "kern-from-same");
                                to = own.join(&apart);
                                std::fs::create_dir(&to)
                                    .map_err(|e| Error::Build(format!("COPY --from: {e}")))?;
                                name = format!("{apart}/{name}");
                            }
                            copy_from_stage_chain(&chain, s, &to, &label)?;
                            owners_of(&name, s, &mut owners)?;
                            names.push(name);
                        }
                    }
                    stage_instrs.push(Instr::Copy {
                        srcs: names,
                        dst: dst.clone(),
                        from: Some(CopyFrom::Taken(crate::dockerfile::Taken {
                            dir: own,
                            owners,
                        })),
                        chmod: chmod.clone(),
                        chown: chown.clone(),
                        unpack: false,
                        pick: pick.clone(),
                    });
                }
                // A context COPY (from: None) - the stage references the real build context.
                Instr::Copy { .. } => {
                    stage_instrs.push(ins.clone());
                }
                // `FROM <earlier-stage>` - the OTHER half of multi-stage, and it was missing.
                //
                // `COPY --from=<stage>` already worked, by name and by index, so the stage table and
                // the per-stage temp tags were here; `FROM` never consulted them. A stage name fell
                // through as an image reference and kern tried to PULL it: `FROM base AS finale`
                // warned "no tag pinned" and died with `cannot access 'library/base' on
                // registry-1.docker.io`, naming a registry the author never mentioned.
                //
                // The rewrite is the one the COPY arm does: point at `stage_tags[src_idx]`, the local
                // tag that stage was built under. `resolve_from` validates against EARLIER stages
                // only, so a forward or self reference still falls through to the image path and
                // fails as an unknown image, which is what Docker does with the same input.
                //
                // THIS REWRITE ALONE SHIPS A BROKEN IMAGE, and `build_multi_stage` is where that is
                // closed. `COPY --from` takes FILES out of a stage, so the product owns them;
                // `FROM <stage>` makes the stage the product's BASE, so the final image's overlay
                // chain points at a temp tag that `cleanup_stage_tags` deletes. Measured: the build
                // printed `built` and the image would not run (`no layers in manifest`). The caller
                // therefore MATERIALISES the final image before that cleanup - see `from_stage`.
                Instr::From { image, as_name } => {
                    match crate::dockerfile::resolve_from(image, stage_names, si) {
                        Some(src_idx) => {
                            from_stage = true;
                            stage_instrs.push(Instr::From {
                                image: stage_tags[src_idx].clone(),
                                as_name: as_name.clone(),
                            });
                        }
                        None => stage_instrs.push(ins.clone()),
                    }
                }
                // `RUN --mount=...,from=<stage>` NAMES A STAGE the same way `COPY --from` does, and
                // is rewritten to that stage's local tag the same way; an image reference is left.
                Instr::RunMounts(mounts) => {
                    let mapped = mounts
                        .iter()
                        .map(|mnt| {
                            let mut mnt = mnt.clone();
                            if let Some(f) = &mnt.from {
                                if let Some(src_idx) =
                                    crate::dockerfile::resolve_from(f, stage_names, si)
                                {
                                    mnt.from = Some(stage_tags[src_idx].clone());
                                }
                            }
                            mnt
                        })
                        .collect();
                    stage_instrs.push(Instr::RunMounts(mapped));
                }
                other => stage_instrs.push(other.clone()),
            }
        }
        Ok(())
    };
    // The chain-copy owns no temp squash dir (the dir-source fallback inside copy_from_stage_chain
    // cleans up its own squash), so there's nothing to reap here.
    build()?;
    Ok(StagePrep {
        stage_instrs,
        from_stage,
    })
}

/// Copy `src_rel` OUT of a source stage's overlay `chain` (top-first list of layer dirs) into `dest`,
/// honouring overlay opaque/whiteout semantics so a file DELETED in a build step never resurfaces.
///
/// For a ≥2-layer chain this reads from the KERNEL-MERGED view ([`merged_view_extract`]) - the ONLY
/// correct reader: a top-first walk of the RAW layers leaks a file whose PARENT directory was made
/// OPAQUE in an upper layer (`rm -rf dir && mkdir dir`), because the walk finds the file in a lower
/// layer that the opaque was meant to hide. (Verified live: a secret `rm`'d in a build step reappeared
/// via `COPY --from`.) The merged view also confines an untrusted `src_rel` by CONSTRUCTION
/// (`openat2(RESOLVE_IN_ROOT)`), so a `..`-escape and an in-image absolute-symlink-escape are both
/// closed - see the primitive's doc. A single-layer chain has no cross-layer opaque possible, so it's
/// copied directly (host-side canonicalize + `starts_with` confine).
/// A `COPY --from` source that names the source's root: `/`, `.`, `./`, `//.`.
fn is_root_source(s: &str) -> bool {
    std::path::Path::new(s).components().all(|c| {
        matches!(
            c,
            std::path::Component::RootDir | std::path::Component::CurDir
        )
    })
}

/// A name under `dir` that nothing is using yet: `<stem>-<n>`.
fn fresh_entry(dir: &std::path::Path, stem: &str) -> String {
    (0u32..)
        .map(|n| format!("{stem}-{n}"))
        .find(|n| std::fs::symlink_metadata(dir.join(n)).is_err())
        .unwrap_or_else(|| stem.to_string())
}

/// The whole of a `COPY --from` source, its root's CONTENTS, into the new directory `target`. One
/// layer is copied directly (`cp -a <root>/. <target>`, no-follow, the root canonicalized); two or
/// more go through the kernel-merged view, which honours whiteouts across layers.
fn copy_root_from_stage_chain(chain: &[String], target: &std::path::Path) -> Result<(), Error> {
    std::fs::create_dir_all(target)
        .map_err(|e| Error::Build(format!("COPY --from: {}: {e}", target.display())))?;
    if chain.len() >= 2 {
        return merged_view_extract_for(chain, Extract::Whole, target, true);
    }
    let first = chain
        .first()
        .ok_or_else(|| Error::Build("COPY --from: the source has no layer".into()))?;
    let root = std::fs::canonicalize(first)
        .map_err(|e| Error::Build(format!("COPY --from source rootfs '{first}': {e}")))?;
    let copy = || rootfs::take_from_layer(&root.join("."), target);
    if !copy() && !matches!(kern_isolation::as_box_root(|| i32::from(!copy())), Ok(0)) {
        return Err(Error::Build("COPY --from could not copy '/'".into()));
    }
    Ok(())
}

/// A source that is a LINK gives what it leads to in the stage, under the link's name, as docker does.
fn copy_from_stage_chain(
    chain: &[String],
    src_rel: &str,
    dest: &std::path::Path,
    source: &str,
) -> Result<(), Error> {
    take_from_stage_chain(chain, src_rel, dest, source)?;
    let Some(name) = std::path::Path::new(src_rel).file_name() else {
        return Ok(());
    };
    let taken = dest.join(name);
    if !std::fs::symlink_metadata(&taken).is_ok_and(|m| m.is_symlink()) {
        return Ok(());
    }
    let base_first: Vec<String> = chain.iter().rev().cloned().collect();
    let real = imagecache::chain_resolve(&base_first, src_rel);
    let failed = |e: std::io::Error| Error::Build(format!("COPY --from '{src_rel}': {e}"));
    let apart = dest.join(fresh_entry(dest, ".kern-link"));
    std::fs::create_dir(&apart).map_err(failed)?;
    take_from_stage_chain(chain, &real, &apart, source)?;
    let got = std::path::Path::new(&real)
        .file_name()
        .ok_or_else(|| Error::Build(format!("COPY --from '{src_rel}': a link to '/'")))?;
    std::fs::remove_file(&taken).map_err(failed)?;
    std::fs::rename(apart.join(got), &taken).map_err(failed)?;
    std::fs::remove_dir(&apart).map_err(failed)
}

fn take_from_stage_chain(
    chain: &[String],
    src_rel: &str,
    dest: &std::path::Path,
    source: &str,
) -> Result<(), Error> {
    // A MISSING PATH IS NAMED, WITH WHERE IT WAS LOOKED FOR. MEASURED on 0.51.3: `COPY --from=base
    // /does-not-exist.txt /x` said only "COPY --from source does not exist in the stage's final
    // filesystem", naming neither the path nor the stage.
    let missing = || {
        Error::Build(format!(
            "{}'{src_rel}' does not exist in {source}",
            rootfs::COPY_FROM_PREFIX
        ))
    };
    let named = |e: Error| match e {
        Error::Build(m) if m == rootfs::COPY_FROM_MISSING => missing(),
        other => other,
    };
    if chain.len() >= 2 {
        // ≥2 stacked layers → cross-layer opaque is possible → read the kernel-merged view (which also
        // handles file AND directory sources uniformly, confining `src_rel` via `openat2(RESOLVE_IN_ROOT)`).
        return merged_view_extract_for(chain, Extract::Entry(src_rel), dest, true).map_err(named);
    }
    // Exactly one layer: it IS its own merged rootfs (no cross-layer opaque to honour). Copy directly
    // through the shared single-rootfs confine helper (canonicalize + `starts_with`, `cp -a` no-follow).
    let copy = || copy_from_stage_rootfs(std::path::Path::new(&chain[0]), src_rel, dest);
    let first = match copy() {
        Err(Error::Build(m)) if m != rootfs::COPY_FROM_MISSING => Error::Build(m),
        done => return done.map_err(named),
    };
    // A directory there is private to another user of the image: again as root of the subordinate ids, from nothing.
    if let Some(name) = std::path::Path::new(src_rel).file_name() {
        let part = dest.join(name);
        let _ = std::fs::remove_dir_all(&part).or_else(|_| std::fs::remove_file(&part));
    }
    match kern_isolation::as_box_root(|| match copy() {
        Ok(()) => 0,
        Err(Error::Build(m)) if m == rootfs::COPY_FROM_MISSING => 2,
        Err(_) => 1,
    }) {
        Ok(0) => Ok(()),
        Ok(2) => Err(missing()),
        _ => Err(first),
    }
}

/// Copy `src_rel` OUT of a single source rootfs `src_rootfs` into `dest`, confined to it (canonicalize +
/// `starts_with`, the same escape guard a context COPY uses) with a no-follow `cp -a`. Used for a
/// SINGLE-layer `COPY --from` chain (a ≥2-layer chain goes through [`merged_view_extract`] instead,
/// which honours cross-layer opaque).
fn copy_from_stage_rootfs(
    src_rootfs: &std::path::Path,
    src_rel: &str,
    dest: &std::path::Path,
) -> Result<(), Error> {
    let clean = src_rel.trim_start_matches('/');
    // Canonicalize the ROOT too, so the confinement check compares canonical-vs-canonical. Without
    // this, a `src_rootfs` reached through a symlinked component (e.g. a cache dir under a symlinked
    // $HOME) would make `canonicalize(src)` resolve past the raw prefix and FALSE-reject a legitimate
    // copy. Security is unchanged: a src that symlinks OUT of the image still resolves outside `root`
    // and is rejected.
    let root = std::fs::canonicalize(src_rootfs).map_err(|e| {
        Error::Build(format!(
            "COPY --from source rootfs '{}': {e}",
            src_rootfs.display()
        ))
    })?;
    // A PATH THAT IS NOT THERE is said as one, by kind and not by the text of the error; every other
    // failure keeps its own words.
    // A link of the image leads where the image would have it: `/opt/app -> /srv/app` is in there, not on this computer.
    let within = [root.to_string_lossy().into_owned()];
    let src = std::fs::canonicalize(root.join(imagecache::chain_resolve(&within, clean)));
    let src = src.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::Build(rootfs::COPY_FROM_MISSING.into())
        } else {
            Error::Build(format!("COPY --from source '{src_rel}': {e}"))
        }
    })?;
    if !src.starts_with(&root) {
        return Err(Error::Build(format!(
            "COPY --from source '{src_rel}' escapes the source stage"
        )));
    }
    let name = std::path::Path::new(clean)
        .file_name()
        .or(src.file_name())
        .ok_or(Error::Build("COPY --from source has no file name".into()))?;
    let target = dest.join(name);
    if !rootfs::take_from_layer(&src, &target) {
        return Err(Error::Build(format!(
            "COPY --from could not copy '{src_rel}'"
        )));
    }
    Ok(())
}

/// Make the directories `up` in `own`, each with the mode it has in the stage or image whose layers are `chain`, top first, and
/// its owner in `owners`.
fn taken_parents(
    chain: &[String],
    own: &std::path::Path,
    up: &str,
    owners: &mut crate::dockerfile::Owners,
) -> Result<(), Error> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let ids = kern_isolation::BoxIds::of_this_user();
    let base_first: Vec<String> = chain.iter().rev().cloned().collect();
    let mut at = std::path::PathBuf::new();
    for part in up.split('/').filter(|p| !p.is_empty() && *p != ".") {
        at.push(part);
        let here = own.join(&at);
        let failed = |e: std::io::Error| Error::Build(format!("COPY --from: {e}"));
        std::fs::create_dir_all(&here).map_err(failed)?;
        let real = imagecache::chain_resolve(&base_first, &at.to_string_lossy());
        let in_image = chain
            .iter()
            .find_map(|l| std::fs::symlink_metadata(std::path::Path::new(l).join(&real)).ok());
        let mode = in_image.as_ref().map_or(0o755, |m| m.permissions().mode());
        if let (Some(m), Some(ids)) = (in_image, &ids) {
            let who = ids.in_box(m.uid(), m.gid());
            if who != (0, 0) {
                owners.insert(at.clone(), who);
            }
        }
        // The builder still has to write in it.
        std::fs::set_permissions(
            &here,
            std::fs::Permissions::from_mode(mode & 0o7777 | 0o700),
        )
        .map_err(failed)?;
    }
    Ok(())
}

/// The local filename an `ADD <url>` downloads to: the URL's last path segment minus any
/// query/fragment. SANITIZED - a URL ending in `/..` or `/.`, an empty segment (bare host), or a
/// segment bearing a path separator / NUL would let `dir.join(name)` escape the scratch dir (and feed
/// `..` into the copy as a source), so those fall back to a fixed safe name. Pure, so it's unit-tested.
fn add_url_basename(url: &str) -> &str {
    let tail = url.rsplit('/').next().unwrap_or("");
    let name = tail.split(['?', '#']).next().unwrap_or("");
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        "download"
    } else {
        name
    }
}

/// Fetch `url` into `dir` for a Dockerfile `ADD <url> <dst>`, returning the basename written. HTTPS
/// only (`--proto '=https'`, incl. redirects) - an `http://` URL is refused rather than silently
/// downgrading build integrity - via `curl`, matching kern's dependency-free (curl/tar/cp) posture. When `checksum`
/// (`<algo>:<hex>`) is given it's verified and a mismatch fails the build.
fn fetch_add_url(
    url: &str,
    checksum: Option<&str>,
    dir: &std::path::Path,
) -> Result<String, Error> {
    if !url.starts_with("https://") {
        return Err(Error::Sandbox(format!(
            "ADD {url}: only https:// URLs are fetched (http is refused; download over TLS or vendor \
             the file and COPY it)"
        )));
    }
    // Fresh scratch dir to download into (owned by the caller's `work`); it holds only this file.
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).map_err(|e| Error::Sandbox(format!("ADD download dir: {e}")))?;
    let name = add_url_basename(url);
    let out = dir.join(name);
    // HTTPS only, on the initial request AND across redirects (`--proto-redir`), so a 302 can't
    // silently downgrade the fetch to cleartext http.
    let status = std::process::Command::new("curl")
        .args([
            "-fSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "20",
            "-o",
        ])
        .arg(&out)
        .arg(url)
        .status()
        .map_err(|e| Error::Sandbox(format!("ADD {url}: curl: {e}")))?;
    if !status.success() {
        return Err(Error::Sandbox(format!("ADD {url}: download failed")));
    }
    if let Some(cs) = checksum {
        verify_download_checksum(&out, cs)?;
    }
    Ok(name.to_string())
}

/// Write an inline `COPY <<heredoc` body to a scratch file `dir/f` (a fresh dir), so the same
/// confined `copy_into_rootfs` path that a real COPY uses places it at the destination. Returns the
/// scratch dir ready with the single file `f`.
fn write_inline_file(dir: &std::path::Path, content: &str) -> Result<(), Error> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).map_err(|e| Error::Sandbox(format!("inline COPY dir: {e}")))?;
    std::fs::write(dir.join("f"), content)
        .map_err(|e| Error::Sandbox(format!("inline COPY write: {e}")))?;
    Ok(())
}

/// Verify a downloaded file against a BuildKit `--checksum=<algo>:<hex>` using coreutils
/// `sha{256,384,512}sum`. A malformed spec, unsupported algorithm, or digest mismatch fails the build.
fn verify_download_checksum(path: &std::path::Path, checksum: &str) -> Result<(), Error> {
    let (algo, want) = checksum.split_once(':').ok_or_else(|| {
        Error::Sandbox(format!(
            "ADD --checksum must be '<algo>:<hex>' (e.g. sha256:…), got '{checksum}'"
        ))
    })?;
    let tool = match algo {
        "sha256" => "sha256sum",
        "sha384" => "sha384sum",
        "sha512" => "sha512sum",
        other => {
            return Err(Error::Sandbox(format!(
                "ADD --checksum: unsupported algorithm '{other}' (use sha256/sha384/sha512)"
            )))
        }
    };
    let out = std::process::Command::new(tool)
        .arg("--")
        .arg(path)
        .output()
        .map_err(|e| Error::Sandbox(format!("ADD --checksum: {tool}: {e}")))?;
    if !out.status.success() {
        return Err(Error::Sandbox(format!("ADD --checksum: {tool} failed")));
    }
    let got = String::from_utf8_lossy(&out.stdout);
    let got = got.split_whitespace().next().unwrap_or("");
    if !got.eq_ignore_ascii_case(want) {
        return Err(Error::Sandbox(format!(
            "ADD checksum mismatch: expected {algo}:{want}, got {algo}:{got}"
        )));
    }
    Ok(())
}

/// Everything [`probe_opaque_child`] touches, built BEFORE the fork.
///
/// After `fork()` in a process that has threads, only async-signal-safe calls are legal: an
/// allocation whose lock another thread held at the instant of the fork deadlocks the child, and the
/// parent then waits on a child that will never exit. The child below does only unshare / open /
/// write / mount / umount / stat / `_exit`, with no allocation of its own.
pub(crate) struct OpaquePlan {
    /// `lowerdir=<lower>,upperdir=<up>,workdir=<wk>`, escaped.
    rw_opts: kern_isolation::OverlayOpts,
    /// `lowerdir=<up>:<lower>`, escaped: the re-mount that the merged view would do.
    ro_opts: kern_isolation::OverlayOpts,
    /// The merge target.
    merged: std::ffi::CString,
    /// `<merged>/dir`, the directory the probe deletes and recreates.
    dir: std::path::PathBuf,
    /// `<merged>/dir/secret`, the file that must stay hidden.
    secret: std::path::PathBuf,
    /// `<merged>/witness`, a file of the lower's that must still be VISIBLE after the re-mount. The
    /// positive control: without it, an empty view answers "hidden" exactly like a real opaque.
    witness: std::path::PathBuf,
}

impl OpaquePlan {
    /// `None` if a path this process built holds an interior NUL, which cannot name a file.
    pub(crate) fn build(tmp: &std::path::Path) -> Option<Self> {
        let p = |s: &str| tmp.join(s).to_string_lossy().into_owned();
        let (lower, up, wk, merged) = (p("lower"), p("up"), p("wk"), p("mg"));
        // THROUGH THE SHARED JOINER, not a hand-rolled `format!`: this probe decides whether a build
        // may be layered, so a probe that fails on a character the real mount handles would send
        // every build on such a host down the flat path for no reason.
        let rw = format!(
            "lowerdir={},upperdir={},workdir={}",
            kern_isolation::overlay_lowerdir(std::slice::from_ref(&lower)),
            kern_isolation::overlay_escape(&up),
            kern_isolation::overlay_escape(&wk)
        );
        let ro = format!(
            "lowerdir={}",
            kern_isolation::overlay_lowerdir(&[&up, &lower])
        );
        let dir = std::path::Path::new(&merged).join("dir");
        Some(OpaquePlan {
            // In the form every kern overlay mount takes (`kern_isolation::mount_overlay_c`): this
            // probe decides whether a build may be layered, so it must measure the mount builds make.
            rw_opts: kern_isolation::OverlayOpts::new(&rw, Some(std::path::Path::new(&up))).ok()?,
            ro_opts: kern_isolation::OverlayOpts::new(&ro, None).ok()?,
            witness: std::path::Path::new(&merged).join("witness"),
            merged: std::ffi::CString::new(merged).ok()?,
            secret: dir.join("secret"),
            dir,
        })
    }
}

/// Child of [`probe_opaque_honored`]: mount a RW overlay (lower has `dir/secret`), `rm -rf dir &&
/// mkdir dir` in the merged view, then re-open the merged view read-only and check `dir/secret` is
/// GONE (the opaque was honoured). `_exit(0)` iff hidden, `_exit(14)` iff it came back, any other
/// code means the probe learned nothing - and the caller must not report those as a kernel defect.
///
/// Exit codes: 11 unshare, 12 id maps, 13 the first mount, 14 the secret came back, 15 the delete,
/// 16 the mkdir, 17 the umount, 18 the read-only re-mount, 20 the lookup could not answer.
///
/// # No shell, and that is the fix for a DATA LOSS
///
/// The steps below were a `libc::system()` script with the probe directory interpolated WITHOUT
/// QUOTES, and that directory is under `$XDG_CACHE_HOME`. A cache path with a space in it cut the
/// script at the space: MEASURED with `XDG_CACHE_HOME="…/canary space"`, `kern build` ran
/// `rm -rf …/canary` - a directory the build never created - deleted everything in it, recreated it
/// empty with the script's `mkdir`, and reported `built` with exit 0. A `:` in the same path broke the
/// mounts instead, so the probe failed, the build fell back to flat and blamed the kernel.
///
/// So nothing here is text for a shell any more: each step is the syscall or `std::fs` call the
/// command was a wrapper for, and the mount options come from [`OpaquePlan`], built before the fork.
unsafe fn probe_opaque_child(plan: &OpaquePlan, euid: libc::uid_t, egid: libc::gid_t) -> ! {
    if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
        libc::_exit(11);
    }
    if !write_proc_self(b"/proc/self/setgroups\0", b"deny")
        || !write_proc_self_map(b"/proc/self/uid_map\0", euid)
        || !write_proc_self_map(b"/proc/self/gid_map\0", egid)
    {
        libc::_exit(12);
    }
    libc::mount(
        c"none".as_ptr(),
        c"/".as_ptr(),
        std::ptr::null(),
        libc::MS_REC | libc::MS_PRIVATE,
        std::ptr::null(),
    );
    if !kern_isolation::mount_overlay_c(plan.merged.as_ptr(), 0, &plan.rw_opts).ok() {
        libc::_exit(13);
    }
    // Reproduce EXACTLY what a build does - and the leak that only shows on RE-MOUNT. A build RUN does
    // `rm -rf dir && mkdir dir` in the live overlay (which every kernel honours in the LIVE view), then
    // `commit_layer` saves the UPPER as a standalone layer, and later the merged-view RE-MOUNTS
    // upper-as-lower. The leak is that some kernels (tegra 5.15) honour the opaque live but DON'T
    // persist it into the upper (no opaque xattr / whiteout written) - so on re-mount the lower's file
    // resurfaces. So: do the rm in the live mount, then RE-MOUNT `up:lower` read-only (as the merged
    // view would) and check the secret is STILL hidden. Only if it stays hidden across the re-mount is
    // the opaque truly persisted → layered is safe.
    //
    // A delete the filesystem refuses (WSL's 9p/overlay answers `I/O error`) exits 15, which the
    // caller reports as a probe that could not run rather than as a kernel missing the marker.
    if std::fs::remove_dir_all(&plan.dir).is_err() {
        libc::_exit(15);
    }
    if std::fs::create_dir(&plan.dir).is_err() {
        libc::_exit(16);
    }
    if libc::umount2(plan.merged.as_ptr(), 0) != 0 {
        libc::_exit(17);
    }
    if !kern_isolation::mount_overlay_c(plan.merged.as_ptr(), libc::MS_RDONLY, &plan.ro_opts).ok() {
        libc::_exit(18);
    }
    // THE POSITIVE CONTROL FIRST. An absence only means "hidden" if the view can show anything at
    // all: a re-mount that came up empty would answer `NotFound` for the secret exactly like a real
    // opaque marker, and the build would take the layered path on a kernel that does not persist one.
    // The witness is the lower's own file, outside the opaque directory, so it must be there.
    if std::fs::symlink_metadata(&plan.witness).is_err() {
        libc::_exit(26);
    }
    // FAIL-CLOSED ON THE LOOKUP TOO. The script's `test ! -e` answered "hidden" for ANY failure to
    // stat, so an I/O error on the re-mounted view read as a kernel that honours opaques and chose the
    // layered path. Only `NotFound` means hidden now; a lookup that cannot answer is not a yes.
    match std::fs::symlink_metadata(&plan.secret) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => libc::_exit(0),
        Ok(_) => libc::_exit(14),
        Err(_) => libc::_exit(20),
    }
}

/// `key=value` as one `--mount` field, quoted so that nothing in `value` can end it: the whole field
/// in double quotes and a quote inside doubled, which is how `csv_fields` reads a quoted field.
/// `Err(why)` when `path` is a socket other than the caller's own agent (`$SSH_AUTH_SOCK`), compared
/// after resolving links so another name for the agent is still the agent.
fn refuse_foreign_socket(path: &str) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;
    let is_socket = std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket());
    if !is_socket {
        return Ok(());
    }
    let real = std::fs::canonicalize(path).ok();
    let agent = crate::global_env_str("SSH_AUTH_SOCK")
        .ok()
        .and_then(|a| std::fs::canonicalize(a).ok());
    if real.is_some() && real == agent {
        return Ok(());
    }
    Err(format!(
        "{path} is a socket that is not your SSH agent ($SSH_AUTH_SOCK); a compose file cannot \
         connect a build to a host socket. Use `default` for your agent, a key file, or pass \
         `kern build --ssh` yourself"
    ))
}

pub(crate) fn quoted_mount_field(key: &str, value: &str) -> String {
    format!("\"{key}={}\"", value.replace('"', "\"\""))
}

/// Run one `RUN` step inside a `kern box` with host networking, so writes persist to the build layer
/// and the command can fetch packages. **Layered:** overlay `base_lower` with the persistent upper
/// under `work` (no base copy). **Flat:** bind-mount the copied `write_dir`. Reuses the full box
/// isolation rather than a second sandbox path; a non-zero exit fails the build.
#[allow(clippy::too_many_arguments)]
fn run_build_step(
    self_exe: &std::path::Path,
    layered: bool,
    base_lower: &[String],
    work: &std::path::Path,
    write_dir: &std::path::Path,
    config: &kern_oci::ImageConfig,
    argv: &[String],
    step: usize,
    mounts: &buildmounts::StepMounts,
) -> Result<(), Error> {
    // A RUN of another platform: the kernel must be able to run its binaries (see `check_emulation`).
    if let Some(p) = image_platform() {
        check_emulation(&p)?;
    }
    let mut cmd = std::process::Command::new(self_exe);
    // Skips the transient systemd-scope re-exec (build boxes are hot). `2` from the second RUN on: the
    // note about missing limits is said once per build. Relaxed: a flag that orders nothing else.
    static FIRST_RUN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
    let first = FIRST_RUN.swap(false, std::sync::atomic::Ordering::Relaxed);
    cmd.env("KERN_BUILD_STEP", if first { "1" } else { "2" });
    cmd.arg("box")
        .arg(format!("_build-{}-{step}", std::process::id()));
    if layered {
        // One flag per layer, TOP first. A `:`-joined value was cut apart again in the child at every
        // `:`, including one inside a host path.
        for layer in base_lower {
            cmd.arg("--overlay-lower").arg(layer);
        }
        cmd.arg("--overlay-upper").arg(work);
    } else {
        cmd.arg("--rootfs").arg(write_dir).arg("--bind-rootfs");
    }
    cmd.arg("--net").arg("--uid-range").arg("--quiet");
    // A BUILD STEP IS NOT A SERVICE, AND THE SERVICE DEFAULT BREAKS IT.
    //
    // `kern box` defaults to 512 MiB, which is a sensible ceiling for a long-running workload and is
    // far below what an ordinary build needs. MEASURED on the first three real projects cloned from
    // GitHub for this check: `npm install` (alitarhinisv/Notes-FE) and `bun install`
    // (aloshai/aequi-monorepo) were both killed by the box's own OOM at 512 MiB, exit 137. Docker's
    // builder has no memory limit at all, and NO compose key can express one - `deploy` and
    // `mem_limit` describe the service, not the build - so a user hitting this has nothing to write
    // in the file. It is a blocker, not a trade.
    //
    // BOUNDED BY THE MACHINE RATHER THAN UNCAPPED. The cap becomes the host's own RAM, which is what
    // bounds a `docker build` in practice, and keeps the failure ATTRIBUTABLE: a build that really
    // does exhaust memory is killed against its own cgroup, with kern's message naming the cap,
    // instead of the host OOM killer choosing a victim somewhere else on the machine.
    //
    // A `/proc/meminfo` that cannot be read leaves the box default in place, which is the behaviour
    // this replaces: a build that then fails fails the way it did before, never in a new way.
    if let Some(total) = host_meminfo_bytes("MemTotal:") {
        cmd.arg("--memory").arg(total.to_string());
    }
    // SWAP TOO, FOR THE SAME REASON AND THE SAME BOUND. A box gets `memory.swap.max = 0` by default,
    // which is right for a service: swapping one is a service that has already failed its latency
    // budget. A BUILD is the opposite case - it is a one-shot burst that Docker lets swap, and the
    // heaviest ones (a `pip install` that pulls the CUDA wheels, a `cargo build` of a large tree)
    // genuinely need the headroom. MEASURED on `abisheik687/kavach-ai`: `pip install` of the torch
    // and NVIDIA stack was OOM-killed at the host's full 33 GiB of RAM with 21 GiB of swap sitting
    // unused beside it.
    //
    // Bounded by what the machine actually has, so this grants no more than the host does, and the
    // box's own cgroup still makes the kill attributable when even that is not enough.
    if let Some(swap) = host_meminfo_bytes("SwapTotal:") {
        cmd.arg("--memory-swap-max").arg(swap.to_string());
    }
    // The base image's Env as `K=V` only (see `image_envs`): a bare name would make the step read
    // it from THIS process's environment, which is the operator's.
    for (k, v) in image_envs(&config.env) {
        cmd.arg("--env").arg(format!("{k}={v}"));
    }
    if let Some(w) = &config.workdir {
        cmd.arg("--workdir").arg(w);
    }
    // ⛔ `USER` APPLIES TO `RUN`, as it does under docker. Every RUN ran as root regardless, so
    // speaches' `USER ubuntu` + `RUN uv sync` + `RUN mkdir -p $HOME/.cache/huggingface/hub` produced a
    // root-owned venv and cache that the service, running as `ubuntu`, could not write. MEASURED in
    // the field on a WSL2 guest. `kern box --user` resolves a name in the image's own `/etc/passwd`.
    if let Some(u) = config.user.as_deref().filter(|u| !u.is_empty()) {
        cmd.arg("--user").arg(u);
    }
    // `RUN --mount=...`: binds (context files, secrets, caches), tmpfs, and agent sockets, where the
    // command expects them. See `buildmounts`.
    // EVERY PATH FIELD IS QUOTED, in the grammar `--mount` reads (`csv_fields`): a comma in a path
    // otherwise opened a new field, and the last `src=` wins. FOUND BY AUDIT, reproduced rootless: a
    // context link `m -> p,src=<host dir>` passed the "inside the context" check as the real
    // directory `p,src=` and mounted the host directory named after it.
    for (src, dst, ro) in &mounts.binds {
        cmd.arg("--mount").arg(format!(
            "type=bind,{},{}{}",
            quoted_mount_field("src", src),
            quoted_mount_field("dst", dst),
            if *ro { ",readonly" } else { "" }
        ));
    }
    for dst in &mounts.tmpfs {
        cmd.arg("--mount")
            .arg(format!("type=tmpfs,{}", quoted_mount_field("dst", dst)));
    }
    for (src, dst) in &mounts.sockets {
        cmd.arg("--build-ssh-agent").arg(format!("{src}:{dst}"));
    }
    // A SECRET VALUE NEVER REACHES A COMMAND LINE: it is put in the child's environment and named
    // with `--env NAME`, which the box reads from there, so `ps` and `/proc/<pid>/cmdline` on the
    // host never show it.
    for (k, v) in &mounts.env {
        cmd.env(k, v);
        cmd.arg("--env").arg(k);
    }
    cmd.arg("--");
    for a in argv {
        cmd.arg(a);
    }
    // While the build is recorded, the RUN's stdout goes through the capture so `kern build logs`
    // holds it too (see `builds::Capture`); it still reaches the terminal through the tee.
    if let Some(out) = crate::builds::run_stdout() {
        cmd.stdout(out);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Sandbox(format!("RUN: cannot start kern box: {e}")))?;
    let box_name = format!("_build-{}-{step}", std::process::id());
    let status = wait_with_heartbeat(&mut child, &display_run(argv), Some(&box_name))
        .map_err(|e| Error::Sandbox(format!("RUN: cannot wait for kern box: {e}")))?;
    if !status.success() {
        // For a batched RUN this prints the combined `&&` chain; the box inherited stdio, so the
        // failing sub-step's own stderr already appeared above - enough to see which step failed.
        return Err(Error::Sandbox(format!(
            "RUN failed (exit {}): {}",
            status.code().unwrap_or(-1),
            display_run(argv)
        )));
    }
    Ok(())
}

/// Wait for a build step, saying every so often that it is still running and for how long.
///
/// MEASURED in the field on 2026-11-18: an `npm ci` printed nothing for over a minute while it
/// worked, and a stalled one looked exactly the same, so the reader could not tell slow from stuck
/// and killed it. A line every 30 s (every 60 s after ten minutes) names the step and its elapsed
/// time. It is NOT a thread: the build is single-threaded on purpose (the id-mapped work after a step
/// forks, and kern refuses to fork a multi-threaded process), so the wait polls instead, five times a
/// second, which is nothing next to a step that runs for seconds. `KERN_QUIET` silences it.
pub(crate) fn wait_with_heartbeat(
    child: &mut std::process::Child,
    what: &str,
    box_name: Option<&str>,
) -> std::io::Result<std::process::ExitStatus> {
    let quiet = kern_common::env_flag("KERN_QUIET");
    let start = std::time::Instant::now();
    let mut next = std::time::Duration::from_secs(30);
    let label: String = what.chars().take(70).collect();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let elapsed = start.elapsed();
        if !quiet && elapsed >= next {
            let secs = elapsed.as_secs();
            // THE STEP'S OWN COUNTERS, so "slow" and "stuck against a limit" stop looking alike: a step
            // at its `pids.max`, or with its memory at the cap, says so here.
            let usage = box_name.map(step_usage).unwrap_or_default();
            if kern_common::progress_mode() == kern_common::ProgressMode::Json {
                kern_common::progress_event(
                    "heartbeat",
                    &format!(
                        "\"elapsed_ms\":{},\"what\":{},\"usage\":{}",
                        elapsed.as_millis(),
                        kern_common::json_str(&label),
                        kern_common::json_str(usage.trim_start_matches(", "))
                    ),
                );
            } else {
                eprintln!(
                    "  ⋯ still running ({}m{:02}s{usage}): {label}",
                    secs / 60,
                    secs % 60
                );
            }
            next += if secs >= 600 {
                std::time::Duration::from_secs(60)
            } else {
                std::time::Duration::from_secs(30)
            };
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// `, pids N/M, memory X/Y` for the running box `name`, from its own cgroup; empty when it cannot be
/// read (no cgroup, or the box is not registered yet).
fn step_usage(name: &str) -> String {
    let Some(cg) = registry::find(name).and_then(|i| registry::box_cgroup(i.cgroup_pid())) else {
        return String::new();
    };
    let read = |f: &str| {
        std::fs::read_to_string(cg.join(f))
            .map(|v| v.trim().to_string())
            .unwrap_or_default()
    };
    let bytes = |v: String| match v.parse::<u64>() {
        Ok(n) => human_bytes(n),
        Err(_) => v,
    };
    let (pc, pm) = (read("pids.current"), read("pids.max"));
    let (mc, mm) = (read("memory.current"), read("memory.max"));
    let mut out = String::new();
    if !pc.is_empty() {
        out.push_str(&format!(", pids {pc}/{pm}"));
    }
    if !mc.is_empty() {
        out.push_str(&format!(", memory {}/{}", bytes(mc), bytes(mm)));
    }
    out
}

/// Set (replace or append) `K=V` in an image-config env list.
fn set_config_env(env: &mut Vec<String>, k: &str, v: &str) {
    let prefix = format!("{k}=");
    let entry = format!("{k}={v}");
    match env.iter_mut().find(|e| e.starts_with(&prefix)) {
        Some(e) => *e = entry,
        None => env.push(entry),
    }
}

/// Apply a CMD or ENTRYPOINT instruction to the image config - the ONE place the Docker rule
/// "ENTRYPOINT resets an inherited base CMD unless this Dockerfile set its own CMD" lives, so the
/// flat and layer-cached build loops can't drift. Config-only: neither touches the filesystem.
/// `cmd_seen` records whether THIS Dockerfile has set a CMD.
fn apply_cmd_entrypoint(
    config: &mut kern_oci::ImageConfig,
    ins: &crate::dockerfile::Instr,
    cmd_seen: &mut bool,
) {
    use crate::dockerfile::Instr;
    match ins {
        Instr::Cmd(a) => {
            config.cmd = a.clone();
            *cmd_seen = true;
        }
        Instr::Entrypoint(a) => {
            config.entrypoint = a.clone();
            if !*cmd_seen {
                config.cmd.clear();
            }
        }
        _ => {}
    }
}

/// Apply a DECLARATION-only instruction (`HEALTHCHECK`, `STOPSIGNAL`) to the image config.
///
/// ONE PLACE, FOR THE SAME REASON AS `apply_cmd_entrypoint`: the flat and the layer-cached build
/// loops both reach it, and a rule written twice is a rule that drifts. Neither instruction touches
/// the filesystem, so neither advances the layer key.
///
/// `HEALTHCHECK NONE` CLEARS an inherited check rather than storing the word: that is Docker's
/// meaning, and storing `["NONE"]` would leave the runtime to interpret a sentinel it has no reason
/// to know about. The runtime asks one question, "is there a check", and this answers it.
fn apply_declaration(config: &mut kern_oci::ImageConfig, ins: &crate::dockerfile::Instr) {
    use crate::dockerfile::Instr;
    match ins {
        Instr::StopSignal(sig) => config.stop_signal = Some(sig.clone()),
        Instr::Healthcheck {
            test,
            interval_ns,
            timeout_ns,
            start_period_ns,
            start_interval_ns,
            retries,
        } => {
            if test.first().is_some_and(|t| t == "NONE") {
                config.healthcheck = None;
            } else {
                config.healthcheck = Some(kern_oci::ImageHealthcheck {
                    test: test.clone(),
                    interval_ns: *interval_ns,
                    timeout_ns: *timeout_ns,
                    start_period_ns: *start_period_ns,
                    start_interval_ns: *start_interval_ns,
                    retries: *retries,
                });
            }
        }
        // EXPOSE IS NOT INFORMATIONAL TO KERN, and treating it as such cost a decision rather than a
        // label. `kern compose` reads an image's exposed set to find two services claiming one
        // internal port, and that finding decides whether the stack gets one shared namespace or a
        // bridge (see `kern_oci::ImageConfig::exposed_ports`). A BUILT image declared nothing, so
        // every `build:` service was wired on a blind answer - 21 of the 57 services in Sentry's
        // official file. Found by this repo's own `inspect <image>` test, which read the config back
        // and saw `ExposedPorts` empty after an `EXPOSE 8080`.
        //
        // DOCKER'S GRAMMAR: `<port>` or `<port>/<proto>`, one `Instr` per token, so `EXPOSE 80 443`
        // arrives here twice. A port that does not parse is DROPPED rather than guessed at: the
        // parser accepts the line as text and this is the one place that knows what a port is.
        // `VOLUME`: declared, as docker declares it. A path a box cannot get a volume at (relative,
        // `..`, a `:`) is dropped here, the one place that decides what the image declares.
        Instr::Volume(p) => {
            let p = p.trim_end_matches('/');
            if kern_oci::volume_path_is_valid(p)
                && !config.volumes.iter().any(|v| v == p)
                && config.volumes.len() < kern_oci::MAX_IMAGE_VOLUMES
            {
                config.volumes.push(p.to_string());
            }
        }
        Instr::Expose(spec) => {
            let (num, proto) = match spec.split_once('/') {
                Some((n, p)) => (n, p),
                None => (spec.as_str(), "tcp"),
            };
            if let Ok(port) = num.trim().parse::<u16>() {
                let udp = proto.trim().eq_ignore_ascii_case("udp");
                // Deduped: a Dockerfile repeating a port, or a base that already declared it, must
                // not make the set say it twice.
                if !config
                    .exposed_ports
                    .iter()
                    .any(|(p, u)| *p == port && *u == udp)
                {
                    config.exposed_ports.push((port, udp));
                }
            }
        }
        // `LABEL k=v`: LAST WRITER WINS on a repeated key, which is Docker's rule and the one a
        // `FROM` chain needs - a derived image overriding its base's `version` label must not leave
        // both in the config for a filter to match either.
        Instr::Label(k, v) => {
            let prefix = format!("{k}=");
            config.labels.retain(|l| !l.starts_with(&prefix));
            config.labels.push(format!("{k}={v}"));
        }
        _ => {}
    }
}

/// Resolve a `WORKDIR` operand: absolute stays as-is, relative joins onto the previous workdir
/// (default `/`), matching Docker.
fn resolve_workdir(prev: Option<&str>, d: &str) -> String {
    if d.starts_with('/') {
        d.to_string()
    } else {
        format!("{}/{}", prev.unwrap_or("/").trim_end_matches('/'), d)
    }
}

/// The shell script of a shell-form RUN (`["/bin/sh","-c",<script>]`), or `None` for an exec-form
/// RUN - only shell-form RUNs are safe to batch into one box.
fn run_shell_script(argv: &[String]) -> Option<&str> {
    match argv {
        [sh, dashc, s] if sh == "/bin/sh" && dashc == "-c" => Some(s),
        _ => None,
    }
}

/// Single-quote a string for POSIX sh (`'` → `'\''`), so an arbitrary RUN script can be embedded in
/// the batched command without the outer shell reinterpreting it.
pub(crate) fn shell_quote_single(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Combine consecutive shell-form RUN scripts into one box command: each original script runs in its
/// own `/bin/sh -c '<script>'` subshell (exact per-RUN semantics + cwd reset), chained with `&&` so
/// the batch fails at the first failing step. A single script needs no re-wrap.
fn combine_run_scripts(scripts: &[&str]) -> Vec<String> {
    debug_assert!(!scripts.is_empty(), "combine_run_scripts needs ≥1 script");
    if scripts.len() == 1 {
        return vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            scripts[0].to_string(),
        ];
    }
    let combined = scripts
        .iter()
        .map(|s| format!("/bin/sh -c {}", shell_quote_single(s)))
        .collect::<Vec<_>>()
        .join(" && ");
    vec!["/bin/sh".to_string(), "-c".to_string(), combined]
}

/// Human-readable form of a RUN/CMD argv for progress lines: unwrap the `sh -c "…"` shell form.
fn display_run(argv: &[String]) -> String {
    // Unwrap OUR shell-form wrapper (`/bin/sh -c <s>`); an exec-form the user wrote prints in full.
    match run_shell_script(argv) {
        Some(s) => s.to_string(),
        None => argv.join(" "),
    }
}

/// Filesystem magic (`statfs.f_type`) of `p`'s deepest EXISTING ancestor - the path itself usually
/// doesn't exist yet (the scratch is created later). `None` only if nothing up to `/` can be stat'd.
fn fs_magic_of(p: &std::path::Path) -> Option<i64> {
    kern_common::fs_magic(p)
}

/// `kern stop <name>... | --all` - stop running box(es): SIGKILL each target supervisor's process
/// group (tearing down the box's PID namespace), drop its registry entry, and remove its writable
/// scratch. Stops every name in `names` (a name may match more than one box if names ever collide),
/// or - with `all` - every running box. A requested name that isn't running is reported on stderr
/// (never silently ignored); the command succeeds as long as at least one box was stopped.
/// The running boxes matching a list of user refs - each a box NAME or (fallback) its `kern ps`
/// supervisor PID. NAME WINS GLOBALLY: `!live_names.contains(n)` gates the pid branch, so an all-digit
/// box name is never shadowed by a coincidental pid, and `stop 79` can't hit both a box named "79" and
/// a different pid-79 box. Shared by `stop` and `pause`/`unpause` (the multi-target live commands).
fn boxes_matching_refs(
    running: Vec<registry::Instance>,
    refs: &[String],
) -> Vec<registry::Instance> {
    let live_names = live_name_set(&running);
    running
        .into_iter()
        .filter(|b| refs.iter().any(|n| ref_matches(b, n, &live_names)))
        .collect()
}

/// The set of live box names, for the NAME-wins gate. A `HashSet` (not a `Vec`) so `ref_matches`'
/// membership test is O(1): it's called for every (box × ref) pair, so a `Vec::contains` scan would
/// make selection O(N²) in the box count when stopping/pausing many refs.
fn live_name_set(running: &[registry::Instance]) -> std::collections::HashSet<String> {
    running.iter().map(|b| b.name.clone()).collect()
}

/// Does ref `n` select box `b`? A ref matches by NAME (always), else - only when no live box bears
/// that exact name (NAME wins globally) - by its PID or by its POD name. Matching a pod name selects
/// every member of that pod, so `kern stop <pod>` / `kern pause <pod>` act on the whole group.
fn ref_matches(
    b: &registry::Instance,
    n: &str,
    live_names: &std::collections::HashSet<String>,
) -> bool {
    n == b.name
        // `HashSet<String>::contains(&str)` via Borrow - O(1), no per-call allocation.
        || (!live_names.contains(n)
            // The pod branch guards against an EMPTY ref: a standalone box has `pod == ""`, so an
            // empty `n` would otherwise sweep every standalone box. A pid parses only when non-empty.
            && (n.parse::<i32>().ok() == Some(b.pid) || (!n.is_empty() && n == b.pod)))
}

/// The systemd unit file name for a persistent box - the naming convention lives here only.
fn unit_file_name(name: &str) -> String {
    format!("kern-{name}.service")
}

/// The `X-` key kern stamps into every unit IT writes for a persistent box. systemd ignores unknown
/// `X-` keys and preserves them, which makes this a free, machine-readable claim of ownership.
const MANAGED_MARKER: &str = "X-KernManagedBox";

/// Is this unit file one kern wrote for a persistent box, and therefore one kern may DELETE?
///
/// The name is not evidence. `stop --all` used to treat every `kern-*.service` in the user's unit
/// directory as its own and remove it, so a unit the user wrote by hand - including the one
/// `kern compose … systemd` tells them to write, which is named exactly that way - was deleted by an
/// unrelated `kern stop --all`. Deleting a file kern never created, outside kern's own state
/// directories, is not a cleanup; it is data loss.
///
/// Ownership is therefore asserted POSITIVELY, by two marks, and anything else is left alone:
///
/// * [`MANAGED_MARKER`], stamped by every unit kern writes from now on;
/// * `Description=kern box <name>`, which every unit kern wrote BEFORE the marker existed carries,
///   so an already-installed persistent box keeps being cleaned up across the upgrade.
///
/// Fail-safe by construction: a file that cannot be read, or is too large to be one of ours, is NOT
/// ours. The read is bounded because this runs over every candidate in a directory kern does not own.
/// A `--restart` box that only its unit knows (made without `--keep`), as `kern ps -a` lists a kept
/// one: its name, the unit file's age as its creation, and the argv after `run` as its command.
pub(crate) fn unit_only_box(name: &str) -> Option<crate::keepbox::KeptBox> {
    let path = managed_unit_path(name)?;
    if !is_kern_managed_unit(&path) || crate::keepbox::dir_of(name).is_some_and(|d| d.is_dir()) {
        return None;
    }
    let text = std::fs::read_to_string(&path).ok()?;
    let exec = text.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    let argv: Vec<String> = exec_tokens(exec)
        .iter()
        .map(|t| systemd_unquote(t))
        .collect();
    // THE CLI'S OWN PARSER splits the image from the workload, as it did when the unit ran: a
    // count of flags here would be a second parser of `kern run`. MEASURED before: the COMMAND
    // column read `--name g13r1 alpine:3.21 sh -c ...` and the image was empty. An argv the parser
    // refuses (a unit from another kern) shows whole, with no image.
    let (image, command) = match argv.get(1..).map(crate::cli::parse) {
        Some(Ok((_, crate::cli::Command::BoxRun { image, command, .. }))) => {
            (image.unwrap_or_default(), command.join(" "))
        }
        _ => (
            String::new(),
            argv.iter()
                .skip_while(|a| a.as_str() != "run" && a.as_str() != "box")
                .skip(1)
                .cloned()
                .collect::<Vec<_>>()
                .join(" "),
        ),
    };
    let created = std::fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    // The run that ended last, from its exit record (one per name): Docker's `Restarting (1)`.
    let last = registry::list_exited().into_iter().find(|e| e.name == name);
    Some(crate::keepbox::KeptBox {
        name: name.to_string(),
        meta: crate::keepbox::Meta {
            created,
            last_exit: last.as_ref().map(|e| e.code),
            image,
            cwd: String::new(),
            image_id: String::new(),
        },
        command,
        labels: Vec::new(),
        exited_ago: last.map(|e| e.exited_ago),
        unit: None,
    })
}

/// The names of the boxes kern's `--restart` units run, read from the unit files kern wrote.
pub(crate) fn managed_unit_names() -> Vec<String> {
    let Ok(dir) = user_systemd_dir() else {
        return Vec::new();
    };
    std::fs::read_dir(&dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let f = e.file_name().into_string().ok()?;
                    let name = f
                        .strip_prefix("kern-")?
                        .strip_suffix(".service")?
                        .to_string();
                    is_kern_managed_unit(&e.path()).then_some(name)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn is_kern_managed_unit(path: &std::path::Path) -> bool {
    use std::io::Read;
    // A kern unit is a few hundred bytes. 64 KiB is far above any of ours and far below a file worth
    // paging in; a truncated read can only ever make the answer "not ours", which is the safe one.
    const MAX: usize = 64 * 1024;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = Vec::new();
    if f.by_ref().take(MAX as u64).read_to_end(&mut buf).is_err() {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&buf) else {
        return false;
    };
    text.lines().any(|l| {
        let l = l.trim();
        l.starts_with(MANAGED_MARKER) || l.starts_with("Description=kern box ")
    })
}

/// Path of the systemd user unit for a persistent box named `name` (if the user's systemd dir is
/// resolvable). Existence of this file is what marks a box as systemd-managed. Returns `None` for a
/// name that isn't a valid box name - `kern stop <name>` takes raw, unvalidated names, and a `../`
/// one must never let `stop_managed_unit_with_exit`'s `remove_file` escape the systemd user dir.
fn managed_unit_path(name: &str) -> Option<PathBuf> {
    BoxName::parse(name).ok()?;
    user_systemd_dir()
        .ok()
        .map(|d| d.join(unit_file_name(name)))
}

/// Whether `name` runs as a systemd unit kern wrote (`--restart`): stopped through systemd only.
///
/// NOT FROM INSIDE THAT UNIT: a `kern stop` run by the unit itself (an `ExecStartPre`, a script its
/// `ExecStart` calls) stops the box directly, as it stops an orphan. Through systemd it stopped,
/// disabled and removed its own unit. MEASURED: `kern stop` in an `ExecStartPre` made
/// `systemctl restart` end with "Job ... canceled" and left the unit `inactive (dead)`.
pub(crate) fn is_managed_box(name: &str) -> bool {
    managed_unit_path(name).is_some_and(|p| is_kern_managed_unit(&p)) && !inside_own_unit(name)
}

/// Whether this process runs in the cgroup of box `name`'s own unit, `kern-<name>.service`, or below
/// it: read from `/proc/self/cgroup`, the one place the manager's placement of this process is said.
pub(crate) fn inside_own_unit(name: &str) -> bool {
    let unit = unit_file_name(name);
    std::fs::read_to_string("/proc/self/cgroup")
        .is_ok_and(|text| cgroup_text_names_unit(&text, &unit))
}

/// [`inside_own_unit`]'s reading of a `/proc/<pid>/cgroup` text: a path component equal to `unit`.
fn cgroup_text_names_unit(text: &str, unit: &str) -> bool {
    text.lines()
        .filter_map(|l| l.splitn(3, ':').nth(2))
        .any(|path| path.split('/').any(|c| c == unit))
}

/// `systemctl --user stop unit`, SIGKILLed after `grace` when it has not finished, as `docker stop -t`
/// kills after its grace. `None`: the unit's own `TimeoutStopSec`. Polled every 20 ms.
fn stop_unit_within(unit: &str, grace: Option<u64>) {
    let Some(secs) = grace else {
        systemctl_user(&["stop", unit]);
        return;
    };
    let child = std::process::Command::new("systemctl")
        .envs(kern_isolation::manager_envs())
        .args(["--user", "stop", unit])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return;
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if std::time::Instant::now() >= deadline => {
                systemctl_user(&["kill", "--signal=SIGKILL", unit]);
                let _ = child.wait();
                return;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
}

/// The exit code systemd recorded for a unit's last run: its own status when the main process exited,
/// `128 + signal` when a signal ended it, `None` when systemd has none (it never exited).
fn unit_main_exit(unit: &str) -> Option<i32> {
    let out = std::process::Command::new("systemctl")
        .envs(kern_isolation::manager_envs())
        .args([
            "--user",
            "show",
            "-p",
            "ExecMainCode",
            "-p",
            "ExecMainStatus",
            unit,
        ])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |key: &str| -> Option<i32> {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.trim().parse().ok())
    };
    // `ExecMainCode` is the `si_code` of the main process's end: 1 exited, 2 killed, 3 dumped.
    match (field("ExecMainCode=")?, field("ExecMainStatus=")?) {
        (1, status) => Some(status),
        (2 | 3, signal) if signal > 0 => Some(128 + signal),
        _ => None,
    }
}

/// If `name` is a persistent (systemd-managed) box, stop + disable its unit and remove the unit file
/// so it neither restarts nor returns at reboot. How its run ended: `None` when `name` has no unit of
/// kern's, `Gone(None)` when systemd recorded no exit for it, `Unconfirmed` when something of the box is still
/// there (`registry::end_left_behind`).
///
/// THE CODE COMES FROM systemd BECAUSE ONLY systemd HAS IT. A unit runs `kern box` in the foreground,
/// and a foreground box reports its code as its own exit status rather than in kern's registry: `stop`
/// found nothing there and recorded 137. MEASURED: a `--restart=always` box whose shell traps SIGTERM
/// and exits 0 was listed `exit 137` while systemd's `ExecMainStatus` said 0; Docker records 0. Read
/// after the stop and before the unit is removed, while systemd still holds it.
pub(crate) fn stop_managed_unit_with_exit(name: &str, grace: Option<u64>) -> Option<Teardown> {
    // Never the unit this process runs in: see `is_managed_box`.
    if inside_own_unit(name) {
        return None;
    }
    let path = managed_unit_path(name)?;
    // Last line of defence, deliberately duplicated with the callers' filter: this function DELETES,
    // and a future caller that forgets to filter must not be able to remove a stranger's unit.
    if !is_kern_managed_unit(&path) {
        return None;
    }
    let unit = unit_file_name(name);
    // A HANDOVER STILL AIMED AT THIS NAME goes first (a box renamed to it while it ran): left, it
    // would start the unit removed below at the old run's exit. MEASURED: `kern rm -f` of a box
    // renamed while running left `kern-<name>.service` in `systemctl --user --failed`, started by
    // the handover a moment after the removal and failed with the box's exit code.
    for handover in handovers_to(name) {
        let Some(h) = handover
            .file_name()
            .and_then(|f| f.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        systemctl_user(&["disable", "--now", &h]);
        let _ = std::fs::remove_file(&handover);
        systemctl_user(&["reset-failed", &h]);
    }
    let of_this_name = || registry::list().into_iter().filter(|b| b.name == name);
    let mut runs: Vec<registry::Instance> = of_this_name().collect();
    // STOP THROUGH systemd, which SIGTERMs the run (its kern forwards it to the box), then disable:
    // an explicit stop is never restarted, whatever `Restart=` says.
    stop_unit_within(&unit, grace);
    // READ BEFORE `disable`, which reloads the unit files: a unit that stopped successfully loses its
    // `ExecMain*` there (MEASURED, `ExecMainCode=1 ExecMainStatus=0` then `0 0`), while a failed one
    // keeps them, so a clean exit read as "no exit" and was recorded 137.
    let code = unit_main_exit(&unit);
    systemctl_user(&["disable", &unit]);
    // Clear any lingering `failed` state so the removed unit doesn't leave a ghost in `systemctl
    // --user status`; then delete the unit file and reload so systemd forgets it entirely.
    systemctl_user(&["reset-failed", &unit]);
    let _ = std::fs::remove_file(&path);
    systemctl_user(&["daemon-reload"]);
    // AND ONCE MORE AFTER THE RELOAD: a run that ended between the stop and the removal leaves the
    // unit `failed`, which the reset above came too early for; a `not-found` unit resets as well.
    systemctl_user(&["reset-failed", &unit]);
    // NOW THAT NOTHING STARTS IT AGAIN: the run there was before, and one started since.
    runs.extend(of_this_name());
    let mut gone = true;
    for run in &runs {
        gone &= registry::end_left_behind(run);
    }
    Some(if gone {
        Teardown::Gone(code)
    } else {
        Teardown::Unconfirmed
    })
}

/// The handover unit files ([`unit_text_handover`]) that start `name`'s unit.
fn handovers_to(name: &str) -> Vec<std::path::PathBuf> {
    let Ok(dir) = user_systemd_dir() else {
        return Vec::new();
    };
    let target = unit_file_name(name);
    std::fs::read_dir(&dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|f| f.starts_with("kern-") && f.ends_with(".service"))
                        && std::fs::read_to_string(e.path())
                            .is_ok_and(|t| handover_target(&t) == Some(target.as_str()))
                })
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default()
}

/// How long `compose up` waits for a `depends_healthy` condition, or for a `depends_completed` one
/// whose dependency is no longer running, before it gives up and aborts the bring-up. A completion
/// dependency that is still running is waited for without a ceiling, as docker does. Generous enough for a cold
/// database (postgres init + first health pass is a few seconds).
const COMPOSE_CONDITION_TIMEOUT_SECS: u64 = 120;

/// The exit-sidecar key for a box: `<pod>-<token>-<name>`. `<pod>` namespaces by STACK (two stacks
/// with a `db` don't collide - pass 1b); `<token>` namespaces by this `up`'s RUN (two concurrent
/// `up`s of the SAME stack own separate files, so one's clear/write can't clobber the other's real
/// completion - an audit pass, the round-1 "token only inside the file" left the filename shared).
/// The project name is stable for a stack (its directory, `-p` or `name:`), even for a `--no-pod` stack (no live pod), so
/// the prefix is well-defined in both modes. `compose down` doesn't know the `up`'s token, so it reaps
/// each box's sidecar by `exit_key_prefix(pod)` ++ `-<name>` (pod-prefix AND name-suffix) - NOT a
/// blind pod prefix, which would wipe a concurrent same-stack run's in-flight files.
fn exit_key(pod: &str, token: &str, name: &str) -> String {
    format!("{pod}-{token}-{name}")
}

/// The `<pod>-` prefix shared by every exit key of a stack - the LEADING anchor for `compose down`'s
/// reap; the box name (`-<name>`) is the trailing anchor, so together they bracket any token.
fn exit_key_prefix(pod: &str) -> String {
    format!("{pod}-")
}

/// A service's `env_file:` that does not exist, as docker's loader refuses it ("env file <path> not
/// found", MEASURED with docker compose v5.0.2), asked before any build or download: kern used to find
/// out when the box started, after InvokeAI's multi-GB image had been fetched. Entries marked
/// `required: false` were already dropped by the parser when absent. `starting`: only those services.
pub(crate) fn missing_env_file(
    boxes: &[crate::compose::ComposeBox],
    project_dir: &std::path::Path,
    starting: Option<&std::collections::HashSet<String>>,
) -> Result<(), Error> {
    for b in boxes {
        if let Some(s) = starting {
            if !s.contains(b.service_name()) && !s.contains(&b.name) {
                continue;
            }
        }
        for f in &b.env_file {
            let path = project_dir.join(f);
            if !path.exists() {
                return Err(Error::Compose(format!(
                    "service '{}': env file {} not found",
                    b.service_name(),
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// What every "outside the project" refusal adds, so the reader learns the one way to widen it.
pub(crate) const WIDEN_HINT: &str = ". If the directory above is the project (a compose file kept \
     in a subdirectory such as deploy/), name it: kern compose --project-root <dir> (inside a git \
     repository, the repository already is the project)";

/// The directory `kern compose --project-root` widened the project to, canonical; unset otherwise.
static PROJECT_ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Record `--project-root`, once, for this process. A one-shot CLI process runs one compose
/// invocation, and every confinement check reads it through [`compose_root`] so none can forget it.
pub(crate) fn set_project_root(dir: &str) -> Result<(), Error> {
    let canonical = std::fs::canonicalize(dir)
        .map_err(|e| Error::Compose(format!("--project-root {dir}: {e}")))?;
    if !canonical.is_dir() {
        return Err(Error::Compose(format!(
            "--project-root {dir}: not a directory"
        )));
    }
    let _ = PROJECT_ROOT.set(canonical);
    Ok(())
}

/// The git repository a compose file sits in, as the project root when the operator named none.
///
/// ⛔ WHY: a compose file kept in a subdirectory of its repository and building or mounting from the
/// repository is ordinary, and docker accepts it. MEASURED in the field: Kokoro-FastAPI's
/// `docker/gpu/docker-compose.yml` builds from `../..` and binds `../../web`, InvokeAI's
/// `docker/docker-compose.yml` builds from `..`, vLLMux keeps its file in `deploy/`; kern refused all
/// three until the operator typed `--project-root`. The repository is the project its author
/// shipped, so a file stays confined to it and still cannot reach the rest of the disk.
///
/// ⛔ NEVER A REPOSITORY THAT HOLDS THE HOME DIRECTORY: a "dotfiles" repository at `~` (or one at
/// `/`) would widen the boundary to `~/.ssh` and every credential beside it, which is exactly what the
/// boundary is for. Such a repository leaves the root at the file's own directory.
///
/// `base` is the compose file's canonical directory, `homes` the canonical home directories the
/// root must not contain. With none known there is no way to tell, and nothing is adopted.
pub(crate) fn git_project_root(
    base: &std::path::Path,
    homes: &[std::path::PathBuf],
) -> Option<std::path::PathBuf> {
    if homes.is_empty() {
        return None;
    }
    let repo = base
        .ancestors()
        .find(|d| std::fs::symlink_metadata(d.join(".git")).is_ok())?;
    // `/` itself is never the project: it holds everything.
    repo.parent()?;
    if homes.iter().any(|h| h.starts_with(repo)) {
        return None;
    }
    Some(repo.to_path_buf())
}

/// The home directories a widened project root must never hold, canonical: `$HOME`, and the password
/// database's home for the real uid and for the compose file's owner. `$HOME` alone failed OPEN:
/// unset, there was nothing to compare, and under `sudo` (`HOME=/root`) a dotfiles repository at the
/// user's home was adopted. FOUND BY AUDIT, reproduced with `env -u HOME` and `HOME=/root`.
fn homes_to_protect(file: &std::path::Path) -> Vec<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut uids = vec![
        // SAFETY: getuid cannot fail.
        unsafe { libc::getuid() },
    ];
    if let Ok(m) = std::fs::metadata(file) {
        uids.push(m.uid());
    }
    let mut homes: Vec<std::path::PathBuf> = uids
        .into_iter()
        .filter_map(passwd_home)
        .chain(crate::global_env_str("HOME").ok().map(Into::into))
        .filter_map(|h| std::fs::canonicalize(h).ok())
        .collect();
    homes.sort();
    homes.dedup();
    homes
}

/// `uid`'s home directory from the password database (`getpwuid_r`), `None` when it has no entry.
fn passwd_home(uid: libc::uid_t) -> Option<std::path::PathBuf> {
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: a zeroed passwd for getpwuid_r to fill; `buf` outlives every pointer it stores there.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwuid_r with a valid struct, buffer and length; `out` is NULL when there is no entry.
    let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    if r != 0 || out.is_null() || pw.pw_dir.is_null() {
        return None;
    }
    // SAFETY: pw_dir points into `buf`, NUL-terminated by getpwuid_r.
    let dir = unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) };
    let dir = std::path::PathBuf::from(
        <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(dir.to_bytes()),
    );
    (!dir.as_os_str().is_empty()).then_some(dir)
}

/// [`git_project_root`] for the compose files of this run, applied as the project root when the
/// operator named none and every file is inside the same repository. Said when it widens and `say`
/// (the verbs that read the file's paths); applied either way.
pub(crate) fn adopt_git_project_root(files: &[String], say: bool) -> Result<(), Error> {
    if PROJECT_ROOT.get().is_some() {
        return Ok(());
    }
    let Some(first) = files.first() else {
        return Ok(());
    };
    let base = compose_base(first)?;
    // The homes are asked only when there is a repository to compare them with: the password
    // database costs a lookup per uid, and most compose files are not in one.
    if !base
        .ancestors()
        .any(|d| std::fs::symlink_metadata(d.join(".git")).is_ok())
    {
        return Ok(());
    }
    let homes = homes_to_protect(std::path::Path::new(first));
    let Some(repo) = git_project_root(&base, &homes) else {
        return Ok(());
    };
    for f in files {
        if !compose_base(f)?.starts_with(&repo) {
            return Ok(());
        }
    }
    if say && repo != base {
        eprintln!(
            "kern: note: compose: the project is the git repository {}, so the file's paths may \
             reach it and nothing outside it; --project-root names another",
            repo.display()
        );
    }
    let _ = PROJECT_ROOT.set(repo);
    Ok(())
}

/// The operator's `--project-root`, when one was given: the boundary an `include:` is read under.
pub(crate) fn project_root_override() -> Option<std::path::PathBuf> {
    PROJECT_ROOT.get().cloned()
}

/// The directory a compose file's paths may not leave: its own directory, or the wider one the
/// OPERATOR named with `--project-root`, which must contain it. Relative paths still resolve from
/// the file's directory ([`compose_base`]); this is only the boundary, so a widened root changes
/// what is allowed and never what a path means.
pub(crate) fn compose_root(file: &str) -> Result<std::path::PathBuf, Error> {
    let base = compose_base(file)?;
    match PROJECT_ROOT.get() {
        None => Ok(base),
        Some(root) if base.starts_with(root) => Ok(root.clone()),
        Some(root) => Err(Error::Compose(format!(
            "--project-root {} does not contain the compose file's directory {}: it widens the \
             project around the file, it cannot move it somewhere else",
            root.display(),
            base.display()
        ))),
    }
}
/// The directory a `build.context` is confined under: the compose file's parent, canonical.
///
/// Its own function because TWO callers need the identical base - `resolve_builds`, which builds, and
/// `compose watch`, which watches what a build would read. A second hand-written canonicalize is how
/// one of them ends up confining against a different directory than the other.
fn compose_base(file: &str) -> Result<std::path::PathBuf, Error> {
    let dir = compose_dir(file);
    std::fs::canonicalize(&dir)
        .map_err(|e| Error::Compose(format!("resolving compose dir '{}': {e}", dir.display())))
}

/// Whether a service that names `image` AND declares `build:` is built now: see [`BuildPolicy`].
///
/// The image is looked for with the service's own `pull_policy:` (`never` = only what is here), and
/// a lookup that fails is the case docker builds in: the image was never published, or this host
/// cannot reach it. Said either way, even when nothing is a terminal: which of the two images is
/// running is a fact a log must carry.
///
/// ⛔ ONLY A REGISTRY'S "NO" IS A REASON TO BUILD. MEASURED in the field: Kokoro-FastAPI's 5 GB image
/// broke off mid-download (curl exit 92, then DNS timing out), and kern took that as "not available"
/// and started building the whole project from source on a line that had just failed, which failed
/// too. docker builds when the registry has no such image or will not give it (measured: "pull access
/// denied", then the build). A transfer that broke is not an answer about the image: it stops, and
/// says how to go on.
fn build_wanted(policy: BuildPolicy, pull: Option<&str>, image: &str) -> Result<bool, Error> {
    let word = pull.map(|p| p.trim().to_ascii_lowercase());
    if policy == BuildPolicy::Always || word.as_deref() == Some("build") {
        return Ok(true);
    }
    let pull_policy = match word.as_deref().and_then(kern_compose::pull_policy_word) {
        Some("always") => PullPolicy::Always,
        Some("never") => PullPolicy::Never,
        _ => PullPolicy::Missing,
    };
    match resolve_image_depth(image, 0, pull_policy) {
        Ok(_) => {
            eprintln!(
                "kern: note: using the published image '{image}'; `--build` builds \
                 it from the service's `build:` instead"
            );
            Ok(false)
        }
        Err(_) if policy == BuildPolicy::Never => Ok(false),
        Err(e) => {
            let said = e.to_string();
            let registry_said_no =
                said.starts_with("registry:") || pull_policy == PullPolicy::Never;
            if registry_said_no {
                eprintln!("kern: note: '{image}' is not available ({e}); building it from source");
                Ok(true)
            } else {
                Err(Error::Compose(format!(
                    "'{image}' could not be fetched ({e}). The registry did not say it has no such \
                     image, so kern does not build it from source instead: run the same command \
                     again (what was downloaded is kept), or pass --build to build it"
                )))
            }
        }
    }
}

/// Resolve ONE service's build context and dockerfile against `base`, applying the confinement rules
/// in full, or `Ok(None)` when the service declares no `build:`.
///
/// THE GUARDS LIVE HERE AND NOWHERE ELSE. `resolve_builds` used to hold them inline, and adding a
/// second reader of `build.context` (`watch`) would have meant a second copy of a traversal check -
/// the exact shape in which one copy later drifts and stops refusing `context: ../../../etc`. Both
/// callers now get the same answer or the same refusal.
///
/// Guard 1: the canonical `base/context` must stay beneath `base`, so a context in a third-party
/// compose file cannot escape the project tree. Guard 1b: a `dockerfile:`, which Docker resolves
/// relative to the CONTEXT, must stay beneath the context for the same reason.
fn resolved_build_context(
    b: &crate::compose::ComposeBox,
    base: &std::path::Path,
    root: &std::path::Path,
) -> Result<Option<(std::path::PathBuf, Option<std::path::PathBuf>)>, Error> {
    let Some(bd) = b.build.as_ref() else {
        return Ok(None);
    };
    let ctx_abs = std::fs::canonicalize(base.join(&bd.context)).map_err(|e| {
        Error::Compose(format!(
            "service '{}': build context '{}': {e}",
            b.name, bd.context
        ))
    })?;
    if !ctx_abs.starts_with(root) {
        return Err(Error::Compose(format!(
            "service '{}': build context '{}' escapes the {} (refused){}",
            b.name,
            bd.context,
            if root == base {
                "compose directory"
            } else {
                "project root"
            },
            WIDEN_HINT
        )));
    }
    let dfile = match &bd.dockerfile {
        Some(df) => {
            let df_abs = std::fs::canonicalize(ctx_abs.join(df)).map_err(|e| {
                Error::Compose(format!("service '{}': dockerfile '{df}': {e}", b.name))
            })?;
            if !df_abs.starts_with(&ctx_abs) {
                return Err(Error::Compose(format!(
                    "service '{}': dockerfile '{df}' escapes the build context (refused)",
                    b.name
                )));
            }
            Some(df_abs)
        }
        None => None,
    };
    Ok(Some((ctx_abs, dfile)))
}

/// Resolve the compose `build:` of the services named in `only` into built images via `kern build`,
/// setting each box's `image` to the built tag. See the call site for the four hardenings; this
/// enforces them.
///
/// `None` builds every service that declares `build:`, which is what `up` and `build` need. `Some`
/// is for `run --no-deps`, where NOTHING else is going to start: MEASURED on Sentry's file, a single
/// `compose run --rm --no-deps relay --version` built 21 images before running one command, and
/// `install.sh` makes that call three times.
pub(crate) fn resolve_builds_for(
    boxes: &mut [crate::compose::ComposeBox],
    file: &str,
    self_exe: &std::path::Path,
    to_stdout: bool,
    only: Option<&[String]>,
    extra_args: &[String],
    policy: BuildPolicy,
) -> Result<(), Error> {
    let base = compose_base(file)?;
    let root = compose_root(file)?;

    for b in boxes.iter_mut() {
        // A service nobody is going to start does not need its image built. Matched on BOTH spellings
        // a caller may have typed - the service name and the box name - because `run` takes the
        // service name and the boxes carry the project-prefixed one.
        if let Some(names) = only {
            let service = b.service_name().to_string();
            if !names.iter().any(|n| n == &service || n == &b.name) {
                continue;
            }
        }
        // The guards moved into `resolved_build_context` so `watch` applies the identical ones; see
        // its doc comment for why a second copy of a traversal check is the thing to avoid.
        //
        // NOTE (duale-di-Z2): confining the context ROOT is not enough on its own - `kern build` then
        // DESCENDS the context (COPY). That descent is itself confined: `copy_into_rootfs`
        // canonicalizes each COPY source and requires `starts_with(ctx)` (a source symlink pointing
        // out is rejected), and `cp -a` PRESERVES inner symlinks rather than following them (so a
        // symlink buried in the tree lands in the image verbatim, dangling inside the pivoted rootfs,
        // never read at build time). Verified live: a `leak -> /host/secret` inside the context does
        // not leak the host file into the image. So root-confine here + no-follow descent = closed.
        //
        // DECIDED BEFORE THE CONTEXT IS CONFINED, because the confinement guards what a build READS,
        // and a service that runs its published image reads nothing. InvokeAI's file builds from `..`
        // and names `ghcr.io/invoke-ai/invokeai`: docker downloads the image, and kern refused the
        // context of a build it was never going to make. `--build` still meets the guard.
        let Some(bd) = b.build.clone() else { continue };
        if let Some(image) = b.image.as_deref() {
            if !build_wanted(policy, b.pull.as_deref(), image)? {
                continue;
            }
        } else if policy != BuildPolicy::Always
            && b.pull
                .as_deref()
                .map(|p| p.trim().to_ascii_lowercase())
                .as_deref()
                != Some("build")
        {
            // `build:` ALONE IS BUILT WHEN ITS IMAGE IS MISSING, as Docker builds it: `up` reuses the
            // image the last build made, and `--build` (or `pull_policy: build`) builds again. It was
            // rebuilt on EVERY `up`, which on a real stack meant a second `up` rebuilt the app and
            // recreated it, where Docker left it running (reported on a Postgres + Hatchet stack;
            // measured here: Docker `Running`, kern `definition changed, recreating: app`). Only the
            // local store is asked: this tag is kern's own and no registry has it.
            let tag = synthesized_build_tag(&b.name);
            if resolve_image_depth(&tag, 0, PullPolicy::Never).is_ok() {
                b.image = Some(tag);
                continue;
            }
        }
        let Some((ctx_abs, dfile)) = resolved_build_context(b, &base, &root)? else {
            continue;
        };

        // Guard 4 - `image:` + `build:` = Docker's rule (`build_wanted`, above), and a build is tagged
        // as `image`; `build:` alone → synthesized tag, built when missing (above) or on `--build`.
        // LOWERCASED, BECAUSE KERN GENERATES THIS NAME AND OCI REPOSITORY NAMES ARE LOWERCASE.
        //
        // The box name carries the project directory, and a directory with a capital letter is
        // ordinary: MEASURED on the real repository `alitarhinisv/Notes-FE`, whose clone directory
        // produced `kern-compose-alitarhinisvNotes-FE-…:latest`, which `kern build` then REFUSED as
        // an invalid reference. kern was rejecting a name kern itself had just built, so a project
        // that builds under Docker could not be brought up at all - and the advice in the refusal
        // ("use the lowercase form") was addressed to a user who never typed the name.
        //
        // Only the SYNTHESIZED tag is touched. An `image:` the file wrote is passed through
        // unchanged: if that one is invalid the refusal is about something the author can see and
        // fix, which is the opposite situation.
        let tag = b
            .image
            .clone()
            .unwrap_or_else(|| synthesized_build_tag(&b.name));

        kern_common::progress!("→ building '{}' from {}", b.name, bd.context);
        crate::progress::service(&b.name, "building", &bd.context);
        let mut cmd = std::process::Command::new(self_exe);
        cmd.env("KERN_BUILD_FOR_COMPOSE", "1");
        cmd.arg("build").arg("-t").arg(&tag);
        if let Some(df) = &dfile {
            cmd.arg("-f").arg(df);
        }
        // `build.target:` SELECTS THE STAGE, and forwarding it is the difference between running the
        // image the file asked for and running the last one in the Dockerfile. It used to be dropped
        // in the parser, so a `target: development` produced the production stage with nothing said.
        if let Some(t) = &bd.target {
            cmd.arg("--target").arg(t);
        }
        // THE COMMAND LINE FIRST, THE FILE SECOND, because `kern build` lets a later `--build-arg`
        // win and the file's value is the one the author chose for THIS service. A `--build-arg` on
        // the command line is a default for every service, not an override of a service that decided.
        for a in extra_args {
            cmd.arg("--build-arg").arg(a);
        }
        for a in &bd.args {
            cmd.arg("--build-arg").arg(a); // already ${VAR}-interpolated by the parser (guard 2)
        }
        // `build.additional_contexts:`: `--build-context`. A directory resolves against the compose
        // file and stays inside the project, as every path in the file does; an image passes on.
        for ac in &bd.additional_contexts {
            let Some((name, value)) = ac.split_once('=') else {
                continue;
            };
            // ONLY AN IMAGE passes on as written; every other value is a directory and stays inside
            // the project. `contains("://")` let `x://../../secret` skip this check (see
            // `buildmounts::url_scheme`).
            if value.starts_with("docker-image://") {
                cmd.arg("--build-context").arg(ac);
                continue;
            }
            if let Some(scheme) = buildmounts::url_scheme(value) {
                return Err(Error::Compose(format!(
                    "service '{}': build additional_contexts '{name}': a `{scheme}://` context is \
                     not read by kern; a directory inside the project or docker-image://<ref> is",
                    b.name
                )));
            }
            let abs = std::fs::canonicalize(base.join(value)).map_err(|e| {
                Error::Compose(format!(
                    "service '{}': build additional_contexts '{name}' {value}: {e}",
                    b.name
                ))
            })?;
            if !abs.starts_with(&root) {
                return Err(Error::Compose(format!(
                    "service '{}': build additional_contexts '{name}' {value} is outside the \
                     project (refused){WIDEN_HINT}",
                    b.name
                )));
            }
            cmd.arg("--build-context")
                .arg(format!("{name}={}", abs.to_string_lossy()));
        }
        // `build.secrets:` and `build.ssh:`, for `RUN --mount=type=secret|ssh` (see `buildmounts`).
        // A secret FILE resolves against the compose file and stays inside the project, as every
        // path in the file does; a variable travels by NAME, never by value.
        for sec in &bd.secrets {
            match (&sec.file, &sec.env) {
                (Some(f), _) => {
                    let abs = std::fs::canonicalize(base.join(f)).map_err(|e| {
                        Error::Compose(format!(
                            "service '{}': build secret '{}' file {f}: {e}",
                            b.name, sec.id
                        ))
                    })?;
                    if !abs.starts_with(&root) {
                        return Err(Error::Compose(format!(
                            "service '{}': build secret '{}' file {f} is outside the project \
                             (refused){WIDEN_HINT}",
                            b.name, sec.id
                        )));
                    }
                    cmd.arg("--secret").arg(format!(
                        "{},{}",
                        quoted_mount_field("id", &sec.id),
                        quoted_mount_field("src", &abs.to_string_lossy())
                    ));
                }
                (None, Some(var)) => {
                    cmd.arg("--secret").arg(format!(
                        "{},{}",
                        quoted_mount_field("id", &sec.id),
                        quoted_mount_field("env", var)
                    ));
                }
                (None, None) => {}
            }
        }
        if !bd.platforms.is_empty() {
            cmd.arg("--platform").arg(bd.platforms.join(","));
        } else if let Some(p) = &b.platform {
            // The service's `platform:` builds its image for that platform too, as Docker's does.
            cmd.arg("--platform").arg(p);
        }
        for s in &bd.ssh {
            // A key path written relative to the file, or under `~`, made absolute here: `kern build`
            // runs from wherever `compose` was started.
            let spec = match s.split_once('=') {
                Some((id, paths)) => {
                    let abs: Vec<String> = paths
                        .split(',')
                        .map(|p| {
                            let p = p.trim();
                            if let Some(rest) = p.strip_prefix("~/") {
                                crate::global_env_str("HOME")
                                    .map(|h| format!("{h}/{rest}"))
                                    .unwrap_or_else(|_| p.to_string())
                            } else if p.starts_with('/') {
                                p.to_string()
                            } else {
                                base.join(p).to_string_lossy().into_owned()
                            }
                        })
                        .collect();
                    // A COMPOSE FILE REACHES NO HOST SOCKET BUT THE OPERATOR'S AGENT. The step's
                    // proxy copies bytes both ways, so a socket named here is a connection from the
                    // build to whatever listens on it: the user's systemd manager, a docker socket.
                    // FOUND BY AUDIT, reproduced rootless with a listener in the project. `-v`
                    // already refuses a socket; the operator who wants one passes `kern build
                    // --ssh` themselves. A key file stays allowed, as in docker: the agent signs
                    // with it and never hands it over.
                    for a in &abs {
                        refuse_foreign_socket(a).map_err(|why| {
                            Error::Compose(format!("service '{}': build ssh `{s}`: {why}", b.name))
                        })?;
                    }
                    format!("{id}={}", abs.join(","))
                }
                None => s.clone(),
            };
            cmd.arg("--ssh").arg(spec);
        }
        cmd.arg(&ctx_abs);
        // THE CHILD'S STDOUT IS THIS PROCESS'S STDERR when the build is a side effect: its narration
        // is still SEEN (a terminal shows both) and it is out of the way of whatever the caller is
        // capturing. The build's own stderr is untouched, so a failure reads exactly as before.
        if !to_stdout {
            // `dup(2)` on fd 2, wrapped as an owned descriptor: `Stdio` needs one it may close, and
            // closing THIS process's stderr would take the rest of the run's diagnostics with it.
            // SAFETY: `dup` returns a fresh descriptor this process owns; a failure leaves the
            // child's stdout inherited, which is the previous behaviour and not a new failure mode.
            let dup = unsafe { libc::dup(libc::STDERR_FILENO) };
            if dup >= 0 {
                // SAFETY: `dup` is a valid descriptor this process owns and does not use elsewhere.
                cmd.stdout(unsafe {
                    <std::process::Stdio as std::os::fd::FromRawFd>::from_raw_fd(dup)
                });
            }
        }
        // A LIVE VIEW OR `--progress json` READS THE BUILD'S STEPS: the child reports them as events
        // on its stdout, and each becomes this service's row ("step 3/7 RUN npm ci"); its RUN output
        // goes to stderr, which the view prints above itself.
        let follow_steps = crate::progress::board_active()
            || kern_common::progress_mode() == kern_common::ProgressMode::Json;
        if follow_steps {
            cmd.env("KERN_PROGRESS", "json");
            cmd.stdout(std::process::Stdio::piped());
        }
        // Guard 3 - a build failure fails the whole `up` with a linked, service-named message.
        let status = if follow_steps {
            let mut child = cmd.spawn().map_err(|e| {
                Error::Compose(format!("service '{}': running `kern build`: {e}", b.name))
            })?;
            if let Some(out) = child.stdout.take() {
                crate::progress::follow_build_events(&b.name, out);
            }
            child.wait()
        } else {
            cmd.status()
        }
        .map_err(|e| Error::Compose(format!("service '{}': running `kern build`: {e}", b.name)))?;
        crate::progress::service(
            &b.name,
            if status.success() { "built" } else { "failed" },
            if status.success() { "" } else { "build failed" },
        );
        if !status.success() {
            return Err(Error::Compose(format!(
                "service '{}': build failed - run `kern build -t {tag} {}` to see why",
                b.name,
                ctx_abs.display()
            )));
        }
        b.image = Some(tag);
    }
    Ok(())
}

/// Reject conditional dependencies that can NEVER be satisfied, at bring-up time rather than after a
/// two-minute timeout (adversarial pass 2d). `topo_order` (called before this) already rejects
/// cycles and unknown deps; this adds the one statically-impossible case:
///   * `depends_healthy` on a box with no `health_cmd` - it can never report healthy.
///
/// NOTE on `depends_completed` + `restart`: that pass suggested rejecting it, but in kern's compose
/// `restart = true` means ON-FAILURE (a bare `--restart`), NOT always-respawn - the supervisor re-runs
/// the box ONLY on a non-zero exit. So a `depends_completed` target that exits 0 completes normally,
/// and one that keeps failing crash-loops to the restart cap and then records its final non-zero exit,
/// which fails the wait cleanly. `restart = true` + `depends_completed` is therefore COHERENT, not
/// impossible - we must NOT reject it. (Were compose ever to gain an `always`/`unless-stopped` policy,
/// THAT would be the never-completes case to reject here.)
fn validate_conditions(boxes: &[crate::compose::ComposeBox]) -> Result<(), Error> {
    let find = |n: &str| boxes.iter().find(|x| x.name == n);
    for b in boxes {
        for dep in &b.depends_healthy {
            // BOTH SOURCES. `has_health()` answers about the file; `health_from_image` is set by
            // `settle_deferred_health_gates` when the image supplies the check. Reading only the
            // first refused a gate kern was about to honour, on a box already reporting `starting`.
            if find(dep).is_some_and(|x| !x.has_health() && !x.health_from_image) {
                return Err(Error::Compose(format!(
                    "box '{}' waits for '{dep}' to be healthy, but '{dep}' declares no `health_cmd` \
                     (add one, or use `depends_on`/`depends_completed`)",
                    b.name
                )));
            }
        }
    }
    Ok(())
}

/// Block until every conditional dependency of `b` is satisfied, or fail with a precise reason.
/// `depends_healthy[dep]` waits until `dep`'s health check reports `healthy`; `depends_completed[dep]`
/// waits until `dep` has run to completion (exit 0), keyed by `pod`+`token` so a same-named service in
/// another stack, or a previous run's sidecar, can't satisfy it. Driven off the registry sidecars the
/// box machinery already writes - no IPC of our own. Polled at 100 ms so a fast dep adds only a
/// sub-100 ms tail, not Docker's whole-second-per-health-interval granularity.
///
/// A dependency that DIES before satisfying its condition aborts immediately (adversarial pass 2a) -
/// we don't burn the full timeout on an already-decided outcome. The registry's liveness (a dep no
/// longer in `list()` and with no completion recorded) is the death signal.
///
/// `no_deps` CHANGES WHAT A CONDITION CAN MEAN, and this is not a shortcut. The token scoping above
/// is right for an ordinary `up`: a dependency must complete in THIS run, and a sidecar left by a
/// previous one must not satisfy it. Under `--no-deps` the caller has said the dependencies will not
/// be started, so requiring a completion under this run's token asks for something that can never
/// happen - the wait is guaranteed to burn the whole timeout and then fail.
///
/// MEASURED, on the line a real rebuild script runs:
/// `up -d --build --force-recreate --no-deps <service>` on a stack already up, whose service depends
/// on a one-shot that had completed successfully minutes earlier and is sitting in `kern ps -a` with
/// exit 0. kern waited 120 seconds and reported `timed out waiting for 'setup' to complete`, about a
/// service that HAD completed. So under `--no-deps` the question becomes "has this dependency
/// completed, ever, as far as kern still knows", answered from the same `waitexit` breadcrumb
/// `kern ps -a` and `kern wait` read; and a dependency that is neither satisfied nor going to be
/// started is refused AT ONCE rather than waited out, because nothing in this invocation will change
/// the answer.
fn wait_for_conditions(
    b: &crate::compose::ComposeBox,
    pod: &str,
    token: &str,
    wait_timeout: Option<u64>,
    no_deps: bool,
    // Box names this invocation will start, after every filter that narrows the plan. A dependency
    // OUTSIDE it is never going to satisfy this run's token, whatever flag put it outside, so the
    // question becomes whether it completed earlier. `no_deps` survives only to word the message.
    will_start: &std::collections::HashSet<String>,
) -> Result<(), Error> {
    use std::time::{Duration, Instant};
    if b.depends_healthy.is_empty() && b.depends_completed.is_empty() {
        return Ok(());
    }
    /// Did `dep` complete successfully in an EARLIER run that kern still has a record of?
    ///
    /// Reads the `waitexit` breadcrumb rather than compose's token-scoped `exit/` sidecar, because
    /// the whole point is that the completion happened under a different token. The record is
    /// transient (an hour), so "kern no longer knows" and "it never completed" are the same answer
    /// here, and both are reported as the dependency not being satisfied.
    /// BOUNDED BY THE BOX NAME, which is `<pod>-<service>` and therefore this stack's alone - two
    /// projects cannot collide here unless a `container_name:` makes them share one name, and two
    /// stacks sharing a box name were already unable to run together for the same reason.
    fn completed_earlier(dep: &str) -> Option<i32> {
        registry::list_exited()
            .into_iter()
            .find(|e| e.name == dep)
            .map(|e| e.code)
    }
    // `--wait-timeout N` BOUNDS THIS GATE TOO, and it used not to. MEASURED before: a stack whose
    // dependency never resolves its health check (a `test` that always fails under a long
    // `start_period`, so the status stays `starting`) took 120 SECONDS to fail with
    // `--wait-timeout 5`, and the same 120 with `--wait-timeout 12`. The flag exists for a CI job
    // that has said how long it is willing to wait; waiting 24x that is the same defect as ignoring
    // it outright.
    //
    // The constant stays as the DEFAULT for a caller who named no limit, which is every attached
    // `up`. It bounds each dependency's wait rather than their sum: the sum would need one deadline
    // computed at bring-up and threaded through a per-box call, and per-dependency is both the
    // smaller change and the one that makes the flag mean "fail fast" where it did not before.
    let limit = wait_timeout.unwrap_or(COMPOSE_CONDITION_TIMEOUT_SECS);
    let deadline = Instant::now() + Duration::from_secs(limit);
    let key_of = |dep: &str| exit_key(pod, token, dep);

    // WHY A DEPENDENCY IS OUTSIDE THE PLAN, in the caller's terms. Written once: both gates below
    // (`service_healthy` and `service_completed_successfully`) refuse for the same structural reason
    // and differ only in which condition can never be met, so two copies of this sentence were two
    // places to keep in step.
    let why_not_started = if no_deps {
        "--no-deps was given, so it will not be started"
    } else {
        "this command does not start it (it was not named, and only `up` expands to dependencies)"
    };

    // `depends_healthy`: poll each dep's health sidecar until healthy. Abort on unhealthy, on the dep
    // dying, or on timeout.
    for dep in &b.depends_healthy {
        eprintln!(
            "  ⋯ waiting for '{dep}' to become healthy (for '{}')",
            b.name
        );
        // Under `--no-deps` a dependency that is not even running will never become healthy here:
        // nothing is going to start it. Refuse now, naming the flag, instead of spending the whole
        // timeout to say the same thing less clearly.
        // Same condition as the completion gate below, for the same reason: a dependency that is not
        // in this invocation's plan and is not already running will never become healthy, because
        // nothing here is going to start it. The flag only chooses the wording.
        if !will_start.contains(dep) && !is_box_alive(dep) {
            return Err(Error::Compose(format!(
                "box '{}': '{dep}' is a `service_healthy` dependency, {why_not_started}, and it is not running - the condition can never be met here. Bring it up first, or name it in this command",
                b.name
            )));
        }
        let waited = Instant::now();
        let mut beat = Duration::from_secs(30);
        loop {
            let status = current_health(dep);
            if status == "healthy" {
                break;
            }
            // STILL WAITING, SAID: a dependency's start period can run for a minute or more, and a
            // silent `up` reads as a hung one (MEASURED in the field on 2026-11-18).
            if waited.elapsed() >= beat {
                let secs = waited.elapsed().as_secs();
                eprintln!(
                    "  ⋯ still waiting for '{dep}' to become healthy ({}m{:02}s, status: {}) (for '{}')",
                    secs / 60,
                    secs % 60,
                    if status.is_empty() { "starting" } else { status.as_str() },
                    b.name
                );
                beat += Duration::from_secs(30);
            }
            if status == "unhealthy" {
                // THE MESSAGE CARRIES ITS OWN REPAIR, and that is load-bearing rather than polish: a
                // `Compose` error without a backticked command gets the generic "a stack is a
                // docker-compose.yml or a kern TOML" hint appended, which is advice about writing the
                // FILE under a failure that has nothing to do with the file. MEASURED on a valid stack
                // whose dependency never became healthy: the reader was told how to write a compose
                // file. Its sibling one branch down (dead before healthy) already names `kern logs`,
                // which is why that one reads right and this one did not.
                return Err(Error::Compose(format!(
                    "box '{}': dependency '{dep}' is unhealthy (its health check keeps failing) - run \
                     `kern logs {dep}` for what the check sees, and check the `healthcheck:` command, \
                     its `interval:` and its `retries:` in the file",
                    b.name
                )));
            }
            // Dead before healthy - decided; don't wait out the timeout. Prefer the POSITIVE death
            // signal (a written exit sidecar) over the prune-timing one (absence from `list()`): a box
            // targeted by a `depends_completed` writes its exit on death, so a completion sidecar for
            // this dep is proof it's gone. Fall back to registry liveness for a dep that ISN'T a
            // completion target (no sidecar), where absence-from-`list()` is the only death signal -
            // there the timeout backstops the ≤1-poll prune lag (pass 2a).
            let died = registry::exit_of(&key_of(dep)).is_some() || !is_box_alive(dep);
            if died {
                return Err(Error::Compose(format!(
                    "box '{}': dependency '{dep}' exited before becoming healthy - run `kern logs \
                     {dep}` for the reason (a crash, or e.g. a port already bound by a pod peer)",
                    b.name
                )));
            }
            if Instant::now() >= deadline {
                return Err(Error::Compose(format!(
                    "box '{}': timed out after {limit}s waiting for '{dep}' \
                     to become healthy (last status: '{}')",
                    b.name,
                    if status.is_empty() {
                        "none yet"
                    } else {
                        &status
                    }
                )));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    // `depends_completed`: poll each dep's stack+run-scoped exit sidecar until it completes; require 0.
    for dep in &b.depends_completed {
        // `--no-deps`: THE COMPLETION THIS RUN CANNOT WITNESS. Answered from the exit record rather
        // than from this run's token, and answered BEFORE the loop, so a dependency that completed
        // successfully is satisfied at once and one that did not is refused at once. A non-zero
        // earlier exit is a failure, not a reason to keep waiting: it is the same record `kern ps -a`
        // shows, and the service is not going to run again in this invocation.
        // MEMBERSHIP IN THE PLAN IS THE CONDITION, NOT THE FLAG, and testing the flag was the defect.
        // `--no-deps` is only one way a dependency ends up outside what this command will start; a
        // `restart` (or `start`, or a drift-reconciled `up`) naming a SUBSET is another, because none
        // of those expand to dependencies. In every one of those cases nothing is going to write a
        // sidecar under this run's token, so requiring one asks for something that cannot happen and
        // the wait is guaranteed to burn the whole timeout before failing. MEASURED on a 10-service
        // stack: `restart hatchet-worker api-server` against a `hatchet-setup` that had already
        // exited 0 waited out COMPOSE_CONDITION_TIMEOUT_SECS and exited 1, leaving the worker dead.
        if !will_start.contains(dep) && registry::exit_of(&key_of(dep)).is_none() {
            // Named for the caller: the remedy differs, and "--no-deps was given" is false for a
            // `restart` that simply did not name the service.
            match completed_earlier(dep) {
                Some(0) => continue,
                Some(code) => {
                    return Err(Error::Compose(format!(
                        "box '{}': dependency '{dep}' completed with exit {code} in an earlier run, and {why_not_started} - run `kern logs {dep}` for the reason",
                        b.name
                    )))
                }
                None => {
                    return Err(Error::Compose(format!(
                        "box '{}': '{dep}' is a `service_completed_successfully` dependency, {why_not_started}, and kern holds no record of it having completed - the condition can never be met here. Bring it up first, or name it in this command",
                        b.name
                    )))
                }
            }
        }
        eprintln!("  ⋯ waiting for '{dep}' to complete (for '{}')", b.name);
        let waited = Instant::now();
        let mut gone_since: Option<Instant> = None;
        let mut beat = Duration::from_secs(30);
        loop {
            if waited.elapsed() >= beat {
                let secs = waited.elapsed().as_secs();
                eprintln!(
                    "  ⋯ still waiting for '{dep}' to complete ({}m{:02}s) (for '{}')",
                    secs / 60,
                    secs % 60,
                    b.name
                );
                beat += Duration::from_secs(30);
            }
            if let Some(code) = registry::exit_of(&key_of(dep)) {
                if code == 0 {
                    break;
                }
                return Err(Error::Compose(format!(
                    "box '{}': dependency '{dep}' did not complete successfully (exit {code}) - \
                     run `kern logs {dep}` for the reason",
                    b.name
                )));
            }
            if Instant::now() >= deadline {
                // A ONE-SHOT THAT IS STILL RUNNING IS WAITED FOR, as docker does: its condition has no
                // ceiling. MEASURED on a Jetson: a `pull` service fetching a 1 GB model took over two
                // minutes, and `up` gave up on it at 120 s while it was at 92%. The default ceiling now
                // applies only once the dependency is gone without an exit record (with a short grace
                // for the record to land); `--wait-timeout` still bounds the wait outright.
                if wait_timeout.is_none() && is_box_alive(dep) {
                    gone_since = None;
                } else if wait_timeout.is_some()
                    || gone_since.get_or_insert_with(Instant::now).elapsed()
                        >= Duration::from_secs(5)
                {
                    return Err(Error::Compose(format!(
                        "box '{}': timed out after {limit}s waiting for '{dep}' to complete",
                        b.name
                    )));
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}

/// Is a box with this name currently in the registry (i.e. still running)? `list()` prunes dead
/// entries, so presence == alive. Used to fail a `depends_healthy` wait fast when the dep has died.
fn is_box_alive(name: &str) -> bool {
    registry::name_taken(name)
}

/// What `kern compose <file> <verb>` should do. One enum instead of a `down: bool` so every verb is
/// exhaustively handled at the dispatch (a new verb cannot be silently forgotten by the compiler).
///
/// kern's model differs from Docker's in one way that shapes these semantics: a kern box is
/// EPHEMERAL - there is no "created but stopped" state to restart into. So `Stop` ends the boxes and
/// keeps the pod (the shared network), and `Start` launches whatever is not currently running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeAction {
    /// Bring the whole stack up (create the pod, build, launch in dependency order).
    Up,
    /// Stop every service AND tear the pod down.
    Down,
    /// Stop every service, KEEP the pod - so `start` can re-join the same shared network.
    Stop,
    /// `kill [-s SIGNAL]`: Docker's `compose kill`. The services killed AT ONCE (a `Stop` with no
    /// grace), or, with another signal, that signal to each one's init and nothing else.
    Kill,
    /// Launch the services that are not currently running (the rest are left untouched).
    Start,
    /// `Stop` followed by a full `Up`.
    Restart,
    /// List this stack's boxes.
    Ps,
    /// Print this stack's logs (`--tail N`, and `-f` for a single service).
    Logs,
    /// Only run the `build:` directives; start nothing.
    Build,
    /// Only fetch each service's `image:`; start nothing.
    Pull,
    /// Parse, interpolate and validate, then print the resolved services. No side effects.
    Config,
    /// `exec [-T] [-e K=V] [-w DIR] <service> <command…>`: run a command in a RUNNING service.
    ///
    /// It used to be read as a service name, then as "a docker verb kern does not have, run
    /// `kern exec <box> …` instead". Both were wrong answers to the same question: the reader knows
    /// `web`, not `<project>-web-1`, and looking the box up by hand is the step that sends
    /// people back to Docker. The command's exit status is kern's, as it is under Docker.
    Exec,
    /// `cp <service>:<path> <dst>` / `cp <src> <service>:<path>`: copy a file in or out.
    ///
    /// The same copier `kern cp` uses, with the SERVICE name resolved to the box name it now has.
    /// That resolution is the whole point: a reader of a compose file knows `web`, not
    /// `<project>-web-1`, and looking it up by hand is the step that makes people reach for
    /// `exec … | tar` instead.
    Cp,
    /// `run <service> [command…]`: one-off box from a service's definition, in the foreground.
    ///
    /// The step 2 of nearly every project README (`run --rm web python manage.py migrate`), and the
    /// verb two independent later passes both put first among what kern was missing. It brings the
    /// service's dependencies up exactly as `up` does, because it IS `up`: the dependencies are
    /// started by re-invoking this binary rather than by a second copy of the ordering rules.
    Run,
    /// `watch [service...]`: rebuild and restart a service when its `build:` context changes, and
    /// nothing else. Blocks until interrupted. See [`watch`] for the failure modes it handles.
    Watch,
    /// `port <service> <container-port>`: print the host address that serves that box port, read
    /// from the RUNNING box rather than from the file, so it answers what is published now. Exits
    /// non-zero when the service is not running or does not publish that port. No side effects.
    Port,
    /// Print a systemd unit for this stack on stdout. Installs nothing: kern is daemonless, so the
    /// one thing it cannot do for itself is come back after a reboot, and where that unit belongs is
    /// a decision about the user's machine. No side effects.
    Systemd,
    /// `wait [service...]`: block until the selected services have exited and print each code.
    ///
    /// The same waiter `kern wait` uses, so a service that has ALREADY exited answers at once from
    /// its exit record rather than blocking forever on a box that is gone.
    Wait,
    /// `events`: stream this stack's box start/die/rename events until interrupted.
    ///
    /// Scoped by the stack's own name prefix, which is the identity that holds in both wirings - a
    /// `--no-pod` member carries an empty `pod` field, so filtering on the pod would stream nothing
    /// for exactly the stacks whose members are most separated.
    Events,
    /// `images`: what each service runs, and what that costs in the local cache.
    ///
    /// Answered from the FILE and the cache, not from the registry, so it says the same thing
    /// whether the stack is up or down - which is what a deploy script checking "do I have these
    /// locally" needs.
    Images,
    /// `push`: publish each service's `image:` from the local cache to its registry.
    ///
    /// The other half of `build`: a stack whose services declare both `build:` and `image:` is built
    /// locally and pushed under the name the file already carries. A service with no `image:` has no
    /// name to push to and is skipped by name rather than silently.
    Push,
    /// `rm`: drop the exit records of this stack's services that have finished.
    ///
    /// kern has no "created but stopped" container to remove, so what `docker compose rm` reclaims
    /// here is the breadcrumb `kern ps -a` reads - which is what makes a finished service keep
    /// appearing after it is done with.
    Rm,
    /// `top`: the processes each running service holds, read from its cgroup.
    ///
    /// From the CGROUP and not from a `ps` inside the box: the box's image need not contain one, and
    /// a distroless or `FROM scratch` service is exactly the case where "what is it running" is
    /// hardest to answer by other means.
    Top,
    /// `version`: what compose surface this build implements.
    Version,
}

/// Every compose sub-verb, in the order the help prints them. THE list: `from_verb`, the help line
/// and the usage error all read it, so a verb cannot work while being absent from what the CLI tells
/// you about itself. `systemd` shipped exactly that way, working but undocumented in both, because
/// the same list was written out three times by hand.
pub const COMPOSE_VERBS: &[(&str, ComposeAction)] = &[
    ("up", ComposeAction::Up),
    ("down", ComposeAction::Down),
    ("stop", ComposeAction::Stop),
    ("start", ComposeAction::Start),
    ("restart", ComposeAction::Restart),
    ("ps", ComposeAction::Ps),
    ("logs", ComposeAction::Logs),
    ("build", ComposeAction::Build),
    ("pull", ComposeAction::Pull),
    ("config", ComposeAction::Config),
    ("watch", ComposeAction::Watch),
    ("port", ComposeAction::Port),
    ("systemd", ComposeAction::Systemd),
    ("run", ComposeAction::Run),
    ("cp", ComposeAction::Cp),
    ("exec", ComposeAction::Exec),
    ("wait", ComposeAction::Wait),
    ("events", ComposeAction::Events),
    ("images", ComposeAction::Images),
    ("push", ComposeAction::Push),
    ("rm", ComposeAction::Rm),
    ("top", ComposeAction::Top),
    ("version", ComposeAction::Version),
    // `kill` is Docker's: at once, or the signal `-s` names. It used to be `stop` under a second
    // name, waiting each box's grace, while docs/DOCKER-COMPAT.md called it immediate.
    ("kill", ComposeAction::Kill),
    // `scale SERVICE=N...` is `up -d --no-recreate --scale` on the services it names: the parser
    // rewrites it before this table is read, and the entry keeps it in the help text.
    ("scale", ComposeAction::Up),
];

impl ComposeAction {
    /// Parse a compose sub-verb. `None` for an unknown word, so the caller can report it with the
    /// full list rather than guessing.
    pub fn from_verb(v: &str) -> Option<Self> {
        COMPOSE_VERBS
            .iter()
            .find_map(|(name, a)| (*name == v).then_some(*a))
    }
}

/// Stop every service of a stack and reap its exit sidecars. Shared by `down`, `stop` and `restart`
/// so the (subtle) sidecar-reaping rule below lives in exactly one place. Returns the service names.
///
/// Sidecar keys are `<pod>-<token>-<name>`; a teardown does not know the `up`'s token, so it clears
/// `<pod>-*-<name>` per box it stopped - NOT a blind `<pod>-*`, which would wipe a concurrent
/// same-stack run's OTHER boxes. Each `remove_file` is atomic and ENOENT-safe, so two concurrent
/// teardowns just no-op over each other.
///
/// One race remains for pure name-scoping: `down A` stops A's `migrate`, a concurrent `up B`
/// re-creates a `migrate` box, then A's reap would delete B's fresh sidecar. Closed BY CONSTRUCTION:
/// a box's sidecars are reaped ONLY if that box is no longer alive.
/// The one sentence `compose down` ends with, so its two call sites cannot drift.
///
/// ZERO IS A DIFFERENT FACT AND GETS DIFFERENT WORDS. "0 containers stopped" is honest arithmetic and a
/// poor answer: what the reader wants to know is that nothing was running, which is also the state a
/// second `down` finds. The count itself was wrong until 2026-09-12 (it was the length of the
/// SELECTION, so a stack that never started reported one box stopped); with that fixed, the zero case
/// became reachable and worth saying out loud.
pub(crate) fn print_down_summary(stopped: usize, pod_existed: bool, pod: &str) {
    let pod_note = if pod_existed {
        format!(", pod '{pod}' removed")
    } else {
        String::new()
    };
    if stopped == 0 {
        println!("compose down: nothing was running{pod_note}");
    } else {
        println!(
            "compose down: {} stopped{pod_note}",
            crate::ui::containers(stopped)
        );
    }
}

/// What a teardown was ASKED to stop, and what it ACTUALLY stopped.
///
/// A NAMED STRUCT AND NOT A `Vec`, because one list was doing two jobs and only one of them
/// honestly. MEASURED: `compose down` on a stack that was never started printed
/// `compose down: 1 box(es) stopped`, and a second `down` printed it again, because the count was the
/// length of the SELECTION - the services in the file - and the result of each `stop` was discarded.
/// A teardown script reading that line believes something was running. The reap still needs every
/// name (it must clear the sidecar of a service that had ALREADY exited, which a live-only capture
/// would miss), so the two uses are now two fields instead of one list read two ways.
pub(crate) struct Stopped {
    /// Every name in the selection: what the sidecar reap must cover.
    pub(crate) asked: Vec<String>,
    /// The names that were ALIVE when the teardown began and are gone now. This is what a message may
    /// claim was stopped. A box that died on its own in that window counts here, and that is right:
    /// it was running when the teardown started and it is not now.
    pub(crate) stopped: Vec<String>,
}

fn stop_stack(
    boxes: &[crate::compose::ComposeBox],
    selected: &[String],
    pod: &str,
    // The `-t <secs>` of this invocation, or `None` to keep each box's own `--stop-timeout`.
    grace: Option<u64>,
    deaf: DeafInit,
) -> Stopped {
    // DEPENDENTS FIRST, AND ONE LEVEL AT A TIME. Docker stops a service before the services it
    // depends on, and waits for a level to exit (or exhaust its grace) before signalling the next.
    //
    // kern signalled the whole stack at once. MEASURED with a trap that timestamps both the signal
    // and its own exit, on `a` depending on `b`: both traps fired in the same centisecond and the
    // whole `down` cost 3011 ms, which is ONE trap and not two. The consequence is not cosmetic: an
    // application writing to a database receives SIGTERM at the same instant as the database, so the
    // write it is in the middle of has nowhere to land.
    //
    // `stop` is already two-phase - it signals its batch, then waits per box - so calling it once
    // per level in reverse order is exactly the semantics, with no second mechanism. A level whose
    // boxes are already gone returns `NotRunning`, which is why the result stays best-effort.
    //
    // WHAT IT COSTS, so nobody reads a slow teardown as a hang: a five-level stack with a ten-second
    // grace can take fifty seconds to stop, and that is what Docker does with the same file.
    // THE ORDER COMES FROM THE WHOLE GRAPH, THE SET FROM THE SELECTION. `compose stop web` stops one
    // service, and the level it belongs to is still decided by every edge in the file: intersecting
    // afterwards keeps one rule instead of two.
    let names: Vec<String> = selected.to_vec();
    // OBSERVED BEFORE, not inferred after: `stop` is best-effort over a batch and returns `NotRunning`
    // for a box that was already gone, so the only way to say what this teardown stopped is to know
    // what was alive when it began.
    let was_alive: Vec<String> = names.iter().filter(|n| is_box_alive(n)).cloned().collect();
    // A SERVICE THAT HAS ALREADY EXITED IS NOT ASKED TO STOP: `stop` answers such a box with its
    // bare name, as `docker stop` does, and inside a teardown that line said nothing (MEASURED: a
    // `down` printed `home-pull-1` alone between two `stopped '...'` lines). Only a name that is not
    // running AND has an exit record is left out, so a box running without a record is still reached.
    let exited = registry::list_exited();
    for mut batch in stop_batches(boxes, &names) {
        batch.retain(|n| is_box_alive(n) || !exited.iter().any(|e| &e.name == n));
        if batch.is_empty() {
            continue;
        }
        let _ = crate::commands::inspect::stop_with_grace(&batch, false, grace, deaf);
    }
    for n in &names {
        if !is_box_alive(n) {
            registry::clear_exit_matching(&exit_key_prefix(pod), &format!("-{n}"));
        }
    }
    let stopped = was_alive.into_iter().filter(|n| !is_box_alive(n)).collect();
    Stopped {
        asked: names,
        stopped,
    }
}

/// The batches a teardown signals, in the order it signals them: dependents first, one dependency
/// level at a time, intersected with the services actually being stopped.
///
/// SPLIT OUT SO THE ORDER IS TESTABLE WITHOUT STOPPING ANYTHING. The rule is two lines and the cost
/// of getting it wrong is a database that receives SIGTERM in the same instant as the application
/// writing to it, which no test that only checks "everything stopped" can see.
///
/// A GRAPH THAT DOES NOT SORT STILL HAS TO STOP: `up` refuses a cycle, so an unsortable graph is
/// reachable only for a stack whose file changed under a running deployment. That falls back to one
/// batch with everything in it, which is what the teardown did before it had an order at all.
fn stop_batches(boxes: &[crate::compose::ComposeBox], selected: &[String]) -> Vec<Vec<String>> {
    let Ok(levels) = crate::compose::topo_levels(boxes) else {
        return vec![selected.to_vec()];
    };
    levels
        .iter()
        .rev()
        .map(|level| {
            level
                .iter()
                .filter(|n| selected.iter().any(|s| s == *n))
                .cloned()
                .collect::<Vec<String>>()
        })
        .filter(|batch| !batch.is_empty())
        .collect()
}

/// Every container port a service declares, with its protocol, from all THREE spellings.
///
/// `port:` (declared, injected as `PORT`), `expose:` (declared, the Compose spelling) and the
/// container side of each `ports:` mapping (published). They are one statement, "this service binds
/// this port in its namespace", and a reader that looks at only one of them protects only the source
/// it happened to look at: derived from `ports:` alone, the collision check saw only the services
/// that publish, which is the smaller half of a stack.
///
/// Its own function because there are now TWO readers - the collision check and the `--no-pod` relay
/// plan - and a second inline chain is how one of them later forgets `expose:`.
///
/// A malformed `ports:` spec contributes nothing here; the per-box path reports it precisely, and
/// duplicating that message from a planner would give the same file two different errors.
fn declared_container_ports(b: &crate::compose::ComposeBox) -> Vec<(u16, bool)> {
    b.port
        .map(|p| (p, false))
        .into_iter()
        .chain(b.expose.iter().copied())
        .chain(b.ports.iter().flat_map(|spec| {
            crate::ports::parse(spec)
                .unwrap_or_default()
                .into_iter()
                // One entry per box port: the IPv6 twin of a default bind is the same box port.
                .filter(|m| !m.implicit)
                .map(|m| (m.box_port, m.udp))
        }))
        .collect()
}

/// The ports a peer relay is built for under `--no-pod`: what the file declares, and for a service
/// that declares NOTHING, what its image EXPOSEs.
///
/// WHY THE IMAGE COUNTS. In Docker a peer reaches any port a container listens on, so a file almost
/// never declares the port of a `redis` or an `nginx` it only talks to from inside the stack. kern's
/// relay wiring needs a port to build a relay, and before this a segregating file (which is what
/// selects that wiring) left such a service unreachable: MEASURED on a Jetson web stack, `api1` got
/// `Connection refused` from `cache:6379` while redis listened on `0.0.0.0:6379`. The image's
/// `ExposedPorts` is the image author's statement of the same fact, and it is what a reader of the
/// file expects to work.
///
/// ONLY FOR A SERVICE THAT DECLARES NOTHING AND RUNS THE IMAGE'S OWN COMMAND, because a service that
/// declares ports has said what it listens on, and the relay count is capped per stack: folding an image's whole EXPOSE set into a
/// service the file already describes could push a stack that runs today past the cap, with a
/// refusal telling the user to declare fewer ports they never declared.
///
/// An image kern cannot read (`None`) contributes nothing, which is the behaviour before this.
pub(crate) fn relay_ports(b: &crate::compose::ComposeBox) -> Vec<(u16, bool)> {
    let declared = declared_container_ports(b);
    if !declared.is_empty() {
        return declared;
    }
    // ONLY FOR A SERVICE THAT RUNS THE IMAGE'S OWN PROCESS. `EXPOSE` describes where the image's
    // default command listens; a service that replaces `command:` or `entrypoint:` is a different
    // process on the same filesystem, a worker or a client. MEASURED on a VPS stack: a `worker` on
    // `postgres:17-alpine`, there for `psql`, took 5432 like `db`, the two relays collided ("both
    // declare that port"), and the worker could no longer reach the database. The same shape is a
    // web app and its job worker on one image, which is most stacks that have a worker.
    if !b.command.is_empty() || b.entrypoint.is_some() {
        return Vec::new();
    }
    b.image
        .as_deref()
        .and_then(image_exposed_ports)
        .unwrap_or_default()
}

/// The HOST ports a service publishes, deduplicated, in the order the file names them.
///
/// The host side, unlike [`declared_container_ports`]'s box side: what the stack claims on the
/// machine, which is what the privileged-port floor and the shift plan are about.
pub(crate) fn declared_host_ports(b: &crate::compose::ComposeBox) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for spec in &b.ports {
        for pm in crate::ports::parse(spec).unwrap_or_default() {
            if pm.host != 0 && !out.contains(&pm.host) {
                out.push(pm.host);
            }
        }
    }
    out
}

/// Fingerprint of everything that DEFINES a box, so `up` can tell a running service apart from the
/// file that describes it now.
///
/// The input is the exact argv `push_box_flags` builds plus the command: that argv IS the definition,
/// so anything that would produce a different box produces a different hash, and anything that would
/// not (comments, key order inside a mapping, a field kern ignores) does not. Deriving it from the
/// argv instead of from the YAML text is what keeps it from firing on cosmetic edits.
///
/// FNV-1a 64: deterministic, allocation-free over the input, no dependency. This is an
/// equality check between two runs of the SAME binary, not a security boundary - collisions here
/// would mean a missed recreate, not a trust decision, and no adversary chooses the input.
fn definition_hash(b: &crate::compose::ComposeBox) -> String {
    // A `build:`-only service is hashed under the tag its build gets. This runs BEFORE the builds of
    // an `up`, when that service has no image yet, while the launch recorded the hash WITH the tag:
    // the two never matched, and every `up` recreated the service (reported on a real stack, where
    // Docker left it running).
    let tagged;
    let b = if b.image.is_none() && b.build.is_some() {
        let mut c = b.clone();
        c.image = Some(synthesized_build_tag(&b.name));
        tagged = c;
        &tagged
    } else {
        b
    };
    let mut cmd = std::process::Command::new("kern");
    b.push_box_flags(&mut cmd);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |bytes: &[u8]| {
        for byte in bytes {
            h ^= u64::from(*byte);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for a in cmd.get_args() {
        eat(a.as_encoded_bytes());
        eat(&[0]); // separator: `["ab","c"]` must not hash like `["a","bc"]`
    }
    for c in &b.command {
        eat(c.as_bytes());
        eat(&[0]);
    }
    // AND, FOR A SERVICE BUILT HERE, WHAT ITS IMAGE IS: the layer list, read from the local store
    // only. A rebuild that changed the image changes the hash, so `up --build` recreates the service
    // as Docker does when the image ID moves, and a rebuild that changed nothing leaves it running.
    if b.build.is_some() {
        if let Some(img) = b.image.as_deref() {
            if let Ok((layers, _)) = resolve_image_depth(img, 0, PullPolicy::Never) {
                eat(b"\0image\0");
                for l in &layers {
                    eat(l.as_bytes());
                    eat(&[0]);
                }
            }
        }
    }
    format!("{h:016x}")
}

/// What `up` must do with a service that is ALREADY running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reconcile {
    /// Running and still matches the file: leave it alone.
    UpToDate,
    /// Running but the file changed since: stop it so the launch loop recreates it.
    Recreate,
}

/// `a.b.c.d:port` or `[v6]:port` from a published mapping's host side, which is the shape `docker
/// port` prints and the shape a caller substitutes straight into a URL.
fn published_address(m: &kern_isolation::PortMap) -> String {
    crate::ports::host_side(m)
}

/// The one mapping a caller means by a bare container port.
///
/// TCP FIRST, THEN UDP, AND NEVER BOTH: two protocols can legitimately share one box port, and
/// printing two lines would break the `addr=$(kern port …)` shape this exists to serve. TCP is the
/// default protocol of a `ports:` entry, so it is the one a caller means when they did not say.
fn published_mapping(
    published: &[kern_isolation::PortMap],
    want_port: u16,
) -> Option<&kern_isolation::PortMap> {
    published
        .iter()
        .find(|m| m.box_port == want_port && !m.udp)
        .or_else(|| published.iter().find(|m| m.box_port == want_port))
}

/// A container port as a caller wrote it, `8080` or `8080/udp`, validated BEFORE anything is looked
/// up so a typo is named as a typo instead of reported as "not published", which would send the
/// reader to the wrong file.
fn parse_container_port(want: &str) -> Result<(u16, Option<bool>), Error> {
    let (num, proto) = match want.split_once('/') {
        Some((n, "tcp")) => (n, Some(false)),
        Some((n, "udp")) => (n, Some(true)),
        Some((_, other)) => {
            return Err(Error::Cli(format!(
                "'{other}' is not a protocol; write <port>, <port>/tcp or <port>/udp"
            )))
        }
        None => (want, None),
    };
    match num.parse::<u16>() {
        Ok(p) if p > 0 => Ok((p, proto)),
        _ => Err(Error::Cli(format!(
            "'{want}' is not a container port; it must be a number in 1..=65535"
        ))),
    }
}

/// `kern port <box> [<container-port>[/tcp|/udp]]`: what the host serves for a running box's port.
///
/// IT EXISTS BECAUSE THE COMPOSE FORM DID AND THE BARE ONE DID NOT. `kern compose <file> port <svc>
/// <port>` has answered this for a stack for some time, and `kern port <box> <port>` - the shape
/// `docker port` has, and the shape a script reaching for ONE box writes - was `unknown command
/// 'port'`. A tool that can answer a question for a stack and not for a box is not answering the
/// question, it is answering a question about compose.
///
/// READ FROM THE RUNNING BOX, never from a file or a flag: the registry entry says what was actually
/// bound, and the exit code is as much the contract as the output, so every "no answer" path is an
/// `Err` rather than an empty line with status 0.
///
/// With no port, EVERY mapping is listed in Docker's `<box>/<proto> -> <host addr>` form, which is a
/// different question ("what does this serve?") with a different shape of answer.
pub fn port(name: &str, want: Option<&str>) -> Result<(), Error> {
    // Parsed first, so `kern port web notaport` is a usage error whether or not `web` is running.
    let wanted = want.map(parse_container_port).transpose()?;
    let Some(inst) = registry::find(name) else {
        return Err(Error::NotRunning(format!(
            "no running box '{name}' - `kern ps` lists them"
        )));
    };
    let published = crate::ports::parse_display_list(&inst.ports);
    if published.is_empty() {
        return Err(Error::NotRunning(format!(
            "container '{name}' publishes no ports: they are given when it starts, `kern run -p \
             8080:80 ...`"
        )));
    }
    let Some((want_port, want_udp)) = wanted else {
        // Docker's listing form, ordered as the box recorded it.
        for m in &published {
            println!(
                "{}/{} -> {}",
                m.box_port,
                if m.udp { "udp" } else { "tcp" },
                published_address(m)
            );
        }
        return Ok(());
    };
    // An explicit `/tcp` or `/udp` is a NARROWING and is honoured exactly: asking for `53/udp` and
    // being handed the TCP mapping would be a wrong answer dressed as a helpful one.
    let hit = match want_udp {
        Some(udp) => published
            .iter()
            .find(|m| m.box_port == want_port && m.udp == udp),
        None => published_mapping(&published, want_port),
    };
    let Some(m) = hit else {
        let have: Vec<String> = published
            .iter()
            .map(|m| format!("{}/{}", m.box_port, if m.udp { "udp" } else { "tcp" }))
            .collect();
        // `want.unwrap_or_default()` would print an empty string here, but this arm is only reached
        // when `wanted` was `Some`, which only happens when `want` was: echo back exactly what was
        // typed, protocol suffix included.
        return Err(Error::NotRunning(format!(
            "container port {} is not published by '{name}' (`kern port {name}`); it publishes: {}",
            want.unwrap_or_default(),
            have.join(", ")
        )));
    };
    // EVERY BINDING OF THAT PORT, one per line, as `docker port <c> 80` prints them (measured:
    // `0.0.0.0:32768` then `[::]:32768`). A default bind is two of them now, and printing one hid
    // the IPv6 half from a script that reads both.
    for b in published
        .iter()
        .filter(|b| b.box_port == m.box_port && b.udp == m.udp)
    {
        println!("{}", published_address(b));
    }
    Ok(())
}

/// `compose config`'s views and output, Docker's flags of that verb (`docker compose config
/// --help`). `--services`, `-q` and `--format` travel in the fields `ps` shares; `--volumes` is
/// `remove_volumes`, which is the same spelling `down -v` takes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigFlags {
    pub images: bool,
    pub networks: bool,
    pub profiles: bool,
    pub environment: bool,
    pub variables: bool,
    pub no_interpolate: bool,
    /// `--hash <services>`: `*` or a comma-separated list.
    pub hash: Option<String>,
    /// `-o/--output <file>`: write the answer there instead of stdout.
    pub output: Option<String>,
}

/// WHERE A COMPOSE INVOCATION'S FILE LIST CAME FROM, decided once by the CLI.
///
/// Two behaviours of Docker's depend on it, and reading it from one value keeps them from being
/// derived twice from different evidence. MEASURED on Docker Compose 2.40.3:
///
///  * The working directory's `.env` configures a run that NAMED NO FILE, and its values win over
///    the project `.env` for interpolation: from a directory holding `.env` with `X=from-cwd-env`,
///    a file two levels up whose own `.env` says `X=from-parent-env` interpolated `from-cwd-env`
///    (discovered, and through `COMPOSE_FILE`), and `from-parent-env` under `-f`.
///  * The default override is not loaded when the list came from `COMPOSE_FILE`, whether the shell or
///    the `.env` set it: setting it declares the exact list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComposeFilesFrom {
    /// Named on the command line (`kern compose <file>`, `-f` through the shim).
    #[default]
    Named,
    /// `COMPOSE_FILE`, from the environment or from the working directory's `.env`.
    ComposeFileVar,
    /// Found by looking in the working directory and its parents.
    Discovered,
}

/// `up --force-recreate` / `up --no-recreate`: the two ways a caller overrides the comparison.
///
/// THE COMPARISON IS THE DEFAULT AND IS USUALLY RIGHT, so both of these exist for the cases where the
/// caller knows something the fingerprint cannot see. `--force-recreate` is the one a deploy script
/// reaches for after writing a file the definition does not hash (a bind-mounted config, a secret, a
/// token another step injected); `--no-recreate` is the one that says "bring up what is missing and
/// touch nothing that is running", which is how a stack is extended without disturbing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecreatePolicy {
    /// Compare the definition fingerprint: recreate what changed, leave what did not. Docker's
    /// default, and kern's.
    #[default]
    OnDrift,
    /// `--force-recreate`: recreate every running service, whether or not its definition moved.
    Always,
    /// `--no-recreate`: leave every running service alone, even one whose definition moved.
    Never,
}

/// Decide, for one running service, whether the file still describes it.
///
/// A box registered by an older kern (or started outside compose) carries no fingerprint. Treating
/// that as "changed" would recreate it on every `up` forever; treating it as "up to date" is the
/// conservative choice and costs at most one missed recreate, after which the box carries a
/// fingerprint and behaves normally.
///
/// THE POLICY IS CHECKED BEFORE THE FINGERPRINT, and both overrides are total: neither consults the
/// hash, so neither can be defeated by a box that carries none.
fn reconcile_decision(
    running: &registry::Instance,
    want: &str,
    policy: RecreatePolicy,
) -> Reconcile {
    match policy {
        RecreatePolicy::Always => Reconcile::Recreate,
        RecreatePolicy::Never => Reconcile::UpToDate,
        RecreatePolicy::OnDrift => {
            if running.def_hash.is_empty() || running.def_hash == want {
                Reconcile::UpToDate
            } else {
                Reconcile::Recreate
            }
        }
    }
}

/// Reject, BEFORE anything starts, the conflicts a shared network namespace makes inevitable.
///
/// A pod is one net ns, so several properties that read as per-service in the file are in fact
/// pod-global. Each produces either a CONFLICT (two services declare incompatible values, and which
/// one wins depends on start order) or a silent INHERITANCE (one declares, all receive). This checks
/// the first kind; the second is announced at bring-up.
///
/// The generalisation matters more than any single case: the internal-port clash was found only
/// because a test's premise was tested, and it is one member of a class, not a special case.
///
/// The gate lives HERE, not at the call sites. It used to be written at each of them, and they drifted
/// exactly as that always ends: `up` gated it, `systemd` ran it ungated, and `config` (the verb whose
/// whole job is answering "will this come up?") did not run it at all, so a stack that `up` refused
/// was reported clean by the dry run. One statement of the rule, three callers that cannot restate it
/// differently.
///
/// Not gated on `use_pod`'s third term (`any(in_pod_network)`) on purpose: services on the HOST network share
/// the host's namespace, so their internal ports collide just as surely. `use_pod` answers "create a
/// pod?", this answers "can these ports coexist?" - different questions that happen to share two terms.
/// Refuse a stack whose profiles resolve to HOST DEVICE NODES, unless the person running it said so
/// on the command line.
///
/// EVERY OTHER PROFILE KIND NARROWS. The file names a want, `kern.toml` holds the grant, and the local
/// grant is a ceiling: a downloaded compose file naming `x-kern-vdisk: scratch` cannot get more than
/// this host's `scratch` allows, whatever its author meant. "The local one wins" is the conservative
/// answer there by construction, because local is the smaller of the two authorities.
///
/// A `vgpio` PROFILE DOES NOT NARROW, and that is the whole reason this exists. Its resolution is a
/// device, not a bound, and there is no ordering on device nodes: `/dev/gpiochip0` is not a smaller
/// `/dev/gpiochip1`. One host's `leds` may be an LED; another's may be a relay board or a motor
/// controller. There is no direction in which taking the local grant is the safe one.
///
/// SO THE GATE IS ON THE PROPERTY, not on a list of kinds: does this profile resolve to a host path?
/// A future kind that also resolves to hardware inherits this without anyone remembering to add it.
///
/// NOT GATED OUTSIDE COMPOSE, and the reason is the root of trust rather than who typed the command.
/// `kern box vgpio:leds` is ungated, and so is a profile reached from `kern.toml` by any other route,
/// because `kern.toml` IS the authority on what a name grants in this model. "The person typed it"
/// would be the wrong reason: it breaks the day somebody proposes reading profiles from a system
/// directory or a package, where nobody typed anything.
///
/// The acknowledgement is UNFORGEABLE BY THE FILE: `--allow-device-grants` is a command-line flag, so
/// the author of a downloaded stack cannot put it in the YAML. It is not a prompt, because kern has
/// none and adding one for this would be a worse trade: the person typing the flag has read what
/// `kern compose <file> config` printed, which names the exact devices.
/// The dry-run rule has exactly ONE declared exception, and this array is what keeps it at one.
///
/// The rule is that `kern compose <file> config` refuses whatever the bring-up refuses, because a dry
/// run that disagrees is worse than none: it is the output people trust before committing a file.
/// Device grants are the exception, for the reason spelled out on [`device_grant_problem`].
///
/// AN EXCEPTION IS ONLY USEFUL WHILE THERE IS ONE. A second turns the rule into "usually", and a rule
/// with several exceptions stops applying itself. A test asserts this array's LENGTH, so adding the
/// second is a decision somebody makes on purpose rather than a precedent they inherit.
const DRY_RUN_REFUSAL_EXCEPTIONS: [&str; 1] = ["device grants (config reports, bring-up refuses)"];

/// The problem text, or `None` when there is none. Callers decide what to DO with it, and they do
/// not agree on purpose: a bring-up refuses, and `config` only reports.
///
/// `config` MAY NOT REFUSE THIS ONE, and it is the single exception to the rule that a dry run
/// rejects whatever the bring-up rejects. The refusal tells the reader to run `config` to see which
/// devices a name reaches, so a `config` that refused would make its own advice circular, and the
/// flag is meant to be passed by somebody who has READ that output. A verb that starts nothing can
/// state the verdict without enforcing it.
/// Is a persistent device grant recorded in the operator's OWN `kern.toml`?
///
/// READ FROM THE DEFAULT CONFIG ONLY, and that is the security property rather than a detail. The
/// native stack format lets a file point at its own config (`config = "bundled.toml"`), so a bundle
/// downloaded from anywhere could otherwise ship a `kern.toml` that sets `allow_device_grants = true`
/// and grant itself the hardware the gate exists to withhold. `load(None)` resolves the operator's
/// config (or `KERN_CONFIG`, which is equally theirs and equally outside the file), and nothing a
/// compose file says can redirect it.
///
/// A config that cannot be read is NOT a grant: an unreadable or malformed file answers `false`, so
/// the gate stays closed. Failing open here would make a corrupt config a permission.
/// The host's publish policy: which address a `-p`/`ports:` spec binds, and whether it OVERRIDES a
/// spec that named one.
///
/// READ FROM THE DEFAULT CONFIG ONLY, never from a `--config` path a compose file chose, for exactly
/// the reason `device_grants_allowed_by_config` is: a stack obtained from anywhere must not be able
/// to decide where the host listens by shipping its own `kern.toml`.
///
/// A CEILING, NOT A DEFAULT, and the distinction is the whole value of the key. An operator who sets
/// `publish_bind = "127.0.0.1"` is saying "nothing on this host is published beyond loopback"; a
/// policy that any file could defeat by writing `0.0.0.0:8080:80` would not be a policy at all. It is
/// never silent: the caller names how many specs it narrowed and what they had asked for.
///
/// `None` means the shipped behaviour, which is Docker's: bind every interface when the spec says
/// nothing, and honour an explicit address exactly as written.
/// `Err` carries the config's own error text; the CALLER decides what to do with it, and the only
/// correct choice is the narrow one.
///
/// AN UNREADABLE CONFIG MUST NOT MEAN "PUBLISH ON EVERY INTERFACE". The first version of this
/// function answered `None` on any error, which fell back to the shipped Docker default: a typo in
/// `kern.toml` therefore WIDENED every published port on the host, silently. MEASURED: with a config
/// holding `publish_bind = "1.2.3.4"`, `kern config list` refused it by line and `kern box` started
/// and bound `0.0.0.0` without a word. An absent config is not this case and never was: `load`
/// returns the defaults for a file that does not exist, so an `Err` here is always a file the
/// operator wrote and kern could not read.
pub(crate) fn publish_policy() -> Result<Option<std::net::IpAddr>, String> {
    let cfg = crate::config::load_cached(None)?;
    Ok(match cfg.kern.publish_bind.as_deref() {
        Some("127.0.0.1") => Some(crate::ports::LOOPBACK_IP),
        Some("0.0.0.0") => Some(crate::ports::PUBLISH_DEFAULT_IP),
        // Absent: the shipped behaviour, which is Docker's. A value the parser refuses never reaches
        // here, because `load` fails first and this returns `Err`.
        _ => None,
    })
}

/// Apply [`publish_policy`] to a parsed spec list, returning how many maps it moved.
///
/// SEPARATED FROM THE POLICY LOOKUP so the decision can be asserted without a `kern.toml` on disk:
/// a function that both reads the filesystem and rewrites its argument can be checked by nothing.
///
/// BOTH FAMILIES ARE HELD TO IT: an IPv4 map takes the policy address and an IPv6 one takes its twin
/// (`127.0.0.1` -> `::1`, `0.0.0.0` -> `::`), so a loopback policy cannot be walked around through
/// `[::]:8080:80`. The count is of the specs the operator could have written, so a default bind's
/// IPv6 twin moving with its IPv4 half is not counted twice.
pub(crate) fn apply_publish_policy(
    ports: &mut [kern_isolation::PortMap],
    policy: Option<std::net::IpAddr>,
) -> usize {
    let Some(ip) = policy else {
        return 0;
    };
    let v6 = crate::ports::ipv6_twin(ip);
    let mut moved = 0;
    for p in ports.iter_mut() {
        let want = if p.bind.is_ipv6() {
            v6.unwrap_or(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        } else {
            ip
        };
        if p.bind != want {
            p.bind = want;
            if !p.implicit {
                moved += 1;
            }
        }
    }
    moved
}

/// Whether a published port kern cannot bind is moved or refused.
pub(crate) fn privileged_port_policy() -> Result<bool, String> {
    let cfg = crate::config::load_cached(None)?;
    // Absent means shift, which is what makes a file written for Docker run here at all.
    Ok(cfg.kern.privileged_port.as_deref() != Some("refuse"))
}

/// The port a privileged one is moved to. `80` becomes `8080`, `443` becomes `8443`, `53` becomes
/// `8053`: the conventional alternative for every port people actually publish, from one rule.
const PRIVILEGED_PORT_SHIFT: u16 = 8000;

/// Move every published host port below `floor` to one above it, returning `(from, to)` per port.
///
/// SEPARATED FROM THE POLICY LOOKUP for [`apply_publish_policy`]'s reason: a function that both
/// reads a config and rewrites its argument can be asserted by nothing.
///
/// KEYED BY THE PORT AND NOT BY THE ENTRY, so `53/tcp` and `53/udp` move together. A file that
/// publishes both and got two different host ports would be broken in a way that is very hard to
/// see: the DNS sample in Docker's own examples publishes exactly that pair.
///
/// A SHIFT NEVER LANDS ON A PORT THE SAME BOX ALREADY CLAIMS. Without that, a file publishing `80`
/// and `8080` would end with two entries on `8080`, and the second bind would fail with
/// `EADDRINUSE` blamed on some other process.
pub(crate) fn shift_privileged_ports(
    ports: &mut [kern_isolation::PortMap],
    floor: u16,
) -> Vec<(u16, u16)> {
    // Host port 0 is "the kernel picks", always an unprivileged one: never moved.
    let mut low: Vec<u16> = ports
        .iter()
        .map(|p| p.host)
        .filter(|h| *h != 0 && *h < floor)
        .collect();
    low.sort_unstable();
    low.dedup();
    let mut taken: std::collections::HashSet<u16> = ports
        .iter()
        .map(|p| p.host)
        .filter(|h| *h >= floor)
        .collect();
    let mut plan: Vec<(u16, u16)> = Vec::new();
    for from in low {
        let mut to = from.saturating_add(PRIVILEGED_PORT_SHIFT);
        while (to < floor || taken.contains(&to)) && to < u16::MAX {
            to = to.saturating_add(1);
        }
        if to < floor || taken.contains(&to) {
            // Nothing free above the floor at all. Left alone, so the bind fails and says so
            // rather than this quietly producing a duplicate.
            continue;
        }
        taken.insert(to);
        plan.push((from, to));
    }
    // Every `from` is below the floor and every `to` is at or above it, so a port moved here can
    // never match another `from` and be moved twice.
    for p in ports.iter_mut() {
        if let Some((_, to)) = plan.iter().find(|(f, _)| *f == p.host) {
            p.host = *to;
        }
    }
    plan
}

/// Re-spell one published port spec with new host ports, keeping everything the operator wrote.
///
/// THE BIND ADDRESS IS COPIED AS TEXT, never rebuilt from the parsed value. `crate::ports::parse`
/// fills in a DEFAULT address for a spec that names none, and that default is the operator's
/// `publish` policy at the box, so emitting `0.0.0.0:8080:80` for a file that said `80:80` would
/// silently overrule a configured `publish = "127.0.0.1"`. Copying the written prefix (present or
/// absent) leaves that decision exactly where it was.
///
/// `hosts` is one port per `PortMap` the spec expands to, in order, so a range spec becomes one spec
/// per element - the only way to say "these three moved and that one did not" in this syntax.
fn respell_port_spec(spec: &str, hosts: &[u16]) -> Option<Vec<String>> {
    let pms = crate::ports::parse(spec)?;
    if pms.len() != hosts.len() {
        return None;
    }
    let (head, proto) = match spec.rsplit_once('/') {
        Some((h, p)) if p.eq_ignore_ascii_case("udp") || p.eq_ignore_ascii_case("tcp") => {
            (h, format!("/{p}"))
        }
        _ => (spec, String::new()),
    };
    // Everything before the last two fields is the address as written (`[::1]`, `0.0.0.0`, or
    // nothing), copied as text; no address means the caller's policy decides, and it must keep
    // deciding.
    let ip = match head.rsplitn(3, ':').nth(2) {
        Some(ip) => format!("{ip}:"),
        None => String::new(),
    };
    // One respelled spec per WRITTEN mapping: the IPv6 twin of a default bind is re-created by the
    // parser from the respelled spec, so emitting it too would publish it twice.
    Some(
        pms.iter()
            .zip(hosts)
            .filter(|(pm, _)| !pm.implicit)
            .map(|(pm, host)| format!("{ip}{host}:{}{proto}", pm.box_port))
            .collect(),
    )
}

/// Move every privileged host port in the STACK to one kern can bind, as ONE plan.
///
/// Returns `(service, from, to)` per port moved, and rewrites the services' `ports:` in place.
///
/// ONE PLAN FOR THE WHOLE STACK, because the per-box shift cannot see its peers and that is a
/// MEASURED failure, not a theoretical one: a file where `web` publishes `80` and `other` publishes
/// `8080` starts `other` on 8080, moves `web`'s 80 onto 8080, and kills `web` with
/// `cannot publish host port 8080: Address already in use (os error 98)` - a message that names
/// neither the shift nor the service it collided with. Each box was avoiding only its OWN ports, so
/// every box independently picked the same conventional target.
///
/// Run before anything starts, so `config` and `up` report the same plan and neither can start half
/// a stack. A port at or above the floor is untouched, and a spec that does not parse is left for
/// the validation that already reports it.
pub(crate) fn shift_privileged_ports_across(
    boxes: &mut [crate::compose::ComposeBox],
    floor: u16,
) -> Vec<(String, u16, u16)> {
    // Every published PortMap in the stack, flattened, remembering where each came from.
    let mut all: Vec<kern_isolation::PortMap> = Vec::new();
    let mut origin: Vec<(usize, usize)> = Vec::new();
    for (bi, b) in boxes.iter().enumerate() {
        for (si, spec) in b.ports.iter().enumerate() {
            let Some(pms) = crate::ports::parse(spec) else {
                continue;
            };
            for pm in pms {
                all.push(pm);
                origin.push((bi, si));
            }
        }
    }
    let before: Vec<u16> = all.iter().map(|p| p.host).collect();
    let plan = shift_privileged_ports(&mut all, floor);
    if plan.is_empty() {
        return Vec::new();
    }
    // Group the new host ports back by (service, spec), then re-spell only the specs that moved.
    let mut moves: Vec<(String, u16, u16)> = Vec::new();
    let mut rewrites: std::collections::BTreeMap<(usize, usize), Vec<u16>> =
        std::collections::BTreeMap::new();
    let mut changed: std::collections::BTreeSet<(usize, usize)> = std::collections::BTreeSet::new();
    for (i, pm) in all.iter().enumerate() {
        let key = origin[i];
        rewrites.entry(key).or_default().push(pm.host);
        if pm.host != before[i] {
            changed.insert(key);
            let service = boxes[key.0].service_name().to_string();
            let mv = (service, before[i], pm.host);
            if !moves.contains(&mv) {
                moves.push(mv);
            }
        }
    }
    for (key, hosts) in rewrites {
        if !changed.contains(&key) {
            continue;
        }
        let (bi, si) = key;
        let Some(new_specs) = respell_port_spec(&boxes[bi].ports[si], &hosts) else {
            continue;
        };
        // The spec at `si` becomes the first, and any extra elements are appended: the indices of
        // the specs still to be visited must not move under this loop.
        let mut it = new_specs.into_iter();
        if let Some(first) = it.next() {
            boxes[bi].ports[si] = first;
        }
        let extra: Vec<String> = it.collect();
        boxes[bi].ports.extend(extra);
    }
    moves
}

/// The memory ceiling policy for a `kern compose` stack: `(operator_ceiling, host_ram)`.
///
/// FAIL-CLOSED ON A BROKEN CONFIG, for [`publish_policy`]'s reason and with the same asymmetry: an
/// unreadable `kern.toml` must not silently WIDEN what a service may take, so a config that will not
/// parse falls back to the historic `kern box` default and says so. The two wrong answers are not
/// symmetric, and only one of them lets a downloaded file take the machine.
pub(crate) fn compose_memory_policy() -> (Option<u64>, Option<u64>) {
    let loaded = crate::config::load_cached(None);
    if let Err(e) = &loaded {
        eprintln!(
            "kern: warning: {e}; compose services fall back to the {} MiB box default rather than \
             the host's RAM (an unreadable config must not widen a limit)",
            kern_isolation::DEFAULT_MEMORY_MAX / (1024 * 1024)
        );
    }
    let ceiling = compose_memory_ceiling(
        loaded
            .as_ref()
            .map(|c| c.kern.compose_memory_max.as_deref())
            .map_err(|_| ()),
    );
    (ceiling, host_meminfo_bytes("MemTotal:"))
}

/// The ceiling itself, given what the config said: `Ok(Some(text))` the key, `Ok(None)` no key,
/// `Err(())` a config that would not load.
///
/// SEPARATED FROM THE READ, exactly as `apply_publish_policy` is separated from `publish_policy`:
/// the fail-closed arm is the one that matters most and a function that reads the filesystem can be
/// asserted by nothing short of writing a `kern.toml` into the developer's own home.
pub(crate) fn compose_memory_ceiling(configured: Result<Option<&str>, ()>) -> Option<u64> {
    match configured {
        Ok(None) => None,
        // A VALUE THE PARSER CANNOT READ IS TREATED LIKE A CONFIG THAT WILL NOT LOAD, and that is
        // not belt-and-braces for its own sake: `v.and_then(parse)` reads an unparseable ceiling as
        // "no ceiling", which is the fail-OPEN shape one layer down from the arm below. The config
        // validator refuses such a value at load today, so this arm is unreachable through the
        // shipped path - and an unreachable arm that answers "uncapped" is one refactor away from
        // being the bug.
        Ok(Some(v)) => {
            Some(kern_common::parse_binary_size(v).unwrap_or(kern_isolation::DEFAULT_MEMORY_MAX))
        }
        // FAIL-CLOSED. The two wrong answers are not symmetric: falling back to the historic box
        // default costs a service that needed more an error naming a cap, while falling through to
        // "no ceiling" would let a typo in `kern.toml` hand every stack on the machine the whole of
        // its RAM, silently. The same asymmetry `publish_policy` is built on.
        Err(()) => Some(kern_isolation::DEFAULT_MEMORY_MAX),
    }
}

/// The `--memory` value one service gets, given what its file asked for and the policy.
///
/// A FUNCTION TAKING BOTH INPUTS, so the decision can be asserted without a `kern.toml` on disk and
/// without a particular machine's RAM. `None` means "pass no `--memory`", which leaves the box on
/// its own default - the answer when neither the file nor the operator nor `/proc/meminfo` said
/// anything, and the behaviour kern shipped before, so a host that cannot be read never fails in a
/// NEW way.
///
/// THE CEILING WINS OVER A LARGER `mem_limit:`, which is what makes it a policy rather than a
/// suggestion: a compose file is frequently something downloaded, and a limit a downloaded file can
/// raise by writing a bigger number limits nothing. It never RAISES a smaller `mem_limit:` - a
/// service that asked for less is asking for less than the operator allows, which is allowed.
/// The swap allowance a compose service gets, which until now was ZERO and is the difference that
/// kills a workload silently.
///
/// MEASURED ON THREE RUNTIMES, the same file, the same question:
///
/// ```text
///                                  Docker 29.6.2   podman 4.9.3   kern (before)
///   no memory key at all            max / max       max / max      hostRAM / 0
///   mem_limit: 256m                 256m / 256m     256m / 256m    256m / 0
/// ```
///
/// THE PREMISE OF THE OLD CHOICE WAS FALSE. `memory.swap.max = 0` was taken as "stricter and said
/// so", on the belief that a rootless runtime had to. podman is rootless and gives `max`/`max`, so
/// it did not have to; and kern's own ceiling is the host's RAM, not a small number, so the box was
/// not bounded either. Not strict, not Docker, and with no warning: a service that would have
/// swapped and survived under both references was OOM-killed here at the host's RAM, and nothing
/// at `config` said a word.
///
/// THE RULES, each one the measured behaviour of the two references:
///
///  * `memswap_limit` written: untouched. The parser already turned Docker's TOTAL into the v2
///    swap-only figure by subtraction, with Docker's two refusals copied.
///  * `mem_limit` written and no `memswap_limit`: the allowance equals the limit, so the service
///    gets the same 2x total Docker gives it. A file tuned against Docker's behaviour keeps it.
///  * nothing written: the host's own `SwapTotal`, which is the same decision the BUILD path already
///    took for the same measured reason, and grants no more than the machine has.
///
/// A host with no swap gets no flag: there is nothing to allow, and writing 0 would restate the
/// defect this closes.
pub(crate) fn service_swap_allowance(
    declared_memswap: Option<&str>,
    file_asked_memory: Option<&str>,
    host_swap: Option<u64>,
) -> Option<String> {
    if declared_memswap.is_some() {
        return None; // the file said it; the parser has already converted it
    }
    if let Some(asked) = file_asked_memory {
        // Docker's own pairing: `mem_limit` alone means memory AND an equal swap allowance.
        // An unparseable value is left alone rather than guessed at, exactly as the ceiling does.
        return kern_common::parse_binary_size(asked).map(|b| b.to_string());
    }
    host_swap.filter(|s| *s > 0).map(|s| s.to_string())
}

pub(crate) fn service_memory_cap(
    asked: Option<&str>,
    ceiling: Option<u64>,
    host_ram: Option<u64>,
) -> Option<String> {
    match asked {
        // The file asked for nothing: the operator's ceiling, else the machine's own RAM. Docker
        // imposes no limit on such a service and the machine is what bounds it, so this is the same
        // bound with the failure kept attributable to the box's own cgroup.
        None => ceiling.or(host_ram).map(|v| v.to_string()),
        Some(a) => match (kern_common::parse_binary_size(a), ceiling) {
            // The file asked and the operator caps it: the smaller of the two.
            (Some(bytes), Some(c)) => Some(bytes.min(c).to_string()),
            // Either no ceiling, or a `mem_limit:` KERN COULD NOT PARSE. Both forward the file's own
            // text verbatim, and the second case is the reason this is not written as one `min`:
            // substituting the ceiling for an unparseable value would swallow the typo and start the
            // service on a limit nobody wrote. Forwarded, the box's flag parser refuses it and names
            // it, which is a better error than anything this function could invent.
            _ => Some(a.to_string()),
        },
    }
}

/// Did the ceiling actually change what this service gets? Compared by VALUE, never by text.
///
/// `"32m"` and `"33554432"` are the same limit written two ways, and a check on the strings reports
/// every service in the stack as capped the moment a ceiling exists. A service the file left unset
/// (`before == None`) DID move: it would have had the host's RAM.
pub(crate) fn ceiling_moved(before: Option<&str>, after: &Option<String>) -> bool {
    let Some(after) = after.as_deref().and_then(kern_common::parse_binary_size) else {
        return false;
    };
    match before.and_then(kern_common::parse_binary_size) {
        Some(b) => after < b,
        // Nothing was written, so the ceiling decided the number: that is a move worth naming.
        None => true,
    }
}

/// The sentence an operator ceiling owes the reader, or `None` when it owes none.
///
/// NEVER SILENT WHEN IT BINDS, and silent otherwise. Without `[kern] compose_memory_max` a service
/// gets the machine's own RAM, which is what bounds it under Docker too, so there is no difference
/// to report and a line on every stack would be noise on 243 of 259 real files. With the key set,
/// the ceiling can be LOWER than a `mem_limit:` the file wrote, and a limit silently replaced by a
/// smaller one is exactly the shape that gets diagnosed as "the service is flaky" for a week.
///
/// The same rule `publish_bind` follows: a policy that overrides the file announces what it moved.
pub(crate) fn memory_ceiling_note(capped: &[&str], ceiling_bytes: u64) -> Option<String> {
    if capped.is_empty() {
        return None;
    }
    Some(format!(
        "`[kern] compose_memory_max` caps compose services at {} MiB, so {} under that rather \
         than under what the file asks for: {}. Over it a service is OOM-killed (exit 137) against \
         its own cgroup, not slowed down. Raise or remove the key to give a service more; a bigger \
         `mem_limit:` cannot, by design",
        ceiling_bytes / (1024 * 1024),
        // The VERB comes with the noun: "so this service runs under that" / "so these services run
        // under that". Split across the format string it read "so this service run".
        if capped.len() == 1 {
            "this service runs"
        } else {
            "these services run"
        },
        crate::compose::name_list(capped)
    ))
}

fn device_grants_allowed_by_config() -> bool {
    match crate::config::load_cached(None) {
        Ok(cfg) => cfg.kern.allow_device_grants,
        Err(_) => false,
    }
}

/// `allow_gpu_grants` from the operator's own config: the same reader and the same rule as
/// [`device_grants_allowed_by_config`] (the default config only, fail-closed when it does not
/// parse), for the narrower key.
fn gpu_grants_allowed_by_config() -> bool {
    match crate::config::load_cached(None) {
        Ok(cfg) => cfg.kern.allow_gpu_grants,
        Err(_) => false,
    }
}

/// What the operator has granted compose files: every host device, or GPUs only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Grants {
    /// `--allow-device-grants` or `allow_device_grants`: every device a file asks for.
    pub(crate) all: bool,
    /// `allow_gpu_grants`: the GPU requests only (`gpus:`, a `deploy` reservation, `runtime:
    /// nvidia`, CDI names of the `nvidia.com/gpu` class), never `devices:` nodes or profiles.
    pub(crate) gpus: bool,
}

/// Is every CDI name in a service's `--device` list a GPU (`nvidia.com/gpu=...`)? The list is the
/// comma-joined one `add_cdi_names` builds. A name of any other class (`vendor.com/fpga=0`) is not
/// what `allow_gpu_grants` covers.
fn cdi_names_are_all_gpus(names: &str) -> bool {
    names.split(',').map(str::trim).all(|n| {
        n.strip_prefix("nvidia.com/gpu=")
            .is_some_and(|rest| !rest.is_empty())
    })
}

/// Has the OPERATOR granted `privileged: true` to compose files, on the command line or in their
/// own config?
///
/// NEVER THE COMPOSE FILE, and never a config a compose file named: the same rule as
/// [`device_grants_allowed_by_config`], for the same reason. `privileged: true` relaxes the seccomp
/// filter, and a filter a downloaded file can switch off is not a filter.
///
/// FAIL-CLOSED ON AN UNREADABLE CONFIG, which is the only safe direction for a grant: a file that
/// will not parse must not be read as permission.
fn privileged_allowed_by_config() -> bool {
    match crate::config::load_cached(None) {
        Ok(cfg) => cfg.kern.compose_privileged,
        Err(_) => false,
    }
}

/// Apply the operator's decision to every service that asked for `privileged: true`, and return the
/// sentence the stack is owed.
///
/// TAKES THE GRANT AS AN ARGUMENT AND CLEARS THE FIELD ITSELF, so `push_box_flags` has nothing to
/// decide: a flag that is emitted from a field which one caller sets and another might not clear is
/// how a grant comes to be applied where nobody asked for it. After this runs, `privileged` is true
/// only where it was granted.
///
/// WHAT IS GRANTED, EXACTLY: every capability the box's own user namespace can hold, and the relaxed
/// seccomp a nested runtime needs. What is NOT granted, and it is the dangerous third of Docker's
/// Why a service's `gpus:` is not a GPU request, or `None` when it is one.
///
/// THE SAME PARSER THE FLAG RUNS, called to CHECK and not to translate. `kern compose config` is
/// the verb a reader uses to ask whether their file will start, and a spec kern refuses used to
/// pass it and fail at `up`: the file was told it was fine by the command whose whole job is to
/// say so. The spec still travels to `kern box` unparsed, because one grammar is the rule; this is
/// that grammar, asked a question, in the crate that owns it.
///
/// The reason is rewritten for a FILE rather than forwarded from the flag: a compose author did
/// not type `--gpus`, and a message telling them about a command line they never ran would send
/// them looking in the wrong place.
fn compose_gpu_spec_problem(b: &crate::compose::ComposeBox) -> Option<String> {
    let spec = b.gpus.as_deref()?;
    // THE SAME RESOLUTION THE FLAG GETS, so a file carrying a UUID is judged the way the command
    // line judges it. `config` calling a spec fine and `up` then refusing it is the one outcome
    // this check exists to prevent.
    let err = crate::gpu_grant::selection_from_spec(std::path::Path::new("/"), spec).err()?;
    let why = err.reason();
    Some(format!(
        "config: service '{}': `gpus: {spec}` is not a GPU request - {why}",
        b.service_name()
    ))
}

/// key: `/proc` and `/sys` stay masked. `/proc/sys/kernel/core_pattern` is not namespaced on Linux,
/// and unmasking it has already been a real escape in this project.
pub(crate) fn apply_privileged_grant(
    boxes: &mut [crate::compose::ComposeBox],
    granted: bool,
) -> Option<String> {
    let asked: Vec<String> = boxes
        .iter()
        .filter(|b| b.privileged)
        .map(|b| b.service_name().to_string())
        .collect();
    if asked.is_empty() {
        return None;
    }
    if !granted {
        for b in boxes.iter_mut() {
            b.privileged = false;
        }
        let names: Vec<&str> = asked.iter().map(String::as_str).collect();
        return Some(format!(
            "service(s) {} ask for `privileged: true`, which relaxes the seccomp filter, so kern \
             does not take it from the file: they run unprivileged. Grant it with \
             `--allow-privileged` on this command, or `[kern] compose_privileged = true` in your \
             own kern.toml. Rootless, the grant is every capability inside the box's OWN user \
             namespace and nothing over the host",
            crate::compose::name_list(&names)
        ));
    }
    let names: Vec<&str> = asked.iter().map(String::as_str).collect();
    Some(format!(
        "service(s) {} run with `privileged: true` as you granted: every capability their own user \
         namespace can hold, the relaxed seccomp, a cgroup tree below the box's caps and a sysfs \
         a nested runtime needs. NOT granted, because a rootless runtime cannot grant it: the \
         host's devices, and a write to the host's kernel settings (`/proc/sys`, `sysrq-trigger`, \
         the sysfs knobs), which only the host's root makes. Docker's `privileged` is both, and \
         is not rootless",
        crate::compose::name_list(&names)
    ))
}

/// The host device nodes a list of `-v` style bind specs would hand over, OBSERVED on the host
/// rather than inferred from the compose key that carried them.
///
/// THE PREDICATE IS THE PROPERTY, which is the shape `device_grant_refusal` already argues for and
/// the shape the two older checks lack: `compose_devices_refusal` asks whether the `devices:` list is
/// non-empty, so it is keyed on the KEY NAME, and the same string written under `volumes:` reached
/// the hardware with nothing asked. That is not a hypothesis. `ComposeBox::devices` exists because of
/// it, and its own doc records the measurement that bought it: "the identical string under `volumes:`
/// gave the workload `crw-rw---- 10, 232 /dev/kvm`". The field was split so the parser's order could
/// not erase it; the gate was then wired to the new field only, and `volumes:` kept the hole. MEASURED
/// again on 2026-11-11 with this binary: a stack whose only device spelling was
/// `volumes: ["/dev/kvm:/dev/kvm"]` started with no flag, printed no warning in `config` or in `up`,
/// and its box opened the node read-write.
///
/// `metadata` FOLLOWS the link, deliberately: the gate must not be escapable by naming a symlink to a
/// device, and following can only ever widen what is gated. A source that is not a device node, does
/// not exist, or is a named volume contributes nothing, so a stack that binds no hardware is not
/// gated by this and the common case stays unaffected.
///
/// ⛔ A DIRECTORY OF DEVICE NODES IS A DEVICE GRANT, and asking only "is the source itself a node"
/// missed it. MEASURED on 2026-11-12 with the binary that had the fix above:
///
/// ```text
/// volumes: ["/dev/nvidia0:/dev/nvidia0"]   refused, names the node
/// volumes: ["/dev/dri:/dev/dri"]           RAN, and the box held crw-rw----+ 226,0 card0
/// volumes: ["/dev/input:/dev/input"]       RAN, and the box held crw-rw---- 13,64 event0
/// volumes: ["/dev/snd:/dev/snd"]           RAN, and the box held crw-rw----+ 116,17 controlC0
/// ```
///
/// The parent directory is the EASIER thing to write, and it is how a vendor's own file names a
/// device group: `/dev/dri` is the DRM pair, `/dev/snd` the sound cards, `/dev/bus/usb` every USB
/// device on the machine. So the gate caught the careful spelling and missed the ordinary one, and a
/// file from a registry reached hardware with no operator decision. `/dev:/hostdev` was refused in
/// that measurement, but by the KERNEL (a non-recursive bind of a source holding submounts), which
/// is an accident of `/dev/pts` and not a policy.
///
/// THE WALK IS BOUNDED AND CONFINED TO `/dev`. Depth and entry count are capped so a bind of a large
/// tree cannot turn this check into a filesystem crawl, and only a source at or under `/dev` is
/// walked at all: a device node elsewhere needs `mknod`, which needs root, so a compose file cannot
/// put one there. NAMED LIMIT, so it is not mistaken for completeness: a directory OUTSIDE `/dev`
/// that root has filled with device nodes is not walked, and a bind of it is not gated by this.
fn host_device_sources(specs: &[String]) -> Vec<String> {
    host_device_sources_under(specs, std::path::Path::new("/dev"))
}

/// [`host_device_sources`] with the device root as a parameter, so both halves can be tested.
///
/// The production caller passes `/dev`. A test passes a directory it can write, which is the only
/// way to assert the directory half at all: building the real case needs `mknod` under `/dev`, and
/// that needs root.
fn host_device_sources_under(specs: &[String], dev_root: &std::path::Path) -> Vec<String> {
    use std::os::unix::fs::FileTypeExt;
    /// How deep under a `/dev` source to look. `/dev/bus/usb/001/002` is four levels under `/dev`,
    /// which is the deepest real shape on this host.
    const MAX_DEPTH: usize = 5;
    /// How many entries to look at before stopping. `/dev` on this host has 330.
    const MAX_ENTRIES: usize = 4096;

    /// The first device node at or under `dir`, if the bounded walk finds one.
    fn first_node_under(
        dir: &std::path::Path,
        budget: &mut usize,
        depth: usize,
    ) -> Option<std::path::PathBuf> {
        if depth > MAX_DEPTH || *budget == 0 {
            return None;
        }
        // `read_dir` SORTED, so the answer does not depend on the order the filesystem hands the
        // entries back: a gate that names a different node on each run is a gate whose message
        // cannot be tested.
        let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for path in entries {
            if *budget == 0 {
                return None;
            }
            *budget -= 1;
            // `symlink_metadata` HERE, unlike the source check above: inside the walk a symlink is
            // a NAME for something already counted (`/dev/dri/by-path/...` points back into
            // `/dev/dri`), and following it would both double the answer and let a link out of the
            // tree decide it.
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let kind = meta.file_type();
            if kind.is_char_device() || kind.is_block_device() {
                return Some(path);
            }
            if kind.is_dir() {
                if let Some(found) = first_node_under(&path, budget, depth + 1) {
                    return Some(found);
                }
            }
        }
        None
    }

    let mut out: Vec<String> = Vec::new();
    for spec in specs {
        let source = spec.split(':').next().unwrap_or(spec.as_str());
        if source.is_empty() {
            continue;
        }
        let Ok(meta) = std::fs::metadata(source) else {
            continue;
        };
        let kind = meta.file_type();
        if kind.is_char_device() || kind.is_block_device() {
            out.push(source.to_string());
            continue;
        }
        if !kind.is_dir() {
            continue;
        }
        // CANONICALISED BEFORE THE `/dev` TEST, so `/dev/../dev/dri` and a symlinked path are the
        // same question as `/dev/dri`. A source that cannot be canonicalised is left to the node
        // check above.
        let Ok(real) = std::fs::canonicalize(source) else {
            continue;
        };
        // THE DEVICE ROOT ITSELF CANONICALISED TOO: on a host where `/dev` is reached through a
        // link, comparing a resolved source against an unresolved root would answer no for every
        // path and silently disable this half.
        let dev = std::fs::canonicalize(dev_root).unwrap_or_else(|_| dev_root.to_path_buf());
        if real != dev && !real.starts_with(&dev) {
            continue;
        }
        let mut budget = MAX_ENTRIES;
        if let Some(node) = first_node_under(&real, &mut budget, 0) {
            // RELATIVE TO THE SOURCE, because a basename is ambiguous: on this host
            // /dev/bus/usb holds a DIRECTORY named 001 whose first entry is a NODE named 001, and
            // the message said "the device node 001" for both. `usb/001/001` is one thing.
            let shown = node.strip_prefix(&real).unwrap_or(&node).display();
            out.push(format!("{source} (holds the device node {shown})"));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The gate's sentence when SEVERAL services ask for a card: every one of them, each with what it
/// asked for, because the grant the operator is about to give reaches all of them at once.
fn ungranted_gpu_message(askers: &[String]) -> String {
    format!(
        "{} services ask for a GPU and nothing granted them: {}. A GPU is a device grant, and \
         `--allow-device-grants` (or `allow_gpu_grants`, GPUs only, or `allow_device_grants` in YOUR \
         OWN kern.toml) gives every one of them its card at once. A compose file cannot grant itself hardware, and a file that \
         could would not be a policy",
        askers.len(),
        askers.join(", ")
    )
}

fn device_grant_problem<'a, I>(boxes: I, allow: bool) -> Option<String>
where
    I: IntoIterator<Item = &'a crate::compose::ComposeBox> + Clone,
{
    // The command line, or the operator's own config. Never the compose file, and never a config the
    // compose file named: see `device_grants_allowed_by_config`.
    let all = allow || device_grants_allowed_by_config();
    let gpus = !all && gpu_grants_allowed_by_config();
    device_grant_problem_under(boxes, Grants { all, gpus })
}

/// [`device_grant_problem`] with the operator's grants already read, so the decision is a function of
/// the file and the grants alone.
///
/// `allow_gpu_grants` IS THE TOOLKIT'S HALF, NOT THE FILE'S. Docker gives a compose file a GPU with
/// no flag only on a host where the administrator installed and configured the NVIDIA container
/// toolkit, once; this key is that one decision written in the operator's config. It covers the GPU
/// and nothing else: `allow_device_grants` also hands a file `/dev/kvm` and every other node, which
/// is more than the toolkit concedes.
pub(crate) fn device_grant_problem_under<'a, I>(boxes: I, grants: Grants) -> Option<String>
where
    I: IntoIterator<Item = &'a crate::compose::ComposeBox> + Clone,
{
    // ON A MAC THE ANSWER IS NOT A GRANT, AND NOT EVEN `--allow-device-grants` MAKES ONE: checked
    // before that flag is read. MEASURED: with it, a `gpus: all` stack made its pod and printed the
    // same `--gpus` error once per service before failing.
    // The VM has no GPU to grant, so the grant advice below led
    // to a second refusal (measured: `deploy.resources.reservations.devices` on the Mac mini asked
    // for `--allow-device-grants`, and with it `--gpus` found no driver). The reason goes first.
    if crate::localtls::in_the_macs_vm() {
        let wants: Vec<String> = boxes
            .clone()
            .into_iter()
            .filter(|b| b.device.is_some() || b.gpus.is_some() || b.runtime_nvidia)
            // A replica is its service: `cuda` once, not `cuda`, `cuda-2`, `cuda-3`.
            .map(|b| format!("'{}'", b.replica_of.as_deref().unwrap_or(b.service_name())))
            .fold(Vec::new(), |mut v, n| {
                if !v.contains(&n) {
                    v.push(n);
                }
                v
            });
        if !wants.is_empty() {
            let (noun, verb) = if wants.len() == 1 {
                ("service", "asks")
            } else {
                ("services", "ask")
            };
            return Some(format!(
                "{noun} {} {verb} for a GPU, and on a Mac there is none to hand it: {}",
                wants.join(", "),
                crate::gpu::MAC_VM_NOTE
            ));
        }
    }
    if grants.all {
        return None;
    }
    // ⛔ EVERY SERVICE THAT ASKS, NOT THE FIRST ONE. MEASURED 2026-11-12 on NVIDIA's own
    // accelerated-computing-hub stdpar tutorial: four services (`base`, `jupyter`, `nsys`, `ncu`)
    // take the card through one shared `&gpu-config` anchor, and this gate named `base` alone. An
    // operator who grants after reading that hands a card to FOUR services believing it is one, which
    // is the gate under-reporting the very decision it exists to put in front of a person.
    let askers: Vec<String> = boxes
        .clone()
        .into_iter()
        .filter(|_| !grants.gpus)
        .filter_map(|b| match (&b.device, &b.gpus) {
            (Some(name), None) => Some(format!("'{}' (CDI name {name})", b.service_name())),
            (None, Some(spec)) => Some(format!("'{}' ({spec})", b.service_name())),
            (None, None) if b.runtime_nvidia => Some(format!(
                "'{}' (runtime: nvidia, the image's NVIDIA_VISIBLE_DEVICES)",
                b.service_name()
            )),
            _ => None,
        })
        .collect();
    for b in boxes {
        // A GPU IS A DEVICE GRANT, and this gate is the operator's half. `gpus:` and
        // `deploy.resources.reservations.devices` both land in one field, so one check covers
        // both spellings and a file cannot reach the hardware by picking the other one.
        // THE CDI SPELLING IS THE SAME REQUEST, so it meets the same gate. A file that could reach
        // hardware by writing `devices: [nvidia.com/gpu=all]` instead of `gpus: all` would have
        // found the policy's one unlocked door, which is precisely how the `volumes:` hole worked.
        if let Some(name) = &b.device {
            if b.gpus.is_some() {
                return Some(format!(
                    "service '{}' asks for a GPU twice, once as `devices: [{name}]` and once as a \
                     gpus/deploy reservation. They name the same thing two ways: keep one",
                    b.service_name()
                ));
            }
            if grants.gpus && !cdi_names_are_all_gpus(name) {
                return Some(format!(
                    "service '{}' asks for the CDI device(s) {name}, and not every one is a GPU. \
                     allow_gpu_grants covers GPUs (`nvidia.com/gpu=...`) only: pass \
                     --allow-device-grants to `kern compose`, or set allow_device_grants in YOUR \
                     OWN kern.toml",
                    b.service_name()
                ));
            }
            if !grants.gpus {
                if askers.len() > 1 {
                    return Some(ungranted_gpu_message(&askers));
                }
                return Some(format!(
                    "service '{}' asks for a GPU by its CDI name ({name}) and nothing granted it. \
                     A GPU is a device grant: pass --allow-device-grants to `kern compose`, or set \
                     allow_gpu_grants (GPUs only) or allow_device_grants in YOUR OWN kern.toml. A \
                     compose file cannot grant itself hardware, and a file that could would not be \
                     a policy",
                    b.service_name()
                ));
            }
        }
        if let Some(spec) = b.gpus.as_ref().filter(|_| !grants.gpus) {
            if askers.len() > 1 {
                return Some(ungranted_gpu_message(&askers));
            }
            return Some(format!(
                "service '{}' asks for a GPU ({spec}) and nothing granted it. A GPU is a device \
                 grant: pass --allow-device-grants to `kern compose`, or set allow_gpu_grants \
                 (GPUs only) or allow_device_grants in YOUR OWN kern.toml. A compose file cannot \
                 grant itself hardware, and a file that could would not be a policy",
                b.service_name()
            ));
        }
        // `runtime: nvidia` WITHOUT AN EXPLICIT REQUEST IS ONE TOO: it grants what the image's
        // NVIDIA_VISIBLE_DEVICES names, which in a CUDA image is every card.
        if b.runtime_nvidia && !grants.gpus {
            if askers.len() > 1 {
                return Some(ungranted_gpu_message(&askers));
            }
            return Some(format!(
                "service '{}' has `runtime: nvidia`, which hands it the GPUs its image's \
                 NVIDIA_VISIBLE_DEVICES names (every card, in a CUDA image), and nothing granted \
                 it. A GPU is a device grant: pass --allow-device-grants to `kern compose`, or set \
                 allow_gpu_grants (GPUs only) or allow_device_grants in YOUR OWN kern.toml. A \
                 compose file cannot grant itself hardware, and a file that could would not be a \
                 policy",
                b.service_name()
            ));
        }
        if let Some(msg) = compose_devices_refusal(b.service_name(), &b.devices) {
            return Some(msg);
        }
        // THE SAME PROPERTY, ASKED OF THE OTHER KEY. `devices:` is gated above by its key being
        // non-empty; a file that writes the identical string under `volumes:` was not gated at all,
        // and `ComposeBox::devices`'s own doc carries the measurement that proves the two spellings
        // deliver the same node. Asked observationally here, so a third spelling that resolves to a
        // bind source inherits the gate instead of needing its own branch.
        let granted = host_device_sources(&b.volumes);
        if !granted.is_empty() {
            return Some(format!(
                "service '{}' binds host device(s) {} through `volumes:`. Which hardware a compose \
                 file may reach is the operator's decision, not the file's: check the list with \
                 `kern compose <file> config`, then pass --allow-device-grants to run it.",
                b.service_name(),
                // ", " AND NOT " ": an entry can now be `/dev/dri (holds the device node card0)`,
                // and space-joined parentheses run into each other.
                granted.join(", ")
            ));
        }
        let toks = b.profile_tokens();
        if toks.is_empty() {
            continue;
        }
        let mut ap = AppliedProfiles::default();
        // A profile that does not resolve is somebody else's error, reported by the resolver that
        // runs beside this one. Silence here rather than a second, worse-worded version of it.
        if apply_profile_list(&toks, b.config.as_deref(), &mut ap).is_err() {
            continue;
        }
        if let Some(msg) = device_grant_refusal(b.service_name(), &ap.vgpio) {
            return Some(msg);
        }
    }
    None
}

/// The refusal text for a service whose `devices:` binds host nodes, or `None` when it binds none.
///
/// THE GATE THE PAGES ALREADY DESCRIBED. FAQ, DOCKER-COMPAT and RUNTIME-PARITY said `devices:` needs
/// `--allow-device-grants`, and the `runtime: nvidia` note told people to use exactly that pair; the
/// gate only ever looked at `vgpio` profiles. MEASURED with kern 0.30.0: a compose file with no flag
/// gave its box `/dev/kvm` (10:232) and `/dev/dri/card1`, the modeset node, both of which the `vgpio`
/// path refuses as dangerous. A file someone downloaded reached this host's hardware with nothing
/// asked, while the operator was told it could not.
///
/// The host sources ARE the grant here: there is no profile to resolve, so nothing differs between
/// what this shows and what the box gets. `/dev/net/tun` is not in the list, because the normaliser
/// turns it into kern's own `--tun` before it reaches `devices`.
fn compose_devices_refusal(service: &str, devices: &[String]) -> Option<String> {
    let sources: Vec<&str> = devices
        .iter()
        .map(|d| d.split(':').next().unwrap_or(d.as_str()))
        .collect();
    if sources.is_empty() {
        return None;
    }
    Some(format!(
        "service '{service}' binds host device(s) {} through `devices:`. Which hardware a compose \
         file may reach is the operator's decision, not the file's: check the list with `kern \
         compose <file> config`, then pass --allow-device-grants to run it.",
        sources.join(" ")
    ))
}

/// The refusal text for a resolved set of `vgpio` profiles, or `None` when they grant no hardware.
///
/// THE PREDICATE IS OBSERVATIONAL, and the property it stands for is "does this grant access to
/// hardware". A resolved host path is how that is observed TODAY. A future kind that grants a device
/// by major/minor, by an inherited fd, or by a symbolic name inherits this gate only if its
/// resolution also produces a path; if it does not, the predicate has to grow rather than the kind
/// being added to a list.
///
/// TWO READS, ONE PATH. The gate resolves here and the box resolves again in its own process from the
/// same `--config`, so a `kern.toml` edited in between could differ from what was shown. That is the
/// validate-then-run shape, and it is accepted rather than closed: the file cannot reach it, because
/// only `kern.toml` decides what a name grants and the compose file's own `config:` key is reported
/// as `defined in:` when it names one. Closing it properly means passing a resolution across a
/// process boundary that today carries tokens.
///
/// Split from the check so the DECISION can be asserted: whether a grant is a device grant is the
/// whole of the behaviour, and it cannot be exercised end to end on a host with no gpiochip. The
/// predicate is "did this resolve to any host path", never "is this kind called vgpio", so a profile
/// that resolves to nothing is not gated and a future kind that resolves to hardware is.
fn device_grant_refusal(service: &str, vgpio: &[crate::config::ResolvedVgpio]) -> Option<String> {
    let devs: Vec<&str> = vgpio
        .iter()
        .flat_map(|g| g.devs.iter().chain(g.sysfs.iter()).map(String::as_str))
        .collect();
    if devs.is_empty() {
        return None;
    }
    let names: Vec<String> = vgpio.iter().map(|g| format!("vgpio:{}", g.name)).collect();
    Some(format!(
        "service '{service}' asks for {}, which on THIS host resolves to {}. A profile name says \
         nothing about which hardware it reaches: another machine's '{}' may be something else \
         entirely, and unlike a cpu or disk profile there is no sense in which the local grant is \
         the smaller one. Check what it resolves to with `kern compose <file> config`, then pass \
         --allow-device-grants to run it.",
        names.join(" "),
        devs.join(" "),
        vgpio.first().map(|g| g.name.as_str()).unwrap_or("")
    ))
}

/// Would ONE shared namespace refuse this stack because two services claim the same internal port?
///
/// THE PREDICATE THE REFUSAL IMPLIES, so the driver can act on it before deciding the wiring rather
/// than only after it has committed to the pod. It reads the SAME source as
/// [`check_pod_global_conflicts`] - `declared_container_ports`, which folds `port:`, `expose:` and
/// the container side of `ports:` into one claim - so the two cannot come to disagree about which
/// stacks collide.
///
/// MEASURED ON A REAL PROJECT: `AP0827/Multi-Threaded-Web-Server` puts an application and a
/// modsecurity proxy both on container port 8080. Docker runs it, because there each container has
/// its own namespace; kern refused it outright. That is a file Docker runs and kern would not, which
/// is the difference this project exists to remove - and the per-service wiring expresses it
/// exactly, so the answer is to choose that wiring rather than to refuse.
#[must_use]
/// THE FIRST COLLIDING CLAIM, NAMED, or `None`. It used to answer `bool`, and the caller then told
/// the reader only that the file "puts two services on the same internal port" - without the port and
/// without either service, in a stack where a reader has no way to find them but to re-derive
/// `declared_container_ports` by hand across every service. A field report on a 10-service file
/// raised exactly that: the note was repeated on every command and named nothing. The information
/// was already here: `seen` holds the first claimant of each slot and the loop has the second in
/// hand at the moment it decides. Returning it costs one `String` on a path that runs once per
/// command, and only when a collision exists.
pub(crate) struct PortCollision {
    /// The container port both services claim.
    pub port: u16,
    /// `true` for UDP, `false` for TCP: the slot key is the pair, so 53/tcp and 53/udp do not clash.
    pub udp: bool,
    /// The service that claimed the slot first, in file order.
    pub first: String,
    /// The service whose claim collided with it.
    pub second: String,
}

pub(crate) fn pod_would_collide(boxes: &[crate::compose::ComposeBox]) -> Option<PortCollision> {
    if boxes.len() < 2 {
        return None;
    }
    let mut seen: std::collections::HashMap<(u16, bool), &str> = std::collections::HashMap::new();
    for b in boxes {
        for slot in declared_container_ports(b) {
            if let Some(other) = seen.insert(slot, b.service_name()) {
                if other != b.service_name() {
                    let (port, udp) = slot;
                    return Some(PortCollision {
                        port,
                        udp,
                        first: other.to_string(),
                        second: b.service_name().to_string(),
                    });
                }
            }
        }
    }
    None
}

/// The image tag kern gives a service that has `build:` and no `image:`.
///
/// LOWERCASED, BECAUSE KERN GENERATES THIS NAME AND OCI REPOSITORY NAMES ARE LOWERCASE. The box name
/// carries the project directory, and a directory with a capital letter is ordinary: MEASURED on the
/// real repository `alitarhinisv/Notes-FE`, whose clone directory produced
/// `kern-compose-alitarhinisvNotes-FE-…:latest`, which `kern build` then REFUSED as an invalid
/// reference. kern was rejecting a name kern itself had just built, and the refusal's advice ("use
/// the lowercase form") was addressed to a user who never typed the name.
///
/// A FUNCTION SO THE TWO CALLERS CANNOT DRIFT: the builder synthesises this tag and `kern compose
/// watch` must rebuild the SAME one, or a watch rebuilds a tag nothing runs.
#[must_use]
pub(crate) fn synthesized_build_tag(box_name: &str) -> String {
    format!("kern-compose-{}:latest", box_name.to_ascii_lowercase())
}

/// One `/proc/meminfo` field in BYTES, or `None` when it cannot be read.
///
/// The kernel reports these in kibibytes, which is the one unit conversion here and the one place to
/// get it wrong; the value is multiplied by 1024 exactly once.
///
/// A FIELD PARAMETER RATHER THAN TWO NEAR-IDENTICAL FUNCTIONS, because the second reader
/// (`SwapTotal:`) arrived a day after the first and copying the parse would have been two places to
/// fix the day a kernel changes the format.
///
/// THE ORIGINAL LOOP RETURNED `None` ON THE FIRST NON-MATCHING LINE, which happened to work only
/// because `MemTotal:` is the first line of the file; `SwapTotal:` is not, so the loop now scans.
///
/// `None` rather than a guess: a caller that cannot learn the machine's size must fall back to
/// whatever it did before, not to a number invented here. A zero value (a host with no swap) is also
/// `None`, because passing `0` would mean "swap off", which is the state this exists to change.
#[must_use]
fn host_meminfo_bytes(field: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return kib.checked_mul(1024).filter(|b| *b > 0);
        }
    }
    None
}

fn check_pod_global_conflicts(
    boxes: &[crate::compose::ComposeBox],
    no_pod: bool,
) -> Result<(), Error> {
    // `--no-pod` gives each service its own namespace, and a lone service shares with nobody.
    if no_pod || boxes.len() < 2 {
        return Ok(());
    }
    // THE NAME THE FILE USES, which is what a reader compares a refusal against. One definition, in
    // `ComposeBox::service_name`, and it borrows: quoting a service in an error allocates nothing.
    let short = crate::compose::ComposeBox::service_name;

    // 1. INTERNAL ports. Two services listening on the same box port share one namespace: one binds,
    //    the other dies with EADDRINUSE. Common by default, not by accident - every framework has one
    //    canonical port (Node 3000, Flask 5000, Spring 8080), so two services of the same stack
    //    routinely want the same one even when their PUBLISHED ports differ.
    // Borrowed: `boxes` outlives this scan, so recording a name here allocates nothing. It held
    // owned `String`s cloned once per port per service, for values that never leave this function.
    let mut seen: std::collections::HashMap<(u16, bool), &str> = std::collections::HashMap::new();
    for b in boxes {
        // A declared `port` counts exactly like a published mapping's container port, and is the only
        // way an INTERNAL-only service (reached by name, publishing nothing) becomes visible here at
        // all. Derived from `ports:` alone, this check saw only the services that publish, so the
        // stack it protected was the smaller half of the stack. Declared ports are TCP.
        // Three sources, ONE space: `port:` (declared, injected as PORT), `expose:` (declared,
        // the Compose spelling) and the mappings from `ports:` (published). They are all the same
        // statement, "this service binds this port in the pod namespace", and have to be compared
        // together or the check protects only the source it happened to look at.
        for (port, udp) in declared_container_ports(b) {
            if let Some(other) = seen.insert((port, udp), short(b)) {
                if other != b.service_name() {
                    let proto = if udp { "udp" } else { "tcp" };
                    // THIS REFUSAL IS THE PRODUCT. There is no configuration that gives a stack both
                    // "two services on one internal port" and "peers resolve by name", so the whole
                    // of what kern can do for this file is explain the trade well, once, here.
                    //
                    // It shows the edit rather than describing it, and it prices BOTH routes.
                    // `--no-pod` used to be named with no cost attached, and MEASURED it is not free:
                    // in a pod `getent hosts db` answers `127.0.0.1 db db`, under `--no-pod` nothing.
                    // Sending someone from a loud port collision into a silent resolution failure
                    // inside their own code is not help.
                    //
                    // `PORT` IS NAMED AS A CONVENTION, not as a contract. kern really does pass it
                    // (measured: `port: 8081` clears the collision and the box gets PORT=8081), but
                    // an image is free to read a variable of its own instead, and for those the "two
                    // line edit" is two lines PLUS knowing which variable. Quoting the cheaper number
                    // and leaving the reader to find the rest is the same defect one level up.
                    //
                    // THE EDIT IS SPELLED, NOT DESCRIBED - inline rather than as a YAML block,
                    // because `ui::scrub` strips every control character from an error on the way
                    // out. That is deliberate and right: this message interpolates names that came
                    // from the file, and a newline is the cheap end of the same channel a terminal
                    // escape uses. Formatting is not worth weakening it for.
                    let svc = short(b);
                    let alt = port.saturating_add(1);
                    return Err(Error::Compose(format!(
                        "services '{other}' and '{svc}' both listen on container port {port}/{proto}. \
                         Services in a stack share ONE network namespace (like a Kubernetes pod), so \
                         only one of them can bind it. Either give one a different internal port - add \
                         `port: {alt}` under service '{svc}', and the stack keeps resolving peers by \
                         service name (kern passes it as PORT={alt}; PORT is a convention, not a \
                         contract, so an image that reads a variable of its own needs that one set \
                         instead). Or run with --no-pod, where each service gets its own network \
                         namespace and kern reaches peers through per-service loopback aliases: \
                         that works for this pair too, IF the service that hosts the alias binds a \
                         specific address rather than 0.0.0.0:{port}, since a wildcard listener owns \
                         every address on its port. kern measures which it is once the services are \
                         running and says so per direction, so with --no-pod you may lose one \
                         direction, both, or neither. Making one of them bind 127.0.0.1:{port} \
                         explicitly is usually a one-line change and costs no port renumber. \
                         Bring-up is ordered: each service is held before its first instruction \
                         until the relays it will use exist, so it never sees a half-built network \
                         (a service with `restart:` is started by systemd instead and is not held; \
                         `up` names it)."
                    )));
                }
            }
        }
    }

    // 2. `net.*` sysctls set to DIFFERENT values by different services. The knob belongs to the
    //    namespace, so the last service to start wins and the file does not say which that is.
    let mut sys: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    for b in boxes {
        for kv in b.sysctls.iter().filter(|s| s.starts_with("net.")) {
            let (k, v) = kv.split_once('=').unwrap_or((kv.as_str(), ""));
            if let Some((prev_v, prev_svc)) = sys.get(k) {
                if prev_v != v {
                    return Err(Error::Compose(format!(
                        "services '{prev_svc}' and '{}' set sysctl '{k}' to different values \
                         ('{prev_v}' and '{v}'). `net.*` knobs belong to the pod's shared network \
                         namespace, so the last service to start would decide: set one value, or \
                         run with --no-pod.",
                        short(b)
                    )));
                }
            } else {
                sys.insert(k.to_string(), (v.to_string(), short(b).to_string()));
            }
        }
    }

    // 3. An `extra_hosts` entry that shadows a SERVICE name. Both write the pod's /etc/hosts, so the
    //    winner is decided by write order - and a service silently resolving to somewhere else is the
    //    worst kind of wrong.
    if let Some((svc, host)) = pod_hosts_collision(boxes) {
        return Err(Error::Compose(format!(
            "service '{svc}': extra_hosts entry '{host}' has the same name as a service in this \
             stack. Both write the pod's shared /etc/hosts, so which one resolves would depend \
             on start order: rename one of them."
        )));
    }
    Ok(())
}

/// The refusal for binding the HOST's `/dev/shm` itself into a box, or `None` for any other source.
///
/// ⛔ IT HANDED BACK HALF OF A BOUNDARY KERN REFUSES. `ipc: host` is refused because the box's IPC
/// namespace is a kernel boundary kern does not give back, and the refusal tells the reader that a
/// workload needing the host's IPC objects must run outside a box. MEASURED 2026-11-12: with
/// `-v /dev/shm:/dev/shm` an object created on the host under /dev/shm was visible inside the box,
/// read and write, so that sentence was false one flag away. POSIX shared memory is where the user's
/// own processes keep live state (PyTorch DataLoader segments, `multiprocessing` semaphores, browser
/// renderers), and code under test reaching it is a channel out of the box.
///
/// WHAT THE LINE IS USUALLY FOR IS ALREADY HERE. The common reason to write it is SIZE (docker's
/// /dev/shm defaults to 64 MB, and the Chrome/Selenium and DataLoader guides say to bind the host's
/// or raise `--shm-size`). A kern box's /dev/shm is sized to its --memory cap already, and
/// `--shm-size` / `shm_size:` sets it explicitly, so the remedy gives the size without the sharing.
///
/// ONLY THE MOUNT ITSELF. A box binds volumes non-recursively, so an ANCESTOR (`-v /dev:/x`) never
/// shows the tmpfs mounted on /dev/shm (measured: the kernel refuses that bind outright, naming
/// /dev/shm among the mounts under it), and a single object (`-v /dev/shm/<name>:...`) is a
/// deliberate, named share of one thing and stays allowed. `/run/shm` is a link to /dev/shm on this
/// host and is caught by comparing canonical paths.
///
/// ⛔ AND THE OTHER POSIX IPC FILESYSTEM, found by closing the first. MEASURED 2026-11-12: a message
/// queue created on the host with `mq_open` appeared in a box given `-v /dev/mqueue:/x`, owned and
/// openable. POSIX queues live in the IPC namespace proper, so this one is not "half of" `ipc: host`
/// by analogy, it IS that boundary handed back. A box has its own queues in its own namespace; a
/// workload that must talk to the host's has to run outside a box, which is what the `ipc: host`
/// refusal already says. `/dev/hugepages` is a relative (hugetlbfs) and is NOT refused here, because
/// an object in it was not measured crossing.
pub(crate) fn host_ipc_source_refusal(shown: &str, canon: &std::path::Path) -> Option<String> {
    let is = |p: &str| std::fs::canonicalize(p).is_ok_and(|c| c == canon);
    if is("/dev/shm") {
        return Some(format!(
            "{shown}: refusing it - {} is the host's POSIX shared memory, and every object your own \
             processes keep there (DataLoader segments, multiprocessing semaphores, browser \
             renderers) would be readable and writable from the box. It is half of the IPC boundary \
             kern refuses to hand back as `ipc: host`. If what you need is a bigger /dev/shm, the box \
             already has its own, sized to --memory; set it with --shm-size (compose: shm_size:). To \
             share ONE object, bind its own path under /dev/shm",
            canon.display()
        ));
    }
    if is("/dev/mqueue") {
        return Some(format!(
            "{shown}: refusing it - {} is the host's POSIX message queues, which live in the IPC \
             namespace kern refuses to hand back as `ipc: host`: every queue your own processes \
             open would be readable and writable from the box. The box has queues of its own in its \
             own namespace; a workload that must reach the host's has to run outside a box",
            canon.display()
        ));
    }
    None
}

/// A bind source the Mac's VM cannot see, when kern runs there behind the macOS shim.
///
/// On a Mac kern runs in a Linux VM that shares the user's home with the Mac and nothing else; the
/// shim says which Mac directories are shared in `KERN_HOST_SHARED` (colon-separated, absolute). A
/// path outside them exists on the Mac and not in the VM, and the branch that follows CREATES a missing
/// source: the box got an empty directory of the VM's where the Mac's files were meant to be, and
/// nothing said so. MEASURED on a Mac mini: `-v /tmp/cx-out:/x` with a file in `/tmp/cx-out` on the Mac,
/// `ls /x` in the box empty, `cat /x/f.txt` "No such file or directory".
///
/// The macOS spellings `/tmp`, `/var` and `/etc` are the Mac's `/private/...` and are compared as such,
/// so a shared `/private/tmp` covers `/tmp/x`. A relative source is resolved against the directory kern
/// was started in, which the shim leaves at the VM's home when the Mac's current directory is not
/// shared; `KERN_HOST_CWD` carries the Mac's one so the message can name it. Unset outside the shim, so
/// a Linux host is never checked.
pub(crate) fn mac_unshared_source(shown: &str, source: &str) -> Option<String> {
    let shared = crate::global_env("KERN_HOST_SHARED")?;
    let shared = shared.to_string_lossy().into_owned();
    let roots: Vec<std::path::PathBuf> = shared
        .split(':')
        .filter(|r| r.starts_with('/'))
        .map(|r| lexical_normalize(std::path::Path::new(r)))
        .collect();
    if roots.is_empty() {
        return None;
    }
    let mac_cwd = crate::global_env("KERN_HOST_CWD").map(|c| c.to_string_lossy().into_owned());
    let absolute = if source.starts_with('/') {
        std::path::PathBuf::from(source)
    } else {
        match &mac_cwd {
            // The Mac's own directory is not shared: the relative path is relative to IT.
            Some(cwd) => std::path::Path::new(cwd).join(source),
            None => std::env::current_dir().ok()?.join(source),
        }
    };
    let shown_path = lexical_normalize(&absolute);
    let mut path = shown_path.clone();
    for alias in ["tmp", "var", "etc"] {
        if let Ok(rest) = path.strip_prefix(format!("/{alias}")) {
            path = std::path::Path::new("/private").join(alias).join(rest);
            break;
        }
    }
    if roots.iter().any(|r| path.starts_with(r)) {
        return None;
    }
    let list = roots
        .iter()
        .map(|r| r.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "{shown}: {} is on the Mac outside what kern's VM shares with it ({list}), so the box would \
         get an empty directory of the VM's there instead of your files. Use a folder under your \
         home, where the Mac and the VM see the same files",
        shown_path.display()
    ))
}

/// `.` and `..` removed without touching the filesystem (the path may not exist yet); `..` above the
/// root stays at the root.
fn lexical_normalize(path: &std::path::Path) -> std::path::PathBuf {
    let mut out = std::path::PathBuf::from("/");
    for c in path.components() {
        match c {
            std::path::Component::Normal(p) => out.push(p),
            std::path::Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}

/// The refusal for a bind source under `/dev` that is not on this host, or `None` for any other
/// source (or one that exists).
///
/// ⛔ A MISSING DEVICE WAS HANDLED AS A MISSING DIRECTORY, in two ways at once:
///
/// * THE REMEDY WAS FALSE. MEASURED 2026-11-12: compose `devices: [/dev/nvidia-nvlink0:...]`, a node
///   no NVIDIA driver creates, answered "Create it first, or point the mount at a path you own". A
///   node under /dev is made by its driver when the hardware is there; "creating it first" means a
///   `mknod` of a fake device or an empty directory, and neither is what the file asked for.
/// * THE CREATION WAS THE RISK. The branch this guards calls `create_dir_all` on a missing source.
///   As an unprivileged user that fails on /dev (measured here: nothing was made). It runs with the
///   caller's rights, and a ROOT caller, which is what a WSL distro's user typically is, may write
///   devtmpfs, so the same call would make an empty DIRECTORY under /dev and bind it where the
///   workload expects a character device. That half follows from the code and was NOT measured on
///   a root host; the check sits before the call so it cannot happen either way. Docker refuses
///   the request outright, measured on 29.1.3: `error gathering device information while adding
///   custom device "/dev/nvidia-nvlink0": no such file or directory`.
///
/// Compose's `devices:` travels as `--volume`, so this one check covers both surfaces, and
/// `compose config` calls it too so the dry run cannot preview clean what `up` refuses.
///
/// `Path::starts_with` compares whole components, so `/devices` and `/dev2` are not `/dev`.
pub(crate) fn missing_device_source(shown: &str, source: &str) -> Option<String> {
    let path = std::path::Path::new(source);
    if !path.starts_with("/dev") || path.exists() {
        return None;
    }
    Some(format!(
        "{shown}: {source} is not a device on this host. A node under /dev is made by its driver \
         when the hardware is there, so kern does not create one (an empty directory in its place \
         would be bound where the workload expects a device; docker refuses the same request). \
         Check the name against `ls /dev` on this host, or drop the line where that hardware is \
         absent"
    ))
}

/// Where a bind source WOULD land if it were created, symlink-resolved as far as the path exists.
///
/// EXISTS BECAUSE THE REGISTRY GUARD RUNS ON A CANONICAL PATH AND A MISSING PATH HAS NONE. The guard
/// has to answer before anything is created, or a compose file could plant empty directories inside
/// the registry and have the mount refused afterwards: the refusal would be right and the
/// directories would still be there.
///
/// THE FIRST VERSION ASKED THE GUARD ABOUT THE NEAREST EXISTING ANCESTOR AND THAT IS A DIFFERENT
/// QUESTION. The guard refuses any path that is an ANCESTOR of the registry root, because mounting
/// one exposes the whole registry - so `/run/user/1000` is refused, and every path under it was
/// therefore treated as registry-adjacent and never created. MEASURED with a positive control: a
/// source under `/run/user/1000/kern-not-the-registry/` was not created either, which is how the
/// mistake surfaced. Only the FULL intended path can be asked.
///
/// `None` when the path cannot be resolved that way, which includes a `..` in the part that does not
/// exist yet. Nothing is created then, which is the conservative direction.
pub(crate) fn planned_bind_source(source: &str) -> Option<std::path::PathBuf> {
    let want = std::path::Path::new(source);
    let abs = if want.is_absolute() {
        want.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(want)
    };
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = abs.as_path();
    loop {
        if let Ok(existing) = std::fs::canonicalize(probe) {
            let mut planned = existing;
            for name in tail.iter().rev() {
                planned.push(name);
            }
            return Some(planned);
        }
        match (probe.parent(), probe.file_name()) {
            (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
                tail.push(name.to_os_string());
                probe = parent;
            }
            _ => return None,
        }
    }
}

/// The first `extra_hosts` entry that shadows a service name, as `(service, host)`.
///
/// ONE DEFINITION FOR TWO READERS, and they ask opposite questions of it: the pod conflict check
/// turns it into a refusal, and the wiring selector turns it into a REASON TO PICK THE OTHER WIRING.
/// Written twice they would drift, and the drift has a direction that matters: a selector that
/// missed a collision the checker catches would refuse a file kern can run.
///
/// WHY IT IS A POD CONDITION AND NOT A DEFECT IN THE FILE. Under Docker every container has its own
/// `/etc/hosts`, so a service mapping `postgres` to a fixed address shadows the name FOR ITSELF and
/// nobody else, and the file is unambiguous. Only one shared namespace makes the two entries fight,
/// so only one shared namespace has to refuse.
#[must_use]
pub(crate) fn pod_hosts_collision(
    boxes: &[crate::compose::ComposeBox],
) -> Option<(String, String)> {
    let names: std::collections::HashSet<&str> = boxes.iter().map(|b| b.name.as_str()).collect();
    for b in boxes {
        for host in b.add_host.iter().filter_map(|h| h.split(':').next()) {
            // Service names are project-scoped by now; `extra_hosts` carries what the file wrote, so
            // compare against both spellings.
            let clashes = names.contains(host)
                || boxes
                    .iter()
                    .any(|o| o.net_aliases.iter().any(|a| a == host));
            if clashes {
                return Some((b.service_name().to_string(), host.to_string()));
            }
        }
    }
    None
}

/// Best-effort WARNING for two pod services whose IMAGES expose the same container port even though
/// NEITHER declares it in the compose file - the implicit-EXPOSE case `check_pod_global_conflicts`
/// cannot see (two `nginx` default to :80, two `node` apps to :3000). A pod shares one network
/// namespace, so if both actually bind it the second dies with EADDRINUSE at runtime, with an obscure
/// error and no compose-time hint. This is deliberately SOFT: an image's `ExposedPorts` is a hint, not
/// a guaranteed bind (an nginx reconfigured off :80 will not collide), so it warns, never refuses.
/// Cache-only via [`PullPolicy::Never`]: it never pulls just to warn, so an uncached service is
/// skipped (and warned about, if it collides, once its image is present - e.g. the second `up`).
/// `--no-pod` gives each service its own network namespace, which is exactly why peers stop resolving
/// each other by service name. Say it once, at bring-up.
///
/// The two are the same fact seen from both ends: a shared namespace is what makes `db` an entry in
/// the pod's `/etc/hosts`, and it is also what makes two services unable to bind one port. Whoever
/// passes `--no-pod` is buying the second and paying the first, and until now nothing said so - a
/// service that resolved `db` yesterday simply fails to connect today, from inside its own code,
/// where the reason is invisible. Silent for a single service (it has no peers to lose).
/// What a resolved set of profiles actually granted, one line per kind, for `compose config`.
///
/// Separated from the printing so it can be asserted: the value of this output is entirely in WHICH
/// facts it carries, and a function that only writes to stdout can be checked by nothing. Empty when
/// the profiles granted nothing this host can name, which is itself worth seeing.
fn resolved_profile_lines(ap: &AppliedProfiles) -> Vec<String> {
    let mut out = Vec::new();
    let mut cpu = Vec::new();
    if let Some(c) = ap.cpus {
        cpu.push(format!("cpus {}", crate::ui::fmt_cpus(c)));
    }
    if let Some(c) = &ap.cpuset {
        cpu.push(format!("cpuset {c}"));
    }
    if let Some(n) = ap.nice {
        cpu.push(format!("nice {n}"));
    }
    if let Some(m) = ap.memory {
        cpu.push(format!("memory {}", human_bytes(m)));
    }
    if !cpu.is_empty() {
        out.push(format!("resolves to: {}", cpu.join(", ")));
    }
    for d in &ap.vdisk {
        let mut f = vec![match d.size {
            Some(s) => format!("size {}", human_bytes(s)),
            None => "uncapped".to_string(),
        }];
        if d.persistent {
            f.push("persistent".to_string());
        }
        if let Some(i) = d.iops {
            f.push(format!("{i} iops"));
        }
        if let Some(bw) = d.bandwidth {
            f.push(format!("{}/s", human_bytes(bw)));
        }
        out.push(format!("vdisk:{} resolves to: {}", d.name, f.join(", ")));
    }
    for g in &ap.vgpio {
        // The DEVICE NODES, because that is the grant. A name says nothing about which hardware a
        // host's `leds` reaches, and this is the one place an operator can see it before it runs.
        let mut paths: Vec<&str> = g.devs.iter().map(String::as_str).collect();
        paths.extend(g.sysfs.iter().map(String::as_str));
        let what = if paths.is_empty() {
            "nothing present on this host".to_string()
        } else {
            paths.join(" ")
        };
        out.push(format!("vgpio:{} resolves to: {what}", g.name));
    }
    out
}

/// Returns the note rather than printing it, like `container_only_port_note`: the DECISION of when to
/// say this is the whole of the behaviour, and a function that only writes to stderr can be asserted
/// on by nothing.
/// Services that declare no port at all, which under `--no-pod` cannot be reached by name.
///
/// A relay is built per DECLARED port (`port:`, `expose:`, or the container side of `ports:`), so a
/// service that declares none gets no relay and its peers get `Connection refused` at runtime, in a
/// service log, rather than a line at config time.
///
/// REPORTED FROM A REAL STACK, and the reason it catches people is worth stating: in Docker,
/// `expose:` grants nothing and is barely written any more, and kern IN A POD does not need it either
/// because the shared namespace makes it moot. So the requirement shows up in exactly the mode where
/// a file is most likely to have arrived unchanged from someone else.
///
/// Returns the note rather than printing it, like the other two, so a test can assert on the
/// decision instead of on stderr.
fn no_pod_undeclared_ports_note(
    boxes: &[crate::compose::ComposeBox],
    no_pod: bool,
) -> Option<String> {
    if !no_pod || boxes.len() < 2 {
        return None;
    }
    let mute: Vec<&str> = boxes
        .iter()
        .filter(|b| relay_ports(b).is_empty())
        .map(|b| b.service.as_str())
        .collect();
    if mute.is_empty() {
        return None;
    }
    // A stack where NOTHING declares a port is not a stack whose peers talk to each other, so the
    // note would be noise. It is the mixture that is a mistake: some services reachable, some not.
    if mute.len() == boxes.len() {
        return None;
    }
    let one = mute.len() == 1;
    Some(format!(
        "kern: note: {} {} no port (`port:`, `expose:` or `ports:`), so no peer relay is built for \
         {} and a peer reaches {} with a connection refused rather than by name. Declare the port \
         {} listens on to make {} reachable under --no-pod.",
        mute.iter()
            .map(|m| format!("'{m}'"))
            .collect::<Vec<_>>()
            .join(", "),
        if one { "declares" } else { "declare" },
        if one { "it" } else { "them" },
        if one { "it" } else { "them" },
        if one { "it" } else { "each one" },
        if one { "it" } else { "them" },
    ))
}

fn no_pod_peer_names_note(boxes: &[crate::compose::ComposeBox], no_pod: bool) -> Option<String> {
    if !no_pod || boxes.len() < 2 {
        return None;
    }
    // THE SECOND CLAUSE USED TO SAY "a peer address has to be a published 127.0.0.1:PORT", and that
    // advice does not work. MEASURED: without a pod a service's namespace holds only loopback and no
    // routes, so `127.0.0.1` inside a box is that box's OWN loopback. A port published to the host is
    // reachable from the host (verified, it answers) and not from a peer (verified, it does not). The
    // note was sending an operator to a workaround that fails, which is worse than saying nothing.
    // THIS NOTE HAS BEEN WRONG TWICE, IN OPPOSITE DIRECTIONS, and both times because it described the
    // mechanism rather than the outcome.
    //
    // It first said a peer address "has to be a published 127.0.0.1:PORT", which does not work: a
    // no-pod box holds only its own loopback, so that address is its own, and a port published to the
    // host is not reachable from a peer (both measured). It was then rewritten to say the services
    // "cannot reach each other at all", which was true when it was written and is no longer: peer
    // relays now give them name resolution over per-service loopback aliases.
    //
    // What stays true in every case is the one thing a reader must act on: a service cannot host a
    // peer's alias on a port it binds ITSELF, so two services sharing an internal port are still not
    // mutually reachable. `up` names each such pair, with the port.
    //
    // IT DOES NOT SAY "BELOW" ANY MORE. It did, and the pairs are measured from the RUNNING services,
    // so on a stack that builds first they arrive minutes later: reported from a real stack where a
    // TensorFlow build sat between the two, the line after this one was `building 'sidecar'` and the
    // reader concluded that nothing had been named. The note now travels with the pairs instead of
    // promising them.
    Some(
        "kern: note: --no-pod gives each service its own network namespace, and peers are reached \
         through per-service loopback aliases instead of a shared one. A service cannot host a peer's \
         alias on a port it binds itself, so two services that share an internal port are still not \
         mutually reachable; any such pair is named with it. A relay exists per DECLARED port \
         (`ports:`, `expose:` or `port:`), so a peer answers by name only on a port the file names, \
         and it carries TCP, so a datagram sent to another service's UDP port does not cross at all. Every other service is held before its first instruction until its \
         relays exist, so none of them starts against a half-built network."
            .to_string(),
    )
}

/// The services that a `--no-pod` bring-up CANNOT order, named.
///
/// Under `--no-pod` a box is held at a pre-exec gate until every relay it will use exists, so a
/// workload never observes a half-built network. A service that sets `restart:` does not get that:
/// outside a pod it is installed as a systemd unit and started later by the manager, in a process
/// that inherits no descriptor from `up`, so there is no gate to hold it with.
///
/// MEASURED, and the two directions differ, which is why this names the risk instead of the key.
/// Same fixture, one variable, three runs each: with the `restart:` service as the CONSUMER,
/// connecting at t=0, three of three got `NO-API`; with the line removed, three of three got the
/// peer's payload. As a PRODUCER it is unaffected (three of three delivered), because starting
/// early is not a problem for something that only has to be listening.
///
/// It is a note and not a refusal: `restart:` under `--no-pod` works, and the service that pays is
/// only one that connects out before its peers are up - which is also the case a restart loop is
/// there to survive. Returned rather than printed so the DECISION can be asserted.
fn no_pod_restart_gate_note(boxes: &[crate::compose::ComposeBox], no_pod: bool) -> Option<String> {
    if !no_pod || boxes.len() < 2 {
        return None;
    }
    let managed: Vec<&str> = boxes
        .iter()
        .filter(|b| b.restart_always)
        .map(|b| b.service.as_str())
        .collect();
    if managed.is_empty() {
        return None;
    }
    let one = managed.len() == 1;
    Some(format!(
        "kern: note: {} {} `restart:`, so under --no-pod {} started by systemd and {} NOT held \
         until the peer relays are up like the rest of the stack. {} listens for peers, nothing \
         changes; if {} connects out at startup, that first connection can precede the relay and \
         needs a retry (or drop `restart:` to have kern order it).",
        managed
            .iter()
            .map(|m| format!("'{m}'"))
            .collect::<Vec<_>>()
            .join(", "),
        if one { "sets" } else { "set" },
        if one { "it is" } else { "they are" },
        if one { "is" } else { "are" },
        if one { "If it only" } else { "If they only" },
        if one { "it" } else { "one of them" },
    ))
}

/// Pairs of services whose IMAGES expose the same port without either DECLARING it: `(first,
/// second, port, udp)`. Best-effort and cache-only - an image kern has not pulled contributes
/// nothing, because pulling to answer a question about wiring would be a surprise.
///
/// ONE SCAN, TWO READERS, and that is the whole point of returning them. This used to warn inline,
/// so the wiring decision could not see what the warning had just found: kern printed "the images
/// of 'postgres' and 'pgbouncer' both EXPOSE 5432/tcp; if both bind it the second fails at runtime
/// with EADDRINUSE" and then ran the stack in one shared namespace, where pgbouncer died with
/// exactly that. MEASURED on Sentry self-hosted, and the same shape had already cost Supabase a
/// bring-up (studio and rest, both on 3000).
pub(crate) fn image_expose_collisions(
    boxes: &[crate::compose::ComposeBox],
) -> Vec<(String, String, u16, bool)> {
    let mut out = Vec::new();
    if boxes.len() < 2 {
        return out;
    }
    let mut seen: std::collections::HashMap<(u16, bool), String> = std::collections::HashMap::new();
    for b in boxes {
        let Some(image) = b.image.as_deref() else {
            continue; // a `--rootfs`/`build`-only service has no image config to read
        };
        // Local image, then the memo, then the registry's CONFIG BLOB: see `image_exposed_ports`.
        // `None` is "could not find out" and is left to `images_not_read` to report; it is NOT an
        // empty EXPOSE set, which would put two colliding services into one namespace.
        let Some(exposed) = image_exposed_ports(image) else {
            continue;
        };
        for (port, udp) in exposed {
            if let Some(other) = seen.insert((port, udp), b.name.clone()) {
                if other != b.name {
                    out.push((other, b.name.clone(), port, udp));
                }
            }
        }
    }
    out
}

/// Where the EXPOSE sets read from a registry are remembered, for the wiring decision only.
///
/// A DIRECTORY OF ITS OWN, deliberately not the image store. An image-store entry holding a config
/// and no layers would read as "this image is present" to every other caller, and the next
/// `kern box --image` would fail on a rootfs nobody extracted. Nothing here is ever mistaken for an
/// image: the files hold port numbers and nothing else.
fn expose_memo_dir() -> std::path::PathBuf {
    crate::kern_xdg_root("XDG_CACHE_HOME", ".cache").map_or_else(
        || std::path::PathBuf::from(format!("/tmp/kern-expose-{}", unsafe { libc::getuid() })),
        |r| r.join("expose"),
    )
}

/// A filename for an image reference: every byte that is not a safe name character becomes `_`.
///
/// NOT a hash, so the directory stays readable by a person debugging a wiring decision, and not the
/// raw reference, which carries `/` and `:`. The mapping is many-to-one in principle
/// (`a/b:1` and `a_b_1` collide), so the file's FIRST LINE is the reference it was written for and a
/// read that does not match it is discarded. A collision then costs a refetch, never a wrong answer.
fn expose_memo_name(image: &str) -> String {
    image
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The ports an image EXPOSEs, for the wiring decision: from the local image if it is there, from
/// this cache if it has been asked before, and from the registry's CONFIG BLOB otherwise.
///
/// THE ORDER IS THE POINT. A pulled image always wins, so a `pull` that changes what a tag means
/// takes effect immediately and this cache can never override the real thing. The memo exists so a
/// second `config` on the same file is offline. The network is the last resort and costs a few
/// kilobytes: the config blob is a JSON document named by the manifest, not a layer.
///
/// `None` means "could not find out", which is a THIRD answer and not an empty set: an empty set
/// says the image exposes nothing, and reading a failure as that would put two services that do
/// collide into one namespace. Every caller distinguishes them.
fn image_exposed_ports(image: &str) -> Option<Vec<(u16, bool)>> {
    if let Ok((_, cfg)) = resolve_image_depth(image, 0, PullPolicy::Never) {
        return Some(cfg.exposed_ports);
    }
    let memo = expose_memo_dir().join(expose_memo_name(image));
    if let Ok(text) = std::fs::read_to_string(&memo) {
        let mut lines = text.lines();
        // The reference is the first line: a sanitised name is many-to-one, so a memo that was
        // written for a different image is discarded rather than trusted.
        if lines.next() == Some(image) {
            let mut ports = Vec::new();
            for l in lines {
                let (p, proto) = match l.split_once('/') {
                    Some((p, proto)) => (p, proto),
                    None => (l, "tcp"),
                };
                if let Ok(port) = p.parse::<u16>() {
                    ports.push((port, proto == "udp"));
                }
            }
            return Some(ports);
        }
    }
    // THE REGISTRY IS OPT-IN, and the measurement is why. Fetching a config blob costs one round
    // trip per image when the registry answers (~2 s measured on Docker Hub) and EIGHTY SECONDS for
    // a two-service file whose registry does not resolve at all, because the curl timeouts under
    // this path are 10 s connect / 30 s total and there are several requests per image. A dry run
    // that can take eighty seconds is not a dry run; Docker's `config` never touches the network.
    //
    // So the default answer stays "could not find out", declared as `wiring-images-unread:`, and
    // the fetch happens for callers that want the exact answer and can pay for it:
    // `compose-compat-rate.py` sets this because a published number must not depend on which
    // images a machine happens to hold.
    //
    // `up` DOES NOT NEED THIS. It resolves its images through the ordinary pull path before the
    // wiring is decided (see `ensure_images_for_wiring`), so the runtime answer is exact whatever
    // this variable says.
    crate::global_env("KERN_COMPOSE_FETCH_IMAGE_CONFIG")?;
    // A scratch directory that is removed either way: the blob is a means, not a thing to keep, and
    // the image store must not learn about an image whose layers are absent.
    let scratch = expose_memo_dir().join(format!(".fetch-{}", std::process::id()));
    let fetched = kern_oci::fetch_image_config(image, &scratch, None);
    let _ = std::fs::remove_dir_all(&scratch);
    let cfg = fetched.ok()?;
    let mut text = String::with_capacity(64);
    text.push_str(image);
    text.push('\n');
    for (port, udp) in &cfg.exposed_ports {
        text.push_str(&format!("{port}/{}\n", if *udp { "udp" } else { "tcp" }));
    }
    // Best effort: a cache that cannot be written costs a refetch, not an answer.
    if std::fs::create_dir_all(expose_memo_dir()).is_ok() {
        let _ = std::fs::write(&memo, text);
    }
    Some(cfg.exposed_ports)
}

/// Settle the `service_healthy` gates the parser could not decide, now that images can be read.
///
/// THE DEFECT THIS CLOSES. A service with no `healthcheck:` in the file whose IMAGE carries a
/// `HEALTHCHECK` is healthy-gateable under Docker; kern downgraded the gate to start-order at parse
/// time, because the parser cannot open an image config. MEASURED with an image whose check flips at
/// 6 s: the dependent started at 0 s, so `condition: service_healthy` was another name for
/// `service_started`. `kern box` has always applied the image's healthcheck (`image_health_defaults`
/// in `start`), so the box really does report health; only the GATE was lost.
///
/// RESTORED, NOT WARNED, when the image supplies one: the gate is the file's own instruction and
/// kern can honour it. Reported when it does not, which is the warning the parser used to print and
/// now prints only for a target it could judge itself.
///
/// `depends_on` keeps the entry the parser added. It is implied by the stronger gate, so leaving it
/// costs an ordering constraint that is already satisfied and avoids a removal that could reorder a
/// graph for a reason unrelated to health.
fn settle_deferred_health_gates(boxes: &mut [crate::compose::ComposeBox]) {
    // Which services have an image healthcheck, resolved once: a stack of eight services on one
    // image must not open it eight times.
    let mut verdict: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    for b in boxes.iter() {
        let Some(img) = b.image.as_deref() else {
            continue;
        };
        if verdict.contains_key(img) {
            continue;
        }
        let has = resolve_image_depth(img, 0, PullPolicy::Never)
            .map(|(_, cfg)| cfg.healthcheck.is_some())
            .unwrap_or(false);
        verdict.insert(img.to_string(), has);
    }
    // Name -> image, so a gate can ask about its TARGET rather than about itself.
    let image_of: std::collections::HashMap<String, String> = boxes
        .iter()
        .filter_map(|b| b.image.as_ref().map(|i| (b.name.clone(), i.clone())))
        .collect();
    let mut restored: Vec<(String, String)> = Vec::new();
    let mut lost: Vec<(String, String)> = Vec::new();
    for b in boxes.iter_mut() {
        for dep in std::mem::take(&mut b.degraded_health) {
            let has = image_of
                .get(&dep)
                .and_then(|img| verdict.get(img))
                .copied()
                .unwrap_or(false);
            if has {
                if !b.depends_healthy.contains(&dep) {
                    b.depends_healthy.push(dep.clone());
                }
                restored.push((b.service_name().to_string(), dep));
            } else {
                lost.push((b.service_name().to_string(), dep));
            }
        }
    }
    // The TARGETS whose health comes from their image, marked so every later reader agrees with the
    // box that is already running that check. Done in a second pass because the loop above holds a
    // mutable borrow of the dependent, not of the target.
    let targets: std::collections::HashSet<String> =
        restored.iter().map(|(_, dep)| dep.clone()).collect();
    for b in boxes.iter_mut() {
        if targets.contains(&b.name) {
            b.health_from_image = true;
        }
    }
    for (who, dep) in restored {
        eprintln!(
            "kern: note: compose: service '{who}': dependency '{dep}' declares no `healthcheck:` but \
             its IMAGE carries one, so the `service_healthy` gate is honoured"
        );
    }
    // A HEALTHCHECK WITH NUMBERS AND NO `test` ANYWHERE, said once, on the merged stack. The parser
    // no longer says it about one file, because one file may be the override that only tunes
    // `retries` of a `test` another layer wrote (measured on usd-search, see `apply_healthcheck`).
    // Here every layer has been merged and the image has been asked, so "nothing to apply to" is a
    // fact and not a guess.
    for b in boxes.iter() {
        let tuned = b.health_interval.is_some()
            || b.health_retries.is_some()
            || b.health_timeout.is_some()
            || b.health_start_period.is_some()
            || b.health_start_interval.is_some();
        let image_has = b
            .image
            .as_deref()
            .and_then(|img| verdict.get(img))
            .copied()
            .unwrap_or(false);
        if tuned && !b.has_health() && !image_has {
            eprintln!(
                "kern: warning: compose: service '{}': healthcheck has no `test` in any file and \
                 its image declares none, so its interval/retries/timeout tune nothing - omitted",
                b.service_name()
            );
        }
    }
    for (who, dep) in lost {
        eprintln!(
            "kern: warning: compose: service '{who}': dependency '{dep}' has no usable healthcheck \
             (neither the file nor its image declares one) → its `service_healthy` gate is degraded \
             to start-order (depends_on); verify that's acceptable"
        );
    }
}

/// The services whose image could not be read, because it is not in the local cache.
///
/// WHY THIS HAS TO BE REPORTED. `image_expose_collisions` reads each image's `EXPOSE` set with
/// `PullPolicy::Never`, so its answer depends on what happens to be cached, and that answer DECIDES
/// THE WIRING: a file whose two services expose the same port is wired per service, and the same
/// file with the images absent is wired into one pod.
///
/// MEASURED on this corpus, same binary, same file, one pull apart:
///
/// ```text
/// image in the cache      config -> wiring: bridge
/// kern rmi <image>        config -> wiring: pod
/// ```
///
/// Two files moved between the buckets of a published rate that way, silently. Pulling to answer a
/// question about a file would be worse (a `config` that downloads gigabytes is not a dry run), so
/// the answer stays cache-dependent and SAYS SO.
pub(crate) fn images_not_read(boxes: &[crate::compose::ComposeBox]) -> Vec<String> {
    let mut out = Vec::new();
    if boxes.len() < 2 {
        return out; // one service cannot collide with another
    }
    for b in boxes {
        let Some(image) = b.image.as_deref() else {
            continue;
        };
        if image_exposed_ports(image).is_none() {
            out.push(format!("{} ({image})", b.service_name()));
        }
    }
    out
}

fn warn_image_expose_collisions(boxes: &[crate::compose::ComposeBox], no_pod: bool) {
    if no_pod {
        return;
    }
    for (other, name, port, udp) in image_expose_collisions(boxes) {
        let proto = if udp { "udp" } else { "tcp" };
        eprintln!(
            "kern: warning: the images of '{other}' and '{name}' both EXPOSE {port}/{proto}; a \
             stack shares ONE network namespace, so if both bind it the second fails at runtime \
             with EADDRINUSE. If they really serve the same port, give one a different internal \
             port (its own config, or `port:`), or run with `--bridge`, which gives each service \
             its own loopback."
        );
    }
}

/// How long to watch a freshly-launched stack for an IMMEDIATE death. Not "how long a service takes
/// to start": a service is not required to be READY here, only to still exist. This covers a failed
/// `execve`, a failed bind, a permission error and a missing file, which is the entire class `up` can
/// honestly speak about.
///
/// MEASURED, not chosen. A service that fails at once (`exit 3`, a missing binary, a failed exec) is
/// observably gone 0.7 ms after its box returns. This window is two orders of magnitude above that,
/// which leaves room for a board an order of magnitude slower than the desktop it was measured on.
///
/// It was 500 ms, justified by a comment stating the window "adds a fixed 500 ms to a bring-up that
/// already takes seconds". The bring-up measures ~40 ms: the window WAS the cost of `compose up`,
/// twelve times the work it was watching over. `compose up` of four services went from 540 ms to
/// ~190, and a stack with a failing service now reports in milliseconds instead of half a second.
///
/// WHERE THE EDGE ACTUALLY FALLS, measured with services that exit after a chosen delay, because a
/// window is only as honest as the boundary nobody wrote down:
///
/// | the service dies after | `up -d` returns in | reported by the window |
/// |---|---|---|
/// | 0 ms    |  29 ms | yes |
/// | 20 ms   |  51 ms | yes |
/// | 50 ms   |  81 ms | yes |
/// | 100 ms  | 131 ms | yes |
/// | 200 ms  | 171 ms | NO  |
///
/// So it costs a healthy stack the full 150 ms and buys a named failure for anything that dies
/// inside it, returning as soon as the death happens rather than waiting the window out. Lowering
/// the constant is a one-line change with a stated price: at 50 ms a bring-up saves 100 ms and a
/// service that dies at 80 ms stops being reported by `up` and has to be found with `kern ps`.
/// That is a product decision, not a tuning one, which is why the number stays where its evidence
/// put it and the evidence is now written next to it.
const BRING_UP_SETTLE_MS: u64 = 150;

/// Watch the freshly-started services and return AS SOON AS one is gone, or when `ms` elapses.
///
/// The window used to be a flat sleep, so a stack whose service died instantly still took the whole
/// window to say so. Watching costs one cheap liveness check per service per tick and turns the
/// failure path from "always the full window" into "as fast as the failure happened", while a stack
/// that stays up pays exactly what it paid before.
fn watch_for_early_death(boxes: &[&crate::compose::ComposeBox], ms: u64) {
    // 10 ms: far below the window, far above the cost of one liveness check per service, so the
    // watch adds no measurable work to a stack that stays up.
    const TICK_MS: u64 = 10;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(ms);
    loop {
        if boxes.iter().any(|b| !is_box_alive(&b.name)) {
            return; // one is gone: the caller's registry pass decides whether that was legitimate
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return;
        }
        let left = deadline.saturating_duration_since(now);
        std::thread::sleep(left.min(std::time::Duration::from_millis(TICK_MS)));
    }
}

/// Names of the services that are gone after the settle window, in file order.
///
/// A service counts as legitimately finished when its exit sidecar records 0 - that is the same
/// signal `depends_completed` waits on, so a one-shot task that did its job is not reported as a
/// failure. Anything else that is no longer in the registry died, and `up` must say so.
///
/// One watch for the whole stack, then one registry read per service to classify what is gone.
fn settle_and_collect_dead(
    boxes: &[&crate::compose::ComposeBox],
    pod: &str,
    token: &str,
    window_ms: u64,
) -> Vec<String> {
    // BY REFERENCE, because the caller passes a SUBSET: `up web` starts web and its dependencies,
    // and the services the caller deliberately left out must not be examined. They were reported as
    // "died within 150ms of starting" - a death for a box that was never started - and turned a
    // bring-up that did exactly what was asked into a non-zero exit. MEASURED on a two-service file:
    // `up -d uno` printed `1 service(s) died: due`.
    watch_for_early_death(boxes, window_ms);
    boxes
        .iter()
        .filter(|b| {
            if is_box_alive(&b.name) {
                return false;
            }
            // Gone: legitimate only if it recorded a clean completion.
            registry::exit_of(&exit_key(pod, token, &b.name)) != Some(0)
        })
        .map(|b| b.service_name().to_string())
        .collect()
}

/// The compose file's own directory - Docker's "project directory", which anchors `.env`, relative
/// bind sources and `build.context`. A bare filename (`docker-compose.yml`, no parent) means the
/// current directory, so the empty parent is mapped to `.` rather than to the filesystem root.
fn compose_dir(file: &str) -> std::path::PathBuf {
    std::path::Path::new(file)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

/// Stop this project's boxes that the file no longer names: `docker compose down --remove-orphans`.
///
/// WHAT LEAVES ONE BEHIND. A service renamed in the file (`web` becomes `api`) leaves the old box
/// running under the old name, still holding its published ports, and the next `up` fails on a bind
/// conflict against something the file no longer mentions. `down` alone cannot see it: it stops what
/// the file declares, and the orphan is by definition not declared.
///
/// THE SCOPE IS THE POD, which is this project's identity: a box is an orphan when it is a member of
/// this project's pod and its name is not one of the names the file resolves to. Nothing outside the
/// pod is touched, so another project's `db` is never in range however it is named.
///
/// Returns the names stopped.
pub(crate) fn remove_orphan_boxes(boxes: &[crate::compose::ComposeBox], pod: &str) -> Vec<String> {
    if pod.is_empty() {
        return Vec::new(); // a `--no-pod` stack has no membership to read
    }
    let declared: Vec<&str> = boxes.iter().map(|b| b.name.as_str()).collect();
    let orphans: Vec<String> = registry::list()
        .into_iter()
        .filter(|i| i.pod == pod && !declared.iter().any(|d| *d == i.name))
        .map(|i| i.name)
        .collect();
    // AN ORPHAN THAT HAS ALREADY EXITED IS REMOVED TOO, as Docker removes a stopped orphan
    // container: MEASURED in an external round, a finished one-shot of the other file stayed in
    // `kern ps -a` after `down --remove-orphans` while the running orphan beside it went.
    for e in registry::list_exited() {
        if e.pod == pod && !declared.iter().any(|d| *d == e.name) && !orphans.contains(&e.name) {
            registry::clear_waitexit_pod(pod, std::slice::from_ref(&e.name));
            registry::clear_exited_named(&e.name, None);
            remove_logs_of(&e.name);
        }
    }
    let mut stopped = Vec::new();
    for name in orphans {
        // Best effort and one at a time: an orphan that is already gone must not stop the rest.
        if stop(std::slice::from_ref(&name), false).is_ok() {
            // REMOVED, NOT ONLY STOPPED, as `down` removes the file's own services and Docker its
            // orphans: MEASURED on the VPS, `down --remove-orphans` left the orphan in `kern ps -a`
            // as `exit 137`.
            registry::clear_waitexit_pod(pod, std::slice::from_ref(&name));
            registry::clear_exited_named(&name, None);
            remove_logs_of(&name);
            stopped.push(name);
        }
    }
    stopped
}

/// Delete the named volumes a project OWNS: `docker compose down -v`.
///
/// THREE CONDITIONS, and each one keeps a deletion from reaching data that is not this project's:
///
///  * the source must be a NAME, never a host path - a `-v /srv/db:/data` names a directory the
///    project did not create and must not remove;
///  * it must carry this project's prefix, which `scope_named_volumes` put there, or be a name the
///    file gives one of its own volumes (`name:`). A volume without either predates the scoping
///    and may hold another stack's data (that sharing is the very defect the scoping fixed), so it
///    is left alone;
///  * it must not be declared `external: true`. Docker never removes an external volume, because
///    the key means "this exists independently of me".
///
/// The path is then re-derived through `volume::volumes_dir()` and checked to still live under it
/// after canonicalisation, so a symlink planted at `<volumes dir>/<name>` cannot turn a delete into
/// a delete somewhere else.
///
/// Returns how many volumes were removed.
fn remove_project_volumes(
    boxes: &[crate::compose::ComposeBox],
    project: &str,
) -> Result<usize, Error> {
    remove_project_volumes_matching(boxes, project, |_| true)
}

/// [`remove_project_volumes`], narrowed to the volumes whose BARE name (the part after the
/// `<project>_` scope) satisfies `wanted`.
///
/// ONE deletion path, so the safety checks cannot drift: `down -v` passes a predicate that accepts
/// everything, `up --renew-anon-volumes` one that accepts only the synthesised `anon-` names. Those
/// checks are what bound it - named (not a host path), scoped to this project, never `external:`,
/// never followed outside the volumes directory - and writing the second caller as its own loop is
/// how one of them would eventually lose one of the four.
fn remove_project_volumes_matching(
    boxes: &[crate::compose::ComposeBox],
    project: &str,
    wanted: impl Fn(&str) -> bool,
) -> Result<usize, Error> {
    let dir = crate::volume::volumes_dir();
    let base = std::fs::canonicalize(&dir).unwrap_or(dir.clone());
    let prefix = format!("{project}_");
    let mut done: Vec<String> = Vec::new();
    for b in boxes {
        for v in &b.volumes {
            let Some((src, _)) = v.split_once(':') else {
                continue;
            };
            // The project's own: scoped by its prefix, or named by the file itself (`name:`), which
            // Docker's `down -v` removes too.
            let bare = src
                .strip_prefix(&prefix)
                .or_else(|| b.named_volumes.iter().any(|n| n == src).then_some(src));
            if !matches!(
                crate::volume::classify(src),
                crate::volume::SourceKind::Named
            ) || b.external_volumes.iter().any(|e| e == src)
                || done.iter().any(|d| d == src)
                || !bare.is_some_and(&wanted)
            {
                continue;
            }
            let path = dir.join(src);
            if !path.exists() {
                continue;
            }
            let real = std::fs::canonicalize(&path)
                .map_err(|e| Error::Volume(format!("volume '{src}': {e}")))?;
            if !real.starts_with(&base) {
                return Err(Error::Volume(format!(
                    "volume '{src}' resolves outside the volumes directory (symlink?) - refusing to \
                     remove it"
                )));
            }
            // `remove_tree_mapped`, NOT `remove_dir_all`, and `kern volume rm` has said so in a
            // comment since before this function existed - the two removers drifted and only one of
            // them was right.
            //
            // A volume a service wrote to carries that service's ownership, which rootless means a
            // SUBUID: `postgres:17` writes its data directory as uid 999 inside the box, which is
            // 100998 on the host, and an unprivileged caller cannot unlink inside a directory that
            // uid owns. MEASURED on a ten-service stack: `compose down -v` answered
            // `removing volume '<project>_postgres_data': Permission denied (os error 13)` and, worse,
            // the `?` ended the whole loop - so the three volumes AFTER it were left behind too, and
            // `reset.sh` reported a reset that had removed nothing. The next `up` then reused the old
            // database, which is the exact failure project-scoped volumes were introduced to end.
            //
            // Inside an id-mapped namespace those uids are ours and `CAP_DAC_OVERRIDE` applies, so
            // the retry finishes what the first pass started. Same function, same reason, as `rmi`.
            crate::commands::remove_tree_mapped(&real)
                .map_err(|e| Error::Volume(format!("removing volume '{src}': {e}")))?;
            done.push(src.to_string());
        }
    }
    Ok(done.len())
}

/// Stop a stack's services, reap its sidecars and remove its pod: the body of `compose down`.
///
/// SHARED with an attached `up`, whose Ctrl-C means exactly what `down` means, so the two cannot
/// drift into tearing down different amounts of the same stack. `selected` is what to stop (the
/// whole file for `down`, only what this invocation started for an attached `up`); `boxes` stays the
/// WHOLE graph either way, because the teardown order is read from the full dependency graph.
///
/// Returns how many services were stopped and whether a pod existed to remove.
pub(crate) fn tear_down_stack(
    boxes: &[crate::compose::ComposeBox],
    selected: &[String],
    pod: &str,
) -> (usize, bool) {
    tear_down_stack_keeping(boxes, selected, pod, true, None, DeafInit::KillIdle).0
}

/// [`tear_down_stack`], with a say over whether the exit records are reaped, and returning the
/// names it stopped.
///
/// WHY THE CHOICE EXISTS. `--exit-code-from` has to READ a service's exit status, and the status of
/// a service the teardown itself killed is only written DURING the stop. Reaping inside the teardown
/// left nothing to read: measured, `up --exit-code-from tests` exited 0 on a stack whose `tests`
/// exits 3, because `clear_waitexit_pod` had already removed the record by the time it was looked
/// up. That path stops, reads, and reaps afterwards.
pub(crate) fn tear_down_stack_keeping(
    boxes: &[crate::compose::ComposeBox],
    selected: &[String],
    pod: &str,
    reap: bool,
    // `Some(n)` replaces every box's own `--stop-timeout` for this teardown: `down -t <secs>`.
    grace: Option<u64>,
    deaf: DeafInit,
) -> ((usize, bool), Vec<String>) {
    // The relay holder FIRST, before the boxes stop. Killing it takes every relay with it through
    // PDEATHSIG, and doing it first means no relay is left pumping into a box that is being torn
    // down under it. Best-effort and idempotent: a stack that ran in a pod has no holder, and a
    // second `down` finds no file.
    if let Ok(dir) = crate::relayhold::stack_dir(pod) {
        crate::relayhold::kill_holder(&dir);
    }
    // LEAVE EVERY `external:` NETWORK, BEFORE THE BOXES STOP, and in this order for two reasons.
    //
    // The hosts lines this project wrote into ANOTHER project's boxes are removed by reaching into
    // those boxes, which only works while OUR record still says which networks we were on - and a
    // box that has stopped can no longer be looked up to find its peers. Leaving first also means a
    // stack coming up in the same instant never sees us as a member we are about to stop being.
    //
    // BEST EFFORT, LIKE THE HOLDER ABOVE. A `down` after a crash, a second `down`, or a stack that
    // never joined anything all reach this and must all be quiet: every step is a removal, and a
    // removal of something absent is what was wanted.
    let external: Vec<(String, String)> = boxes
        .iter()
        .filter(|b| !b.external_networks.is_empty())
        .flat_map(|b| {
            b.external_networks
                .iter()
                .map(|n| (n.clone(), b.name.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    if !external.is_empty() {
        // The foreign boxes that hold our names: everything on those networks that is not ours.
        let mut nets: Vec<String> = external.iter().map(|(n, _)| n.clone()).collect();
        nets.sort();
        nets.dedup();
        for (_, m, _) in crate::network::peers_of(&nets, pod) {
            crate::network::drop_foreign_hosts(&m.box_name, pod);
        }
        for (net, box_name) in &external {
            crate::network::leave(net, box_name);
        }
    }
    let outcome = stop_stack(boxes, selected, pod, grace, deaf);
    let names = outcome.asked;
    // `down` takes the services' anonymous volumes (an image's VOLUME) too: the next `up` makes its
    // boxes under the same names, and must find fresh ones, as docker's new containers get fresh
    // anonymous volumes. A recreate (`up` on a changed service) does not come here and keeps them,
    // as docker carries them over.
    if reap {
        for n in &names {
            crate::volume::remove_anon_of(n);
        }
    }
    // Reap THIS stack's `waitexit` sidecars (by pod + our own service names), including services
    // that had ALREADY exited before `down` - a live-only capture would miss exactly those. So
    // `compose ps -a` is empty after a `down` (matching Docker), while `compose stop` (which does
    // not call this) leaves the exited services visible.
    if reap {
        registry::clear_waitexit_pod(pod, &names);
        // EVERY SERVICE'S RECORD GOES BY ITS NAME TOO, because the reap above is keyed on the pod
        // and a box with no pod records its exit with an empty one: a service outside the pod
        // (`network_mode: none` or `host`) and every service of a `--no-pod` stack. Both stayed in
        // `kern ps -a` after `down` (MEASURED: `exit 137` for the first, `Exited (0)` in an external
        // round for the second), where Docker removes the containers. The names are this file's.
        for n in &names {
            registry::clear_exited_named(n, None);
        }
    }
    // Tear the pod down QUIETLY (we just stopped the members, so `pod::remove`'s "members keep
    // running" note would contradict this). Only claim it was removed if one existed - a `--no-pod`
    // stack has none.
    // A POD STILL IN USE IS KEPT, as docker keeps a network with active endpoints ("Resource is
    // still in use") and names the orphan containers. MEASURED on a Jetson: two files in one directory
    // are one project, and `compose -f other.yaml down` removed the pod under the first file's
    // running services, whose published port stopped answering (curl exit 56).
    let others: Vec<String> = registry::list()
        .into_iter()
        .filter(|i| i.pod == pod && !names.contains(&i.name))
        .map(|i| i.name)
        .collect();
    if !others.is_empty() {
        eprintln!(
            "kern: warning: pod '{pod}' kept: still used by {}, of this project but not in this file (`down --remove-orphans` stops them)",
            others.join(", ")
        );
        return ((outcome.stopped.len(), false), names);
    }
    let (pod_existed, _) = crate::pod::teardown(pod);
    ((outcome.stopped.len(), pod_existed), names)
}

/// Every mapping seen so far for ONE `(host port, protocol)` pair - the bucket that makes the
/// collision check linear instead of pairwise. `wildcard` is the service that bound `0.0.0.0` on this
/// pair (it subsumes every address, so anything else here conflicts with it); `specific` maps each
/// concrete bind address to its owner, and `first_specific` remembers one of them so a later wildcard
/// can name a counterpart in O(1).
#[derive(Default)]
struct PortSlot<'a> {
    wildcard: Option<&'a str>,
    first_specific: Option<&'a str>,
    specific: std::collections::HashMap<std::net::IpAddr, &'a str>,
}

/// Every published spec that does not parse, named with its service, ALL of them in one refusal
/// (fixing them one error per run is a poor loop), with the same parser the box uses.
///
/// RUN BY `up` AS WELL AS `config`. It was `config`'s alone, so `up` left a bad spec to the box that
/// carried it: the pod was created, the box was refused with `kern -p`'s usage line, and the pod was
/// removed again. Docker refuses the file before creating anything (measured: `ports: ["::443:443"]`
/// answers `invalid IP address: :`), and so does this.
fn port_spec_problems(boxes: &[crate::compose::ComposeBox]) -> Result<(), Error> {
    let bad: Vec<String> = boxes
        .iter()
        .flat_map(|b| {
            b.ports
                .iter()
                .filter(|spec| crate::ports::parse(spec).is_none())
                // NAME THE REASON WHEN IT IS KNOWN: an address that is not one is refused in
                // Docker's words, so the reader looks at the address and not at the ports.
                .map(move |spec| match crate::ports::written_address(spec) {
                    Err(ip) => format!("  {}: port '{spec}' - invalid IP address: {ip}", b.name),
                    Ok(_) => format!("  {}: invalid port '{spec}'", b.name),
                })
        })
        .collect();
    if bad.is_empty() {
        return Ok(());
    }
    Err(Error::Compose(format!(
        "{} invalid port spec(s) - expected [ip:]host:box[/tcp|/udp], ports 1-65535:\n{}",
        bad.len(),
        bad.join("\n")
    )))
}

/// Pre-flight for `compose up`: reject two published mappings that would fight for the SAME host port.
///
/// Reuses the verified spec parser ([`crate::ports::parse`]) so range/`ip:host:box`/`/udp` forms are
/// interpreted exactly as at box-start. Two mappings conflict when they share protocol and host port
/// AND their bind addresses overlap - identical, or either bound to the family's wildcard (`0.0.0.0`,
/// `::`), which subsumes any specific address of that family.
///
/// LINEAR in the number of published mappings, by bucketing on `(host, udp)` and hashing the bind
/// address inside each bucket. The obvious pairwise form is quadratic, and that is NOT academic here:
/// a single `-p` may expand to 1024 ports (`ports::MAX_RANGE`), so a perfectly legal
/// 40-service stack of ranges reaches ~41k mappings and measured **10.5 s** of pure comparison before
/// a single box started (10/20/40 services = 0.7/2.7/10.5 s, textbook x4-per-doubling). Bucketing
/// makes the same file ~40 ms.
///
/// Panic-free (`Result` throughout). An unparseable spec is refused first, by
/// [`port_spec_problems`], so it is never silently treated as a conflict or as no conflict.
///
/// On the protocol dimension: the compose parser (`ports_value`) already STRIPS the `/tcp` suffix and
/// drops non-TCP entries with a warning, so specs arriving here are always TCP today. Bucketing on
/// `(host, udp)` anyway keeps this faithful to `ports::parse`'s contract - the day kern publishes UDP,
/// a `udp/8080` and a `tcp/8080` won't be conflated into a bogus conflict.
fn check_port_collisions(boxes: &[crate::compose::ComposeBox]) -> Result<(), Error> {
    port_spec_problems(boxes)?;
    // KEYED BY FAMILY TOO: an IPv6 listener is IPv6 only, so `0.0.0.0:8080` and `[::]:8080` are two
    // binds that never collide, and a default bind's pair is one claim per family.
    let mut slots: std::collections::HashMap<(u16, bool, bool), PortSlot> =
        std::collections::HashMap::new();
    for b in boxes {
        // The name the file uses, for the same reason as in `check_pod_global_conflicts`.
        let name = b.service_name();
        for spec in &b.ports {
            let Some(pms) = crate::ports::parse(spec) else {
                continue;
            };
            // A port the kernel picks at start (`80`, `ip::80`) claims no number here.
            for pm in pms.into_iter().filter(|p| p.host != 0) {
                let slot = slots
                    .entry((pm.host, pm.udp, pm.bind.is_ipv6()))
                    .or_default();
                // Who (if anyone) already holds an address overlapping this one on this port+proto.
                let prior = match slot.wildcard {
                    Some(w) => Some(w), // 0.0.0.0 is already taken: everything here conflicts
                    None if pm.bind.is_unspecified() => slot.first_specific, // we ARE the wildcard
                    None => slot.specific.get(&pm.bind).copied(), // exact same address
                };
                if let Some(other) = prior {
                    let proto = if pm.udp { "udp" } else { "tcp" };
                    // REPLICAS OF ONE SERVICE ON ONE FIXED HOST PORT, in Docker's words: Docker
                    // starts the first and refuses the next with "port is already allocated".
                    if b.replica_of.is_some() {
                        let base = b.replica_of.as_deref().unwrap_or(other);
                        return Err(Error::Compose(format!(
                            "service '{base}' runs more than one replica on host port {}/{proto}: \
                             Bind for {}:{} failed: port is already allocated. Give the \
                             replicas a range (`\"{}-{}:{}\"`) or a random port (`\"{}\"`)",
                            pm.host,
                            pm.bind,
                            pm.host,
                            pm.host,
                            pm.host.saturating_add(9),
                            pm.box_port,
                            pm.box_port
                        )));
                    }
                    let who = if other == name {
                        format!(
                            "service '{name}' publishes host port {}/{proto} more than once",
                            pm.host
                        )
                    } else {
                        format!(
                            "services '{other}' and '{name}' both publish host port {}/{proto}",
                            pm.host
                        )
                    };
                    return Err(Error::Compose(format!(
                        "{who}. Only one process can bind a host port; give each a distinct one."
                    )));
                }
                if pm.bind.is_unspecified() {
                    slot.wildcard = Some(name);
                } else {
                    slot.specific.insert(pm.bind, name);
                    slot.first_specific.get_or_insert(name);
                }
            }
        }
    }
    Ok(())
}

/// Everything `compose` needs for the verbs that do NOT start anything, grouped so the extracted
/// dispatch keeps a readable signature instead of eight positional arguments.
struct TerminalOpts<'a> {
    pod: &'a str,
    file: &'a str,
    /// `-t/--timeout <secs>`: the grace this teardown gives, replacing each box's own.
    stop_timeout: Option<u64>,
    /// `compose kill -s <SIGNAL>`; `None` is SIGKILL.
    kill_signal: Option<i32>,
    /// `--ignore-pull-failures`: a registry that cannot serve an image ends the image, not the run.
    ignore_pull_failures: bool,
    /// `build --build-arg K=V`, repeatable.
    build_args: &'a [String],
    /// `down --rmi <local|all>`: `Some(false)` the images this file BUILDS, `Some(true)` all of them.
    rmi: Option<bool>,
    tail: Option<usize>,
    follow: bool,
    /// `logs -t/--timestamps`.
    log_timestamps: bool,
    /// `logs --since` / `--until`, as unix nanoseconds.
    log_window: (Option<u64>, Option<u64>),
    /// `logs --no-log-prefix`: no `=== <service> ===` heading between blocks.
    no_log_prefix: bool,
    /// `-a/--all` for `ps`: also list the stack's recently-exited services.
    all: bool,
    services: &'a [String],
    /// Whether the bring-up this verb is answering questions about gives each service its OWN
    /// network namespace.
    ///
    /// NAMED FOR WHAT IT MEANS AND NOT FOR THE FLAG. It was called `no_pod`, and the name was the
    /// defect: `--bridge` also gives each service its own namespace, and the field kept saying "was
    /// --no-pod typed". MEASURED on the corpus: `config --bridge` refused 17 files that `config`
    /// accepts, all of them for the ONE-shared-namespace reason that a bridge does not have.
    own_namespaces: bool,
    /// Whether that bring-up reaches peers through RELAYS, which is a narrower question than the
    /// field above and the reason both exist.
    ///
    /// A bridge also gives each service its own namespace, but its members meet on a real network:
    /// they resolve each other by name, on any port, with no relay in between. The relay notes were
    /// keyed on `own_namespaces` and so were printed for a bridge stack, where every sentence in
    /// them is false. MEASURED on Elastic's own compose file, which kern wires on a bridge because
    /// three nodes share port 9200: kern said it was giving each service its own namespace on a
    /// bridge and then, in the next line, that two services sharing an internal port "are still not
    /// mutually reachable" - which is exactly what the bridge had just fixed.
    relay_wiring: bool,
    /// Whether the wiring was TYPED (`--pod`, `--bridge`, `--no-pod`) rather than chosen by kern.
    /// Reported by `config` as `wiring-source:`; see where it is captured in the driver for why the
    /// provenance has to travel next to the decision.
    wiring_from_flag: bool,
    /// See [`ComposeOpts::allow_device_grants`]; `config`/`systemd` refuse what `up` would.
    allow_device_grants: bool,
    /// `down -v`: also delete the named volumes this project owns.
    remove_volumes: bool,
    /// `up`/`down --remove-orphans`: also stop and remove this project's boxes the file no longer names.
    remove_orphans: bool,
    /// `ps -q` / `--services` / `--format`.
    ps_quiet: bool,
    ps_services: bool,
    ps_format: Option<&'a str>,
    /// `config`'s output: the project as Docker Compose prints it (see `kern_compose::canon`).
    config_yaml: Option<String>,
}

/// Run the compose verbs that never launch a box, and report whether one ran.
///
/// `Ok(true)` means the verb was terminal and the command is done; `Ok(false)`
/// means the caller must continue to the bring-up (`up`, `start`, and `restart` after it has
/// stopped the stack). Extracted from `compose`, which had grown past 500 lines: the split is
/// exactly the boundary between "answers a question about the stack" and "changes it".
fn run_terminal_verb(
    action: ComposeAction,
    boxes: &mut [crate::compose::ComposeBox],
    o: &TerminalOpts<'_>,
) -> Result<bool, Error> {
    let (pod, file, tail, follow, all, services, own_namespaces) = (
        o.pod,
        o.file,
        o.tail,
        o.follow,
        o.all,
        o.services,
        o.own_namespaces,
    );
    let relay_wiring = o.relay_wiring;
    let allow_device_grants = o.allow_device_grants;
    let selected =
        |b: &crate::compose::ComposeBox| services.is_empty() || services.contains(&b.name);

    match action {
        // Read-only / terminal verbs: each returns, so the bring-up below is reached ONLY by the
        // verbs that actually start something (Up, Start, Restart).
        ComposeAction::Systemd => {
            // The SAME validation `config` runs, before emitting anything: a unit generated from a
            // file that cannot come up would fail at boot, on a machine nobody is watching, which is
            // the worst possible moment to discover a broken graph. Then the unit, on stdout only.
            crate::compose::topo_levels(boxes).map_err(Error::Compose)?;
            validate_conditions(boxes)?;
            check_port_collisions(boxes)?;
            check_pod_global_conflicts(boxes, own_namespaces)?;
            // REFUSES, unlike `config` below: this emits a unit that a machine will run unattended,
            // so it is a bring-up with a delay rather than a dry run.
            if let Some(msg) = device_grant_problem(&*boxes, allow_device_grants) {
                return Err(Error::Compose(msg));
            }
            // THE UNIT HAS TO CARRY THE PERMISSION IT WAS GENERATED UNDER. The refusal above
            // passes once the operator supplies `--allow-device-grants`, and the unit was then
            // emitted WITHOUT it, so at boot it met that same refusal on a machine nobody is
            // watching. Asked of the FILE and not of the flag, so a stack with no device grant does
            // not carry a permission it never needed.
            let needs_grants = device_grant_problem(&*boxes, false).is_some();
            crate::systemd::print_unit(file, pod, needs_grants)?;
            return Ok(true);
        }
        ComposeAction::Config => {
            // Parse + interpolate + validate, then print what kern actually resolved - the answer to
            // "is my file what I think it is" WITHOUT starting anything. Validation runs first so a
            // broken graph is reported here rather than at the next `up`.
            crate::compose::topo_levels(boxes).map_err(Error::Compose)?;
            missing_env_file(boxes, &compose_dir(file), None)?;
            validate_conditions(boxes)?;
            check_port_collisions(boxes)?;
            // `--services`: THE NAMES, ONE PER LINE, AND NOTHING ELSE. The flag was parsed and only
            // `ps` consumed it, so `config --services` printed the whole human report - and the
            // canonical use of this verb is a shell loop over its output. MEASURED on Sentry's
            // `install.sh`: `for service in $($dc config --services)` word-split the report and tried
            // to build a service called `compose`, which is the first word of the header line.
            //
            // BEFORE the wiring notes and the per-service lines, because those go to stdout too and
            // a caller asking for a list must not have to filter them.
            if o.ps_services {
                for b in boxes.iter().filter(|b| selected(b)) {
                    println!("{}", b.service_name());
                }
                return Ok(true);
            }
            // The pod-global conflicts too: `config` is the verb you run to find out whether the file
            // will come up, so every rejection `up` performs has to be reachable from here. Reporting
            // a clean dry run for a stack that `up` then refuses is worse than not having the verb.
            check_pod_global_conflicts(boxes, own_namespaces)?;
            // The `--no-pod` trade belongs here too, not only at bring-up: `config` is the command
            // that answers "what will this file be", and `--no-pod` changes the answer. Measured
            // before this: `up --no-pod` said what it cost and `config --no-pod` said nothing, so
            // the reader who checks a file first was the one who did not hear it.
            // THE SEGREGATED PAIRS BELONG HERE TOO. They are a STATIC property of the file - the
            // memberships decide them and nothing has to be running - so `config`, the command that
            // answers "what will this file be", can and must state them. Measured before this: `up
            // --no-pod` named the cut pairs and `config --no-pod` named none, which is exactly the
            // split this file's own comment about the `--no-pod` trade was written to close.
            //
            // Unlike the unreachable-pair report, which is measured from RUNNING services and can
            // therefore only exist at bring-up, nothing here needs a box.
            // ONLY WHEN THE FILE SEGREGATES, which is what makes this correct under `--bridge`
            // too: a file whose `networks:` separate keeps the relay wiring even with the flag (one
            // bridge would put every service back on one network), and a file that separates nothing
            // produces no pairs here at all.
            if own_namespaces {
                let members: Vec<(String, Vec<String>)> = boxes
                    .iter()
                    .map(|b| (b.service.clone(), b.networks.clone()))
                    .collect();
                let cut = crate::nopod::segregated_pairs(&members);
                if !cut.is_empty() {
                    eprintln!(
                        "kern: note: {} service pair(s) share no network, so they get no relay and \
                         do not resolve each other: {}",
                        cut.len(),
                        cut.join("; ")
                    );
                }
            }
            if let Some(note) = no_pod_peer_names_note(boxes, relay_wiring) {
                eprintln!("{note}");
            }
            // REPORTS, and does not refuse. The device-grant refusal tells its reader to run THIS
            // verb to see which devices a profile name reaches; a `config` that refused would make
            // that advice circular, and the flag exists to be passed by somebody who has read this
            // output. The single deliberate exception to "a dry run refuses what the bring-up
            // refuses", and it is stated here rather than left as an inconsistency to be discovered.
            if let Some(msg) = device_grant_problem(&*boxes, allow_device_grants) {
                // THE LIST DECIDES, not this branch: drop the entry from
                // `DRY_RUN_REFUSAL_EXCEPTIONS` and `config` goes back to refusing, which is what
                // makes the list a mechanism rather than a note somebody has to remember.
                if DRY_RUN_REFUSAL_EXCEPTIONS
                    .iter()
                    .any(|e| e.starts_with("device grants"))
                {
                    eprintln!("kern: warning: {msg}");
                } else {
                    return Err(Error::Compose(msg));
                }
            }
            // Every published spec was validated by `check_port_collisions` above, which `up` runs
            // too, so a typo is refused by name before anything starts in either verb.
            // `tmpfs:` GOES THROUGH THE SAME PARSER, for the same reason as `ports:` above and with
            // the same words in front of it: `config` exists so a file can be checked without
            // starting anything. It was not checked, and the gap has a name.
            //
            // Issue #8's published workaround is `tmpfs: - /dev/pts`. On a fixed binary `config`
            // answered "1 service(s)" and exited 0, and `up` then refused - so the verb whose whole
            // job is "tell me if this file is good" said yes about a file that cannot run. A reader
            // who trusts it concludes the refusal at `up` is a bug rather than the answer.
            //
            // `parse_tmpfs` is the SAME function the box start calls, so the two cannot disagree
            // about what is acceptable, and its message (including the devpts-specific one) is
            // reused verbatim rather than restated here.
            for b in boxes.iter() {
                if b.tmpfs.is_empty() {
                    continue;
                }
                if let Err(e) = parse_tmpfs(&b.tmpfs) {
                    return Err(Error::Compose(format!("service '{}': {e}", b.name)));
                }
            }
            // `config` REFUSES WHAT `up` WOULD REFUSE, and resource profiles were the one thing it
            // did not check. A file naming `x-kern-vgpio: leds` printed `profiles: vgpio:leds` and
            // exited 0, and `up` then failed with `no [[vgpio]] profile named 'leds'`. A dry run that
            // disagrees with the bring-up is worse than no dry run, because it is believed - the same
            // rule this command already follows for ports, invalid images and port collisions.
            //
            // THE RUNTIME'S OWN RESOLVER, not a second copy of the rule: `apply_profile_list` is the
            // function `kern box` calls, loading the same `kern.toml` through the same `--config`
            // path, so the two cannot drift into disagreeing about what resolves.
            for b in boxes.iter().filter(|b| selected(b)) {
                let toks = b.profile_tokens();
                if !toks.is_empty() {
                    let mut ap = AppliedProfiles::default();
                    apply_profile_list(&toks, b.config.as_deref(), &mut ap)?;
                }
                // The same rule for the same reason, one field over: `x-kern-security-profile: bogus`
                // used to print a clean preview and exit 0, and `up` then refused it with
                // `--security-profile: expected untrusted`. THE RUNTIME'S OWN VOCABULARY answers, so
                // this cannot drift from what `kern box` accepts - the compose crate deliberately does
                // not carry a copy of the list.
                if let Some(sp) = b.security_profile.as_deref() {
                    if SecurityProfile::parse(sp).is_none() {
                        return Err(Error::Compose(format!(
                            "config: service '{}': x-kern-security-profile: '{sp}' is not a \
                             security profile - kern box takes `untrusted`",
                            b.service_name()
                        )));
                    }
                }
                if let Some(msg) = compose_gpu_spec_problem(b) {
                    return Err(Error::Compose(msg));
                }
                // THE DRY RUN ASKS THE SAME QUESTION `up` WILL. MEASURED 2026-11-12: a `devices:`
                // line naming `/dev/nvidia-nvlink0`, which no driver creates, gave `config` exit 0
                // and a clean preview, and `up` refused the same file one command later. The
                // predicate is the one `up` calls, so the two cannot answer differently; it is a
                // `stat`, not a pull, so `config` stays a dry run.
                for spec in b.devices.iter().chain(b.volumes.iter()) {
                    let source = spec.split(':').next().unwrap_or("");
                    if let Some(msg) = missing_device_source(spec, source) {
                        return Err(Error::Compose(format!(
                            "config: service '{}': {msg}",
                            b.service_name()
                        )));
                    }
                    // The same predicate `up` meets after canonicalising, so a link such as
                    // /run/shm is caught here too.
                    if let Some(msg) = std::fs::canonicalize(source)
                        .ok()
                        .and_then(|c| host_ipc_source_refusal(spec, &c))
                    {
                        return Err(Error::Compose(format!(
                            "config: service '{}': {msg}",
                            b.service_name()
                        )));
                    }
                }
                // THE PROJECT GUARD, ASKED BY THE DRY RUN AS `up` WILL ASK IT. MEASURED 2026-11-12 on
                // LLMSystems/vLLMux, whose compose file sits in `deploy/` and builds from `..`:
                // `config` printed a clean preview and `up` refused "build context '..' escapes the
                // compose directory". The same function decides both (`path_under_root`, lexical and
                // then canonical through what exists), so nothing has to exist for `config` to say
                // what `up` will refuse, and nothing here is created.
                let base = compose_base(file)?;
                let root = compose_root(file)?;
                let escapes = |what: &str, rel: &str| -> Result<(), Error> {
                    crate::compose::path_under_root(&root, &base, rel)
                        .map(|_| ())
                        .map_err(|e| {
                            Error::Compose(format!(
                                "config: service '{}': {what} {e} (refused at `up`: kern keeps \
                                 every path a compose file writes inside its project directory){}",
                                b.service_name(),
                                WIDEN_HINT
                            ))
                        })
                };
                for spec in &b.volumes {
                    let source = spec.split(':').next().unwrap_or("");
                    if crate::compose::is_relative_bind_source(source) {
                        escapes("bind source", source)?;
                    }
                }
                for s in &b.secrets {
                    if let Some((f, _)) = s.split_once(':') {
                        if !f.starts_with('/') && !f.is_empty() {
                            escapes("secret file", f)?;
                        }
                    }
                }
                if let Some(bd) = b.build.as_ref() {
                    if !bd.context.contains("://") {
                        escapes("build context", &bd.context)?;
                    }
                }
            }
            // THE SUMMARY IS KERN'S, ON STDERR; STDOUT IS DOCKER'S `config`. A script reading
            // `config` reads the resolved file (`| yq`, a CI diff), which is what Docker prints
            // there; kern's summary (the wiring fields a census counts, the per-service lines) is
            // for the reader and goes beside the other notes.
            eprintln!("compose config: {} service(s) in {file}", boxes.len());
            // ONE FIELD, FOR WHATEVER COUNTS. The wiring is announced on stderr in prose that says
            // what it costs and what the alternatives are, which is right for a reader and wrong for
            // a tool: a census that matched `"on a bridge"` counted every POD stack as a bridge,
            // because the pod advisory recommends the bridge in that same sentence. It reported 60%
            // bridge on a corpus that is 85% pod, and it was only caught by a count that refused to
            // reconcile (136 files carrying the shared-loopback advisory against 85 read as pod).
            //
            // Improving an advisory must not be able to move a number, so the decision is also
            // printed as a token that says nothing else: `wiring: pod|bridge|relay`. Prose for the
            // reader, a field for whoever counts, and never one read as the other. It is derived
            // from the SAME two flags the bring-up carries, not re-derived from the file.
            eprintln!(
                "  wiring: {}",
                match (own_namespaces, relay_wiring) {
                    (_, true) => "relay",
                    (true, false) => "bridge",
                    (false, false) => "pod",
                }
            );
            // A SECOND TOKEN, so the first one stays stable. `file` is not reachable yet: no compose
            // key pins the wiring today. It is in the vocabulary because the census that will have
            // to separate "kern chose this" from "the file asked for this" is written against this
            // field, and adding the value later must not change what `auto` and `flag` mean.
            eprintln!(
                "  wiring-source: {}",
                if o.wiring_from_flag { "flag" } else { "auto" }
            );
            // THE ANSWER'S DEPENDENCE ON THE LOCAL CACHE, stated where the answer is. kern reads
            // each image's `EXPOSE` set to find two services claiming one internal port, and that
            // decides the wiring; an image that is not cached is not read, so the SAME file answers
            // `pod` before a pull and `bridge` after one. Measured on this corpus, one `kern rmi`
            // apart. A `config` that pulled to answer would not be a dry run, so the dependence
            // stays and is named.
            if !o.wiring_from_flag {
                let unread = images_not_read(boxes);
                if !unread.is_empty() {
                    eprintln!(
                        "  wiring-images-unread: {} ({})",
                        unread.len(),
                        unread.join(", ")
                    );
                    eprintln!(
                        "kern: note: compose: the wiring above was decided WITHOUT reading {} \
                         image(s) that are not in the local cache: {}. kern reads an image's \
                         EXPOSE set to find two services claiming one internal port, so this answer \
                         can change after `kern compose <file> pull`.",
                        unread.len(),
                        unread.join(", ")
                    );
                }
            }
            // `config` reports the FILE, so it prints service names as written, not the
            // project-scoped box names the runtime uses.
            //
            // THE SERVICE NAME COMES FROM THE FIELD THAT KEPT IT, not from stripping a prefix off
            // the box name. Stripping worked for the default `<project>-<service>` form and did
            // nothing at all when a `container_name` replaced it, so the line printed the container
            // name while the comment above claimed it printed service names. A field report read
            // that output, concluded kern had replaced the service hostname, and removed four
            // `container_name` keys from a working file over it. Peers resolve by service name
            // either way - the alias is registered at bring-up - so the output was the entire
            // defect. `short` remains for a box that never went through the rewrite.
            let short = |n: &str| short_service_name(boxes, n, pod);
            // BOX NAME BACK TO THE FILE'S NAME, for the dependency edges. Those are rewritten onto
            // box names at parse time so everything downstream agrees on one set of names, which is
            // right for the runtime and wrong for this view: `config` reports the FILE, and the file
            // writes `depends_on: [keycloak]`, not `depends_on: [myapp-keycloak]`. Printing the box
            // name here is the same defect this line already had for the service name itself, one
            // row further down. Built once, outside the loop: it is a scan over every box.
            let service_of: std::collections::HashMap<&str, &str> = boxes
                .iter()
                .map(|b| (b.name.as_str(), b.service_name()))
                .collect();
            for b in boxes.iter().filter(|b| selected(b)) {
                let src = b
                    .image
                    .as_deref()
                    .or(b.rootfs.as_deref())
                    .unwrap_or("(build)");
                let svc = b.service_name().to_string();
                // The box name is shown only when it is NOT derivable from the service name, which
                // is exactly when a `container_name` set it. Printing `box=<project>-<service>` on
                // every line would be noise, and noise is how a reader stops reading the line that
                // matters.
                let boxed = if b.container_name.is_none() {
                    String::new()
                } else {
                    format!("  box={}", b.name)
                };
                eprintln!("  {svc}  image={src}{boxed}");
                if !b.ports.is_empty() {
                    eprintln!("    ports: {}", b.ports.join(", "));
                }
                // The v-profiles, because `config` answers "what did kern understand" and a profile
                // changes every cap the box runs under. Shown as the TOKENS the box will receive, so
                // the line can be copied onto a `kern box` command and behave the same; the file they
                // resolve against is named too, since a profile that is not in it is the one failure
                // this preview can warn about before anything starts.
                let tokens = b.profile_tokens();
                if !tokens.is_empty() {
                    eprintln!("    profiles: {}", tokens.join(" "));
                    if let Some(c) = &b.config {
                        eprintln!("      defined in: {c}");
                    }
                    // WHAT THE NAME RESOLVED TO ON THIS HOST, not just the name.
                    //
                    // A compose file names a grant and does not carry it, which is the right way round:
                    // a file downloaded from anywhere must not be able to grant itself hardware, so the
                    // LOCAL `kern.toml` always wins. The cost is that two hosts can read one file
                    // completely differently and say the same thing about it. MEASURED before this:
                    // `x-kern-vdisk: scratch` against a `scratch` of 64m and against a `scratch` of 50g
                    // printed the identical line, `profiles: vdisk:scratch`, on both.
                    //
                    // For `vgpio` that is the sharp case: the token is a name, and what it resolves to
                    // is a set of DEVICE NODES on this machine. An operator who runs somebody else's
                    // file is entitled to see which ones before anything starts, from the command whose
                    // whole job is explaining the file.
                    //
                    // Resolution errors are not reported here: the validation pass above already ran
                    // the same function and returned them, so reaching this line means it resolves.
                    let mut ap = AppliedProfiles::default();
                    if apply_profile_list(&tokens, b.config.as_deref(), &mut ap).is_ok() {
                        let lines = resolved_profile_lines(&ap);
                        if lines.is_empty() {
                            // SILENCE IS NOT AN ANSWER. A profile that resolves to nothing printed
                            // no line at all, so `profiles: vcpu:ml` with nothing under it read the
                            // same as a profile whose output this command simply does not show. It
                            // is also exactly what a MISTYPED key produces (`cores` where the key is
                            // `cpus`), which is the case this whole pairing exists to make visible.
                            eprintln!(
                                "      resolves to: nothing (this build reads no cap from it - \
                                 check the [[...]] block for keys it does not have)"
                            );
                        }
                        for line in lines {
                            eprintln!("      {line}");
                        }
                    }
                }
                // THE ONE KEY THIS FILE CARRIES THAT DOCKER WILL NOT ENFORCE, named with what it does
                // rather than left to a reader who has to know what the bundle contains. `config` is
                // the command that exists to explain the file, and a hardening bundle that is silent
                // here is a security posture the operator has to take on trust.
                if let Some(sp) = &b.security_profile {
                    eprintln!(
                        "    security-profile: {sp} (seccomp allowlist + --cap-drop ALL + \
                         --read-only; kern only, Docker ignores it)"
                    );
                }
                // `config` answers "what did kern understand", so it must show a declared `port:`:
                // it is what the pod preflight reserves AND what the service receives as `PORT`, so
                // hiding it would leave the one command that exists to explain the file silent about
                // a field that changes both. Named as what it does, not just as its number.
                if let Some(p) = b.port {
                    // WHERE IT IS RESERVED DEPENDS ON THE WIRING, and this line said "in the
                    // pod" under every one of them. Measured on a `--no-pod` stack: `config`
                    // announced a reservation in a pod the stack does not have.
                    eprintln!(
                        "    port: {p} (reserved {}, passed as PORT={p})",
                        if own_namespaces {
                            "for this service"
                        } else {
                            "in the pod"
                        }
                    );
                }
                if !b.expose.is_empty() {
                    let list: Vec<String> = b
                        .expose
                        .iter()
                        .map(|(n, udp)| format!("{n}/{}", if *udp { "udp" } else { "tcp" }))
                        .collect();
                    eprintln!(
                        "    expose: {} (reserved {})",
                        list.join(", "),
                        if own_namespaces {
                            "for this service"
                        } else {
                            "in the pod"
                        }
                    );
                }
                // Through the reverse map first; `short` remains the fallback for an edge onto a
                // service that is not in this file, where there is no service name to recover and
                // the scoped form is all there is.
                let deps: Vec<String> = b
                    .all_deps()
                    .into_iter()
                    .map(|d| {
                        service_of
                            .get(d)
                            .map(|s| (*s).to_string())
                            .unwrap_or_else(|| short(d))
                    })
                    .collect();
                if !deps.is_empty() {
                    eprintln!("    depends_on: {}", deps.join(", "));
                }
            }
            if !o.ps_quiet {
                if let Some(y) = o.config_yaml.as_deref() {
                    print!("{y}");
                }
            }
            return Ok(true);
        }
        ComposeAction::Watch => {
            // The SAME confinement a build applies, by calling the same function: a context that
            // `resolve_builds` would refuse is refused here too, before a single watch is added.
            let base = compose_base(file)?;
            let root = compose_root(file)?;
            let mut contexts: Vec<(String, std::path::PathBuf, Option<std::path::PathBuf>)> =
                Vec::new();
            for b in boxes.iter().filter(|b| selected(b)) {
                if let Some((ctx, df)) = resolved_build_context(b, &base, &root)? {
                    contexts.push((b.name.clone(), ctx, df));
                }
            }
            let selected_boxes: Vec<&crate::compose::ComposeBox> =
                boxes.iter().filter(|b| selected(b)).collect();
            let set = watch::watch_set(&selected_boxes, &contexts);
            // Resolved here rather than threaded through `TerminalOpts`: `watch` is the only terminal
            // verb that spawns kern again, and widening a struct six verbs share for one of them is
            // the wrong trade.
            let self_exe = std::env::current_exe()
                .map_err(|e| Error::Compose(format!("locating kern: {e}")))?;
            return watch::run(set, file, &self_exe).map(|()| true);
        }
        ComposeAction::Port => {
            // `kern compose <file> port <service> <container-port>` -> `IP:PORT` on stdout.
            //
            // READ FROM THE RUNNING BOX, NOT FROM THE FILE. The file says what was asked for; the
            // registry entry says what was actually bound, and those differ exactly when it matters
            // (a bind that failed refuses the box, but a stack brought up from an EDITED file that
            // has not been re-upped would otherwise print an address nothing serves). The cost is
            // that the service has to be running, which is also what `docker compose port` requires.
            //
            // Exit code is the contract as much as the output: a caller writes
            // `addr=$(kern compose f port web 8000) || exit 1`, so every "no answer" path has to be
            // an Err rather than an empty line with status 0.
            let (svc, want) = match services {
                [s, p] => (s.as_str(), p.as_str()),
                _ => {
                    return Err(Error::Compose(format!(
                        "compose port takes exactly two arguments, the service and its container \
                         port: `kern compose {file} port <service> <container-port>`"
                    )))
                }
            };
            // Parsed BEFORE anything is looked up, by the same function `kern port` uses, so a typo
            // is named as a typo instead of reported as "not published" (which would send the
            // reader to the wrong file) and the two verbs cannot disagree about what a port is.
            let (want_port, want_udp) = parse_container_port(want)?;
            // BOTH SPELLINGS, because the caller's word has already been mapped: the selection
            // above rewrites a known service name into its scoped box name, so `svc` arrives here as
            // `<pod>-<token>-web` for a valid service and as the raw word for an unknown one. Match
            // either, and report the FILE's names, which is what the reader typed.
            let Some(b) = boxes.iter().find(|b| b.name == svc || b.service == svc) else {
                let known: Vec<&str> = boxes.iter().map(|b| b.service.as_str()).collect();
                return Err(Error::Compose(format!(
                    "no service '{svc}' in {file}; it defines: {}",
                    known.join(", ")
                )));
            };
            let Some(inst) = registry::list().into_iter().find(|i| i.name == b.name) else {
                return Err(Error::Compose(format!(
                    "service '{}' is not running, so nothing is published for it; bring the stack \
                     up first: `kern compose {file} up`",
                    b.service
                )));
            };
            let published = crate::ports::parse_display_list(&inst.ports);
            if published.is_empty() {
                return Err(Error::Compose(format!(
                    "service '{}' publishes no ports",
                    b.service
                )));
            }
            // Selection shared with `kern port` (TCP first, then UDP, never both), and an explicit
            // `/tcp`/`/udp` narrows to exactly that protocol.
            let hit = match want_udp {
                Some(udp) => published
                    .iter()
                    .find(|m| m.box_port == want_port && m.udp == udp),
                None => published_mapping(&published, want_port),
            };
            let Some(m) = hit else {
                let have: Vec<String> = published
                    .iter()
                    .map(|m| format!("{}{}", m.box_port, if m.udp { "/udp" } else { "" }))
                    .collect();
                // `b.service`, not `svc`: the caller's word was rewritten into the scoped box
                // name upstream, and echoing `pod-token-web` back at someone who typed `web` makes
                // them hunt for a name their file does not contain.
                return Err(Error::Compose(format!(
                    "container port {want_port} is not published by '{}'; it publishes: {}",
                    b.service,
                    have.join(", ")
                )));
            };
            println!("{}", published_address(m));
            return Ok(true);
        }
        ComposeAction::Ps => {
            // Reuse `kern ps` itself, scoped to this stack - one renderer, so the compose view can
            // never drift from `kern ps` (same columns, same status rules, same --json). `-a`
            // threads straight through, so `compose ps -a` shows the stack's recently-exited services;
            // the phantom worry (a PRIOR run of the same pod name) is closed at the source by `down`
            // reaping its own boxes' sidecars precisely (see `ComposeAction::Down`).
            //
            // THE STACK'S OWN BOX NAMES ARE THE SELECTION, in every mode, and no registry filter is
            // passed. Each filter tried before lost something, all MEASURED: `pod=` showed nothing for a
            // `--no-pod` stack (an empty `pod` field) and missed the services outside the pod
            // (`network_mode: host` / `none`: `compose ps -a` listed `web` and not the two running
            // beside it, where Docker lists all three); the `<pod>-` substring caught other projects'
            // boxes (`compose -p dn ps -a` listed `rdn-1922546`). The names come from the file, so a
            // `container_name:` member and every running replica are in them.
            // `--services` ANSWERS FROM THE FILE, not from the registry, which is Docker's
            // behaviour and the only one that is useful: the list a deploy script iterates must be
            // the same whether the stack is up or down. Every other form asks `kern ps`.
            if o.ps_services {
                for b in boxes.iter().filter(|b| selected(b)) {
                    println!("{}", b.service_name());
                }
                return Ok(true);
            }
            // `--format json` is the spelling `docker compose ps` takes; `kern ps` calls the same
            // thing `--json`, so the two words are mapped onto the one renderer rather than
            // duplicating it. Any other template goes through as a template.
            let (shape, template) = match o.ps_format {
                // NDJSON, not an array: see `JsonShape::Lines` for the version this tracks.
                Some(f) if f.eq_ignore_ascii_case("json") => (JsonShape::Lines, None),
                Some(f) => (JsonShape::No, Some(f)),
                None => (JsonShape::No, None),
            };
            let as_json = shape != JsonShape::No;
            // `compose ps SERVICE...` LISTS THOSE SERVICES. The names were parsed and dropped, so
            // `ps -q stable` printed every service of the stack (MEASURED against Docker on a
            // recreate check, where it made the answer depend on the order of two lines).
            // With no service named, every box of this stack: its names are the selection.
            let only: Vec<String> = boxes
                .iter()
                .filter(|b| selected(b))
                .map(|b| b.name.clone())
                .collect();
            // Each box's SERVICE as the file names it: a replica's is the replicated service's, a
            // `container_name:`'s is still its service's, as Docker's SERVICE column shows them.
            let service_of_box: Vec<(String, String, String)> = boxes
                .iter()
                .map(|b| {
                    (
                        b.name.clone(),
                        b.replica_of
                            .clone()
                            .unwrap_or_else(|| b.service_name().to_string()),
                        b.image.clone().unwrap_or_default(),
                    )
                })
                .collect();
            let rc = ps(
                shape,
                o.ps_quiet,
                all,
                &[],
                template,
                // `--no-trunc`/`--last` are `kern ps`'s; the compose view adds the service selection
                // and Docker's `-q` answer, an ID, through the ONE renderer.
                PsView {
                    only: Some(&only),
                    ids: true,
                    compose: true,
                    services: Some(&service_of_box),
                    ..PsView::default()
                },
            );
            // The lines below explain a DEGRADED stack to a person. A machine-readable form has no
            // room for prose, and a script parsing NDJSON must not be handed a sentence.
            if as_json || o.ps_quiet || template.is_some() {
                return rc.map(|()| true);
            }
            // DEGRADED EDGES, NAMED HERE, because this is where a person looks to decide whether
            // something is wrong. A `--no-pod` stack's relays repair themselves; an edge that could
            // not be rebuilt is left alone so the rest keep working, and that trade is only
            // acceptable if the loss is reported somewhere. Silence would make it the partial
            // failure this codebase refuses.
            // ONLY WHILE A LIVE HOLDER OWNS THE FILE. `degraded` is written by the holder and
            // removed by `down`; a holder that is SIGKILLed or dies with the session leaves it
            // behind, and reading it then reports edges that are down on a stack that has no relays
            // at all. MEASURED: kill the holder without a `down` and `compose ps` kept naming two
            // edges as down for a set of relays that no longer existed.
            //
            // The liveness of the holder is a fact about a process; the file is a leftover. This is
            // the same rule the no-pod mode follows after it stopped being inferred from the plan
            // file's presence.
            if let Ok(rdir) = crate::relayhold::stack_dir(pod) {
                if crate::relayhold::holder_pid(&rdir).is_some() {
                    if let Ok(edges) =
                        std::fs::read_to_string(crate::relayhold::degraded_path(&rdir))
                    {
                        for e in edges.lines().filter(|l| !l.is_empty()) {
                            let p = crate::ui::Palette::detect();
                            eprintln!("{}peer edge DOWN: {e}{}", p.r, p.z);
                        }
                    }
                }
            }
            // Without `-a`, a running-only view cannot answer "which service died?" - point AT the
            // answer when the file defines more services than are up, instead of leaving the user to
            // know that the pod name is the stack name.
            if !all {
                let defined = boxes.len();
                // Counted the same way the view above selects, or the count contradicts the rows.
                let running = registry::list()
                    .iter()
                    .filter(|b| boxes.iter().any(|x| x.name == b.name))
                    .count();
                // ONLY WHEN `ps -a` HAS SOMETHING TO SHOW: before the first `up` and after a `down`
                // it pointed at a view with only its header (MEASURED in an external round).
                let exited = registry::list_exited()
                    .iter()
                    .any(|e| boxes.iter().any(|x| x.name == e.name));
                if running < defined && exited {
                    let p = crate::ui::Palette::detect();
                    eprintln!(
                        "{d}{running}/{defined} services running - exited: kern compose … ps -a{z}",
                        d = p.d,
                        z = p.z
                    );
                }
            }
            return rc.map(|()| true);
        }
        ComposeAction::Logs => {
            // EVERY LINE CARRIES DOCKER'S PREFIX, `api-1   | a1`: the container's name without the
            // project (`<service>-<n>`, or `container_name:`), padded to the longest, then `  | `.
            // MEASURED on Docker Compose 5.3.1, with and without `-f` and for one service too; kern
            // printed `=== name ===` headings without `-f` and nothing for one service.
            // `--no-log-prefix` leaves the lines bare.
            // In the order of the service names, as Docker Compose 5.3.1 printed them (measured:
            // `api-server-1`, `done-1`, `ev-rest` for a file listing `rest` first).
            let mut chosen: Vec<&crate::compose::ComposeBox> =
                boxes.iter().filter(|b| selected(b)).collect();
            chosen.sort_by(|a, b| a.service_name().cmp(b.service_name()));
            let labels: Vec<String> = chosen
                .iter()
                .map(|b| {
                    if o.no_log_prefix {
                        String::new()
                    } else {
                        docker_log_label(b, pod)
                    }
                })
                .collect();
            let width = labels.iter().map(|l| l.chars().count()).max().unwrap_or(0);
            // Padded here to the width of ALL the services named, as Docker aligns them, so the
            // follow below (which aligns only the ones still running) keeps the same column.
            let padded: Vec<String> = labels
                .iter()
                .map(|l| {
                    if l.is_empty() {
                        String::new()
                    } else {
                        format!("{l:<width$}")
                    }
                })
                .collect();
            let mut who = Vec::new();
            for (b, label) in chosen.iter().zip(&padded) {
                let running = if follow {
                    registry::find_ref(&b.name)
                } else {
                    None
                };
                if let Some(ins) = running {
                    // `-f`: what it wrote so far and what it writes next, through the follow.
                    match Followed::open(
                        label.clone(),
                        b.name.clone(),
                        ins.pid,
                        Replay::AllRuns(tail),
                    ) {
                        Ok(Some(f)) => who.push(f),
                        Ok(None) => {}
                        Err(e) => eprintln!("compose logs: {}: {e}", b.service_name()),
                    }
                    continue;
                }
                // THE SERVICE'S EARLIER RUNS FIRST, as Docker's log of a container spans its
                // restarts (see `Followed::open`). Not with `--timestamps` or a time window: those
                // read the newest run's time index, and the earlier runs have none to read.
                // STREAMED THROUGH THE PREFIX, not collected: a 16 MiB log was held three times
                // (read, collected, prefixed) before its first line reached the reader.
                use std::io::Write as _;
                let stdout = std::io::stdout();
                let mut w = PrefixWriter::new(std::io::BufWriter::new(stdout.lock()), label);
                if !o.log_timestamps && o.log_window == (None, None) {
                    let _ = w.write_all(&earlier_runs(&b.name, tail));
                }
                // A service that never started has no log: report it and keep going, so one
                // missing service can't hide the others' output.
                if let Err(e) = crate::commands::inspect::logs_to(
                    &b.name,
                    tail,
                    o.log_timestamps,
                    o.log_window,
                    &mut w,
                ) {
                    eprintln!("compose logs: {}: {e}", b.name);
                }
                let _ = w.finish();
            }
            if !who.is_empty() {
                follow_many(who, &FOLLOW_FOREVER, false)?;
            }
            return Ok(true);
        }
        ComposeAction::Pull => {
            // `pull_policy:` DECIDES HERE TOO. `up` honoured it and this verb did not, so on a file
            // whose services declare `pull_policy: never` kern went to the registry for a name that
            // only exists locally, failed, and aborted the run - leaving every image AFTER it
            // unfetched. MEASURED by a later pass on Sentry's official compose file, where
            // 48 of 57 services carry the key and 21 also carry `build:`: the verb could not succeed
            // at all. The image of a service that is BUILT is produced by `compose build`, so a
            // registry that does not have it is not an error either; it is reported and the pull
            // carries on, which is what Docker does with the same file.
            let (mut pulled, mut never, mut buildable) = (0usize, 0usize, Vec::new());
            for b in boxes.iter().filter(|b| selected(b)) {
                let Some(img) = b.image.as_deref() else {
                    continue;
                };
                if b.pull.as_deref() == Some("never") {
                    never += 1;
                    continue;
                }
                match pull(img, None, None, true) {
                    Ok(()) => pulled += 1,
                    // A service that declares `build:` is ALWAYS tolerated here (its image is
                    // produced locally); `--ignore-pull-failures` extends that to every service,
                    // which is what the flag means and what Docker does with it.
                    Err(e) if b.build.is_some() || o.ignore_pull_failures => {
                        buildable.push((b.service_name(), e))
                    }
                    Err(e) => return Err(e),
                }
            }
            println!("compose pull: {pulled} image(s) up to date");
            if never > 0 {
                println!("compose pull: {never} service(s) skipped: `pull_policy: never`");
            }
            // NAMED, not counted: a reader who wanted these images needs to know which ones are not
            // there and what the next command is.
            if !buildable.is_empty() {
                let names: Vec<&str> = buildable.iter().map(|(n, _)| *n).collect();
                println!(
                    "compose pull: {} service(s) not in a registry: {}",
                    buildable.len(),
                    names.join(", ")
                );
                println!(
                    "compose pull: `kern compose build` produces the ones that declare `build:`"
                );
            }
            return Ok(true);
        }
        ComposeAction::Build => {
            let self_exe = std::env::current_exe()
                .map_err(|e| Error::Compose(format!("locating kern: {e}")))?;
            resolve_builds_for(
                boxes,
                file,
                &self_exe,
                true,
                None,
                o.build_args,
                BuildPolicy::Always,
            )?;
            println!("compose build: done");
            return Ok(true);
        }
        ComposeAction::Down => {
            // ORPHANS FIRST, while the pod still exists to read membership from: `tear_down_stack`
            // removes the pod, and after that there is nothing left to ask which boxes were its
            // members.
            let orphans = if o.remove_orphans {
                remove_orphan_boxes(boxes, pod)
            } else {
                Vec::new()
            };
            let all: Vec<String> = boxes.iter().map(|b| b.name.clone()).collect();
            // `-t N` IS THE GRACE OF THIS TEARDOWN, as Docker reads `down -t`. MEASURED on this
            // desktop: `compose down -t 0` of three `sleep` services took 10.27 s, the whole
            // default grace, where Docker kills at once.
            let (stopped, pod_existed) =
                tear_down_stack_keeping(boxes, &all, pod, true, o.stop_timeout, DeafInit::KillIdle)
                    .0;
            // THE LOGS GO WITH THE SERVICES, as Docker removes a container's log with it: the next
            // `up` starts each service with an empty history, and a stack brought up and down in a
            // loop no longer leaves one log file per run behind (measured: five runs of one service
            // survived its `down`).
            for n in &all {
                remove_logs_of(n);
            }
            print_down_summary(stopped, pod_existed, pod);
            if !orphans.is_empty() {
                println!(
                    "compose down: {} orphan(s) stopped: {}",
                    orphans.len(),
                    orphans.join(", ")
                );
            }
            // `--rmi <local|all>`, AFTER the stop and before the volumes: an image cannot be
            // removed while a box still has it mounted as an overlay lower, and `down` is the moment
            // that stops being true. `local` is Docker's "only what this file produced", which for
            // kern is precisely the services that declare `build:` - removing a service's PULLED
            // image would take somebody else's copy of `postgres:14` off the machine.
            if let Some(all_images) = o.rmi {
                let mut refs: Vec<&str> = boxes
                    .iter()
                    .filter(|b| all_images || b.build.is_some())
                    .filter_map(|b| b.image.as_deref())
                    .collect();
                refs.sort_unstable();
                refs.dedup();
                // THROUGH THE ONE REMOVAL FUNCTION `kern rmi` uses, so this cannot come to mean
                // something different from the verb it borrows. `None` back is "no such entry",
                // which for an image that was never pulled is the normal case here and not an error.
                let cache = imagecache::cache_dir();
                let mut gone = 0usize;
                let mut absent: Vec<&str> = Vec::new();
                for r in &refs {
                    let hold = registry::hold_builds(&cache);
                    let mut used = imageuse::InUse::read(&cache);
                    if let Some(h) = used.holder(&cache, r) {
                        println!("compose down: kept {r}: {} uses it", h.who_and_cure().0);
                        continue;
                    }
                    match imagecache::remove_images(&cache, &[r], false, &mut used, hold) {
                        Some(_) => gone += 1,
                        None => absent.push(r),
                    }
                }
                println!(
                    "compose down: {gone} image(s) removed{}",
                    if all_images {
                        ""
                    } else {
                        " (built by this file)"
                    }
                );
                if !absent.is_empty() {
                    println!(
                        "compose down: {} not in the local cache: {}",
                        absent.len(),
                        absent.join(", ")
                    );
                }
            }
            if o.remove_volumes {
                match remove_project_volumes(boxes, pod) {
                    Ok(0) => println!("compose down: no named volumes to remove"),
                    Ok(n) => println!("compose down: {n} named volume(s) removed"),
                    Err(e) => return Err(e),
                }
            }
            return Ok(true);
        }
        ComposeAction::Stop | ComposeAction::Kill => {
            // `stop` touches ONLY this file's services and never tears the pod down itself; `down`
            // removes the pod unconditionally. The distinction is real when the pod has members that
            // are NOT in this file (someone ran `kern box --pod <same>`): those keep running and the
            // pod with them. With no such member the pod still goes, because `kern stop` collapses a
            // pod once its LAST member exits (a deliberate, documented invariant - see `stop`); a
            // later `compose start` recreates it and services reach each other by name again.
            // ONLY THE SERVICES NAMED, and before this they were validated and then ignored: `stop b`
            // on an a/b/c stack stopped all three and reported "3 box(es) stopped" for one name. A
            // selector that is accepted and not honoured is the same class of defect as a cap that is
            // accepted and not enforced, which is the one thing this codebase refuses to do quietly.
            // No dependency expansion, matching Docker Compose: the named services are the whole
            // instruction, and pulling in a dependency would stop something the user did not name.
            // THE MODE IS READ BEFORE THE STOP, because afterwards there is nothing left to ask: a
            // stopped box leaves no registry entry to carry it. A stack running under `--no-pod` has
            // no pod at all, and the two-state message below called that "gone with its last member"
            // - false twice over, since nothing was ever there and the other services were still
            // running. Reported by a later pass against the released 0.8.6 binary.
            let was_no_pod = boxes
                .iter()
                .any(|b| registry::find(&b.name).is_some_and(|i| i.pod.is_empty()));
            // The same selection as before, and the ordering still read from the WHOLE graph: a
            // `stop web` must not lose the order the full teardown has.
            let chosen: Vec<String> = boxes
                .iter()
                .filter(|b| selected(b))
                .map(|b| b.name.clone())
                .collect();
            let kill = action == ComposeAction::Kill;
            // `kill -s <SIGNAL>` other than KILL: the signal to each chosen service's init and
            // nothing else, as `docker compose kill -s HUP` reloads rather than stops.
            if let Some(sig) = o.kill_signal.filter(|s| kill && *s != libc::SIGKILL) {
                let live: Vec<String> = chosen
                    .iter()
                    .filter(|n| registry::find(n).is_some())
                    .cloned()
                    .collect();
                if live.is_empty() {
                    return Err(Error::Compose(
                        "compose kill: no running service to signal".to_string(),
                    ));
                }
                crate::commands::inspect::signal_boxes(&live, false, sig)?;
                return Ok(true);
            }
            // `kill` is the stop with no grace: SIGKILL now, the exit recorded as 137.
            let grace = if kill { Some(0) } else { o.stop_timeout };
            let names = stop_stack(boxes, &chosen, pod, grace, DeafInit::KillIdle).stopped;
            let (verb, done) = if kill {
                ("kill", "killed")
            } else {
                ("stop", "stopped")
            };
            if was_no_pod {
                // No pod is named, because none exists. `start` is still the way back, and it carries
                // the mode forward on its own.
                println!(
                    "compose {verb}: {} {done} (this stack runs without a pod)",
                    crate::ui::containers(names.len())
                );
                return Ok(true);
            }
            let pod_alive = crate::pod::holder_pid(pod).is_some();
            println!(
                "compose {verb}: {} {done}, pod '{pod}' {}",
                crate::ui::containers(names.len()),
                if pod_alive {
                    "still up (other members remain)"
                } else {
                    "gone with its last member (`start` recreates it)"
                }
            );
            return Ok(true);
        }
        // `restart` = stop everything, then fall through to the full bring-up below.
        ComposeAction::Restart => {
            // ⛔ THE BRING-UP'S REFUSAL IS ASKED BEFORE ANYTHING IS STOPPED. It was asked after:
            // MEASURED 2026-11-14 on a web stack with two GPU services, `restart api0 api1`
            // without `--allow-device-grants` killed both (exit 137) and then refused to start
            // them, leaving nginx answering 502. The same question, of the same boxes, as the
            // bring-up below asks, so the two cannot disagree.
            // Of the services being restarted, as the bring-up below asks it.
            let restarting: Vec<&crate::compose::ComposeBox> =
                boxes.iter().filter(|b| selected(b)).collect();
            if let Some(msg) = device_grant_problem(restarting, allow_device_grants) {
                return Err(Error::Compose(msg));
            }
            // Same selection as `stop`; the bring-up below narrows to the same names, so
            // `restart b` stops and starts b and leaves its peers alone.
            // The same selection as before, and the ordering still read from the WHOLE graph: a
            // `stop web` must not lose the order the full teardown has.
            let chosen: Vec<String> = boxes
                .iter()
                .filter(|b| selected(b))
                .map(|b| b.name.clone())
                .collect();
            let names = stop_stack(boxes, &chosen, pod, o.stop_timeout, DeafInit::KillIdle).stopped;
            // A restarted service is ONE service in `ps -a`, as a restarted container is one
            // container: the run that was stopped leaves no exited row beside the new one. Its log
            // is kept, which is what `logs` across a restart reads.
            registry::clear_waitexit_pod(pod, &names);
            println!(
                "compose restart: {} stopped, restarting",
                crate::ui::containers(names.len())
            );
        }
        // `Run` is terminal but does its work in `compose()`, where the pod name, the project
        // directory and the resolved box flags all are. It falls through here for the same reason
        // `Up` does: this function answers "did a read-only verb already finish", and it did not.
        // `cp` IS TERMINAL and is answered here, where the box names are already resolved.
        ComposeAction::Cp => {
            let (Some(a), Some(b)) = (services.first(), services.get(1)) else {
                return Err(Error::Compose(format!(
                    "cp takes two paths: `kern compose {file} cp <service>:<path> <dst>` or the \
                     reverse"
                )));
            };
            // Rewrite `<service>:<path>` to `<box>:<path>` on whichever side names one. A side with
            // no colon is a host path and is passed through untouched; a side whose name is not a
            // service is left alone too, so `kern cp`'s own "no box named …" still reports it.
            let to_box = |arg: &String| -> String {
                match arg.split_once(':') {
                    Some((who, path)) => match boxes
                        .iter()
                        .find(|b| b.service_name() == who || b.name == who)
                    {
                        Some(b) => format!("{}:{}", b.name, path),
                        None => arg.clone(),
                    },
                    None => arg.clone(),
                }
            };
            crate::boxcp::cp(&to_box(a), &to_box(b), false)?;
            return Ok(true);
        }
        ComposeAction::Wait => {
            // THE EXIT CODE IS THE ANSWER, not the printed number, and that is the difference
            // between this verb and `kern wait`. A CI job writes `docker compose wait tests` and
            // branches on the status; Docker documents it as the code of the FIRST container to
            // stop, and a version of this that always exited 0 would report every failing suite as
            // a pass. `kern wait <box>` keeps printing and exiting 0 - it is older than this verb,
            // its contract is frozen with the CLI, and a script reading its stdout is already
            // correct. The two are spelled differently on purpose and each says so.
            //
            // FIRST TO STOP means observed first, so the boxes are polled TOGETHER rather than
            // waited on in file order: a sequential wait would report whichever service the file
            // happens to list first, which is not the same question. Every service is still waited
            // for, as Docker does, so the verb means "the stack has finished" and not "one of them
            // has".
            let names: Vec<String> = boxes
                .iter()
                .filter(|b| selected(b))
                .map(|b| b.name.clone())
                .collect();
            if names.is_empty() {
                return Err(Error::Compose(format!("no services selected in {file}")));
            }
            let mut pending: Vec<String> = names.clone();
            let mut first: Option<i32> = None;
            while !pending.is_empty() {
                pending.retain(|n| {
                    let code = match registry::find_ref(n) {
                        // Still in the registry: still running, whatever a stale sidecar says.
                        Some(_) => return true,
                        None => registry::list_exited()
                            .into_iter()
                            .find(|e| e.name == *n)
                            .map(|e| e.code),
                    };
                    match code {
                        Some(c) => {
                            println!("{} {c}", short_service_name(boxes, n, pod));
                            // ONLY THE FIRST is adopted: a later service's status is reported on
                            // stdout and does not overwrite the one this verb promised to return.
                            if first.is_none() {
                                first = Some(c);
                            }
                            false
                        }
                        // Gone from the registry with no record: a foreground box left no
                        // supervisor to write one, and there is no code to adopt. Reported and
                        // dropped, rather than polled forever for a number that is not coming.
                        None => {
                            eprintln!(
                                "kern: service '{}' is gone and left no exit record (a foreground box has no supervisor to write one)",
                                short_service_name(boxes, n, pod)
                            );
                            false
                        }
                    }
                });
                if !pending.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
            return match first {
                Some(0) | None => Ok(true),
                Some(c) => Err(Error::Workload(c)),
            };
        }
        ComposeAction::Events => {
            // SCOPED BY THE NAME PREFIX AND NOT BY THE POD, for the reason `ps` above documents at
            // length: a `--no-pod` member carries an empty `pod` field, so a pod filter would stream
            // nothing for exactly the stacks whose members are most separated. Box names are already
            // `<pod>-<service>` in both wirings.
            events_filtered(Some(&format!("{pod}-")))?;
            return Ok(true);
        }
        ComposeAction::Images => {
            // FROM THE FILE AND THE CACHE, never from the registry: the answer must be the same
            // whether the stack is up or down, which is what a deploy script asking "do I have these
            // locally" needs. A service that only declares `build:` has no image reference to report
            // and says so, rather than being left out of a list its author expects to be complete.
            let cache = cache_dir();
            // `--format json`: THE SAME SPELLING `compose ps` TAKES, on the same flag, because a
            // script that reads one of these two reads the other. It was a table and nothing else,
            // so `compose images --format json` printed columns to a caller parsing fields - the
            // failure `ps --format` already had and already fixed.
            let as_json = o.ps_format.is_some_and(|f| f.eq_ignore_ascii_case("json"));
            // One row per service, computed once, so the table and the JSON describe the same set.
            let rows: Vec<(String, String, u64, &'static str)> = boxes
                .iter()
                .filter(|b| selected(b))
                .map(|b| match b.image.as_deref().filter(|i| !i.is_empty()) {
                    Some(i) => {
                        let stem = sanitize_ref(i);
                        let (bytes, dangling) = image_stat(&cache, &stem);
                        // IS IT HERE AT ALL, THEN IS IT WHOLE, and in that order. `image_stat`
                        // answers "dangling" for an image with no payload, and an image that was
                        // never pulled has no payload either - so asking about dangling first
                        // reported a ref nobody has ever fetched as a BROKEN local image, which
                        // sends the reader to `rmi` something that does not exist instead of to
                        // `pull` something that does. The `.ok` sentinel is the "we have this"
                        // marker; only past it does dangling mean what it says.
                        let state = if !cache.join(format!("{stem}.ok")).exists() {
                            "absent"
                        } else if dangling {
                            "dangling"
                        } else {
                            "cached"
                        };
                        (b.service_name().to_string(), i.to_string(), bytes, state)
                    }
                    // A service that only BUILDS has no image reference to report, which is a fact
                    // and not a blank: an empty string here would read as "no image", and the
                    // service does have one, it just does not have a NAME for it yet.
                    None => (b.service_name().to_string(), String::new(), 0, "build"),
                })
                .collect();
            if as_json {
                let out = kern_common::json_array(&rows, |(svc, img, bytes, state)| {
                    format!(
                        "{{\"service\":{},\"image\":{},\"size_bytes\":{},\"state\":{}}}",
                        json_str(svc),
                        json_str(img),
                        bytes,
                        json_str(state),
                    )
                });
                println!("{out}");
                return Ok(true);
            }
            let p = crate::ui::Palette::detect();
            let widths = rows
                .iter()
                .map(|r| (r.0.chars().count(), r.1.chars().count()));
            let (sw, iw) = widths.fold((24, 44), |m, w| (m.0.max(w.0), m.1.max(w.1)));
            println!(
                "{d}{:<sw$} {:<iw$} {:>10}{z}",
                "SERVICE",
                "IMAGE",
                "SIZE",
                d = p.d,
                z = p.z
            );
            for (svc, img, bytes, state) in &rows {
                let (image, size) = match *state {
                    "build" => ("(build)".to_string(), "-".to_string()),
                    "dangling" => (crate::ui::scrub(img), "dangling".to_string()),
                    "cached" => (crate::ui::scrub(img), human_bytes(*bytes)),
                    _ => (crate::ui::scrub(img), "not cached".to_string()),
                };
                println!("{svc:<sw$} {image:<iw$} {size:>10}");
            }
            return Ok(true);
        }
        ComposeAction::Push => {
            // A SERVICE WITHOUT `build:` IS NOT YOURS TO PUBLISH, and the first version of this verb
            // did not know that. It pushed every service carrying an `image:`, which on an ordinary
            // stack means `postgres:17` and `rabbitmq:3-management` - images the file merely names
            // and the cache merely pulled. MEASURED on a two-service file: `compose push` went
            // straight at `postgres:17` and got as far as squashing it before failing for an
            // unrelated reason. With credentials and a writable namespace it would have succeeded,
            // which is the outcome worth designing against: publishing somebody else's image under
            // your name, from a verb the author expected to publish theirs.
            //
            // Docker's rule is the one that makes sense and it is the one applied here: `push`
            // publishes what this file BUILDS. `build:` says the bytes are this project's; `image:`
            // says where they go. A service with one and not the other is named as skipped, because
            // "nothing happened" and "nothing needed to happen" are different answers and only one
            // of them is good news.
            let mut pushed = 0usize;
            for b in boxes.iter().filter(|b| selected(b)) {
                let image = b.image.as_deref().filter(|i| !i.is_empty());
                match (b.build.is_some(), image) {
                    (true, Some(i)) => {
                        push(i, None)?;
                        pushed += 1;
                    }
                    (true, None) => eprintln!(
                        "kern: note: service '{}' builds an image but declares no `image:`, so there is no name to push it under - skipped",
                        b.service_name()
                    ),
                    (false, _) => eprintln!(
                        "kern: note: service '{}' declares no `build:`, so its image is not this project's to publish - skipped",
                        b.service_name()
                    ),
                }
            }
            // PUBLISHING NOTHING IS NOT A SUCCESS, and exiting 0 here said it was. The comment
            // above already draws the distinction and the code did not honour it: every skip
            // printed a note to stderr and the verb still exited 0, so `compose push && deploy`
            // deployed after publishing nothing, which is the whole shape this verb exists inside.
            // A run that published at least one image is a success even if it skipped others: the
            // file said what was its to publish and it went. A run that published NONE has not
            // done what its name says, and says so with a status a script can read.
            if pushed == 0 {
                return Err(Error::Compose(
                    "compose push: no image was published. Only a service with BOTH `build:` (the \
                     bytes are this project's) and `image:` (the name to publish them under) is \
                     pushed; the notes above name each service that was skipped and why"
                        .into(),
                ));
            }
            println!("compose push: {pushed} image(s) published");
            return Ok(true);
        }
        ComposeAction::Rm => {
            // WHAT THERE IS TO REMOVE HERE IS THE BREADCRUMB. kern has no "created but stopped"
            // container, so `docker compose rm`'s object does not exist; what does exist, and what
            // makes a finished service keep showing up in `kern ps -a`, is its exit record. Removing
            // those is the honest reading of the verb, and it is bounded to this stack.
            //
            // A RUNNING SERVICE IS REFUSED, as Docker refuses to remove a running container without
            // `-f`: silently leaving it out would report a number that does not match the file.
            let running: Vec<&str> = boxes
                .iter()
                .filter(|b| selected(b) && registry::find(&b.name).is_some())
                .map(|b| b.service_name())
                .collect();
            if !running.is_empty() {
                return Err(Error::Compose(format!(
                    "these services are still running: {}. Stop them first \
                     (`kern compose {file} stop`), then `rm`",
                    running.join(", ")
                )));
            }
            // THE SAME REAPER `down` USES, bounded to this pod and these names: one definition of
            // "which sidecar belongs to this stack", so `rm` cannot reach a record `down` would
            // leave alone, or miss one it would take.
            let names: Vec<String> = boxes
                .iter()
                .filter(|b| selected(b))
                .map(|b| b.name.clone())
                .collect();
            let removed = registry::clear_waitexit_pod(pod, &names);
            // And their anonymous volumes, as `down` takes them: the next `up` must find fresh ones.
            for n in &names {
                crate::volume::remove_anon_of(n);
            }
            println!("compose rm: {removed} service record(s) removed");
            return Ok(true);
        }
        ComposeAction::Top => {
            // READ FROM THE CGROUP, not from a `ps` inside the box. The image need not contain one,
            // and a distroless or `FROM scratch` service is exactly the case where "what is this
            // running" is hardest to answer any other way. A host that cannot delegate a cgroup has
            // no list to give, and says so per service instead of printing an empty table that reads
            // as "no processes".
            // DOCKER'S TABLE: one for the stack, a row per process, the columns `ps -ef` gives
            // (SERVICE # UID PID PPID C STIME TTY TIME CMD). MEASURED against Docker Compose v5: a
            // script reading `compose top` by column got Docker's ten and kern's two (PID, COMMAND),
            // under a header per service. `#` is the replica, always 1 here.
            let mut any = false;
            let mut rows: Vec<[String; 10]> = Vec::new();
            let mut unreadable: Vec<&str> = Vec::new();
            for b in boxes.iter().filter(|b| selected(b)) {
                let Some(inst) = registry::find(&b.name) else {
                    continue;
                };
                any = true;
                match box_processes(inst.pid1_recorded) {
                    Some(procs) => {
                        for (pid, cmd) in procs {
                            if let Some(r) = top_row(b.service_name(), pid, &cmd) {
                                rows.push(r);
                            }
                        }
                    }
                    None => unreadable.push(b.service_name()),
                }
            }
            if !any {
                println!("compose top: no service of this stack is running");
                return Ok(true);
            }
            if !rows.is_empty() {
                let header = [
                    "SERVICE", "#", "UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD",
                ];
                let mut width = header.map(str::len);
                for r in &rows {
                    for (w, cell) in width.iter_mut().zip(r.iter()) {
                        *w = (*w).max(cell.chars().count());
                    }
                }
                let line = |cells: &[&str]| {
                    let mut out = String::new();
                    for (i, c) in cells.iter().enumerate() {
                        if i + 1 == cells.len() {
                            out.push_str(c);
                        } else {
                            out.push_str(&format!("{c:<w$}  ", w = width[i]));
                        }
                    }
                    out
                };
                println!("{}", line(&header));
                for r in &rows {
                    let cells: Vec<&str> = r.iter().map(String::as_str).collect();
                    println!("{}", line(&cells));
                }
            }
            for s in unreadable {
                println!(
                    "{s}: no delegated cgroup on this host, so the process list cannot be read - \
                     `kern doctor` says which host you are on"
                );
            }
            return Ok(true);
        }
        ComposeAction::Version => {
            // WHAT THIS BUILD IMPLEMENTS, in one line a script can read, and the verbs it accepts.
            // Not a Compose Specification version number: kern implements a SUBSET, and printing
            // `2.x` would claim conformance nobody has measured.
            println!(
                "kern {} - compose subset: {}",
                kern_common::VERSION,
                compose_verbs_help()
            );
            return Ok(true);
        }
        ComposeAction::Up | ComposeAction::Start | ComposeAction::Run | ComposeAction::Exec => {}
    }
    Ok(false)
}

/// The name the FILE gives a box, from the scoped name the registry holds.
///
/// A reader of a compose file knows `tests`, not `<project>-tests-1`, and echoing the scoped
/// form back at them is the step that sends people looking for a service their file does not
/// contain. Falls back to the full name when the prefix is not there, which is a box renamed by
/// `container_name:` and therefore already the name its author chose.
///
/// FROM THE BOX'S DEFINITION when the stack has it, and not from the string: with Docker's names a
/// box is `<project>-<service>-1`, and stripping the project left `service-1` in every message.
pub(crate) fn short_service_name(
    boxes: &[crate::compose::ComposeBox],
    box_name: &str,
    pod: &str,
) -> String {
    match boxes.iter().find(|b| b.name == box_name) {
        Some(b) => b.service_name().to_string(),
        None => box_name
            .strip_prefix(&format!("{pod}-"))
            .unwrap_or(box_name)
            .to_string(),
    }
}

/// The processes in a box's cgroup, as `(pid, command line)`, newest kernel order.
///
/// `None` when the box has no cgroup of its own to read - a rootless host with no delegation, which
/// is a real configuration and not an error. An empty `Vec` means the cgroup exists and holds
/// nothing, which is a different fact and gets a different sentence at the call site.
///
/// The command line comes from `/proc/<pid>/cmdline` (NUL-separated argv) and falls back to
/// `/proc/<pid>/comm` for a kernel thread or a process whose argv has been cleared. Every read is
/// best-effort: a process that exits between the listing and the read is skipped rather than
/// failing the whole table.
/// One `compose top` row, read from `/proc` the way `ps -ef` reads it: the user name on the host (as
/// Docker shows it), the parent, the lifetime CPU percentage, the start time (HH:MM today, else the
/// date), the terminal (`?` for none), the CPU time used and the command. `None` when the process is
/// gone between the listing and the read.
fn top_row(service: &str, pid: i32, cmd: &str) -> Option<[String; 10]> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let field = |n: usize| registry::stat_field(&stat, n).and_then(|v| v.parse::<u64>().ok());
    let ppid = field(4)?;
    let tty_nr = field(7).unwrap_or(0);
    let utime = field(14).unwrap_or(0);
    let stime = field(15).unwrap_or(0);
    let start = field(22).unwrap_or(0);
    // SAFETY: sysconf has no preconditions; a failure answers -1, folded to Linux's usual 100.
    let tick = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) })
        .ok()
        .filter(|t| *t > 0)
        .unwrap_or(100);
    let started = started_unix(start)?;
    let now = registry::now_unix();
    let cpu_secs = (utime + stime) / tick;
    let alive = now.saturating_sub(started).max(1);
    let c = (utime + stime) * 100 / tick / alive;
    let uid = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|v| v.split_whitespace().next().map(str::to_string))
        })?;
    let user = std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|pw| {
            pw.lines().find_map(|l| {
                let mut f = l.split(':');
                let name = f.next()?;
                (f.nth(1)? == uid).then(|| name.to_string())
            })
        })
        .unwrap_or(uid);
    let stime_text = {
        // 64-bit seconds, `time_t` on every target kern builds for; the alias is deprecated in
        // `libc` for musl, so it is not named (as in `history::hms`).
        let t = i64::try_from(started).unwrap_or(0);
        // SAFETY: `localtime_r` reads `t` and writes only into `tm`, which lives on this stack frame.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if unsafe { libc::localtime_r((&raw const t).cast(), &mut tm) }.is_null() {
            "?".to_string()
        } else if now.saturating_sub(started) < 86_400 {
            format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
        } else {
            format!("{:02}-{:02}", tm.tm_mon + 1, tm.tm_mday)
        }
    };
    let tty = if tty_nr == 0 {
        "?".to_string()
    } else {
        format!(
            "{}:{}",
            (tty_nr >> 8) & 0xfff,
            (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00)
        )
    };
    Some([
        service.to_string(),
        "1".to_string(),
        user,
        pid.to_string(),
        ppid.to_string(),
        c.to_string(),
        stime_text,
        tty,
        format!(
            "{:02}:{:02}:{:02}",
            cpu_secs / 3600,
            (cpu_secs / 60) % 60,
            cpu_secs % 60
        ),
        crate::ui::scrub(cmd),
    ])
}

fn box_processes(pid1: i32) -> Option<Vec<(i32, String)>> {
    let dir = kern_isolation::box_cgroup_dir(pid1)?;
    if !dir.join("cgroup.procs").exists() {
        return None;
    }
    // The whole tree: a `--privileged` box runs in a nested leaf, and its runtime makes cgroups below.
    let mut out = Vec::new();
    for pid in kern_isolation::box_tree_pids(&dir) {
        let cmd = std::fs::read(format!("/proc/{pid}/cmdline"))
            .ok()
            .map(|b| {
                b.split(|c| *c == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|s| format!("[{}]", s.trim()))
            })
            .unwrap_or_else(|| "(gone)".to_string());
        out.push((pid, cmd));
    }
    Some(out)
}
/// When a service that names an `image:` AND declares `build:` is built.
///
/// ⛔ DOCKER'S RULE, MEASURED with Compose v5.0.2: the published image is used when it is here or
/// can be pulled, and the service is built only when it cannot (an image nobody published) or when
/// `--build` / `pull_policy: build` asks. kern used to build every time, so open-webui's `up`
/// meant a full node and python build from source where docker downloads the image the file names.
/// A service with `build:` and no `image:` has no published image to prefer and is built as before.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BuildPolicy {
    /// Docker's default: the named image if it is here or can be pulled, else build.
    #[default]
    PreferImage,
    /// `--build`, and `kern compose build`: build from source.
    Always,
    /// `--no-build`: never build a service that names an image.
    Never,
}
/// `kern compose <file>` - bring up a stack of boxes (detached) in `depends_on` order. Each
/// service is launched via a fresh `kern box -d` subprocess, so it gets its own scope + registry
/// entry; track the stack with `kern ps`.
pub struct ComposeOpts<'a> {
    /// One or more compose files, merged left-to-right (`-f base.yml -f override.yml`).
    pub files: &'a [String],
    pub action: ComposeAction,
    /// `--wait`: hold after `up` until every service started is ready. See
    /// [`crate::cli::Command::Compose::wait_ready`] for the measured semantics.
    pub wait_ready: bool,
    /// `--wait-timeout N` in seconds; `None` uses kern's own condition timeout.
    pub wait_timeout: Option<u64>,
    /// The argv after `run <service>`; empty means the service's own `command:`.
    pub run_cmd: &'a [String],
    /// `run --rm`.
    pub run_rm: bool,
    /// `--no-deps`.
    pub no_deps: bool,
    /// `--exit-code-from <service>`: adopt that service's status. Implies `abort_on_exit`.
    pub exit_code_from: Option<&'a str>,
    /// `--abort-on-container-exit`: tear the stack down as soon as any service exits.
    pub abort_on_exit: bool,
    /// `up`/`down --remove-orphans`.
    pub remove_orphans: bool,
    /// `ps -q`.
    pub ps_quiet: bool,
    /// `ps --services`.
    pub ps_services: bool,
    /// `ps --format <template|json>`.
    pub ps_format: Option<&'a str>,
    /// `-v` on `down`: also delete the named volumes this project owns (see
    /// [`remove_project_volumes`] for the three conditions that bound what it deletes).
    pub remove_volumes: bool,
    /// `--pull <always|missing|never>`: Docker's per-invocation override of every service's
    /// `pull_policy:`. `None` leaves each service with what its file says.
    ///
    /// IT EXISTS BECAUSE A REAL INSTALLER RUNS IT: Sentry's `install.sh` calls
    /// `docker compose … run --pull=never --rm`, and kern answered `unknown flag`, which ended the
    /// official installation of a stack this runtime claims to run.
    pub pull: Option<&'a str>,
    /// `-t/--timeout <secs>` on `stop`/`down`/`restart`: the grace before the SIGKILL, replacing what
    /// each box recorded at start. `None` keeps each box's own `--stop-timeout`.
    ///
    /// SENTRY'S INSTALLER RUNS `docker compose down -t 30 --remove-orphans`, and kern answered
    /// `unknown flag '-t'`.
    pub stop_timeout: Option<u64>,
    /// `compose kill -s <SIGNAL>`; `None` is SIGKILL, the kill with no grace.
    pub kill_signal: Option<i32>,
    /// `--ignore-pull-failures` on `pull`: a registry that cannot serve an image is reported and the
    /// run continues, instead of ending it. kern already does this for a service that declares
    /// `build:`; the flag asks for it unconditionally, and Sentry's installer passes it.
    pub ignore_pull_failures: bool,
    /// `--build` / `--no-build`: see [`BuildPolicy`].
    pub build_policy: BuildPolicy,
    /// `build --build-arg K=V`, repeatable: forwarded to every service this invocation builds, ON TOP
    /// of the `build.args:` the file declares. The file's value wins for a key both set, which is
    /// Docker's order: the command line is a default for services that did not decide.
    pub build_args: &'a [String],
    /// `run --name <n>`: the one-off's box name. `None` generates `<service>-run-<pid>`.
    pub run_name: Option<&'a str>,
    /// `run --entrypoint <cmd>`: replaces the image's entrypoint for this run only.
    pub run_entrypoint: Option<&'a str>,
    /// `run -e KEY=VALUE`, repeatable: environment for this one-off, applied OVER the service's own.
    pub run_env: &'a [String],
    /// `run -v SRC:DST[:ro]`, repeatable: a mount for this one-off, beside the service's own.
    pub run_volumes: &'a [String],
    /// `up --scale SERVICE=NUM`: see `expand_replicas`.
    pub scale: &'a [String],
    /// `port --index N` / `exec --index N`: the replica N of the first service named.
    pub index: Option<u32>,
    /// `run --user <uid[:gid]>`: the identity this one-off runs as, over the service's own.
    pub run_user: Option<&'a str>,
    /// `down --rmi <local|all>`: `Some(false)` removes the images this file BUILDS, `Some(true)`
    /// every image it names. `None` leaves the image cache alone, which is `down`'s own behaviour.
    pub rmi: Option<bool>,
    /// `-d`: return as soon as the stack is up. Without it, an `up` whose stdout is a TERMINAL
    /// streams the stack's logs and stops the stack on Ctrl-C, as `docker compose up` does. See
    /// [`crate::cli::Command::Compose::detach`] for why the terminal is the condition.
    pub detach: bool,
    pub no_pod: bool,
    /// `--bridge`: a network namespace per service, meeting on a bridge the pod holds.
    pub bridge: bool,
    /// `--allow-privileged`: the operator granting a file's `privileged: true`.
    pub allow_privileged: bool,
    /// `--pod`: keep ONE namespace even when the file expresses segregation, which is the explicit
    /// opt-out of the auto-selection. Mutually exclusive with `no_pod`; the driver refuses both.
    pub force_pod: bool,
    /// `--allow-device-grants`: run a stack whose profiles resolve to HOST DEVICE NODES.
    ///
    /// Every other profile kind narrows: the file names a want, `kern.toml` holds a grant, and the
    /// local grant is a ceiling, so "the local one wins" is the conservative answer by construction.
    /// A `vgpio` profile does not narrow, because its resolution is a device rather than a bound and
    /// there is no ordering on device nodes: `/dev/gpiochip0` is not a smaller `/dev/gpiochip1`. One
    /// host's `leds` may be an LED and another's may be a relay board, and a downloaded compose file
    /// naming `x-kern-vgpio: leds` gets whichever this host has, silently.
    ///
    /// So a device grant asked for BY A COMPOSE FILE is refused unless the person running it says
    /// otherwise HERE, on the command line, where the file cannot reach. The gate is on the property
    /// (does this profile resolve to a device node?) and not on a list of kinds, so a future kind
    /// that also resolves to hardware inherits it without anyone remembering to add it.
    pub allow_device_grants: bool,
    pub tail: Option<usize>,
    pub follow: bool,
    /// `-a/--all` for `ps`: also list the stack's recently-exited services.
    pub all: bool,
    pub services: &'a [String],
    /// `-p/--project-name`: overrides the pod name normally derived from the file's directory.
    pub project: Option<&'a str>,
    /// `--env-file`: the interpolation table, instead of the project `.env`.
    pub env_file: Option<&'a str>,
    /// `--project-root <dir>`: the directory the file's paths may reach (see [`compose_root`]).
    pub project_root: Option<&'a str>,
    /// `--profile` (repeatable): profiles to activate, like `COMPOSE_PROFILES`.
    pub profiles: &'a [String],
    /// Where `files` came from, which decides two things Docker ties to it (see [`ComposeFilesFrom`]).
    pub files_from: ComposeFilesFrom,
    /// `config`'s views and output (see [`ConfigFlags`]).
    pub config_flags: &'a ConfigFlags,
    /// `logs -t/--timestamps`: prefix each line with the time the index recorded for it.
    pub log_timestamps: bool,
    /// `logs --since` / `--until` as unix nanoseconds. See `boxlog::Stamper::window` for why a line
    /// the index cannot place is kept rather than dropped.
    pub log_window: (Option<u64>, Option<u64>),
    /// `logs --no-log-prefix`: drop the `=== <service> ===` heading, so the output of several
    /// services is one stream a downstream parser can read without stripping kern's own lines.
    pub no_log_prefix: bool,
    /// `up --force-recreate` / `up --no-recreate`. See [`RecreatePolicy`].
    pub recreate: RecreatePolicy,
    /// `up -V/--renew-anon-volumes`: discard this project's ANONYMOUS volumes before bring-up, so
    /// each is seeded from its image again instead of carrying the last run's contents.
    ///
    /// kern names an anonymous volume from the service and the path it mounts at
    /// (`<project>_anon-<service>-<path>`) rather than from a random id, which is what makes it
    /// reused across `up` the way Compose reuses Docker's. That reuse is the whole thing this flag
    /// turns off, and the derived name is also what BOUNDS the deletion: only this project's
    /// volumes, and only the ones it synthesised.
    pub renew_anon_volumes: bool,
}

/// compose-go's `NormalizeProjectName`: lower case, only `[a-z0-9_-]`, no leading `_` or `-`.
/// MEASURED on Docker Compose 5.3.1: a directory `My.App_X` is the project `myapp_x`, `__-x` is
/// `x`, and `name: Bad Name` is `badname`.
pub(crate) fn normalize_project_name(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '-')
        .collect::<String>()
        .trim_start_matches(['_', '-'])
        .to_string()
}

/// Docker's default project name for a compose file: its directory's name, normalized
/// ([`normalize_project_name`]). Empty when nothing of the name survives, which Docker refuses
/// ("project name must not be empty"). Two directories with one name are one project, as under
/// Docker; `-p` tells them apart.
fn compose_pod_name(file: &str) -> String {
    let path = std::path::Path::new(file);
    // `-` (stdin) is no file to canonicalize: it stands in the current directory, which is Docker's
    // project directory for it, so its absolute path's parent is the directory named.
    let canon = std::fs::canonicalize(path)
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf());
    let dir = canon
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    normalize_project_name(dir)
}

/// The name kern gave a stack before it took Docker's, `<dir>-<hash of the file's path>`: read only
/// to find a stack still running under it, and its volumes.
pub(crate) fn legacy_pod_name(file: &str) -> String {
    let path = std::path::Path::new(file);
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = canon
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .or_else(|| path.file_stem().and_then(|s| s.to_str()))
        .unwrap_or("compose");
    let base: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(40)
        .collect();
    let base = if base.is_empty() { "compose" } else { &base };
    format!("{base}-{:08x}", fnv1a(&canon.to_string_lossy()) as u32)
}

/// The verbs `kern config` takes. ONE definition, referenced by the parser that refuses an unknown one
/// and by the dispatch below, because they were two lists and a verb added to one and not the other
/// would have been accepted and then silently treated as `list`.
pub(crate) const CONFIG_USAGE: &str =
    "config [list|add|rm|edit|setup|probe|clear] | config set <key> <value> | config get [<key>] | config unset <key>";

const CONFIG_ADD_USAGE: &str = "config add <vcpu|vgpio|vdisk>:<name> [--field value …] [--update]";
const CONFIG_RM_USAGE: &str = "config rm <vcpu|vgpio|vdisk>:<name>";

/// Split a `kind:name` token into a known profile kind + a name, or a usage error.
fn parse_profile_token(token: &str, usage: &'static str) -> Result<(String, String), Error> {
    let (kind, name) = token.split_once(':').ok_or(Error::Usage(usage))?;
    if crate::config::profile_fields(kind).is_empty() {
        return Err(Error::Config(format!(
            "unknown profile kind '{kind}' - use vcpu, vgpio or vdisk"
        )));
    }
    Ok((kind.to_string(), name.to_string()))
}

/// `kern config setup [--force]` - write a starter `kern.toml` to the default location (refusing to
/// clobber an existing one unless `--force`).
/// The host's resource inventory - `config probe` prints it; `config setup` seeds a kern.toml whose
/// example profiles already fit THIS machine (real core count / cpuset range / i2c buses).
pub(crate) struct HostInv {
    pub(crate) ncpu: usize,
    /// Total RAM in BYTES, or `None` when `/proc/meminfo` could not be read.
    ///
    /// BYTES AND NOT A DISPLAY STRING, which is what this used to hold. A humanised `"31.2G"` is
    /// lossy and, worse, is not a size this project's parser reads back, so the one caller that
    /// needed to WRITE the figure into a config could not have used it without generating a file
    /// `kern validate` refuses. The measurement is kept as a number and formatted at each use.
    pub(crate) ram_bytes: Option<u64>,
    /// Total bytes of the filesystem backing `/`, which is where a `[[vdisk]]` volume lands.
    pub(crate) root_total: Option<u64>,
    /// The whole disk backing `/`, resolved rather than guessed from the order of `/sys/block`.
    pub(crate) root_dev: Option<String>,
    pub(crate) disks: Vec<DiskInfo>, // physical block devices (whole disks, not partitions)
    pub(crate) gpiochips: Vec<String>, // short names, e.g. "gpiochip0"
    pub(crate) i2c: Vec<String>,     // "i2c-0", …
    pub(crate) spi: Vec<String>,     // "spidev0.0", …
}

/// A physical disk from `/sys/block`, for `kern probe` and the `[[disk]]` example in `config setup`.
pub(crate) struct DiskInfo {
    pub(crate) name: String, // "nvme0n1", "sda"
    size: u64,               // bytes
    ssd: Option<bool>, // `None`: a virtual disk, or one that does not say (see [`disk_is_ssd`])
    pub(crate) model: String,
}

/// SSD (`true`) or spinning (`false`), and `None` when the disk cannot know: a virtual one says
/// `rotational` 1 whatever is under it. MEASURED: in Lima on a Mac with an SSD, `kern top` said HDD.
pub(crate) fn disk_is_ssd(name: &str, model: &str, rotational: Option<&str>) -> Option<bool> {
    let model = model.to_ascii_lowercase();
    if name.starts_with("vd")
        || name.starts_with("xvd")
        || ["virtual", "qemu", "vbox", "vmware"]
            .iter()
            .any(|v| model.contains(v))
    {
        return None;
    }
    match rotational?.trim() {
        "0" => Some(true),
        "1" => Some(false),
        _ => None,
    }
}

/// `"  SSD"`, `"  HDD"`, or nothing when it is not known.
fn disk_kind(d: &DiskInfo, gap: &str) -> String {
    d.ssd
        .map(|ssd| format!("{gap}{}", if ssd { "SSD" } else { "HDD" }))
        .unwrap_or_default()
}

/// Whole physical disks from `/sys/block`, sorted by name. Skips virtual/loop/ram/dm/optical devices
/// and zero-sized entries (empty card readers). Read-only - a hardware inventory, not a pool manager.
fn read_disks() -> Vec<DiskInfo> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/block") else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if ["loop", "ram", "zram", "dm-", "sr", "md", "fd", "nbd"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            continue;
        }
        let base = e.path();
        let sectors: u64 = std::fs::read_to_string(base.join("size"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        if sectors == 0 {
            continue; // an empty card reader / removed medium
        }
        let model = std::fs::read_to_string(base.join("device/model"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let rotational = std::fs::read_to_string(base.join("queue/rotational")).ok();
        let ssd = disk_is_ssd(&name, &model, rotational.as_deref());
        out.push(DiskInfo {
            name,
            size: sectors * 512, // /sys/block reports 512-byte sectors regardless of physical size
            ssd,
            model,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub(crate) fn detect_host() -> HostInv {
    let ncpu = std::fs::read_to_string("/proc/cpuinfo")
        .map(|s| s.lines().filter(|l| l.starts_with("processor")).count())
        .unwrap_or(0);
    // MemTotal is in kibibytes by kernel contract. The multiplication is checked because the value
    // is external input and a wrapped total would be written into a config as a budget.
    let ram_bytes = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|kb| kb.parse::<u64>().ok())
        })
        .and_then(|kb| kb.checked_mul(1024))
        .filter(|b| *b > 0);
    let mut dev: Vec<String> = std::fs::read_dir("/dev")
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    dev.sort();
    let by =
        |pat: &str| -> Vec<String> { dev.iter().filter(|n| n.starts_with(pat)).cloned().collect() };
    HostInv {
        ncpu,
        ram_bytes,
        root_total: fs_usage("/").map(|(_used, total)| total).filter(|t| *t > 0),
        root_dev: disk_backing("/"),
        disks: read_disks(),
        gpiochips: by("gpiochip"),
        i2c: by("i2c-"),
        spi: by("spidev"),
    }
}

/// Physical disks as display labels ("nvme0n1  931G  SSD (…)") for the `kern top` Overview tab. The
/// `/sys/block` parsing lives in one place ([`read_disks`]).
pub(crate) fn host_disks() -> Vec<String> {
    read_disks().iter().map(disk_label).collect()
}

/// `(used, total)` bytes of the filesystem backing `path`, or `None` when it cannot be measured.
///
/// `used` is blocks minus free, which is what `df` reports and is NOT the same as total minus
/// available: the reserve a filesystem keeps for root belongs to neither side, and reporting it as
/// free would overstate what a workload can actually write.
///
/// One implementation, because `kern top` and `config setup` were both going to want it and a second
/// copy is how the two would come to disagree about the same disk on the same screen.
pub(crate) fn fs_usage(path: &str) -> Option<(u64, u64)> {
    let v = statvfs_blocks(path)?;
    // CHECKED AND NOT WRAPPING. `f_blocks * f_frsize` is a product of two kernel-supplied numbers,
    // and a filesystem that reports nonsense (a fuse mount is free to) must yield "unmeasurable"
    // rather than a small wrapped total, because a small total here becomes a DECLARED BUDGET.
    let total = v.blocks.checked_mul(v.frsize)?;
    let used = v
        .blocks
        .saturating_sub(v.bfree)
        .checked_mul(v.frsize)
        .unwrap_or(total);
    Some((used, total))
}

/// `(percent full, bytes available)` of the filesystem backing `path`, as `df` computes them: used
/// over used plus
/// AVAILABLE. Not used over total: the blocks a filesystem reserves for root are free and still not
/// writable by anyone else, so a user's write fails with ENOSPC when AVAILABLE runs out. MEASURED on
/// a desktop: 77 % of the total was 82 % by this rule, and 82 % is the one that predicts the error.
pub(crate) fn fs_fill(path: &str) -> Option<(u64, u64)> {
    let v = statvfs_blocks(path)?;
    let used = v.blocks.saturating_sub(v.bfree);
    let room = used.checked_add(v.bavail)?;
    // ROUNDED UP, as `df` rounds it: a disk 81.2 % full is reported 82 %, and the two must agree on
    // the same screen.
    let pct = if room == 0 {
        0
    } else {
        u64::try_from((u128::from(used) * 100).div_ceil(u128::from(room))).unwrap_or(100)
    };
    Some((pct, v.bavail.checked_mul(v.frsize)?))
}

/// The four `statvfs` block counts both readers above use, widened to `u64`.
struct StatvfsBlocks {
    frsize: u64,
    blocks: u64,
    bfree: u64,
    bavail: u64,
}

/// One `statvfs` for [`fs_usage`] and [`fs_fill`]. The fields are `c_ulong` and `fsblkcnt_t`, `u64`
/// on every target kern ships and narrower on 32-bit ones, so the widening casts are redundant here
/// and needed there; clippy 1.93 refuses the redundant ones (measured on the VPS), silenced in this
/// one place with the reason.
#[allow(clippy::unnecessary_cast)]
fn statvfs_blocks(path: &str) -> Option<StatvfsBlocks> {
    // A path with an interior NUL cannot name a file, so this is a refusal and not an error.
    let c = std::ffi::CString::new(path).ok()?;
    // SAFETY: `libc::statvfs` is a `repr(C)` aggregate of unsigned integers, for which the all-zero
    // bit pattern is valid and inhabited. No field is read before the call below reports success.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` owns a NUL-terminated buffer that outlives the call, and `st` is a live, fully
    // zeroed `statvfs` that the kernel only writes through this pointer. The return code is checked
    // before any field is read.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some(StatvfsBlocks {
        frsize: st.f_frsize as u64,
        blocks: st.f_blocks as u64,
        bfree: st.f_bfree as u64,
        bavail: st.f_bavail as u64,
    })
}

/// The kernel name of the whole disk backing `path` (`"nvme1n1"`), or `None` when it does not resolve.
///
/// ## Why this exists
///
/// `config setup` wrote `device = <the first entry of /sys/block, alphabetically>` next to
/// `path = "/"`. Measured on the development host: `/` lives on `nvme1n1` and the generated config
/// named `nvme0n1`, a different physical disk. Nothing reads that field today, so it cost nothing so
/// far; it stops being free the moment a measured SIZE is written beside it, because a reader has no
/// way to tell that the number and the name came from different disks.
///
/// ## How
///
/// `/proc/self/mountinfo` gives the `major:minor` of each mount, and the mount that backs a path is
/// the longest mount point that is a prefix of it. `/sys/dev/block/<major>:<minor>` then resolves to
/// the partition, whose parent directory is the whole disk. No subprocess and no `dev_t` bit
/// arithmetic: the numbers are already text in `mountinfo`, and taking them from there avoids
/// depending on an encoding that differs between libc versions.
fn disk_backing(path: &str) -> Option<String> {
    let mi = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut best: Option<(usize, String)> = None;
    for line in mi.lines() {
        // `36 35 98:0 / /mnt rw,… - ext4 /dev/sda1 rw`: field 2 is major:minor, field 4 the mount
        // point. A line that does not have them is skipped rather than aborting the scan, because
        // one unparsable mount must not blind this to every other one.
        let mut f = line.split(' ');
        let (Some(devno), Some(_root), Some(mount)) = (f.nth(2), f.next(), f.next()) else {
            continue;
        };
        let mount = unescape_mountinfo(mount);
        if !mount_covers(path, &mount) {
            continue;
        }
        // The LAST longest match wins: mountinfo is in mount order, so a later line covering the
        // same point is the one currently on top of it.
        if best.as_ref().is_none_or(|(len, _)| mount.len() >= *len) {
            best = Some((mount.len(), devno.to_string()));
        }
    }
    let (_, devno) = best?;
    let node = std::path::Path::new("/sys/dev/block").join(&devno);
    let link = std::fs::read_link(&node).ok()?;
    let mut parts = link.components().rev().filter_map(|c| match c {
        std::path::Component::Normal(s) => s.to_str(),
        _ => None,
    });
    let leaf = parts.next()?;
    // `partition` exists only on a partition, so its presence is what says to climb one level to the
    // whole disk. A whole-disk mount (an unpartitioned device, or LVM) has no such file and is
    // already the answer.
    if node.join("partition").exists() {
        return parts.next().map(str::to_string);
    }
    Some(leaf.to_string())
}

/// Does the mount point `mount` contain `path`?
///
/// A PREFIX IN PATH TERMS AND NOT IN STRING TERMS. `"/variable".starts_with("/var")` is true and
/// `/var` does not contain `/variable`: they are sibling directories. A plain string prefix would
/// pick the wrong mount for any path whose name extends another mount's, and the wrong mount means
/// the wrong device number, which means a measured budget attributed to a disk that does not hold
/// the data. Extracted from the scan so the rule can be asserted without a filesystem.
pub(crate) fn mount_covers(path: &str, mount: &str) -> bool {
    if path == mount {
        return true;
    }
    // The root contains everything absolute, and it is the one mount whose name ends in a separator,
    // so the boundary test below would look for a second one.
    if mount == "/" {
        return path.starts_with('/');
    }
    // A trailing separator on the mount would otherwise make the boundary byte fall one place late.
    let mount = mount.strip_suffix('/').unwrap_or(mount);
    path.starts_with(mount) && path.as_bytes().get(mount.len()) == Some(&b'/')
}

/// Undo the four escapes the kernel writes into `mountinfo` fields.
///
/// Only these four are escaped by `seq_path` in the kernel: space, tab, newline and backslash. A
/// mount point containing one of them is rare and entirely legal, and reading it raw would compare
/// `\040` against a real space and silently fail to match.
pub(crate) fn unescape_mountinfo(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        // COMPARED AS BYTES, NOT AS A STRING SLICE. The first draft matched `&s[i..i + 4]`, and
        // slicing a `String` at an index that is not a UTF-8 boundary PANICS. `i` sits on a
        // backslash, which is a boundary, but `i + 4` need not be: `/mnt/\04è` puts the end of the
        // window in the middle of the two-byte `è`, and that input panics. Verified by running it.
        //
        // A mount point is attacker-influenceable on any host where a user may mount, so a panic
        // here is reachable from outside. Byte slices have no boundaries to violate, so the check
        // below cannot panic for any input at all.
        if b[i] == b'\\' && i + 3 < b.len() {
            let w = &b[i..i + 4];
            let decoded = match w {
                b"\\040" => Some(' '),
                b"\\011" => Some('\t'),
                b"\\012" => Some('\n'),
                b"\\134" => Some('\\'),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i += 4;
                continue;
            }
        }
        // Not an escape: copy the character whole, so a multi-byte one is not split.
        match s[i..].chars().next() {
            Some(ch) => {
                out.push(ch);
                i += ch.len_utf8();
            }
            None => break,
        }
    }
    out
}

/// Can this process open `path` for reading AND writing?
///
/// Used to choose which peripheral a generated example names. A `[[vgpio]]` that lists a node the
/// caller cannot open is refused help by `kern validate`, which warns on exactly this, so a starter
/// file that names an unopenable bus warns about itself the first time it is checked. Probing with
/// `access(2)` and not by opening: opening an i2c bus is a bus transaction, and a config generator
/// has no business driving hardware.
///
/// A false answer is the safe one here: it only moves the choice to another bus, or to the comment.
fn can_use(path: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(path) else {
        return false;
    };
    // SAFETY: `c` owns a NUL-terminated buffer that outlives the call. `access` only reads it.
    unsafe { libc::access(c.as_ptr(), libc::R_OK | libc::W_OK) == 0 }
}

/// A byte count rendered as a size string [`kern_common::parse_binary_size`] reads back, never above
/// the input, or `None` for a count that cannot be written as one.
///
/// ## Why not `fmt_bytes`
///
/// `fmt_bytes` is the DISPLAY convention and it emits one decimal place for anything that is not an
/// exact multiple: this host's 31.2 GiB of RAM renders `31.2G`. The parser deliberately refuses a
/// decimal, so writing a measured budget through the display formatter would have generated a
/// `kern.toml` that `kern validate` REJECTS. That is the same defect as a command that emits config
/// its own validator turns down, which is the one this work exists to remove.
///
/// ## Why it may only round DOWN
///
/// The value becomes a declared budget, and a budget larger than the machine would make the
/// over-budget check silent on a profile that really does overrun: the check compares against this
/// number, so an optimistic number disables it. Rounding down can only make the check fire earlier,
/// which is the harmless direction.
///
/// Exact whenever the count divides a unit evenly, which every RAM figure in mebibytes does; the
/// floor is to MEBIBYTES, so the most it can understate a budget by is one MiB.
/// `value` pulled into `[low, high]`, total for every input.
///
/// `u64::clamp` is the idiomatic spelling and it PANICS when `low > high`. The bounds at every call
/// site here are compile-time constants in the right order, so that branch is unreachable today, and
/// "unreachable today" is exactly the shape of a panic that ships. An inverted range resolves to the
/// CEILING rather than aborting, because every caller is sizing a budget and the ceiling is the bound
/// whose violation has a consequence: too small only makes a warning fire early.
pub(crate) const fn bounded(value: u64, low: u64, high: u64) -> u64 {
    if high < low {
        return high;
    }
    if value < low {
        low
    } else if value > high {
        high
    } else {
        value
    }
}

pub(crate) fn toml_size(bytes: u64) -> Option<String> {
    const K: u64 = 1024;
    // `parse_binary_size` refuses zero, so there is no string that round-trips to it. Saying so is
    // the honest answer: a zero-byte budget is a resource nobody can slice, and the caller omits the
    // field rather than writing something the parser will not take back.
    if bytes == 0 {
        return None;
    }
    for (unit, sz) in [("t", K.pow(4)), ("g", K.pow(3)), ("m", K.pow(2)), ("k", K)] {
        if bytes >= sz && bytes % sz == 0 {
            return Some(format!("{}{unit}", bytes / sz));
        }
    }
    if bytes >= K * K {
        return Some(format!("{}m", bytes / (K * K)));
    }
    // Under a mebibyte a bare integer is exact, and the parser reads a trailing digit as bytes.
    Some(format!("{bytes}"))
}

/// One-line label for a disk in `kern probe`: `nvme0n1  931G  SSD (Samsung 980)`.
fn disk_label(d: &DiskInfo) -> String {
    let kind = disk_kind(d, "  ");
    let model = if d.model.is_empty() {
        String::new()
    } else {
        format!(" ({})", d.model)
    };
    format!("{}  {}{kind}{model}", d.name, human_bytes(d.size))
}

/// A ready-to-use kern.toml whose example profiles use THIS host's real numbers (so a beginner can
/// `kern run vcpu:heavy` straight away, no guessing). Only includes a GPIO block if the host has one.
///
/// ## The physical blocks carry MEASURED budgets
///
/// `[[cpu]]` declared `cores` and nothing else; `[[disk]]` declared neither a size nor the disk it
/// actually sits on. That made the over-budget check in `kern validate` structurally silent on every
/// file this command generates, because that check compares a profile against the budget its backend
/// declares and there was no budget to compare against. The numbers were available the whole time:
/// this command already reads the host to fill in the core count.
///
/// Three rules govern every figure written here, and they are the reason the code below looks more
/// careful than "print the number":
///
///   1. NEVER FABRICATE. A figure that could not be measured is omitted, not defaulted. An absent
///      budget means "undeclared", which is a state the validator handles by saying nothing; a
///      guessed one is a number a reader would act on.
///   2. NEVER ROUND UP. See [`toml_size`]: the value becomes the ceiling the check compares against,
///      so an optimistic figure switches the check off rather than loosening it.
///   3. THE FILE MUST PASS ITS OWN VALIDATOR, CLEANLY. Not just parse: emit zero warnings. That is
///      why the example profiles below are derived from the measurement instead of being constants.
///      With a hard-coded `memory = "512 MB"`, generating this file on a 512 MiB board produced a
///      config that warned about itself the first time it was validated, which is precisely the
///      "kern emits config kern rejects" defect this work exists to remove.
pub(crate) fn tailored_kern_toml(h: &HostInv) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    let n = h.ncpu.max(1);
    let half = ((n as f64 / 2.0) * 10.0).round() / 10.0; // ~half the cores, one decimal
    let pin_hi = n.saturating_sub(1).min(3);

    // The example profiles, sized against the measurement so they cannot overrun what is declared.
    //
    // `min(ceiling, share)` keeps the familiar 512M/256m on any host with at least 2 GiB, which is
    // every machine the quickstart is written for, and shrinks them on a board where the constant
    // would have been larger than the whole machine. The final `.min(ram)` matters on a host too
    // small for the floor: equal to the budget is not over it, and over is what warns.
    let (heavy_mem, lean_mem) = match h.ram_bytes {
        Some(ram) => (
            bounded(ram / 4, 16 * MIB, 512 * MIB).min(ram),
            bounded(ram / 8, 8 * MIB, 256 * MIB).min(ram),
        ),
        None => (512 * MIB, 256 * MIB),
    };
    let heavy_mem = toml_size(heavy_mem).unwrap_or_else(|| "512m".to_string());
    let lean_mem = toml_size(lean_mem).unwrap_or_else(|| "256m".to_string());

    // The RAM line on the `[[cpu]]` block, and the header's description of the host. Both come from
    // the same measurement, so a reader cannot find them disagreeing.
    let ram_display = h
        .ram_bytes
        .map(human_bytes)
        .unwrap_or_else(|| "unknown RAM".to_string());
    // THE EXACT VALUE, WITH THE HUMAN ONE BESIDE IT. `toml_size` is exact, which on a real
    // /proc/meminfo means kibibytes: `32680724k` round-trips perfectly and cannot be sanity-checked
    // by eye. The rounded figure goes in the comment so a reader can see at a glance that the budget
    // is this machine, while the value the parser reads stays the measurement rather than a
    // rounding of it.
    let cpu_memory = match h.ram_bytes.and_then(toml_size) {
        Some(v) => format!(
            "memory = \"{v}\"   # measured: {}, all of this host's RAM\n",
            ram_display
        ),
        // NOT A DEFAULT. An unreadable /proc/meminfo leaves the budget undeclared, and the comment
        // says why, so the gap reads as a measurement that failed rather than as an oversight.
        None => "# memory =        # /proc/meminfo was unreadable, so no RAM budget is declared\n"
            .to_string(),
    };

    let mut s = format!(
        "# ~/.config/kern/kern.toml - generated by `kern config setup` for this host \
         ({n} cores, {ram_display}).\n# Attach a profile by prefix:  kern run vcpu:heavy <image>   ·  edit with `kern config edit`\n\n[kern]\nlog_level = \"info\"\n\n\
         # ── CPU ──  (profile fields match the CLI flags: cpus=--cpus, cpuset=--cpuset-cpus, memory=--memory, nice=--nice)\n\
         [[cpu]]\nid = \"cpu:0\"\ncores = {n}.0\n{cpu_memory}\n\
         [[vcpu]]\nname = \"heavy\"     # ~half this host, pinned to the first cores\n\
         backend = \"cpu:0\"\ncpus = {half}\ncpuset = \"0-{pin_hi}\"\nmemory = \"{heavy_mem}\"\n\n\
         [[vcpu]]\nname = \"lean\"\nbackend = \"cpu:0\"\ncpus = 0.5\nmemory = \"{lean_mem}\"\n",
    );

    // A [[disk]] pool + a vdisk profile that references it, seeded from the filesystem that actually
    // backs `/`, so `kern box … vdisk:scratch` has a real target with a real ceiling.
    //
    // THE DISK IS RESOLVED, NOT GUESSED. This used to take the first entry of `/sys/block`
    // alphabetically and print it next to `path = "/"`. Measured on the development host, `/` is on
    // `nvme1n1` and the generated file said `nvme0n1`. Nothing read the field, so the wrong name was
    // free; writing a measured SIZE beside it is what makes it cost something.
    //
    // THE SIZE IS THE FILESYSTEM'S, NOT THE DEVICE'S, and they are different numbers: a volume is a
    // file under `path`, so the ceiling that can ever stop a write is the filesystem's, and the raw
    // capacity of a device that may not even hold that path is not a budget for anything.
    let described = h
        .root_dev
        .as_ref()
        .and_then(|dev| h.disks.iter().find(|d| &d.name == dev))
        .or_else(|| h.disks.first());
    if described.is_some() || h.root_total.is_some() {
        let hardware = match described {
            Some(d) => {
                let kind = disk_kind(d, " ");
                let model = if d.model.is_empty() {
                    String::new()
                } else {
                    format!(" {}", d.model)
                };
                format!("{}{kind}{model}", human_bytes(d.size))
            }
            None => "device not identified".to_string(),
        };
        let device_line = match h.root_dev.as_ref().or(described.map(|d| &d.name)) {
            Some(dev) => format!("device = \"{dev}\"   # {hardware}\n"),
            None => String::new(),
        };
        let size_line = match h.root_total.and_then(toml_size) {
            Some(v) => format!(
                "size = \"{v}\"   # measured: {}, the filesystem mounted at path\n",
                h.root_total.map(human_bytes).unwrap_or_default()
            ),
            None => {
                "# size =          # statvfs on the path failed, so no size budget is declared\n"
                    .to_string()
            }
        };
        // The example volume is a quarter of the filesystem, capped at 2 GiB and floored at 64 MiB,
        // for the same reason the memory profiles are derived: on a small card a constant 2 GiB was
        // larger than the disk, and the generated file warned about itself.
        let scratch = h
            .root_total
            .map(|t| bounded(t / 4, 64 * MIB, 2 * GIB).min(t))
            .unwrap_or(2 * GIB);
        let scratch = toml_size(scratch).unwrap_or_else(|| "2g".to_string());
        s.push_str(&format!(
            "\n# ── Disk - `kern box … vdisk:scratch` gets a size-capped ext4 volume ──\n\
             [[disk]]\nid = \"disk:0\"\npath = \"/\"\n{device_line}{size_line}\n\
             [[vdisk]]\nname = \"scratch\"\nbackend = \"disk:0\"\nsize = \"{scratch}\"\n",
        ));
    }
    // ── the RAM-backed form, which kern ACCEPTS and never once GENERATED ───────────────────────
    //
    // `backend = "ram"` is a tmpfs, and it is not a poorer `[[disk]]`: it is a different backend
    // with different properties. Nothing wrote it. `config add` used to emit it as a default and
    // stopped, correctly, because kern choosing a sentinel on a caller's behalf is what produced two
    // conventions from one tool; the effect was that a legal form became invisible, and a reader of
    // a generated config had no way to learn it exists.
    //
    // So it is written here as a SECOND, LABELLED example rather than as anybody's default: the
    // choice stays with the operator and the form stays discoverable.
    //
    // SIZED FOR THE BOX THAT WILL MOUNT IT, not for the host. A tmpfs is charged to the memory
    // cgroup of the box, measured on this host at one variable: writing 512 MiB into the volume
    // under `--memory 256m` was killed with 137, and the same write under `--memory 2g` completed.
    // A box with no memory profile gets `memory.max = 512 MiB`, so an example larger than that would
    // be killed the first time a reader tried it. A quarter of a gibibyte fits inside that default
    // with room for the workload itself.
    let ram_vol = match h.ram_bytes {
        Some(ram) => bounded(ram / 8, 32 * MIB, 256 * MIB).min(ram),
        None => 256 * MIB,
    };
    let ram_vol = toml_size(ram_vol).unwrap_or_else(|| "256m".to_string());
    s.push_str(&format!(
        "\n# ── RAM disk - a tmpfs, needs no [[disk]]: `ram` is a reserved backend ──\n\
         # EPHEMERAL (gone when the box exits) and charged to the box's memory, so keep it under\n\
         # the box's --memory. Attach with `kern box … vdisk:tmp`.\n\
         [[vdisk]]\nname = \"tmp\"\nbackend = \"ram\"\nsize = \"{ram_vol}\"\n",
    ));
    if !h.i2c.is_empty() || !h.gpiochips.is_empty() {
        s.push_str(
            "\n# ── GPIO / I/O - `kern box … vgpio:io` binds these peripherals into the box ──\n\
             [[gpio]]\nid = \"gpio:0\"\n\n[[vgpio]]\nname = \"io\"\nbackend = \"gpio:0\"\n",
        );
        // THE BUS NAMED IS ONE THIS USER CAN ACTUALLY OPEN, when there is one.
        //
        // The first bus alphabetically was named unconditionally, and `kern validate` warns when a
        // `[[vgpio]]` lists a node the caller cannot open. On a desktop every `/dev/i2c-*` is
        // root-only 0600, so the generated starter file warned about itself on the first check.
        // Measured on the development host: eleven buses, none openable.
        //
        // Where a usable bus exists it is named, which is also more useful. Where none does, the
        // line is written COMMENTED, with the reason: the file then validates clean, and a reader
        // who fixes the permissions has the exact line to uncomment. Emitting it live with a warning
        // teaches a new user that kern's own output is noisy, which is the more expensive lesson.
        let usable = h.i2c.iter().find(|n| can_use(&format!("/dev/{n}")));
        if let Some(first) = usable.or_else(|| h.i2c.first()) {
            // Keep the comment lean: show a few real buses, not all of them.
            let shown = h.i2c.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
            let more = h.i2c.len().saturating_sub(4);
            let extra = if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            };
            if usable.is_some() {
                s.push_str(&format!(
                    "i2c = [\"/dev/{first}\"]    # host buses: {shown}{extra}\n"
                ));
            } else {
                s.push_str(&format!(
                    "# i2c = [\"/dev/{first}\"]  # none of these is readable/writable by this user; \
                     fix the mode or group, then uncomment. host buses: {shown}{extra}\n"
                ));
            }
        }
        if !h.gpiochips.is_empty() {
            s.push_str(&format!(
                "pins = [17]           # gpiochips: {}\n",
                h.gpiochips.join(", ")
            ));
        }
    } else {
        s.push_str(
            "\n# (no GPIO/I2C detected here - add a [[vgpio]] profile when you attach hardware)\n",
        );
    }
    s
}

/// `compose watch`: rebuild and restart one service when its build context changes.
mod watch;
pub use build::*;

mod committed;
mod images;
pub(crate) mod imageuse;
pub use images::*;

mod config;
pub use config::*;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod device_source_gate {
    use super::host_device_sources_under;
    use std::path::Path;

    /// A character device, unprivileged. `c 0 0` is a whiteout, the one a non-root caller may
    /// create, and the gate's question is the file TYPE.
    fn node(path: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(path.as_os_str().as_bytes())
            .map(|p| unsafe { libc::mknod(p.as_ptr(), libc::S_IFCHR | 0o666, 0) } == 0)
            .unwrap_or(false)
    }

    /// A DIRECTORY OF DEVICE NODES IS A DEVICE GRANT, and a directory with none is not.
    ///
    /// THE FIELD CASE, measured 2026-11-12 on the binary that already refused the node spelling:
    /// `volumes: ["/dev/dri:/dev/dri"]` ran with no flag and the box held `crw-rw----+ 226,0
    /// card0`; `/dev/input` and `/dev/snd` the same, with `event0` and `controlC0`. The gate asked
    /// whether the SOURCE was a node, and the parent directory is both the easier thing to write
    /// and how a vendor's own file names a device group.
    ///
    /// Every case is built under a temp directory passed as the device root, because the real one
    /// needs `mknod` under `/dev` and that needs root.
    #[test]
    fn a_directory_of_nodes_is_gated_and_a_directory_without_them_is_not() {
        let base = std::env::temp_dir().join(format!("kern-devsrc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dev = base.join("dev");
        for d in [
            dev.join("dri"),
            dev.join("shm"),
            dev.join("bus/usb/001"),
            dev.join("deep/a/b/c/d/e/f"),
            base.join("outside"),
        ] {
            std::fs::create_dir_all(&d).expect("fixture dirs");
        }
        // POSITIVE CONTROL: without a real node every assertion below is about an empty list.
        if !node(&dev.join("dri/card0")) {
            println!("SKIP: /tmp refused an unprivileged whiteout, cannot build a device node");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        std::fs::write(dev.join("shm/afile"), b"not a device").expect("regular file");
        assert!(node(&dev.join("bus/usb/001/002")), "deep node");
        assert!(node(&dev.join("deep/a/b/c/d/e/f/node")), "too-deep node");
        assert!(
            node(&base.join("outside/thing")),
            "node outside the device root"
        );

        let spec = |p: &Path| vec![format!("{}:/x", p.display())];

        // 1. THE CASE THAT SHIPPED BROKEN: a directory holding a node, gated, and the message names
        //    the node so an operator can see what they are being asked about.
        let got = host_device_sources_under(&spec(&dev.join("dri")), &dev);
        assert_eq!(got.len(), 1, "a directory of nodes must be gated: {got:?}");
        assert!(
            got[0].contains("card0"),
            "the entry must name the node: {got:?}"
        );

        // 2. AND A DIRECTORY WITH NO NODE IS NOT GATED. `/dev/shm:/dev/shm` is an ordinary compose
        //    idiom; gating it would cost every such stack a flag for no hardware.
        assert!(
            host_device_sources_under(&spec(&dev.join("shm")), &dev).is_empty(),
            "a tmpfs directory with no device node must stay ungated"
        );

        // 3. DEPTH: a node three levels down IS found (`/dev/bus/usb/001/002` is the real shape),
        //    and the entry names it RELATIVE to the bound source. A basename would be ambiguous:
        //    on this host /dev/bus/usb holds a directory named 001 whose own first entry is a node
        //    named 001, and the first version of the message printed "001" for either.
        let deep = host_device_sources_under(&spec(&dev.join("bus")), &dev);
        assert_eq!(deep.len(), 1, "a node under bus/usb/001 must be found");
        assert!(
            deep[0].contains("usb/001/002"),
            "the entry must name the node's path under the source: {deep:?}"
        );

        // 4. AND THE BOUND IS REAL, which is a limit and not a defect: past it the walk stops. It is
        //    asserted so the number in the code is the number in the behaviour.
        assert!(
            host_device_sources_under(&spec(&dev.join("deep")), &dev).is_empty(),
            "the depth bound must stop the walk rather than crawl a tree"
        );

        // 5. THE SOURCE BEING A NODE IS STILL GATED WHEREVER IT IS, which is the half that already
        //    worked and must not have been traded away.
        let direct = host_device_sources_under(&spec(&base.join("outside/thing")), &dev);
        assert_eq!(
            direct.len(),
            1,
            "a node source is gated anywhere: {direct:?}"
        );

        // 6. THE NAMED LIMIT: a DIRECTORY outside the device root is not walked. Putting a node
        //    there needs root, so a compose file cannot arrange it, and walking every bind source
        //    would turn this check into a filesystem crawl.
        assert!(
            host_device_sources_under(&spec(&base.join("outside")), &dev).is_empty(),
            "a directory outside the device root is not walked, by decision"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod tmpfs_devpts_message {
    use super::is_dev_pts_path;

    /// `/dev/pts` is refused with its OWN sentence, and every other hardened path keeps the generic one.
    ///
    /// The refusal is not in question: a tmpfs over `/dev/pts` covers the private devpts the box
    /// mounts and reintroduces the `forkpty(3)` failure of issue #8. What this pins is that the
    /// message SAYS the mount is already there. The workaround `tmpfs: /dev/pts` is written in a
    /// public issue thread, so a reader who copies it onto a fixed binary must learn that their
    /// problem is solved, not that kern refuses them.
    ///
    /// BOTH DIRECTIONS, because a message that fires on the wrong path is worse than the one it
    /// replaced: `/dev/shm`, `/dev/ptsx` and `/proc/x` must keep the generic wording.
    #[test]
    fn only_dev_pts_gets_the_already_mounted_sentence() {
        for p in [
            "/dev/pts",
            "//dev/pts",
            "/dev//pts",
            "/dev/pts/",
            "/dev/pts//",
        ] {
            assert!(
                is_dev_pts_path(p),
                "{p} must reach the devpts-specific message"
            );
        }
        for p in [
            "/dev",
            "/dev/shm",
            "/dev/ptsx",
            "/dev/pts/x",
            "/proc/x",
            "/sys/x",
            "/devpts",
        ] {
            assert!(!is_dev_pts_path(p), "{p} must keep the generic refusal");
        }
    }
}

#[cfg(test)]
mod diff_scaffolding_tests {
    use super::{is_kern_scaffolding, strip_scaffolding};

    /// `kern diff` answered "what did this box change?" with 41 lines of kern's own setup and not one
    /// line of the box's write.
    ///
    /// MEASURED on the shipped binary: a box whose whole workload was `touch /tmp/mio.txt` listed
    /// `/dev`, `/etc`, `/etc/hostname`, `/etc/hosts`, `/sys` and 36 lines of
    /// `/sys/devices/system/cpu/cpu0` .. `cpu27` with `online`/`possible`/`present`. Thirty-eight of
    /// the forty-one came from `setup_cpu_topology`, which runs on every start. The one real write
    /// landed on a tmpfs and never reached the overlay upper, so the signal was not merely buried, it
    /// was absent.
    #[test]
    fn kerns_own_setup_is_not_reported_as_the_boxs_changes() {
        let real = vec![
            ('C', "/dev".into()),
            ('C', "/etc".into()),
            ('C', "/etc/hostname".into()),
            ('C', "/etc/hosts".into()),
            ('C', "/sys".into()),
            ('C', "/sys/devices/system/cpu/cpu0".into()),
            ('C', "/sys/devices/system/cpu/possible".into()),
        ];
        assert!(
            strip_scaffolding(real).is_empty(),
            "a box that wrote nothing must diff empty"
        );
    }

    /// The pruning must not eat a directory the WORKLOAD created empty, which is the case a blunter
    /// "drop childless directories" rule gets wrong. A directory is dropped only when it HAD children
    /// and every one of them was scaffolding.
    #[test]
    fn a_workloads_own_empty_directory_survives_the_pruning() {
        let out = vec![
            ('C', "/etc".into()),
            ('C', "/etc/hostname".into()), // scaffolding: /etc becomes childless and goes
            ('C', "/vuota".into()),        // the workload's own mkdir, no children ever
            ('C', "/reale.txt".into()),
            ('D', "/cancellato".into()), // a whiteout is a real deletion and stays
        ];
        let kept: Vec<String> = strip_scaffolding(out).into_iter().map(|(_, p)| p).collect();
        assert_eq!(kept, vec!["/vuota", "/reale.txt", "/cancellato"]);
    }

    /// `/etc` is NOT owned by kern, so only the two files kern writes are named. A workload editing
    /// `/etc/passwd` is a real change and must survive, and so must its parent.
    #[test]
    fn a_write_into_etc_by_the_workload_is_still_reported() {
        let out = vec![
            ('C', "/etc".into()),
            ('C', "/etc/hostname".into()),
            ('C', "/etc/passwd".into()),
        ];
        let kept: Vec<String> = strip_scaffolding(out).into_iter().map(|(_, p)| p).collect();
        assert_eq!(kept, vec!["/etc", "/etc/passwd"]);
    }

    /// The predicate itself, in both directions: a prefix must not match a sibling that merely starts
    /// with the same letters.
    #[test]
    fn the_predicate_does_not_match_a_lookalike_path() {
        for owned in ["/dev", "/dev/null", "/sys", "/sys/devices/system/cpu/cpu9"] {
            assert!(is_kern_scaffolding(owned), "{owned} is kern's own");
        }
        for theirs in [
            "/development",
            "/system",
            "/etc/passwd",
            "/devil",
            "/sysadmin",
            "/home/dev",
        ] {
            assert!(
                !is_kern_scaffolding(theirs),
                "{theirs} belongs to the workload"
            );
        }
    }
}

#[cfg(test)]
mod resolv_tests {
    /// The host's resolver read as kern passes it on: servers, search (or domain), options; comments
    /// and other directives dropped.
    #[test]
    fn parse_resolv_reads_servers_search_and_options() {
        let (ns, search, opts) = super::parse_resolv(
            "# managed by systemd-resolved\nnameserver 127.0.0.53\n; old\nnameserver 192.0.2.1\n\
             options edns0 trust-ad\nsearch lan example.org\nsortlist 10.0.0.0\n",
        );
        assert_eq!(ns, ["127.0.0.53", "192.0.2.1"]);
        assert_eq!(search, ["lan", "example.org"]);
        assert_eq!(opts, ["edns0", "trust-ad"]);
        let (_, s2, _) = super::parse_resolv("domain corp.example\n");
        assert_eq!(s2, ["corp.example"]);
        assert_eq!(super::parse_resolv(""), (vec![], vec![], vec![]));
    }
}

#[cfg(test)]
#[test]
fn mounts_go_parent_first_and_keep_their_order_at_one_depth() {
    let v = |t: &str| Volume {
        source: format!("/s{t}"),
        target: t.to_string(),
        read_only: false,
    };
    let got: Vec<String> = mount_order(vec![v("/data/sub"), v("/x"), v("/data"), v("/y")])
        .into_iter()
        .map(|m| m.target)
        .collect();
    assert_eq!(got, ["/x", "/data", "/y", "/data/sub"]);
}

/// THE WORDS THE SDKs READ. Python and Node turn kern's refusal of a mount into their `MountRefused`
/// by finding this phrase on the stderr of a box that never started; changed here and not there,
/// they would quietly go back to a `startup_failed` result. Pinned on both sides of that contract.
#[cfg(test)]
#[test]
fn the_state_refusal_carries_the_phrase_the_sdks_read() {
    const PHRASE: &str = "kern's own state (";
    let p = std::path::Path::new;
    for root in [
        StateRoot::Data,
        StateRoot::Config,
        StateRoot::Registry,
        StateRoot::Images,
        StateRoot::MacShim,
    ] {
        assert!(kern_state_refusal("-v x", p("/a/b"), p("/a"), root).contains(PHRASE));
    }
    let py = include_str!("../../../../bindings/python/kern_sandbox/__init__.py");
    let js = include_str!("../../../../bindings/node/index.js");
    assert!(
        py.contains(&format!("_KERN_STATE_REFUSAL = {PHRASE:?}")),
        "python"
    );
    assert!(
        js.contains(&format!("const KERN_STATE_REFUSAL = {PHRASE:?};")),
        "node"
    );
}

/// Render one box through a `ps --format` template: the `{{.Field}}` placeholders below, plus `\t`/`\n`
/// in literal text. A Go-template with logic (ranges/conditionals/functions) is NOT supported: an
/// unterminated `{{` or an unknown token is a hard error (use `--json` for arbitrary shaping). Validated
/// fields (name/pod/ports/status) are borrowed straight in; the UNTRUSTED command/rootfs are
/// control-scrubbed first so a crafted box argv or `--rootfs` can't inject ANSI escapes into the
/// terminal (the same guard the `ps` table, `images`, and `--json` already apply).
#[cfg(test)]
fn render_ps_format<R: PsRow>(tmpl: &str, b: &R, now: u64) -> Result<String, Error> {
    render_ps_format_ctx(
        tmpl,
        b,
        &PsCtx {
            now,
            service: None,
            image: None,
            docker_command: None,
        },
    )
}

#[cfg(test)]
pub(crate) use crate::config::brackets_outside_quotes;

/// A ready-to-use example config covering the resource families kern-public supports (CPU/GPIO/disk).
const EXAMPLE_KERN_TOML: &str = r#"# ~/.config/kern/kern.toml - kern's own settings. Every key is optional; what is
# shown is the default. `kern config set <key> <value>` writes one, `kern config get` lists them.

[kern]
log_level = "info"            # kern's own messages: error, warn, info, debug

# Box logs: each box keeps `log_max_file` files of `log_max_size`, the active one included.
log_max_size = "16m"
log_max_file = 2
log_keep_ended = "7d"         # remove the log of a box that ended after this long
log_driver = "json-file"      # or "journald" (also writes the journal), or "none"

# Networks made ahead, so a box starts without waiting for pasta: about 15 MB each, ended after
# 10 minutes unused; 0 turns it off.
net_pool = 2

# Sandboxes (the SDKs and the MCP server): where finished ones are recorded.
sandbox_history = "memory"    # "disk" keeps them across reboots
sandbox_history_max_size = "1m"

# Where kern keeps its data, for a disk of its own (volumes, kept boxes, builds, images):
# data_dir = "/mnt/big/kern"
"#;

mod lifecycle;
pub(crate) use lifecycle::*;

pub(crate) mod boxlog;
pub(crate) use boxlog::*;

mod rootfs;
pub(crate) use rootfs::*;

mod imagecache;
pub(crate) use imagecache::*;

mod start;
pub use start::*;

pub(crate) mod inspect;
pub use inspect::*;

mod compose;
pub use compose::*;

mod system;
pub use system::*;

pub(crate) mod build;

/// `RUN --mount=type=secret|ssh|cache|tmpfs|bind`: the build's inputs and each step's mounts.
mod buildmounts;
pub(crate) use buildmounts::{build_cache_root, ssh_agent_proxy};
