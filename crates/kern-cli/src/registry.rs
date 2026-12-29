//! Running-box registry.
//!
//! Each detached box writes one small `key=value` file under `$XDG_RUNTIME_DIR/kern/instances/`
//! (falling back to `/run/user/<uid>/kern/instances/`, then `/tmp/kern-<uid>/instances/`). The
//! "pid" is the supervisor process that lives for the box's lifetime. [`list`] reads the dir and
//! **prunes dead entries** as a side effect, so `kern ps` always reflects reality without a
//! daemon. The on-disk format is deliberately a flat `key=value` file - trivial to write from a
//! post-`fork` supervisor and to parse, no JSON dependency.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// One registered, running box.
#[derive(Clone)]
pub struct Instance {
    pub name: String,
    pub pid: i32,
    /// PID 1 inside the box (host pid-namespace numbering), for `kern exec` to join its
    /// namespaces. 0 until the supervisor learns it (or for an older registry entry).
    pub pid1_recorded: i32,
    pub rootfs: String,
    pub command: String,
    /// Unix start time (seconds).
    pub started: u64,
    /// The pid's kernel start-time (`/proc/<pid>/stat` field 22, clock ticks since boot). Pins
    /// the identity of the pid so a reused pid can't masquerade as a live box.
    pub starttime: u64,
    /// [`pid1`](Self::pid1)'s kernel start-time, recorded the moment the supervisor learns it. What
    /// [`starttime`](Self::starttime) does for the supervisor pid, this does for the box's INIT: every
    /// consumer that enters the box by opening `/proc/<pid1>/ns/*` (`exec`, `cp`, `commit`, the egress
    /// pump, the health probe) would otherwise be resolving a bare pid, and a recycled pid on a busy
    /// host puts them in a STRANGER's namespaces. `0` for an entry written before this field existed,
    /// which [`live_pid1`](Self::live_pid1) treats as "unknown" exactly as [`is_alive`] does.
    pub pid1_starttime: u64,
    /// Published ports, as the string [`crate::ports::fmt`] produces (e.g.
    /// `8080->80, 127.0.0.1:443->443`); empty if none.
    ///
    /// NO LONGER ONLY A DISPLAY STRING, and the comment used to say it was. `compose port` reads this
    /// field back through [`crate::ports::parse_display_list`], the documented inverse of `fmt`, so
    /// the text here is a WIRE FORMAT with a machine consumer. Changing how a mapping is rendered
    /// changes what that consumer parses.
    ///
    /// The drift is gated rather than trusted: `fmt` and `parse_display` sit beside each other with a
    /// round-trip test, so a formatting change that the parser cannot read back fails the suite. That
    /// gate is the reason this stays a string; storing the structured mapping and formatting at
    /// display time is the better shape and is recorded in `ROADMAP.md`, because taking it means
    /// changing a persisted format while boxes are running.
    pub ports: String,
    /// Comma-separated **named volumes** this box mounts (from `-v name:/dst`) - so `kern volume rm`
    /// can refuse to delete a volume still in use. Empty when none; absent in older entries.
    pub volumes: String,
    /// Every mount this box was started with, as flags kern can apply again (`--volumes-from`): each
    /// entry is `v<TAB><-v spec>` (host paths absolute, anonymous volumes included) or
    /// `m<TAB><src><TAB><dst><TAB><0|1>` for a `--mount`; encoded as [`encode_labels`] encodes.
    pub mounts: String,
    /// The **pod** (`--pod <name>`, e.g. a compose stack) this box belongs to - the grouping key for
    /// `kern ps`'s tree view and `kern stop <pod>`. Empty for a standalone box; absent in older entries.
    pub pod: String,
    /// The box's `--workdir`, so `kern exec` can start where the workload started instead of at `/`.
    /// Docker's `exec` inherits the container's WorkingDir and people rely on it: a compose service
    /// with `working_dir: /app` should not need `-w /app` typed again on every exec. Empty when the
    /// box has none; absent in older entries.
    pub workdir: String,
    /// The uid:gid the WORKLOAD runs as (`--user`, or the image's own `User`), and the supplementary
    /// groups it was given. `None` for a box that runs as its namespace root; absent in older
    /// entries, which read as `None`.
    ///
    /// Recorded because the HEALTH PROBE must reproduce the workload's identity, not kern's. A probe
    /// running as box root reads files the workload cannot: this stack's own certificates are 640
    /// `root:root`, so a `test -r` probe would report healthy while the service dies of EACCES, and
    /// `depends_on: service_healthy` would then release a dependent onto a service that is about to
    /// exit. `kern compose exec` uses it too, as Docker's does; plain `kern exec` stays box root (the
    /// operator's door into the box) and names any other account with `-u`.
    pub run_as: Option<(u32, u32)>,
    /// See [`Instance::run_as`]. Empty when the workload got none.
    pub extra_gids: Vec<u32>,
    /// The `--egress-allow` domain allowlist (comma-joined) governing this box's outbound traffic;
    /// empty when the box is fully isolated or shares the host network. Absent in older entries.
    pub egress: String,
    /// The box's places on its pod's bridges, comma-joined in the `--pod-bridge` spelling
    /// (`<ip>/<prefix>@<bridge>`); empty off a bridge and in older entries.
    ///
    /// RECORDED SO THE NEXT `up` OF THE STACK CAN KEEP THEM. Addresses are handed out by position in
    /// the file, so a running stack whose composition changes (a replica added, a service added
    /// above another) gave a NEW box the address a RUNNING one still held. MEASURED on WSL2: after
    /// `up --scale web=2` put `cm` on 10.89.0.4, `up --scale web=3` started `web-3` on 10.89.0.4
    /// too, and `cm` could not reach it. The plan now pins a running box to what this field says.
    pub bridges: String,
    /// `none` when the box was started with `--log-driver none` (Docker's flag: its output is not
    /// kept, and `kern logs` says so), empty otherwise. Absent in older entries.
    pub log_driver: String,
    /// The `--landlock-rw` write-allowlist paths (comma-joined) confining the box's writes via the
    /// Landlock LSM; empty when no Landlock policy applies. Absent in older entries.
    pub landlock_rw: String,
    /// The box's requested `memory.max` cap in bytes (`--memory`); `None` when uncapped or absent in
    /// older entries. This is the REQUESTED cap recorded at start, not live usage.
    pub memory_max: Option<u64>,
    /// The box's requested `pids.max` cap (`--pids-limit`); `None` when uncapped or absent.
    pub pids_max: Option<u64>,
    /// `--stop-signal`: the signal `kern stop` sends BEFORE the SIGKILL, as a number (SIGTERM = 15).
    /// 0 or absent in an older entry means SIGTERM.
    pub stop_signal: i32,
    /// `--stop-timeout`: seconds the workload gets to exit on its own before the SIGKILL. 0 or absent
    /// keeps the historical behaviour (immediate SIGKILL).
    pub stop_grace: u64,
    /// Fingerprint of the compose definition this box was created from (`--def-hash`). `up`
    /// compares it against the current file to decide whether a running service is still what the
    /// file asks for; empty for a box created outside compose, or by an older kern.
    pub def_hash: String,
    /// `--label k=v` metadata (comma-joined `k=v` pairs), the compose `labels:` target. Purely
    /// descriptive - it changes nothing about how the box runs - but it is what `kern ps --filter
    /// label=` selects on and what `kern inspect` reports, so tooling can group a stack's boxes.
    /// Empty when none; absent in older entries (the decoder defaults it).
    pub labels: String,
    /// The box's `--cap-drop ALL`: every capability up to `CAP_LAST_CAP` is dropped from the bounding
    /// set. Recorded so `kern exec` reapplies the SAME drop the box's PID 1 got, instead of the
    /// always-dropped baseline. Only meaningful when [`cap_recorded`](Self::cap_recorded) is true.
    pub cap_drop_all: bool,
    /// Extra caps DROPPED beyond the dangerous baseline (`--cap-drop CAP`), as comma-joined cap
    /// numbers (e.g. `12,13`). Empty when none. Reapplied by `kern exec`.
    pub cap_drops: String,
    /// Caps KEPT that the baseline would drop (`--cap-add CAP`, add wins), as comma-joined cap
    /// numbers. Empty when none. Reapplied by `kern exec` so an exec is no MORE dropped than PID 1.
    pub cap_adds: String,
    /// The seccomp filter this box runs (denylist vs the opt-in allowlist). Recorded so `kern exec`
    /// reproduces the box's OWN posture instead of re-reading `KERN_SECCOMP` from the exec caller's
    /// environment - which could enter an allowlist box under the wider denylist. A record with no
    /// `seccompmode` line parses as [`SeccompFilter::Denylist`](kern_isolation::SeccompFilter): the
    /// allowlist did not exist for such a box, so this is provable, not a guess.
    pub seccomp_mode: kern_isolation::SeccompFilter,
    /// Whether the box runs with no-new-privileges (`nnp=1`). `kern exec` applies the SAME choice. A
    /// record with no `nnp` line predates the choice, when every box had it: `true`, the stricter side.
    pub no_new_privs: bool,
    /// Whether the box keeps its supplementary groups (`keepgroups=1`), set by a GPU grant whose nodes
    /// open only through a group: `kern exec` and the health probe keep them too. A record without the
    /// line predates it: `false`, the stricter side. See `kern_isolation::SandboxSpec::keep_groups`.
    pub keep_groups: bool,
    /// The image the box runs (`--image`), empty for a `--rootfs` box (`image=`). Read by whoever
    /// writes the box's line in the sandbox history without having started it: the detached box's
    /// supervisor and `kern stop`. An older record lacks the key and reads as empty.
    pub image: String,
    /// The ID of that image AS THE BOX STARTED IT (`sha256:<hex>`, `imageid=`), the one `docker
    /// inspect` reports for the container: a tag rebuilt while the box runs names another image
    /// from then on, and the box still runs this one. MEASURED before: after a rebuild of its tag a
    /// running container reported the NEW image's id, where Docker keeps the one it was created
    /// from. Empty for a `--rootfs` box and for a record from before the key.
    pub image_id: String,
    /// The `--gpus` selection, empty for none (`gpus=`), for the same line.
    pub gpus: String,
    /// `--timeout` in seconds, 0 for none (`timeout=`): what tells kern's own watchdog SIGKILL from
    /// any other in that line's outcome.
    pub timeout_s: u64,
    /// `--apparmor <profile>` the box entered on exec (empty = none). Part of the exec POSTURE, like
    /// `seccomp_mode`/`cap_*`: `kern exec` re-enters the RECORDED profile rather than deducing it from
    /// `/proc/<pid1>/attr/apparmor/current`, which reads UNCONFINED for an `--init` box (PID 1 is the
    /// reaper, which never execs into the profile) and would run the exec OUTSIDE the box's confinement.
    /// Absent line (older record) → empty → exec adds no transition, matching a box that ran unconfined.
    pub apparmor: String,
    /// Whether this record carries a capability profile at all (the `capdropall` line was present).
    /// `false` for a box created before the cap fields existed: `exec` cannot know whether that box
    /// dropped ALL caps or none, so it REFUSES rather than guess a baseline that could be more
    /// privileged than the box actually is. Derived at parse time; never serialised.
    pub cap_recorded: bool,
    /// Whether the record carried an `apparmor=` line (added after the cap fields, so an older record
    /// omits it). ABSENT means the box's AppArmor posture is UNKNOWABLE (it may have run under
    /// `--apparmor`), so `exec` REFUSES rather than re-enter nothing and run UNCONFINED, the same
    /// fail-closed as `cap_recorded`. PRESENT-but-empty means the box ran with no profile (exec adds no
    /// transition). Derived at parse time from the line's presence; never serialised.
    pub aa_recorded: bool,
    /// Whether the record carried a `seccompmode=` line. Mirrors `aa_recorded`/`cap_recorded`: ABSENT
    /// means the box predates seccomp-posture recording, so `exec` REFUSES rather than reproduce the
    /// weaker `Denylist` default a missing line parses to. Makes the exec gate MECHANICAL instead of
    /// relying on the field-order coincidence that a missing `seccompmode` also implies a missing
    /// `apparmor`. Derived at parse time from the line's presence; never serialised.
    pub seccomp_recorded: bool,
    /// Set when a posture field that IS present is malformed (`capdropall` not `0`/`1`, a non-numeric
    /// cap in `capdrops`/`capadds`, or an unrecognised `seccompmode`). `exec` refuses on a corrupt
    /// record rather than apply a partial posture that could be less restrictive than the box's.
    /// Derived at parse time; never serialised.
    /// A field is PRESENT but unreadable, so the record cannot be trusted and `exec` refuses. Named
    /// for the posture fields it was built for, and no longer only theirs: `pid1starttime` joins it,
    /// because a value that cannot be parsed must not degrade to the permissive default.
    pub posture_corrupt: bool,
    /// The box's DEDICATED cgroup v2 path (absolute, under `/sys/fs/cgroup`), recorded once PID 1 is
    /// known. EMPTY for a box with no dedicated cgroup (no systemd-user: its processes share kern's own
    /// session cgroup, which is ALWAYS populated, so it carries no orphan signal) and for older entries.
    /// This is the STABLE identity used to decide liveness WITHOUT a live pid - a cgroup path does not
    /// recycle the way a pid does - so a box whose supervisor died but whose cgroup is still populated is
    /// recognised as ORPHANED (reachable + reapable), not silently dropped while it still holds its port.
    pub cgroup: String,
    /// The recorded cgroup dir's `(st_dev, st_ino)` IDENTITY, captured together with [`cgroup`]. The
    /// path ALONE is not a safe reap target: its `kern-box-<name>-<pid>` leaf embeds a PID, and PIDs
    /// recycle, so a LATER box could come to occupy the exact same path after THIS box's supervisor
    /// died, and `cgroup.kill` on the path would then SIGKILL the wrong box (running under this box's
    /// stale `memory.max`). The kernel assigns each cgroup a unique inode that is NOT reused for the
    /// dir's lifetime; before trusting the path for either liveness OR a reap, kern re-`stat`s it and
    /// refuses if the identity differs (the path was recreated as a different cgroup, so this box is
    /// gone). `None` for a box with no dedicated cgroup or an older entry (the path is empty too, so
    /// liveness falls back to the supervisor pid). [Self::cgroup]
    pub cgroup_id: Option<(u64, u64)>,
    /// `--rm`: the box leaves nothing a later reader can find when it ends, a `kern stop` or
    /// `kern kill` included. `rm=1` on the wire; a record without the line (an older kern) is
    /// `false`, which keeps the exit record as before. MEASURED: a stopped `--rm` box stayed in
    /// `ps -a` as `exit 137` (0.56.0 the same), because `stop` wrote the record and only the
    /// supervisor knew the box was `--rm`.
    pub auto_remove: bool,
    /// Derived at LOAD time (never serialised): the supervisor pid is dead, but the recorded [`cgroup`]
    /// is still populated - the box's PID 1 / `-p` forwarder outlived the supervisor. Such a box stays
    /// VISIBLE in `kern ps` (marked `orphaned`) and REAPABLE by `kern stop`/`gc` via `cgroup.kill`,
    /// instead of vanishing from the registry while it still holds a host port bound.
    /// [Self::cgroup]
    pub orphaned: bool,
}

impl Instance {
    /// The named volumes this box mounts. Sole decoder of the comma-separated `volumes` wire-format
    /// (empties filtered) - `volume rm`/`prune` ask through here rather than splitting the raw field,
    /// so the encoding lives in one place (paired with `commands::mounted_named_volumes`, the encoder).
    pub fn volume_names(&self) -> impl Iterator<Item = &str> {
        self.volumes.split(',').filter(|v| !v.is_empty())
    }

    /// The box's PID 1, **only if it is still the process we registered** - the SOLE way to reach a
    /// recorded `pid1` for anything that then enters `/proc/<pid1>/ns/*`.
    ///
    /// Reading `self.pid1_recorded` directly is the bug this exists to prevent. `pid1` is a bare pid, so once
    /// the init exits, the kernel is free to hand that number to an unrelated process; a consumer that
    /// `setns`-es into it lands in a STRANGER's namespaces and runs the caller's command there. The
    /// health checker makes that reachable on a TIMER rather than only on a user's command, which is
    /// what turns a narrow race into an exposure worth pinning.
    ///
    /// `None` means "don't trust this number": not recorded yet (`0`, the pre-init window), or a
    /// recorded start-time that no longer matches. Callers fall back to `child_of(self.pid)`, which
    /// resolves through the SUPERVISOR - itself start-time pinned - and so cannot name a recycled pid.
    /// [`is_alive`]'s tolerance is deliberately shared: an entry from before `pid1starttime` existed,
    /// or a `/proc` read that transiently fails, reads as "unknown" and is accepted, exactly as the
    /// supervisor's own liveness test does.
    pub fn live_pid1(&self) -> Option<i32> {
        (self.pid1_recorded > 0 && is_alive(self.pid1_recorded, self.pid1_starttime))
            .then_some(self.pid1_recorded)
    }

    /// Record the box's PID 1 the moment the supervisor learns it. The SOLE writer of [`pid1`], so the
    /// number and the start-time that pins it cannot be written apart: assigning the field by hand at
    /// one of the two launch paths and forgetting the other is precisely how [`live_pid1`] would come
    /// to answer `Some` for a pid it can no longer vouch for. Reads `/proc` while the child is known
    /// alive (we are its parent, called from the `on_started` callback), so the pin is the real one.
    pub fn record_pid1(&mut self, pid1: i32) {
        self.pid1_recorded = pid1;
        self.pid1_starttime = proc_starttime(pid1);
    }

    /// The pid to resolve the box's DEDICATED cgroup from (for `pause`/`stats`/`update`/freeze).
    /// Use the box's in-box PID 1 (`pid1`, host-namespace numbering) - it always lives in the box's
    /// real cgroup on BOTH cap paths: the direct `kern.slice/kern-box-*` path (where the SUPERVISOR
    /// pid does NOT - it stays in the launcher's cgroup) and the systemd-scope re-exec path (where
    /// both do). Fall back to the supervisor `pid` when `pid1` isn't learned yet (0) or for an older
    /// registry entry, matching the pre-existing behaviour - and equally when the recorded `pid1` is
    /// no longer the process we registered, because `pause`/`update` WRITE to the cgroup this resolves:
    /// reading it out of a recycled pid's `/proc` would point those writes at a stranger's cgroup. The
    /// supervisor is start-time pinned by [`is_alive`] on the way out of the registry, so falling back
    /// to it is the conservative answer, not a second unpinned guess.
    pub fn cgroup_pid(&self) -> i32 {
        self.live_pid1().unwrap_or(self.pid)
    }
}

/// The instances directory (one file per running box), created on demand.
pub fn dir() -> io::Result<PathBuf> {
    runtime_subdir("instances")
}

/// The logs directory (one `<name>-<pid>.log` per detached box), created on demand.
pub fn logs_dir() -> io::Result<PathBuf> {
    // `[kern] logs_dir`: the logs where the user says. Made private, and refused if it is not a
    // directory of this user's (a planted symlink or another account's directory).
    if let Some(dir) = crate::config::dir_setting("logs_dir") {
        return private_own_dir(&dir);
    }
    default_logs_dir()
}

/// THE LOGS ARE ON DISK BY DEFAULT, in `<data dir>/logs`, as Docker keeps a container's log in its
/// data root: a reboot no longer takes them. MEASURED before the change, a detached box started with
/// its log on ext4 against tmpfs: -0.115 ms (95% interval [-0.166, -0.034]), no cost to pay.
///
/// WRITTEN THERE ALWAYS, and the logs the previous version wrote in the runtime directory are READ
/// as well ([`log_dirs`]): a rule that kept writing to the runtime directory while it held anything
/// made where a log went depend on the state of the machine (a first version did; MEASURED, a fresh
/// runtime dir and the user's usual one gave two answers).
fn default_logs_dir() -> io::Result<PathBuf> {
    match crate::keepbox::data_root() {
        Some(root) => private_own_dir(&root.join("logs")),
        None => runtime_subdir("logs"),
    }
}

/// Every directory a box's log can be in, the one written to first: [`logs_dir`], then the runtime
/// directory the previous version wrote logs in, while it exists. For the readers that look a box's
/// log up by name, so a box started before the upgrade keeps its `kern logs`, and for `kern prune`.
pub(crate) fn log_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = logs_dir().ok().into_iter().collect();
    // The runtime directory THIS process uses (its first candidate), not the first that exists: the
    // fallback `/run/user/<uid>` is another runtime's when `XDG_RUNTIME_DIR` points elsewhere.
    if let Some(rt) = runtime_subdir_candidates("logs")
        .into_iter()
        .next()
        .filter(|p| p.is_dir())
    {
        if !out.contains(&rt) {
            out.push(rt);
        }
    }
    out
}

/// The log file of the box run `<name>-<pid>`, for the code that WRITES it. A file of that name made
/// before this boot is another run's (the pid came round again), and is removed with its rotations
/// and index first: on disk it survives the reboot, and appending to it would show that run's output
/// as this one's.
pub(crate) fn box_log_path(name: &str, pid: u32) -> Option<PathBuf> {
    let dir = logs_dir().ok()?;
    let key = format!("{name}-{pid}");
    if let Some(boot) = boot_time() {
        clear_run_from_before(&dir, &key, boot);
    }
    Some(dir.join(format!("{key}.log")))
}

/// Remove the files of run `key` in `dir` when its log was last written before `boot`.
fn clear_run_from_before(dir: &Path, key: &str, boot: SystemTime) {
    let stale = fs::symlink_metadata(dir.join(format!("{key}.log")))
        .and_then(|m| m.modified())
        .is_ok_and(|mtime| mtime < boot);
    if stale {
        for (f, _) in run_log_files(dir, key) {
            let _ = fs::remove_file(f);
        }
    }
}

/// When this machine booted (`btime` of `/proc/stat`).
fn boot_time() -> Option<SystemTime> {
    let stat = fs::read_to_string("/proc/stat").ok()?;
    let secs: u64 = stat
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs))
}

/// The first existing ancestor of `dir` (itself included) that any user may write to and that has no
/// sticky bit: there anyone can rename or replace `dir`'s path, whatever `dir`'s own mode is, so a
/// place for kern's data or a volume under it is not the user's to keep (the rule ssh's
/// StrictModes applies to `~/.ssh`). `/tmp` has the sticky bit and passes.
pub(crate) fn open_ancestor(dir: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    dir.ancestors()
        .filter_map(|a| fs::metadata(a).ok().map(|m| (a, m)))
        .find(|(_, m)| m.is_dir() && m.mode() & 0o002 != 0 && m.mode() & 0o1000 == 0)
        .map(|(a, _)| a.to_path_buf())
}

/// `dir`, created `0700` when missing, and accepted only as a real directory this user owns.
pub(crate) fn private_own_dir(dir: &Path) -> io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let m = fs::symlink_metadata(dir)?;
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };
    if !m.is_dir() || m.uid() != me {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a directory of yours", dir.display()),
        ));
    }
    Ok(dir.to_path_buf())
}

/// The SSH keys directory (`--ssh` stores a throwaway private key here so the user can `ssh -i` it).
/// On a tmpfs runtime dir it's cleared on logout; owner-only like the rest of the runtime tree.
pub fn ssh_dir() -> io::Result<PathBuf> {
    runtime_subdir("ssh")
}

/// The health directory - a sidecar `<name>-<pid>` per box with `--health-cmd`, holding its latest
/// status. Kept SEPARATE from `instances/` so `list()` never mistakes a status file for a box entry.
fn health_dir() -> io::Result<PathBuf> {
    runtime_subdir("health")
}

/// The environment directory - a sidecar `<name>-<pid>` per box holding the environment kern gave
/// it, NUL-separated exactly like `/proc/<pid>/environ`.
///
/// WHY THIS EXISTS AT ALL. `kern exec` inherits the box's environment by reading
/// `/proc/<pid1>/environ`, and that read FAILS for every image whose workload runs as a non-root
/// user: the file belongs to that user's mapped uid, and reading it needs `CAP_SYS_PTRACE` in the
/// target's user namespace, which the box has dropped. MEASURED on `rabbitmq:3.12-management-alpine`
/// (`USER rabbitmq`): `/proc/<pid1>/environ` is owned by uid 100099 and is unreadable, so `kern exec`
/// ran with a bare `PATH` and the image's own `HEALTHCHECK` (`rabbitmq-diagnostics ping`) reported
/// the service UNHEALTHY while its management API answered 200.
///
/// Recording it removes the dependency on a file kern cannot read, and it is what the container
/// engines do: the environment is part of the container's recorded configuration, not something
/// re-derived from a live process.
///
/// EXPOSURE, STATED. The file is mode 0600 inside the runtime tree, which is already 0700 and
/// already holds the box's argv. The same values are visible in the supervisor's own
/// `/proc/<pid>/cmdline` (`--env K=V`) for anyone who can read this user's `/proc`, so this adds no
/// reader that did not already have them. A value that must not be readable belongs in `--secret`,
/// which never passes through the environment.
fn env_dir() -> io::Result<PathBuf> {
    runtime_subdir("env")
}

/// Record the environment kern gave a box. NUL-separated, so a value may contain anything except a
/// NUL - the same guarantee `execve` itself gives.
pub fn set_box_env(name: &str, pid: i32, env: &[(String, String)]) {
    let Ok(d) = env_dir() else {
        return;
    };
    let mut buf: Vec<u8> = Vec::new();
    for (k, v) in env {
        // A key with `=` or a NUL in either half cannot round-trip and cannot have come from a real
        // `execve` either; skipping it keeps the file unambiguous rather than writing a record that
        // reads back as a different variable.
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            continue;
        }
        buf.extend_from_slice(k.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(v.as_bytes());
        buf.push(0);
    }
    let path = d.join(format!("{name}-{pid}"));
    if fs::write(&path, &buf).is_ok() {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
}

/// The environment recorded for a box, or empty when there is none (a box started by an older kern,
/// or a runtime dir that was cleared). An empty answer is not an error: the caller falls back to the
/// `/proc` read, which is what it did before this file existed.
pub fn box_env(name: &str, pid: i32) -> Vec<(String, String)> {
    let Ok(d) = env_dir() else {
        return Vec::new();
    };
    let Ok(raw) = fs::read(d.join(format!("{name}-{pid}"))) else {
        return Vec::new();
    };
    raw.split(|b| *b == 0)
        .filter(|e| !e.is_empty())
        .filter_map(|e| {
            let text = std::str::from_utf8(e).ok()?;
            let (k, v) = text.split_once('=')?;
            (!k.is_empty()).then(|| (k.to_string(), v.to_string()))
        })
        .collect()
}

/// A box whose denied syscalls KILL (`--security-opt seccomp-deny=kill`, the SDKs' sandboxes): a
/// marker beside its environment, read by `kern exec` and the health probe so what they run gets the
/// verdict PID 1 got, whatever the caller's own flags.
fn seccomp_kill_marker(name: &str, pid: i32) -> Option<PathBuf> {
    runtime_subdir("seccomp-kill")
        .ok()
        .map(|d| d.join(format!("{name}-{pid}")))
}

/// Record that the box's denied syscalls kill.
pub fn set_box_seccomp_kills(name: &str, pid: i32) {
    if let Some(p) = seccomp_kill_marker(name, pid) {
        let _ = fs::write(p, b"");
    }
}

/// Do the box's denied syscalls kill? `false` for one that never said so (`EPERM`, Docker's).
pub fn box_seccomp_kills(name: &str, pid: i32) -> bool {
    seccomp_kill_marker(name, pid).is_some_and(|p| p.exists())
}

/// A box that may make a namespace WITH a new user namespace (`--security-opt nested-userns`, every
/// `kern browser`): a marker beside the kill marker, read by `kern exec` and the health probe so what
/// they run gets the filter PID 1 got.
fn seccomp_userns_marker(name: &str, pid: i32) -> Option<PathBuf> {
    // Not `with_extension`: a box name may hold a dot, which it would cut at.
    runtime_subdir("seccomp-kill")
        .ok()
        .map(|d| d.join(format!("{name}-{pid}.userns")))
}

/// Record that the box may make a namespace with a new user namespace.
pub fn set_box_seccomp_userns(name: &str, pid: i32) {
    if let Some(p) = seccomp_userns_marker(name, pid) {
        let _ = fs::write(p, b"");
    }
}

/// May the box make a namespace with a new user namespace? `false` for one that never asked.
pub fn box_seccomp_userns(name: &str, pid: i32) -> bool {
    seccomp_userns_marker(name, pid).is_some_and(|p| p.exists())
}

/// The box's extra seccomp denials (`--security-opt seccomp-deny-extra=`), one syscall name per
/// line, beside the kill marker in the same authoritative directory.
fn seccomp_extra_file(name: &str, pid: i32) -> Option<PathBuf> {
    // Not `with_extension`: a box name may hold a dot, which it would cut at.
    runtime_subdir("seccomp-kill")
        .ok()
        .map(|d| d.join(format!("{name}-{pid}.extra")))
}

/// Record the box's extra denials; nothing for a box without any.
pub fn set_box_seccomp_extra(name: &str, pid: i32, names: &[String]) {
    if names.is_empty() {
        return;
    }
    if let Some(p) = seccomp_extra_file(name, pid) {
        let _ = fs::write(p, names.join("\n"));
    }
}

/// The box's extra denials, empty for a box that has none.
pub fn box_seccomp_extra(name: &str, pid: i32) -> Vec<String> {
    seccomp_extra_file(name, pid)
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|t| {
            t.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Drop a box's environment and deadline sidecars. Called wherever the health sidecar is dropped,
/// so none of them can outlive the box while another does not.
pub fn clear_box_env(name: &str, pid: i32) {
    if let Ok(d) = env_dir() {
        let _ = fs::remove_file(d.join(format!("{name}-{pid}")));
    }
    if let Some(p) = seccomp_kill_marker(name, pid) {
        let _ = fs::remove_file(p);
    }
    if let Some(p) = seccomp_extra_file(name, pid) {
        let _ = fs::remove_file(p);
    }
    if let Some(p) = seccomp_userns_marker(name, pid) {
        let _ = fs::remove_file(p);
    }
    clear_box_deadline(name, pid);
    clear_box_attempt(name, pid);
}

/// Where a box's current attempt is kept (`--restart` boxes are run again in place by the same
/// supervisor), one `<name>-<pid>` file per box: `run <since_ms>` while an attempt runs,
/// `restarting <since_ms> <code>` between an exit and the next run. Swept with the other sidecars.
///
/// WHY: `ps` said "Up 16 hours (health: starting)" for a service restarting every few seconds,
/// because the box's start time is the supervisor's, not the run's. MEASURED on Supabase and on
/// Airflow (services that waited for an init showed "Up 2 minutes" while the init had exited 55
/// seconds before). Docker says `Restarting (1) 3 seconds ago`, and `Up` from the current run.
fn attempt_dir() -> io::Result<PathBuf> {
    runtime_subdir("attempt")
}

/// A box's current attempt, as its supervisor last recorded it: one definition in `kern-common`,
/// which kern's Docker API reads too, for the `die`/`start` of each restart.
pub use kern_common::attempt::Attempt;

/// Record a box's current attempt (best effort: a box without the record reads as before).
pub fn set_box_attempt(name: &str, pid: i32, a: Attempt) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(dir) = attempt_dir() else {
        return;
    };
    let path = dir.join(format!("{name}-{pid}"));
    let tmp = dir.join(format!(".{name}-{pid}.{}", std::process::id()));
    // Created 0600 in the one call, rather than written and then chmod-ed: this runs at every start
    // of every detached box and at every restart.
    let written = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(a.render().as_bytes()));
    if written.is_ok() && fs::rename(&tmp, &path).is_ok() {
        return;
    }
    let _ = fs::remove_file(&tmp);
}

/// A box's current attempt, `None` when none was recorded.
pub fn box_attempt(name: &str, pid: i32) -> Option<Attempt> {
    let dir = attempt_dir().ok()?;
    let text = fs::read_to_string(dir.join(format!("{name}-{pid}"))).ok()?;
    Attempt::parse(&text)
}

/// Drop a box's attempt record.
pub fn clear_box_attempt(name: &str, pid: i32) {
    if let Ok(d) = attempt_dir() {
        let _ = fs::remove_file(d.join(format!("{name}-{pid}")));
    }
}

/// Where a detached box's `--timeout` deadline is kept, one `<name>-<pid>` file per box, so
/// `kern update --timeout` can move it while the box runs. Swept with the other sidecars.
fn deadline_dir() -> io::Result<PathBuf> {
    runtime_subdir("deadline")
}

/// A box's timeout as its watchdog enforces it: when the box is stopped, in milliseconds since the
/// Unix epoch (0 = no deadline: the watchdog leaves), and the watchdog's pid with its start-time, so
/// a signal is never sent to a process that merely reuses the pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    pub at_unix_ms: u64,
    pub watchdog: i32,
    pub watchdog_start: u64,
}

impl Deadline {
    fn render(&self) -> String {
        format!(
            "{} {} {}\n",
            self.at_unix_ms, self.watchdog, self.watchdog_start
        )
    }

    fn parse(text: &str) -> Option<Self> {
        let mut f = text.split_whitespace();
        let at_unix_ms = f.next()?.parse().ok()?;
        let watchdog = f.next()?.parse().ok()?;
        let watchdog_start = f.next()?.parse().ok()?;
        f.next().is_none().then_some(Self {
            at_unix_ms,
            watchdog,
            watchdog_start,
        })
    }

    /// Is the recorded watchdog that very process, still alive? Strict: an unreadable start-time is
    /// "no", because the answer decides whether a signal may be sent to that pid.
    pub fn watchdog_alive(&self) -> bool {
        self.watchdog > 0
            && self.watchdog_start != 0
            && proc_starttime(self.watchdog) == self.watchdog_start
    }
}

/// Record a box's deadline, written beside and renamed into place so a reader never sees half.
pub fn set_box_deadline(name: &str, pid: i32, d: Deadline) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = deadline_dir()?;
    let path = dir.join(format!("{name}-{pid}"));
    let tmp = dir.join(format!(".{name}-{pid}.{}", std::process::id()));
    fs::write(&tmp, d.render())?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, &path)
}

/// The deadline recorded for a box, `None` when it has none (no `--timeout`, or already ended).
pub fn box_deadline(name: &str, pid: i32) -> Option<Deadline> {
    let dir = deadline_dir().ok()?;
    let text = fs::read_to_string(dir.join(format!("{name}-{pid}"))).ok()?;
    Deadline::parse(&text)
}

/// Drop a box's deadline sidecar.
pub fn clear_box_deadline(name: &str, pid: i32) {
    if let Ok(d) = deadline_dir() {
        let _ = fs::remove_file(d.join(format!("{name}-{pid}")));
    }
}

/// Milliseconds since the Unix epoch, 0 when the clock reads before it.
pub fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The host directory holding the `/dev/shm` of the box `name` when it was started `--ipc shareable`.
/// Keyed by the name, which a live box holds alone, so a box joining it finds it by that name.
pub fn shm_dir_of(name: &str) -> io::Result<PathBuf> {
    let valid = kern_common::BoxName::parse(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "not a box name"))?;
    Ok(runtime_subdir("shm")?.join(valid.as_str()))
}

/// Remove the box `name`'s own directories: its shared `/dev/shm` (`shm/`, a box started `--ipc
/// shareable`) and its `/etc` files (`etc/`). Called wherever the box's other sidecars go, so they
/// end with it, and when a box of that name starts, so a directory a dead box left cannot make it
/// look shareable or hand it stale files (a live box holds its name alone, so any directory found
/// then is stale). LOOKED UP, NEVER CREATED. The path is the validated name under kern's own
/// directory of that kind and nothing else.
pub fn clear_box_dirs(name: &str) {
    let Ok(valid) = kern_common::BoxName::parse(name) else {
        return;
    };
    for kind in ["shm", "etc"] {
        for base in runtime_subdir_candidates(kind) {
            let dir = base.join(valid.as_str());
            if dir.is_dir() && dir.starts_with(&base) && dir != base {
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }
}

/// The host directory holding the box `name`'s `/etc/hosts`, `/etc/hostname` (and `resolv.conf`),
/// bound over the image's (see `SandboxSpec::etc_dir`), made EMPTY and `0700`: a dead box of this
/// name may have left one. `None` when it cannot be made, and the box then writes them into its
/// root as before.
/// Where the box `name`'s `/etc` files are ([`fresh_etc_dir`] made it), for `kern commit`. Not made.
pub fn etc_dir_of(name: &str) -> io::Result<PathBuf> {
    let valid = kern_common::BoxName::parse(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "not a box name"))?;
    Ok(runtime_subdir("etc")?.join(valid.as_str()))
}

pub fn fresh_etc_dir(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    let valid = kern_common::BoxName::parse(name).ok()?;
    let base = runtime_subdir("etc").ok()?;
    let dir = base.join(valid.as_str());
    if dir.starts_with(&base) && dir != base && dir.is_dir() {
        let _ = fs::remove_dir_all(&dir);
    }
    fs::DirBuilder::new().mode(0o700).create(&dir).ok()?;
    Some(dir)
}

/// Record a box's latest health (`healthy`/`unhealthy`/`starting`); written by the health-checker.
pub fn set_health(name: &str, pid: i32, status: &str) {
    if let Ok(d) = health_dir() {
        let _ = fs::write(d.join(format!("{name}-{pid}")), status);
    }
}

/// A box's current health, or empty string if it has no health check.
/// [`health_of`] for a box as listed: an ORPHANED box has no verdict, because the checker that wrote
/// it ended with its supervisor and the last word it left is stale (MEASURED 11/12: an orphaned box
/// still matched `ps --filter health=healthy`, and its `--json` said `healthy`).
pub fn health_of_box(b: &Instance) -> String {
    if b.orphaned {
        String::new()
    } else {
        health_of(&b.name, b.pid)
    }
}

pub fn health_of(name: &str, pid: i32) -> String {
    health_dir()
        .ok()
        .and_then(|d| fs::read_to_string(d.join(format!("{name}-{pid}"))).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Remove a box's health sidecar (on stop / de-register).
/// Remove every health record whose `<name>-<pid>` is no longer a live box, and report how many.
///
/// NOTHING SWEPT THIS DIRECTORY. Measured: SIGKILL a detached box's supervisor and both its registry
/// entry and its health record survive; `kern gc` then removes the entry and leaves the record, so a
/// host accumulates one file per abnormally-terminated box, forever, in `$XDG_RUNTIME_DIR`. Small,
/// unbounded, and the reason the checker's terminal state has to guard against resurrecting a record
/// rather than simply writing one.
///
/// Keyed on the FULL `<name>-<pid>`, like every other identity in this file: a name alone would
/// delete the record of a live box that reused a stopped box's name.
pub fn sweep_health(live: &[(String, i32)]) -> usize {
    let Ok(d) = health_dir() else {
        return 0;
    };
    let Ok(rd) = fs::read_dir(&d) else {
        return 0;
    };
    // A SET, not a linear scan per record. Both sides grow with the fleet: a host with many boxes has
    // many live entries AND many stale records, so the pairwise form is quadratic in exactly the case
    // this function exists for. Built once, borrowed as `(&str, i32)` so the lookup allocates nothing.
    let live: std::collections::HashSet<(&str, i32)> =
        live.iter().map(|(n, p)| (n.as_str(), *p)).collect();
    let mut n = 0;
    for e in rd.flatten() {
        let fname = e.file_name();
        let Some((name, pid)) = entry_split(&fname) else {
            continue; // not a `<name>-<pid>` record; leave anything we do not recognise alone
        };
        let Ok(pid) = pid.parse::<i32>() else {
            continue;
        };
        if !live.contains(&(name, pid)) && fs::remove_file(e.path()).is_ok() {
            n += 1;
        }
    }
    n
}

pub fn clear_health(name: &str, pid: i32) {
    if let Ok(d) = health_dir() {
        let _ = fs::remove_file(d.join(format!("{name}-{pid}")));
    }
}

/// The exit directory - a sidecar per box that has RUN TO COMPLETION, holding its `<code>` as decimal
/// text. Written by the detached supervisor when a box's main process exits for good (no `--restart`
/// left). Consumed by `kern compose`'s `depends_completed` (Docker's `service_completed_successfully`):
/// the box has left `list()`, and this tells us whether it finished cleanly (0) or failed.
///
/// The sidecar filename is an opaque compose-supplied KEY that encodes BOTH the stack AND the `up`
/// epoch: `<pod>-<token>-<name>` (adversarial pass, rounds 1-2):
///  * **`<pod>`** namespaces by stack, so two different stacks that each contain a `db` never collide
///    on one `exit/db` - one stack could otherwise read the OTHER's `db` exit.
///  * **`<token>`** (a fresh per-`up` epoch) namespaces by RUN. This is the round-2 fix: with the
///    token only INSIDE the file, two concurrent `up`s of the same stack shared the filename, so one
///    `up`'s `clear`-before-spawn would DELETE the other's real completion - a healthy stack failing
///    because a peer `up` wiped its state, not fail-closed. With the token in the KEY, each run owns
///    its own files; a concurrent run's clear/write can't touch them. Isolation is structural.
///
/// Because a separate `down` invocation doesn't know the `up`'s token, it reaps each box's sidecar by
/// pod-prefix AND box-name-suffix (`<pod>-*-<name>`, see `clear_exit_matching`) - NOT a blind `<pod>-`
/// prefix, which would delete a concurrent same-stack run's in-flight files. Kept SEPARATE from
/// `instances/` so `list()` never mistakes it for a live box. The runtime dir is NOT in a box's mount
/// namespace (verified), so a workload can't forge another service's exit.
fn exit_dir() -> io::Result<PathBuf> {
    runtime_subdir("exit")
}

/// AUTHORITATIVE registry children: those whose records kern READS and ACTS ON for ANOTHER box, so a
/// forged record steers kern against a peer - plus `ssh/`, whose per-box host keys are a cross-box
/// SECRET. NONE may be bind-mounted into a box.
///  * `instances` / `claims` - forge a peer's capability/seccomp posture → its `kern exec` re-adds caps.
///  * `exit` - forge a compose completion → `depends_completed` releases a dependent early.
///  * `waitexit` - forge an exited-box record → the operator's `kern ps -a` shows arbitrary rows.
///  * `health` - forge a peer's health → `--health-action restart|stop` acts on that peer's process
///    (worse than display: kern signals a box on the attacker's word).
///  * `pods` - forge `holder`/`netns` → `kern box --pod` `setns`es into a victim's namespaces, or a
///    teardown SIGKILLs the victim pid recorded as the holder.
///  * `ssh` - reading a peer's generated sshd host key lets a box impersonate that peer's `--ssh` server.
///
/// [`trusted_state_dirs`] and [`guarded_identities`] are DERIVED from this ONE list, and
/// `every_registry_child_is_classified` fails the build on a registry child in neither this nor
/// [`BOX_DATA_DIRS`] - so a dir added here is protected by construction, closing the parallel-list drift
/// that let `waitexit/` ship mountable.
const AUTHORITATIVE_DIRS: [&str; 24] = [
    // `browsers/` holds what `kern browser` printed for each browser (see `browsercli`): its ports and
    // its desktop's password. A box able to read it would open a peer browser's desktop, so no box
    // may mount it.
    "browsers",
    // `compat-opensandbox/` holds the records of `kern compat opensandbox`: each sandbox's execution
    // token (what lets a client run commands in it) and its credential vault's values. A box able to
    // read it would run commands in its peers and read their keys, so no box may mount it.
    "compat-opensandbox",
    // `attach/` holds the socket of every `-di`/`-dit` box (see `crate::attach`): what reaches it is
    // that box's stdin, keystrokes into its shell. A box able to reach a peer's would type into it,
    // and one able to write a size file would resize it, so no box may mount it.
    "attach",
    // `netpool/` holds the networks prepared ahead for boxes (see `netpool`): each slot's holder pid,
    // whose user and network namespaces the next box ENTERS, and the pid of its pasta. A box able to
    // write a slot would hand the next box a namespace of its own choosing, or aim the release's
    // signal at a process of its choosing: `outbound/`'s reason, and a direct route into a peer.
    "netpool",
    // `outbound/` holds the state of a box's OWN NAT (Docker's default network): the pid of its pasta,
    // which kern signals when the box ends. A box able to rewrite it would aim that signal at a
    // process of its choosing, `relays/`'s reason.
    "outbound",
    // `seccomp-kill/` marks a box whose denied syscalls KILL; `kern exec` and the health probe read it
    // to give what they run PID 1's verdict. A box able to remove a peer's marker would turn that
    // peer's kills into EPERM (the syscall still never runs, but a supervisor reading the kill as
    // "this code tried to leave" would no longer see it), so it is authoritative.
    "seccomp-kill",
    "instances",
    "claims",
    "exit",
    "waitexit",
    "health",
    "pods",
    "ssh",
    // The environment kern gave each box, recorded because it cannot be read back from a workload
    // running as a non-root user. AUTHORITATIVE on BOTH counts the class names: kern reads it and
    // acts on it for another box (it decides the environment a `kern exec` and every health probe
    // run under, so a box able to write a peer's record chooses that peer's PATH and therefore which
    // binary a probe executes), and it is a cross-box secret (it carries whatever the compose file
    // put in its environment block, passwords included).
    "env",
    // `relays/` holds a `--no-pod` stack's peer address plan: which box forwards which alias:port
    // into which other box. AUTHORITATIVE for the same reason `mounts/` is, and more directly: a box
    // able to write a line there redirects where a PEER's traffic goes, which is a forgery vector
    // rather than opaque box bytes. It also holds the relay holder's pid, and a box able to rewrite
    // that would aim `compose down`'s kill at a process of its choosing.
    "relays",
    // `history/` is printed by `kern sandbox history` and `stats` as what happened to boxes that are
    // gone. kern reads it and reports it as fact, so a box able to write a line there invents a run, or
    // hides one: the same forgery as `waitexit`, which is why it sits beside it. See `history.rs`.
    "history",
    // `stopping/` holds one empty marker per box a `kern stop` is ending, so that the box's history
    // line is written ONCE, as `stopped`, by whichever of the stop and the owner claims it first. AUTHORITATIVE for `history`'s reason: a box
    // able to place a marker there relabels how a peer's run ended.
    "stopping",
    // `deadline/` holds when each detached box is stopped and which process stops it. kern reads it
    // and acts on it for that box: a box able to write a peer's record would end the peer early, keep
    // it alive past its timeout, or name another process for `update --timeout` to signal (the pid is
    // only signalled when its start-time matches, but the deadline itself is taken as written).
    "deadline",
    // `attempt/` holds whether each box is running or between two runs, and since when. `ps` reports
    // it as the box's state, so a box able to write a peer's record would relabel that peer.
    "attempt",
    // `router/` holds the local router's pid and port (`localrouter.rs`): kern prints URLs on that
    // port and signals nothing from it, but a box able to write it would point those URLs at a port
    // of its choosing, so it is kern's to write.
    "router",
    // `compat-docker/<pid>/` holds the `docker` link `kern compat docker -- CMD` puts at the front
    // of that command's PATH. A box able to write it would choose which binary the user's own
    // script runs when it calls `docker`, so it is kern's to write.
    "compat-docker",
    // `gpu/` remembers which directories of the WSL2 driver store hold the NVIDIA driver, and kern
    // binds what it lists into every `--gpus` box. A box able to write it would choose host
    // directories other boxes get, so it is authoritative; the reader also re-checks every line.
    "gpu",
    // `mounts/` is where a network volume (sshfs/nfs/smb) is staged before it is bound into a box,
    // and it is AUTHORITATIVE for two reasons rather than one: what is mounted there is a PEER's
    // remote filesystem, and the path itself is a location kern acts on during that peer's start, so
    // a box able to place something there redirects where another box's volume comes from. That is a
    // forgery vector, not the opaque-bytes foot-gun that `logs/` and `scratch/` are.
    //
    // The live guard already refused it, because it refuses the whole registry root minus the
    // box-data allowlist; what was missing was the CLASSIFICATION, which is what the chokepoint
    // exists to force. It went unclassified because `volume::net_staging` interpolates its path
    // rather than joining it, and `scripts/registry-classified.py` did not match that shape despite
    // its own comment claiming it did. Found by widening that gate on 2026-08-28.
    //
    // No quoted string in this comment: the gate extracts the array's entries by scanning for
    // quoted text inside the braces, so an example written with quotes here becomes a phantom
    // authoritative directory. It counted nine with eight entries until this line was rewritten.
    "mounts",
    // A network shared BETWEEN PROJECTS: which boxes are on it, with the service name and the ports
    // each one answers on. AUTHORITATIVE, and for a sharper reason than the others: this directory is
    // the ONLY thing that decides which boxes of OTHER projects a stack builds relays into and puts
    // in its hosts file. A box able to write a line here names a peer that another project's
    // services will resolve and connect to, which is the forgery vector in its purest form. It is
    // also read by a stack whose own compose file never mentioned the box in question, so nothing
    // downstream can sanity-check the entry against a file the operator wrote.
    "networks",
];

/// Registry children that are OPAQUE box DATA kern never interprets: mounting one is access to a peer
/// box's own bytes - the same operator foot-gun as `-v /home/other`, not a forgeable control record.
/// `logs` is a box's captured output; `scratch` is its overlay upper/work. (`volumes/` is a SIBLING
/// tree under `$XDG_DATA_HOME`, not a registry child, and is mountable by design - the named-volume
/// mechanism itself; `runstats` is a single cosmetic counter FILE `kern top` only displays.)
///
/// One consequence worth stating: because `scratch/` holds a box's overlay UPPER, an operator who
/// mounts a peer's `scratch/` writable into another box AND `kern commit`s that peer while it runs lands
/// the mounted box's bytes in the PUBLISHED image. It stays a foot-gun (an operator `-v`, never in-box
/// code), but the effect leaves the box - a published artefact - so it is documented, not silent.
/// `shm` holds the POSIX shared memory of a box started `--ipc shareable`, bound at its `/dev/shm`
/// and at the `/dev/shm` of every box that joins it (`--ipc container:<box>`): a box's own bytes.
/// `etc` holds each box's `/etc/hosts`, `/etc/hostname` (and `resolv.conf` with `--dns`), bound over
/// the image's: a box's own bytes too.
const BOX_DATA_DIRS: [&str; 4] = ["logs", "scratch", "shm", "etc"];

/// The classification CHOKEPOINT: every function that builds a `<runtime>/kern/<name>` path calls this,
/// so a registry-root child cannot be created without being in a class. A new unclassified `name` would
/// default to MOUNTABLE - the exact way `waitexit/` shipped as a hole - so it trips here in debug/test
/// builds (compiled out of release: zero cost). `runtime_subdir`, `pod::pods_root` and `scratch_dir` all
/// route through it even though they diverge on how they RESOLVE the path; the check is on the NAME, not
/// the resolution. A static gate (`scripts/registry-classified.py`) is the compile-time backstop for a
/// future constructor that forgets to call it.
pub(crate) fn assert_registry_child(name: &str) {
    debug_assert!(
        AUTHORITATIVE_DIRS.contains(&name) || BOX_DATA_DIRS.contains(&name),
        "unclassified registry child {name:?}: add it to AUTHORITATIVE_DIRS (kern reads and acts on it \
         for another box, or it is a cross-box secret) or BOX_DATA_DIRS (opaque box bytes)"
    );
}

/// The path of each AUTHORITATIVE child, asked of the function that OWNS it, never reconstructed: `pods/`
/// comes from `pod::pods_root` (its real resolver), the rest from `existing_runtime_subdir` (the
/// non-creating sibling of `runtime_subdir`, THEIR resolver's candidate list). Since the inverted guard
/// now refuses the whole root minus the box-data allowlist, the DIRECT mount of every authoritative dir
/// is caught by containment regardless of resolver; this exact path only feeds the dev/ino ALIAS check
/// ([`guarded_identities`]), where a reconstruction that missed a divergent resolver would let a `mount
/// --bind` of that dir slip through. A future divergent-resolver dir turned authoritative needs its real
/// resolver added here (its DIRECT mount is already safe).
fn authoritative_paths() -> impl Iterator<Item = PathBuf> {
    AUTHORITATIVE_DIRS.iter().filter_map(|leaf| match *leaf {
        "pods" => Some(crate::pod::pods_root()),
        // NON-creating (`existing_runtime_subdir`, not `runtime_subdir`): resolving the identity set must
        // not mkdir authoritative dirs (`ssh/`, `claims/`, …) that no box has needed yet. `pods_root`
        // already only joins.
        other => existing_runtime_subdir(other),
    })
}

/// The AUTHORITATIVE dir paths, DERIVED from [`AUTHORITATIVE_DIRS`], each canonicalized. The live guard
/// no longer enumerates these (it refuses the whole root minus the box-data allowlist - see
/// [`path_overlaps_trusted_state`]); this survives only so the anti-forgery TESTS can assert every
/// authoritative dir is still refused in every canonical/bind form.
#[cfg(test)]
pub fn trusted_state_dirs() -> Vec<PathBuf> {
    authoritative_paths()
        .filter_map(|d| fs::canonicalize(d).ok())
        .collect()
}

/// TEST-ONLY: CREATE every authoritative registry dir (`<root>/kern/<leaf>`). Production resolves the
/// identity set NON-creatingly ([`existing_runtime_subdir`]), so a test that needs these dirs present -
/// to canonicalize their forms or read their dev+ino - must materialize them explicitly rather than lean
/// on a side effect. `runtime_subdir("pods")` creates the same path `pod::pods_root` resolves to.
#[cfg(test)]
pub(crate) fn materialize_authoritative_dirs_for_test() {
    for leaf in AUTHORITATIVE_DIRS {
        let _ = runtime_subdir(leaf);
    }
}

/// The canonical registry ROOT `<runtime>/kern` (parent of `instances/`), or `None` if it does not
/// resolve. Canonicalized so the containment test below matches the canonicalized `-v` source.
/// [`registry_root`] for the checks outside this module that must keep data out of it.
pub(crate) fn registry_root_pub() -> Option<PathBuf> {
    registry_root()
}

fn registry_root() -> Option<PathBuf> {
    dir()
        .ok()
        .as_deref()
        .and_then(Path::parent)
        .and_then(|r| fs::canonicalize(r).ok())
}

/// The `(device, inode)` identity of each NON-mountable registry location a `mount --bind` alias could
/// smuggle in: the registry ROOT, every [`AUTHORITATIVE_DIRS`] child, and the `runstats` counter FILE.
/// A bind of one of these to `/elsewhere` gives `/elsewhere` a different canonical path but the SAME
/// dev+ino, which the PATH check in [`path_overlaps_trusted_state`] would miss and this catches - the
/// same identity approach as the vgpio device guard. BOX_DATA children are deliberately NOT here: a bind
/// alias of `logs/`/`scratch/` is as mountable as the dir itself.
fn guarded_identities() -> Vec<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let mut paths: Vec<PathBuf> = authoritative_paths().collect();
    if let Some(root) = registry_root() {
        paths.push(root);
    }
    paths.push(crate::runstats::path()); // the cosmetic counter FILE (still non-mountable)
    paths
        .iter()
        .filter_map(|p| fs::metadata(p).ok())
        .map(|m| (m.dev(), m.ino()))
        .collect()
}

/// Would bind-mounting `src` (already canonicalized) into a box expose registry state it must not
/// reach? INVERTED DEFAULT: anything resolving under the runtime registry root is refused UNLESS its
/// top-level child is an explicitly-mountable [`BOX_DATA_DIRS`] dir. So a child added tomorrow (as
/// `runstats` was) is non-mountable by OMISSION, not mountable by omission - the class the `waitexit/`
/// miss lived in, closed at the root instead of one dir at a time. Three shapes are refused:
///  * a source UNDER the root whose first component is not a box-data child (`instances/…`, `runstats`,
///    or any unclassified future child),
///  * the root itself OR an ANCESTOR that contains it (`-v $XDG_RUNTIME_DIR:/x` exposes it by traversal),
///  * a `mount --bind` ALIAS whose canonical path is elsewhere but whose dev/ino is the root or a
///    non-box-data child (identity, which the path check alone would wave through).
pub fn path_overlaps_trusted_state(src: &Path) -> bool {
    trusted_state_overlap(src).is_some()
}

/// WHICH piece of kern's own state `src` overlaps, so a refusal can name it.
///
/// ⛔ MEASURED ON A WSLg HOST, where `XDG_RUNTIME_DIR` is `/mnt/wslg/runtime-dir`: a
/// `-v /mnt/wslg:/mnt/wslg`, which is the mount Microsoft's own container sample tells a reader to
/// make for a GUI app, was refused with "refusing to mount the kern registry (/mnt/wslg)". That
/// sentence asserts /mnt/wslg IS the registry. It is not: the registry is
/// /mnt/wslg/runtime-dir/kern, two levels further down, and the reader is left looking for a kern
/// directory where Microsoft told them to look for a display socket. The refusal is right and the
/// naming was wrong, which is why this returns the path instead of a bool.
/// kern's configuration directory (`$XDG_CONFIG_HOME/kern`), canonical when it exists: the third
/// root a box may not mount. See [`trusted_state_overlap`].
pub(crate) fn config_root() -> Option<PathBuf> {
    let dir = crate::kern_xdg_root("XDG_CONFIG_HOME", ".config")?;
    Some(fs::canonicalize(&dir).unwrap_or(dir))
}

/// The Mac shim's directory (`<shared home>/.cache/kern`) for each home the Mac shares with this VM
/// (`KERN_HOST_SHARED`); empty off a Mac. See [`trusted_state_overlap`].
pub(crate) fn mac_shim_dirs() -> Vec<PathBuf> {
    crate::global_env("KERN_HOST_SHARED")
        .map(|shared| {
            shared
                .to_string_lossy()
                .split(':')
                .filter(|r| r.starts_with('/'))
                .map(|r| Path::new(r).join(".cache/kern"))
                .collect()
        })
        .unwrap_or_default()
}

pub fn trusted_state_overlap(src: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    // THE CONFIGURATION IS THE THIRD ROOT, refused whole and with its ancestors: it holds the
    // registry credentials (`registry-auth`) a box could read, and `kern.toml`, whose profiles and
    // `[kern]` keys (device and GPU grants among them) kern reads and APPLIES to later boxes - the
    // class of the kept-box store below. MEASURED before: `-v ~/.config/kern:/c` and `-v ~/.config:/c`
    // were accepted while the SDK refused them, and the box listed `registry-auth`.
    if let Some(cfg) = config_root() {
        if src.starts_with(&cfg) || cfg.starts_with(src) {
            return Some(cfg);
        }
    }
    // THE MAC SHIM'S DIRECTORY IS KERN'S STATE TOO, on the Mac: `~/.cache/kern` there holds the
    // file that carries the Mac's environment to the VM, which the VM reads as shell code before it
    // starts kern. The VM sees the Mac's home at the same path (`KERN_HOST_SHARED`), so a box given
    // `-v ~:/h` or `-v ~/.cache:/c` could read every command's environment while it waits there, or
    // add a line the VM runs outside every box. Refused with its ancestors, as the Linux
    // `~/.cache/kern` is.
    if let Some(dir) = mac_shim_dirs()
        .into_iter()
        .find(|d| src.starts_with(d) || d.starts_with(src))
    {
        return Some(dir);
    }
    // THE KEPT-BOX STORE IS THE SECOND ROOT, and it is refused by the same three shapes. It holds
    // the `kern box` command line `kern start` replays, which makes it the one piece of state under
    // `$XDG_DATA_HOME` that kern READS AND ACTS ON for a later box - the definition of an
    // authoritative dir, and the reason the runtime registry is refused here at all.
    //
    // WHY A SECOND ROOT AND NOT A CLASSIFICATION ENTRY: it does not live under the runtime registry
    // (a kept layer has to survive a reboot, which `$XDG_RUNTIME_DIR` does not).
    //
    // MEASURED, with the record as the only thing written: a record that passes the replay's checks
    // still carries every flag `kern box` parses, so a box handed this tree could leave
    // `-v $HOME:/host --privileged` behind for the operator's next `kern start` to run as them.
    // That is a different class from the image cache, which a box could already poison to have a
    // later box run its rootfs - inside a box. This one chooses the box's own mounts.
    //
    // The ancestors go with it, for the reason the registry's do: mounting `~/.local/share` exposes
    // what is under it by traversal, so refusing only the exact path would be a rule a reader could
    // step around without knowing it.
    if let Some(store) = crate::keepbox::boxes_dir().parent() {
        if let Some(verdict) = mount_refused_by_path(src, store) {
            if verdict {
                return Some(store.to_path_buf());
            }
        }
    }
    // THE PARTS OF THE DATA ROOT THAT CAN LIVE ELSEWHERE are refused wherever they are, as they are
    // inside it: every named volume, and the sandbox history a box could read or forge.
    for key in ["volumes_dir", "history_dir"] {
        if let Some(dir) = crate::config::dir_setting(key) {
            let dir = fs::canonicalize(&dir).unwrap_or(dir);
            if mount_refused_by_path(src, &dir) == Some(true) {
                return Some(dir);
            }
        }
    }
    let root = registry_root()?;
    if let Some(verdict) = mount_refused_by_path(src, &root) {
        return verdict.then(|| root.clone());
    }
    // Not under the root by path. Only a `mount --bind` ALIAS remains (a different canonical path
    // carrying a registry dir's dev/ino). A bind alias shares the registry FILESYSTEM's device, so a
    // `src` on a DIFFERENT device CANNOT be one - short-circuit before building the identity set, which
    // otherwise `metadata`s ~9 registry dirs on EVERY normal `-v`/`--rootfs` (a `/home` source, on the
    // real disk not the runtime tmpfs, hits exactly this fall-through). `root` is resolved ONCE here and
    // in `mount_refused_by_path` above.
    let (Ok(sm), Ok(rm)) = (fs::metadata(src), fs::metadata(&root)) else {
        return None;
    };
    if sm.dev() != rm.dev() {
        return None;
    }
    // A BIND ALIAS carries a registry directory's identity under another name, so the thing to name
    // in a refusal is the registry it IS, not the alias the caller wrote.
    guarded_identities()
        .contains(&(sm.dev(), sm.ino()))
        .then(|| root.clone())
}

/// Whether a FILE written at `parent/name` lands on trust-bearing registry state: the WRITE-side
/// question, which is not the mount-side one.
///
/// [`path_overlaps_trusted_state`] refuses an ANCESTOR of the registry root, and for a mount that is
/// the point: mounting `/run/user/1000` exposes `/run/user/1000/kern` with everything under it. A
/// single file written INTO that ancestor is a different act: it creates one new entry next to `kern/`,
/// and nothing under `kern/` is reached. Asking the mount question here refused `kern save -o
/// /run/user/1000/img.tar`, and every write beside a non-default `XDG_RUNTIME_DIR` - measured, a
/// `kern save -o <dir>/img.tar` with the runtime dir at `<dir>/xdg` was refused as "writing into the kern
/// registry".
///
/// So the landing path is judged whole: refused when it is under the root (box-data children excepted,
/// as for a mount), when it IS the root or an ancestor of it (a file named `kern` in the runtime dir
/// would stand where the registry lives), or when `parent` is a registry directory under another name
/// (a bind alias, matched by device and inode as the mount side matches it).
pub fn write_lands_on_trusted_state(parent: &Path, name: &std::ffi::OsStr) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(root) = registry_root() else {
        return false;
    };
    let landing = parent.join(name);
    // A FILE DIRECTLY IN THE ROOT, whatever its name. The box-data children are writable as
    // DIRECTORIES to write INTO; a file named `logs` or `scratch` written before kern made the
    // directory would stand where kern expects it, and break that state for this user.
    if landing.parent() == Some(root.as_path()) {
        return true;
    }
    if let Some(verdict) = mount_refused_by_path(&landing, &root) {
        // Under the root, or the root or one of its ancestors: the mount rule is the write rule there.
        return verdict;
    }
    // Not on the root's path. The parent may still BE a registry directory through a bind alias.
    let (Ok(pm), Ok(rm)) = (fs::metadata(parent), fs::metadata(&root)) else {
        return false;
    };
    pm.dev() == rm.dev() && guarded_identities().contains(&(pm.dev(), pm.ino()))
}

/// The image cache (`~/.cache/kern`, `[kern] images_dir`, `data_dir/cache`) when `src` is it, is in
/// it, or contains it: a source a CALLER names for a box mount (`-v`, `--mount`, `volume --path`) is
/// refused there. NOT in [`trusted_state_overlap`], which kern's own build staging and `--rootfs`
/// paths also pass, and they live in the cache. The SDKs refused it already, the CLI took it as the
/// caller's choice. MEASURED (Grok's round 15): a box given `-v <cache>:/c` wrote into an
/// extracted alpine layer, and the next `kern run alpine` ran the changed file. Docker's cache is
/// root's, so no box of a user's can be handed it; this keeps kern's at that line.
///
/// The build cache inside it is the exception, as `logs` is the registry's: `RUN --mount=type=cache`
/// mounts its directories into a build step writable by design, and they are no image's layers.
pub fn image_cache_overlap(src: &Path) -> Option<PathBuf> {
    let cache = crate::commands::cache_dir();
    let cache = cache.parent()?;
    let cache = fs::canonicalize(cache).unwrap_or_else(|_| cache.to_path_buf());
    let build_cache = crate::commands::build_cache_root();
    let build_cache = fs::canonicalize(&build_cache).unwrap_or(build_cache);
    // THE SCRATCH OF THE BUILD THAT STARTED THIS BOX, and no other: a RUN step is a `kern box`
    // child of its build, and `RUN --mount=type=bind,from=<stage>` binds a copy the build made in
    // `<images>/.build-<build pid>`. MEASURED: refused as kern's own state since the image cache
    // became unmountable, so a Dockerfile binding from a stage stopped building. A box whose parent
    // is not a build (a shell, an SDK) has no such directory to match, and stays refused.
    let scratch = crate::commands::cache_dir()
        .join(format!(".build-{}", std::os::unix::process::parent_id()));
    let scratch = fs::canonicalize(&scratch).ok();
    let from_own_build = scratch.as_ref().is_some_and(|d| src.starts_with(d));
    (mount_refused_by_path(src, &cache) == Some(true)
        && !src.starts_with(&build_cache)
        && !from_own_build)
        .then_some(cache)
}

/// The PATH half of [`path_overlaps_trusted_state`], PURE so the inversion is unit-tested without a
/// filesystem. `Some(true)` = refuse, `Some(false)` = allow (a box-data child), `None` = no path
/// overlap, the caller falls through to the dev/ino identity check.
fn mount_refused_by_path(src: &Path, root: &Path) -> Option<bool> {
    if let Ok(rel) = src.strip_prefix(root) {
        // Under the root (or IS the root when `rel` is empty): mountable ONLY if the first component is
        // a box-data child. Empty `rel` -> no component -> refused (the root itself).
        return Some(
            !rel.components()
                .next()
                .and_then(|c| c.as_os_str().to_str())
                .is_some_and(|name| BOX_DATA_DIRS.contains(&name)),
        );
    }
    if root.starts_with(src) {
        return Some(true); // src is an ANCESTOR of the root - mounting it exposes the whole registry
    }
    None
}

/// Record a completed box's final exit code under compose's stack+run-scoped `key`
/// (`<pod>-<token>-<name>`). Best-effort.
pub fn set_exit(key: &str, code: i32) {
    if let Ok(d) = exit_dir() {
        let _ = fs::write(d.join(key), code.to_string());
    }
}

/// A completed box's recorded exit code for `key`, or `None` if it hasn't completed here or the
/// sidecar is malformed. The key already carries the run's token, so any file that exists for it
/// belongs to THIS run - no separate token check needed. `Some(0)` = finished successfully.
pub fn exit_of(key: &str) -> Option<i32> {
    exit_dir()
        .ok()
        .and_then(|d| fs::read_to_string(d.join(key)).ok())
        .and_then(|s| s.trim().parse().ok())
}

/// Remove a box's exit sidecar for the exact `key` - compose calls this BEFORE (re)launching the box.
/// Best-effort.
pub fn clear_exit(key: &str) {
    if let Ok(d) = exit_dir() {
        let _ = fs::remove_file(d.join(key));
    }
}

/// The `kern wait` exit directory - a `<pid>-<starttime>` sidecar holding a completed box's exit code
/// as decimal text. SEPARATE from compose's `exit/` (whose keys are `<pod>-<token>-<name>`). Keyed on
/// the supervisor pid AND its kernel start-time, NOT the name: (a) a `kern rename` never orphans the
/// record (it isn't name-derived), and (b) a recycled pid with a different start-time can't be read as
/// the old box. Written by EVERY detached supervisor and by `stop`/`kill`. Kept out of `instances/` so
/// `list()` never mistakes it for a live box.
fn waitexit_dir() -> io::Result<PathBuf> {
    runtime_subdir("waitexit")
}

/// Record a completed box's exit code for `kern wait`, keyed `<pid>-<starttime>`. Written by the
/// detached supervisor as its LAST act (before it unregisters) and by `stop`/`kill` (which SIGKILL the
/// supervisor before it can record its own). Best-effort.
pub fn set_box_exit(pid: i32, starttime: u64, code: i32, b: &Instance, oom: bool) {
    // ONE RECORD PER NAME, THE LAST RUN'S: a box that ends under a name takes the place of the
    // runs that ended under it before, with their logs, as `kern rm` removes them. MEASURED: three
    // runs of `kern run -d --name l19 ...` left three `l19` rows in `ps -a` (0.56.0 the same), where
    // Docker has one container per name. Done here, at the exit, and not at the start, which is
    // the path a box's latency is measured on.
    // NOT THIS RUN'S OWN RECORD: `kern stop` writes it first (it may SIGKILL the supervisor), and a
    // box that then ends by itself has its supervisor write it again. MEASURED: a box ending 0 on
    // its SIGTERM lost its log at `kern stop` ("no logs for box"), the second write taking the first
    // for an older run of the name.
    // ⛔ AFTER THIS RUN'S RECORD IS WRITTEN, not before: the sweep lists the registry, and `list()`
    // prunes an entry whose supervisor is dead, which a `kern stop` has just made of this box. So a
    // `kern wait` saw the box leave the registry with no record yet, and printed "exited without a
    // recorded exit code" (MEASURED, 6 in 6 on a kept box beside a `kern stop -t 1`).
    if let Ok(d) = waitexit_dir() {
        // Multi-line so `kern ps -a` can render the box that exited (its name, pod, command), not only
        // the code `kern wait` needs. Line 1 stays the BARE code, so `box_exit` - and any pre-existing
        // bare-code sidecar from an older kern - still parses. Each field is flattened to one line (the
        // record is line-delimited) and CAPPED: it is a display string, and an unbounded argv must not
        // set the sidecar's on-disk size - the dir is bounded by count, not by any single record.
        let one_line = |s: &str, max: usize| -> String {
            s.chars()
                .filter(|c| *c != '\n' && *c != '\r')
                .take(max)
                .collect()
        };
        // THE IMAGE AND THE LABELS TOO, after the four lines older records have, each on a keyed
        // line so a record without them reads as before. An exited box is what `docker ps -a
        // --filter label=` finds a test session's containers by, and what kern's Docker API lists
        // and inspects once the box has gone: it held them only in its own memory, which a server
        // that restarts loses.
        // AND HOW MANY TIMES IT WAS RESTARTED, from its supervisor's attempt record (which a stop
        // also finds), for Docker's `RestartCount`.
        let restarts = box_attempt(&b.name, b.pid).map_or(0, Attempt::restarts);
        // AND WHETHER THE KERNEL'S OOM KILLER STRUCK IN THE BOX, for Docker's `State.OOMKilled`: the
        // supervisor latched it from the box's own `memory.events` at the reap, and nothing that
        // reads the record later can count it again (the cgroup is gone). MEASURED before: a
        // container killed for its memory cap read `OOMKilled: false` through kern's socket, where
        // Docker says true.
        // AND WHAT IT MOUNTED, so `--volumes-from` finds the mounts of a box that has exited, as
        // Docker's finds a stopped container's. WHOLE OR NOT AT ALL: a record cut at a cap would
        // name a shorter path than the one the box mounted, and a later box would mount that. One
        // too long is written as `!`, which `--volumes-from` refuses to read, rather than as none.
        let mounts = if b.mounts.len() <= 16384 && !b.mounts.contains(['\n', '\r']) {
            b.mounts.as_str()
        } else {
            "!"
        };
        let body = format!(
            "{code}\n{}\n{}\n{}\nimage\t{}\nimageid\t{}\nlabels\t{}\nrestarts\t{restarts}\noom\t{}\nmounts\t{mounts}",
            b.name,
            b.pod,
            one_line(&b.command, 512),
            one_line(&b.image, 1024),
            one_line(&b.image_id, 80),
            one_line(&b.labels, 8192),
            u8::from(oom),
        );
        let _ = fs::write(d.join(format!("{pid}-{starttime}")), body);
    }
    // THE LOGS OF EARLIER RUNS STAY when the runs are ONE container (kept, or restarted by its
    // unit), as `docker logs` of a restarted container shows every run: MEASURED before, six runs
    // of a `--restart always` container gave Docker six lines and kern one (zero through the
    // socket). Only the last few are kept, so a box that restarts every second has a bound.
    let one = crate::commands::boxlog::runs_are_one_container(&b.name);
    for old in clear_exited_named(&b.name, Some((pid, starttime))) {
        if !one {
            crate::commands::boxlog::remove_run_logs(&format!("{}-{old}", b.name));
        }
    }
    if one {
        crate::commands::boxlog::prune_run_logs(&b.name, &format!("{}-{pid}", b.name));
    }
}

/// The `(pid, starttime)` of every box in the registry now: what an exit record is checked against.
///
/// NOT WHETHER THE PROCESS IS ALIVE. A supervisor writes its box's exit record, leaves the registry,
/// then still cleans up (shm, scratch, the log pump) before it exits: MEASURED about 10 ms. Asked
/// of the process, that window had the box neither running nor exited, so `kern wait` right after
/// a box that ends at once said "no running box and no exit record" (every time, on this desktop),
/// and kern's Docker API answered an attached `docker run true` with 255.
fn registered_pairs(boxes: &[Instance]) -> std::collections::HashSet<(i32, u64)> {
    boxes.iter().map(|b| (b.pid, b.starttime)).collect()
}

/// Remove every exit record (`waitexit`) of a box named `name` whose process is gone, and return
/// the pids of those runs: what `kern rm` does to an exited box, as `docker rm` removes an exited
/// container from `docker ps -a`; the caller removes those runs' logs with them. A record of a live
/// process is left alone, and so is the run `keep` (`(pid, starttime)`), when given.
pub fn clear_exited_named(name: &str, keep: Option<(i32, u64)>) -> Vec<i32> {
    let Ok(d) = waitexit_dir() else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(&d) else {
        return Vec::new();
    };
    let mut cleared = Vec::new();
    let registered = registered_pairs(&list());
    for e in rd.flatten() {
        let Some((pid, starttime)) = waitexit_split(&e.file_name()) else {
            continue;
        };
        if registered.contains(&(pid, starttime)) || keep == Some((pid, starttime)) {
            continue;
        }
        let named = fs::read_to_string(e.path())
            .ok()
            .is_some_and(|body| body.lines().nth(1) == Some(name));
        if named && fs::remove_file(e.path()).is_ok() {
            cleared.push(pid);
        }
    }
    cleared
}

/// Move the exit records (and their runs' logs) of the box named `old` to `new`: what `kern rename`
/// does to the runs that ended before the rename, which are the SAME box (a box that ends under a
/// name replaces the records the name had, [`set_box_exit`]), as Docker's renamed container keeps
/// its history. MEASURED (Grok round 7, case 42): `kern run -d --keep`, `kern restart`, `kern rename`
/// left a `<old> exited` row in `ps -a` beside `<new> running`, and it outlived `kern rm -f <new>`.
/// A record of a live process is left alone (the registry rename moved that one). Best-effort per
/// record: the rewrite goes through a hidden temp, so a reader sees the old body or the new one.
pub fn rename_exited(old: &str, new: &str) {
    let Ok(d) = waitexit_dir() else {
        return;
    };
    let Ok(rd) = fs::read_dir(&d) else {
        return;
    };
    let registered = registered_pairs(&list());
    let logs = logs_dir().ok();
    for e in rd.flatten() {
        let Some((pid, starttime)) = waitexit_split(&e.file_name()) else {
            continue;
        };
        if registered.contains(&(pid, starttime)) {
            continue;
        }
        let Ok(body) = fs::read_to_string(e.path()) else {
            continue;
        };
        if body.lines().nth(1) != Some(old) {
            continue;
        }
        let renamed: String = body
            .split_inclusive('\n')
            .enumerate()
            .map(|(i, l)| {
                if i == 1 {
                    let nl = if l.ends_with('\n') { "\n" } else { "" };
                    format!("{new}{nl}")
                } else {
                    l.to_string()
                }
            })
            .collect();
        let tmp = d.join(format!(".{pid}-{starttime}.rename"));
        if fs::write(&tmp, renamed).is_err() {
            let _ = fs::remove_file(&tmp);
            continue;
        }
        if fs::rename(&tmp, e.path()).is_err() {
            let _ = fs::remove_file(&tmp);
            continue;
        }
        if let Some(l) = &logs {
            for (from, suffix) in run_log_files(l, &format!("{old}-{pid}")) {
                let _ = fs::rename(from, l.join(format!("{new}-{pid}.log{suffix}")));
            }
        }
    }
    // AND THE LOG OF EVERY RUN THAT ENDED, with a record or without: the runs a `--restart` unit
    // drives are in the foreground and leave none. MEASURED before: after `rename` of such a box
    // `kern logs <new>` showed the runs after the rename and not the ones before, where
    // `docker logs` shows them all. A key is this box's when what follows `<old>-` is a pid alone
    // (a box called `<old>-1` has keys `<old>-1-<pid>`); a live run's log moved with its entry.
    let Some(l) = logs else {
        return;
    };
    let live_pids: std::collections::HashSet<i32> = registered.iter().map(|(p, _)| *p).collect();
    let Ok(rd) = fs::read_dir(&l) else {
        return;
    };
    let prefix = format!("{old}-");
    for e in rd.flatten() {
        let fname = e.file_name();
        let Some(fname) = fname.to_str() else {
            continue;
        };
        let Some((key, suffix)) = split_log_file(fname) else {
            continue;
        };
        let Some(pid) = key
            .strip_prefix(&prefix)
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        if pid.parse::<i32>().is_ok_and(|p| live_pids.contains(&p)) {
            continue;
        }
        let _ = fs::rename(e.path(), l.join(format!("{new}-{pid}.log{suffix}")));
    }
}

/// A completed box's recorded exit code for `(pid, starttime)`, or `None` if it never completed here.
/// NON-consuming: several `kern wait` on the same box all read the same code (matching Docker); the
/// sidecar is reaped by `prune`/`gc` once the pid is dead, not on read.
pub fn box_exit(pid: i32, starttime: u64) -> Option<i32> {
    let d = waitexit_dir().ok()?;
    // A `--rm` box's record is the hidden one ([`set_box_exit_removed`]); a box has one or the other.
    [
        format!("{pid}-{starttime}"),
        format!("{pid}-{starttime}{REMOVED_SUFFIX}"),
    ]
    .iter()
    .find_map(|k| fs::read_to_string(d.join(k)).ok())
    // Line 1 is the code (the record grew extra lines for `ps -a`); a bare-code sidecar is line 1
    // alone, so both formats read here.
    .and_then(|s| s.lines().next().and_then(|l| l.trim().parse().ok()))
}

/// The suffix of a `--rm` box's exit record. [`waitexit_split`] refuses it (`"<st>.rm"` is not a
/// number), so `ps -a`, `kern rm` and every sweep that lists records never see it; only `kern wait`
/// reads it, through [`box_exit`].
const REMOVED_SUFFIX: &str = ".rm";

/// How long a `--rm` box's hidden record outlives the box: enough for a `kern wait` that was already
/// waiting to read it after the box left the registry (it polls every 100 ms), and short enough that
/// a box nobody waited for leaves nothing behind for long.
const REMOVED_RECORD_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// The exit code of a `--rm` box, for a `kern wait` (or `docker wait`) ALREADY WAITING on it.
///
/// `--rm` keeps no record a later reader can find, as Docker keeps no container: after the box has
/// gone, `kern wait` answers that there is no such box, and `ps -a` never lists it. But a wait that
/// started while the box ran is owed its code, and Docker gives it: MEASURED through kern's socket,
/// `docker run -d --rm alpine sh -c 'sleep 1; exit 7'` then `docker wait` answered -1, where Docker
/// answers 7. So the record is written HIDDEN (see [`REMOVED_SUFFIX`]) and expires after
/// [`REMOVED_RECORD_TTL`]; each write sweeps the expired ones, so the directory never accumulates.
///
/// THE BOX'S LOG GOES WITH THE RECORD, not at the exit: `log_key` (`<name>-<pid>`, for a box that
/// ran) names it, and the sweep that removes the record removes the log. In between it is read by
/// the follower kern's Docker API runs for `docker run --rm` (`kern logs --frames`), which a box
/// that ends at once can beat to the file; MEASURED, an `echo` ended before the follower opened its
/// log, and the run printed nothing. Every other reader is told the box has no logs, as `--rm` asks
/// ([`removed_log_key`]).
pub fn set_box_exit_removed(pid: i32, starttime: u64, code: i32, log_key: Option<&str>) {
    let Ok(d) = waitexit_dir() else {
        return;
    };
    let _ = fs::write(
        d.join(format!("{pid}-{starttime}{REMOVED_SUFFIX}")),
        format!("{code}\n{}", log_key.unwrap_or_default()),
    );
    sweep_removed_records(&d, REMOVED_RECORD_TTL);
}

/// The hidden records of `--rm` boxes not yet expired: their bodies, `code\nlog key`.
fn removed_records(dir: &Path) -> impl Iterator<Item = String> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(REMOVED_SUFFIX))
        })
        .filter_map(|e| fs::read_to_string(e.path()).ok())
}

/// The exit code of the box `name` that ended most recently with `--rm`, from its hidden record
/// while it lasts: for kern's Docker API, whose `docker run --rm` asks once the run's log has been
/// followed, after the box has gone (see `kern __wait-removed`). `kern wait` does not read it: a wait
/// begun after a `--rm` box has gone finds no box, as Docker's does.
pub fn removed_exit_by_name(name: &str) -> Option<i32> {
    let d = waitexit_dir().ok()?;
    fs::read_dir(&d)
        .ok()?
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(REMOVED_SUFFIX))
        })
        .filter_map(|e| {
            let body = fs::read_to_string(e.path()).ok()?;
            let mut lines = body.lines();
            let code: i32 = lines.next()?.trim().parse().ok()?;
            let (rec_name, _pid) = lines.next()?.trim().rsplit_once('-')?;
            let when = e.metadata().and_then(|m| m.modified()).ok()?;
            (rec_name == name).then_some((when, code))
        })
        .max_by_key(|(when, _)| *when)
        .map(|(_, code)| code)
}

/// Whether the run log `key` (`<name>-<pid>`) belongs to a `--rm` box that has ended and whose log
/// is only kept for its follower (see [`set_box_exit_removed`]): every other reader is to treat it
/// as gone.
pub fn removed_log_key(key: &str) -> bool {
    let Ok(d) = waitexit_dir() else {
        return false;
    };
    removed_records(&d).any(|body| body.lines().nth(1).is_some_and(|k| k.trim() == key))
}

/// Remove the hidden `--rm` records older than `ttl`. Best effort: a record that cannot be read or
/// removed waits for the next sweep.
fn sweep_removed_records(dir: &Path, ttl: std::time::Duration) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for e in rd.flatten() {
        let name = e.file_name();
        if !name.to_str().is_some_and(|n| n.ends_with(REMOVED_SUFFIX)) {
            continue;
        }
        let expired = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age >= ttl);
        if expired {
            // Its log first: once the record is gone, nothing names the log as a `--rm` box's.
            if let Some(key) = fs::read_to_string(e.path())
                .ok()
                .and_then(|b| b.lines().nth(1).map(|k| k.trim().to_string()))
                .filter(|k| !k.is_empty())
            {
                crate::commands::boxlog::remove_run_logs(&key);
            }
            let _ = fs::remove_file(e.path());
        }
    }
}

/// Reap the `waitexit` sidecars of a stack's boxes on `compose down`: those whose recorded pod == `pod`
/// AND whose name is one of `names`. So `compose ps -a` is empty after a teardown (matching Docker),
/// while `compose stop` leaves the exited services visible. Scoped to the pod AND the caller's OWN
/// service names - the exact scoping `clear_exit_matching` uses for the compose `exit/` dir - so a
/// foreign box's record is never touched. Two residuals remain, both a lost diagnostic record and never
/// a misattribution, both the class `exit/` already accepts. FIRST, another run - CONCURRENT or a PRIOR
/// one not yet `gc`ed - that shares BOTH the pod name and a service name (two checkouts of the same
/// project reach this with no live overlap): a run token would not help, since `down` never learns the
/// `up`'s token, exactly as `exit/` reaps every token for a name rather than a specific one. SECOND, a
/// service RENAMED between `up` and `down`, whose old-name record is not in `names` and so is left for
/// the `WAITEXIT_SHOW_SECS` read-reap instead of being cleared here. Best-effort; returns the count.
pub fn clear_waitexit_pod(pod: &str, names: &[String]) -> usize {
    let Ok(d) = waitexit_dir() else { return 0 };
    let mut n = 0usize;
    if let Ok(rd) = fs::read_dir(&d) {
        for e in rd.flatten() {
            if waitexit_split(&e.file_name()).is_none() {
                continue; // not a `<pid>-<starttime>` sidecar
            }
            let Ok(body) = fs::read_to_string(e.path()) else {
                continue;
            };
            let (_, rec_name, rec_pod, _) = parse_waitexit_body(&body);
            if rec_pod == pod
                && names.iter().any(|s| s == rec_name)
                && fs::remove_file(e.path()).is_ok()
            {
                n += 1;
            }
        }
    }
    n
}

/// Is this the exit record of a service's second or later copy, `<pod>-<service>-<N>`?
fn is_replica_record(body: &str) -> bool {
    let (_, name, pod, _) = parse_waitexit_body(body);
    !pod.is_empty()
        && name
            .strip_prefix(pod)
            .and_then(|r| r.strip_prefix('-')?.rsplit_once('-'))
            .is_some_and(|(_, k)| k.parse::<u32>().is_ok_and(|k| k >= 2))
}

/// The names of the stack `pod`'s copies that have ended and were not removed, whenever that was. `down`, a
/// lower `--scale` and `gc` remove their records.
pub fn ended_replicas(pod: &str) -> Vec<String> {
    let Some(rd) = waitexit_dir().ok().and_then(|d| fs::read_dir(d).ok()) else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| waitexit_split(&e.file_name()).is_some())
        .filter_map(|e| fs::read_to_string(e.path()).ok())
        .filter(|b| parse_waitexit_body(b).2 == pod && is_replica_record(b))
        .map(|b| parse_waitexit_body(&b).1.to_string())
        .collect()
}

/// Decode a `waitexit` sidecar filename `<pid>-<starttime>` (both numeric) into its key, or `None` if
/// malformed. The SOLE parser of that grammar, so `sweep_waitexit_dead` (which reaps by it) and
/// `list_exited` (which lists by it) can never drift on what a valid sidecar name is - the same reason
/// [`entry_split`] is the sole decoder of the instances-tree key.
fn waitexit_split(name: &std::ffi::OsStr) -> Option<(i32, u64)> {
    let (pid, st) = name.to_str()?.split_once('-')?;
    Some((pid.parse().ok()?, st.parse().ok()?))
}

/// Decode a `waitexit` sidecar BODY `code\nname\npod\ncommand` into its fields - the SOLE body parser
/// (as [`waitexit_split`] is the sole NAME parser), so `clear_waitexit_pod` and `list_exited` never
/// drift on the line layout [`set_box_exit`] writes. `code` defaults to 0 for a legacy bare-code / short
/// record; `name`/`pod` are trimmed; `command` is returned RAW (it is scrubbed on human display and
/// `\u`-escaped in JSON, so it keeps its bytes here for JSON fidelity). `box_exit` does NOT use this: it
/// reads line 1 alone and needs `None` (not 0) when the code is unparseable, a distinct semantics.
fn parse_waitexit_body(body: &str) -> (i32, &str, &str, &str) {
    let mut lines = body.lines();
    let code = lines
        .next()
        .and_then(|l| l.trim().parse().ok())
        .unwrap_or(0);
    let name = lines.next().unwrap_or("").trim();
    let pod = lines.next().unwrap_or("").trim();
    let command = lines.next().unwrap_or("");
    (code, name, pod, command)
}

/// Sweep `wait` exit sidecars whose `(pid, starttime)` is no longer a live box - bounds the dir against
/// boxes that exited but were never `wait`ed on. Returns the count removed. Called from `prune` and
/// `gc`. A live box's sidecar is kept (via [`is_alive`], which also rejects a reused pid whose
/// start-time differs). Best-effort.
pub fn sweep_waitexit_dead() -> usize {
    let Ok(d) = waitexit_dir() else { return 0 };
    let mut n = 0usize;
    if let Ok(rd) = fs::read_dir(&d) {
        for e in rd.flatten() {
            // Reap unless that exact box is still alive; a malformed name is an orphan, also reaped.
            let dead = match waitexit_split(&e.file_name()) {
                Some((p, s)) => !is_alive(p, s),
                None => true,
            };
            if dead && fs::remove_file(e.path()).is_ok() {
                n += 1;
            }
        }
    }
    n
}

/// One box that has exited but whose `waitexit` sidecar `gc`/`prune` has not yet reaped - the data
/// behind `kern ps -a`. Reconstructed from the sidecar (`<pid>-<starttime>` → `code\nname\npod\n
/// command`) plus its mtime for "how long ago". kern keeps NO durable per-container object the way
/// podman's on-disk store does (a stopped container there survives until `podman rm`); this is a
/// transient breadcrumb, reaped on the next `gc`, so `ps -a` shows the RECENTLY exited, not history.
pub struct ExitedBox {
    pub name: String,
    pub pid: i32,
    /// The pid's kernel start-time, so `ps -a`'s live/exited dedup keys on the FULL `(pid, starttime)`
    /// identity - a fresh live box that recycles a within-window exited box's pid can't hide it.
    pub starttime: u64,
    pub code: i32,
    pub pod: String,
    pub command: String,
    /// The image it ran, empty for a `--rootfs` box or a record from before it was kept.
    pub image: String,
    /// That image's ID as the box started it (see [`Instance::image_id`]); empty when not recorded.
    pub image_id: String,
    /// Its `--label` pairs, comma-joined as [`Instance::labels`]; empty when none or not recorded.
    pub labels: String,
    /// How many times it was restarted (Docker's `RestartCount`); 0 when not recorded.
    pub restarts: u32,
    /// The OOM killer struck in the box (Docker's `State.OOMKilled`); false when not recorded.
    pub oom: bool,
    /// What it mounted, as [`Instance::mounts`], for `--volumes-from` a box that has exited; empty
    /// when not recorded.
    pub mounts: String,
    /// Seconds since the box exited, from the sidecar's mtime.
    pub exited_ago: u64,
}

/// How long an exited box stays visible to `kern ps -a` before it is treated as history and reaped.
/// `ps -a` is "RECENTLY exited", not an unbounded log: a sidecar older than this is stale, so
/// `list_exited` removes it on read (below) - the same read-time self-heal `list()` does for a live
/// record whose box is gone. Bounds the dir for anyone who runs `ps -a`; `gc`/`prune` still reap the
/// rest. One hour is long enough to answer "what just died in my stack" and short enough to bound.
const WAITEXIT_SHOW_SECS: u64 = 3600;

/// Every exited box still holding a `waitexit` sidecar within the display window, NEWEST first. A
/// sidecar whose `(pid, starttime)` is still REGISTERED is skipped - it is a live box, already in
/// [`list`], not an exited one; a supervisor that has left the registry and is still exiting is
/// exited (see [`registered_pairs`]). One older than [`WAITEXIT_SHOW_SECS`] is REAPED here (read-time
/// self-heal, mirroring `list()`), so `ps -a` shows the recent, not history. A bare-code sidecar from
/// an older kern has no name/pod/command; it still lists, named by its pid, rather than silently vanish.
pub fn list_exited() -> Vec<ExitedBox> {
    // The `--rm` logs past their follower's window go here too, so they do not wait for the next
    // `--rm` box to be removed (see `set_box_exit_removed`).
    if let Ok(d) = waitexit_dir() {
        sweep_removed_records(&d, REMOVED_RECORD_TTL);
    }
    list_exited_among(&list())
}

/// [`list_exited`] against a registry snapshot the caller already holds (`boxes` is [`list`]'s),
/// so one `ps -a` reads the registry once and its running and exited rows cannot disagree.
pub fn list_exited_among(boxes: &[Instance]) -> Vec<ExitedBox> {
    let Ok(d) = waitexit_dir() else {
        return Vec::new();
    };
    let now = now_unix();
    let mut out = Vec::new();
    // ONE BOX PER NAME, as Docker has one container per name: an exit record of a name a box RUNNING
    // NOW holds is an earlier box of that name, and is not listed. MEASURED on 0.51.3: after `compose
    // stop w` and `compose start w`, `compose ps -a` listed `w` twice, "Up" and "Exited (137)", and
    // `kern ps -a` showed the old exit in place of the running box. Filtered HERE, where every record
    // is read anyway, and not by clearing at `register`: that read every record on every box start,
    // MEASURED +0.35 ms per start with 134 records on this desktop.
    // One registry snapshot for both questions: which names run, and which records belong to a box
    // still registered (see `registered_pairs` for why that, and not the process, decides).
    let registered = registered_pairs(boxes);
    let live: std::collections::HashSet<&str> = boxes.iter().map(|b| b.name.as_str()).collect();
    let Ok(rd) = fs::read_dir(&d) else {
        return out;
    };
    for e in rd.flatten() {
        let Some((pid, starttime)) = waitexit_split(&e.file_name()) else {
            continue;
        };
        if registered.contains(&(pid, starttime)) {
            continue;
        }
        // mtime BEFORE the body read: a stale record is reaped without paying to read it.
        let mtime = e
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(now, |dur| dur.as_secs());
        let ago = now.saturating_sub(mtime);
        if ago > WAITEXIT_SHOW_SECS {
            // Best-effort read-time reap of history. A service's further copies are kept to be counted:
            // nothing else says how many `compose start` has to bring back (see `ended_replicas`).
            if !fs::read_to_string(e.path()).is_ok_and(|b| is_replica_record(&b)) {
                let _ = fs::remove_file(e.path());
            }
            continue;
        }
        let Ok(body) = fs::read_to_string(e.path()) else {
            continue;
        };
        let (code, name, pod, command) = parse_waitexit_body(&body);
        let keyed = |k: &str| {
            body.lines()
                .skip(4)
                .find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix('\t')))
                .unwrap_or_default()
                .to_string()
        };
        if !name.is_empty() && live.contains(name) {
            continue;
        }
        // name/pod come off DISK: scrub terminal-control bytes at the source so EVERY consumer (table,
        // `-q`, `--format`, `--json`) is safe, not just the ones that remembered. A no-op on a valid
        // `BoxName`; defence in depth if a legacy/forged record ever carried control bytes. (command is
        // scrubbed on human display and `\u`-escaped in JSON, so it stays raw here for JSON fidelity.)
        out.push(ExitedBox {
            name: if name.is_empty() {
                format!("(pid {pid})")
            } else {
                crate::ui::scrub(name)
            },
            pid,
            starttime,
            code,
            pod: crate::ui::scrub(pod),
            command: command.to_string(),
            image: crate::ui::scrub(&keyed("image")),
            image_id: crate::ui::scrub(&keyed("imageid")),
            labels: crate::ui::scrub(&keyed("labels")),
            restarts: keyed("restarts").trim().parse().unwrap_or(0),
            oom: keyed("oom").trim() == "1",
            // A record from before kern wrote this line says nothing about the mounts, which is not
            // the same as "none": `!` makes `--volumes-from` refuse it rather than mount nothing.
            mounts: if body.lines().skip(4).any(|l| l.starts_with("mounts\t")) {
                keyed("mounts")
            } else {
                "!".to_string()
            },
            exited_ago: ago,
        });
    }
    out.sort_by_key(|e| e.exited_ago);
    out
}

/// The LIVE box whose supervisor pid is `pid`, or `None`. The single anti-spoof scan behind
/// [`name_for_pid`] and [`current_caps`]: only an entry whose body `name=` AGREES with its filename AND
/// that is a live box is trusted, so a planted, inconsistent, or stale `<x>-<pid>` file can't steer a
/// box's identity. O(n) scan of the (small) instances dir. (`find_ref` is a DIFFERENT scan, keyed on
/// the body `pid=` and opening every entry, so it stays separate.)
fn live_by_pid(pid: i32) -> Option<Instance> {
    let d = dir().ok()?;
    for e in fs::read_dir(&d).ok()?.flatten() {
        let fname = e.file_name();
        let Some((name, p)) = entry_split(&fname) else {
            continue;
        };
        if p.parse::<i32>() != Ok(pid) {
            continue;
        }
        if let Some(inst) = load_live(&e.path()) {
            if inst.name == name {
                return Some(inst);
            }
        }
    }
    None
}

/// The CURRENT on-disk name of the live box whose supervisor pid is `pid`, or `None`. Long-lived
/// writers (the supervisor's restart re-register, the health checker, `update_caps`) call this so a
/// `kern rename` is honoured instead of resurrecting the box's ORIGINAL name.
pub fn name_for_pid(pid: i32) -> Option<String> {
    live_by_pid(pid).map(|inst| inst.name)
}

/// The `(memory_max, pids_max)` the LIVE box with `pid` currently records, or `None` if there is no
/// live entry for it. The registry record is the source of truth for a box's caps after a `kern
/// update` (which writes them here), so the in-process restart supervisor reads them back on each
/// (re)start to keep an updated limit in force instead of snapping to the box's original spec.
pub fn current_caps(pid: i32) -> Option<(Option<u64>, Option<u64>)> {
    live_by_pid(pid).map(|inst| (inst.memory_max, inst.pids_max))
}

/// Remove every exit sidecar whose filename starts with `prefix` (compose passes `<pod>-`). Used by
/// `compose down`, which - being a separate invocation - doesn't know the `up`'s token and so can't
/// name the exact per-run key. Reaping is scoped to BOTH ends - `<prefix>…<suffix>` - so `compose
/// down` clears `<pod>-<*any-token*>-<name>` only for the box `<name>` it is actually stopping. A
/// blind `<pod>-` prefix would ALSO delete `<pod>-<otherToken>-<name>` of a DIFFERENT run of the same
/// stack that is still in flight - re-opening, from the GC side, the exact cross-run deletion the
/// token-in-key fix closed for clear/write (adversarial pass, final round). Anchoring the suffix to
/// the box name keeps GC safe: the only run that can own `<pod>-*-<name>` is the one whose `<name>`
/// box exists, and duplicate live box names are refused, so down can't wipe a concurrent run's box.
/// Best-effort.
pub fn clear_exit_matching(prefix: &str, suffix: &str) {
    if let Ok(d) = exit_dir() {
        if let Ok(entries) = fs::read_dir(&d) {
            for e in entries.flatten() {
                if exit_key_bracketed(&e.file_name().to_string_lossy(), prefix, suffix) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    }
}

/// Does `name` start with `prefix` AND end with `suffix`, with the two NOT overlapping? The length
/// guard is the subtle part: without it, `prefix` and `suffix` could match the same bytes on a short
/// filename (e.g. prefix `p-` and suffix `-p` both matching `-p-`), reaping a file that isn't really
/// `<prefix><token><suffix>`. Pure so it's unit-tested without touching the filesystem.
fn exit_key_bracketed(name: &str, prefix: &str, suffix: &str) -> bool {
    name.len() >= prefix.len() + suffix.len() && name.starts_with(prefix) && name.ends_with(suffix)
}

/// Create and return `<runtime>/kern/<leaf>`, with graceful fallbacks.
/// The ordered candidate paths for a registry subdir, WITHOUT touching disk: `$XDG_RUNTIME_DIR/kern/<leaf>`,
/// then `/run/user/<uid>/kern/<leaf>`, then the `/tmp/kern-<uid>/<leaf>` fallback. Shared by the CREATING
/// resolver ([`runtime_subdir`], which mkdir's the first it can) and the NON-creating one
/// ([`existing_runtime_subdir`], which returns the first that already exists), so the two can never drift
/// on where a dir lives - the resolver-divergence [`authoritative_paths`] warns about.
fn runtime_subdir_candidates(leaf: &str) -> Vec<PathBuf> {
    assert_registry_child(leaf);
    let uid = unsafe { libc::getuid() };
    let mut candidates = Vec::new();
    if let Some(x) = crate::xdg_var("XDG_RUNTIME_DIR") {
        candidates.push(x.join("kern").join(leaf));
    }
    candidates.push(PathBuf::from(format!("/run/user/{uid}/kern/{leaf}")));
    candidates.push(PathBuf::from(format!("/tmp/kern-{uid}/{leaf}")));
    candidates
}

/// [`runtime_subdir`] for callers outside this module. The classification chokepoint runs inside it,
/// so a new child still cannot be created without being classified first.
pub(crate) fn runtime_subdir_public(leaf: &str) -> io::Result<PathBuf> {
    runtime_subdir(leaf)
}

pub(crate) fn runtime_subdir(leaf: &str) -> io::Result<PathBuf> {
    // MEMOIZED PER PROCESS, because the answer cannot change within one and the walk is not free.
    // MEASURED on a box start: `mkdir("/run/user/1000/kern/instances")` was issued FOUR times and
    // `kern` twice, each returning EEXIST, because every helper that needs a runtime path resolves it
    // from scratch. 8 failing `mkdir`s at 52 us on a 2.5 ms start is not the biggest cost there is,
    // but it is one of the few that buys nothing at all.
    //
    // Keyed by leaf and holding the PATH, not the result: an error is not cached, so a first call
    // that failed because the directory was not yet writable is retried rather than remembered.
    // THE CLASSIFICATION CHOKEPOINT RUNS FIRST, ON EVERY CALL, memo or no memo. The first version of
    // this cache returned early and skipped it, and three tests said so: `assert_registry_child` is
    // what stops a new registry child from existing without being classified authoritative or opaque,
    // and a cache that bypasses a check is not a cache, it is a hole. 40 us is not worth one.
    assert_registry_child(leaf);
    // KEYED ON THE ENVIRONMENT TOO, because `runtime_subdir_candidates` reads `XDG_RUNTIME_DIR` and
    // the answer changes with it. Production never moves it mid-process; the test suite does, and a
    // memo that ignored it handed back a directory under the previous root.
    let key = (
        leaf.to_string(),
        crate::global_env("XDG_RUNTIME_DIR").unwrap_or_default(),
    );
    static MEMO: OnceLock<
        std::sync::Mutex<std::collections::HashMap<(String, std::ffi::OsString), PathBuf>>,
    > = OnceLock::new();
    let memo = MEMO.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Ok(m) = memo.lock() {
        if let Some(p) = m.get(&key) {
            // A CACHED PATH IS NOT A PROMISE THE DIRECTORY IS STILL THERE, and this returned one for
            // the rest of the process's life. `runtime_subdir_uncached` is what CREATES the
            // directory and it runs only on a miss, so anything that removed
            // `$XDG_RUNTIME_DIR/kern/<leaf>` after the first call - a `systemd-tmpfiles` sweep of
            // `/run/user`, a logout, an operator clearing it, another kern's cleanup - left every
            // later registry write in this process failing `NotFound`, permanently, with the box's
            // registration silently lost. It is not a narrow race: once the memo is poisoned it
            // never heals.
            //
            // Observed first as five registry tests red in one `cargo test` and green in the next,
            // which looked like flakiness and was a cache that never revalidates.
            //
            // COST, MEASURED AND NOT ARGUED. This adds one `stat` per resolve, and the memo exists
            // to avoid eight failing `mkdir`s on a box start, so the question is whether the guard
            // eats the saving. Five blocks of 200 `box --rootfs` each, same binary otherwise:
            //
            //     with this check     3.030 ms median   (3.015 3.049 3.030 3.015 3.059)
            //     without it          3.098 ms median   (3.098 3.062 3.078 3.125 3.123)
            //
            // The sign favours the version doing MORE work, which is not a real effect: it is
            // between-run drift on a machine that is not idle. No direction is written from it. What
            // the numbers do support is the only claim that matters here: the guard costs nothing
            // measurable, and the memo keeps its reason for existing.
            if p.is_dir() {
                return Ok(p.clone());
            }
        }
    }
    let made = runtime_subdir_uncached(leaf)?;
    if let Ok(mut m) = memo.lock() {
        m.insert(key, made.clone());
    }
    Ok(made)
}

fn runtime_subdir_uncached(leaf: &str) -> io::Result<PathBuf> {
    // Create every component we own as **0700**: `$XDG_RUNTIME_DIR`/`/run/user/<uid>` are already
    // owner-only, but the `/tmp/kern-<uid>` fallback lives under world-traversable `/tmp`, and this
    // tree can hold private material (the `--ssh` throwaway key). `DirBuilder` only sets the mode on
    // components it creates, so an existing (systemd-owned) runtime dir is left untouched.
    use std::os::unix::fs::DirBuilderExt;
    let mut last_err = io::Error::other("no writable runtime dir");
    for d in runtime_subdir_candidates(leaf) {
        match fs::DirBuilder::new().recursive(true).mode(0o700).create(&d) {
            Ok(()) => return Ok(d),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Refuse a registry directory anyone but its owner can write.
///
/// ⛔ THE COMMENT ABOVE STATES AN ASSUMPTION AND THIS CHECKS IT. "`$XDG_RUNTIME_DIR` /
/// `/run/user/<uid>` are already owner-only" is true on a systemd host and FALSE on WSLg, where
/// `XDG_RUNTIME_DIR` is `/mnt/wslg/runtime-dir`, created `drwxrwxrwx` by Microsoft's own session
/// setup (measured 2026-11-12). `DirBuilder` sets the mode only on components it CREATES, so a
/// `kern/` that already exists keeps whatever mode it has.
///
/// MEASURED, which is why this is a refusal and not a note: with `$XDG_RUNTIME_DIR/kern` created
/// `0777` in advance, kern ADOPTED it, filled it with `claims env instances logs runstats scratch`,
/// and started a box. That directory is the state kern's own mount refusal describes as the thing a
/// writer could use to "forge another box's recorded capability/seccomp posture and elevate its own
/// `kern exec`", so a world-writable one is the same hole with the door already open.
///
/// ⛔ IT DOES NOT `chmod`. A rule bought with a measured failure: tightening a runtime dir kern did
/// not create broke every box on a WSL host. The refusal names the path and the mode and stops.
///
/// Both the leaf and the `kern/` directory above it are checked: a 0700 `instances` under a 0777
/// `kern` can still be renamed out from under this process.
pub(crate) fn state_dir_is_private() -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let me = unsafe { libc::geteuid() };
    // THE ROOT AND THE DIRECTORY ABOVE IT. A 0700 `kern/` under a world-writable runtime dir can
    // still be renamed out from under this process, so the parent is part of the question; it is
    // reported separately below because kern does not own it and cannot fix it.
    let Some(root) = registry_root() else {
        return Ok(());
    };
    for dir in [root.as_path()] {
        let Ok(m) = fs::metadata(dir) else {
            continue;
        };
        let mode = m.mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(format!(
                "{} is mode {mode:o}: group or world writable. kern keeps the records that decide \
                 a box's capabilities and seccomp posture there, so another writer could forge \
                 them. kern creates its own directories 0700 and will not loosen or tighten one it \
                 did not create: remove it, or point XDG_RUNTIME_DIR at a directory only you can \
                 write",
                dir.display()
            ));
        }
        if m.uid() != me {
            return Err(format!(
                "{} belongs to uid {} and this process is uid {me}. kern keeps trust-bearing box \
                 records there and will not adopt another user's directory",
                dir.display(),
                m.uid()
            ));
        }
    }
    Ok(())
}

/// The first already-EXISTING candidate for a registry subdir, or `None` - the non-creating sibling of
/// [`runtime_subdir`]. The identity check ([`guarded_identities`]) only STATs these dirs to fingerprint
/// them; it must not mkdir a dir that never existed (e.g. `ssh/` when no box used `--ssh`) merely to read
/// its dev/ino. A dir that does not exist cannot be a `mount --bind` alias source, so skipping it is safe.
/// The logs directory if it exists, WITHOUT creating it: for a read-only reporter (`kern doctor`).
/// Where the logs ARE, without making the directory: the one [`logs_dir`] writes to (`[kern]
/// logs_dir`, else `<data dir>/logs`), and the runtime directory earlier versions wrote to only when
/// that one does not exist yet. This read the runtime directory alone, so `kern doctor` reported
/// `/run/user/1000/kern/logs` as the log store, `12 % full, 0 B in 0 file(s)`, while every log was
/// on disk where `kern top` and `kern logs` read them (measured).
pub(crate) fn existing_logs_dir() -> Option<PathBuf> {
    crate::config::dir_setting("logs_dir")
        .or_else(|| crate::keepbox::data_root().map(|r| r.join("logs")))
        .filter(|d| d.is_dir())
        .or_else(|| existing_runtime_subdir("logs"))
}

pub(crate) fn existing_runtime_subdir(leaf: &str) -> Option<PathBuf> {
    runtime_subdir_candidates(leaf)
        .into_iter()
        .find(|d| d.exists())
}

/// WHERE THIS PROCESS LOOKED for box records, for a message that has to be checkable.
///
/// Non-creating, and it names the first candidate when none exists yet. It exists because the orphan
/// warning in `kern ps` used to assert that a runtime dir had been cleared, and MEASURED on the
/// getkern.dev VPS the cause was the other one: nginx running as `getkern-web` from a systemd unit
/// that sets `XDG_RUNTIME_DIR=/run/kern`, with a good record there and none in root's default dir. A
/// reader cannot tell those two apart without knowing which directory the answer came from, and the
/// advice attached to that warning is to kill the process.
pub(crate) fn instances_dir_for_display() -> String {
    existing_runtime_subdir("instances")
        .or_else(|| runtime_subdir_candidates("instances").into_iter().next())
        .map_or_else(
            || "the runtime dir".to_string(),
            |p| p.display().to_string(),
        )
}

/// Whether the kern process `pid` keeps its box records in the SAME directory this process does.
///
/// A box with no record here may belong to another runtime directory of the same user (a systemd
/// unit with its own `XDG_RUNTIME_DIR`, a test world, a script), and stopping it by name from here
/// would end a box this directory never started. The process's own `XDG_RUNTIME_DIR` decides, read
/// from `/proc/<pid>/environ` (same user, so readable), resolved the way [`runtime_subdir_candidates`]
/// resolves ours. `false` when it cannot be read: unknown is not permission to stop.
pub(crate) fn same_runtime_dir_as(pid: u32) -> bool {
    use std::os::unix::ffi::OsStrExt;
    assert_registry_child("instances");
    let Ok(env) = fs::read(format!("/proc/{pid}/environ")) else {
        return false;
    };
    let uid = unsafe { libc::getuid() };
    let theirs = env
        .split(|b| *b == 0)
        .find_map(|kv| kv.strip_prefix(b"XDG_RUNTIME_DIR="))
        .filter(|v| !v.is_empty())
        .map(|v| {
            PathBuf::from(std::ffi::OsStr::from_bytes(v))
                .join("kern")
                .join("instances")
        })
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}/kern/instances")));
    let Some(ours) = existing_runtime_subdir("instances")
        .or_else(|| runtime_subdir_candidates("instances").into_iter().next())
    else {
        return false;
    };
    let canon = |p: &std::path::Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon(&ours) == canon(&theirs)
}

/// The cgroup v2 directory of `pid` under `/sys/fs/cgroup`, from `/proc/<pid>/cgroup`.
fn cgroup_of(pid: i32) -> Option<PathBuf> {
    let s = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let rel = s.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    Some(PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/')))
}

/// Our own cgroup, resolved once. It never changes over the process's life, so caching it avoids
/// re-reading `/proc/self/cgroup` for every `box_cgroup` call (four per box per `top` frame).
fn own_cgroup() -> Option<&'static PathBuf> {
    static OWN: OnceLock<Option<PathBuf>> = OnceLock::new();
    OWN.get_or_init(|| cgroup_of(unsafe { libc::getpid() }))
        .as_ref()
}

/// The box's **dedicated** cgroup, or `None` if it doesn't have one. A box gets its own cgroup
/// only when it ran inside a `systemd-run --user --scope`; without one (no systemd-user) its
/// processes live in the shared session cgroup - the same one `kern` itself runs in - and
/// `memory.current` there reflects the whole session, not the box. We detect that by comparing
/// the box's cgroup to our own: if they match, the reading isn't box-specific, so we report none
/// rather than a misleading session-wide number.
pub fn box_cgroup(pid: i32) -> Option<PathBuf> {
    let cg = cgroup_of(pid)?;
    if own_cgroup() == Some(&cg) {
        return None;
    }
    Some(cg)
}

/// Resolve a box's dedicated cgroup PATH and its `(dev, ino)` IDENTITY from its PID 1, for recording in
/// the instance at start. Both come from ONE `box_cgroup_dir` resolve plus one `stat`, so the stored
/// path and the stored identity can never disagree. `box_cgroup_dir` (unlike [`box_cgroup`]) reads PID
/// 1's OWN `/proc/<pid1>/cgroup` and returns the `kern-box-*` leaf regardless of the CALLER's cgroup -
/// the box-start callback runs in the runner process, itself a member of that very cgroup, so a
/// caller-relative check would wrongly return None. `(String::new(), None)` when there is no dedicated
/// `kern-box-*` cgroup (no systemd-user): liveness then falls back to the supervisor pid, as before.
pub fn box_cgroup_record(pid1: i32) -> (String, Option<(u64, u64)>) {
    // THE PATH KERN CREATED, before the one read back from the child's `/proc`.
    //
    // Reading `/proc/<pid1>/cgroup` is a guess about where the child ALREADY IS, and this runs in the
    // window between the fork and the child moving itself into the capped cgroup. In that window the
    // child still shows the supervisor's sibling leaf, so a detached box recorded
    // `cgroup=.../kern-box-<tag>-<pid>-sup`. `kern stop` writes `cgroup.kill` into the recorded path,
    // so it would have killed the supervisor and left the workload running; `list()` also uses the path
    // to tell an orphaned box from an exited one.
    //
    // `this_box_cgroup_dir()` is not a guess: `apply_limits` records the directory it created, in this
    // same process, before any fork. The `/proc` read stays as the fallback for the paths that build no
    // dedicated cgroup of their own (the scope path, where the box's cgroup IS the scope).
    let path = match kern_isolation::this_box_cgroup_dir() {
        Some(dir) => dir.to_path_buf(),
        None => match kern_isolation::box_cgroup_dir(pid1) {
            Some(p) => p,
            None => return (String::new(), None),
        },
    };
    let s = path.to_string_lossy().into_owned();
    // Identity captured at the SAME instant as the path. A transient stat error here just yields no
    // identity (None) - liveness then falls back to the supervisor pid for this box, never reap-by-path.
    let id = match probe_cgroup(&s) {
        Probe::Id(id) => Some(id),
        Probe::Gone | Probe::Unknown => None,
    };
    (s, id)
}

/// All per-box cgroup stats from a **single** `box_cgroup` resolve - mem / cpu / tasks / frozen. The
/// `top` refresh reads these together per box, so this avoids re-resolving the cgroup (and re-reading
/// `/proc/<pid>/cgroup`) four separate times per box, per frame.
#[derive(Default)]
pub struct BoxStats {
    pub mem: Option<u64>,
    pub cpu_usec: Option<u64>,
    pub tasks: Option<u64>,
    pub paused: bool,
}

pub fn box_stats(pid: i32) -> BoxStats {
    let Some(cg) = box_cgroup(pid) else {
        return BoxStats::default();
    };
    let num = |f: &str| -> Option<u64> { fs::read_to_string(cg.join(f)).ok()?.trim().parse().ok() };
    let cpu_usec = fs::read_to_string(cg.join("cpu.stat")).ok().and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("usage_usec "))
            .and_then(|v| v.trim().parse().ok())
    });
    let paused = fs::read_to_string(cg.join("cgroup.freeze"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    BoxStats {
        mem: num("memory.current"),
        cpu_usec,
        tasks: num("pids.current"),
        paused,
    }
}

/// Is this box frozen by `kern pause`? Reads its cgroup v2 `cgroup.freeze` ("1" = frozen). `false`
/// when the box has no dedicated cgroup or the file is unreadable - so `ps`/`top` can show "paused"
/// instead of a frozen box looking identical to a running one.
pub fn is_paused(pid: i32) -> bool {
    box_cgroup(pid)
        .and_then(|cg| fs::read_to_string(cg.join("cgroup.freeze")).ok())
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

/// A box's current memory usage (bytes), from its (dedicated) cgroup `memory.current`. `None` if
/// the box has no dedicated cgroup (see [`box_cgroup`]) - shown as `-` rather than a wrong number.
pub fn mem_bytes(pid: i32) -> Option<u64> {
    let cg = box_cgroup(pid)?;
    fs::read_to_string(cg.join("memory.current"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// A box's cumulative CPU time (microseconds), from its (dedicated) cgroup `cpu.stat`
/// `usage_usec`. `None` if the box has no dedicated cgroup.
pub fn cpu_usec(pid: i32) -> Option<u64> {
    let cg = box_cgroup(pid)?;
    fs::read_to_string(cg.join("cpu.stat"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("usage_usec "))?
        .trim()
        .parse()
        .ok()
}

/// One numeric value of a box's (dedicated) cgroup: the first field of `file`, or with `key` the
/// `key <n>` line of a flat-keyed file (`memory.stat`). `None` for no cgroup, no such file or key,
/// or `max` (no limit), which a caller shows as "no limit" rather than as a number.
pub fn cgroup_value(pid: i32, file: &str, key: Option<&str>) -> Option<u64> {
    let cg = box_cgroup(pid)?;
    let text = fs::read_to_string(cg.join(file)).ok()?;
    let v = match key {
        Some(k) => text.lines().find_map(|l| {
            let (name, n) = l.split_once(' ')?;
            (name == k).then_some(n)
        })?,
        None => text.split_whitespace().next()?,
    };
    v.trim().parse().ok()
}

/// A box's network counters, per interface but `lo`, from its own network namespace
/// (`/proc/<pid1>/net/dev`): `(name, rx_bytes, rx_packets, tx_bytes, tx_packets)`.
pub fn net_counters(pid1: i32) -> Vec<(String, u64, u64, u64, u64)> {
    fs::read_to_string(format!("/proc/{pid1}/net/dev"))
        .unwrap_or_default()
        .lines()
        .skip(2)
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let name = name.trim();
            if name == "lo" {
                return None;
            }
            let f: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|x| x.parse().ok())
                .collect();
            Some((
                name.to_string(),
                *f.first()?,
                *f.get(1)?,
                *f.get(8)?,
                *f.get(9)?,
            ))
        })
        .collect()
}

/// The number of tasks (processes/threads) in a box, from its (dedicated) cgroup `pids.current`.
/// `None` if the box has no dedicated cgroup.
pub fn tasks(pid: i32) -> Option<u64> {
    let cg = box_cgroup(pid)?;
    fs::read_to_string(cg.join("pids.current"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Current Unix time in seconds.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `kern stop` is ending the box `name` owned by `pid`: leave the marker that makes its history
/// line say `stopped`, written ONCE by whichever of the stop and the owner claims it first (see
/// [`owner_stop_claim`]).
///
/// MEASURED before the marker: a resident sandbox ended by `kern stop` left `exit-143` (the
/// supervisor, which outlives the first signal) and `stopped` (the stop) for the same run.
/// Best-effort: a marker that could not be written costs the word `stopped`, never the line.
pub fn mark_stopping(name: &str, pid: i32) {
    use std::os::unix::fs::OpenOptionsExt;
    if let Ok(d) = runtime_subdir("stopping") {
        let _ = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(d.join(format!("{name}-{pid}")));
    }
}

/// The marker of `name`/`pid` and the `.done` mark a stop that wrote the line leaves, in
/// `stopping/`. NOT CREATED: every box's end asks, and a stop that left a marker already made the
/// directory, so a missing one simply means "not stopped".
fn stop_marks(name: &str, pid: i32) -> Option<(PathBuf, PathBuf)> {
    let d = dir().ok()?.parent()?.join("stopping");
    Some((
        d.join(format!("{name}-{pid}")),
        d.join(format!("{name}-{pid}.done")),
    ))
}

/// What the OWNER of a box finds when it is about to write that box's history line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopClaim {
    /// A stop ended the box and left the line to the owner: write it, as `stopped`.
    OwnerWrites,
    /// A stop ended the box and wrote the line itself: write nothing.
    AlreadyWritten,
    /// No stop: write the outcome the owner observed.
    NotStopped,
}

/// The owner's claim on the [`mark_stopping`] marker, made once, when its box has ended.
///
/// ONE ATOMIC STEP DECIDES WHO WRITES, and it is the reason this is not a wait. The stop claims
/// with a RENAME of the marker to `<name>-<pid>.done` ([`claim_stop_record`]); the owner claims with
/// an UNLINK of the marker. Both act on one name, so exactly one succeeds; the owner that lost then
/// finds `.done`, removes it, and writes nothing. MEASURED before this, when the stop instead waited
/// up to 500 ms for the owner and left the line to it if it was still alive: the Python SDK runs
/// `kern stop` and then SIGKILLs the launcher's process group, so the owner died before writing and
/// a box ended by its deadline had no line at all, three runs out of three on a Jetson.
pub fn owner_stop_claim(name: &str, pid: i32) -> StopClaim {
    let Some((marker, done)) = stop_marks(name, pid) else {
        return StopClaim::NotStopped;
    };
    if fs::remove_file(marker).is_ok() {
        StopClaim::OwnerWrites
    } else if fs::remove_file(done).is_ok() {
        StopClaim::AlreadyWritten
    } else {
        StopClaim::NotStopped
    }
}

/// Is a `kern stop` ending `name`/`pid` now? Its marker stands from before its first signal until
/// after it has recorded the box's code ([`claim_stop_record`] follows the record), so while it
/// stands a code is still coming, for a `kern wait` that saw the supervisor go.
pub fn stop_in_progress(name: &str, pid: i32) -> bool {
    stop_marks(name, pid).is_some_and(|(marker, _)| marker.symlink_metadata().is_ok())
}

/// Has a `kern stop` begun on `name`/`pid`, whether or not it has written the line yet? The marker
/// or its `.done` stands, and neither is consumed: the supervisor of a box with a restart policy
/// asks it before running the box again, and the owner's claim comes after.
pub fn stop_requested(name: &str, pid: i32) -> bool {
    stop_marks(name, pid).is_some_and(|(marker, done)| {
        marker.symlink_metadata().is_ok() || done.symlink_metadata().is_ok()
    })
}

/// The stop's claim on the marker: `true` when this stop is the one that writes the line (it
/// renamed the marker before the owner removed it). See [`owner_stop_claim`].
pub fn claim_stop_record(name: &str, pid: i32) -> bool {
    stop_marks(name, pid).is_some_and(|(marker, done)| fs::rename(marker, done).is_ok())
}

/// Remove the `.done` mark a stop left for an owner that is gone and will never read it.
pub fn forget_stop_record(name: &str, pid: i32) {
    if let Some((_, done)) = stop_marks(name, pid) {
        let _ = fs::remove_file(done);
    }
}

/// Encode an entry to its `key=value` wire format (paired with [`parse`]). Extracted so the format is
/// round-trip unit-tested without touching the filesystem.
fn encode(inst: &Instance) -> String {
    format!(
        "name={}\npid={}\npid1={}\nrootfs={}\ncommand={}\nstarted={}\nstarttime={}\nports={}\nvolumes={}\npod={}\negress={}\nlandlock={}\nmemory_max={}\npids_max={}\nlabels={}\nstopsig={}\nstopgrace={}\ndefhash={}\nworkdir={}\nrunas={}\nsgids={}\ncapdropall={}\ncapdrops={}\ncapadds={}\nseccompmode={}\napparmor={}\ncgroup={}\ncgroupid={}\npid1starttime={}\nnnp={}\nkeepgroups={}\nimage={}\nimageid={}\ngpus={}\ntimeout={}\nbridges={}\nlogdriver={}\nrm={}\nmounts={}\n",
        inst.name,
        inst.pid,
        inst.pid1_recorded,
        one_line(&inst.rootfs),
        one_line(&inst.command),
        inst.started,
        inst.starttime,
        one_line(&inst.ports),
        one_line(&inst.volumes),
        one_line(&inst.pod),
        one_line(&inst.egress),
        one_line(&inst.landlock_rw),
        inst.memory_max.map(|v| v.to_string()).unwrap_or_default(),
        inst.pids_max.map(|v| v.to_string()).unwrap_or_default(),
        one_line(&inst.labels),
        inst.stop_signal,
        inst.stop_grace,
        one_line(&inst.def_hash),
        one_line(&inst.workdir),
        inst.run_as
            .map(|(u, g)| format!("{u}:{g}"))
            .unwrap_or_default(),
        inst.extra_gids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(","),
        u8::from(inst.cap_drop_all),
        one_line(&inst.cap_drops),
        one_line(&inst.cap_adds),
        inst.seccomp_mode.as_str(),
        one_line(&inst.apparmor),
        one_line(&inst.cgroup),
        // `<dev>:<ino>` of the recorded cgroup dir, or empty. Digits + one ':' - no `one_line` needed.
        inst.cgroup_id
            .map(|(d, i)| format!("{d}:{i}"))
            .unwrap_or_default(),
        inst.pid1_starttime,
        u8::from(inst.no_new_privs),
        u8::from(inst.keep_groups),
        one_line(&inst.image),
        one_line(&inst.image_id),
        one_line(&inst.gpus),
        inst.timeout_s,
        one_line(&inst.bridges),
        one_line(&inst.log_driver),
        u8::from(inst.auto_remove),
        one_line(&inst.mounts),
    )
}

/// Write the entry ATOMICALLY. Returns the file path (so the supervisor can remove it on exit).
///
/// A plain `fs::write` opens the final path `O_TRUNC` and then writes, so a `SIGKILL`/OOM/power loss
/// between the truncate and the last byte would leave a TRUNCATED record on disk. The posture lines
/// (`capdropall`/`capdrops`/`capadds`/`seccompmode`) are written LAST, so a truncated record can carry
/// `capdropall` without the drops that follow it - and a peer's `kern exec`, reading it, would
/// reconstruct a WEAKER capability/seccomp posture than the box actually ran. Stage the whole record in
/// a hidden, caller-pid-keyed temp and `rename` it over the final path instead: a same-directory rename
/// is atomic, so a reader sees either NO entry or the COMPLETE record, never a half-written one. The
/// temp's trailing `-<pid>.tmp` is not all-digits, so `list()`/`well_formed_entry` never take it for a box.
pub fn register(inst: &Instance) -> io::Result<PathBuf> {
    let d = dir()?;
    let path = d.join(format!("{}-{}", inst.name, inst.pid));
    let tmp = d.join(format!(
        ".{}-{}-{}.tmp",
        inst.name,
        inst.pid,
        std::process::id()
    ));
    fs::write(&tmp, encode(inst))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp); // never leave a staged body behind
        return Err(e);
    }
    Ok(path)
}

/// Remove an entry (best-effort).
pub fn unregister(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Read `entry`, transform its body with `f`, and swap the result back atomically through a hidden,
/// CALLER-pid-keyed temp (`.<tag>-<selfpid>-<pid>.tmp`). Keying the temp on the CALLING process means
/// two concurrent writers on the SAME box (e.g. `rename` racing `update`) never share a temp and so
/// never tear each other's write - a torn body would fail `parse` and make `load_live` unregister the
/// LIVE box. The temp's trailing `-` segment isn't all-digits, so `entry_split`/`well_formed_entry`
/// skip it and `list()` never mistakes it for a second box. No-op if `entry` is already gone.
/// Best-effort. `dir` is the instances directory (where `entry` lives).
/// Replace an entry's body atomically: stage the new text in a hidden temp beside it, then `rename`
/// it over the entry (same-directory rename, so the reader sees the old body or the new one, never a
/// half-written one).
///
/// FALLIBLE. It returned `()` and discarded both the write and the rename, which made "the body was
/// replaced" indistinguishable from "the body was not touched" - and the entry BODY is where the
/// box's displayed name and caps live, so a discarded failure means `kern ps` reports something the
/// caller believes it changed. A MISSING entry is not a failure: the box is gone, and there is
/// nothing to rewrite. An entry that exists and cannot be read is, because that is a rewrite that
/// did not happen.
///
/// The staged temp is removed when the rename fails, so a refused replace cannot leave litter in the
/// registry directory that a later run would have to reason about.
fn atomic_rewrite(
    dir: &Path,
    entry: &Path,
    pid: i32,
    tag: &str,
    f: impl FnOnce(&str) -> String,
) -> io::Result<()> {
    if !entry.exists() {
        return Ok(()); // the box is gone: nothing to rewrite, and that is not an error
    }
    let Some(body) = read_entry_capped(entry) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cannot read registry entry {}", entry.display()),
        ));
    };
    let tmp = dir.join(format!(".{tag}-{}-{pid}.tmp", std::process::id()));
    fs::write(&tmp, f(&body))?;
    // Re-check the target still exists right before the swap. A concurrent `rename` of THIS box could
    // have moved its entry away since the `exists()` at the top, and `fs::rename(tmp, entry)` to a
    // now-missing target would CREATE it - resurrecting the renamed-away entry as a DUPLICATE (two
    // files for one pid, so `list()`/`find()` see the box twice with divergent bodies). If it's gone,
    // honour the same "nothing to rewrite" contract as the entry-missing case above. This narrows the
    // window to a single syscall; the residual race degrades only to a benign last-writer-wins on the
    // body, never a duplicate.
    if !entry.exists() {
        let _ = fs::remove_file(&tmp);
        return Ok(());
    }
    if let Err(e) = fs::rename(&tmp, entry) {
        let _ = fs::remove_file(&tmp); // never leave a staged body behind
        return Err(e);
    }
    Ok(())
}

/// Rename a running box: move its `instances/<old>-<pid>` entry to `<new>-<pid>`, rewrite the `name=`
/// field, and move its log/health sidecars. `fs::rename` keeps EXACTLY ONE entry visible to a
/// concurrent `list()` throughout (never a double, never a gap); the `name=` fix is then swapped in
/// atomically through a hidden temp so a reader never sees a torn body. The live supervisor still
/// holds the OLD entry path for its final `unregister` - that becomes a harmless no-op and the renamed
/// entry is pruned by `list()` when the box exits, so nothing leaks. The caller has already validated
/// `new` and verified it is free. Best-effort on the sidecars (a box may have neither).
pub fn rename(old: &str, new: &str, pid: i32) -> io::Result<()> {
    let d = dir()?;
    let old_entry = d.join(format!("{old}-{pid}"));
    let new_entry = d.join(format!("{new}-{pid}"));
    // BODY FIRST, on the entry that still exists. The displayed name comes from the body's `name=`
    // field (`load_live` -> `parse`), not from the file name, so rewriting the file first and the body
    // second left a window whose failure was permanent AND silent: the file called `<new>-<pid>` with
    // a body still saying `<old>`, and `Ok` returned. Done in this order, a refused rewrite changes
    // nothing at all.
    atomic_rewrite(&d, &old_entry, pid, "rename", |body| {
        rewrite_name_field(body, new)
    })?;
    // Atomic: exactly one entry exists at every instant.
    if let Err(e) = fs::rename(&old_entry, &new_entry) {
        // The body now says `new` while the file is still `<old>-<pid>`. Put the body back so the
        // registry is exactly as it was before this call. Best-effort BECAUSE it is a recovery
        // attempt on a path that is already returning an error: if it fails too, the error below has
        // already told the caller the registry directory is not behaving.
        let _ = atomic_rewrite(&d, &old_entry, pid, "rename", |body| {
            rewrite_name_field(body, old)
        });
        return Err(e);
    }
    if let Ok(l) = logs_dir() {
        // THE LOG IS NO LONGER ONE FILE. It has rotated generations (`.log.N`), a time index
        // (`.log.idx`) and a stream record (`.log.streams`), and a rename that moved only the head
        // would leave `kern logs` reading the new name's log with the old name's index sitting
        // beside it - orphaned for the sweep, and gone as far as `logs -t` is concerned. Every
        // file moves together or the set stops agreeing; which files they are is
        // `run_log_files`'s to say, not a list here.
        for (from, suffix) in run_log_files(&l, &format!("{old}-{pid}")) {
            let _ = fs::rename(from, l.join(format!("{new}-{pid}.log{suffix}")));
        }
    }
    if let Ok(h) = health_dir() {
        let _ = fs::rename(
            h.join(format!("{old}-{pid}")),
            h.join(format!("{new}-{pid}")),
        );
    }
    Ok(())
}

/// Replace the `name=` line of a `key=value` registry body, preserving every other line verbatim.
/// Pure (filesystem-free), unit-tested alongside `encode`/`parse`.
fn rewrite_name_field(body: &str, new: &str) -> String {
    let mut out = String::with_capacity(body.len() + new.len());
    for line in body.lines() {
        if line.starts_with("name=") {
            out.push_str("name=");
            out.push_str(new);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// Sync a running box entry's recorded `memory_max`/`pids_max` after a live `kern update`, so
/// `ps`/`inspect` show the new caps. Only the given (`Some`) fields are rewritten; the rest is
/// preserved. Atomic body swap via a hidden temp (same discipline as [`rename`]). Best-effort.
pub fn update_caps(name: &str, pid: i32, memory_max: Option<u64>, pids_max: Option<u64>) {
    let Ok(d) = dir() else { return };
    // Target the box's CURRENT entry by pid: if a concurrent `rename` moved it since the caller
    // resolved the name, update the LIVE file (or skip if it's genuinely gone) instead of recreating
    // the old-name entry - which would duplicate the box under two names.
    let cur = name_for_pid(pid).unwrap_or_else(|| name.to_string());
    let entry = d.join(format!("{cur}-{pid}"));
    // Best-effort ON PURPOSE, and reported. The caller has already written the new cap into the
    // box's cgroup - the kernel is enforcing it - so failing `kern update` because the bookkeeping
    // could not follow would be the wrong trade. What is NOT acceptable is silence: `ps`/`inspect`
    // would then keep showing the previous cap with nothing to attribute the discrepancy to.
    if let Err(e) = atomic_rewrite(&d, &entry, pid, "update", |body| {
        rewrite_caps(body, memory_max, pids_max)
    }) {
        eprintln!(
            "kern: the new caps are enforced but could not be recorded for '{cur}': {e} -              `kern ps` and `kern inspect` will keep showing the previous values"
        );
    }
}

/// Record a running box's places on its pod's bridges anew (`bridges=`, in the
/// [`encode_bridges`] spelling): `kern network connect` and `disconnect` change them under it.
pub fn update_bridges(name: &str, pid: i32, bridges: &str) -> io::Result<()> {
    let d = dir()?;
    let cur = name_for_pid(pid).unwrap_or_else(|| name.to_string());
    let entry = d.join(format!("{cur}-{pid}"));
    let field = one_line(bridges);
    atomic_rewrite(&d, &entry, pid, "network", |body| {
        let mut out = String::with_capacity(body.len() + field.len());
        let mut seen = false;
        for line in body.lines() {
            if line.starts_with("bridges=") {
                out.push_str("bridges=");
                out.push_str(&field);
                seen = true;
            } else {
                out.push_str(line);
            }
            out.push('\n');
        }
        if !seen {
            out.push_str("bridges=");
            out.push_str(&field);
            out.push('\n');
        }
        out
    })
}

/// Rewrite only the `memory_max=`/`pids_max=` lines that have a `Some` replacement, preserving every
/// other line. Pure; unit-tested alongside `encode`/`parse`.
fn rewrite_caps(body: &str, memory_max: Option<u64>, pids_max: Option<u64>) -> String {
    let mut out = String::with_capacity(body.len() + 16);
    for line in body.lines() {
        match (memory_max, pids_max) {
            (Some(m), _) if line.starts_with("memory_max=") => {
                out.push_str("memory_max=");
                out.push_str(&m.to_string());
            }
            (_, Some(p)) if line.starts_with("pids_max=") => {
                out.push_str("pids_max=");
                out.push_str(&p.to_string());
            }
            _ => out.push_str(line),
        }
        out.push('\n');
    }
    out
}

/// A real entry is well under 1 KiB; only read a bounded prefix so a same-user process can't wedge
/// `list()` (which `kern ps`/`volume rm`/`stop` all call) with a multi-gigabyte junk file.
const MAX_ENTRY_BYTES: u64 = 64 * 1024;

/// Split a `<name>-<pid>` entry filename into `(name, pid-digits)`, or `None` (grammar check only: name
/// non-empty, pid non-empty all-ASCII-digits; no integer parse). The SOLE decoder of the on-disk key
/// grammar (paired with `register`'s `format!("{name}-{pid}")` encoder) - `entry_name`, `well_formed_entry`,
/// `find`'s pre-filter, and `name_for_pid` all go through it so they can't drift on what a valid entry is.
fn entry_split(fname: &std::ffi::OsStr) -> Option<(&str, &str)> {
    let (n, pid) = fname.to_str()?.rsplit_once('-')?;
    (!n.is_empty() && !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
        .then_some((n, pid))
}

/// The `<name>` of a well-formed `<name>-<pid>` entry filename, else `None`.
fn entry_name(fname: &std::ffi::OsStr) -> Option<&str> {
    entry_split(fname).map(|(n, _)| n)
}

/// Is this a well-formed registry filename (`<name>-<pid>`, pid all digits)? Skips anything else a
/// same-user process dropped in the dir, so junk files aren't parsed. NOTE: we deliberately do NOT
/// cap the *number* of entries - a cap could push a real box's entry out of view and let its
/// in-use volume be deleted (fail-open). Reading many small files stays O(n) but bounded per file.
fn well_formed_entry(name: &std::ffi::OsStr) -> bool {
    entry_name(name).is_some()
}

/// Read at most [`MAX_ENTRY_BYTES`] of a registry file (bounded against a huge planted file).
fn read_entry_capped(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut buf = String::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_ENTRY_BYTES)
        .read_to_string(&mut buf)
        .ok()?;
    Some(buf)
}

/// All currently-running boxes, oldest first. Dead entries are pruned as a side effect.
pub fn list() -> Vec<Instance> {
    let mut out = Vec::new();
    let Ok(d) = dir() else {
        return out;
    };
    let Ok(entries) = fs::read_dir(&d) else {
        return out;
    };
    for e in entries.flatten() {
        // Ignore anything that isn't one of our `<name>-<pid>` files (planted junk), without deleting
        // it (it's in our own 0700 dir, but a foreign name isn't ours to prune).
        if !well_formed_entry(&e.file_name()) {
            continue;
        }
        if let Some(inst) = load_live(&e.path()) {
            out.push(inst);
        }
    }
    out.sort_by_key(|i| i.started);
    out
}

/// Outcome of probing the directory at a recorded cgroup path. THREE states, never two: the crux of the
/// fix is that "could not determine" (a transient error) must be distinguishable from "definitely gone",
/// or a `kern ps`/`gc` under fd exhaustion would prune/reap a LIVE box's record and recreate the ghost.
enum Probe {
    /// Resolved to a directory with this `(dev, ino)` identity.
    Id((u64, u64)),
    /// Definitively ABSENT (`ENOENT`/`ENOTDIR`): the cgroup is gone; the record is safe to reap.
    Gone,
    /// Could NOT be determined - a transient or unmodelled error (fd exhaustion `EMFILE`/`ENFILE`,
    /// kernel `ENOMEM`, a racing `ESTALE`, an unexpected errno). Not proof of absence: never prune or
    /// reap on this; the caller re-evaluates on the next pass, when the pressure has cleared.
    Unknown,
}

/// Probe the dir at `path` for its `(dev, ino)` identity, distinguishing "definitely gone" from "could
/// not tell". `fs::metadata` opens (and closes) one fd internally, so under fd exhaustion it fails with
/// `EMFILE` - which MUST read as [`Probe::Unknown`], not [`Probe::Gone`]. The kernel gives each cgroup a
/// unique inode not reused for the dir's lifetime, so the identity is a stable, non-recycling key.
fn probe_cgroup(path: &str) -> Probe {
    use std::os::unix::fs::MetadataExt;
    match fs::metadata(path) {
        Ok(m) => Probe::Id((m.dev(), m.ino())),
        Err(e) => match e.raw_os_error() {
            // The only errnos that PROVE the path is gone. Everything else (EMFILE/ENFILE/ENOMEM/
            // ESTALE/EACCES/ELOOP/…) is transient or unmodelled - do not decide on it.
            Some(libc::ENOENT) | Some(libc::ENOTDIR) => Probe::Gone,
            _ => Probe::Unknown,
        },
    }
}

/// The `(dev, ino)` identity of the dir at `path`, or `None` if it is gone / unreadable. Test-only thin
/// wrapper over [`probe_cgroup`] so unit tests can fabricate a record's recorded identity.
#[cfg(test)]
fn cgroup_identity(path: &str) -> Option<(u64, u64)> {
    match probe_cgroup(path) {
        Probe::Id(id) => Some(id),
        Probe::Gone | Probe::Unknown => None,
    }
}

/// Three-state liveness of a DEAD-supervisor box, resolved from its recorded cgroup:
///
///  * ORPHANED - the cgroup at the recorded path is still OURS (identity matches) AND still populated
///    (`cgroup.events` `populated 1`): the supervisor is gone but PID 1 / the `-p` forwarder live on.
///  * EXITED - the path is gone, empty (`populated 0`), or now a STRANGER's cgroup (identity mismatch),
///    or there is no recorded identity to check against: the record may be pruned.
///  * UNKNOWN - a TRANSIENT probe error (fd exhaustion, `ENOMEM`, `ESTALE`) left the state
///    undetermined: the caller must NOT prune or reap; re-evaluate next pass.
///
/// Identity is checked FIRST (never read a path we cannot confirm is our own cgroup - a recycled `<pid>`
/// leaf could hand it to another box), and a transient error at ANY step yields `Unknown` so pressure
/// never prunes a live record. `Unknown` is a transient RETURN value only - it is never written to the
/// record, so it self-resolves the moment the fds free up.
enum Liveness {
    Orphaned,
    Exited,
    Unknown,
}

fn cgroup_liveness(cgroup: &str, id: Option<(u64, u64)>) -> Liveness {
    // No recorded identity (older entry / no dedicated cgroup): the path carries no trustworthy orphan
    // signal, and the supervisor-pid liveness already ran and said dead. Fail closed - never reap-by-path.
    let Some(want) = id else {
        return Liveness::Exited;
    };
    if cgroup.is_empty() {
        return Liveness::Exited;
    }
    match probe_cgroup(cgroup) {
        Probe::Gone => Liveness::Exited,
        Probe::Unknown => Liveness::Unknown,
        Probe::Id(got) if got != want => Liveness::Exited, // a stranger owns our path ⇒ our box is gone
        Probe::Id(_) => {
            // Our cgroup. Is its subtree populated? A read error here is also transient ⇒ Unknown.
            match fs::read_to_string(Path::new(cgroup).join("cgroup.events")) {
                Ok(s) => {
                    let populated = s
                        .lines()
                        .find_map(|l| l.strip_prefix("populated "))
                        .map(|v| v.trim() == "1")
                        .unwrap_or(false);
                    if populated {
                        Liveness::Orphaned
                    } else {
                        Liveness::Exited
                    }
                }
                // The dir existed a moment ago; a racing removal makes the read `ENOENT` ⇒ gone.
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Liveness::Exited,
                Err(_) => Liveness::Unknown, // EMFILE/ENOMEM/… ⇒ do not decide
            }
        }
    }
}

/// Load the registry entry at `path`, resolving its liveness to one of THREE states (never two):
///
/// * supervisor pid alive → `running` (returned as-is).
/// * supervisor dead, recorded cgroup ours+populated → `orphaned` (returned with `orphaned = true`).
/// * supervisor dead, cgroup gone/empty/a stranger's, or unparseable → `exited` (record pruned, `None`).
///
/// A TRANSIENT probe error (fd exhaustion, `ENOMEM`, `ESTALE`) is the fourth outcome and the one that
/// must NOT prune: the record is kept UNMARKED (shown as running) and re-evaluated next pass. `is_alive`
/// itself is fd-free (`kill(pid, 0)`, and a failed `proc_starttime` read reads as alive), so only the
/// cgroup probe needed the transient/gone split. The middle state is the ghost fix: a box whose
/// SUPERVISOR was SIGKILL'd used to be pruned here while its PID 1 and `-p` forwarder still held the host
/// port, so `kern stop <name>` answered "no running box" and the port was unreclaimable. Now such a box
/// stays VISIBLE and REAPABLE. The single entry-loading rule - [`list`] and [`find`] both go through
/// here - so the capped read, the parse, the liveness gate and the prune can't drift between them.
fn load_live(path: &Path) -> Option<Instance> {
    let Some(inst) = read_entry_capped(path).and_then(|b| parse(&b)) else {
        // Unparseable/torn: a live box's body parses (it was written atomically), so this is not one.
        unregister(path);
        return None;
    };
    if is_alive(inst.pid, inst.starttime) {
        return Some(inst); // running: supervisor alive
    }
    match cgroup_liveness(&inst.cgroup, inst.cgroup_id) {
        // The supervisor is gone but the box's processes (PID 1, forwarder) live on in OUR cgroup.
        Liveness::Orphaned => Some(Instance {
            orphaned: true,
            ..inst
        }),
        // A transient probe error (fd exhaustion, ENOMEM, ESTALE): do NOT prune a record we could not
        // evaluate. Keep it unmarked and re-evaluate next pass - fail-safe in the non-destructive
        // direction. Under pressure a running-looking record is far less harmful than a dropped one.
        Liveness::Unknown => Some(inst),
        // Gone / empty / a stranger's cgroup: the box has exited, prune the stale record, AND the
        // `<name>-<pid>` sidecars beside it.
        //
        // ⛔ THE SIDECARS GO WITH THE RECORD. A box whose supervisor was SIGKILLed never ran the
        // teardown that drops them, and this prune was the one that found it: MEASURED 2026-11-14,
        // 500 calls of an MCP server (each prewarmed box is killed after its one cell) left 105
        // `env/` files with no box alive, removed only by a `prune`/`gc` nobody runs on a server. The
        // key is the record's own name and pid, so nothing of another box is touched.
        Liveness::Exited => {
            unregister(path);
            clear_box_env(&inst.name, inst.pid);
            clear_health(&inst.name, inst.pid);
            clear_box_dirs(&inst.name);
            None
        }
    }
}

/// Reap an ORPHANED box (supervisor dead, cgroup still populated): SIGKILL every process in its recorded
/// cgroup at once via cgroup-v2 `cgroup.kill`, which reaches the PID 1 AND the `-p` forwarder that the
/// dead supervisor left holding the host port - a per-pid walk would miss whichever the registry never
/// learned. Drops the registry entry when the box is confirmed dead or killed. Returns whether the kill
/// was ISSUED. On a TRANSIENT error (fd exhaustion, `ENOMEM`) it does NOT drop the record - a live box
/// might still be there - and returns `false` so the next `gc`/`stop` retries.
pub fn reap_orphan(inst: &Instance) -> bool {
    match kill_recorded_cgroup(inst) {
        // Killed our cgroup, or confirmed it is gone / a stranger's: either way our box is over, so drop
        // the record and free the name.
        ReapOutcome::Killed => {
            unregister_entry(inst);
            true
        }
        ReapOutcome::Gone => {
            unregister_entry(inst);
            false
        }
        // Could not determine (fd exhaustion / ENOMEM / ESTALE): leave the record for the next sweep.
        ReapOutcome::Unknown => false,
    }
}

/// End what still runs of `inst` after systemd ended its unit, and say whether nothing does.
///
/// ⛔ A UNIT THAT STOPPED IS NOT A BOX THAT STOPPED. systemd ends what is in the unit's own cgroup, and
/// root's boxes have theirs outside it: past the grace it killed the supervisor alone. MEASURED on
/// Ubuntu 24.04, as root, a web server that does not hear `SIGTERM`: `stop` said it was stopped and it
/// went on, 8 times of 8, with the record of it gone.
pub fn end_left_behind(inst: &Instance) -> bool {
    // PINNED FIRST, and asked again once it is: a number reused in between is another program's.
    let pin = inst
        .live_pid1()
        .and_then(crate::pidfd::PidFd::open)
        .filter(|_| inst.live_pid1().is_some());
    let known = !matches!(kill_recorded_cgroup(inst), ReapOutcome::Unknown);
    let Some(pin) = pin else {
        return known && inst.live_pid1().is_none();
    };
    // ONE WITH NO CGROUP OF ITS OWN is ended by its first process, with which its PID namespace goes.
    // SAFETY: a pidfd this frame holds, and the number of the process it pins.
    unsafe { kern_isolation::signal::deliver(pin.raw(), inst.pid1_recorded, libc::SIGKILL) };
    pin.wait_exit(i32::try_from(CGROUP_EMPTY_WAIT.as_millis()).unwrap_or(i32::MAX))
}

/// End what still runs of the box `supervisor` keeps, once the process that ran it is gone, and say
/// whether nothing does.
///
/// The record is read from the disk: that process wrote it, and the supervisor has no copy of the
/// PID 1 and the cgroup in it. No record is nothing to end: the box never came to its PID 1, or a
/// `kern stop` has ended it already.
///
/// A `kern stop` AT WORK ends it, not this: a program that is closing its files has its whole grace,
/// whatever became of the process that ran it.
pub fn end_run_of(supervisor: i32) -> bool {
    let Some(inst) = live_by_pid(supervisor) else {
        return true;
    };
    if inst.live_pid1().is_none() {
        return true;
    }
    if stop_in_progress(&inst.name, supervisor) {
        let pin = inst.live_pid1().and_then(crate::pidfd::PidFd::open);
        return inst.live_pid1().is_none() || pin.is_some_and(|p| p.wait_exit(1000));
    }
    end_left_behind(&inst)
}

/// Remove `inst`'s registry entry (`<name>-<pid>`). Best-effort - a box already gone is not an error.
fn unregister_entry(inst: &Instance) {
    if let Ok(d) = dir() {
        unregister(&d.join(format!("{}-{}", inst.name, inst.pid)));
    }
}

/// The outcome of an identity-checked cgroup reap. Mirrors [`Probe`]'s three states at the kill layer.
enum ReapOutcome {
    /// `cgroup.kill` was written to OUR cgroup.
    Killed,
    /// The cgroup is definitively gone, or a stranger occupies the path (identity mismatch): nothing of
    /// ours to kill, and the record may be dropped.
    Gone,
    /// A transient error left the state undetermined: do NOT kill and do NOT drop the record.
    Unknown,
}

/// SIGKILL the recorded cgroup's whole subtree via `cgroup.kill`, but ONLY the exact cgroup kern
/// recorded, and never on a transient error. The `kern-box-<name>-<pid>` path embeds a PID that
/// recycles, so between recording the path and reaping it a different box could have come to own it -
/// killing by path alone would SIGKILL the WRONG workload (running under this box's stale caps). The kill
/// is identity-safe AND TOCTOU-free by operating on a PINNED directory fd: open the path once, `fstat`
/// that fd against the recorded `(dev, ino)`, then `openat(dirfd, "cgroup.kill")` RELATIVE to the same fd
/// (which refers to the inode, not the path, so a concurrent swap of the path after the open cannot
/// redirect the write). Every errno is classified: `ENOENT`/`ENOTDIR` (and a missing `cgroup.kill`) prove
/// the cgroup is gone; an identity mismatch means a stranger owns the path; anything else
/// (`EMFILE`/`ENFILE`/`ENOMEM`/…) is [`ReapOutcome::Unknown`] - do not kill, do not drop the record.
fn kill_recorded_cgroup(inst: &Instance) -> ReapOutcome {
    let Some(want) = inst.cgroup_id else {
        return ReapOutcome::Gone; // no recorded identity ⇒ nothing to reap by cgroup
    };
    if inst.cgroup.is_empty() {
        return ReapOutcome::Gone;
    }
    let Ok(cpath) = std::ffi::CString::new(inst.cgroup.as_bytes()) else {
        return ReapOutcome::Gone; // an embedded NUL can never be a real cgroup path
    };
    // Pin the directory OBJECT. `O_PATH` is enough to `fstat` it and to anchor an `openat`, and never
    // executes anything in the dir. `O_CLOEXEC` so a concurrent fork can't leak the fd.
    let dirfd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_DIRECTORY | libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if dirfd < 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) | Some(libc::ENOTDIR) => ReapOutcome::Gone, // path gone ⇒ box gone
            _ => ReapOutcome::Unknown, // EMFILE/ENFILE/ENOMEM/… ⇒ retry next pass
        };
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dirfd, &mut st) } != 0 {
        unsafe { libc::close(dirfd) };
        return ReapOutcome::Unknown; // couldn't confirm identity ⇒ don't kill
    }
    let outcome = if (st.st_dev, st.st_ino) == want {
        // Relative to the pinned dir - never re-resolves `inst.cgroup`.
        let kfd = unsafe { libc::openat(dirfd, c"cgroup.kill".as_ptr(), libc::O_WRONLY) };
        if kfd >= 0 {
            let wrote = unsafe { libc::write(kfd, b"1".as_ptr().cast(), 1) } == 1;
            unsafe { libc::close(kfd) };
            if wrote {
                // THE KILL IS OVER WHEN THE CGROUP IS EMPTY, not when `cgroup.kill` is written: the
                // write only sends the SIGKILLs. Returning there handed the caller a box still dying,
                // so the next `kern rm`/`kern ps` warned about a RUNNING box with no record, and a
                // restart could find the published port still held (MEASURED 11/12).
                wait_until_empty(dirfd, CGROUP_EMPTY_WAIT);
                ReapOutcome::Killed
            } else {
                ReapOutcome::Unknown // the write itself faulted (ENOMEM/EINTR) ⇒ retry
            }
        } else {
            match io::Error::last_os_error().raw_os_error() {
                // No `cgroup.kill` under our (identity-matched) dir ⇒ the cgroup is no longer a live
                // cgroup (kernel < 5.14, or the dir is mid-teardown) ⇒ treat as gone.
                Some(libc::ENOENT) => ReapOutcome::Gone,
                _ => ReapOutcome::Unknown,
            }
        }
    } else {
        ReapOutcome::Gone // a stranger occupies our path ⇒ our box is gone (must NOT kill it)
    };
    unsafe { libc::close(dirfd) };
    outcome
}

/// How long [`kill_recorded_cgroup`] waits for a killed cgroup to empty. SIGKILLed processes leave in
/// milliseconds; the bound is for one stuck in an uninterruptible wait, which no signal ends sooner.
const CGROUP_EMPTY_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Waits, at most `bound`, until the cgroup pinned by `dirfd` says `populated 0` in its
/// `cgroup.events`. Read relative to the pinned fd, so it is the same cgroup that was killed. Returns
/// whether it emptied; a cgroup whose events cannot be read is not waited for.
fn wait_until_empty(dirfd: libc::c_int, bound: std::time::Duration) -> bool {
    let began = std::time::Instant::now();
    let mut buf = [0u8; 256];
    loop {
        // SAFETY: `dirfd` is an open directory fd the caller holds for the whole call, and the path is
        // a NUL-terminated literal.
        let efd = unsafe {
            libc::openat(
                dirfd,
                c"cgroup.events".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if efd < 0 {
            // Gone with its last process (`ENOENT`), or unreadable: nothing left to wait for here.
            return io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
        }
        // SAFETY: `buf` is a live stack buffer of `buf.len()` bytes and `efd` an fd this frame owns.
        let n = unsafe { libc::read(efd, buf.as_mut_ptr().cast(), buf.len()) };
        // SAFETY: `efd` is open and closed once, here.
        unsafe { libc::close(efd) };
        let Ok(n) = usize::try_from(n) else {
            return false;
        };
        let empty = buf
            .get(..n)
            .and_then(|b| std::str::from_utf8(b).ok())
            .is_some_and(|t| t.lines().any(|l| l.trim() == "populated 0"));
        if empty {
            return true;
        }
        if began.elapsed() >= bound {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// The LIVE box named `name`, or `None`. The targeted-lookup primitive: unlike [`list`], it opens and
/// `/proc`-stats ONLY the entry whose FILENAME (`<name>-<pid>`) matches `name` - every OTHER running box
/// costs nothing but its dirent. This is what keeps by-name commands (start name-check, `exec`, `stop`,
/// `attach`, health polls…) O(1) in file I/O regardless of how many boxes run: routing them through
/// `list()` made each call O(running boxes) (open + parse + `kill` + read `/proc/<pid>/stat` for EVERY
/// box) - measured super-linear (3 ms idle → 19 ms at 100 live boxes), and O(N²) for a per-box health
/// checker polling forever. Prunes a dead same-name entry as a side effect (name reusable after a crash),
/// never a live one.
pub fn find(name: &str) -> Option<Instance> {
    let d = dir().ok()?;
    for e in fs::read_dir(&d).ok()?.flatten() {
        // Match on the `<name>-<pid>` FILENAME (one grammar decoder, shared with `well_formed_entry`)
        // WITHOUT opening the file, so a non-matching box - the common case at scale - costs only its
        // dirent, never an open/`/proc` stat.
        let fname = e.file_name();
        if entry_name(&fname) != Some(name) {
            continue;
        }
        // A filename match - confirm it's actually a LIVE box named `name` (body `name=` is authoritative,
        // matching `list()`). Dead/unparseable → pruned by `load_live` so the name is reusable; a live box
        // whose body-name differs from its filename (shouldn't happen) is left alone, keep looking.
        match load_live(&e.path()) {
            Some(inst) if inst.name == name => return Some(inst),
            _ => {}
        }
    }
    None
}

/// Is the EXACT `<name>-<pid>` entry a live box? The targeted (name,pid)-PAIR probe for watchers
/// that track one specific instance (the detached `--timeout` watchdog, `attach`'s exit poll): a
/// by-name [`find`] would test the pid against whichever same-name entry readdir yields first, so a
/// duplicate entry (possible only from a fail-open unclaimed start or a pre-claim kern) could shadow
/// the tracked box - the watchdog would never fire / attach would report a live box as exited.
/// Opens exactly one file; never prunes.
pub fn pair_alive(name: &str, pid: i32) -> bool {
    let Ok(d) = dir() else { return false };
    read_entry_capped(&d.join(format!("{name}-{pid}")))
        .and_then(|b| parse(&b))
        .is_some_and(|i| i.name == name && i.pid == pid && is_alive(i.pid, i.starttime))
}

/// Is a LIVE box already named `name`? Thin wrapper over [`find`] - the box-start hot-path name-check.
pub fn name_taken(name: &str) -> bool {
    find(name).is_some()
}

/// Resolve a box by a user-supplied reference: its NAME, or - as a fallback - its supervisor PID as
/// shown in `kern ps` (Docker-style ref-or-name for the live commands: `stop`/`exec`/`logs`/…).
/// NAME WINS: a box literally named "79" resolves before a box whose pid is 79, so an all-digit box
/// name is never shadowed by a coincidental pid. The pid branch runs ONLY when the ref is a plain
/// positive integer AND is not a live box name, and scans the (small) registry once. Caveat: a pid is
/// a LIVE handle only - reused by the OS, changed by `--restart` - so the NAME stays the stable identity.
pub fn find_ref(x: &str) -> Option<Instance> {
    if let Some(inst) = find(x) {
        return Some(inst); // a live box named `x` - name wins
    }
    if let Some(inst) = find_service(x) {
        return Some(inst); // the SERVICE name `kern ps` prints inside a pod
    }
    let pid: i32 = x.parse().ok().filter(|&p| p > 0)?; // else it can't be a pid
    let d = dir().ok()?;
    for e in fs::read_dir(&d).ok()?.flatten() {
        if entry_name(&e.file_name()).is_none() {
            continue; // planted junk / non-entry filename
        }
        match load_live(&e.path()) {
            Some(inst) if inst.pid == pid => return Some(inst),
            _ => {}
        }
    }
    None
}

/// Resolve the SHORT service name a pod box is displayed under. A compose box is named
/// `<project>-<service>-1` (kern's earlier `<pod>-<token>-<service>`), and `kern ps` renders it in the pod's tree as just `<service>` - so the
/// name a person reads was not a name any verb accepted: `kern exec api` answered "no running box
/// named 'api'" while the box was right there on screen. `docker compose exec api` works, and the
/// display had already promised the short form.
///
/// Matched on the compose naming SHAPE, `<stack>-<token>-<service>` with a hex token, not on a bare
/// trailing `-<service>`: a standalone box called `my-api` must not answer to `api`, which is exactly
/// the guess this is meant to avoid. The `pod` field cannot be the test, because a single-service
/// stack creates no pod (nothing to share a netns with) yet still carries the prefixed name.
///
/// Only when the match is UNAMBIGUOUS: two stacks each running an `api` resolve to neither, because
/// picking one is worse than saying so. The exact-name and pid branches in [`find_ref`] run first, so
/// a box literally named `api` still wins over this.
fn find_service(service: &str) -> Option<Instance> {
    if service.is_empty() {
        return None;
    }
    let suffix = format!("-{service}");
    let d = dir().ok()?;
    let mut hit: Option<Instance> = None;
    for e in fs::read_dir(&d).ok()?.flatten() {
        if entry_name(&e.file_name()).is_none() {
            continue;
        }
        match load_live(&e.path()) {
            Some(inst) if is_compose_service(&inst.name, &suffix) => {
                if hit.is_some() {
                    return None; // ambiguous across stacks: refuse rather than pick
                }
                hit = Some(inst);
            }
            _ => {}
        }
    }
    hit
}

/// Does `name` have a compose shape for this `-<service>` suffix? Docker's `<project>-<service>-1`,
/// when `<project>` is a running stack (its pod, or the relays of a `--no-pod` one): what separates a
/// stack's box from a hand-named `my-api-1`. Or the shape kern used before, `<stack>-<token>-<service>`
/// with `<token>` a hex hash, for a stack still running under it.
fn is_compose_service(name: &str, suffix: &str) -> bool {
    if let Some(stack) = name
        .strip_suffix("-1")
        .and_then(|n| n.strip_suffix(suffix))
        .filter(|s| !s.is_empty())
    {
        if crate::pod::holder_pid(stack).is_some()
            || crate::relayhold::stack_dir(stack)
                .ok()
                .is_some_and(|d| crate::relayhold::holder_pid(&d).is_some())
        {
            return true;
        }
    }
    let Some(prefix) = name.strip_suffix(suffix) else {
        return false;
    };
    let Some((stack, token)) = prefix.rsplit_once('-') else {
        return false;
    };
    !stack.is_empty() && token.len() >= 8 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The claims directory - one `<name>` file per IN-FLIGHT box start (see [`claim_name`]).
fn claims_dir() -> io::Result<PathBuf> {
    runtime_subdir("claims")
}

/// Take the claims-dir advisory lock (`flock`; the kernel releases it with the process, so it can't
/// leak). ALL claim mutation - take, stale takeover, prune - happens under it, so two starters that
/// both see the same stale claim can't both "take it over" (one would silently delete the other's
/// fresh claim). Held for a handful of syscalls; contention cost is microseconds against a ~3 ms
/// box start. Retries `EINTR`: a signal landing while blocked on a contended lock must not surface
/// as "no usable runtime dir" - the caller would fail-open UNCLAIMED, quietly disabling the very
/// race protection this lock exists for.
fn lock_claims(d: &Path) -> io::Result<fs::File> {
    use std::os::fd::AsRawFd;
    // `.lock` can never collide with a claim: names are `BoxName`-vetted (no leading '.').
    let f = fs::File::create(d.join(".lock"))?;
    while unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(f)
}

/// `(pid, starttime)` from a claim body (`"<pid> <starttime>"`), or `None` if malformed.
fn parse_claim(body: &str) -> Option<(i32, u64)> {
    let mut it = body.split_whitespace();
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// A held start-claim on a box name. Dropping it (in the process that took it) releases the name.
/// A claim leaked by a crash is stale the moment its pid dies - the next same-name start takes it
/// over, and [`prune`] sweeps the rest.
pub struct NameClaim {
    path: PathBuf,
    owner: u32,
}

impl Drop for NameClaim {
    fn drop(&mut self) {
        // Only the claiming PROCESS releases: a forked child (the detached supervisor) inherits
        // this struct and must not free the name from under its parent.
        if std::process::id() == self.owner {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Atomically claim `name` for an in-flight box start - the other half of the start name-check.
/// [`name_taken`] sees a box only once it's REGISTERED, so two concurrent same-name starts could
/// both pass it and both come up (check-then-register TOCTOU). The claim closes that window:
///
/// * `Ok(Some(_))` - this process owns the name; hold the claim until the box is registered (the
///   registry entry is authoritative from then on), then drop it.
/// * `Ok(None)` - the name is taken: a LIVE process holds the claim (already starting), or a live
///   box is already REGISTERED under it. The registry re-check happens HERE, under the lock, so
///   name reservation is atomic-by-construction for every caller - a second start path that only
///   calls `claim_name` cannot silently reintroduce the race.
/// * `Err(_)` - no usable runtime dir. The registry itself is equally unavailable then, so callers
///   proceed unclaimed (fail-open, exactly like `name_taken`).
///
/// A claim is a `<pid> <starttime>` file judged by the registry's own [`is_alive`] rule, and the
/// whole check-and-take runs under the dir-wide flock - a stale claim (starter crashed before
/// registering) is taken over exactly once, never raced.
/// Uncapped convenience wrapper over [`claim_name_capped`], used by the claim tests to keep their
/// `Option<NameClaim>` shape. Production always goes through `claim_name_capped` (with the fleet max),
/// so this is `#[cfg(test)]` rather than a second live entry point that could drift from it.
#[cfg(test)]
pub fn claim_name(name: &str) -> io::Result<Option<NameClaim>> {
    match claim_name_capped(name, None, "")? {
        StartOutcome::Claimed(c) => Ok(Some(c)),
        StartOutcome::NameBusy | StartOutcome::FleetFull { .. } => Ok(None),
    }
}

/// The verdict of an atomic start attempt: got the name, the name is busy, or the FLEET ceiling is
/// already reached. Separate from `claim_name`'s `Option` so the fleet refusal carries its own numbers
/// for a precise message (and can never be confused with a name collision).
pub enum StartOutcome {
    Claimed(NameClaim),
    NameBusy,
    FleetFull { live: usize, max: usize },
}

/// [`claim_name`] plus a race-free fleet ceiling. The count-then-start check in `fleet_gate_and_budget`
/// is a pure TOCTOU: N starters at `max-1` all read the same count and all proceed, overshooting `max`
/// by the burst size before any registers. This does the ceiling check UNDER THE SAME claim-dir lock as
/// the name claim, so the two are one atomic step: a starter counts the boxes in flight (registered +
/// claimed-not-yet-registered) and, if that is already `max`, refuses BEFORE writing its own claim - so
/// the next starter, serialized on the lock, sees this one's claim and is refused in turn. `max = None`
/// is exactly `claim_name` (no counting, no extra `readdir`). Cooperative, not a security boundary: a
/// caller can unset the env; `KERN_FLEET_*` remains the kernel-enforced hard bound.
///
/// The claim also names the `image` the box is about to run, for [`on_the_way`].
pub fn claim_name_capped(name: &str, max: Option<usize>, image: &str) -> io::Result<StartOutcome> {
    let d = claims_dir()?;
    let _lock = lock_claims(&d)?;
    // Ceiling FIRST, still under the lock: this box has not claimed yet, so it is not in the count.
    if let Some(max) = max {
        let live = boxes_in_flight(&d);
        if live >= max {
            return Ok(StartOutcome::FleetFull { live, max });
        }
    }
    let path = d.join(name);
    if let Ok(body) = fs::read_to_string(&path) {
        if live_claim(&body) {
            return Ok(StartOutcome::NameBusy); // live claimant → name busy
        }
        // Dead claimant or malformed body → stale; fall through and take it over (we hold the lock).
    }
    // A box that REGISTERED before we locked is invisible to the claim file (its starter already
    // released the claim after registering) - the registry entry is authoritative from that point.
    if name_taken(name) {
        return Ok(StartOutcome::NameBusy);
    }
    let pid = std::process::id();
    // `-`: it runs no image (`--rootfs`). An older kern's claim says nothing, and may run any.
    let image = if image.is_empty() { "-" } else { image };
    fs::write(&path, claim_body(pid, image))?;
    Ok(StartOutcome::Claimed(NameClaim { path, owner: pid }))
}

fn claim_body(pid: u32, images: &str) -> String {
    format!("{pid} {} {images}\n", proc_starttime(pid as i32))
}

/// How the claim of a build (`<this><pid>`) or a pull (`<this>pull-<pid>`) is named: no box can have
/// the name.
pub(crate) const BUILD_CLAIM: &str = ".claim-";

/// The lock of an image cache, beside it: held while a build claims, and by [`hold_builds`].
fn lock_cache(cache: &Path) -> Option<fs::File> {
    use std::os::fd::AsRawFd;
    let f = fs::File::create(cache.with_extension("lock")).ok()?;
    // SAFETY: `flock` on a descriptor this function owns.
    while unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
    }
    Some(f)
}

/// Say which images a build, or a pull (`kind` tells the two of one process apart), reads and writes, for as long as the returned claim lives: between two of
/// its steps no container holds them. IN THE CACHE and not with the boxes' claims, so a removal from
/// another runtime directory sees it. `None` when it cannot be written: the build goes on.
pub(crate) fn claim_images(cache: &Path, kind: &str, images: &[String]) -> Option<NameClaim> {
    let _lock = lock_cache(cache)?;
    let owner = std::process::id();
    let path = cache.join(format!("{BUILD_CLAIM}{kind}{owner}"));
    fs::write(&path, claim_body(owner, &images.join(" "))).ok()?;
    Some(NameClaim { path, owner })
}

/// Keep new builds and pulls out while this lives: a removal looks, and takes names away, with it held.
/// STARTS DO NOT WAIT FOR IT. MEASURED when they did, with 100 containers: 150 ms at every `gc`.
pub(crate) fn hold_builds(cache: &Path) -> Option<fs::File> {
    lock_cache(cache)
}

/// Keep new starts of this runtime directory out: only for as long as a last look and a rename take.
pub(crate) fn hold_starts() -> Option<fs::File> {
    lock_claims(&claims_dir().ok()?).ok()
}

/// `(name, images)` of every start and build that has claimed and not yet let go.
pub(crate) fn on_the_way(cache: &Path) -> Vec<(String, Vec<String>)> {
    let mut found = Vec::new();
    for (dir, builds) in [
        (claims_dir().ok(), false),
        (Some(cache.to_path_buf()), true),
    ] {
        for e in dir
            .and_then(|d| fs::read_dir(d).ok())
            .into_iter()
            .flatten()
            .flatten()
        {
            let Ok(name) = e.file_name().into_string() else {
                continue;
            };
            if name.starts_with(BUILD_CLAIM) != builds || name == ".lock" {
                continue;
            }
            let Ok(body) = fs::read_to_string(e.path()) else {
                continue;
            };
            if live_claim(&body) {
                let images = body.split_whitespace().skip(2).map(str::to_string);
                found.push((name, images.collect()));
            } else if builds {
                let _ = fs::remove_file(e.path()); // a build that was killed
            }
        }
    }
    found
}

/// Count the boxes in flight for the fleet ceiling, run UNDER the caller's claim-dir lock: LIVE
/// registrations ([`list`] already prunes dead ones) plus LIVE claims not yet registered, DEDUPED by
/// name (a box briefly holds both a claim and a registration). Self-healing by the same `is_alive`
/// rule used everywhere, so a crashed starter's slot frees itself and never permanently blocks the
/// fleet. `list` reads the INSTANCES dir and never takes the claims lock, so calling it here cannot
/// deadlock against the lock the caller holds.
fn boxes_in_flight(claims_d: &Path) -> usize {
    let mut names: std::collections::HashSet<String> = list().into_iter().map(|i| i.name).collect();
    if let Ok(rd) = fs::read_dir(claims_d) {
        for e in rd.flatten() {
            let fname = e.file_name();
            let n = fname.to_string_lossy();
            if n.starts_with('.') {
                continue; // the `.lock` file, never a claim
            }
            if fs::read_to_string(e.path()).is_ok_and(|b| live_claim(&b)) {
                names.insert(n.into_owned());
            }
        }
    }
    names.len()
}

/// Is this claim body a LIVE claimant's? The single staleness rule - [`claim_name`]'s takeover and
/// [`prune`]'s sweep both ask here, so they can never disagree on what counts as live (a divergence
/// would let prune delete a claim a racing starter still honors).
fn live_claim(body: &str) -> bool {
    parse_claim(body).is_some_and(|(p, t)| is_alive(p, t))
}

/// The set of named volumes any running box currently mounts (for `volume prune`'s in-use guard).
pub fn volumes_in_use() -> std::collections::HashSet<String> {
    list()
        .iter()
        .flat_map(|b| b.volume_names().map(str::to_string))
        .collect()
}

/// Is this our live box supervisor? It must exist (`kill(pid,0)==0`; `EPERM` = another user's
/// pid → gone) AND - when both start-times are known - its kernel start-time must match what we
/// recorded, so a reused pid (a different process that happens to have the same number) is seen as
/// gone. The start-time check is an ANTI-REUSE refinement layered on the existence proof, NOT a
/// second liveness test: if we recorded no start-time (`starttime == 0`) OR the live read comes back
/// empty (`proc_starttime` returns 0 - a transient `/proc` read failure: `open` hitting `EMFILE`
/// under heavy parallel fd pressure, a stat hiccup during namespace churn), we fall back to the
/// `kill(0)` proof rather than declaring a demonstrably-existing process dead. Pruning a live box's
/// entry on a momentary read failure is fail-DANGEROUS - it would drop a running box from `ps`/
/// `stop` and let `volume prune` delete a volume it still mounts. Pid-reuse is still caught whenever
/// the live read succeeds (the overwhelmingly common case).
/// Is `pid` STILL the process whose start-time we recorded? The registry's own reuse rule
/// ([`is_alive`]), exposed for a caller that holds a pid across time and has no registry entry to
/// re-read it from.
///
/// The health checker is the one that needs it: it is forked from the launcher, keeps the launcher's
/// pid for as long as it runs, and resolves its box through that number every round. `PR_SET_PDEATHSIG`
/// means it should never outlive that launcher - MEASURED, a detached box with a health check runs one
/// more process than one without, and after the supervisor is SIGKILLed both converge to the same
/// count, so the checker does die with it. But that is a timing argument about signal delivery, and
/// the number it holds admits the wrong answer regardless: if the launcher's pid were ever recycled by
/// another `kern` that registered a box, the lookup would resolve to a STRANGER'S box and the checker
/// would write health for it. Asking this first makes the guarantee structural instead of prompt.
pub fn pid_is_still(pid: i32, starttime: u64) -> bool {
    is_alive(pid, starttime)
}

/// RESOLUTION LIMIT, measured rather than assumed: `starttime` is in CLOCK TICKS (100 Hz on the hosts
/// this runs on), so two processes created inside one tick share it. A pid recycled within a tick of
/// its original's start is therefore indistinguishable to this rule. Found by accident while forcing a
/// real recycle through `ns_last_pid`: the first attempt produced a decoy with the SAME start-time as
/// the process it replaced, which made the test inconclusive rather than red. Narrow, but it is a
/// property of the mechanism and not of the test, so it belongs here.
pub(crate) fn is_alive(pid: i32, starttime: u64) -> bool {
    // A NON-POSITIVE PID IS NOT A LIVE PROCESS, and `kill` cannot say so: `kill(0, 0)` probes the
    // caller's own process group and `kill(-1, 0)` probes every process the user owns, so BOTH
    // succeed and read as "that recorded pid is alive". The starttime comparison below does not
    // rescue it either, because `/proc/0/stat` cannot be read, `proc_starttime` answers 0, and the
    // `live == 0` arm - there to avoid being strict when the start time is unreadable - then makes
    // the answer `true`. Measured: `is_alive(0, _)` returned true. This is the fail-OPEN face of the
    // same defect the v0.8.x security entry fixed in the signalling direction.
    if pid <= 0 {
        return false;
    }
    if !kern_isolation::signal::alive(pid) {
        return false;
    }
    let live = proc_starttime(pid);
    starttime == 0 || live == 0 || live == starttime
}

/// The fields of `/proc/<pid>/stat` *after* the `comm` field - i.e. the slice past the last `)`.
/// `comm` can contain spaces and parens, so this is the only safe split point; post-`)` tokens
/// start at field 3 (state), so field N is `nth(N - 3)`.
fn stat_after_comm(stat: &str) -> Option<&str> {
    stat.rfind(')').map(|rp| &stat[rp + 1..])
}

/// Field `n` of a `/proc/<pid>/stat` line, numbered as proc(5) numbers them: (3) `state`,
/// (4) `ppid`, (22) `starttime`, ... (52) `exit_code`.
///
/// Callers name the field they mean instead of an index computed by hand at each site, which is how
/// an off-by-one here reads a plausible neighbouring number rather than failing. Fields 1 and 2 are
/// deliberately unreachable: they are before the split point that makes a hostile `comm` safe.
/// Missing field, unparsable line, or a `/proc` we may not read (fields 44-52 need ptrace-read
/// credentials) all return `None`.
pub(crate) fn stat_field(stat: &str, n: usize) -> Option<&str> {
    stat_after_comm(stat)?
        .split_whitespace()
        .nth(n.checked_sub(3)?)
}

/// The sole child of `ppid` (a box supervisor forks exactly one child - PID 1 of the box), found
/// by scanning `/proc/*/stat` for a process whose parent is `ppid`. Fallback for `kern exec` when
/// the supervisor hadn't yet recorded PID 1. `None` if no such process exists.
/// The pid of the box init supervised by `supervisor`: the descendant that is **PID 1 inside its own
/// pid namespace**, which is what a box init is and what nothing else under a supervisor is.
///
/// REPLACES A FALLBACK THAT COULD NOT SUCCEED. The old rule was "the supervisor's sole child", and
/// MEASURED on this build the supervisor has two children even for a box with no health check, while
/// the init is a GRANDCHILD: the old `child_of` therefore returned a `kern` helper and every consumer
/// that fell back to it failed with "box is not running (its namespaces are gone)". A recovery path
/// that cannot recover is worse than none, because callers are written as though it works - and the
/// pid pin sends MORE cases down it, since a refused pin lands here by design.
///
/// THE TEST IS THE NAMESPACE, not the position in the tree. `/proc/<pid>/status` reports `NSpid` as
/// the pid in each namespace from the outermost inward, so a process that is `1` in its innermost
/// namespace is an init. Restricting that to descendants of `supervisor` is what makes it OUR init
/// rather than any box on the host.
///
/// WALKS DOWN, NOT ACROSS. A first version scanned every entry in `/proc` and read `status` for each:
/// MEASURED, one `exec` on this path opened `/proc/<pid>/status` **523 times** on a host with 522
/// processes, because the cost was the size of the process table rather than the size of the box.
/// Descending through `children` reads only the supervisor's own descendants, which is a handful.
/// The scan survives as a FALLBACK for a kernel built without `CONFIG_PROC_CHILDREN`, where the
/// `children` file does not exist and walking down is not possible.
///
/// Bounded on both paths: the descent visits at most [`MAX_DESCENDANTS`] processes, so a `/proc` that
/// changes underneath (a pid recycled into a cycle while we walk) cannot spin. Returns `None` rather
/// than a guess when nothing matches: a wrong pid here is a consumer entering the wrong namespaces,
/// which is the entire class this file spent the branch closing.
pub fn box_init_under(supervisor: i32) -> Option<i32> {
    if supervisor <= 0 {
        return None;
    }
    // Our own depth, read once: every candidate is judged against it rather than against a constant.
    let Some((my_depth, _)) = nspid_depth_and_last(std::process::id() as i32) else {
        return None; // no `NSpid` on this kernel: we cannot tell a box init from a nested one
    };
    let mut queue: Vec<i32> = vec![supervisor];
    let mut visited = 0usize;
    let mut saw_children_file = false;
    while let Some(pid) = queue.pop() {
        visited += 1;
        if visited > MAX_DESCENDANTS {
            return None;
        }
        let kids = children_of(pid);
        saw_children_file |= kids.is_some();
        for child in kids.unwrap_or_default() {
            if is_namespace_init_below(child, my_depth) {
                return Some(child);
            }
            queue.push(child);
        }
    }
    // No `children` file anywhere on the walk: this kernel does not expose it, so the descent could
    // not have found anything and the whole-table scan is the only way left.
    if saw_children_file {
        return None;
    }
    box_init_by_scan(supervisor)
}

/// Cap on the descendants a single [`box_init_under`] walk will visit. A box supervisor has a handful;
/// a number this far above it can only mean `/proc` changed underneath the walk.
const MAX_DESCENDANTS: usize = 4096;

/// The direct children of `pid`, or `None` when this kernel has no `children` file (pre-4.x, or
/// `CONFIG_PROC_CHILDREN=n`). Reads every thread's list, because a process may fork from a thread
/// other than its main one and the file is per-thread.
fn children_of(pid: i32) -> Option<Vec<i32>> {
    let tasks = fs::read_dir(format!("/proc/{pid}/task")).ok()?;
    let mut out = Vec::new();
    let mut any = false;
    for t in tasks.flatten() {
        let Some(tid) = t.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(list) = fs::read_to_string(format!("/proc/{pid}/task/{tid}/children")) else {
            continue;
        };
        any = true;
        out.extend(
            list.split_ascii_whitespace()
                .filter_map(|s| s.parse::<i32>().ok()),
        );
    }
    any.then_some(out)
}

/// [`box_init_under`] for a kernel with no `children` file: scan the whole process table and keep the
/// nested init whose parent chain reaches `supervisor`. O(processes on the host), which is why it is
/// the fallback and not the rule.
fn box_init_by_scan(supervisor: i32) -> Option<i32> {
    let (my_depth, _) = nspid_depth_and_last(std::process::id() as i32)?;
    let entries = fs::read_dir("/proc").ok()?;
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        if pid > 0 && is_namespace_init_below(pid, my_depth) && has_ancestor(pid, supervisor) {
            return Some(pid);
        }
    }
    None
}

/// Is `pid` the init of a pid namespace **exactly one level below ours**?
///
/// `NSpid` in `/proc/<pid>/status` lists the pid in each namespace, outermost first, so its FIELD
/// COUNT is the process's namespace depth and its last field is the pid in the innermost one. An init
/// is a process whose last field is `1`.
///
/// THE DEPTH IS THE HALF THAT MATTERS, and it was missing. "Last field is 1" accepts every nested
/// init under the supervisor, and a box whose own workload creates a pid namespace has TWO of them:
/// MEASURED with `--privileged` and a workload of `unshare -p --fork`, the supervisor's descendants
/// were `NSpid: <p> 1` (the box init) and `NSpid: <p> 2 1` (the workload's). Both qualified, so which
/// one the walk returned was an artefact of `children` ordering rather than a decision - and the
/// wrong one puts `exec` inside the workload's namespace and resolves the cgroup through the wrong
/// pid, which is the pair of `[P0]`s this file spent the branch closing.
///
/// RELATIVE TO THE CALLER, never an absolute `2`. Inside a container kern is itself already nested,
/// so the box's init sits at OUR depth plus one whatever that is - a fixed number would work on this
/// host and fail on a CI runner, which is the one environment this branch has never seen.
fn is_namespace_init_below(pid: i32, my_depth: usize) -> bool {
    let Some((depth, last)) = nspid_depth_and_last(pid) else {
        return false;
    };
    depth == my_depth + 1 && last == 1
}

/// `(namespace depth, pid in the innermost namespace)` from `NSpid`, or `None` when the kernel does
/// not report it (pre-4.1) or the process is gone. `None` costs the fallback a candidate and never
/// mis-identifies one.
fn nspid_depth_and_last(pid: i32) -> Option<(usize, i32)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let rest = status.lines().find_map(|l| l.strip_prefix("NSpid:"))?;
    let mut count = 0usize;
    let mut last = None;
    for f in rest.split_ascii_whitespace() {
        count += 1;
        last = f.parse::<i32>().ok();
    }
    Some((count, last?))
}

/// Does `pid`'s parent chain reach `ancestor`? Bounded to 64 hops: `/proc` is read live, so a chain
/// that changes mid-walk must terminate rather than loop.
fn has_ancestor(pid: i32, ancestor: i32) -> bool {
    let mut cur = pid;
    for _ in 0..64 {
        let Ok(stat) = fs::read_to_string(format!("/proc/{cur}/stat")) else {
            return false;
        };
        // Post-')' fields: state ppid ... → ppid is the 2nd token (field 4).
        let Some(ppid) = stat_field(&stat, 4).and_then(|s| s.parse::<i32>().ok()) else {
            return false;
        };
        if ppid == ancestor {
            return true;
        }
        if ppid <= 1 {
            return false;
        }
        cur = ppid;
    }
    false
}

/// A pid's start-time from `/proc/<pid>/stat` field 22 (clock ticks since boot), or 0.
pub fn proc_starttime(pid: i32) -> u64 {
    let Ok(s) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return 0;
    };
    stat_field(&s, 22).and_then(|t| t.parse().ok()).unwrap_or(0)
}

/// [`Instance::bridges`] from the box's attachments, in the `--pod-bridge` spelling, so the field
/// reads like the flag that gave it.
pub(crate) fn encode_bridges(attached: &[kern_isolation::BridgeAttach]) -> String {
    attached
        .iter()
        .map(|a| format!("{}/{}@{}", a.ip, a.prefix, a.bridge))
        .collect::<Vec<_>>()
        .join(",")
}

/// The addresses an [`Instance::bridges`] field records. An item that does not read as an address
/// is skipped: the field only steers the next plan, and a pin that cannot be read costs the
/// stability it would have given, never a box.
pub(crate) fn recorded_bridge_addrs(field: &str) -> Vec<std::net::Ipv4Addr> {
    field
        .split(',')
        .filter_map(|item| item.split('/').next()?.trim().parse().ok())
        .collect()
}

/// Collapse newlines so one entry stays on its own lines.
/// Join `--label k=v` pairs into the registry's ONE label field, escaping the separator.
///
/// THE UNESCAPED JOIN WAS A DEFECT, and a two-sided one. `--label 'a=b,c=d'` is ONE label whose
/// value contains a comma, and joining the list with a bare `,` made it indistinguishable from two
/// labels. MEASURED against the reference implementations, which agree with each other and not with
/// what kern did:
///
/// ```text
///   docker 29.1.3 inspect --format '{{json .Config.Labels}}'   {"a":"b,c=d"}
///   podman         inspect --format '{{json .Config.Labels}}'   {"a":"b,c=d"}
///   kern 0.9.35    ps --json .labels                            {"a":"b","c":"d"}
/// ```
///
/// ⭐ AND THE FILTER WAS WRONG IN BOTH DIRECTIONS, which is worse than the read-back: on 0.9.35,
/// `--filter label=c=d` MATCHED a box that had never carried that label, and
/// `--filter label=a=b,c=d` (the label it actually had) matched nothing. A filter that reports a
/// false positive is one an operator acts on.
///
/// `\` first, then `,`, so decoding is unambiguous. Newlines go too: the registry record is
/// line-delimited and `one_line` flattens them to spaces, which would silently rewrite a label's
/// value rather than preserve it.
pub fn encode_labels(labels: &[String]) -> String {
    labels
        .iter()
        .map(|l| {
            l.replace('\\', "\\\\")
                .replace(',', "\\,")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Split the registry's label field back into the labels that were passed in.
///
/// THE SOLE DECODER of what [`encode_labels`] writes, so the filter and every renderer read one
/// grammar. A trailing lone backslash (only reachable from a corrupted record) is dropped rather
/// than used to escape the terminator, which would swallow the next label.
pub fn decode_labels(field: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = field.chars();
    let mut any = false;
    while let Some(c) = chars.next() {
        any = true;
        match c {
            '\\' => match chars.next() {
                Some('n') => cur.push('\n'),
                Some('r') => cur.push('\r'),
                Some(other) => cur.push(other),
                None => {}
            },
            ',' => {
                out.push(std::mem::take(&mut cur));
            }
            other => cur.push(other),
        }
    }
    if any {
        out.push(cur);
    }
    // An empty field is no labels, not one empty label.
    out.retain(|l| !l.is_empty());
    out
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}

/// Garbage-collect leftovers from boxes that are no longer running. [`list`] already prunes dead
/// *instance* files on read, but a detached box's `logs/<name>-<pid>.log` and `health/<name>-<pid>`
/// sidecars outlive it - those accumulate. This removes any log/health file whose `<name>-<pid>`
/// key doesn't match a currently-live box, and returns `(files_removed, bytes_freed)` so the caller
/// can report it honestly. Live boxes are never touched.
/// What the logs directory holds: `(files, bytes, bytes of boxes that ended)`. The last is what
/// [`prune`] would free, by the same rule ([`log_key`] against the live boxes), so `kern top` can say
/// how much one command gives back before the store fills.
pub fn logs_store() -> (usize, u64, u64) {
    let live: std::collections::HashSet<String> = list()
        .iter()
        .map(|i| format!("{}-{}", i.name, i.pid))
        .collect();
    let Ok(dir) = logs_dir() else {
        return (0, 0, 0);
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return (0, 0, 0);
    };
    let (mut files, mut bytes, mut ended) = (0usize, 0u64, 0u64);
    for e in rd.flatten() {
        let Ok(meta) = e.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        files += 1;
        bytes = bytes.saturating_add(meta.len());
        let name = e.file_name();
        if let Some(key) = name.to_str().and_then(log_key) {
            if !live.contains(key) {
                ended = ended.saturating_add(meta.len());
            }
        }
    }
    (files, bytes, ended)
}

pub fn prune() -> (usize, u64) {
    crate::pod::sweep_own_outbound_now();
    // `list()` also prunes dead/unparseable instance files as a side effect.
    let live: std::collections::HashSet<String> = list()
        .iter()
        .map(|i| format!("{}-{}", i.name, i.pid))
        .collect();
    let mut removed = 0usize;
    let mut freed = 0u64;
    let instances = dir().ok(); // for the concurrent-start re-check in the sweep
    let inst = instances.as_deref();
    // `logs` keys differently (a generation and an index suffix), so it sweeps on its own, in every
    // place a log can be (the runtime directory of the previous version too).
    for d in log_dirs() {
        sweep_orphans(Ok(d), log_key, &live, inst, &mut removed, &mut freed);
    }
    // EVERY PLAIN `<name>-<pid>` SIDECAR, IN ONE LIST, because that is what `sidecar_key` means and
    // a list is the only shape that makes the next one hard to forget.
    //
    // `env` was missing from this sweep for a release while `health` was in it, and the helper being
    // called `health_key` is a fair part of why: the rule read as health-specific machinery. It is
    // also the one that grows fastest, since `set_box_env` writes a file for EVERY box where a
    // health file only exists for a box with a healthcheck. MEASURED on 2026-09-20 after a day of
    // benchmarking: 4433 files and 13 MB in `env/` with ZERO boxes alive, which no code path would
    // ever have removed. It is tmpfs, so that was resident memory that never came back.
    //
    // `clear_box_env` drops it on the normal exit path, which is the fix at the source; this is the
    // net beneath it, for the box whose supervisor was SIGKILLed and never ran its teardown.
    for target in [health_dir(), env_dir(), deadline_dir(), attempt_dir()] {
        sweep_orphans(target, sidecar_key, &live, inst, &mut removed, &mut freed);
    }
    // `kern wait` exit sidecars of boxes whose supervisor is gone (dead-pid). Reaped here too, not
    // only in `gc`, so `prune` - the routine cleanup - bounds this dir (it would otherwise leak one
    // tiny file per never-waited detached box). A wait consumes its own sidecar within ~100 ms of the
    // box exiting, so a concurrent prune only ever costs an already-late wait its code, never a box.
    removed += sweep_waitexit_dead();
    // Claims whose starter is gone (a crash between claim and register leaves one behind). Swept
    // under the same dir-wide flock as `claim_name`, so a prune can never delete a claim that a
    // concurrent starter is (re)taking right now.
    if let Ok(d) = claims_dir() {
        if let Ok(_lock) = lock_claims(&d) {
            if let Ok(rd) = fs::read_dir(&d) {
                for e in rd.flatten() {
                    let fname = e.file_name();
                    let Some(f) = fname.to_str() else { continue };
                    if f.starts_with('.') {
                        continue; // `.lock` - never a claim (BoxName forbids a leading '.')
                    }
                    let live = fs::read_to_string(e.path()).is_ok_and(|b| live_claim(&b));
                    if !live {
                        let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
                        if fs::remove_file(e.path()).is_ok() {
                            removed += 1;
                            freed += sz;
                        }
                    }
                }
            }
        }
    }
    (removed, freed)
}

/// `[kern] log_keep_ended`: remove the logs of boxes that ENDED and whose newest file was last
/// written longer ago than that. Returns `(files_removed, bytes_freed)`; `(0, 0)` with the key unset,
/// which is the cost of every box start that does not ask for this: one cached config lookup.
///
/// CALLED WHEN A DETACHED BOX STARTS, because that is the only moment a new log is made: a store
/// nobody adds to is not growing, so no daemon and no timer are needed to bound it.
///
/// THE SAME LIVENESS RULE AS [`prune`] (the `<name>-<pid>` key against the live boxes, re-checked
/// against the instances dir right before a removal), so a log this removes is one `kern prune`
/// would have removed too, only later. A box is judged by its NEWEST file, so a rotated generation
/// is never removed while the active log beside it is still young.
pub fn expire_ended_logs() -> (usize, u64) {
    // A WEEK BY DEFAULT, now that the logs are on a disk a reboot does not clear: an afternoon of
    // detached test boxes left 218 ended logs (MEASURED). `[kern] log_keep_ended` sets another.
    let keep_s = crate::config::load_cached(None)
        .ok()
        .and_then(|c| c.kern.log_keep_ended_s)
        .unwrap_or(LOG_KEEP_ENDED_DEFAULT_S);
    let Ok(d) = logs_dir() else {
        return (0, 0);
    };
    let live: std::collections::HashSet<String> = list()
        .iter()
        .map(|i| format!("{}-{}", i.name, i.pid))
        .collect();
    // A KEPT BOX'S LOGS STAY until it is removed, as a stopped Docker container's do.
    let kept: std::collections::HashSet<String> = fs::read_dir(crate::keepbox::boxes_dir())
        .map(|r| {
            r.flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let live: std::collections::HashSet<String> =
        live.into_iter().chain(kept_log_keys(&d, &kept)).collect();
    let instances = dir().ok();
    expire_ended_logs_in(
        &d,
        &live,
        instances.as_deref(),
        keep_s,
        std::time::SystemTime::now(),
    )
}

/// How long an ended box's log is kept when `[kern] log_keep_ended` is not set: seven days.
pub(crate) const LOG_KEEP_ENDED_DEFAULT_S: u64 = 7 * 86_400;

/// The log keys in `d` that belong to a kept box (`<kept name>-<digits>`), never expired by age.
fn kept_log_keys(d: &Path, kept: &std::collections::HashSet<String>) -> Vec<String> {
    if kept.is_empty() {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(d) else {
        return Vec::new();
    };
    rd.flatten()
        .filter_map(|e| {
            let f = e.file_name();
            let key = log_key(f.to_str()?)?.to_string();
            let (name, pid) = key.rsplit_once('-')?;
            (pid.bytes().all(|b| b.is_ascii_digit()) && kept.contains(name)).then_some(key)
        })
        .collect()
}

/// [`expire_ended_logs`] on a given directory, live set and clock, for the tests.
fn expire_ended_logs_in(
    d: &Path,
    live: &std::collections::HashSet<String>,
    instances: Option<&Path>,
    keep_s: u64,
    now: std::time::SystemTime,
) -> (usize, u64) {
    use std::collections::HashMap;
    let Ok(rd) = fs::read_dir(d) else {
        return (0, 0);
    };
    // Per box key: the newest modification time among its files, and the files themselves.
    let mut by_key: HashMap<String, (std::time::SystemTime, Vec<(PathBuf, u64)>)> = HashMap::new();
    for e in rd.flatten() {
        let fname = e.file_name();
        let Some(fname) = fname.to_str() else {
            continue;
        };
        let Some(key) = log_key(fname) else {
            continue;
        };
        if live.contains(key) {
            continue;
        }
        // `symlink_metadata`: a planted symlink is judged as itself and never followed.
        let Ok(meta) = e.path().symlink_metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        let slot = by_key
            .entry(key.to_string())
            .or_insert((std::time::UNIX_EPOCH, Vec::new()));
        if mtime > slot.0 {
            slot.0 = mtime;
        }
        slot.1.push((e.path(), meta.len()));
    }
    let keep = std::time::Duration::from_secs(keep_s);
    let (mut removed, mut freed) = (0usize, 0u64);
    for (key, (newest, files)) in by_key {
        // A clock that went backwards reads as "not old yet": nothing is removed on a guess.
        let old_enough = now.duration_since(newest).is_ok_and(|age| age >= keep);
        if !old_enough {
            continue;
        }
        // The race `sweep_orphans` closes, closed the same way: a box that registered after the
        // live-set snapshot keeps its log.
        if instances.is_some_and(|i| i.join(&key).exists()) {
            continue;
        }
        for (path, size) in files {
            if fs::remove_file(&path).is_ok() {
                removed += 1;
                freed = freed.saturating_add(size);
            }
        }
    }
    (removed, freed)
}

/// The box key a file in the logs dir belongs to: `<key>.log` and every `<key>.log.<suffix>` (see
/// [`split_log_file`]).
///
/// A KEY, NOT A SUFFIX, because the log stopped being a single file and the sweep that only knew
/// `<key>.log` silently kept everything else forever: a box that ran for an hour left its index
/// behind at 16 bytes per 100 ms, and a rotated generation left a whole capped log. `None` means
/// "not this directory's business" and the file is left alone rather than force-removed.
fn log_key(fname: &str) -> Option<&str> {
    split_log_file(fname).map(|(key, _)| key)
}

/// A file of the logs dir as `(key, suffix)`: `<key>.log` followed by nothing (the log) or by a
/// `.`-suffix (`.idx`, `.streams`, a rotated `.N`, `.N.idx`). THE ONE RULE for which files are a
/// run's: the expiry ([`log_key`]), the removal and the rename ([`run_log_files`]) all read it. They
/// kept a list each, and when `--log-streams` added `.streams`, two of the three did not learn it.
///
/// The LAST `.log` that ends the name or is followed by a `.` ends the key, because a box name may
/// hold `.log` and no suffix does; `web-1.logged` is no log at all.
pub(crate) fn split_log_file(fname: &str) -> Option<(&str, &str)> {
    let (at, _) = fname.rmatch_indices(".log").find(|(i, _)| {
        let rest = &fname[i + 4..];
        rest.is_empty() || rest.starts_with('.')
    })?;
    let key = &fname[..at];
    (!key.is_empty()).then(|| (key, &fname[at + 4..]))
}

/// Every file of one run's log in `dir` (`key` is `<name>-<pid>`, the exact run), with what
/// follows `<key>.log` in its name.
pub(crate) fn run_log_files(dir: &Path, key: &str) -> Vec<(PathBuf, String)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let (k, suffix) = split_log_file(name.to_str()?)?;
            (k == key).then(|| (e.path(), suffix.to_string()))
        })
        .collect()
}

/// The box key a PLAIN `<name>-<pid>` sidecar belongs to: the whole file name.
///
/// Shared by the `health` and `env` dirs, which name their files identically. It was called
/// `health_key` while only one caller existed, and the name is why the `env` dir spent a release
/// outside [`prune`]: the sweep read as health-specific machinery rather than as the rule for every
/// sidecar keyed this way.
///
/// A stray `.log` here is not such a key and is skipped rather than force-removed - the dirs are
/// separate, and a file in the wrong one is a symptom to leave visible, not to delete.
fn sidecar_key(fname: &str) -> Option<&str> {
    (!fname.ends_with(".log")).then_some(fname)
}

/// Remove files in `target` whose box key (per `key_of`) is not live. `instances` is the instances
/// dir, used to spare a sidecar whose box registered after the live-set snapshot. Best-effort.
fn sweep_orphans(
    target: io::Result<PathBuf>,
    key_of: fn(&str) -> Option<&str>,
    live: &std::collections::HashSet<String>,
    instances: Option<&Path>,
    removed: &mut usize,
    freed: &mut u64,
) {
    let Ok(d) = target else { return };
    let Ok(rd) = fs::read_dir(&d) else { return };
    for e in rd.flatten() {
        let fname = e.file_name();
        let Some(fname) = fname.to_str() else {
            continue;
        };
        let Some(key) = key_of(fname) else {
            continue;
        };
        if live.contains(key) {
            continue;
        }
        // Re-check right before deleting: if the box's instance file exists NOW, a box registered
        // after our `list()` snapshot (a start racing this prune) - leave its sidecar alone. This is
        // exact and, unlike a time window, never delays reclaiming a genuinely-stopped box's log
        // (`kern stop` removes the instance file first, so its log is swept immediately).
        if instances.is_some_and(|i| i.join(key).exists()) {
            continue;
        }
        let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
        if fs::remove_file(e.path()).is_ok() {
            *removed += 1;
            *freed += sz;
        }
    }
}

fn parse(body: &str) -> Option<Instance> {
    let (mut name, mut pid) = (None, None);
    let (mut rootfs, mut command, mut ports) = (String::new(), String::new(), String::new());
    let (mut pid1, mut started, mut starttime) = (0i32, 0u64, 0u64);
    let mut pid1_starttime = 0u64;
    let (mut volumes, mut pod) = (String::new(), String::new());
    let (mut egress, mut landlock_rw) = (String::new(), String::new());
    let mut bridges = String::new();
    let mut log_driver = String::new();
    let mut auto_remove = false;
    let mut mounts = String::new();
    let (mut memory_max, mut pids_max) = (None, None);
    let mut labels = String::new();
    let (mut stop_signal, mut stop_grace) = (0i32, 0u64);
    let mut def_hash = String::new();
    let mut workdir = String::new();
    let mut run_as: Option<(u32, u32)> = None;
    let mut extra_gids: Vec<u32> = Vec::new();
    let mut cap_drop_all = false;
    let (mut cap_drops, mut cap_adds) = (String::new(), String::new());
    let mut apparmor = String::new();
    let mut cgroup = String::new();
    let mut cgroup_id: Option<(u64, u64)> = None;
    // Posture-record state, DERIVED from what the file actually contains (never a stored field):
    //   seccomp_mode  - the box's filter; absent line → Denylist (the allowlist did not exist for a
    //                   box that recorded no mode, so this is provable, not a guess).
    //   cap_recorded  - true once the `capdropall` line is seen; false for a pre-cap-fields box, whose
    //                   capability posture is UNKNOWABLE, so `exec` must refuse rather than guess.
    //   posture_corrupt - a posture field is PRESENT but malformed; `exec` refuses rather than apply a
    //                   partial posture that could be less restrictive than the box actually is.
    let mut seccomp_mode = kern_isolation::SeccompFilter::Denylist;
    let mut cap_recorded = false;
    let mut aa_recorded = false;
    let mut seccomp_recorded = false;
    let mut no_new_privs = true;
    let mut keep_groups = false;
    let mut image = String::new();
    let mut image_id = String::new();
    let mut gpus = String::new();
    let mut timeout_s = 0u64;
    let mut posture_corrupt = false;
    // Completeness: `encode` writes `capdropall`, `capdrops`, `capadds` together (one feature, one era),
    // so a record that has `capdropall` but is MISSING either list is TRUNCATED, and exec must refuse it
    // rather than reconstruct a posture from the half that survived (drops silently lost). `seccompmode`
    // is deliberately NOT required here: it was added later, so a box from before it legitimately omits
    // the line and runs the provable denylist default.
    let mut seen_capdrops = false;
    let mut seen_capadds = false;
    for line in body.lines() {
        // Skip a malformed line (e.g. a half-written record from a crash mid-write) rather than `?`-ing
        // out, which would evaporate the WHOLE entry and silently drop a live box from the registry.
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "name" => name = Some(v.to_string()),
            "pid" => pid = v.parse().ok(),
            "pid1" => pid1 = v.parse().unwrap_or(0),
            "rootfs" => rootfs = v.to_string(),
            "command" => command = v.to_string(),
            "started" => started = v.parse().unwrap_or(0),
            "starttime" => starttime = v.parse().unwrap_or(0),
            // PRESENT-BUT-UNPARSEABLE IS CORRUPTION, absent is compatibility, and `unwrap_or(0)`
            // could not tell them apart. MEASURED with it: `pid1starttime=` empty, `abc` and `-1`
            // all collapsed onto `0`, which `is_alive` reads as "unknown, accept", so a mangled
            // record SILENTLY DISABLED the pid guard on every consumer. Same shape as the posture
            // fields above and treated the same way: a value we cannot read invalidates the record
            // rather than degrading it to the permissive default.
            //
            // Writes are atomic (staged in a temp, renamed over), so a half-written value is not a
            // thing that happens by accident: present-and-broken means the file was edited.
            "pid1starttime" => match v.parse() {
                Ok(t) => pid1_starttime = t,
                Err(_) => posture_corrupt = true,
            },
            "ports" => ports = v.to_string(),
            "volumes" => volumes = v.to_string(),
            "pod" => pod = v.to_string(),
            "egress" => egress = v.to_string(),
            "bridges" => bridges = v.to_string(),
            "logdriver" => log_driver = v.to_string(),
            "rm" => auto_remove = v == "1",
            "mounts" => mounts = v.to_string(),
            "landlock" => landlock_rw = v.to_string(),
            // empty string (uncapped) parses to None; a bad value is ignored, not fatal
            "memory_max" => memory_max = v.parse().ok(),
            "pids_max" => pids_max = v.parse().ok(),
            "labels" => labels = v.to_string(),
            "stopsig" => stop_signal = v.parse().unwrap_or(0),
            "stopgrace" => stop_grace = v.parse().unwrap_or(0),
            "defhash" => def_hash = v.to_string(),
            "workdir" => workdir = v.to_string(),
            // Absent, empty or malformed all read as "runs as the namespace root", which is what a
            // box written by an older kern did.
            "runas" => {
                run_as = v
                    .split_once(':')
                    .and_then(|(u, g)| Some((u.trim().parse().ok()?, g.trim().parse().ok()?)))
            }
            "sgids" => {
                extra_gids = v
                    .split(',')
                    .filter_map(|g| g.trim().parse::<u32>().ok())
                    .collect()
            }
            // The presence of `capdropall` marks a box that DID record its capability posture. A
            // value other than `0`/`1` is corruption, not a default - flag it so `exec` refuses rather
            // than silently reading it as `false` (the LESS restrictive direction).
            "capdropall" => {
                cap_recorded = true;
                match v {
                    "0" => cap_drop_all = false,
                    "1" => cap_drop_all = true,
                    _ => posture_corrupt = true,
                }
            }
            // Store the raw list, but flag corruption: dropping a non-numeric token would make the box
            // LESS dropped (more privileged) on the `drops` side, so a bad token invalidates the record.
            "capdrops" => {
                seen_capdrops = true;
                cap_drops = v.to_string();
                if !cap_csv_valid(v) {
                    posture_corrupt = true;
                }
            }
            "capadds" => {
                seen_capadds = true;
                cap_adds = v.to_string();
                if !cap_csv_valid(v) {
                    posture_corrupt = true;
                }
            }
            // A PRESENT-but-unrecognised mode is corruption (refuse). An ABSENT line is a box from
            // before this field: it stays the default Denylist, which is what that box actually ran.
            "nnp" => no_new_privs = v != "0",
            "keepgroups" => keep_groups = v == "1",
            "image" => image = v.to_string(),
            "imageid" => image_id = v.to_string(),
            "gpus" => gpus = v.to_string(),
            "timeout" => timeout_s = v.parse().unwrap_or(0),
            "seccompmode" => {
                seccomp_recorded = true;
                match kern_isolation::SeccompFilter::parse(v) {
                    Some(m) => seccomp_mode = m,
                    None => posture_corrupt = true,
                }
            }
            // The AppArmor profile the box entered, or empty for none. Recorded so `kern exec` re-enters
            // the SAME profile. NOT part of the corrupt/refuse gate: an empty/absent value is a valid
            // "no profile" (the box ran unconfined), not a truncated posture.
            "apparmor" => {
                apparmor = v.to_string();
                aa_recorded = true;
            }
            // The box's dedicated cgroup path, recorded once PID 1 was known. Absent in an older entry
            // and empty for a box with no dedicated cgroup - both leave `cgroup` empty, which
            // `cgroup_populated` reads as "no orphan signal" (fall back to supervisor liveness).
            "cgroup" => cgroup = v.to_string(),
            // `<dev>:<ino>` identity of that cgroup dir. A malformed or absent value leaves `cgroup_id`
            // None; `cgroup_populated`/`reap_orphan` then refuse to trust the path (fail closed: an
            // orphan we cannot IDENTIFY is treated as gone rather than reaped by path alone).
            "cgroupid" => {
                cgroup_id = v
                    .split_once(':')
                    .and_then(|(d, i)| Some((d.trim().parse().ok()?, i.trim().parse().ok()?)))
            }
            _ => {}
        }
    }
    // A record with `capdropall` but missing `capdrops`/`capadds` is truncated (they are written as one
    // block): treat it as corrupt so `exec` refuses rather than reconstruct a posture from what survived.
    if cap_recorded && !(seen_capdrops && seen_capadds) {
        posture_corrupt = true;
    }
    Some(Instance {
        name: name?,
        pid: pid?,
        pid1_recorded: pid1,
        rootfs,
        command,
        started,
        starttime,
        pid1_starttime,
        ports,
        volumes,
        pod,
        workdir,
        run_as,
        extra_gids,
        egress,
        bridges,
        log_driver,
        landlock_rw,
        labels,
        stop_signal,
        stop_grace,
        def_hash,
        memory_max,
        pids_max,
        cap_drop_all,
        cap_drops,
        cap_adds,
        seccomp_mode,
        no_new_privs,
        keep_groups,
        image,
        image_id,
        gpus,
        timeout_s,
        apparmor,
        cap_recorded,
        aa_recorded,
        seccomp_recorded,
        posture_corrupt,
        cgroup,
        cgroup_id,
        auto_remove,
        mounts,
        // Never serialised: this is a LIVENESS verdict, derived by `load_live` after comparing the
        // supervisor pid against the recorded cgroup. A freshly parsed record carries no verdict yet.
        orphaned: false,
    })
}

/// A capability CSV field is well-formed iff every non-empty comma token parses as a `u32`. The empty
/// string (no caps) is valid. A malformed token must invalidate the whole record, not be silently
/// dropped: on the `--cap-drop` side a dropped token leaves the box LESS dropped (more privileged).
fn cap_csv_valid(s: &str) -> bool {
    s.split(',')
        .filter(|t| !t.is_empty())
        .all(|t| t.parse::<u32>().is_ok())
}

/// The box's capability spec as the three registry fields `(cap_drop_all, cap_drops_csv,
/// cap_adds_csv)` that [`encode`] serialises, so `kern exec` can rebuild the exact `CapSpec` the box's
/// PID 1 got and reapply it instead of the always-dropped baseline. Cap numbers are small ints
/// (`< CAP_LAST_CAP`), joined by commas; the empty string means none.
pub(crate) fn cap_fields(caps: &kern_isolation::CapSpec) -> (bool, String, String) {
    let csv = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    (caps.drop_all, csv(&caps.drops), csv(&caps.adds))
}

/// [`cap_fields`] for a box as it RUNS: a `--privileged` box keeps every capability but the ones it
/// dropped (see `cap_drop_mask`), and a `kern exec` into it reapplies its record, so the record names
/// them as added, as `docker exec` into a privileged container runs with the container's set. The
/// kernel's last capability is read once; an unreadable one takes the 6.x kernels' 40 (CAP_CHECKPOINT_
/// RESTORE), a bit past it being refused at the drop.
pub(crate) fn cap_fields_running(
    caps: &kern_isolation::CapSpec,
    privileged: bool,
) -> (bool, String, String) {
    if !privileged || caps.drop_all {
        return cap_fields(caps);
    }
    let last = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(40)
        .min(63);
    let mut all = caps.clone();
    all.adds = (0..=last).filter(|c| !caps.drops.contains(c)).collect();
    cap_fields(&all)
}

/// Rebuild the box's `CapSpec` from the three registry fields (the inverse of [`cap_fields`]), so
/// `kern exec` reapplies the box's OWN drop set - not the always-dropped baseline. An unparseable
/// cap number is dropped rather than errored: a corrupt field must never make an `exec` MORE
/// privileged, and the baseline is still applied under it. An older entry carries no such fields, so
/// `drop_all=false` with empty lists yields `CapSpec::default()` - exactly the pre-record behaviour.
fn cap_spec_from_fields(drop_all: bool, drops: &str, adds: &str) -> kern_isolation::CapSpec {
    let parse = |s: &str| {
        s.split(',')
            .filter(|t| !t.is_empty())
            .filter_map(|t| t.parse::<u32>().ok())
            .collect::<Vec<u32>>()
    };
    kern_isolation::CapSpec {
        drop_all,
        drops: parse(drops),
        adds: parse(adds),
    }
}

impl Instance {
    /// The capability spec and seccomp filter `kern exec` must REPRODUCE for this box, or a refusal.
    /// The gate lives WITH the reconstruction so a caller cannot rebuild a usable posture from a record
    /// that has none: a box predating the posture fields is unknowable (drop-ALL and default both parse
    /// to empty), and a malformed field can't be trusted - guessing either could enter the box MORE
    /// privileged than its PID 1, so both refuse, loudly, and restarting the box re-records. The
    /// `cap_recorded`/`posture_corrupt` flags are private detail of this check, not the caller's to test.
    pub(crate) fn exec_posture(
        &self,
    ) -> Result<
        (
            kern_isolation::CapSpec,
            kern_isolation::SeccompFilter,
            Option<String>,
            Vec<String>,
        ),
        crate::error::Error,
    > {
        if !self.cap_recorded {
            return Err(crate::error::Error::Sandbox(format!(
                "box '{}' was created before its security profile was recorded; its exec profile \
                 cannot be reconstructed safely - restart the box to record it",
                self.name
            )));
        }
        if !self.aa_recorded {
            return Err(crate::error::Error::Sandbox(format!(
                "box '{}' predates AppArmor-posture recording; its exec profile cannot be reconstructed \
                 safely (the box may have started under `--apparmor`, and running the exec unconfined \
                 would breach the box's confinement) - restart the box to record it",
                self.name
            )));
        }
        if !self.seccomp_recorded {
            return Err(crate::error::Error::Sandbox(format!(
                "box '{}' predates seccomp-posture recording; its exec filter cannot be reconstructed \
                 safely (a missing `seccompmode` parses to the weaker denylist default, which could run \
                 the exec under a WIDER filter than the box's PID 1) - restart the box to record it",
                self.name
            )));
        }
        if self.posture_corrupt {
            return Err(crate::error::Error::Sandbox(format!(
                "box '{}' has a corrupt registry record (a field is present but unreadable); \
                 refusing to exec - restart the box",
                self.name
            )));
        }
        // Each posture dimension has its OWN `*_recorded` gate (cap/aa/seccomp): exec refuses a box that
        // predates ANY of them, WITHOUT relying on the field-order coincidence that a missing
        // `seccompmode` also implies a missing `apparmor`. A present-but-malformed field sets
        // `posture_corrupt`, refused above.
        Ok((
            cap_spec_from_fields(self.cap_drop_all, &self.cap_drops, &self.cap_adds),
            self.seccomp_mode,
            // Empty (no profile / older record) → None → `kern exec` adds no AppArmor transition, which
            // matches a box that ran unconfined. A recorded profile is re-entered so the exec is no less
            // confined than the box's workload - the reason this is a RECORD field, not read from /proc.
            (!self.apparmor.is_empty()).then(|| self.apparmor.clone()),
            // THE `--landlock-rw` ALLOWLIST, FOR THE SAME REASON AS THE THREE ABOVE. A Landlock
            // restriction is only inherited from the process that was restricted, and an exec child's
            // parent is the host CLI, not the box's PID 1 - so without re-applying it here a
            // `kern exec` into a box started `--landlock-rw /data` could write anywhere the file
            // permissions allowed, in a box whose own workload cannot. Same record, same gates (the
            // `*_recorded` checks above refuse a box that predates posture recording at all), and the
            // empty list means the box named no allowlist, which is every box that did not use the
            // flag.
            self.landlock_rw
                .split(',')
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect(),
        ))
    }
}

/// A box's command as one line, as Docker's daemon writes a container's: an argument holding a
/// space wrapped in single quotes (`sh -c 'echo a; sleep 1'`), the rest as written. MEASURED on
/// Docker Compose 5.3.1: `docker compose ps` shows `"sh -c 'echo hello-w…"` for `command: sh -c
/// "echo hello-web; sleep 300"`; kern joined with spaces, which loses where an argument ends.
pub(crate) fn command_line(argv: &[String]) -> String {
    let mut out = String::new();
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if i > 0 && a.contains(' ') {
            out.push('\'');
            out.push_str(a);
            out.push('\'');
        } else {
            out.push_str(a);
        }
    }
    out
}

#[cfg(test)]
mod attempt_tests {
    use super::Attempt;

    #[test]
    fn an_attempt_reads_back_as_written_and_refuses_anything_else() {
        for a in [
            Attempt::Running {
                since_ms: 1_795_000_000_000,
                restarts: 0,
            },
            Attempt::Running {
                since_ms: 5,
                restarts: 3,
            },
            Attempt::Restarting {
                since_ms: 7,
                code: 137,
                restarts: 2,
            },
            Attempt::Restarting {
                since_ms: 7,
                code: -1,
                restarts: 0,
            },
        ] {
            assert_eq!(Attempt::parse(&a.render()), Some(a));
        }
        // A record written before the count reads as no restart.
        assert_eq!(
            Attempt::parse("run 5\n"),
            Some(Attempt::Running {
                since_ms: 5,
                restarts: 0
            })
        );
        for bad in [
            "",
            "run",
            "run x",
            "restarting 5",
            "restarting 5 x",
            "run 5 6 7",
            "run 5 x",
            "up 5",
        ] {
            assert_eq!(Attempt::parse(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::Deadline;

    #[test]
    fn a_deadline_reads_back_as_written_and_refuses_anything_else() {
        let d = Deadline {
            at_unix_ms: 1_795_000_000_123,
            watchdog: 4242,
            watchdog_start: 98_765,
        };
        assert_eq!(Deadline::parse(&d.render()), Some(d));
        for bad in ["", "1 2", "1 2 3 4", "x 2 3", "1 -x 3"] {
            assert_eq!(Deadline::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_watchdog_with_an_unreadable_start_time_is_never_called_alive() {
        let d = Deadline {
            at_unix_ms: 1,
            watchdog: std::process::id() as i32,
            watchdog_start: 0,
        };
        assert!(!d.watchdog_alive());
        let me = Deadline {
            watchdog_start: super::proc_starttime(std::process::id() as i32),
            ..d
        };
        assert!(me.watchdog_alive());
    }
}

#[cfg(test)]
mod tests {

    /// ON A MAC, THE SHIM'S DIRECTORY IS KERN'S STATE: `~/.cache/kern` of the shared home and every
    /// ancestor of it are refused, a project folder beside it is not. MEASURED before: in the VM,
    /// `-v ~:/h`, `-v ~/.cache:/c` and `-v ~/.cache/kern:/k` all mounted.
    #[test]
    fn the_mac_shim_directory_is_not_mountable() {
        let _g = crate::env_guard();
        let before = crate::global_env("KERN_HOST_SHARED");
        crate::set_global_env("KERN_HOST_SHARED", "/Users/u");
        let shim = PathBuf::from("/Users/u/.cache/kern");
        for p in [
            "/Users/u",
            "/Users/u/.cache",
            "/Users/u/.cache/kern",
            "/Users/u/.cache/kern/x",
        ] {
            assert_eq!(
                trusted_state_overlap(Path::new(p)),
                Some(shim.clone()),
                "{p}"
            );
        }
        assert_ne!(
            trusted_state_overlap(Path::new("/Users/u/dev/proj")),
            Some(shim.clone())
        );
        match before {
            Some(v) => crate::set_global_env("KERN_HOST_SHARED", v),
            None => crate::unset_global_env("KERN_HOST_SHARED"),
        }
    }

    /// A PLACE UNDER A DIRECTORY ANY USER MAY WRITE, WITHOUT THE STICKY BIT, IS NOT THE USER'S: anyone
    /// can rename or replace it there. With the sticky bit (as `/tmp`) it is.
    #[test]
    fn a_world_writable_parent_without_the_sticky_bit_is_named() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("kern-openanc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("dir");
        fs::set_permissions(&d, fs::Permissions::from_mode(0o777)).expect("chmod");
        assert_eq!(open_ancestor(&d.join("vols/x")), Some(d.clone()));
        fs::set_permissions(&d, fs::Permissions::from_mode(0o1777)).expect("chmod");
        assert_eq!(
            open_ancestor(&d.join("vols/x")),
            None,
            "the sticky bit protects it, as /tmp"
        );
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(open_ancestor(&d.join("vols")), None);
        let _ = fs::remove_dir_all(&d);
    }

    /// A LOG FROM BEFORE THE BOOT IS ANOTHER RUN'S. On disk it survives the reboot, the pid comes
    /// round again, and appending to it showed that run's output as the new box's.
    #[test]
    fn a_run_log_from_before_the_boot_is_cleared_and_one_from_after_is_kept() {
        let d = std::env::temp_dir().join(format!("kern-bootlog-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("dir");
        let boot = SystemTime::now() - std::time::Duration::from_secs(3600);
        let old = SystemTime::now() - std::time::Duration::from_secs(7200);
        for f in ["web-42.log", "web-42.log.idx", "web-42.log.1"] {
            let file = fs::File::create(d.join(f)).expect("file");
            file.set_modified(old).expect("mtime");
        }
        fs::write(d.join("web-7.log"), b"this boot").expect("file");
        fs::write(d.join("web-420.log"), b"another pid").expect("file");
        clear_run_from_before(&d, "web-42", boot);
        clear_run_from_before(&d, "web-7", boot);
        let mut left: Vec<String> = fs::read_dir(&d)
            .expect("read")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            vec!["web-420.log".to_string(), "web-7.log".to_string()]
        );
        let _ = fs::remove_dir_all(&d);
    }

    use super::*;

    /// The orphan warning has to name WHERE it looked, because that is what separates its two causes.
    ///
    /// MEASURED on the getkern.dev VPS: `kern ps` from root's shell said "1 box(es) are RUNNING with no
    /// registry record ... (the runtime dir was cleared under them). Kill by pid, or `kern gc` once they
    /// exit", and the box was `getkern-web` - nginx serving the site, started by a systemd unit that
    /// sets `XDG_RUNTIME_DIR=/run/kern`, with a perfectly good record there. One cause asserted, the
    /// other one true, and the advice attached to it takes the site down. kern's own `compose systemd`
    /// writes that variable into the units it generates, so the tool creates the situation itself.
    #[test]
    fn the_instances_dir_for_a_message_names_a_path_and_follows_xdg_runtime_dir() {
        // `TEST_ENV_LOCK` FIRST, and the first version of this test did not take it. `XDG_RUNTIME_DIR`
        // is process-global and cargo runs these in threads, so two neighbours failed on the tree that
        // introduced this test - `only_an_empty_named_volume_at_a_real_path_is_seeded` and
        // `a_volume_source_that_resolves_onto_the_registry_is_refused_in_every_form` - both resolving a
        // registry path while this one had pointed the variable at a temp dir. The lock is what the
        // memo test beside it uses, for exactly this reason.
        let _g = crate::env_guard();
        let base = std::env::temp_dir().join(format!("kern-idisp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("kern/instances")).expect("make a runtime dir");
        let prev = crate::global_env("XDG_RUNTIME_DIR");
        // RESTORED BY DROP, not at the end of the body: an assertion that fails must not leave the
        // variable pointing at a temp dir for whatever runs next.
        struct Restore(Option<std::ffi::OsString>, PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                match &self.0 {
                    Some(v) => crate::set_global_env("XDG_RUNTIME_DIR", v),
                    None => crate::unset_global_env("XDG_RUNTIME_DIR"),
                }
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let _restore = Restore(prev, base.clone());

        crate::set_global_env("XDG_RUNTIME_DIR", &base);
        assert_eq!(
            instances_dir_for_display(),
            base.join("kern/instances").display().to_string(),
            "the message must name the dir this process actually looked in"
        );
        // AND WITH NO CANDIDATE ON DISK it still names one rather than saying nothing: a reader who is
        // told a record is missing has to be able to go and look.
        crate::set_global_env("XDG_RUNTIME_DIR", base.join("gone"));
        let shown = instances_dir_for_display();
        assert!(
            shown.starts_with('/') && shown.ends_with("instances"),
            "a path was expected even with nothing on disk, got {shown:?}"
        );
    }

    /// ⛔ A WORLD- OR GROUP-WRITABLE REGISTRY IS REFUSED, and an owner-only one is not.
    ///
    /// MEASURED 2026-11-12: with `$XDG_RUNTIME_DIR/kern` created 0777 in advance, kern adopted it,
    /// filled it with `claims env instances logs runstats scratch waitexit` and started a box. The
    /// records in there decide a box's capabilities and seccomp posture, and kern's own `-v` refusal
    /// describes a writer of them as able to forge another box's posture.
    ///
    /// THE PARENT CASE IS REAL, NOT INVENTED: on WSLg `XDG_RUNTIME_DIR` is `/mnt/wslg/runtime-dir`,
    /// created `drwxrwxrwx` by Microsoft's own session setup, while kern's `kern/` under it is 0700.
    /// That is the shape this check must PASS, or kern would refuse to run on WSL at all.
    #[test]
    fn a_registry_dir_anyone_can_write_is_refused_and_an_owner_only_one_is_not() {
        let _g = crate::env_guard();
        let base = std::env::temp_dir().join(format!("kern-priv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("kern")).expect("make a runtime dir");
        let prev = crate::global_env("XDG_RUNTIME_DIR");
        struct Restore(Option<std::ffi::OsString>, PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                match &self.0 {
                    Some(v) => crate::set_global_env("XDG_RUNTIME_DIR", v),
                    None => crate::unset_global_env("XDG_RUNTIME_DIR"),
                }
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let _restore = Restore(prev, base.clone());
        crate::set_global_env("XDG_RUNTIME_DIR", &base);

        let set = |mode: u32| {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(base.join("kern"), fs::Permissions::from_mode(mode))
                .expect("chmod the fixture");
        };

        // THE WSLg SHAPE FIRST, which is the positive control: a world-writable PARENT with kern's
        // own directory owner-only must pass, or this check would stop kern running on WSL.
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).expect("chmod parent");
        }
        set(0o700);
        assert_eq!(
            state_dir_is_private(),
            Ok(()),
            "an owner-only kern/ under a world-writable parent is the WSLg shape and must pass"
        );

        for mode in [0o777, 0o770, 0o707, 0o702, 0o720] {
            set(mode);
            let err = state_dir_is_private().expect_err(&format!("{mode:o} must be refused"));
            assert!(
                err.contains(&format!("mode {mode:o}")),
                "the refusal must name the mode it saw: {err}"
            );
            assert!(
                err.contains("capabilities and seccomp posture"),
                "and say what is kept there: {err}"
            );
        }
        // AND EVERY OWNER-ONLY MODE PASSES, including the ones that are merely unusual.
        for mode in [0o700, 0o750, 0o755, 0o500] {
            set(mode);
            assert_eq!(
                state_dir_is_private(),
                Ok(()),
                "{mode:o} is owner-writable only"
            );
        }
        set(0o700);
    }

    /// A memoised runtime path must stop being returned once the directory it names is gone.
    ///
    /// MEASURED DEFECT this pins, and it is a PRODUCT defect that first showed up wearing a test
    /// flake's costume: five registry tests red in one `cargo test` and green in the next, on an
    /// unchanged tree. `runtime_subdir` memoises the PATH and `runtime_subdir_uncached` is what
    /// CREATES the directory, so the creation runs only on a miss. Anything that removed
    /// `$XDG_RUNTIME_DIR/kern/instances` after the first call left every later registry write in
    /// that process failing with `NotFound` - not for a moment, but for the life of the process,
    /// because the memo never revalidates and so never heals. A detached box registered after that
    /// point is simply lost, and `/run/user` is swept by `systemd-tmpfiles`, cleared on logout, and
    /// removable by any operator who thinks it is scratch space.
    ///
    /// The reproduction needs no timing, which is why it is a test and not an observation: resolve
    /// once, delete, resolve again, write. Before the revalidation the second write is `NotFound`.
    ///
    /// IT RUNS AGAINST A RUNTIME DIR OF ITS OWN, and that is not tidiness. It used to resolve the
    /// REAL one and `remove_dir_all` it, so `cargo test` on a machine with running boxes deleted
    /// every registry entry underneath them: the boxes kept running, `kern ps` printed "N box(es)
    /// are RUNNING with no registry record, so `kern stop` cannot reach them", and stopping them
    /// meant killing pids by hand. MEASURED with a positive control - one live box before the run,
    /// zero entries and the same box still running after it - while bisecting why a compose stack
    /// lost its registry three times in one afternoon. The memo is keyed on `XDG_RUNTIME_DIR`
    /// (`runtime_subdir` says so), so pointing that at a temp directory exercises the identical
    /// path on state this test owns. `TEST_ENV_LOCK` serialises the process-global variable, the
    /// same way `runstats`'s tests already do.
    #[test]
    fn a_memoised_runtime_dir_is_re_created_after_something_removes_it() {
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-memo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        crate::set_global_env("XDG_RUNTIME_DIR", &tmp);
        // Whatever this test does from here, the real runtime dir is out of reach: every path below
        // resolves under `tmp` because the memo is keyed on the variable just set.
        let restore = Restore(tmp.clone());
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                crate::unset_global_env("XDG_RUNTIME_DIR");
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let Ok(first) = dir() else {
            eprintln!("skip: no runtime dir on this host");
            return;
        };
        assert!(first.is_dir(), "the first resolve must have created it");
        assert!(
            first.starts_with(&restore.0),
            "the case must be set up under this test's own runtime dir, not the live one: {}",
            first.display()
        );

        // Exactly what a `/run/user` sweep does. Best-effort: if it cannot be removed here there is
        // nothing to measure, and saying so beats asserting on a host that would not let us set the
        // condition up.
        if fs::remove_dir_all(&first).is_err() || first.is_dir() {
            eprintln!(
                "skip: could not remove {} to set the case up",
                first.display()
            );
            return;
        }

        let second = dir().expect("resolving again must succeed after the directory was removed");
        assert!(
            second.is_dir(),
            "a resolve after the directory was removed must re-create it, not hand back a path to \
             nothing: {}",
            second.display()
        );
        // The property that actually broke: a write through the re-resolved path lands.
        let probe = second.join(format!("memo-probe-{}", std::process::id()));
        fs::write(&probe, b"x").expect("a write through the re-resolved path must succeed");
        let _ = fs::remove_file(&probe);
    }

    /// A killed cgroup is waited for until its `cgroup.events` says `populated 0`, read through the
    /// pinned directory fd; a cgroup that stays populated is waited for only up to the bound, and one
    /// that is gone (no events file) is not waited for at all.
    #[test]
    fn a_killed_cgroup_is_waited_for_until_it_is_empty() {
        let dir = std::env::temp_dir().join(format!("kern-cg-empty-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let Ok(c) = std::ffi::CString::new(dir.to_string_lossy().as_bytes()) else {
            return;
        };
        // SAFETY: a NUL-terminated path; the fd is closed at the end of the test.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_DIRECTORY | libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0, "open the test directory");
        let events = dir.join("cgroup.events");
        assert!(
            wait_until_empty(fd, std::time::Duration::from_millis(5)),
            "no events file: gone"
        );
        let _ = std::fs::write(&events, "populated 1\nfrozen 0\n");
        let t = std::time::Instant::now();
        assert!(!wait_until_empty(fd, std::time::Duration::from_millis(30)));
        assert!(
            t.elapsed() >= std::time::Duration::from_millis(30),
            "it waited for the bound"
        );
        let _ = std::fs::write(&events, "populated 0\nfrozen 0\n");
        assert!(wait_until_empty(fd, std::time::Duration::from_millis(30)));
        // SAFETY: `fd` is open and closed once.
        unsafe { libc::close(fd) };
        let _ = std::fs::remove_file(&events);
        let _ = std::fs::remove_dir(&dir);
    }

    /// `comm` is the workload's own executable name, so it is hostile input to every reader of
    /// `/proc/<pid>/stat`: it can hold spaces and parentheses and is not quoted or escaped. A reader
    /// that splits on whitespace from the start reads the wrong field for the rest of the line -
    /// here, a forged "state" and a forged exit code.
    #[test]
    fn stat_field_is_not_shifted_by_a_hostile_comm() {
        // Fields 3..=52, built by NUMBER so the test cannot silently miscount them, behind a comm
        // that contains spaces, parentheses and decoy values.
        let tail: Vec<&str> = (3..=52)
            .map(|n| match n {
                3 => "S",
                4 => "7",
                52 => "1792",
                _ => "0",
            })
            .collect();
        let hostile = format!("42 (evil ) Z 1 2 3 4 5) {}\n", tail.join(" "));
        let hostile = hostile.as_str();
        assert_eq!(stat_field(hostile, 3), Some("S"), "state is field 3");
        assert_eq!(stat_field(hostile, 4), Some("7"), "ppid is field 4");
        assert_eq!(
            stat_field(hostile, 52),
            Some("1792"),
            "exit_code is field 52"
        );
        // The decoys inside comm must not be reachable as fields.
        assert_ne!(stat_field(hostile, 3), Some("Z"));
        // A line with no `)` at all, or too few fields, yields nothing rather than a wrong answer.
        assert_eq!(stat_field("42 evil S 7", 3), None);
        assert_eq!(stat_field("42 (x) S 7", 52), None);
        assert_eq!(
            stat_field("42 (x) S 7", 2),
            None,
            "comm is deliberately unreachable"
        );
    }

    /// Every child of the registry root must be CLASSIFIED - `AUTHORITATIVE_DIRS` (kern reads and acts
    /// on it, or it is a cross-box secret; never mountable) or `BOX_DATA_DIRS` (opaque box data). A
    /// registry dir added by any code path fails here until someone classifies it, instead of shipping
    /// mountable-by-default the way `waitexit/` did. The registry root derives from the process-global
    /// `XDG_RUNTIME_DIR`, so this test holds `TEST_ENV_LOCK` while it materializes, resolves and counts:
    /// the env-setting tests flip that var, and a flip landing between materialize and the count would
    /// drop leaves that `canonicalize` can then no longer find, failing the 1:1 count spuriously.
    #[test]
    fn every_registry_child_is_classified() {
        let _env = crate::env_guard();
        // The two classes must be disjoint - a dir cannot be both authoritative and opaque data.
        for a in AUTHORITATIVE_DIRS {
            assert!(!BOX_DATA_DIRS.contains(&a), "{a:?} is in BOTH classes");
        }
        // A PRIVATE ROOT, NOT THE HOST'S. This used to scan the live `$XDG_RUNTIME_DIR/kern`, so any kern
        // binary on the machine could redden it: on 2026-09-24 a build from another worktree had
        // created an empty `vm/`, a child this tree does not know because it does not have that
        // feature, and all three test steps of the gate failed on a defect that was not here. The same
        // repointing was already on that other branch, where `networks/` from another build had done
        // the same on 2026-09-12; it had never reached this tree.
        //
        // WHAT THE TEST CLAIMS IS UNCHANGED: "every registry child THIS CODE creates is classified",
        // and `materialize_authoritative_dirs_for_test` creates exactly that set. The real guard stays
        // `assert_registry_child`, the chokepoint every `<runtime>/kern/<name>` path goes through, so
        // an unclassified child cannot be CREATED. The memo in `runtime_subdir` is keyed on
        // `XDG_RUNTIME_DIR`, which is what makes the repointing take effect.
        let private = std::env::temp_dir().join(format!(
            "kern-registry-classify-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&private);
        if fs::create_dir_all(&private).is_err() {
            eprintln!("skip: no writable temp dir for a private registry root");
            return;
        }
        let saved = crate::global_env("XDG_RUNTIME_DIR");
        crate::set_global_env("XDG_RUNTIME_DIR", &private);

        // Materialize every authoritative child so the scan is meaningful and `trusted_state_dirs` can
        // canonicalize all of them (`runtime_subdir` creates `<root>/kern/<leaf>`, the same path
        // `pods_root` resolves to for `pods`).
        materialize_authoritative_dirs_for_test();
        let mut unclassified: Vec<String> = Vec::new();
        if let Ok(instances) = dir() {
            if let Some(root) = instances.parent() {
                if let Ok(rd) = fs::read_dir(root) {
                    for e in rd.flatten() {
                        if !e.path().is_dir() {
                            // registry children are directories; a stray file is not this test's concern
                            continue;
                        }
                        let raw = e.file_name();
                        let name = raw.to_string_lossy();
                        if !AUTHORITATIVE_DIRS.contains(&name.as_ref())
                            && !BOX_DATA_DIRS.contains(&name.as_ref())
                        {
                            unclassified.push(name.into_owned());
                        }
                    }
                }
            }
        }
        // MEASURED INSIDE THE WINDOW, ASSERTED OUTSIDE IT: `trusted_state_dirs` canonicalizes every
        // authoritative path, so read after the restore it would count against the real root, where
        // nothing was materialized, and drop the leaves that are not there.
        let trusted_len = trusted_state_dirs().len();

        // RESTORE BEFORE ASSERTING. A panic between the repointing and the restore would leave every
        // later test in this process resolving a temp directory this one then deleted.
        match saved {
            Some(v) => crate::set_global_env("XDG_RUNTIME_DIR", v),
            None => crate::unset_global_env("XDG_RUNTIME_DIR"),
        }
        let _ = fs::remove_dir_all(&private);

        assert!(
            unclassified.is_empty(),
            "unclassified registry child {:?}: add it to AUTHORITATIVE_DIRS (kern reads and \
             acts on it, or it holds a cross-box secret) or BOX_DATA_DIRS (opaque box data)",
            unclassified.join(", ")
        );
        // `trusted_state_dirs` is DERIVED from `AUTHORITATIVE_DIRS` - one per entry, no parallel list.
        assert_eq!(trusted_len, AUTHORITATIVE_DIRS.len());
    }

    #[test]
    fn exec_refuses_a_record_with_apparmor_but_no_seccompmode() {
        // The `seccomp_recorded` gate is MECHANICAL, not a side effect of the field-order invariant
        // (encode writes `seccompmode` before `apparmor`, so a real record cannot carry apparmor without
        // seccommode). A hand-built record with an apparmor line but NO seccommode line is refused BY THE
        // SECCOMP GATE - never silently run under the weaker denylist default a missing `seccompmode`
        // parses to, which could exec into a WIDER filter than the box's PID 1 installed.
        let inst =
            parse("name=b\npid=1\npid1=2\ncapdropall=1\ncapdrops=\ncapadds=\napparmor=kern-box\n")
                .expect("parse a record with apparmor but no seccommode line");
        assert!(inst.aa_recorded, "the apparmor line marks aa recorded");
        assert!(
            !inst.seccomp_recorded,
            "no seccompmode line means the seccomp posture is NOT recorded"
        );
        let err = inst
            .exec_posture()
            .expect_err("exec must refuse a record whose seccomp posture is unrecorded");
        assert!(
            format!("{err}").contains("seccomp-posture recording"),
            "the refusal must name the seccomp gate, got: {err}"
        );
    }

    /// A box's no-new-privileges choice survives the record, so `kern exec` applies the same one; a
    /// record without the line predates the choice, when every box had it, and reads as `true`.
    #[test]
    fn no_new_privs_survives_the_record_and_an_old_record_reads_as_true() {
        let old = parse(
            "name=b\npid=1\npid1=2\ncapdropall=1\ncapdrops=\ncapadds=\nseccompmode=denylist\n",
        );
        assert!(
            old.is_some_and(|i| i.no_new_privs),
            "an old record must read as no-new-privs"
        );
        for want in [false, true] {
            let rec = format!(
                "name=b\npid=1\npid1=2\ncapdropall=1\ncapdrops=\ncapadds=\nseccompmode=denylist\nnnp={}\n",
                u8::from(want)
            );
            let Some(inst) = parse(&rec) else {
                panic!("the record did not parse");
            };
            assert_eq!(inst.no_new_privs, want);
            let again = parse(&encode(&inst));
            assert_eq!(again.map(|i| i.no_new_privs), Some(want), "round trip");
        }
    }

    /// A GPU box that keeps its groups must still keep them for `kern exec` and its health probe,
    /// which read the record; a record written before the field existed is a box that cleared them.
    #[test]
    fn keep_groups_survives_the_record_and_an_old_record_reads_as_false() {
        let base =
            "name=b\npid=1\npid1=2\ncapdropall=1\ncapdrops=\ncapadds=\nseccompmode=denylist\n";
        assert!(
            parse(base).is_some_and(|i| !i.keep_groups),
            "an old record must read as a box that cleared its groups"
        );
        for want in [false, true] {
            let rec = format!("{base}keepgroups={}\n", u8::from(want));
            let Some(inst) = parse(&rec) else {
                panic!("the record did not parse");
            };
            assert_eq!(inst.keep_groups, want);
            let again = parse(&encode(&inst));
            assert_eq!(again.map(|i| i.keep_groups), Some(want), "round trip");
        }
    }

    /// THE STOP CLAIM, IN BOTH ORDERS. Exactly one of the stop and the owner writes a stopped box's
    /// line: whoever claims the marker first, and the owner that lost to the stop is told so and
    /// writes nothing. Without a stop, the owner writes its own outcome and the stop has nothing.
    #[test]
    fn exactly_one_of_the_stop_and_the_owner_writes_a_stopped_boxs_line() {
        let _g = crate::env_guard();
        let base = std::env::temp_dir().join(format!("kern-stopclaim-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let prev = crate::global_env("XDG_RUNTIME_DIR");
        crate::set_global_env("XDG_RUNTIME_DIR", &base);
        // The owner first: it writes `stopped`, the stop then has nothing to claim.
        mark_stopping("a", 10);
        assert_eq!(owner_stop_claim("a", 10), StopClaim::OwnerWrites);
        assert!(!claim_stop_record("a", 10));
        // The stop first: it writes, and the owner is told the line exists.
        mark_stopping("b", 11);
        assert!(claim_stop_record("b", 11));
        assert_eq!(owner_stop_claim("b", 11), StopClaim::AlreadyWritten);
        // ...and only once: a second look finds nothing left.
        assert_eq!(owner_stop_claim("b", 11), StopClaim::NotStopped);
        // No stop at all.
        assert_eq!(owner_stop_claim("c", 12), StopClaim::NotStopped);
        assert!(!claim_stop_record("c", 12));
        // A stop whose owner is gone cleans its own mark.
        mark_stopping("d", 13);
        assert!(claim_stop_record("d", 13));
        forget_stop_record("d", 13);
        assert_eq!(owner_stop_claim("d", 13), StopClaim::NotStopped);
        match prev {
            Some(v) => crate::set_global_env("XDG_RUNTIME_DIR", v),
            None => crate::unset_global_env("XDG_RUNTIME_DIR"),
        }
        let _ = fs::remove_dir_all(&base);
    }

    /// The image, GPUs and timeout a box was started with survive the record, for the writers of its
    /// history line that did not start it; an older record without them reads as empty.
    #[test]
    fn image_gpus_and_timeout_survive_the_record_and_an_old_one_reads_empty() {
        let base =
            "name=b\npid=1\npid1=2\ncapdropall=1\ncapdrops=\ncapadds=\nseccompmode=denylist\n";
        let old = parse(base);
        assert!(
            old.as_ref()
                .is_some_and(|i| i.image.is_empty() && i.gpus.is_empty() && i.timeout_s == 0),
            "an old record reads as no image, no GPU, no timeout"
        );
        let rec = format!("{base}image=python:3.12-slim\ngpus=device=0,1\ntimeout=30\n");
        let Some(inst) = parse(&rec) else {
            panic!("the record did not parse");
        };
        assert_eq!(
            (inst.image.as_str(), inst.gpus.as_str(), inst.timeout_s),
            ("python:3.12-slim", "device=0,1", 30)
        );
        let again = parse(&encode(&inst));
        assert_eq!(
            again.map(|i| (i.image, i.gpus, i.timeout_s)),
            Some(("python:3.12-slim".to_string(), "device=0,1".to_string(), 30)),
            "round trip"
        );
    }

    #[test]
    fn apparmor_survives_the_record_round_trip_and_reaches_exec_posture() {
        // The `--apparmor` profile is part of the exec POSTURE: it must survive encode->parse and come
        // back out of `exec_posture`, so `kern exec` re-enters the SAME profile the box entered. This is
        // why it is a RECORD field and not read from `/proc/<pid1>` - the reaper of an `--init` box reads
        // `unconfined` there, and the exec would run OUTSIDE the box's confinement.
        let inst =
            parse("name=b\npid=1\npid1=2\ncapdropall=1\ncapdrops=\ncapadds=\nseccompmode=denylist\napparmor=kern-box\n")
                .expect("parse a record carrying an apparmor line");
        assert_eq!(inst.apparmor, "kern-box");
        let (_caps, _sec, aa, _ll) = inst.exec_posture().expect("posture reproduces");
        assert_eq!(
            aa.as_deref(),
            Some("kern-box"),
            "exec must re-enter the recorded profile"
        );
        assert_eq!(
            parse(&encode(&inst)).unwrap().apparmor,
            "kern-box",
            "the profile survives an encode->parse round trip"
        );
        // `apparmor=` PRESENT but empty = the box ran with NO profile → exec adds no transition, Ok(None).
        let none = parse(
            "name=b\npid=1\npid1=2\ncapdropall=1\ncapdrops=\ncapadds=\nseccompmode=denylist\napparmor=\n",
        )
        .expect("parse a record with an empty-but-present apparmor line");
        assert!(
            none.aa_recorded,
            "an `apparmor=` line, even empty, marks the posture recorded"
        );
        let (_c, _s, aa2, _l) = none
            .exec_posture()
            .expect("posture for a recorded no-profile box");
        assert_eq!(aa2, None, "recorded-but-no-profile → no exec transition");

        // MISSING the apparmor line (older binary that predates recording) = the AppArmor posture is
        // UNKNOWABLE: the box MAY have started under `--apparmor`, so exec must REFUSE rather than run
        // unconfined - the same fail-closed as a missing cap profile (`cap_recorded`).
        let unrec = parse(
            "name=b\npid=1\npid1=2\ncapdropall=1\ncapdrops=\ncapadds=\nseccompmode=denylist\n",
        )
        .expect("parse a pre-apparmor record");
        assert!(!unrec.aa_recorded, "no apparmor line → not recorded");
        assert!(
            unrec.exec_posture().is_err(),
            "an unrecorded AppArmor posture must REFUSE the exec, not run it unconfined"
        );
    }

    #[test]
    fn cap_spec_survives_the_registry_field_round_trip() {
        use kern_isolation::CapSpec;
        // The pair `cap_fields` -> `cap_spec_from_fields` must be lossless, or `kern exec` reapplies
        // the WRONG drop set. Covers `--cap-drop ALL`, `--cap-add` (kept), a specific `--cap-drop`,
        // and the default (empty), which must reconstruct to `CapSpec::default()`.
        let cases = [
            CapSpec {
                drop_all: true,
                drops: vec![],
                adds: vec![10],
            },
            CapSpec {
                drop_all: false,
                drops: vec![0],
                adds: vec![],
            },
            CapSpec {
                drop_all: false,
                drops: vec![],
                adds: vec![],
            },
            CapSpec {
                drop_all: true,
                drops: vec![12, 13],
                adds: vec![21],
            },
        ];
        for c in &cases {
            let (da, dr, ad) = cap_fields(c);
            let back = cap_spec_from_fields(da, &dr, &ad);
            assert_eq!(back.drop_all, c.drop_all, "drop_all lost for {c:?}");
            assert_eq!(back.drops, c.drops, "drops lost for {c:?}");
            assert_eq!(back.adds, c.adds, "adds lost for {c:?}");
        }
        // A `--privileged` box is recorded with every capability added but the ones it dropped, so a
        // `kern exec` into it holds what its PID 1 holds; `--cap-drop ALL` keeps its own record, and
        // a box that is not privileged is recorded as `cap_fields` records it.
        let last: u32 = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(40);
        let dropped = CapSpec {
            drop_all: false,
            drops: vec![12],
            adds: vec![],
        };
        let (da, dr, ad) = cap_fields_running(&dropped, true);
        let back = cap_spec_from_fields(da, &dr, &ad);
        assert!(
            !back.adds.contains(&12) && back.adds.contains(&21),
            "{back:?}"
        );
        assert_eq!(
            back.adds.len() as u32,
            last,
            "every capability but NET_ADMIN: {back:?}"
        );
        assert_eq!(back.drops, vec![12]);
        let all = CapSpec {
            drop_all: true,
            drops: vec![],
            adds: vec![],
        };
        assert_eq!(cap_fields_running(&all, true), cap_fields(&all));
        assert_eq!(cap_fields_running(&dropped, false), cap_fields(&dropped));
        // The empty spec round-trips to the default (the pre-record `exec` behaviour for old boxes).
        let (da, dr, ad) = cap_fields(&CapSpec::default());
        let back = cap_spec_from_fields(da, &dr, &ad);
        assert_eq!(
            back,
            CapSpec::default(),
            "an empty spec must rebuild CapSpec::default()"
        );

        // A corrupt field must never make an exec MORE privileged: an unparseable cap number is
        // dropped, and the dangerous baseline still applies under whatever survives.
        let corrupt = cap_spec_from_fields(false, "12,notanum,13", "");
        assert_eq!(
            corrupt.drops,
            vec![12, 13],
            "a garbage cap number is skipped, not fatal"
        );
    }

    #[test]
    fn rewrite_name_field_swaps_only_the_name_line() {
        let body = "name=old\npid=7\nrootfs=/r\ncommand=sleep 1\n";
        assert_eq!(
            rewrite_name_field(body, "new"),
            "name=new\npid=7\nrootfs=/r\ncommand=sleep 1\n"
        );
        // a `name=` appearing mid-value (not at line start) is left untouched
        let b2 = "command=echo name=x\nname=a\n";
        assert_eq!(rewrite_name_field(b2, "b"), "command=echo name=x\nname=b\n");
    }

    #[test]
    fn rewrite_caps_touches_only_requested_lines() {
        let body = "name=a\nmemory_max=100\npids_max=200\n";
        assert_eq!(
            rewrite_caps(body, Some(50), Some(64)),
            "name=a\nmemory_max=50\npids_max=64\n"
        );
        // memory only: pids_max preserved
        assert_eq!(
            rewrite_caps(body, Some(50), None),
            "name=a\nmemory_max=50\npids_max=200\n"
        );
        // neither: body unchanged
        assert_eq!(rewrite_caps(body, None, None), body);
    }

    /// The short-name rule must recognise the compose SHAPE and nothing else. A hand-named box that
    /// merely ends the same way (`my-api`) must not answer to `api`, or `kern exec api` would act on a
    /// box the user never referred to. The `pod` field cannot be the test: a single-service stack
    /// creates no pod yet still carries the generated `<stack>-<token>-<service>` name.
    #[test]
    fn only_the_compose_name_shape_answers_to_a_short_service_name() {
        for good in [
            "dbg-d019a3a0-api",
            "kern-webstack2-c3598f51-api",
            "a-0123456789abcdef-api",
        ] {
            assert!(is_compose_service(good, "-api"), "{good} should match");
        }
        for bad in [
            "my-api",             // hand-named, no token
            "api",                // the bare name; the exact-name branch owns this
            "stack-zzzzzzzz-api", // token is not hex
            "stack-abc-api",      // token too short to be a hash
            "-d019a3a0-api",      // empty stack
            "dbg-d019a3a0-apix",  // different service
            "dbg-d019a3a0-web",   // different service
        ] {
            assert!(!is_compose_service(bad, "-api"), "{bad} should NOT match");
        }
    }

    /// The `workdir` field is what lets `kern exec` start where the workload started instead of at
    /// `/`. Two things must hold: it survives a round trip, and an entry written by an OLDER kern -
    /// which has no `workdir=` line at all - still loads, with an empty workdir rather than vanishing
    /// from the registry. A schema addition that drops live boxes on upgrade is worse than the gap it
    /// closes.
    #[test]
    fn workdir_roundtrips_and_an_entry_written_without_it_still_loads() {
        let inst = Instance {
            auto_remove: false,
            name: "wd".into(),
            pid: 11,
            pid1_recorded: 12,
            rootfs: "/r".into(),
            command: "sleep 1".into(),
            started: 1,
            starttime: 2,
            pid1_starttime: 0,
            ports: String::new(),
            volumes: String::new(),
            mounts: String::new(),
            pod: "stack".into(),
            workdir: "/app".into(),
            run_as: None,
            extra_gids: Vec::new(),
            egress: String::new(),
            bridges: String::new(),
            log_driver: String::new(),
            landlock_rw: String::new(),
            memory_max: None,
            pids_max: None,
            labels: String::new(),
            stop_signal: 0,
            stop_grace: 0,
            def_hash: String::new(),
            cap_drop_all: false,
            cap_drops: String::new(),
            cap_adds: String::new(),
            seccomp_mode: kern_isolation::SeccompFilter::Denylist,
            no_new_privs: true,
            keep_groups: false,
            image: String::new(),
            image_id: String::new(),
            gpus: String::new(),
            timeout_s: 0,
            apparmor: String::new(),
            cap_recorded: true,
            aa_recorded: true,
            seccomp_recorded: true,
            posture_corrupt: false,
            cgroup: String::new(),
            cgroup_id: None,
            orphaned: false,
        };
        let wire = encode(&inst);
        assert!(wire.contains("workdir=/app\n"), "encoded: {wire}");
        assert_eq!(parse(&wire).expect("round trip").workdir, "/app");

        // A pre-0.6.25 entry: every other key present, no `workdir=` line.
        let older: String = wire
            .lines()
            .filter(|l| !l.starts_with("workdir="))
            .map(|l| format!("{l}\n"))
            .collect();
        let got = parse(&older).expect("an older entry must still load");
        assert_eq!(got.name, "wd", "the entry survived");
        assert_eq!(got.pod, "stack", "its other fields survived");
        assert_eq!(
            got.workdir, "",
            "a missing workdir reads as none, not as garbage"
        );
    }

    /// THE FALLBACK PICKS THE INIT ONE LEVEL DOWN, NOT ANY NESTED INIT UNDER THE SUPERVISOR.
    ///
    /// `box_init_under` finds the box by looking for a descendant that is PID 1 in its own pid
    /// namespace. A box whose WORKLOAD creates a pid namespace has two of those: MEASURED with
    /// `--privileged` and a workload of `unshare -p --fork`, the supervisor's descendants were
    /// `NSpid: <p> 1` and `NSpid: <p> 2 1`. Both satisfy "last field is 1", so which one the walk
    /// returned was an artefact of `children` ordering rather than a decision - and the deeper one
    /// puts `exec` in the workload's namespace and resolves the cgroup through the wrong pid.
    ///
    /// THE RULE IS RELATIVE, never a constant `2`: inside a container kern is itself nested, so the
    /// box's init is at OUR depth plus one whatever that is. A fixed depth passes on this host and
    /// fails on a CI runner, which is the one environment this branch has never run in.
    ///
    /// Asserted on the PREDICATE rather than on the walk, because on the topology above the old code
    /// happened to return the right pid: a test through the walk would be green for a build that had
    /// no rule at all, and would prove the ordering rather than the decision.
    #[test]
    fn the_fallback_accepts_the_init_one_level_down_and_refuses_a_deeper_one() {
        let Some((my_depth, _)) = nspid_depth_and_last(std::process::id() as i32) else {
            eprintln!("skip: this kernel does not report NSpid");
            return;
        };
        // Two levels of nesting in one command: the outer fork is one level below us, the inner one
        // two. `-Ur` is what lets an ordinary user create the pid namespace at all.
        let mut child = match std::process::Command::new("unshare")
            .args(["-Ur", "-p", "--fork", "--"])
            .args(["unshare", "-p", "--fork", "--", "sleep", "30"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                eprintln!("skip: unshare(1) unavailable");
                return;
            }
        };
        std::thread::sleep(std::time::Duration::from_millis(600));

        // Collect every nested init in the subtree, by depth.
        let mut at_plus_one = Vec::new();
        let mut deeper = Vec::new();
        if let Ok(rd) = fs::read_dir("/proc") {
            for e in rd.flatten() {
                let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
                    continue;
                };
                if pid <= 0 || !has_ancestor(pid, child.id() as i32) && pid != child.id() as i32 {
                    continue;
                }
                match nspid_depth_and_last(pid) {
                    Some((d, 1)) if d == my_depth + 1 => at_plus_one.push(pid),
                    Some((d, 1)) if d > my_depth + 1 => deeper.push(pid),
                    _ => {}
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();

        if at_plus_one.is_empty() || deeper.is_empty() {
            eprintln!(
                "skip: could not build both depths here (one-level={at_plus_one:?} deeper={deeper:?})"
            );
            return;
        }
        for pid in &at_plus_one {
            assert!(
                is_namespace_init_below(*pid, my_depth),
                "the init one level below us is the box's own, and must be accepted: {pid}"
            );
        }
        for pid in &deeper {
            assert!(
                !is_namespace_init_below(*pid, my_depth),
                "an init TWO levels down belongs to the workload, not to the box: {pid}"
            );
        }
    }

    /// A DEGENERATE PID READ AS A LIVE PROCESS, which is the fail-open face of the defect the
    /// security entry fixed in the signalling direction.
    ///
    /// `kill(0, 0)` probes the caller's own process group and `kill(-1, 0)` probes every process the
    /// user owns, so BOTH succeed and the liveness probe answers yes. The start-time comparison did
    /// not rescue it: `/proc/0/stat` cannot be read, `proc_starttime` answers 0, and the `live == 0`
    /// arm - which exists so an unreadable start time is not treated as a mismatch - then returns
    /// true. Measured before the fix: `is_alive(0, x)` and `is_alive(-1, x)` were both true, so a
    /// registry entry holding 0 named a box that read as running.
    ///
    /// The positive control is this process, which really is alive: without it the test would pass
    /// against an `is_alive` that always answers false.
    #[test]
    fn a_pid_that_cannot_be_a_process_is_not_alive() {
        let me = std::process::id() as i32;
        let real = proc_starttime(me);
        assert!(
            is_alive(me, real),
            "positive control: this process must read as alive"
        );
        for bad in [0, -1, -2, i32::MIN] {
            assert!(
                !is_alive(bad, real),
                "pid {bad} is not a process and must never read as alive"
            );
            assert!(
                !is_alive(bad, 0),
                "pid {bad} must not read as alive through the unreadable-start-time arm either"
            );
        }
    }

    /// A recorded `pid1` is a bare pid, and the kernel reuses pids. Everything that enters the box
    /// (`exec`, `cp`, `commit`, the health probe) opens `/proc/<pid1>/ns/*`, so trusting the number
    /// after its process is gone means running the caller's command in a STRANGER's namespaces.
    /// `live_pid1` is the single gate; this asserts it refuses the recycled shape while still
    /// resolving the live one (the positive control, so a `None` can't pass for the right answer).
    #[test]
    fn a_recorded_pid1_is_refused_once_it_stops_being_the_process_we_registered() {
        let me = std::process::id() as i32;
        let real = proc_starttime(me);
        assert!(
            real > 0,
            "positive control: /proc must yield a start-time for this very process, or the whole \
             test below is asserting against a `0` that means UNKNOWN and accepts everything"
        );

        // A pre-`pid1starttime` entry: the field is simply absent from the body.
        let body =
            format!("name=h\npid=1\npid1={me}\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\n");
        let mut inst = parse(&body).expect("an older entry must still parse");
        assert_eq!(
            inst.pid1_starttime, 0,
            "an entry from before the field must read as UNKNOWN, not as a bogus pin"
        );
        assert_eq!(
            inst.live_pid1(),
            Some(me),
            "unknown must stay usable: refusing here would break every box already running \
             across an upgrade, which `is_alive` decided long before this field existed"
        );

        inst.record_pid1(me);
        assert_eq!(
            inst.pid1_starttime, real,
            "the sole writer must pin the pid it records"
        );
        assert_eq!(
            inst.live_pid1(),
            Some(me),
            "positive control: the pid we recorded, still itself, must resolve"
        );

        // The recycled shape: the NUMBER is alive and signalable, but it is not what we registered.
        inst.pid1_starttime = real + 1;
        assert_eq!(
            inst.live_pid1(),
            None,
            "a live pid whose start-time moved is a DIFFERENT process wearing that number"
        );

        inst.record_pid1(0);
        assert_eq!(
            inst.live_pid1(),
            None,
            "the pre-init window (`pid1: 0`) is not a pid: `kill(0, sig)` is the caller's own \
             process group and `/proc/0` does not exist"
        );

        // THE PIN THE HEALTH CHECKER HOLDS ON ITS LAUNCHER, asserted in both directions. The
        // checker keeps its launcher's pid for its whole life and resolves the box through it every
        // round; `pid_is_still` is what stops that number from answering about a stranger, and its
        // failure is the QUIET one in that loop, because a false mismatch stops checking a LIVE box.
        // So the match direction is asserted too: a predicate that answered `false` for everything
        // would satisfy the refusal on its own and silence every checker there is.
        assert!(
            pid_is_still(me, real),
            "a live pid with the start-time we recorded is still that process"
        );
        assert!(
            !pid_is_still(me, real + 1),
            "a live pid whose start-time moved is somebody else wearing the number"
        );
        assert!(
            pid_is_still(me, 0),
            "an unrecorded start-time is UNKNOWN, and unknown must not silence a checker"
        );

        // `cgroup_pid` is the most dangerous consumer of the three - `pause` freezes and `update`
        // WRITES limits into whatever cgroup it names - so pin its fallback CHOICE, not just that it
        // refuses: a stale pin must land on the supervisor (start-time pinned on the way out of the
        // registry), never on `0` and never on the number it just refused.
        inst.record_pid1(me);
        inst.pid = 424_242;
        assert_eq!(inst.cgroup_pid(), me, "a live, matching init is the answer");
        inst.pid1_starttime = real + 1;
        assert_eq!(
            inst.cgroup_pid(),
            424_242,
            "a stale pin falls back to the supervisor, so `pause`/`update` cannot act on a cgroup \
             read out of a stranger's /proc"
        );

        // The pin has to survive the wire, or every consumer reads UNKNOWN and the gate is decorative.
        inst.record_pid1(me);
        let round = parse(&encode(&inst)).expect("re-parse");
        assert_eq!(
            round.pid1_starttime, real,
            "the pin must survive encode/parse"
        );
        assert_eq!(round.live_pid1(), Some(me));
    }

    #[test]
    fn encode_parse_roundtrips_0_6_7_fields() {
        let inst = Instance {
            auto_remove: false,
            name: "rt".into(),
            pid: 7,
            pid1_recorded: 8,
            rootfs: "/r".into(),
            command: "sleep 1".into(),
            started: 1,
            starttime: 2,
            pid1_starttime: 0,
            ports: String::new(),
            volumes: String::new(),
            mounts: String::new(),
            pod: "stack".into(),
            workdir: String::new(),
            run_as: None,
            extra_gids: Vec::new(),
            egress: "pypi.org,files.pythonhosted.org".into(),
            bridges: "10.89.0.3/24@0,10.89.1.2/24@1".into(),
            log_driver: String::new(),
            landlock_rw: "/tmp,/data".into(),
            memory_max: Some(134_217_728),
            pids_max: Some(64),
            labels: String::new(),
            stop_signal: 0,
            stop_grace: 0,
            def_hash: String::new(),
            cap_drop_all: true,
            cap_drops: "12,13".into(),
            cap_adds: "10".into(),
            seccomp_mode: kern_isolation::SeccompFilter::Allowlist,
            no_new_privs: true,
            keep_groups: false,
            image: String::new(),
            image_id: String::new(),
            gpus: String::new(),
            timeout_s: 0,
            apparmor: String::new(),
            cap_recorded: true,
            aa_recorded: true,
            seccomp_recorded: true,
            posture_corrupt: false,
            cgroup: String::new(),
            cgroup_id: None,
            orphaned: false,
        };
        let got = parse(&encode(&inst)).expect("parse a well-formed entry");
        assert_eq!(got.pod, "stack");
        assert_eq!(got.egress, "pypi.org,files.pythonhosted.org");
        assert_eq!(got.bridges, "10.89.0.3/24@0,10.89.1.2/24@1");
        assert_eq!(got.landlock_rw, "/tmp,/data");
        assert_eq!(got.memory_max, Some(134_217_728));
        assert_eq!(got.pids_max, Some(64));
        // The box's capability spec round-trips: `exec` rebuilds it and must get the exact drop.
        assert!(
            got.cap_drop_all,
            "--cap-drop ALL must survive the round trip"
        );
        assert_eq!(got.cap_drops, "12,13", "extra dropped caps must survive");
        assert_eq!(got.cap_adds, "10", "kept (--cap-add) caps must survive");
        // The seccomp posture round-trips, so `exec` reproduces the box's filter (not a re-read env).
        assert_eq!(
            got.seccomp_mode,
            kern_isolation::SeccompFilter::Allowlist,
            "the seccomp mode must survive the round trip"
        );
        // A well-formed entry is recorded and not corrupt: `exec` proceeds.
        assert!(got.cap_recorded, "a written cap profile marks the record");
        assert!(!got.posture_corrupt, "a well-formed record is not corrupt");
        // an uncapped box round-trips to None (empty value), never Some(0)
        let uncapped = Instance {
            memory_max: None,
            pids_max: None,
            labels: String::new(),
            stop_signal: 0,
            stop_grace: 0,
            def_hash: String::new(),
            cap_drop_all: false,
            cap_drops: String::new(),
            cap_adds: String::new(),
            seccomp_mode: kern_isolation::SeccompFilter::Denylist,
            no_new_privs: true,
            keep_groups: false,
            image: String::new(),
            image_id: String::new(),
            gpus: String::new(),
            timeout_s: 0,
            apparmor: String::new(),
            cap_recorded: true,
            aa_recorded: true,
            seccomp_recorded: true,
            posture_corrupt: false,
            ..inst.clone()
        };
        let got2 = parse(&encode(&uncapped)).expect("parse");
        assert_eq!(got2.memory_max, None);
        assert_eq!(got2.pids_max, None);
        // an OLD entry with none of the new keys still parses (backward compatible), fields default
        let legacy = "name=old\npid=3\npid1=0\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\nports=\nvolumes=\npod=\n";
        let g = parse(legacy).expect("legacy entry still parses");
        assert!(g.egress.is_empty() && g.landlock_rw.is_empty());
        assert_eq!(g.memory_max, None);
        assert_eq!(g.pids_max, None);
        // No cap keys in a legacy entry: `exec` must rebuild `CapSpec::default()` (the dangerous
        // baseline), which is exactly how it behaved before the fields existed - no behaviour change
        // for a box started by an older kern still running across the upgrade.
        assert!(
            !g.cap_drop_all && g.cap_drops.is_empty() && g.cap_adds.is_empty(),
            "a legacy entry must default its cap fields, not invent a drop set"
        );
        // a corrupt line (e.g. a truncated write) is SKIPPED, not fatal: the box stays in the registry
        let corrupt = "name=surv\npid=9\nthis-line-has-no-equals\npod=stack\n";
        let s = parse(corrupt).expect("a corrupt line must not evaporate the whole entry");
        assert_eq!(s.name, "surv");
        assert_eq!(s.pid, 9);
        assert_eq!(s.pod, "stack");
    }

    // Registry-mutating tests all share ONE process-wide instances dir AND one pid
    // (`std::process::id()`), so a pid-keyed `find_ref` in one test can observe a box another test
    // registered under the same pid. Serialize them through this lock so each runs without a
    // concurrent same-pid registration racing it. (No dir wipe: a stale entry from a prior run is
    // inert - its pid belongs to a now-dead process, so `is_alive` skips it - and a developer's real
    // running boxes have different pids and are never touched.)
    static REG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    /// Registry tests resolve the claims/instances dir through `runtime_subdir`, which READS
    /// `$XDG_RUNTIME_DIR`. Other modules' tests (e.g. `runstats`) repoint that var - process-global -
    /// under [`crate::TEST_ENV_LOCK`]. Holding only `REG_LOCK` left the two uncoordinated: a concurrent
    /// env flip mid-test split the 16-thread contention test across two runtime dirs, so each half took
    /// its own `.lock` and BOTH "won" (flaky `claim_name_one_winner_under_contention`). Hold BOTH locks,
    /// always env-then-reg (one consistent order → no deadlock, since no path takes them reversed).
    fn reg_guard() -> (crate::EnvGuard, std::sync::MutexGuard<'static, ()>) {
        let env = crate::env_guard();
        let reg = REG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        (env, reg)
    }

    #[test]
    fn well_formed_entry_accepts_our_files_rejects_junk() {
        use std::ffi::OsStr;
        // `<name>-<pid>` - names may contain `-` `.` `_`, pid is the trailing digits.
        assert!(well_formed_entry(OsStr::new("web-42")));
        assert!(well_formed_entry(OsStr::new("my-box-12345")));
        assert!(well_formed_entry(OsStr::new("app.v2-7")));
        // Junk a same-user process might drop in the dir.
        assert!(!well_formed_entry(OsStr::new("web")));
        assert!(!well_formed_entry(OsStr::new("web-")));
        assert!(!well_formed_entry(OsStr::new("web-abc")));
        assert!(!well_formed_entry(OsStr::new("-42")));
        assert!(!well_formed_entry(OsStr::new("evil.tmp")));
    }

    /// The recorded cgroup path is what lets `list()` tell an ORPHANED box (supervisor dead, cgroup
    /// still populated) from an exited one. It must survive a round trip, and an entry written by an
    /// OLDER kern - no `cgroup=` line - must still load with an empty path (read as "no orphan signal",
    /// so liveness falls back to the supervisor pid), never vanish from the registry.
    /// `--rm` IS ON THE RECORD, so a `stop` that ends the box knows to leave nothing behind; a record
    /// written before the field reads as a box without `--rm`, as it was.
    #[test]
    fn auto_remove_roundtrips_and_an_older_entry_is_not_rm() {
        let body = "name=r\npid=7\npid1=8\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\nrm=1\n";
        let got = parse(body).expect("parse");
        assert!(got.auto_remove, "rm=1 must read as --rm");
        let wire = encode(&got);
        assert!(
            wire.contains("\nrm=1\n"),
            "rm must survive the round trip: {wire}"
        );
        assert!(parse(&wire).is_some_and(|i| i.auto_remove));
        let older = "name=o\npid=3\npid1=0\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\n";
        assert!(!parse(older).expect("an older entry loads").auto_remove);
        let off = parse(&wire.replace("\nrm=1\n", "\nrm=0\n")).expect("parse");
        assert!(!off.auto_remove);
    }

    /// The image's ID as the box started it survives the record, live and exited: what kern's
    /// Docker API reports for the container after a rebuild of its tag. An older record reads empty.
    #[test]
    fn image_id_roundtrips_and_an_older_entry_has_none() {
        let id = "sha256:3d64c51230e1b10fd74aee461bb85f0da9581e1bc432fa70abe43a1e92a664a9";
        let body = format!(
            "name=r\npid=7\npid1=8\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\nimage=a:1\nimageid={id}\n"
        );
        let got = parse(&body).expect("parse");
        assert_eq!(got.image_id, id);
        assert_eq!(
            parse(&encode(&got)).map(|i| i.image_id),
            Some(id.to_string())
        );
        let older = "name=o\npid=3\npid1=0\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\n";
        assert_eq!(parse(older).map(|i| i.image_id), Some(String::new()));
    }

    #[test]
    fn cgroup_field_roundtrips_and_an_older_entry_defaults_empty() {
        let body = "name=cg\npid=7\npid1=8\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\ncgroup=/sys/fs/cgroup/kern.slice/kern-box-cg-9\ncgroupid=42:1337\n";
        let got = parse(body).expect("parse");
        assert_eq!(got.cgroup, "/sys/fs/cgroup/kern.slice/kern-box-cg-9");
        assert_eq!(
            got.cgroup_id,
            Some((42, 1337)),
            "the (dev, ino) identity must parse"
        );
        assert!(
            !got.orphaned,
            "a freshly parsed record carries no liveness verdict"
        );
        let wire = encode(&got);
        assert!(
            wire.contains("cgroup=/sys/fs/cgroup/kern.slice/kern-box-cg-9\n"),
            "the cgroup field must survive the round trip; encoded: {wire}"
        );
        assert!(
            wire.contains("cgroupid=42:1337\n"),
            "the cgroup identity must survive the round trip; encoded: {wire}"
        );
        // An older entry (no cgroup/cgroupid lines) still loads, with empty path and no identity.
        let older = "name=old\npid=3\npid1=0\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\n";
        let g = parse(older).expect("an older entry must still load");
        assert_eq!(
            g.cgroup, "",
            "a missing cgroup line reads as empty, not garbage"
        );
        assert_eq!(g.cgroup_id, None, "a missing identity line reads as None");
        // A malformed identity must not panic and must read as None (fail closed: unidentifiable).
        let bad = "name=b\npid=3\npid1=0\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\ncgroupid=not:a:number\n";
        assert_eq!(
            parse(bad).expect("still parses").cgroup_id,
            None,
            "a malformed cgroupid must be None, not a partial parse"
        );
    }

    /// A detached box whose SUPERVISOR was SIGKILL'd but whose PID 1 / `-p` forwarder outlived it must
    /// stay VISIBLE and reapable, not vanish from the registry while it still holds a host port bound.
    /// `load_live` decides this from the RECORDED cgroup, so the state is FABRICATED deterministically -
    /// a dead supervisor pid plus a `cgroup.events` file - rather than by racing a real SIGKILL. When
    /// the cgroup later reads empty, the record is pruned (exited).
    #[test]
    fn an_orphaned_box_stays_visible_and_an_exited_one_is_pruned() {
        let _g = reg_guard();
        // A stand-in cgroup: `cgroup_populated` only reads `<dir>/cgroup.events`, so a plain file is
        // a faithful substitute for a real cgroup with a live process in it.
        let cg = std::env::temp_dir().join(format!("kern-orph-cg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&cg);
        fs::create_dir_all(&cg).expect("cg dir");
        fs::write(cg.join("cgroup.events"), "populated 1\nfrozen 0\n").expect("events");
        // The record must carry the dir's REAL (dev, ino): liveness now confirms identity, not just
        // the path, so a fabricated cgroup needs its true identity or it reads as a stranger's.
        let (dev, ino) = cgroup_identity(&cg.to_string_lossy()).expect("stat cg");
        // A supervisor pid that CANNOT be alive (above any kernel pid_max), so `is_alive` is false.
        let dead_pid: i32 = 0x3FFF_FFFF;
        let name = format!("orph-{}", std::process::id());
        let d = dir().expect("registry dir");
        let entry = d.join(format!("{name}-{dead_pid}"));
        let body = format!(
            "name={name}\npid={dead_pid}\npid1=0\nrootfs=/r\ncommand=sleep\nstarted=1\nstarttime=2\ncgroup={}\ncgroupid={dev}:{ino}\n",
            cg.display()
        );
        fs::write(&entry, &body).expect("write entry");
        // POPULATED cgroup + dead supervisor ⇒ orphaned, KEPT (not pruned).
        let got = find(&name).expect("an orphaned box must stay visible, not be pruned");
        assert!(
            got.orphaned,
            "dead supervisor + populated cgroup ⇒ orphaned"
        );
        assert_eq!(got.cgroup, cg.to_string_lossy());
        assert!(
            entry.exists(),
            "an orphaned entry must NOT be pruned from disk"
        );
        // Now the cgroup reads EMPTY ⇒ exited ⇒ `find` prunes the stale record.
        fs::write(cg.join("cgroup.events"), "populated 0\nfrozen 0\n").expect("events empty");
        assert!(
            find(&name).is_none(),
            "an empty-cgroup dead-supervisor box is exited and must be pruned"
        );
        assert!(
            !entry.exists(),
            "the exited record must be pruned from disk"
        );
        let _ = fs::remove_dir_all(&cg);
    }

    /// What systemd left of a box is ended and seen to end: with a cgroup of its own, here one that is gone, or without. One
    /// that ended by itself is nothing to end.
    #[test]
    fn what_a_stopped_unit_leaves_is_ended() {
        for cgroup in ["", "/sys/fs/cgroup/kern-no-such-box"] {
            let mut child = std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .expect("sleep");
            let mut inst = parse(
                "name=left-behind\npid=1073741821\npid1=0\nrootfs=/r\ncommand=sleep\nstarted=1\nstarttime=2\n",
            )
            .expect("a record");
            inst.cgroup = cgroup.to_string();
            inst.cgroup_id = (!cgroup.is_empty()).then_some((1, 1));
            inst.record_pid1(i32::try_from(child.id()).expect("pid"));
            assert!(inst.live_pid1().is_some(), "it runs");
            assert!(end_left_behind(&inst), "ended");
            let status = child.wait().expect("wait");
            assert_eq!(
                std::os::unix::process::ExitStatusExt::signal(&status),
                Some(libc::SIGKILL)
            );
            assert!(end_left_behind(&inst), "nothing is left");
        }
    }

    /// A box whose supervisor was SIGKILLed leaves its sidecars; the prune that finds the exited
    /// record drops them too, by its own name and pid, and leaves another box's alone.
    #[test]
    fn an_exited_record_takes_its_sidecars_with_it() {
        let _g = reg_guard();
        let dead_pid: i32 = 0x3FFF_FFFE;
        let name = format!("sidecar-{}", std::process::id());
        let d = dir().expect("registry dir");
        let entry = d.join(format!("{name}-{dead_pid}"));
        fs::write(
            &entry,
            format!("name={name}\npid={dead_pid}\npid1=0\nrootfs=/r\ncommand=sleep\nstarted=1\nstarttime=2\n"),
        )
        .expect("write entry");
        set_box_env(&name, dead_pid, &[("K".into(), "v".into())]);
        set_health(&name, dead_pid, "healthy");
        // Another box's sidecar, same name and another pid: not this record's.
        set_box_env(&name, dead_pid - 1, &[("K".into(), "other".into())]);
        assert!(!box_env(&name, dead_pid).is_empty() && !health_of(&name, dead_pid).is_empty());
        assert!(find(&name).is_none(), "the exited record is pruned");
        assert!(
            box_env(&name, dead_pid).is_empty(),
            "its env sidecar outlived it"
        );
        assert!(
            health_of(&name, dead_pid).is_empty(),
            "its health sidecar outlived it"
        );
        assert_eq!(
            box_env(&name, dead_pid - 1),
            vec![("K".to_string(), "other".to_string())],
            "another box's sidecar was touched"
        );
        clear_box_env(&name, dead_pid - 1);
    }

    /// `probe_cgroup` must split "definitely gone" (`ENOENT`) from "resolved" - the errno classification
    /// that keeps a transient failure (fd exhaustion) from reading as absence and pruning a live record.
    /// The transient branch (`EMFILE`) is fabricated at the shell level (`ulimit -n`); here we pin the
    /// two deterministic ends and that a dead-supervisor box over an ABSENT cgroup reads as `Exited`.
    #[test]
    fn probe_cgroup_splits_gone_from_resolved() {
        // A path that cannot exist ⇒ Gone (never Unknown).
        assert!(
            matches!(
                probe_cgroup("/sys/fs/cgroup/kern.slice/kern-box-nope-does-not-exist-999999"),
                Probe::Gone
            ),
            "an absent cgroup path must classify as Gone"
        );
        // A real directory ⇒ Id with its (dev, ino).
        let tmp = std::env::temp_dir();
        assert!(
            matches!(probe_cgroup(&tmp.to_string_lossy()), Probe::Id(_)),
            "an existing directory must classify as Id"
        );
        // cgroup_liveness over a recorded-but-absent cgroup with an identity ⇒ Exited (prunable).
        assert!(matches!(
            cgroup_liveness(
                "/sys/fs/cgroup/kern.slice/kern-box-nope-x-999999",
                Some((1, 2))
            ),
            Liveness::Exited
        ));
        // No recorded identity ⇒ Exited (fail closed, never reap-by-path).
        assert!(matches!(
            cgroup_liveness("/some/path", None),
            Liveness::Exited
        ));
    }

    /// The PID-reuse collision that test named: a box's `kern-box-<name>-<pid>` path is recreated -
    /// by a LATER box after a pid recycled the leaf - as a DIFFERENT cgroup (different inode). The stale
    /// record still points at that path, and the path IS populated (by the stranger's processes). Path
    /// alone would read the box as orphaned and `cgroup.kill` would SIGKILL the wrong box. The `(dev,
    /// ino)` identity closes it: a mismatched inode reads as exited (pruned, not reaped), and a direct
    /// `reap_orphan` refuses to kill. Fabricated deterministically - a populated dir plus a record whose
    /// recorded identity is DELIBERATELY wrong - rather than by racing a real pid recycle.
    #[test]
    fn a_recycled_cgroup_path_is_not_reaped_when_its_identity_changed() {
        let _g = reg_guard();
        let cg = std::env::temp_dir().join(format!("kern-orph-id-{}", std::process::id()));
        let _ = fs::remove_dir_all(&cg);
        fs::create_dir_all(&cg).expect("cg dir");
        // Populated, as a stranger's live cgroup would be.
        fs::write(cg.join("cgroup.events"), "populated 1\nfrozen 0\n").expect("events");
        let (dev, real_ino) = cgroup_identity(&cg.to_string_lossy()).expect("stat cg");
        // The record's recorded inode is DELIBERATELY wrong (what the ORIGINAL box's cgroup had).
        let stale_ino = real_ino.wrapping_add(1);
        let dead_pid: i32 = 0x3FFF_FFFE;
        let name = format!("orphid-{}", std::process::id());
        let d = dir().expect("registry dir");
        let entry = d.join(format!("{name}-{dead_pid}"));
        let body = format!(
            "name={name}\npid={dead_pid}\npid1=0\nrootfs=/r\ncommand=sleep\nstarted=1\nstarttime=2\ncgroup={}\ncgroupid={dev}:{stale_ino}\n",
            cg.display()
        );
        fs::write(&entry, &body).expect("write entry");
        // Populated path, but the identity no longer matches ⇒ this box is GONE, not orphaned ⇒ pruned.
        assert!(
            find(&name).is_none(),
            "a populated path with a changed identity must read as exited, never as this box orphaned"
        );
        // And a direct reap must REFUSE to kill (nothing of ours is there). Rebuild the instance and
        // call `reap_orphan`: it must return false and touch no `cgroup.kill` in the stranger's dir.
        fs::write(&entry, &body).expect("rewrite entry"); // `find` above pruned it; restore for the direct call
        let inst = parse(&body).expect("parse");
        assert_eq!(inst.cgroup_id, Some((dev, stale_ino)));
        assert!(
            !reap_orphan(&inst),
            "reap_orphan must NOT kill a cgroup whose identity differs from the record"
        );
        assert!(
            !cg.join("cgroup.kill").exists(),
            "the identity-mismatched reap must not have created/written cgroup.kill"
        );
        let _ = fs::remove_dir_all(&cg);
    }

    #[test]
    fn exit_key_bracketed_matches_pod_and_name_across_tokens() {
        // `compose down` reaps `<pod>-<*any token*>-<name>` for a box it stops. It must match every
        // token of THAT box, and NOT a different box of the same stack (the concurrent-run leak the
        // final pass flagged).
        let p = "myapp-"; // pod prefix
        let s = "-migrate"; // -<name>
        assert!(exit_key_bracketed("myapp-tokenA-migrate", p, s));
        assert!(exit_key_bracketed("myapp-99-123456789-migrate", p, s)); // real token shape
                                                                         // A DIFFERENT box of the same stack must NOT match - this is the fix.
        assert!(!exit_key_bracketed("myapp-tokenA-other", p, s));
        // A different stack must not match.
        assert!(!exit_key_bracketed("otherapp-tokenA-migrate", p, s));
        // Length guard: prefix and suffix must not overlap on a too-short name.
        assert!(!exit_key_bracketed("myapp-migrate", "myapp-", "-migrate")); // no token between → too short to bracket
        assert!(!exit_key_bracketed("x", "myapp-", "-migrate"));
    }

    #[test]
    fn is_paused_false_when_no_cgroup() {
        // An impossible pid has no /proc/<pid>/cgroup → no box cgroup → not paused (safe default,
        // so a box whose freeze state can't be read never shows a spurious "paused").
        assert!(!is_paused(i32::MAX));
    }

    #[test]
    fn claim_name_excludes_second_starter_and_releases_on_drop() {
        let _g = reg_guard();
        let name = format!("clm-{}", std::process::id());
        let c1 = claim_name(&name).unwrap();
        assert!(c1.is_some(), "first claim must win");
        // It runs no image and says so: a claim that says nothing is an older kern's, of any image.
        let said = on_the_way(Path::new("/nonexistent"));
        let mine = said.iter().find(|(n, _)| *n == name).unwrap();
        assert_eq!(mine.1, ["-"]);
        // While held, a second start of the same name is refused.
        assert!(claim_name(&name).unwrap().is_none());
        drop(c1);
        // Released → the name is claimable again (and the file is gone).
        let c2 = claim_name(&name).unwrap();
        assert!(c2.is_some(), "claim must be reusable after release");
    }

    #[test]
    fn find_ref_resolves_name_then_pid_name_wins() {
        let _g = reg_guard();
        let pid = std::process::id() as i32; // THIS process is alive → is_alive true
        let mk = |name: &str, p: i32| {
            register(&Instance {
                auto_remove: false,
                name: name.to_string(),
                pid: p,
                pid1_recorded: 0,
                rootfs: String::new(),
                command: String::new(),
                started: 1,
                starttime: proc_starttime(pid),
                pid1_starttime: 0,
                ports: String::new(),
                volumes: String::new(),
                mounts: String::new(),
                pod: String::new(),
                workdir: String::new(),
                run_as: None,
                extra_gids: Vec::new(),
                egress: String::new(),
                bridges: String::new(),
                log_driver: String::new(),
                landlock_rw: String::new(),
                memory_max: None,
                pids_max: None,
                labels: String::new(),
                stop_signal: 0,
                stop_grace: 0,
                def_hash: String::new(),
                cap_drop_all: false,
                cap_drops: String::new(),
                cap_adds: String::new(),
                seccomp_mode: kern_isolation::SeccompFilter::Denylist,
                no_new_privs: true,
                keep_groups: false,
                image: String::new(),
                image_id: String::new(),
                gpus: String::new(),
                timeout_s: 0,
                apparmor: String::new(),
                cap_recorded: true,
                aa_recorded: true,
                seccomp_recorded: true,
                posture_corrupt: false,
                cgroup: String::new(),
                cgroup_id: None,
                orphaned: false,
            })
            .unwrap()
        };
        let uniq = format!("fr-{pid}");
        let p1 = mk(&uniq, pid);
        // by NAME: resolves to exactly our box (unique name - deterministic).
        assert_eq!(find_ref(&uniq).map(|i| i.name), Some(uniq.clone()));
        // by PID: a numeric ref resolves via the pid branch to a LIVE box with this pid. Under the
        // test harness every test shares THIS process's pid, so a concurrent test's box may be the one
        // returned - assert the resolved box carries the queried pid, not that it's our exact name.
        // (The name-resolution and name-wins properties below use unique names and stay exact.)
        assert_eq!(find_ref(&pid.to_string()).map(|i| i.pid), Some(pid));
        // an unknown name and a non-existent pid both miss.
        assert!(find_ref("no-such-box-xyz").is_none());
        assert!(find_ref("2147483647").is_none()); // i32::MAX - no such pid
                                                   // NAME WINS: a box literally named after a NUMBER resolves by that NAME (via `find`), never
                                                   // via the pid branch - so a numeric name can't be shadowed by a coincidental pid.
        let numname = format!("{}", pid.wrapping_add(1)); // a name that looks like a (different) pid
        let p2 = mk(&numname, pid);
        assert_eq!(find_ref(&numname).map(|i| i.name), Some(numname.clone()));
        unregister(&p1);
        unregister(&p2);
    }

    /// `rename` must be all-or-nothing: either the box answers to the new name, or nothing changed.
    ///
    /// The displayed name comes from the `name=` field INSIDE the entry body (`load_live` -> `parse`),
    /// not from the file name. `rename` renamed the FILE with `?` and rewrote the BODY with a
    /// discarded result, so a failed rewrite left the file called `<new>-<pid>` while the body still
    /// said `<old>` - and returned `Ok`. The user is told the rename worked and `kern ps` keeps
    /// showing the old name, with the two halves of the registry entry disagreeing about the box's
    /// identity.
    ///
    /// The failure is forced deterministically rather than waited for: `atomic_rewrite` stages through
    /// `.rename-<our-pid>-<box-pid>.tmp` in the registry directory, so pre-planting that path as a
    /// DIRECTORY makes its `fs::write` fail `EISDIR` on every filesystem.
    #[test]
    fn rename_is_all_or_nothing_when_the_body_cannot_be_rewritten() {
        let _g = reg_guard();
        let pid = std::process::id() as i32; // this process is alive, so the entry is "live"
        let old = format!("rn-old-{pid}");
        let new = format!("rn-new-{pid}");
        let path = register(&Instance {
            auto_remove: false,
            name: old.clone(),
            pid,
            pid1_recorded: 0,
            rootfs: String::new(),
            command: String::new(),
            started: 1,
            starttime: proc_starttime(pid),
            pid1_starttime: 0,
            ports: String::new(),
            volumes: String::new(),
            mounts: String::new(),
            pod: String::new(),
            workdir: String::new(),
            run_as: None,
            extra_gids: Vec::new(),
            egress: String::new(),
            bridges: String::new(),
            log_driver: String::new(),
            landlock_rw: String::new(),
            memory_max: None,
            pids_max: None,
            labels: String::new(),
            stop_signal: 0,
            stop_grace: 0,
            def_hash: String::new(),
            cap_drop_all: false,
            cap_drops: String::new(),
            cap_adds: String::new(),
            seccomp_mode: kern_isolation::SeccompFilter::Denylist,
            no_new_privs: true,
            keep_groups: false,
            image: String::new(),
            image_id: String::new(),
            gpus: String::new(),
            timeout_s: 0,
            apparmor: String::new(),
            cap_recorded: true,
            aa_recorded: true,
            seccomp_recorded: true,
            posture_corrupt: false,
            cgroup: String::new(),
            cgroup_id: None,
            orphaned: false,
        })
        .expect("register the box under its original name");
        let d = dir().expect("registry dir");
        let blocker = d.join(format!(".rename-{}-{pid}.tmp", std::process::id()));
        std::fs::create_dir_all(&blocker).expect("plant the staging path as a directory");

        let outcome = rename(&old, &new, pid);
        let by_new = find_ref(&new).map(|i| i.name);
        let by_old = find_ref(&old).map(|i| i.name);

        let _ = std::fs::remove_dir_all(&blocker);
        unregister(&path);
        unregister(&d.join(format!("{new}-{pid}")));
        unregister(&d.join(format!("{old}-{pid}")));

        if outcome.is_ok() {
            assert_eq!(
                by_new.as_deref(),
                Some(new.as_str()),
                "rename reported success, so the box must answer to '{new}'"
            );
            assert!(
                by_old.is_none(),
                "rename reported success, so '{old}' must no longer resolve"
            );
        } else {
            assert_eq!(
                by_old.as_deref(),
                Some(old.as_str()),
                "rename failed, so the registry must be exactly as it was: the box still '{old}'"
            );
            assert!(
                by_new.is_none(),
                "rename failed, so '{new}' must not resolve to anything"
            );
        }
    }

    #[test]
    fn claim_name_refuses_a_live_registered_box() {
        let _g = reg_guard();
        // The registry re-check lives INSIDE claim_name (under its lock): a box that registered and
        // released its claim must still make a fresh claim fail - for EVERY caller, by construction.
        let name = format!("clm-reg-{}", std::process::id());
        let pid = std::process::id() as i32;
        let path = register(&Instance {
            auto_remove: false,
            name: name.clone(),
            pid,
            pid1_recorded: 0,
            rootfs: String::new(),
            command: String::new(),
            started: 1,
            starttime: proc_starttime(pid),
            pid1_starttime: 0,
            ports: String::new(),
            volumes: String::new(),
            mounts: String::new(),
            pod: String::new(),
            workdir: String::new(),
            run_as: None,
            extra_gids: Vec::new(),
            egress: String::new(),
            bridges: String::new(),
            log_driver: String::new(),
            landlock_rw: String::new(),
            memory_max: None,
            pids_max: None,
            labels: String::new(),
            stop_signal: 0,
            stop_grace: 0,
            def_hash: String::new(),
            cap_drop_all: false,
            cap_drops: String::new(),
            cap_adds: String::new(),
            seccomp_mode: kern_isolation::SeccompFilter::Denylist,
            no_new_privs: true,
            keep_groups: false,
            image: String::new(),
            image_id: String::new(),
            gpus: String::new(),
            timeout_s: 0,
            apparmor: String::new(),
            cap_recorded: true,
            aa_recorded: true,
            seccomp_recorded: true,
            posture_corrupt: false,
            cgroup: String::new(),
            cgroup_id: None,
            orphaned: false,
        })
        .unwrap();
        let got = claim_name(&name).unwrap();
        unregister(&path);
        assert!(got.is_none(), "a live registered box must refuse the claim");
    }

    #[test]
    fn claim_name_takes_over_stale_and_malformed_claims() {
        let _g = reg_guard();
        // A claimant pid that can't exist (> kernel pid_max) → dead → stale → taken over.
        let name = format!("clm-stale-{}", std::process::id());
        let d = claims_dir().unwrap();
        fs::write(d.join(&name), "999999999 1\n").unwrap();
        assert!(claim_name(&name).unwrap().is_some());
        // A malformed body is treated as stale too (never wedges the name forever).
        let name2 = format!("clm-junk-{}", std::process::id());
        fs::write(d.join(&name2), "not a claim\n").unwrap();
        assert!(claim_name(&name2).unwrap().is_some());
    }

    #[test]
    fn claim_name_one_winner_under_contention() {
        let _g = crate::env_guard();
        let _g = reg_guard();
        // The E5 race: N concurrent starts of the SAME name - exactly one may win. Threads each
        // open their own lock fd (flock is per-open-file-description, so they do exclude each other).
        let name = format!("clm-race-{}", std::process::id());
        let wins: Vec<Option<NameClaim>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    s.spawn(|| {
                        let _g = crate::env_guard_inherited();
                        claim_name(&name).ok().flatten()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(
            wins.iter().filter(|w| w.is_some()).count(),
            1,
            "exactly one of 16 concurrent same-name claims must win"
        );
    }

    #[test]
    fn claim_name_capped_enforces_the_fleet_ceiling_atomically() {
        let _g = reg_guard();
        // The ceiling is a GLOBAL count, so unique names do not isolate it the way the other claim
        // tests are isolated - point the runtime dir at a fresh temp so the count sees ONLY this test's
        // claims. `reg_guard` holds `TEST_ENV_LOCK`, so no other test flips `XDG_RUNTIME_DIR` meanwhile.
        let prev = crate::global_env("XDG_RUNTIME_DIR");
        let tmp = std::env::temp_dir().join(format!("kern-fleet-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        crate::set_global_env("XDG_RUNTIME_DIR", &tmp);

        // A binder that asserts the outcome is a live claim and hands back the guard (kept alive so its
        // claim keeps counting). Panicking here is a TEST assertion, not production code.
        let claim_ok = |name: &str, max: Option<usize>| -> NameClaim {
            match claim_name_capped(name, max, "").expect("runtime dir is writable") {
                StartOutcome::Claimed(c) => c,
                StartOutcome::NameBusy => panic!("'{name}' unexpectedly busy"),
                StartOutcome::FleetFull { live, max } => {
                    panic!("'{name}' refused: fleet {live}/{max:?}")
                }
            }
        };

        // max = 2: two claims fit, the third is refused with the exact numbers, and the refusal is
        // atomic with the count (the third could not have slipped in before the second's claim landed).
        let c1 = claim_ok("a", Some(2));
        let c2 = claim_ok("b", Some(2));
        match claim_name_capped("c", Some(2), "").unwrap() {
            StartOutcome::FleetFull { live, max } => {
                assert_eq!((live, max), (2, 2), "third claim must see the full fleet");
            }
            _ => panic!("third claim over the ceiling must be FleetFull"),
        }
        // Releasing one frees exactly one slot (the count is self-healing on the claim file's removal).
        drop(c1);
        let c3 = claim_ok("c", Some(2));
        // An uncapped claim is never fleet-refused, whatever the count.
        let c4 = claim_ok("d", None);

        drop(c2);
        drop(c3);
        drop(c4);
        let _ = fs::remove_dir_all(&tmp);
        match prev {
            Some(v) => crate::set_global_env("XDG_RUNTIME_DIR", v),
            None => crate::unset_global_env("XDG_RUNTIME_DIR"),
        }
    }

    #[test]
    fn parse_reads_volumes_and_tolerates_older_entries() {
        let _g = reg_guard();
        // A full entry round-trips the volumes and pod fields.
        let full = "name=web\npid=42\npid1=7\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\nports=\nvolumes=data,cache\npod=myapp\n";
        let i = parse(full).unwrap();
        assert_eq!(i.name, "web");
        assert_eq!(i.volumes, "data,cache");
        assert_eq!(i.pod, "myapp");
        // An OLDER entry with no `volumes=`/`pod=` line still parses (fields default to empty) - the
        // wire format is append-only, so a box registered by a previous kern version is never dropped.
        let old = "name=web\npid=42\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\nports=\n";
        let oi = parse(old).unwrap();
        assert_eq!(oi.volumes, "");
        assert_eq!(oi.pod, "");
        // ...but its capability posture is UNKNOWABLE: no `capdropall` line means `exec` must refuse
        // rather than guess a baseline. The record still parses (the box stays visible to `ps`/`stop`);
        // only `exec` gates on `cap_recorded`. The seccomp mode defaults to the provable denylist.
        assert!(
            !oi.cap_recorded,
            "an entry with no cap fields must be marked unrecorded, so exec refuses"
        );
        assert!(!oi.posture_corrupt, "absent is not corrupt");
        assert_eq!(
            oi.seccomp_mode,
            kern_isolation::SeccompFilter::Denylist,
            "a box that recorded no mode ran the denylist (the allowlist did not exist for it)"
        );
    }

    #[test]
    fn a_malformed_posture_field_is_flagged_corrupt_never_silently_defaulted() {
        // The record is present (has `capdropall`) so it is NOT "absent", but each posture field is
        // malformed in turn. Each must set `posture_corrupt` so `exec` refuses - a garbage token must
        // never be dropped into a LESS restrictive posture (fewer drops, or a fallback filter mode).
        let base = "name=b\npid=1\nrootfs=/r\ncommand=sh\nstarted=1\nstarttime=2\n";
        // capdropall neither 0 nor 1
        let bad_all = parse(&format!("{base}capdropall=2\ncapdrops=\ncapadds=\n")).unwrap();
        assert!(
            bad_all.cap_recorded && bad_all.posture_corrupt,
            "capdropall=2"
        );
        // a non-numeric token in the DROP list (the dangerous side: dropping it → less dropped)
        let bad_drop = parse(&format!("{base}capdropall=0\ncapdrops=12,x,13\ncapadds=\n")).unwrap();
        assert!(bad_drop.posture_corrupt, "non-numeric cap in capdrops");
        // a non-numeric token in the ADD list
        let bad_add = parse(&format!("{base}capdropall=0\ncapdrops=\ncapadds=nope\n")).unwrap();
        assert!(bad_add.posture_corrupt, "non-numeric cap in capadds");
        // an unrecognised seccomp mode
        let bad_mode = parse(&format!(
            "{base}capdropall=0\ncapdrops=\ncapadds=\nseccompmode=wat\n"
        ))
        .unwrap();
        assert!(bad_mode.posture_corrupt, "unknown seccompmode token");
        // TRUNCATED after `capdropall`: the drops that follow were cut (a `SIGKILL` mid-write, or a
        // fabricated partial record). Reconstructing a posture from `capdropall` alone would silently
        // lose the drops, so a record with `capdropall` but MISSING `capdrops`/`capadds` is corrupt.
        let cut_after_all = parse(&format!("{base}capdropall=0\n")).unwrap();
        assert!(
            cut_after_all.cap_recorded && cut_after_all.posture_corrupt,
            "capdropall present but capdrops/capadds missing = truncated"
        );
        let cut_mid = parse(&format!("{base}capdropall=0\ncapdrops=12,13\n")).unwrap();
        assert!(
            cut_mid.posture_corrupt,
            "capdropall+capdrops present but capadds missing = truncated"
        );
        // A box from BEFORE `seccompmode` existed - capdropall+capdrops+capadds, no seccompmode line - is
        // NOT corrupt: the absent mode is the provable denylist default, and that box actually ran it.
        let old_box = parse(&format!("{base}capdropall=1\ncapdrops=12,13\ncapadds=10\n")).unwrap();
        assert!(
            old_box.cap_recorded && !old_box.posture_corrupt,
            "a pre-seccompmode box (all cap fields, no seccompmode) is valid"
        );
        assert_eq!(
            old_box.seccomp_mode,
            kern_isolation::SeccompFilter::Denylist
        );
        // a WELL-FORMED record with every posture field present is neither absent nor corrupt.
        let ok = parse(&format!(
            "{base}capdropall=1\ncapdrops=12,13\ncapadds=10\nseccompmode=allowlist\n"
        ))
        .unwrap();
        assert!(ok.cap_recorded && !ok.posture_corrupt);
        assert_eq!(ok.seccomp_mode, kern_isolation::SeccompFilter::Allowlist);
    }

    #[test]
    fn the_inverted_guard_refuses_by_default_and_allows_only_box_data() {
        // INVERTED DEFAULT (pure path half): under the registry root, refuse EVERYTHING except a
        // box-data child, so a new child (as `runstats` was) is non-mountable by omission. Also refuse
        // the root itself and any ancestor that drags it in; leave siblings and unrelated paths alone.
        let root = Path::new("/run/user/1000/kern");
        let refuse = |p: &str| mount_refused_by_path(Path::new(p), root);

        // authoritative dirs, a record inside one, an UNKNOWN future child, and the runstats FILE → all
        // refused by omission (none is a box-data child).
        assert_eq!(refuse("/run/user/1000/kern/instances"), Some(true));
        assert_eq!(refuse("/run/user/1000/kern/instances/victim-9"), Some(true));
        assert_eq!(refuse("/run/user/1000/kern/health"), Some(true));
        assert_eq!(refuse("/run/user/1000/kern/pods/shop/holder"), Some(true));
        assert_eq!(refuse("/run/user/1000/kern/runstats"), Some(true));
        assert_eq!(refuse("/run/user/1000/kern/some_future_child"), Some(true));
        // the root itself, and an ANCESTOR that contains it → refused.
        assert_eq!(refuse("/run/user/1000/kern"), Some(true));
        assert_eq!(refuse("/run/user/1000"), Some(true));
        assert_eq!(refuse("/run/user"), Some(true));
        // BOX_DATA children (and paths inside them) → ALLOWED.
        assert_eq!(refuse("/run/user/1000/kern/logs"), Some(false));
        assert_eq!(
            refuse("/run/user/1000/kern/scratch/box-1/upper"),
            Some(false)
        );
        // a SIBLING sharing a name prefix, and unrelated paths → no path overlap (identity check next).
        assert_eq!(refuse("/run/user/1000/kern-other"), None);
        assert_eq!(refuse("/tmp/project"), None);
    }
}

#[cfg(test)]
mod sweep_key_tests {
    use super::{log_key, sidecar_key};

    /// Every file the log pump can leave behind maps back to the box key that owns it.
    ///
    /// THE LIST IS THE POINT. The sweep deletes a file only when it can name the box it belongs to,
    /// so a shape missing here is not an error, it is a file that lives forever: before the time
    /// index existed the sweep knew `<key>.log` and nothing else, and both the rotated generation
    /// and the index accumulated in `$XDG_RUNTIME_DIR` with nothing reporting it. Each row below is a
    /// file the pump or a rotation actually writes.
    #[test]
    fn every_shape_the_log_pump_writes_maps_back_to_its_box() {
        for f in [
            "web-1234.log",
            "web-1234.log.1",
            "web-1234.log.idx",
            "web-1234.log.1.idx",
            "web-1234.log.streams",
        ] {
            assert_eq!(log_key(f), Some("web-1234"), "{f}");
        }
        // A name with dots in it is still one key: only a run of DIGITS after `.log` is a generation.
        assert_eq!(log_key("a.b.c-7.log.idx"), Some("a.b.c-7"));
        // Not this directory's business: left alone rather than force-removed.
        assert_eq!(log_key("web-1234"), None);
        assert_eq!(log_key("notes.txt"), None);
        assert_eq!(log_key("web-1234.logged"), None);

        // The health AND env dirs are keyed by the whole name, and a stray log in either is not
        // such a key. Both sweeps call this one function: `env` spent a release outside `prune`
        // while the helper was named as if it belonged to health alone.
        assert_eq!(sidecar_key("web-1234"), Some("web-1234"));
        assert_eq!(sidecar_key("web-1234.log"), None);
    }
}

#[cfg(test)]
mod box_env_tests {
    /// THE BOX'S ENVIRONMENT MUST ROUND-TRIP EXACTLY, because `kern exec` and the health probe run
    /// on what comes back. It is NUL-separated for the reason `execve` is: a value may contain `=`,
    /// spaces, quotes and newlines, and any line-based encoding would split one of them.
    ///
    /// MEASURED failure this replaces: `/proc/<pid1>/environ` is unreadable for a workload running
    /// as a non-root user (owned by its mapped uid, and the read needs `CAP_SYS_PTRACE` in the box's
    /// user namespace, which the box has dropped), so `kern exec` ran with a bare `PATH` and the
    /// image's own `HEALTHCHECK` reported a working service UNHEALTHY.
    #[test]
    fn a_recorded_environment_survives_every_shape_a_value_can_take() {
        let _g = crate::env_guard();
        let name = format!("kern-envtest-{}", std::process::id());
        // A LIVE PID, and the fake one it replaces cost a false red. This writes into the developer's
        // real runtime dir, and any concurrent kern invocation is entitled to prune a record whose pid
        // is dead: a battery running boxes in another terminal pruned this one between the write and the
        // read, so the suite reported a product defect that was its own housekeeping. Serial CI never
        // saw it. This process's own pid is alive for the whole test, so there is nothing to prune.
        let pid = std::process::id() as i32;
        let env: Vec<(String, String)> = vec![
            ("PATH".into(), "/opt/rabbitmq/sbin:/usr/bin".into()),
            // A value carrying the separator of any line-based format.
            ("MOTD".into(), "line one\nline two".into()),
            // A value carrying `=`, which a naive `split('=')` would truncate.
            ("EQ".into(), "a=b=c".into()),
            ("SPACED".into(), "two words".into()),
            ("EMPTY".into(), String::new()),
        ];
        super::set_box_env(&name, pid, &env);
        assert_eq!(super::box_env(&name, pid), env);

        // A pair that cannot round-trip is DROPPED, not written as something else: a key with `=`
        // would read back as a different variable, and a NUL cannot survive the separator.
        let bad: Vec<(String, String)> = vec![
            (String::new(), "no key".into()),
            ("HAS=EQ".into(), "v".into()),
            ("NUL\0KEY".into(), "v".into()),
            ("K".into(), "NUL\0VALUE".into()),
            ("GOOD".into(), "kept".into()),
        ];
        super::set_box_env(&name, pid, &bad);
        assert_eq!(
            super::box_env(&name, pid),
            vec![("GOOD".to_string(), "kept".to_string())]
        );

        // Owner-only: it carries whatever the file's `environment:` block carried.
        if let Ok(d) = super::env_dir() {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(m) = std::fs::metadata(d.join(format!("{name}-{pid}"))) {
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
            }
        }

        // Cleared, and a box with no record answers EMPTY rather than failing: that is the fallback
        // path for a box started by an older kern.
        super::clear_box_env(&name, pid);
        assert!(super::box_env(&name, pid).is_empty());
        assert!(super::box_env("kern-envtest-never-existed", 1).is_empty());
    }
}

#[cfg(test)]
mod log_keep_ended_tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn touch(d: &Path, name: &str, age_s: u64, now: SystemTime) {
        let p = d.join(name);
        fs::write(&p, b"line\n").expect("write a log");
        let t = now - Duration::from_secs(age_s);
        let f = fs::File::options()
            .write(true)
            .open(&p)
            .expect("open the log");
        f.set_modified(t).expect("set its mtime");
    }

    /// `log_keep_ended`: an ended box's log older than the period goes, a younger one stays, a live
    /// box's log stays at any age, and a box is judged by its NEWEST file, so an old rotated
    /// generation is kept while the active log beside it is young.
    #[test]
    fn only_the_logs_of_boxes_that_ended_longer_ago_than_the_period_are_removed() {
        let d = std::env::temp_dir().join(format!("kern-keepended-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("make the logs dir");
        let now = SystemTime::now();
        let day = 86_400;
        touch(&d, "old-1.log", 2 * day, now);
        touch(&d, "old-1.log.1", 3 * day, now);
        touch(&d, "old-1.log.idx", 2 * day, now);
        touch(&d, "young-2.log", 60, now);
        touch(&d, "rotated-3.log", 60, now);
        touch(&d, "rotated-3.log.1", 5 * day, now);
        touch(&d, "live-4.log", 9 * day, now);
        touch(&d, "notalog.txt", 9 * day, now);
        let live: std::collections::HashSet<String> = ["live-4".to_string()].into();
        let (n, freed) = expire_ended_logs_in(&d, &live, None, day, now);
        assert_eq!(n, 3, "the three files of the old box");
        assert_eq!(freed, 15);
        let mut left: Vec<String> = fs::read_dir(&d)
            .expect("read the dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            vec![
                "live-4.log",
                "notalog.txt",
                "rotated-3.log",
                "rotated-3.log.1",
                "young-2.log"
            ]
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// A box that registered after the live-set snapshot keeps its log, as in `kern prune`.
    #[test]
    fn a_box_registered_after_the_snapshot_keeps_its_log() {
        let base = std::env::temp_dir().join(format!("kern-keepended-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (logs, inst) = (base.join("logs"), base.join("instances"));
        fs::create_dir_all(&logs).expect("make logs");
        fs::create_dir_all(&inst).expect("make instances");
        let now = SystemTime::now();
        touch(&logs, "late-7.log", 10 * 86_400, now);
        fs::write(inst.join("late-7"), b"").expect("register the box");
        let (n, _) = expire_ended_logs_in(&logs, &Default::default(), Some(&inst), 1, now);
        assert_eq!(n, 0);
        assert!(logs.join("late-7.log").exists());
        let _ = fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod removed_record_tests {
    use super::*;

    /// The hidden record is invisible to every reader that lists records and visible to `kern wait`,
    /// and the sweep takes only the expired hidden ones.
    #[test]
    fn a_removed_box_record_is_read_by_wait_only_and_expires() {
        assert_eq!(
            waitexit_split(std::ffi::OsStr::new("123-456")),
            Some((123, 456))
        );
        assert_eq!(
            waitexit_split(std::ffi::OsStr::new(&format!("123-456{REMOVED_SUFFIX}"))),
            None,
            "a lister must not parse the hidden record as a box that exited"
        );

        let _g = crate::env_guard();
        let base = std::env::temp_dir().join(format!("kern-rmrec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        assert!(fs::create_dir_all(base.join("kern")).is_ok());
        struct Restore(Option<std::ffi::OsString>, PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                match &self.0 {
                    Some(v) => crate::set_global_env("XDG_RUNTIME_DIR", v),
                    None => crate::unset_global_env("XDG_RUNTIME_DIR"),
                }
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let _restore = Restore(crate::global_env("XDG_RUNTIME_DIR"), base.clone());
        crate::set_global_env("XDG_RUNTIME_DIR", &base);

        // A pid that is not alive, so `list_exited` would show a normal record of it.
        let (pid, st) = (i32::MAX - 7, 42u64);
        set_box_exit_removed(pid, st, 7, Some("rmbox-1"));
        assert!(removed_log_key("rmbox-1") && !removed_log_key("rmbox-2"));
        assert_eq!(
            removed_exit_by_name("rmbox"),
            Some(7),
            "the API's late wait reads it"
        );
        assert_eq!(removed_exit_by_name("other"), None);
        // Its log, which the expired record's sweep takes with it (below).
        let Ok(logs) = logs_dir() else {
            panic!("logs dir");
        };
        let log = logs.join("rmbox-1.log");
        fs::write(&log, "x").expect("a log");
        assert_eq!(box_exit(pid, st), Some(7), "a waiter reads the code");
        assert!(
            !list_exited().iter().any(|e| e.code == 7),
            "`ps -a` must not list a --rm box"
        );

        // A normal record beside it, and a sweep with no grace: only the hidden one goes.
        set_box_exit(
            pid - 1,
            st,
            3,
            &parse("name=kept\npid=1\ncommand=true\nimage=alpine:3.21\nimageid=sha256:ab\nlabels=a=b\n")
                .expect("an instance record"),
            true,
        );
        let kept = list_exited().into_iter().find(|e| e.code == 3);
        assert!(
            kept.as_ref()
                .is_some_and(|e| e.image == "alpine:3.21" && e.labels == "a=b"),
            "an exit record keeps the image and the labels"
        );
        assert!(
            kept.as_ref().is_some_and(|e| e.image_id == "sha256:ab"),
            "and the image's id as the box started it"
        );
        assert!(
            kept.as_ref().is_some_and(|e| e.oom),
            "and whether the OOM killer struck, for Docker's State.OOMKilled"
        );
        let Ok(dir) = waitexit_dir() else {
            panic!("waitexit dir");
        };
        sweep_removed_records(&dir, std::time::Duration::ZERO);
        assert_eq!(box_exit(pid, st), None, "the expired hidden record is gone");
        assert!(!log.exists(), "and its log with it");
        assert_eq!(
            box_exit(pid - 1, st),
            Some(3),
            "a normal record is never swept"
        );
    }

    /// `kern rename` moves the records of the runs that ended before it (the same box) to the new
    /// name, with their logs; another box's record and a live box's are left alone. Grok round 7,
    /// case 42: the old name's record stayed as a second `ps -a` row and outlived `kern rm -f`.
    #[test]
    fn rename_moves_the_exit_records_and_logs_of_the_name() {
        let _g = crate::env_guard();
        let base = std::env::temp_dir().join(format!("kern-renrec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        assert!(fs::create_dir_all(base.join("kern")).is_ok());
        struct Restore(Option<std::ffi::OsString>, PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                match &self.0 {
                    Some(v) => crate::set_global_env("XDG_RUNTIME_DIR", v),
                    None => crate::unset_global_env("XDG_RUNTIME_DIR"),
                }
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let _restore = Restore(crate::global_env("XDG_RUNTIME_DIR"), base.clone());
        crate::set_global_env("XDG_RUNTIME_DIR", &base);

        let (pid, st) = (i32::MAX - 11, 77u64);
        let rec = |name: &str| {
            parse(&format!(
                "name={name}\npid=1\ncommand=sleep 100\nimage=alpine:3.21\n"
            ))
            .expect("an instance record")
        };
        set_box_exit(pid, st, 137, &rec("renold"), false);
        set_box_exit(pid - 1, st, 5, &rec("renother"), false);
        let Ok(logs) = logs_dir() else {
            panic!("logs dir");
        };
        fs::write(logs.join(format!("renold-{pid}.log")), "line").expect("a log");
        fs::write(logs.join(format!("renold-{pid}.log.1")), "older").expect("a rotated log");
        // A run with NO exit record (a unit's foreground run), and a box named `renold-1`.
        fs::write(logs.join("renold-424242.log"), "unit run").expect("a log without a record");
        fs::write(logs.join("renold-1-424243.log"), "another box").expect("a neighbour's log");

        rename_exited("renold", "rennew");

        let exited = list_exited();
        assert!(
            !exited.iter().any(|e| e.name == "renold"),
            "the old name still has a record"
        );
        assert!(
            exited
                .iter()
                .any(|e| e.name == "rennew" && e.code == 137 && e.image == "alpine:3.21"),
            "the record did not follow the name, or lost its fields"
        );
        assert!(
            exited.iter().any(|e| e.name == "renother" && e.code == 5),
            "another box's record was touched"
        );
        assert!(
            logs.join(format!("rennew-{pid}.log")).exists()
                && logs.join(format!("rennew-{pid}.log.1")).exists()
                && !logs.join(format!("renold-{pid}.log")).exists(),
            "the run's log files did not follow the name"
        );
        assert!(
            logs.join("rennew-424242.log").exists() && !logs.join("renold-424242.log").exists(),
            "the log of a run with no record did not follow the name"
        );
        assert!(
            logs.join("renold-1-424243.log").exists(),
            "the log of the box `renold-1` was taken"
        );
        assert_eq!(
            clear_exited_named("rennew", None),
            vec![pid],
            "rm of the new name clears it"
        );
    }
}
