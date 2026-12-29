//! `kern.toml` - the resource-centric config schema.
//!
//! The CPU **field names are spelled to match the CLI flags 1:1** (`cpus` = `--cpus` quota,
//! `cpuset` = `--cpuset-cpus` pin, `cores` = host capacity, `nice`): one spelling per concept, and it
//! is the flag's. The older `vcpus`/`priority` spelling is REJECTED with a migration hint rather than
//! silently ignored, so a stale config cannot apply a silently-wrong limit. It is parsed by kern's own dependency-free TOML reader (no `serde`/`toml`
//! crates) - see [`parse`].
//!
//! The model is **resource-centric**, not box-centric: you *declare* the host resources you want
//! kern to consider (`[[cpu]]`, `[[gpio]]`, `[[disk]]`) and *define* named virtual profiles that
//! carve them up (`[[vcpu]]`, `[[vgpio]]`, `[[vdisk]]`). A profile is then attached to a command by
//! its prefix: `kern run vcpu:heavy vgpio:leds <image>`.
//!
//! kern-public models **CPU, GPIO and disk** resources only; there is no GPU concept here. The
//! parser is deliberately **tolerant**: a `kern.toml` shared with another kern edition may carry
//! sections or keys this build doesn't implement (or TOML syntax this hand-rolled reader doesn't
//! model), and those are ignored rather than rejected, so the config still loads.

/// Top-level `kern.toml`.
#[derive(Debug, Clone, Default)]
pub struct KernConfig {
    /// `[kern]` - global settings.
    pub kern: KernSettings,
    /// `[[cpu]]` - physical CPU resource declarations that `[[vcpu]]` profiles split.
    pub cpu: Vec<CpuEntry>,
    /// `[[vcpu]]` - virtual CPU profiles (`vcpu:<name>`).
    pub vcpu: Vec<VCpuEntry>,
    /// `[[gpio]]` - physical GPIO/peripheral declarations that `[[vgpio]]` profiles reference.
    pub gpio: Vec<GpioEntry>,
    /// `[[vgpio]]` - virtual GPIO / I/O peripheral profiles (`vgpio:<name>`).
    pub vgpio: Vec<VGpioEntry>,
    /// `[[disk]]` - physical disk pools that `[[vdisk]]` profiles place volumes on.
    pub disk: Vec<DiskEntry>,
    /// `[[vdisk]]` - virtual disk profiles: size quota + I/O limits (`vdisk:<name>`).
    pub vdisk: Vec<VDiskEntry>,
    /// The profiles' positions by name, built at the first lookup. See [`KernConfig::vcpu_named`].
    names: std::sync::OnceLock<NameIndex>,
}

/// Where each profile of each family sits, by name, with the family's length when it was built so a
/// family changed after the first lookup is never answered from a stale index.
#[derive(Debug, Clone, Default)]
struct NameIndex {
    vcpu: (usize, std::collections::HashMap<String, usize>),
    vgpio: (usize, std::collections::HashMap<String, usize>),
    vdisk: (usize, std::collections::HashMap<String, usize>),
}

impl KernConfig {
    fn names(&self) -> &NameIndex {
        self.names.get_or_init(|| {
            let index = |names: Vec<&str>| {
                let len = names.len();
                let mut m = std::collections::HashMap::with_capacity(len);
                for (i, n) in names.into_iter().enumerate() {
                    // The FIRST of a repeated name, as `.find` answered; `parse` refuses repeats.
                    m.entry(n.to_string()).or_insert(i);
                }
                (len, m)
            };
            NameIndex {
                vcpu: index(self.vcpu.iter().map(|e| e.name.as_str()).collect()),
                vgpio: index(self.vgpio.iter().map(|e| e.name.as_str()).collect()),
                vdisk: index(self.vdisk.iter().map(|e| e.name.as_str()).collect()),
            }
        })
    }

    /// The `[[vcpu]]` profile named `name`. BY INDEX, NOT A SCAN: every profile looked up by name
    /// scanned the whole family, so `validate`, which looks up each profile, was quadratic (reported:
    /// 36 s for 100,000 profiles, 289 ms for 10,000).
    pub(crate) fn vcpu_named(&self, name: &str) -> Option<&VCpuEntry> {
        let (len, m) = &self.names().vcpu;
        if *len != self.vcpu.len() {
            return self.vcpu.iter().find(|e| e.name == name);
        }
        m.get(name).and_then(|i| self.vcpu.get(*i))
    }

    /// The `[[vgpio]]` profile named `name`; see [`KernConfig::vcpu_named`].
    pub(crate) fn vgpio_named(&self, name: &str) -> Option<&VGpioEntry> {
        let (len, m) = &self.names().vgpio;
        if *len != self.vgpio.len() {
            return self.vgpio.iter().find(|e| e.name == name);
        }
        m.get(name).and_then(|i| self.vgpio.get(*i))
    }

    /// The `[[vdisk]]` profile named `name`; see [`KernConfig::vcpu_named`].
    pub(crate) fn vdisk_named(&self, name: &str) -> Option<&VDiskEntry> {
        let (len, m) = &self.names().vdisk;
        if *len != self.vdisk.len() {
            return self.vdisk.iter().find(|e| e.name == name);
        }
        m.get(name).and_then(|i| self.vdisk.get(*i))
    }
}

/// `[kern]` - global settings.
#[derive(Debug, Clone, Default)]
pub struct KernSettings {
    /// Config schema version (currently 1).
    pub config_version: Option<u32>,
    /// Log level: `trace`/`debug`/`info`/`warn`/`error` (default `info`).
    pub log_level: Option<String>,
    /// Persistent allocation tracking for crash recovery (default off).
    pub crash_recovery: bool,
    /// `allow_device_grants` - let a compose stack use a profile that resolves to HOST DEVICE NODES
    /// without `--allow-device-grants` on every invocation. Default `false`.
    ///
    /// THIS KEY IS ONLY EVER READ FROM THE DEFAULT CONFIG, never from a `--config`/`config =` path a
    /// compose file chose. The whole point of the gate is that a file obtained from anywhere cannot
    /// grant itself hardware, and the native stack format lets a file name its own `kern.toml`
    /// (`config = "bundled.toml"`): honouring this key from there would let a downloaded bundle ship
    /// its own permission. The reader that enforces that is `device_grants_allowed_by_config`.
    ///
    /// It exists because the command line is not reachable in every context: a `restart:` service
    /// becomes a systemd unit whose `ExecStart` no human types, so without a persistent grant such a
    /// service either never restarts after a reboot (and nobody finds out until the machine reboots)
    /// or the generated unit carries the flag itself, which is the self-perpetuating grant on an
    /// unattended machine that the gate exists to prevent.
    pub allow_device_grants: bool,
    /// `allow_gpu_grants` - let a compose stack take the GPUs it asks for (`gpus:`, a `deploy`
    /// reservation, `runtime: nvidia`, CDI names of the `nvidia.com/gpu` class) without
    /// `--allow-device-grants`, and NOTHING ELSE: a `devices:` node, a device bind under `volumes:`
    /// or a device profile still needs `allow_device_grants`. Default `false`.
    ///
    /// The one-time decision Docker's users make by installing the NVIDIA container toolkit, made
    /// here in the operator's own config. Read by the same rule as `allow_device_grants`: the default
    /// config only, never a config a compose file names (`gpu_grants_allowed_by_config`).
    pub allow_gpu_grants: bool,
    /// `publish_bind` - the host address a `-p`/`ports:` spec binds when it names none.
    ///
    /// Absent means [`crate::ports::PUBLISH_DEFAULT_IP`] (`0.0.0.0`), which is what Docker does and
    /// what a compose file written for Docker means. Set it to `127.0.0.1` to get the narrower
    /// posture kern shipped before: a published service then stays on loopback unless a spec says
    /// otherwise.
    ///
    /// A STRING AND NOT A BOOL, so the key says which address it means rather than encoding it in a
    /// name like `expose_all`. Only the two addresses that correspond to a policy are accepted; an
    /// arbitrary per-host bind address belongs in the spec, where it is visible next to the port it
    /// applies to.
    pub publish_bind: Option<String>,
    /// `privileged_port` - what kern does with a published host port below the kernel's floor.
    ///
    /// A ROOTLESS PROCESS CANNOT BIND ONE, and 15 of Docker's own 39 `awesome-compose` samples
    /// publish one: `80` almost always, `53` and `67` for the DNS sample. Refusing the box is what
    /// kern used to do, and it means that more than a third of the examples Docker ships do not
    /// start at all, for a reason that has nothing to do with the file.
    ///
    /// Absent means `"shift"`: the port moves to one kern can bind (`80` becomes `8080`, `443`
    /// becomes `8443`), the stack comes up, and every move is printed with both numbers. `"refuse"`
    /// is the older, stricter answer, for anyone who would rather a port be the port or nothing.
    ///
    /// THE FLOOR IS READ FROM THE HOST and not assumed: on a machine whose owner lowered
    /// `net.ipv4.ip_unprivileged_port_start`, nothing is shifted because nothing needs to be.
    ///
    /// KERN IS THE ONLY ROOTLESS RUNTIME THAT MOVES THE PORT, and an operator choosing between the
    /// two values should know it. Measured on this host: `podman run -p 80:80` answers
    /// `rootlessport cannot expose privileged port 80, you can add
    /// 'net.ipv4.ip_unprivileged_port_start=80' to /etc/sysctl.conf (currently 1024), or choose a
    /// larger port number (>= 1024)`, and Docker rootless fails through the same rootlesskit path.
    /// `"refuse"` is that behaviour. The default is not it, deliberately, and the number above is
    /// why: the alternative is that a third of Docker's own samples do not start.
    ///
    /// WHAT THE SHIFT COSTS is one class, and it is the class where the other end is not a person
    /// reading stderr: ACME. Caddy's automatic HTTPS and Traefik's Let's Encrypt resolver need the
    /// CA to reach port 80 (HTTP-01) or 443 (TLS-ALPN) on the published address, and a certificate
    /// cannot be issued to `:8080`. A stack that terminates TLS itself wants `"refuse"` plus a
    /// lowered `net.ipv4.ip_unprivileged_port_start`, or a proxy in front that owns the two ports.
    /// kern says so at bring-up when the moved set contains 80 or 443.
    pub privileged_port: Option<String>,
    /// `compose_privileged` - may a compose file's `privileged: true`, or a Docker client's
    /// `HostConfig.Privileged` through kern's socket, be honoured?
    ///
    /// DEFAULT FALSE, and the default is the point. The key relaxes the seccomp filter, and the rule
    /// this codebase does not bend is that a policy a downloaded file can defeat is not a policy.
    /// The operator grants it here or with `--allow-privileged`; the file can never grant itself.
    ///
    /// WHAT THE GRANT IS WORTH, rootless: every capability the box's own user namespace can hold,
    /// which confers nothing over the host, plus the relaxed seccomp, a cgroup tree below the box's
    /// caps and a sysfs a nested runtime needs (`kern box --privileged`). The host's kernel settings
    /// and devices stay the host root's (`pentest/pentest-privileged.sh`).
    pub compose_privileged: bool,
    /// `compose_memory_max` - the ceiling a `kern compose` SERVICE gets when its file names none.
    ///
    /// Absent means the host's own RAM, which is what a `docker compose` service is bounded by:
    /// Docker imposes no `memory.max` at all, and the machine is the only limit. kern used to give
    /// such a service `kern box`'s 512 MiB default instead, so a service that runs under Docker was
    /// OOM-killed at a number written NOWHERE in the file, with exit 137 and nothing to grep for.
    /// MEASURED on a neutral corpus of 259 compose files: 243 have at least one service in that
    /// position, which made it the single largest remaining difference from Docker.
    ///
    /// NOT UNCAPPED, and the difference matters: the box still carries a `memory.max` and still has
    /// `memory.oom.group = 1`, so a service that really does exhaust the machine is killed against
    /// ITS OWN cgroup with kern's message naming the cap, rather than leaving the host OOM killer to
    /// pick a victim somewhere else. The build step already took exactly this decision, for exactly
    /// this reason, and this makes the two agree.
    ///
    /// A CEILING RATHER THAN A DEFAULT, like [`Self::publish_bind`]: with it set, a service is held
    /// at the smaller of this value and whatever its `mem_limit:` asks for, so a downloaded file
    /// cannot raise it by writing a bigger number. That is what makes it a policy instead of a
    /// suggestion.
    ///
    /// `kern box` and `kern run` are NOT affected: a box that names no `--memory` has the host's RAM,
    /// as a Docker container has; a compose service is a declared long-running workload whose file
    /// has a way to say what it needs, which is what this ceiling holds.
    pub compose_memory_max: Option<String>,
    /// `sandbox_history` - where the one-line record of every finished box is kept: `"memory"`
    /// (the default: `$XDG_RUNTIME_DIR/kern/history`, a tmpfs, so a reboot clears it), `"disk"`
    /// (`$XDG_DATA_HOME/kern/history`, kept across reboots) or `"off"` (nothing new is recorded).
    ///
    /// MEMORY IS THE DEFAULT because the lines name what ran on this machine, and a record nobody
    /// asked to keep should not outlive the session that made it. The choice is the operator's, and
    /// `kern sandbox keep`, `kern top` (Sandboxes, `m`) and this key are three ways of making it in
    /// one place: the first two write this key.
    pub sandbox_history: Option<crate::history::Keep>,
    /// `log_max_size` - the size at which a box's captured log rotates, for every box that does
    /// not say otherwise (`--log-max-size`, compose `logging: options: max-size`, a stack's
    /// `log_max_size`). Absent means kern's own default, 16 MiB.
    ///
    /// A DEFAULT, NOT A CEILING, unlike [`Self::compose_memory_max`]: a log cap protects the host
    /// from the box, and the operator who asks one box for more on its own command line is the same
    /// operator who wrote this file. Docker's `daemon.json` `log-opts` has the same precedence.
    pub log_max_size: Option<u64>,
    /// `log_max_file` - how many log files a box keeps IN TOTAL, the active one included (Docker's
    /// `max-file` counting), for every box that does not say otherwise. Absent means 2.
    pub log_max_file: Option<u32>,
    /// `log_keep_ended` - how long the log of a box that ENDED is kept, in seconds, before kern
    /// removes it on its own. Absent means 7 days (`registry::LOG_KEEP_ENDED_DEFAULT_S`), since the
    /// logs are on disk and a reboot no longer clears them; a kept box's log is never expired.
    ///
    /// Applied when a detached box starts, because that is the only moment a new log is made: with
    /// no box starting, the store is not growing, and no daemon is needed to bound it.
    pub log_keep_ended_s: Option<u64>,
    /// `build_keep` - how many build records `kern build` keeps; past that the oldest are removed
    /// when a build ends, as `kern build prune --keep N` would. A build still running is never
    /// removed. Absent means every record is kept, which is what kern always did.
    pub build_keep: Option<u32>,
    /// `net_pool` - how many NATs kern keeps ready, per kind of uid map, for boxes on their own
    /// network: a box that finds one starts without waiting for pasta. MEASURED: each ready NAT holds
    /// about 15 MB resident (its pasta's buffers), and with 3 ready a burst of 3 boxes started in
    /// 7 ms instead of 18. Absent means 2; 0 turns the pool off, as `KERN_NET_POOL=0` does; at most 8.
    pub net_pool: Option<u8>,
    /// `sandbox_history_max_size` - the size at which the finished-sandbox history rotates. The
    /// history holds this file and one rotated generation, so it is bounded at twice this. Absent
    /// means 1 MiB, about 18 000 lines.
    pub sandbox_history_max_size: Option<u64>,
    /// `sandbox_transcripts` - whether the code an SDK sandbox ran and its output are kept beside
    /// the history (`kern sandbox show`). Absent means kept, where `sandbox_history` keeps the
    /// history; `false`, or `sandbox_history = "off"`, keeps none.
    pub sandbox_transcripts: Option<bool>,
    /// `sandbox_transcripts_max_size` - the most the transcripts may occupy together; past it the
    /// oldest go. Absent means 16 MiB.
    pub sandbox_transcripts_max_size: Option<u64>,
    /// `local_domains` - whether `compose up` starts the local router that answers
    /// `http://<service>.<project>.localhost` for each service with a published port. Absent means
    /// on; `false` starts none (see `localrouter.rs`).
    pub local_domains: Option<bool>,
    /// `local_domains_port` - the port that router listens on, on the loopback addresses only.
    /// Absent means 80 where an ordinary user may bind it, else the first free of 8080-8089.
    pub local_domains_port: Option<u16>,
    /// `data_dir` - where kern keeps its data, for a second disk, an SD card or a larger partition:
    /// volumes, kept boxes, builds, the sandbox history kept on disk, the local CA and bench results
    /// go in it, and the image and layer cache in its `cache/`. Absent means the XDG locations,
    /// `$XDG_DATA_HOME/kern` and `$XDG_CACHE_HOME/kern`.
    ///
    /// ONE RESOLVER READS IT ([`crate::kern_xdg_root`]), the one every one of those paths already
    /// came from, so nothing can keep writing to the old place by computing its own path, and the
    /// refusal to mount kern's own state into a box follows it, because it is built from the same
    /// resolver. Absolute and free of `..`, checked where the file is read.
    pub data_dir: Option<std::path::PathBuf>,
    /// `images_dir` - the image and layer cache alone, on a disk of its own (images are the largest
    /// thing kern keeps). Absent means `data_dir`'s `cache/`, or the XDG cache.
    pub images_dir: Option<std::path::PathBuf>,
    /// `volumes_dir` - where named volumes are made. Absent means `data_dir`'s `volumes/`. A single
    /// volume can still be put anywhere with `kern volume create <name> --path <dir>`.
    pub volumes_dir: Option<std::path::PathBuf>,
    /// `logs_dir` - box logs on a disk of their own. Absent means the data dir's `logs/`.
    pub logs_dir: Option<std::path::PathBuf>,
    /// `history_dir` - the sandbox history when it is kept on disk. Absent means `data_dir`'s
    /// `history/`.
    pub history_dir: Option<std::path::PathBuf>,
    /// `log_driver` - the log driver of a box that names none, as `daemon.json`'s `log-driver`:
    /// `json-file`/`local` (the file, the default), `journald` (the file and the journal), `none`.
    pub log_driver: Option<String>,
}

/// The `[kern]` keys that place a part of kern's data on a disk, with what each holds: one table
/// for `kern config`, `kern info` and `kern top`, so the three name the same places.
pub(crate) const DIR_KEYS: [(&str, &str); 5] = [
    ("data_dir", "everything below, unless set on its own"),
    ("images_dir", "images and their layers"),
    ("volumes_dir", "named volumes"),
    ("logs_dir", "box logs"),
    ("history_dir", "the sandbox history kept on disk"),
];

/// The `[kern]` keys `kern config set|get|unset` reads and writes, with the shape of each value.
///
/// ONE TABLE, read by the setter, the getter and the help text, so a key cannot be settable in one
/// place and unknown in another. The permission gates (`allow_device_grants`, `allow_gpu_grants`,
/// `compose_privileged`) are in it on purpose: they are already one line in a file this user owns,
/// and a command that writes the same line is no wider a door than the editor.
pub(crate) const SETTABLE_KERN_KEYS: &[(&str, SettingKind, &str)] = &[
    (
        "log_max_size",
        SettingKind::Size,
        "rotate every box's log at this size (default 16m)",
    ),
    (
        "log_max_file",
        SettingKind::Count,
        "log files each box keeps, active one included (default 2)",
    ),
    (
        "log_keep_ended",
        SettingKind::Duration,
        "remove the log of a box that ended after this long (default 7d; a kept box's stays)",
    ),
    (
        "build_keep",
        SettingKind::Count,
        "build records to keep; older ones go when a build ends (default: all)",
    ),
    (
        "net_pool",
        SettingKind::CountOrZero,
        "NATs kept ready so a box starts without waiting for pasta, about 15 MB each, ended after 10 minutes unused (default 2, 0 = off, at most 8)",
    ),
    (
        "sandbox_history_max_size",
        SettingKind::Size,
        "rotate the sandbox history at this size, two files kept (default 1m)",
    ),
    (
        "sandbox_history",
        SettingKind::Word(&["memory", "disk", "off"]),
        "where finished sandboxes are recorded (default memory)",
    ),
    (
        "sandbox_transcripts",
        SettingKind::Bool,
        "keep the code SDK sandboxes ran and its output with the history (default true)",
    ),
    (
        "sandbox_transcripts_max_size",
        SettingKind::Size,
        "the most the sandbox transcripts occupy; the oldest go past it (default 16m)",
    ),
    (
        "local_domains",
        SettingKind::Bool,
        "compose up answers http://<service>.<project>.localhost (default true)",
    ),
    (
        "local_domains_port",
        SettingKind::Count,
        "the port of those names (default 80 if allowed, else the first free of 8780-8789)",
    ),
    (
        "data_dir",
        SettingKind::Path,
        "where kern keeps volumes, kept boxes, builds and history, and images in its cache/ (default ~/.local/share/kern, ~/.cache/kern)",
    ),
    (
        "images_dir",
        SettingKind::Path,
        "where images and their layers are kept (default data_dir's cache/)",
    ),
    (
        "volumes_dir",
        SettingKind::Path,
        "where named volumes are made (default data_dir's volumes/)",
    ),
    (
        "logs_dir",
        SettingKind::Path,
        "where box logs are kept (default data_dir's logs/)",
    ),
    (
        "history_dir",
        SettingKind::Path,
        "the sandbox history kept on disk (default data_dir's history/)",
    ),
    (
        "log_driver",
        SettingKind::Word(&["json-file", "local", "journald", "none"]),
        "the log driver of a box that names none (default json-file; journald also writes the journal)",
    ),
    (
        "publish_bind",
        SettingKind::Word(&["0.0.0.0", "127.0.0.1"]),
        "the address a port with no address binds",
    ),
    (
        "privileged_port",
        SettingKind::Word(&["shift", "refuse"]),
        "what a port below 1024 kern cannot bind does",
    ),
    (
        "compose_memory_max",
        SettingKind::Size,
        "memory ceiling per compose service",
    ),
    (
        "allow_device_grants",
        SettingKind::Bool,
        "compose stacks may use host devices",
    ),
    (
        "allow_gpu_grants",
        SettingKind::Bool,
        "compose stacks may take GPUs, and no other device",
    ),
    (
        "compose_privileged",
        SettingKind::Bool,
        "compose `privileged: true` and a Docker client's Privileged are honoured",
    ),
    (
        "log_level",
        SettingKind::Word(&["trace", "debug", "info", "warn", "error"]),
        "kern's own log level",
    ),
];

/// The shape of a settable `[kern]` value: decides how `kern config set` writes it into TOML.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SettingKind {
    /// A size (`10m`, `1g`), written as a TOML string.
    Size,
    /// A positive integer, written bare.
    Count,
    /// A whole number, 0 included, written bare.
    CountOrZero,
    /// A duration (`30m`, `24h`, `7d`), written as a TOML string.
    Duration,
    /// `true` / `false`, written bare.
    Bool,
    /// One of a fixed set of words, written as a TOML string.
    Word(&'static [&'static str]),
    /// An absolute path, written as a TOML string.
    Path,
}

/// The TOML text `kern config set <key> <value>` writes for `value`, or why it is refused.
///
/// The value is checked HERE against its kind, and the written file is then parsed again by
/// [`set_kern_key`], so a value reaches `kern.toml` only if the reader that applies it accepts it.
/// A word or size is written quoted with nothing escaped, so a value carrying a quote, a backslash
/// or a control character is refused rather than escaped: none of these kinds can contain one.
pub(crate) fn kern_value_toml(kind: SettingKind, value: &str) -> Result<String, String> {
    let v = value.trim();
    if v.is_empty() {
        return Err("empty value".into());
    }
    if v.chars().any(|c| c == '"' || c == '\\' || c.is_control()) {
        return Err(format!(
            "{v:?}: quotes, backslashes and control characters are not allowed"
        ));
    }
    match kind {
        SettingKind::Size => match kern_common::parse_binary_size(v) {
            Some(n) if n > 0 => Ok(format!("\"{v}\"")),
            _ => Err(format!("{v:?}: expected a size like 10m, 300m or 1g")),
        },
        SettingKind::Count => match v.parse::<u32>() {
            Ok(n) if n > 0 => Ok(n.to_string()),
            _ => Err(format!("{v:?}: expected a whole number, 1 or more")),
        },
        SettingKind::CountOrZero => match v.parse::<u32>() {
            Ok(n) => Ok(n.to_string()),
            _ => Err(format!("{v:?}: expected a whole number, 0 or more")),
        },
        SettingKind::Duration => match parse_keep_secs(v) {
            Some(_) => Ok(format!("\"{v}\"")),
            None => Err(format!("{v:?}: expected a duration like 30m, 24h or 7d")),
        },
        SettingKind::Bool => match v {
            "true" | "false" => Ok(v.to_string()),
            _ => Err(format!("{v:?}: expected true or false")),
        },
        SettingKind::Word(words) => {
            if words.contains(&v) {
                Ok(format!("\"{v}\""))
            } else {
                Err(format!("{v:?}: expected one of {}", words.join(", ")))
            }
        }
        SettingKind::Path => check_data_dir(v).map(|_| format!("\"{v}\"")),
    }
}

/// `data_dir`'s value: an absolute path with no `..` and not `/` itself. A relative one would put
/// kern's data wherever the next command is started from.
pub(crate) fn check_data_dir(v: &str) -> Result<std::path::PathBuf, String> {
    let p = std::path::PathBuf::from(v.trim());
    if !p.is_absolute() {
        return Err(format!(
            "{v:?}: expected an absolute path, like /media/sd/kern"
        ));
    }
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("{v:?}: `..` is not allowed in it"));
    }
    if p.parent().is_none() {
        return Err(format!(
            "{v:?}: not the root directory itself; name a directory for kern"
        ));
    }
    Ok(p)
}

/// [`KernSettings::data_dir`] as the active config sets it, read once per process with the rest of
/// the config ([`load_cached`]). `None` when it is not set or the config does not parse (kern then
/// runs on its defaults, as every other key does).
pub(crate) fn data_dir() -> Option<std::path::PathBuf> {
    load_cached(None).ok()?.kern.data_dir.clone()
}

/// When the active `kern.toml` does not parse AND names a place for kern's data (one of
/// [`DIR_KEYS`]), the sentence to refuse with: read, kern would put the data in the default place
/// and stop treating the place the file names as its own (a `volumes_dir` elsewhere would become
/// mountable). FAILS CLOSED where the file decides where data goes, and only there: a file that is
/// unreadable for any other key keeps the defaults it always did. MEASURED by an external round: a
/// duplicate `data_dir` line sent a box's data to `~/.local/share/kern` with no word about it.
pub(crate) fn unread_data_place() -> Option<String> {
    let err = load_cached(None).err()?;
    let path = active_path()?;
    // A FILE THAT IS NOT TEXT (a NUL in it) cannot be searched for a place, so it cannot be known
    // not to name one: that fails closed too. MEASURED by Grok's round 15 (case i3): `\xff\x00not
    // toml` gave a warning and a box that started with its data in the default place. A text file
    // in another encoding (a Latin-1 comment) is searched as it reads, by the rule below.
    let bytes = std::fs::read(&path).ok()?;
    if bytes.contains(&0) {
        return Some(format!(
            "{err}. That file is not text, so kern cannot tell whether it sets where kern \
             keeps its data; fix it first (`kern validate {}`)",
            path.display()
        ));
    }
    let raw = String::from_utf8_lossy(&bytes);
    let names_a_place = raw.lines().any(|l| {
        let t = l.trim_start();
        DIR_KEYS.iter().any(|(k, _)| {
            t.strip_prefix(k)
                .is_some_and(|r| r.trim_start().starts_with('='))
        })
    });
    names_a_place.then(|| {
        format!(
            "{err}. That file sets where kern keeps its data, and unread kern would use the default \
             place instead (and stop treating the one it names as kern's own); fix it first \
             (`kern validate {}`)",
            path.display()
        )
    })
}

/// One of the [`DIR_KEYS`] as the active config sets it; `None` when unset or unreadable.
pub(crate) fn dir_setting(key: &str) -> Option<std::path::PathBuf> {
    let c = load_cached(None).ok()?;
    let k = &c.kern;
    match key {
        "data_dir" => k.data_dir.clone(),
        "images_dir" => k.images_dir.clone(),
        "volumes_dir" => k.volumes_dir.clone(),
        "logs_dir" => k.logs_dir.clone(),
        "history_dir" => k.history_dir.clone(),
        _ => None,
    }
}

/// A retention period: `<n>d`, or a Go duration (`90s`, `30m`, `24h`, `1h30m`), in whole seconds,
/// at least one second. `None` for anything else, so a typo is refused instead of read as zero,
/// which would remove every ended box's log at the next start.
pub(crate) fn parse_keep_secs(s: &str) -> Option<u64> {
    let s = s.trim();
    let secs = if let Some(days) = s.strip_suffix('d') {
        days.parse::<u64>().ok()?.checked_mul(86_400)?
    } else {
        crate::dockerfile::parse_go_duration_ns(s)? / 1_000_000_000
    };
    (secs >= 1).then_some(secs)
}

/// The smallest `sandbox_history_max_size` accepted: a history line is under 1 KiB, so a smaller
/// file would rotate on every box and keep almost nothing.
pub(crate) const HISTORY_MIN_BYTES: u64 = 4 * 1024;

/// The smallest `sandbox_transcripts_max_size` accepted: room for at least one capped transcript.
pub(crate) const TRANSCRIPTS_MIN_BYTES: u64 = 64 * 1024;

// ─────────────────────────────── CPU (implemented) ───────────────────────────────

/// `[[cpu]]` - a physical CPU resource declaration (the budget a `[[vcpu]]` splits).
#[derive(Debug, Clone, Default)]
pub struct CpuEntry {
    pub id: String,
    /// Physical core budget this host CPU can hand out.
    pub cores: Option<f64>,
    pub memory: Option<String>,
    /// CPU pinning range, e.g. `"0-7"`, `"0,2,4"`.
    pub cpuset: Option<String>,
    pub numa: Option<i32>,
    pub name: Option<String>,
}

/// `[[vcpu]]` - a virtual CPU profile. Field names match the CLI flags 1:1, so a profile reads like
/// the command line: `cpus` = the core *quota* (`--cpus`, cgroup `cpu.max`), `cpuset` = CPU *pinning*
/// (`--cpuset-cpus`), `memory` = `--memory`, `nice` = `--nice`.
#[derive(Debug, Clone, Default)]
pub struct VCpuEntry {
    pub name: String,
    /// `backend = "cpu:0"` → a `[[cpu]]` id. `None` = standalone.
    pub backend: Option<String>,
    /// CPU pinning range, e.g. `"0-7"`, `"0,2,4"` - like `--cpuset-cpus`.
    pub cpuset: Option<String>,
    /// Core quota (K8s/Docker units): `4.0` = 4 cores, `0.5` = half - like `--cpus`. cgroup `cpu.max`.
    pub cpus: Option<f64>,
    /// NUMA node; CPUs auto-detected from its cpulist. Mutually exclusive with `cpuset`.
    pub numa: Option<i32>,
    /// RAM limit, e.g. `"512 MB"`, `"16 GB"` - like `--memory`. cgroup `memory.max`.
    pub memory: Option<String>,
    /// Scheduling niceness (-20 high … 19 low) - like `--nice`.
    pub nice: i32,
    /// Inherit another `[[vcpu]]` by name.
    pub extends: Option<String>,
}

// ─────────────────────────────── GPIO (implemented) ───────────────────────────────

/// `[[gpio]]` - a physical GPIO / peripheral controller declaration.
#[derive(Debug, Clone, Default)]
pub struct GpioEntry {
    pub id: String,
    pub name: Option<String>,
    pub total_pins: Option<u32>,
    pub pins: Vec<u32>,
    pub pwm: Vec<u32>,
    pub i2c: Vec<String>,
    pub spi: Vec<String>,
    pub uart: Vec<String>,
    pub adc: Vec<u32>,
    pub onewire: Vec<u32>,
    pub can: Vec<String>,
    pub camera: Vec<String>,
    pub audio: Vec<String>,
    pub leds: Vec<String>,
    pub bluetooth: Vec<String>,
    pub usb: Vec<String>,
    pub input: Vec<String>,
    pub midi: Vec<String>,
    pub display: Vec<String>,
    pub net: Vec<String>,
    pub extra: Vec<String>,
    pub usb_ports: Vec<UsbPortEntry>,
}

/// A specific USB port on a `[[gpio]]` board (`[[gpio.usb_ports]]`).
#[derive(Debug, Clone, Default)]
pub struct UsbPortEntry {
    pub bus: u32,
    pub port: u32,
    pub usb: Option<String>,
    pub name: Option<String>,
    pub reserved: Option<String>,
}

/// `[[vgpio]]` - a virtual GPIO / I/O peripheral profile.
#[derive(Debug, Clone, Default)]
pub struct VGpioEntry {
    pub name: String,
    /// `backend = "gpio:0"` → a `[[gpio]]` id.
    pub backend: String,
    pub pins: Vec<u32>,
    pub pwm: Vec<u32>,
    pub i2c: Vec<String>,
    pub spi: Vec<String>,
    pub uart: Vec<String>,
    pub adc: Vec<u32>,
    pub onewire: Vec<u32>,
    pub can: Vec<String>,
    pub camera: Vec<String>,
    pub audio: Vec<String>,
    pub leds: Vec<String>,
    pub bluetooth: Vec<String>,
    pub usb: Vec<String>,
    pub input: Vec<String>,
    pub midi: Vec<String>,
    pub display: Vec<String>,
    pub net: Vec<String>,
    pub extra: Vec<String>,
}

impl VGpioEntry {
    /// What this profile DECLARES it hands to a box, as `(device nodes, hardware lines)`.
    ///
    /// Declared, not resolved: a pure read of the entry with no filesystem access, so
    /// `kern config list` stays a file operation, costs nothing, and gives the same answer on every
    /// host. What is actually bound at launch is `resolve_vgpio`'s job and can only be SMALLER (it
    /// drops what this host does not have). Counting `pins` alone - as the summary line used to -
    /// reports `0` for a profile that hands over a real `/dev` node, which is the one question the
    /// listing exists to answer.
    ///
    /// `net` is deliberately excluded: a vgpio profile does not attach network interfaces (the
    /// resolver says so out loud), so counting it would inflate the grant with something inert.
    pub(crate) fn declared_grants(&self) -> (usize, usize) {
        let devs = self.i2c.len()
            + self.spi.len()
            + self.uart.len()
            + self.can.len()
            + self.camera.len()
            + self.audio.len()
            + self.leds.len()
            + self.bluetooth.len()
            + self.usb.len()
            + self.input.len()
            + self.midi.len()
            + self.display.len()
            + self.extra.len();
        let lines = self.pins.len() + self.pwm.len() + self.adc.len() + self.onewire.len();
        (devs, lines)
    }
}

// ─────────────────────────────── Disk (implemented) ───────────────────────────────

/// `[[disk]]` - a physical disk pool volumes are placed on.
#[derive(Debug, Clone, Default)]
pub struct DiskEntry {
    /// Pool identifier a `[[vdisk]]` names in `backend`. TOML key `id` (alias: `name`).
    pub name: String,
    pub path: String,
    pub default: bool,
    pub size: Option<String>,
    pub iops: Option<u64>,
    pub bandwidth: Option<String>,
    pub device: Option<String>,
    pub model: Option<String>,
}

/// `[[vdisk]]` - a virtual disk profile: size quota + optional I/O limits.
#[derive(Debug, Clone, Default)]
pub struct VDiskEntry {
    pub name: String,
    /// `backend = "disk:0"` → a `[[disk]]` id.
    pub backend: String,
    /// Quota, e.g. `"2g"`.
    pub size: Option<String>,
    pub iops: Option<u64>,
    pub bandwidth: Option<String>,
    /// Survive box removal.
    pub persistent: bool,
}

// ─────────────────────────────────── parser ───────────────────────────────────
//
// A dependency-free reader for the TOML subset the schema uses: `[table]`, `[[array.of.tables]]`,
// and `key = value` where a value is a quoted string, a bare int/float, a bool, or an array of
// strings / ints. Hand-rolled (no serde/toml). It is deliberately TOLERANT for cross-edition
// portability: an unrecognized section, an unrecognized key, or a line of TOML this reader doesn't
// model (a multi-line array, an inline table) is ignored rather than rejected. A *malformed value*
// of a key we DO implement is still an error (with its line) - tolerance skips unknowns, it doesn't
// swallow real mistakes.

/// Which section the current `key = value` lines belong to.
enum Ctx {
    None,
    Kern,
    Cpu,
    Vcpu,
    Gpio,
    UsbPort,
    Vgpio,
    Disk,
    Vdisk,
    /// A section kern-public recognizes in the schema but does not implement - its keys are ignored
    /// so an existing `kern.toml` (e.g. one shared with another kern edition) still loads. No
    /// output mentions it.
    Skip,
}

/// Parse a `kern.toml` document. Errors carry the 1-based line of the offending token.
///
/// THE ONE READER. `validate`, `config set`, `config get` and every box start judge the file
/// through this function, so they cannot disagree about it. They used to: `validate` stripped a
/// UTF-8 BOM and refused a line that is neither a header nor `key = value`, and this function did
/// neither. Measured on 6d93b85: a BOM before `[kern]` made every key of the section silently
/// unread (`publish_bind = "127.0.0.1"` ignored, the port bound on `0.0.0.0`) while `validate` said
/// "valid", and a `[kern` with no `]` let `config set` write into a file `validate` refused.
///
/// What it refuses, each one invalid TOML that an editor or a slip of the keyboard produces:
/// - a line that is neither `[table]` / `[[array]]` nor `key = value` (outside a multi-line array);
/// - a key written twice in one table: TOML forbids it, and the two halves of kern read different
///   ones (`config get` the first, the settings the last);
/// - `[kern]` opened twice, for the same reason one table level up;
/// - a multi-line array that never closes, which used to swallow the rest of the file.
///
/// Unknown sections and unknown keys are still read past: that tolerance is for files shared with
/// another kern edition, and none of the four cases above is valid in any edition.
pub fn parse(text: &str) -> Result<KernConfig, String> {
    parse_unclipped(text).map_err(|e| clip_error(&e))
}

/// The longest error `parse` returns, in bytes, before it is cut. An error QUOTES the value it
/// refuses, and a 5 MB value was written whole to stderr by every `config get` and every box start
/// (reported: 5,243,208 bytes). The line number and the reason come first, so the cut keeps them.
const PARSE_ERROR_MAX: usize = 400;

fn clip_error(e: &str) -> String {
    if e.len() <= PARSE_ERROR_MAX {
        return e.to_string();
    }
    let mut cut = PARSE_ERROR_MAX;
    while !e.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}... ({} bytes in all)", &e[..cut], e.len())
}

/// [`parse`] before its error is clipped.
fn parse_unclipped(text: &str) -> Result<KernConfig, String> {
    // A UTF-8 BOM is a file marker editors on Windows add, not content.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut cfg = KernConfig::default();
    let mut ctx = Ctx::None;
    let lines: Vec<&str> = text.lines().collect();
    // The keys of the table being read, with the line each was set on. Cleared at every header: a
    // `[[vcpu]]` repeated is a NEW table, so its `name` is not a repeat of the previous one's.
    // A MAP, NOT A LIST: a linear search made a table of N keys cost N^2 (reported: 40,000 keys in
    // one table took 4.8 s for `config get` against 0.01 s before the check existed).
    let mut keys_here: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut kern_opened_at: Option<usize> = None;
    let not_toml = |n: usize, line: &str| {
        // A BOM pasted mid-file is invisible in the echo, so it is named.
        let bom = if line.contains('\u{feff}') {
            " (the line holds a U+FEFF byte-order mark, invisible in most editors: delete it)"
        } else {
            ""
        };
        format!(
            "line {n}: not valid TOML - expected `[section]` or `key = value`, got `{}`{bom}",
            line.chars().take(40).collect::<String>()
        )
    };
    let mut i = 0;
    while i < lines.len() {
        let n = i + 1;
        let line = strip_comment(lines[i]).trim();
        if line.is_empty() {
            i += 1;
            continue;
        }
        if line.starts_with('[') {
            let Some((double, raw_path)) = section_header(line).filter(|(_, p)| !p.is_empty())
            else {
                return Err(not_toml(n, line));
            };
            // The header as TOML names it: `[ "kern" ]` and `["\u006bern"]` ARE `[kern]`.
            let Some(path) = key_path(raw_path).map(|p| p.join(".")) else {
                return Err(not_toml(n, line));
            };
            let path = path.as_str();
            // `[kern]` IS ONE TABLE. `[[kern]]` declared an array of tables with that name, which
            // this reader skipped without a word while `validate` said "valid", and `config set`
            // then appended a `[kern]` that made the file invalid TOML (reported, with `tomllib` as
            // the referee: "Cannot declare ('kern',) twice").
            if double && path == "kern" {
                return Err(format!(
                    "line {n}: [[kern]] declares an array of tables; kern's settings are ONE table, \
                     written [kern]"
                ));
            }
            if !double && path == "kern" {
                if let Some(first) = kern_opened_at {
                    return Err(format!(
                        "line {n}: [kern] is opened a second time (first at line {first}); TOML \
                         allows a table once, so move these keys under the first [kern]"
                    ));
                }
                kern_opened_at = Some(n);
            }
            keys_here.clear();
            ctx = enter_section(&mut cfg, path, n)?;
            i += 1;
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(not_toml(n, line));
        };
        let Some(segs) = key_path(key.trim()) else {
            return Err(not_toml(n, line));
        };
        let top_kern = matches!(ctx, Ctx::None) && segs.first().is_some_and(|s| s == "kern");
        let key_owned = if segs.len() == 1 {
            segs.into_iter().next().unwrap_or_default()
        } else {
            segs.join(".")
        };
        let key: &str = &key_owned;
        // `kern.log_max_size = ...` (or `kern = { ... }`) at the top level DEFINES the [kern] table
        // through a dotted key or an inline table. This reader read it past without a word, and
        // `config set` then appended a `[kern]`, which TOML refuses as a table defined twice
        // (reported). Refused, with the spelling that works.
        if top_kern {
            return Err(format!(
                "line {n}: `{}` defines the [kern] table outside a [kern] header; write the key \
                 under [kern] instead",
                clip_key(key)
            ));
        }
        if let Some(first) = keys_here.get(key) {
            return Err(format!(
                "line {n}: `{}` is already set in this table at line {first}; TOML allows a \
                 key once per table, so delete the one you did not mean",
                clip_key(key)
            ));
        }
        keys_here.insert(key.to_string(), n);
        // Multi-line array: `key = [` whose closing `]` is on a later line (as `kern setup -c` itself
        // writes for long device lists - e.g. a `[[gpio]]`'s `i2c`/`spi`). Gather the following
        // comment-stripped lines up to the line that balances the brackets into one array literal.
        // Brackets inside quotes do not count, so `["has ] in it",` does not end the array early.
        // The error still points at the array's opening line.
        let first = val.trim();
        let joined;
        let (mut opens, mut closes) = brackets_outside_quotes(first);
        // A MULTI-LINE STRING (`"""` or `'''`) runs to its closing delimiter, comment characters and
        // all: valid TOML that the round-1 reader skipped line by line and the strict reader refused
        // as stray lines (reported). kern's own keys take single-line strings, so one written this
        // way is refused by that key's own rule; an unknown key is read past like any other.
        let ml = ["\"\"\"", "'''"]
            .into_iter()
            .find(|d| first.starts_with(d) && !first[3..].contains(d));
        let val: &str = if let Some(delim) = ml {
            let mut buf = String::from(first);
            loop {
                if i + 1 >= lines.len() {
                    return Err(format!(
                        "line {n}: the multi-line string of `{key}` is opened here and never closed \
                         with {delim}"
                    ));
                }
                i += 1;
                buf.push('\n');
                buf.push_str(lines[i]);
                if lines[i].contains(delim) {
                    break;
                }
            }
            joined = buf;
            joined.as_str()
        } else if first.starts_with('[') && opens > closes {
            let mut buf = String::from(first);
            while opens > closes {
                if i + 1 >= lines.len() {
                    return Err(format!(
                        "line {n}: the array of `{key}` is opened here and never closed with `]`"
                    ));
                }
                i += 1;
                let more = strip_comment(lines[i]).trim();
                if !more.is_empty() {
                    let (o, c) = brackets_outside_quotes(more);
                    opens += o;
                    closes += c;
                    buf.push(' ');
                    buf.push_str(more);
                }
            }
            joined = buf;
            joined.as_str()
        } else {
            first
        };
        let at = |e: String| format!("line {n}: {e}");
        match ctx {
            Ctx::None => {} // a key before any section - ignore (tolerant of foreign layouts)
            Ctx::Skip => {} // an unimplemented section - ignore its keys (schema-compat, no output)
            Ctx::Kern => apply_kern(&mut cfg.kern, key, val).map_err(at)?,
            // Each `Ctx` is only entered right after its table is pushed, so `last_mut()` is `Some`
            // by construction. `ok_or` says that instead of asserting it: this parses a file the user
            // hand-edits, and a shape nobody anticipated must be a line-numbered error, not an abort.
            Ctx::Cpu => {
                let e = cfg
                    .cpu
                    .last_mut()
                    .ok_or_else(|| at("[[cpu]] value before its table".into()))?;
                apply_cpu(e, key, val).map_err(at)?
            }
            Ctx::Vcpu => {
                let e = cfg
                    .vcpu
                    .last_mut()
                    .ok_or_else(|| at("[[vcpu]] value before its table".into()))?;
                apply_vcpu(e, key, val).map_err(at)?
            }
            Ctx::Gpio => {
                let e = cfg
                    .gpio
                    .last_mut()
                    .ok_or_else(|| at("[[gpio]] value before its table".into()))?;
                apply_gpio(e, key, val).map_err(at)?
            }
            Ctx::UsbPort => {
                let g = cfg
                    .gpio
                    .last_mut()
                    .ok_or_else(|| at("[[gpio.usb_ports]] outside a [[gpio]] table".into()))?;
                let port = g
                    .usb_ports
                    .last_mut()
                    .ok_or_else(|| at("[[gpio.usb_ports]] value before its table".into()))?;
                apply_usb_port(port, key, val).map_err(at)?;
            }
            Ctx::Vgpio => {
                let e = cfg
                    .vgpio
                    .last_mut()
                    .ok_or_else(|| at("[[vgpio]] value before its table".into()))?;
                apply_vgpio(e, key, val).map_err(at)?
            }
            Ctx::Disk => {
                let e = cfg
                    .disk
                    .last_mut()
                    .ok_or_else(|| at("[[disk]] value before its table".into()))?;
                apply_disk(e, key, val).map_err(at)?
            }
            Ctx::Vdisk => {
                let e = cfg
                    .vdisk
                    .last_mut()
                    .ok_or_else(|| at("[[vdisk]] value before its table".into()))?;
                apply_vdisk(e, key, val).map_err(at)?
            }
        }
        i += 1;
    }
    // TWO ENTRIES WITH THE SAME NAME ARE REFUSED, at the file rather than at each lookup.
    //
    // Every `resolve_*` finds its entry with `.find(|e| e.name == name)`, so the FIRST one wins and
    // the second is discarded without a word. Measured: a `kern.toml` with two `[[vgpu]]` blocks
    // both named `z`, one 2g and one 8g, started the workload under 2g and said nothing, so an
    // operator editing the second block would watch a cap refuse to change.
    //
    // The same shape is in every profile family and in the resource families, because it is one
    // line of code repeated, so the check belongs here where the file is built rather than once at
    // each point of use. Refusing is right rather than merciful: whichever entry the
    // operator meant, one of the two does nothing, and there is no reading of a duplicate under
    // which the file says what its author intended. It is the same judgement as two `vgpu:` profiles
    // on one command line, which is refused for the same reason.
    dup("[[vcpu]]", "name", cfg.vcpu.iter().map(|e| e.name.as_str()))?;
    dup(
        "[[vgpio]]",
        "name",
        cfg.vgpio.iter().map(|e| e.name.as_str()),
    )?;
    dup(
        "[[vdisk]]",
        "name",
        cfg.vdisk.iter().map(|e| e.name.as_str()),
    )?;
    dup("[[cpu]]", "id", cfg.cpu.iter().map(|e| e.id.as_str()))?;
    dup("[[disk]]", "name", cfg.disk.iter().map(|e| e.name.as_str()))?;
    Ok(cfg)
}

/// Refuse a repeated `name` (or `id`) within one family of config entries.
///
/// A set, not the quadratic scan it was: "a handful of profiles" was the assumption, and a file of
/// 100,000 `[[vcpu]]` tables took 143 s to validate (reported). The first repeat found is the one
/// reported: fixing the first is what an operator will do either way.
fn dup<'a>(table: &str, field: &str, names: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for a in names {
        if !seen.insert(a) {
            return Err(format!(
                "two {table} entries share `{field} = \"{a}\"`. Only the first would ever be used \
                 and the other would be silently discarded, so one of them does nothing: give them \
                 different names, or delete the one you did not mean."
            ));
        }
    }
    Ok(())
}

/// Open a new section, pushing a fresh array-of-tables entry where needed.
fn enter_section(cfg: &mut KernConfig, path: &str, n: usize) -> Result<Ctx, String> {
    Ok(match path {
        "kern" => Ctx::Kern,
        "cpu" => {
            cfg.cpu.push(CpuEntry::default());
            Ctx::Cpu
        }
        "vcpu" => {
            cfg.vcpu.push(VCpuEntry::default());
            Ctx::Vcpu
        }
        "gpio" => {
            cfg.gpio.push(GpioEntry::default());
            Ctx::Gpio
        }
        "gpio.usb_ports" => {
            let g = cfg
                .gpio
                .last_mut()
                .ok_or_else(|| format!("line {n}: [[gpio.usb_ports]] before any [[gpio]]"))?;
            g.usb_ports.push(UsbPortEntry::default());
            Ctx::UsbPort
        }
        "vgpio" => {
            cfg.vgpio.push(VGpioEntry::default());
            Ctx::Vgpio
        }
        "disk" => {
            cfg.disk.push(DiskEntry::default());
            Ctx::Disk
        }
        "vdisk" => {
            cfg.vdisk.push(VDiskEntry::default());
            Ctx::Vdisk
        }
        // Any other section is unrecognized - ignore it (and its keys) rather than fail. A kern.toml
        // is meant to be portable across kern editions, so one may carry sections this build doesn't
        // implement (e.g. a private-runtime GPU section); dropping them keeps the config loadable.
        _ => Ctx::Skip,
    })
}

// ── per-section key handlers. An unrecognized key is ignored (not an error), so a kern.toml written
//    by another kern edition - with keys this build doesn't model - still loads. ──

/// Name a key this build does not read, once per distinct key.
///
/// The parser is TOLERANT of unknown keys by design, so a `kern.toml` shared with another kern
/// edition still loads. Tolerance and silence are different things, though, and the silence is what
/// costs: a hand-written `[[vcpu]]` with `cores = 6` where the key is `cpus` produces a profile that
/// grants nothing and says nothing, and `kern compose <file> config` then reports it resolving to
/// whatever the defaults are, which reads as success. That is worse for a DOWNLOADED compose file
/// naming a locally hand-written profile, where nobody involved wrote both halves.
///
/// A warning, never a refusal: refusing would break the forward compatibility the tolerance is for.
/// DEDUPLICATED PER (SECTION, KEY), and the message says so, because the rule has a cost: three
/// `[[vcpu]]` blocks that each carry the same bad key produce ONE line, and an operator who fixes
/// only the block they were looking at leaves two broken. The alternative - one line per occurrence -
/// makes a config parsed several times per invocation print the same sentence a dozen times, which is
/// how a reader learns to skip warnings. Naming the rule in the text is what makes the trade honest.
/// A key as an error or warning shows it: whole when short, cut with its length when not. A 5 MB key
/// under [kern] was written whole to stderr by every `config get` and box start (reported).
fn clip_key(key: &str) -> std::borrow::Cow<'_, str> {
    const MAX: usize = 80;
    // A control character is shown escaped, never written raw: a key holding a NUL or an escape
    // sequence wrote it to the terminal (reported: a raw NUL in `validate` and `get`).
    if key.chars().any(char::is_control) {
        let shown: String = key
            .chars()
            .take(MAX)
            .flat_map(|c| {
                if c.is_control() {
                    c.escape_default().collect::<Vec<_>>()
                } else {
                    vec![c]
                }
            })
            .collect();
        return std::borrow::Cow::Owned(if key.chars().count() > MAX {
            format!("{shown}... ({} bytes)", key.len())
        } else {
            shown
        });
    }
    if key.len() <= MAX {
        return std::borrow::Cow::Borrowed(key);
    }
    let mut cut = MAX;
    while !key.is_char_boundary(cut) {
        cut -= 1;
    }
    std::borrow::Cow::Owned(format!("{}... ({} bytes)", &key[..cut], key.len()))
}

fn warn_unknown_key(section: &str, key: &str) {
    use std::cell::RefCell;
    use std::collections::HashSet;
    thread_local! {
        static SEEN: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
    }
    let id = format!("{section}.{key}");
    let first = SEEN.with(|s| s.borrow_mut().insert(id));
    let key = clip_key(key);
    if first {
        // `[kern]` is a single table; every other section that warns is an array of tables.
        let table = if section == "kern" {
            "[kern]".to_string()
        } else {
            format!("[[{section}]]")
        };
        eprintln!(
            "kern: warning: kern.toml: {table} has no key '{key}' in this build - it is \
             ignored, so anything it was meant to set is not set (reported once per key: if you \
             wrote it in several {table} blocks, every one of them is affected)"
        );
    }
}

fn apply_kern(k: &mut KernSettings, key: &str, v: &str) -> Result<(), String> {
    match key {
        "config_version" => k.config_version = Some(value_u32(v)?),
        "log_level" => k.log_level = Some(value_string(v)?),
        "crash_recovery" => k.crash_recovery = value_bool(v)?,
        "allow_device_grants" => k.allow_device_grants = value_bool(v)?,
        "allow_gpu_grants" => k.allow_gpu_grants = value_bool(v)?,
        "compose_privileged" => k.compose_privileged = value_bool(v)?,
        // VALIDATED HERE, where the file is read, so a typo cannot silently leave every box on a
        // policy the operator did not choose. The value decides where services LISTEN, so a value
        // nobody checked is the shape of an accident nobody notices until a port answers on the LAN.
        "publish_bind" => {
            let raw = value_string(v)?;
            match raw.trim() {
                "0.0.0.0" | "127.0.0.1" => k.publish_bind = Some(raw.trim().to_string()),
                other => {
                    return Err(format!(
                        "[kern] publish_bind = '{other}': expected \"0.0.0.0\" (Docker's default, \
                         every interface) or \"127.0.0.1\" (loopback only). A different address \
                         belongs in the port spec itself, e.g. `10.0.0.5:8080:80`"
                    ))
                }
            }
        }
        // VALIDATED HERE for `publish_bind`'s reason: a typo must not leave a stack on a policy the
        // operator did not choose, and this one decides whether a stack starts at all.
        "privileged_port" => {
            let raw = value_string(v)?;
            match raw.trim() {
                "shift" | "refuse" => k.privileged_port = Some(raw.trim().to_string()),
                other => {
                    return Err(format!(
                        "[kern] privileged_port = '{other}': expected \"shift\" (move a port kern \
                         cannot bind to one it can, and say so) or \"refuse\" (fail the box \
                         instead)"
                    ))
                }
            }
        }
        // VALIDATED HERE for `publish_bind`'s reason: the value decides when a service is killed,
        // and a size nobody parsed is a policy nobody is applying.
        "compose_memory_max" => {
            let raw = value_string(v)?;
            if kern_common::parse_binary_size(raw.trim()).is_none() {
                return Err(format!(
                    "[kern] compose_memory_max = '{raw}': expected a size like \"512m\", \"2g\" \
                     or a byte count. It is the ceiling a compose service gets when its file names \
                     none, and it also caps a `mem_limit:` that asks for more"
                ));
            }
            k.compose_memory_max = Some(raw.trim().to_string());
        }
        // VALIDATED HERE for `publish_bind`'s reason: a typo must not leave the history somewhere
        // the operator did not choose, which for "off" is the whole point of having written it.
        "sandbox_history" => {
            let raw = value_string(v)?;
            k.sandbox_history = Some(crate::history::Keep::parse(raw.trim()).ok_or_else(|| {
                let choices: Vec<String> = crate::history::Keep::ALL
                    .into_iter()
                    .map(|c| format!("\"{}\" ({})", c.word(), c.meaning()))
                    .collect();
                format!(
                    "[kern] sandbox_history = '{raw}': expected {}",
                    choices.join(", ")
                )
            })?);
        }
        // THE LOG AND RETENTION KEYS, VALIDATED HERE for `publish_bind`'s reason: a size or a
        // period nobody parsed is a bound nobody is applying, and for `log_keep_ended` a misread
        // zero would remove every ended box's log at the next start.
        "log_max_size" => {
            let raw = value_string(v)?;
            k.log_max_size = Some(
                kern_common::parse_binary_size(raw.trim())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        format!(
                            "[kern] log_max_size = '{raw}': expected a size like \"10m\" or \
                             \"300m\", more than zero. Every box's log rotates at it unless the \
                             box sets --log-max-size"
                        )
                    })?,
            );
        }
        "log_max_file" => {
            let n = value_u32(v)?;
            if n == 0 {
                return Err(
                    "[kern] log_max_file = 0: expected 1 or more (it counts the active file, as \
                     Docker's max-file does)"
                        .into(),
                );
            }
            k.log_max_file = Some(n);
        }
        "log_keep_ended" => {
            let raw = value_string(v)?;
            k.log_keep_ended_s = Some(parse_keep_secs(&raw).ok_or_else(|| {
                format!(
                    "[kern] log_keep_ended = '{raw}': expected a duration like \"30m\", \"24h\" or \
                     \"7d\", at least one second"
                )
            })?);
        }
        "net_pool" => {
            let n = value_u32(v)?;
            k.net_pool = Some(u8::try_from(n).ok().filter(|n| *n <= 8).ok_or_else(|| {
                format!("[kern] net_pool = {n}: expected 0 to 8 (each ready NAT holds about 15 MB)")
            })?);
        }
        "build_keep" => {
            let n = value_u32(v)?;
            if n == 0 {
                return Err(
                    "[kern] build_keep = 0: expected 1 or more (to remove every record, run \
                     `kern build prune --keep 0`)"
                        .into(),
                );
            }
            k.build_keep = Some(n);
        }
        "sandbox_transcripts" => k.sandbox_transcripts = Some(value_bool(v)?),
        "local_domains" => k.local_domains = Some(value_bool(v)?),
        "log_driver" => {
            let d = value_string(v)?;
            crate::cli::log_driver_flags(&d).map_err(|e| format!("[kern] log_driver = {e}"))?;
            k.log_driver = Some(d);
        }
        "data_dir" | "images_dir" | "volumes_dir" | "logs_dir" | "history_dir" => {
            let raw = value_string(v)?;
            let dir = Some(check_data_dir(&raw).map_err(|e| format!("[kern] {key} = {e}"))?);
            match key {
                "data_dir" => k.data_dir = dir,
                "images_dir" => k.images_dir = dir,
                "volumes_dir" => k.volumes_dir = dir,
                "logs_dir" => k.logs_dir = dir,
                _ => k.history_dir = dir,
            }
        }
        "local_domains_port" => {
            let n = value_u32(v)?;
            k.local_domains_port =
                Some(u16::try_from(n).ok().filter(|p| *p > 0).ok_or_else(|| {
                    format!("[kern] local_domains_port = {n}: expected a port, 1 to 65535")
                })?);
        }
        "sandbox_transcripts_max_size" => {
            let raw = value_string(v)?;
            k.sandbox_transcripts_max_size = Some(
                kern_common::parse_binary_size(raw.trim())
                    .filter(|n| *n >= TRANSCRIPTS_MIN_BYTES)
                    .ok_or_else(|| {
                        format!(
                            "[kern] sandbox_transcripts_max_size = '{raw}': expected a size like \
                             \"16m\" or \"100m\", at least 64k"
                        )
                    })?,
            );
        }
        "sandbox_history_max_size" => {
            let raw = value_string(v)?;
            k.sandbox_history_max_size = Some(
                kern_common::parse_binary_size(raw.trim())
                    .filter(|n| *n >= HISTORY_MIN_BYTES)
                    .ok_or_else(|| {
                        format!(
                            "[kern] sandbox_history_max_size = '{raw}': expected a size like \
                             \"1m\" or \"10m\", at least 4k. The history keeps this file and one \
                             rotated generation"
                        )
                    })?,
            );
        }
        _ => warn_unknown_key("kern", key),
    }
    Ok(())
}

fn apply_cpu(e: &mut CpuEntry, key: &str, v: &str) -> Result<(), String> {
    match key {
        "id" => e.id = value_string(v)?,
        "cores" => e.cores = Some(value_f64(v)?),
        "memory" => e.memory = Some(value_string(v)?),
        "cpuset" => e.cpuset = Some(value_string(v)?),
        "numa" => e.numa = Some(value_i32(v)?),
        "name" => e.name = Some(value_string(v)?),
        // Keys RENAMED in this schema: reject with a migration hint instead of silently ignoring
        // them (unknown-key tolerance) - an ignored capacity key would misstate the host budget.
        "vcpus" => return Err("[[cpu]] 'vcpus' was renamed to 'cores'".into()),
        "cpus" => {
            return Err(
                "[[cpu]] 'cpus' was renamed: use 'cores' for capacity or 'cpuset' for CPU pinning"
                    .into(),
            )
        }
        _ => warn_unknown_key("cpu", key),
    }
    Ok(())
}

fn apply_vcpu(e: &mut VCpuEntry, key: &str, v: &str) -> Result<(), String> {
    match key {
        "name" => e.name = value_string(v)?,
        "backend" => e.backend = Some(value_string(v)?),
        "cpuset" => e.cpuset = Some(value_string(v)?),
        "cpus" => {
            e.cpus = Some(value_f64(v).map_err(|orig| {
                // A LEGACY string pin (`cpus = "0-3"`) can't parse as the new f64 quota - point at the
                // rename (`cpus` = quota, pin moved to `cpuset`) instead of a bare "expected a number".
                let unq = v.trim().trim_matches(['"', '\'']);
                if is_cpu_list(unq) {
                    "'cpus' is now the core quota (a number, like --cpus); the CPU pin list moved to \
                     'cpuset' (--cpuset-cpus)"
                        .to_string()
                } else {
                    orig
                }
            })?);
        }
        "numa" => e.numa = Some(value_i32(v)?),
        "memory" => e.memory = Some(value_string(v)?),
        "nice" => e.nice = value_i32(v)?,
        "extends" => e.extends = Some(value_string(v)?),
        // Keys RENAMED in this schema: reject with a migration hint rather than silently ignoring
        // them. Silence here is dangerous - an ignored `vcpus` drops the CPU quota, and a legacy
        // `cpus` pin would be re-read as a quota: a silently-WRONG resource limit, no error.
        "vcpus" => {
            return Err(
                "'vcpus' was renamed: use 'cpus' for the core quota (--cpus) and \
                        'cpuset' for CPU pinning (--cpuset-cpus)"
                    .into(),
            )
        }
        "priority" => {
            return Err(
                "'priority' was removed: use 'nice' (-20 high .. 19 low, the --nice flag)".into(),
            )
        }
        _ => warn_unknown_key("vcpu", key),
    }
    Ok(())
}

fn apply_gpio(e: &mut GpioEntry, key: &str, v: &str) -> Result<(), String> {
    match key {
        "id" => e.id = value_string(v)?,
        "name" => e.name = Some(value_string(v)?),
        "total_pins" => e.total_pins = Some(value_u32(v)?),
        "pins" => e.pins = value_u32_array(v)?,
        "pwm" => e.pwm = value_u32_array(v)?,
        "adc" => e.adc = value_u32_array(v)?,
        "onewire" => e.onewire = value_u32_array(v)?,
        "i2c" => e.i2c = value_str_array(v)?,
        "spi" => e.spi = value_str_array(v)?,
        "uart" => e.uart = value_str_array(v)?,
        "can" => e.can = value_str_array(v)?,
        "camera" => e.camera = value_str_array(v)?,
        "audio" => e.audio = value_str_array(v)?,
        "leds" => e.leds = value_str_array(v)?,
        "bluetooth" => e.bluetooth = value_str_array(v)?,
        "usb" => e.usb = value_str_array(v)?,
        "input" => e.input = value_str_array(v)?,
        "midi" => e.midi = value_str_array(v)?,
        "display" => e.display = value_str_array(v)?,
        "net" => e.net = value_str_array(v)?,
        "extra" => e.extra = value_str_array(v)?,
        _ => warn_unknown_key("gpio", key),
    }
    Ok(())
}

fn apply_usb_port(e: &mut UsbPortEntry, key: &str, v: &str) -> Result<(), String> {
    match key {
        "bus" => e.bus = value_u32(v)?,
        "port" => e.port = value_u32(v)?,
        "usb" => e.usb = Some(value_string(v)?),
        "name" => e.name = Some(value_string(v)?),
        "reserved" => e.reserved = Some(value_string(v)?),
        _ => warn_unknown_key("usb_port", key),
    }
    Ok(())
}

fn apply_vgpio(e: &mut VGpioEntry, key: &str, v: &str) -> Result<(), String> {
    match key {
        "name" => e.name = value_string(v)?,
        "backend" => e.backend = value_string(v)?,
        "pins" => e.pins = value_u32_array(v)?,
        "pwm" => e.pwm = value_u32_array(v)?,
        "adc" => e.adc = value_u32_array(v)?,
        "onewire" => e.onewire = value_u32_array(v)?,
        "i2c" => e.i2c = value_str_array(v)?,
        "spi" => e.spi = value_str_array(v)?,
        "uart" => e.uart = value_str_array(v)?,
        "can" => e.can = value_str_array(v)?,
        "camera" => e.camera = value_str_array(v)?,
        "audio" => e.audio = value_str_array(v)?,
        "leds" => e.leds = value_str_array(v)?,
        "bluetooth" => e.bluetooth = value_str_array(v)?,
        "usb" => e.usb = value_str_array(v)?,
        "input" => e.input = value_str_array(v)?,
        "midi" => e.midi = value_str_array(v)?,
        "display" => e.display = value_str_array(v)?,
        "net" => e.net = value_str_array(v)?,
        "extra" => e.extra = value_str_array(v)?,
        _ => warn_unknown_key("vgpio", key),
    }
    Ok(())
}

fn apply_disk(e: &mut DiskEntry, key: &str, v: &str) -> Result<(), String> {
    match key {
        // `id` is the canonical identifier key (matches [[cpu]]/[[gpio]]); `name` stays a
        // back-compat alias so configs written before the rename keep loading.
        "id" | "name" => e.name = value_string(v)?,
        "path" => e.path = value_string(v)?,
        "default" => e.default = value_bool(v)?,
        "size" => e.size = Some(value_string(v)?),
        "iops" => e.iops = Some(value_u64(v)?),
        "bandwidth" => e.bandwidth = Some(value_string(v)?),
        "device" => e.device = Some(value_string(v)?),
        "model" => e.model = Some(value_string(v)?),
        _ => warn_unknown_key("disk", key),
    }
    Ok(())
}

fn apply_vdisk(e: &mut VDiskEntry, key: &str, v: &str) -> Result<(), String> {
    match key {
        "name" => e.name = value_string(v)?,
        "backend" => e.backend = value_string(v)?,
        "size" => e.size = Some(value_string(v)?),
        "iops" => e.iops = Some(value_u64(v)?),
        "bandwidth" => e.bandwidth = Some(value_string(v)?),
        "persistent" => e.persistent = value_bool(v)?,
        _ => warn_unknown_key("vdisk", key),
    }
    Ok(())
}

// ── low-level TOML value/line helpers ──

/// Drop a `#` comment outside a quoted string.
fn strip_comment(line: &str) -> &str {
    kern_common::toml_lite::strip_comment(line)
}

/// How many `[` and `]` a line holds OUTSIDE quoted strings: the balance that says whether a
/// multi-line array is still open, so a `name = "has ] bracket"` value neither opens nor closes one.
///
/// A BACKSLASH ESCAPES INSIDE A BASIC (`"`) STRING, as TOML says, and not inside a literal (`'`) one:
/// `"a\"["` is one string holding a quote and a bracket, and reading its `\"` as the end of the string
/// turned the `[` into an opener, so a valid array was "never closed" (reported).
pub(crate) fn brackets_outside_quotes(line: &str) -> (usize, usize) {
    let (mut opens, mut closes, mut q, mut esc) = (0usize, 0usize, 0u8, false);
    for b in line.bytes() {
        if q == b'"' && esc {
            esc = false;
            continue;
        }
        match b {
            b'\\' if q == b'"' => esc = true,
            b'"' | b'\'' if q == 0 => q = b,
            _ if b == q => q = 0,
            b'[' if q == 0 => opens += 1,
            b']' if q == 0 => closes += 1,
            _ => {}
        }
    }
    (opens, closes)
}

/// The key of a `key = value` line as TOML names it, or `None` when it is not a key TOML allows.
///
/// `"log_max_size"` and `'log_max_size'` ARE `log_max_size`: a quoted key is the same key, so it is
/// applied, and written twice with the bare one it is a duplicate (both reported missed). A bare key
/// is letters, digits, `_` and `-`, with `.` for a dotted key: anything else, such as a BOM pasted in
/// the middle of the file that became part of the name, is not TOML and is refused by line instead of
/// being read as an unknown key nobody wrote. A dotted key with quoted parts is passed through whole:
/// no kern key has that shape, so it is read past as unknown.
pub(crate) fn toml_key(raw: &str) -> Option<std::borrow::Cow<'_, str>> {
    let segs = key_path(raw)?;
    Some(std::borrow::Cow::Owned(if segs.len() == 1 {
        segs.into_iter().next().unwrap_or_default()
    } else {
        segs.join(".")
    }))
}

/// A TOML key (or table header path) as its segments: bare (`A-Za-z0-9_-`), basic-quoted with its
/// escapes decoded, or literal-quoted, separated by `.` with optional whitespace around each dot.
/// `None` for anything TOML does not accept as a key.
///
/// THE SEGMENTS ARE WHAT IS COMPARED, never the spelling. The `kern.` refusal and the `[kern]`
/// header were matched on how they were written, and every other spelling of the same key got past
/// both (reported: `[ "kern" ]`, `"kern".log_max_size`, `kern . log_max_size`, `"\u006bern".x` all
/// passed `validate` and were never applied, and `config set` then wrote a second `[kern]`), while
/// the single quoted key `"kern.log_max_size"`, which is NOT the kern table, was refused.
pub(crate) fn key_path(raw: &str) -> Option<Vec<String>> {
    let bare = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut out = Vec::new();
    let mut rest = raw.trim();
    loop {
        rest = rest.trim_start();
        let (seg, after) = if let Some(r) = rest.strip_prefix('"') {
            let mut end = None;
            let mut esc = false;
            for (i, c) in r.char_indices() {
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    end = Some(i);
                    break;
                }
            }
            let e = end?;
            (unescape_basic(&r[..e])?, &r[e + 1..])
        } else if let Some(r) = rest.strip_prefix('\'') {
            let e = r.find('\'')?;
            (r[..e].to_string(), &r[e + 1..])
        } else {
            let e = rest
                .find(|c: char| c == '.' || c.is_whitespace())
                .unwrap_or(rest.len());
            let seg = &rest[..e];
            if seg.is_empty() || !seg.chars().all(bare) {
                return None;
            }
            (seg.to_string(), &rest[e..])
        };
        out.push(seg);
        let after = after.trim_start();
        if after.is_empty() {
            return Some(out);
        }
        rest = after.strip_prefix('.')?;
    }
}

/// The contents of a TOML basic string with its escapes decoded, or `None` for an escape TOML does
/// not define (or an unescaped quote).
fn unescape_basic(inner: &str) -> Option<String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => {
                let e = chars.next()?;
                match e {
                    'b' => out.push('\u{8}'),
                    't' => out.push('\t'),
                    'n' => out.push('\n'),
                    'f' => out.push('\u{c}'),
                    'r' => out.push('\r'),
                    'e' => out.push('\u{1b}'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'u' | 'U' => {
                        let n = if e == 'u' { 4 } else { 8 };
                        let hex: String = (0..n).map_while(|_| chars.next()).collect();
                        if hex.len() != n {
                            return None;
                        }
                        let code = u32::from_str_radix(&hex, 16).ok()?;
                        out.push(char::from_u32(code)?);
                    }
                    _ => return None,
                }
            }
            c => out.push(c),
        }
    }
    Some(out)
}

/// `[x]` → `(false, "x")`, `[[x]]` → `(true, "x")`; `None` if not a header. Inner is trimmed.
fn section_header(line: &str) -> Option<(bool, &str)> {
    if let Some(inner) = line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
        return Some((true, inner.trim()));
    }
    if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Some((false, inner.trim()));
    }
    None
}

fn value_string(v: &str) -> Result<String, String> {
    kern_common::toml_lite::quoted_string(v)
}

fn value_bool(v: &str) -> Result<bool, String> {
    kern_common::toml_lite::parse_bool(v)
}

fn value_f64(v: &str) -> Result<f64, String> {
    v.trim()
        .parse::<f64>()
        .ok()
        .filter(|f| f.is_finite())
        .ok_or_else(|| format!("expected a number, got `{}`", v.trim()))
}

fn value_i32(v: &str) -> Result<i32, String> {
    v.trim()
        .parse::<i32>()
        .map_err(|_| format!("expected an integer, got `{}`", v.trim()))
}

fn value_u32(v: &str) -> Result<u32, String> {
    v.trim()
        .parse::<u32>()
        .map_err(|_| format!("expected a non-negative integer, got `{}`", v.trim()))
}

fn value_u64(v: &str) -> Result<u64, String> {
    v.trim()
        .parse::<u64>()
        .map_err(|_| format!("expected a non-negative integer, got `{}`", v.trim()))
}

/// The `a, b, c` inside an array `[ ... ]`, split on commas that are not inside a quoted string.
fn array_items(v: &str) -> Result<Vec<String>, String> {
    let v = v.trim();
    let inner = v
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("expected an array `[...]`, got `{v}`"))?;
    Ok(kern_common::toml_lite::split_top_commas(inner))
}

fn value_str_array(v: &str) -> Result<Vec<String>, String> {
    array_items(v)?
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| value_string(s.trim()))
        .collect()
}

fn value_u32_array(v: &str) -> Result<Vec<u32>, String> {
    array_items(v)?
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| value_u32(s.trim()))
        .collect()
}

// ─────────────────────────────── load + resolve ───────────────────────────────

/// Default config location: `$XDG_CONFIG_HOME/kern/kern.toml`, else `~/.config/kern/kern.toml`.
/// The conventional XDG location.
pub fn default_path() -> Option<std::path::PathBuf> {
    // An empty or relative `XDG_CONFIG_HOME` is unset (`crate::xdg_base`): otherwise it forms a
    // *relative* `kern/kern.toml` and the config lands in the current directory.
    crate::kern_xdg_root("XDG_CONFIG_HOME", ".config").map(|r| r.join("kern.toml"))
}

/// The config file **in effect** for this invocation: `KERN_CONFIG` when set and non-empty, else
/// [`default_path`]. One answer for every caller.
///
/// This exists because the readers and the writers used to resolve it differently: `kern config
/// list` read through [`load`], which honours `KERN_CONFIG`, while `config add`/`rm`/`setup`/`edit`
/// went straight to [`default_path`]. With `KERN_CONFIG` pointing at a project file, the listing
/// showed that file and the edit silently went into `~/.config/kern/kern.toml` - a write landing in
/// a file the user is not looking at, with no message either way. An explicit `--config` on a `box`
/// or `run` command still wins for THAT command's read (it is passed to `load`); it is not a global
/// flag and never reaches the config-editing verbs, which is why it is absent here.
pub fn active_path() -> Option<std::path::PathBuf> {
    active_path_impl(crate::global_env("KERN_CONFIG"), default_path())
}

/// Testable core of [`active_path`] (same split as [`load_impl`], for the same reason: the rule is
/// worth asserting without touching the process environment). An empty `KERN_CONFIG` counts as
/// unset - exported-but-blank is how a shell script passes "no override", and treating it as a path
/// would write `kern.toml` into the current directory.
fn active_path_impl(
    env_cfg: Option<std::ffi::OsString>,
    default: Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    env_cfg
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or(default)
}

/// Load `kern.toml` from `path` (or the default location). A missing file is not an error - it
/// yields an empty config, so profiles are simply "not found". A present-but-malformed file IS an
/// error (with its line).
pub fn load(path: Option<&str>) -> Result<KernConfig, String> {
    load_impl(path, crate::global_env("KERN_CONFIG"), &default_path())
}

thread_local! {
    static LOAD_CACHE: std::cell::RefCell<
        std::collections::HashMap<String, Result<std::rc::Rc<KernConfig>, String>>,
    > = std::cell::RefCell::new(std::collections::HashMap::new());
}

/// Forget what [`load_cached`] read, after this process itself changed `kern.toml` (`kern top`
/// moving `data_dir`), so every path resolved after the change sees the new value.
pub(crate) fn forget_cached() {
    LOAD_CACHE.with(|c| c.borrow_mut().clear());
}

/// [`load`], memoised for the life of this process.
///
/// MEASURED BOTTLENECK. A 200-service compose stack whose services name a profile opened
/// `kern.toml` **601 times** - three per service, because the validation pass, the printing pass and
/// the device gate each resolve per box and each resolution loaded the file from disk and re-parsed
/// it. The work is identical every time: one invocation of `kern` sees one config.
///
/// Keyed on the RESOLVED source, not on the caller's argument, so `--config x.toml` and the default
/// that happens to be `x.toml` share one entry and an explicit path never collides with the default.
/// The key includes `KERN_CONFIG`, which `load` also consults.
///
/// A FAILED LOAD IS CACHED TOO. An unreadable or malformed config is a property of the file, and
/// re-reading it inside one process cannot change the answer while it can change the ERROR (a file
/// edited mid-run would make two consumers disagree about the same stack). Callers that want the
/// current state of the disk are separate invocations, which is what `config` and `up` already are.
///
/// Thread-local rather than a global lock: this is a one-shot CLI, the cache is per-thread state with
/// no sharing, and there is no lock to contend or to deadlock on.
pub fn load_cached(path: Option<&str>) -> Result<std::rc::Rc<KernConfig>, String> {
    use std::rc::Rc;
    let key = format!(
        "{}\u{1}{}",
        path.unwrap_or_default(),
        crate::global_env("KERN_CONFIG")
            .map(|v| v.to_string_lossy().into_owned())
            .unwrap_or_default()
    );
    LOAD_CACHE.with(|c| {
        // Borrow, look up, DROP the borrow before loading: `load` runs arbitrary parsing code and a
        // borrow held across it would be a `RefCell` panic waiting for the first re-entrant caller.
        if let Some(hit) = c.borrow().get(&key) {
            return hit.clone();
        }
        let fresh = load(path).map(Rc::new);
        c.borrow_mut().insert(key, fresh.clone());
        fresh
    })
}

/// Testable core of [`load`]. Precedence: explicit `--config` > `KERN_CONFIG` env > default location.
/// A source named *explicitly* (either of the first two) that is missing/malformed is an error; a
/// merely-absent default yields an empty config (profiles simply "not found").
fn load_impl(
    path: Option<&str>,
    env_cfg: Option<std::ffi::OsString>,
    default: &Option<std::path::PathBuf>,
) -> Result<KernConfig, String> {
    let explicit = path.is_some() || env_cfg.is_some();
    let p = match path {
        Some(p) => std::path::PathBuf::from(p),
        None => match env_cfg {
            Some(e) => std::path::PathBuf::from(e),
            None => match default.as_ref().filter(|p| p.exists()) {
                Some(p) => p.clone(),
                None => return Ok(KernConfig::default()),
            },
        },
    };
    match std::fs::read_to_string(&p) {
        Ok(text) => parse(&text).map_err(|e| format!("{}: {e}", p.display())),
        // Only ABSENCE is "no config": the default was seen to exist a moment ago, and a file that
        // is there but unreadable (not UTF-8, no permission) is a config kern is not applying,
        // which has to be said rather than read as empty.
        Err(e) if !explicit && e.kind() == std::io::ErrorKind::NotFound => {
            Ok(KernConfig::default())
        }
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// A `prefix:name` profile reference on the command line.
pub enum ProfileRef<'a> {
    Vcpu(&'a str),
    Vgpio(&'a str),
    Vdisk(&'a str),
}

/// Classify a leading command token as a resource-profile reference, or `None` if it's the command.
pub fn classify(token: &str) -> Option<ProfileRef<'_>> {
    token
        .strip_prefix("vcpu:")
        .map(ProfileRef::Vcpu)
        .or_else(|| token.strip_prefix("vgpio:").map(ProfileRef::Vgpio))
        .or_else(|| token.strip_prefix("vdisk:").map(ProfileRef::Vdisk))
}

/// The CPU/memory limits a resolved `[[vcpu]]` profile contributes, in the same units the CLI flags
/// use - so applying a profile is just "fill the flags the user didn't set".
#[derive(Debug, Default, PartialEq)]
pub struct ResolvedCpu {
    pub memory: Option<u64>,
    pub cpus: Option<f64>,
    pub cpuset: Option<String>,
    pub nice: Option<i32>,
}

/// Resolve a `[[vcpu]]` entry to concrete limits: `cpus`→quota, `cpuset`/`numa`→pinning,
/// `memory`→bytes, `nice`→nice. `extends` is followed one level (a base profile).
pub fn resolve_vcpu(cfg: &KernConfig, name: &str) -> Result<ResolvedCpu, String> {
    // A profile attached at the box/run boundary enforces the mandatory `backend` here too (not just
    // at save time), so a hand-edited kern.toml with a missing/dangling backend fails loudly.
    validate_profile_refs(cfg, "vcpu", name).map_err(|m| format!("[[vcpu]] '{name}': {m}"))?;
    resolve_vcpu_seen(cfg, name, &mut Vec::new())
}

/// `extends` is followed recursively (a base may itself extend another). `seen` tracks the chain so a
/// cycle (`a extends b`, `b extends a`, or `a extends a`) is reported as an error instead of
/// recursing until the stack overflows and the process aborts.
fn resolve_vcpu_seen(
    cfg: &KernConfig,
    name: &str,
    seen: &mut Vec<String>,
) -> Result<ResolvedCpu, String> {
    if seen.iter().any(|s| s == name) {
        seen.push(name.to_string());
        return Err(format!("[[vcpu]] 'extends' cycle: {}", seen.join(" -> ")));
    }
    seen.push(name.to_string());
    let e = cfg.vcpu_named(name).ok_or_else(|| {
        // NAME THE COMMAND, not just the file. A compose file that references a profile through
        // `x-kern-vcpu` is written by whoever wrote the service; the person reading this error
        // is the operator who has to create the grant, and sending them to a document to find out
        // how costs a round trip that one line removes. `config add` then lists the valid flags
        // for the kind if the next attempt gets them wrong.
        format!(
            "no [[vcpu]] profile named '{name}' in kern.toml - create it with \
                 `kern config add vcpu:{name} …`"
        )
    })?;
    // Same schema the forms/`config add` enforce, applied to a possibly hand-edited file so a bad
    // value fails HERE with a clear message rather than silently doing nothing.
    let ctx = |m: String| format!("[[vcpu]] '{name}': {m}");
    validate_profile_name(&e.name).map_err(ctx)?;
    if let Some(c) = &e.cpuset {
        check_cpus(c).map_err(ctx)?;
    }
    // Base (extends) first, then this entry overrides.
    let mut r = ResolvedCpu::default();
    if let Some(base) = &e.extends {
        r = resolve_vcpu_seen(cfg, base, seen)?;
    }
    if let Some(q) = e.cpus {
        // Same positivity rule the form / `config add` enforce (`profile_line`): a hand-edited
        // `cpus = 0` / `-4` / `inf` would otherwise resolve to a quota the cgroup backend floors to
        // ~1% of a core - a silent near-freeze rather than the clear error this resolver promises.
        if !q.is_finite() || q <= 0.0 {
            return Err(ctx(format!(
                "cpus must be a positive number of cores (got {q})"
            )));
        }
        r.cpus = Some(q);
    }
    if let Some(m) = &e.memory {
        r.memory =
            Some(size_to_bytes(m).ok_or_else(|| format!("bad memory '{m}' in [[vcpu]] '{name}'"))?);
    }
    // Pinning: explicit `cpuset`, else derive from `numa` node's cpulist.
    if let Some(c) = &e.cpuset {
        r.cpuset = Some(c.clone());
    } else if let Some(node) = e.numa {
        if let Some(list) = numa_cpulist(node) {
            r.cpuset = Some(list);
        }
    }
    // Scheduling niceness (-20 high … 19 low), like `--nice`.
    if e.nice != 0 {
        r.nice = Some(e.nice.clamp(-20, 19));
    }
    Ok(r)
}

/// A resolved `[[vgpio]]` profile: the concrete host device nodes and sysfs directories the box
/// should expose.
#[derive(Debug, Default, PartialEq)]
pub struct ResolvedVgpio {
    pub name: String,
    /// Character device nodes to bind into the box's `/dev` (gpiochips + `/dev/*` peripherals).
    pub devs: Vec<String>,
    /// sysfs directories to bind into the box's `/sys` (pwm / adc / 1-wire / leds).
    pub sysfs: Vec<String>,
    /// The requested GPIO pins (for the `KERN_VGPIO_PINS` env var in the no-sandbox `run` path).
    pub pins: Vec<u32>,
}

/// Resolve a `[[vgpio]]` entry to the concrete host paths that exist right now. The rule:
/// `pins` → every `/dev/gpiochipN` (the chip exposes all its lines; per-pin isolation is metadata);
/// `pwm`/`adc`/`onewire`/`leds` → their sysfs dirs; the string fields (`i2c`/`spi`/`uart`/`can`/
/// `camera`/`audio`/…) are `/dev/*` paths, **canonicalized and re-checked to stay under `/dev/`** so
/// a symlink can't redirect the bind outside `/dev`. Only paths that exist on this host are returned.
pub fn resolve_vgpio(cfg: &KernConfig, name: &str) -> Result<ResolvedVgpio, String> {
    let e = cfg.vgpio_named(name).ok_or_else(|| {
        // NAME THE COMMAND, not just the file. A compose file that references a profile through
        // `x-kern-vgpio` is written by whoever wrote the service; the person reading this error
        // is the operator who has to create the grant, and sending them to a document to find out
        // how costs a round trip that one line removes. `config add` then lists the valid flags
        // for the kind if the next attempt gets them wrong.
        format!(
            "no [[vgpio]] profile named '{name}' in kern.toml - create it with \
                 `kern config add vgpio:{name} …`"
        )
    })?;
    // `backend` is MANDATORY (`gpio:<id>` or the reserved `host`): enforced here so an attached,
    // hand-edited profile with a missing/dangling backend fails loudly, not silently.
    let ctx = |m: String| format!("[[vgpio]] '{name}': {m}");
    validate_profile_refs(cfg, "vgpio", name).map_err(ctx)?;
    validate_profile_name(&e.name).map_err(ctx)?;
    check_pins(&e.pins).map_err(ctx)?;
    let mut devs = Vec::new();
    let mut sysfs = Vec::new();

    // pins → every gpiochip node (single readdir). HONEST LIMITATION:
    // GPIO isolation is *chip-granular*, not per-line - a `/dev/gpiochipN` chardev exposes ALL lines
    // of that controller via ioctl, and requesting any pin binds every gpiochip present. The per-pin
    // list is cooperative metadata (exported as `KERN_VGPIO_PINS` on the no-sandbox `run` path only,
    // never inside a box, where it selects devices and nothing else), not a kernel boundary. Documented
    // in SECURITY.md so a profile author isn't misled into thinking `pins = [17]` hands out only
    // line 17.
    if !e.pins.is_empty() {
        if let Ok(entries) = std::fs::read_dir("/dev") {
            let mut chips: Vec<String> = entries
                .flatten()
                .filter_map(|d| d.file_name().to_str().map(str::to_string))
                .filter(|s| s.starts_with("gpiochip") && s[8..].bytes().all(|b| b.is_ascii_digit()))
                .map(|s| format!("/dev/{s}"))
                .collect();
            chips.sort();
            devs.extend(chips);
        }
    }

    // sysfs-backed peripherals - only if the dir exists.
    let mut push_sysfs = |p: String| {
        if std::path::Path::new(&p).is_dir() {
            sysfs.push(p);
        }
    };
    for &ch in &e.pwm {
        push_sysfs(format!("/sys/class/pwm/pwmchip{ch}"));
    }
    for &ch in &e.adc {
        push_sysfs(format!("/sys/bus/iio/devices/iio:device{ch}"));
    }
    if !e.onewire.is_empty() {
        push_sysfs("/sys/bus/w1/devices".to_string());
    }
    for led in &e.leds {
        // A LED is a simple name under /sys/class/leds - never a path (no traversal into the host).
        // The same predicate `profile_line` refuses at SAVE: here it only SKIPS, because a file that is
        // already on disk must not make this host unable to start a box. See `is_simple_led_name`.
        if !is_simple_led_name(led) {
            eprintln!("kern: vgpio led '{led}' is not a simple name - skipped");
            continue;
        }
        push_sysfs(format!("/sys/class/leds/{led}"));
    }

    // Direct `/dev/*` device nodes: canonicalize, require the real path stays under `/dev/`, AND
    // refuse the dangerous ones. "Under /dev/" is NOT a sufficient boundary - it still includes
    // `/dev/mem` (physical RAM), `/dev/sda` (the host disk), `/dev/kmem`, `/dev/port`. vGPIO passes
    // *character peripherals* (buses, serial, cameras, sound), never storage or raw memory - so we
    // deny every block device (that's `vdisk`'s job) and the raw-memory char nodes. This closes the
    // hole where an `extra = "/dev/mem"` in a hand-written or imported profile would otherwise bind
    // physical memory into a box.
    for path in vgpio_device_paths(e) {
        match std::fs::canonicalize(&path) {
            Ok(real) if real.starts_with("/dev/") && is_dangerous_dev(&real) => {
                eprintln!(
                    "kern: vgpio device {path} → {} gives the box control over the host (disk / memory / watchdog / firmware / tun / fuse) - refused",
                    real.display()
                );
            }
            Ok(real) if real.starts_with("/dev/") => {
                // Not dangerous, but if it's an UNRECOGNIZED kind (only reachable via `extra`), bind it
                // yet flag it - the expert escape hatch stays open, an accidental pick gets a heads-up.
                if !is_recognized_dev(&real) {
                    eprintln!(
                        "kern: vgpio binding {} - not a recognized peripheral kind; ensure this is intended",
                        real.display()
                    );
                }
                // Binding a node the caller cannot OPEN produces a box where the device is visible
                // and unusable, which reads as "kern is broken" rather than "the host permissions say
                // no". kern deliberately does not elevate: a rootless box inherits the caller's
                // access, so `/dev/i2c-5` at root:root 0600 stays shut. Say it here, once, with the
                // fix - this is where all three ways of writing a profile converge.
                //
                // One-directional by construction: the box runs as this user or as a mapped subuid
                // with no MORE access, so "the caller cannot open it" implies the box cannot either.
                // The converse is not claimed (the check is skipped, never inverted, on error).
                if !can_open(&real) {
                    eprintln!(
                        "kern: vgpio device {} is not readable/writable by this user ({}) - the box will see the node and fail to open it; add yourself to its group or relax its mode on the host",
                        real.display(),
                        dev_owner_hint(&real)
                    );
                }
                devs.push(real.to_string_lossy().into_owned());
            }
            Ok(real) => {
                eprintln!(
                    "kern: vgpio device {path} resolves to {} (outside /dev/) - skipped",
                    real.display()
                );
            }
            Err(_) => {
                // Absent on this host. Skipping is right and stays right: a profile written for a Pi
                // and attached on a desktop must not fail over a `/dev/gpiochip0` that machine does
                // not have, which is what makes a profile portable at all.
                //
                // But a typo looks exactly like a portable profile from here - `/dev/i2c-l` for
                // `/dev/i2c-1` skips just as quietly - and the box then starts without the device its
                // author asked for, with nothing said. Every other arm of this match speaks; this one
                // was the last silent path in the function. A NOTE, not an error: the box still runs.
                eprintln!(
                    "kern: vgpio device {path} is not present on this host - skipped (fine for a \
                     profile shared across machines; check the spelling if you expected it here)"
                );
            }
        }
    }

    // `net` is parsed and preserved for round-trip, but a vGPIO profile does not (yet) move a network
    // interface into the box - so say so rather than silently doing nothing. (Note: this is interface
    // passthrough, NOT the box's `--net`/`--network` host-network SHARING - a different mechanism; we
    // deliberately don't point at `--net` here to avoid conflating the two.)
    if !e.net.is_empty() {
        eprintln!(
            "kern: vgpio '{}' sets net={:?}, but vgpio does not attach network interfaces yet - ignored",
            e.name, e.net
        );
    }

    Ok(ResolvedVgpio {
        name: e.name.clone(),
        devs,
        sysfs,
        pins: e.pins.clone(),
    })
}

/// The canonical `/dev` path of an i2c bus reference. `"1"` or `"i2c-1"` → `Some("/dev/i2c-1")`;
/// a full `/dev/…` path or anything that isn't a plain bus number → `None` (the caller keeps it as-is
/// or rejects it). The single source of truth for i2c normalization, shared by the resolver here and
/// the TUI's edit-seed dedup so the two can't drift apart. Validates all-digits BEFORE building the
/// path, so a crafted `"1/../spi0"` can never concatenate into `/dev/i2c-1/../spi0` → `/dev/spi0`.
pub(crate) fn canon_i2c_bus(s: &str) -> Option<String> {
    if s.starts_with('/') {
        return None;
    }
    let n = s.strip_prefix("i2c-").unwrap_or(s);
    (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then(|| format!("/dev/i2c-{n}"))
}

/// Is this a LED as `/sys/class/leds` names one: a simple name, never a path?
///
/// ONE PREDICATE, TWO POLICIES, and the second one is why this exists. The resolver has always
/// skipped a malformed LED with a warning at box start, which is right for a file that is already on
/// disk: one bad entry must not make a host unable to start boxes. But `kern config add vgpio:x --leds
/// /sys/class/leds/ACT` ACCEPTED that path and wrote it, so the mistake surfaced later, as a warning
/// about a grant that silently did nothing. MEASURED on a Raspberry Pi 5: the profile was written, the
/// box started, `/sys/class/leds` inside it was empty, and the only clue was one line on stderr.
///
/// `extra` and `i2c` already refuse a malformed value at SAVE for exactly this reason, with that
/// reasoning written next to them; `leds` was the third field of the same shape and did not.
pub(crate) fn is_simple_led_name(led: &str) -> bool {
    !led.is_empty() && !led.contains('/') && !led.contains("..")
}

/// The canonical `/dev` path of an SPI device reference. `"0.0"` or `"spidev0.0"` →
/// `Some("/dev/spidev0.0")`; a full `/dev/…` path or anything that is not `BUS.CS` → `None`.
///
/// This exists because CONFIG.md has always documented `spi = ["0.0"]  # /dev/spidev0.0` while only
/// `i2c` normalized its shorthand: every other bus was taken verbatim, so `"0.0"` reached the
/// `starts_with("/dev/")` confinement gate as a bare string, failed it, and was dropped WITHOUT a
/// word. A box asking for an SPI device then started, said nothing, and had no SPI device. Found on a
/// Raspberry Pi 5 on 2026-07-31 with `spi = ["10.0"]` and a real `/dev/spidev10.0` on the host.
///
/// Same defence as [`canon_i2c_bus`]: both halves are validated as all-digits BEFORE the path is
/// built, so a crafted `"0/../../etc/shadow"` can never concatenate its way out of `/dev`.
pub(crate) fn canon_spi_dev(s: &str) -> Option<String> {
    if s.starts_with('/') {
        return None;
    }
    let n = s.strip_prefix("spidev").unwrap_or(s);
    let (bus, cs) = n.split_once('.')?;
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    (digits(bus) && digits(cs)).then(|| format!("/dev/spidev{bus}.{cs}"))
}

/// Can the CURRENT user open `path` for read+write? A pure permission probe via `access(2)`: it does
/// NOT open the node, so it cannot disturb a peripheral that reacts to being opened (a modem that
/// resets on open, a UART that asserts DTR).
///
/// Returns `true` on any error building the probe. This drives a *warning*, and a warning that fires
/// because a `CString` could not be built would be noise attached to the wrong cause.
fn can_open(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return true;
    };
    // SAFETY: `c` is a NUL-terminated C string that outlives the call, and `access` only reads it.
    unsafe { libc::access(c.as_ptr(), libc::R_OK | libc::W_OK) == 0 }
}

/// `uid/gid/mode` of a device node, for the "you cannot open it" warning: the three facts a person
/// needs to choose between joining a group and relaxing the mode. Numeric on purpose - resolving
/// names means NSS lookups that can block on a network directory service, in a warning path.
fn dev_owner_hint(path: &std::path::Path) -> String {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(path) {
        Ok(m) => format!(
            "uid {} gid {} mode {:04o}",
            m.uid(),
            m.gid(),
            m.mode() & 0o7777
        ),
        Err(_) => "permissions unknown".to_string(),
    }
}

/// Is `s` a well-formed `/dev/…` path (SHAPE only - not existence)? `/dev/` then a non-empty run of
/// path chars (alnum `/ . _ -`), no spaces/junk, **and it must still name something under `/dev/`
/// once `.`/`..` are resolved**. The single rule shared by the `extra` field's save validation and
/// its live filter, so the CLI, a hand-edited file and the TUI all agree.
///
/// The `..` walk is what makes this more than a prefix test: `/dev/../etc/shadow` starts with
/// `/dev/` and is made only of path chars, so a prefix test stores it happily - and then the
/// resolver refuses it at every launch ("resolves to /etc/shadow (outside /dev/) - skipped"). The
/// writer must apply the rule the reader applies, or the file holds a device grant that can never
/// take effect. Lexical by design: a *symlink* out of `/dev` is not visible here and stays the
/// resolver's job (it canonicalizes, this cannot).
pub(crate) fn is_dev_path(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("/dev/") else {
        return false;
    };
    if rest.is_empty()
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return false;
    }
    // Depth below `/dev`, walked segment by segment: `..` at depth 0 escapes, and ending at depth 0
    // (`/dev/foo/..` = `/dev` itself) names no device. Saturating by construction - the `== 0` guard
    // precedes every decrement, so this cannot underflow.
    let mut depth: usize = 0;
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            _ => depth += 1,
        }
    }
    depth > 0
}

/// A `/dev` node that must never be bound into a deny-by-default *peripheral* sandbox. The rule is a
/// finite CAPABILITY test, not a list to chase: refuse a node that grants any of the host-control
/// capabilities below; allow plain I/O peripherals (gpio, i2c, spi, uart, can, render-GPU, rtc, …).
///
/// 1. host storage - any BLOCK device (sda, mmcblk\*, dm-\*, loop\*) AND the CHARACTER nodes that
///    reach a disk by ioctl: `sg*` (SG_IO), the `nvme0` controller (admin cmd), `/dev/bsg/*`,
///    `/dev/mapper/control`, `loop-control`, `btrfs-control`
/// 2. raw memory / I/O ports - mem, kmem, port, kmsg, fmem, mergemem
/// 3. arbitrary DMA - VFIO (`/dev/vfio/*`, incl. the 6.x cdev `/dev/vfio/devices/*`)
/// 4. host reboot / brick - watchdog\*, mtd\*, nvram (raw flash/firmware)
/// 5. virtualization / hypervisor - kvm, vhost\* (vhost-net/vsock/vdpa), vboxdrv
/// 6. input/HID injection - uinput, uhid, hidraw\*, hiddev\* (raw HID write injects keystrokes)
/// 7. host network creation - net/tun, ppp
/// 8. display control - dri/card\* (the privileged KMS/modeset node)
/// 9. mount confusion - fuse
/// 10. raw USB - /dev/bus/usb/\* (reprogram/impersonate any device on the bus - BadUSB)
/// 11. management engine - mei\* (Intel ME: privileged out-of-band host access)
///
/// The render-only GPU node (`dri/renderD*`) is allowed - it's the real GPU-compute case - but note it
/// is "safe *if* the IOMMU isolates" (a GPU is a DMA engine), NOT zero-risk like an i2c bus. rtc/hpet
/// are allowed; only the privileged `card*` DRM node is refused.
fn is_dangerous_dev(real: &std::path::Path) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    // IDENTITY-based deny (major/minor), not name - a char node's major/minor is its REAL kernel
    // identity; the name is only a udev label. This catches a dangerous node hidden behind an innocent
    // name: a `/dev/i2c-x` that is actually `1:1` (/dev/mem) or major 21 (SCSI generic) would pass the
    // name checks below but is refused here. Block devices are identity-checked too (a disk named like
    // a peripheral is still a disk). (A pure allowlist-by-major isn't viable - gpiochip/rtc have DYNAMIC
    // majors - so identity DENY of the fixed-major raw primitives is the robust part; the name/path
    // layer covers the dynamic-major dangerous nodes.)
    if let Ok(md) = std::fs::metadata(real) {
        let ft = md.file_type();
        if ft.is_block_device() {
            return true; // (1) host storage - by identity, so a disk named like a peripheral is caught
        }
        if ft.is_char_device() {
            let rdev = md.rdev();
            let (maj, min) = (libc::major(rdev), libc::minor(rdev));
            if maj == 1 && matches!(min, 1 | 2 | 4 | 11 | 12) {
                return true; // mem, kmem, port, kmsg, oldmem (12) - raw memory / I/O ports
            }
            if maj == 21 {
                return true; // /dev/sg* - SCSI generic (raw disk via SG_IO), regardless of its name
            }
        }
    }
    let name = real.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let parent = real
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    // NAME/prefix layer - belt-and-braces over the identity check, and the ONLY guard for the
    // dynamic-major dangerous nodes (their major isn't fixed, so identity-by-major can't catch them).
    // (2) raw memory + oldmem · (2b) DAX direct-access · (4) nvram · (5) kvm · (6) uinput/uhid ·
    //     (7) tun/ppp · (9) fuse · (3) udmabuf · storage/dm/loop CONTROL · (12) host console/VC
    //     (TIOCSTI keystroke injection): console + tty0..N (VCs) + vcs\* · (13) cuse (register a host cdev).
    if matches!(
        name,
        "mem"
            | "kmem"
            | "port"
            | "kmsg"
            | "oldmem"
            | "fmem"
            | "mergemem"
            | "nvram"
            | "kvm"
            | "uinput"
            | "uhid"
            | "tun"
            | "ppp"
            | "fuse"
            | "udmabuf"
            | "loop-control"
            | "btrfs-control"
            | "console"
            | "cuse"
    ) {
        return true;
    }
    // family prefixes: (4) reboot/brick · (5) vhost-net/vsock/vdpa + vbox* · (6) HID injection
    // (hidraw + hiddev) · (11) mei · (2b) dax\* · storage: NVMe char (nvme0 controller, nvme-generic,
    // nvme-fabrics - all admin/control; the nvme0n1 block namespace is caught by the identity check).
    if [
        "watchdog", "mtd", "vhost", "vbox", "hidraw", "hiddev", "mei", "dax", "nvme", "vcs",
    ]
    .iter()
    .any(|p| name.starts_with(p))
    {
        return true; // …+ vcs\*/vcsa\* (virtual-console memory - read the host console back)
    }
    // SCSI-generic (`sg0`) and the VIRTUAL CONSOLES (`tty0..N`) by stem+digits - `sgx_enclave`,
    // `ttyS0`/`ttyUSB0`/`ttyACM0` (real serial) keep a non-digit tail and are NOT matched.
    let stem_digits = |stem: &str| {
        name.strip_prefix(stem)
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
    };
    if stem_digits("sg") || stem_digits("tty") {
        return true;
    }
    // path-ancestor families: (3) VFIO - ALL layouts incl. the 6.x cdev node /dev/vfio/devices/vfioN ·
    // block-SCSI-generic /dev/bsg/* · device-mapper control /dev/mapper/control (a real /dev/mapper LV
    // canonicalizes to /dev/dm-N, a block device, and is caught above).
    if real.to_str().is_some_and(|s| {
        ["/vfio/", "/bsg/", "/mapper/"]
            .iter()
            .any(|p| s.contains(p))
    }) {
        return true;
    }
    // (10) raw USB: refuse the whole-BUS reach (/dev/bus/usb, or /dev/bus/usb/<bus> which reaches EVERY
    // device on it - BadUSB), but ALLOW a SPECIFIC device node /dev/bus/usb/<bus>/<dev>: that's a scoped
    // libusb passthrough of the one device the user chose (DFU flashing, an SDR, a programmer), no
    // different in kind from handing over /dev/ttyUSB0. Depth 2 (bus/dev) = a device; fewer = a bus.
    if let Some(rest) = real.to_str().and_then(|s| s.strip_prefix("/dev/bus/usb")) {
        let depth = rest.split('/').filter(|c| !c.is_empty()).count();
        if depth < 2 {
            return true;
        }
    }
    // (8) the privileged DRM node (modeset); the render-only node renderD* stays allowed.
    parent == "dri" && name.starts_with("card")
}

/// A `/dev` node kind that vGPIO *recognizes* as a plain peripheral. Anything under `/dev/` that is
/// neither dangerous nor recognized still binds (via `extra`), but with a heads-up - so a beginner who
/// lands there by accident is told, while the expert escape hatch stays open.
fn is_recognized_dev(real: &std::path::Path) -> bool {
    let name = real.file_name().and_then(|n| n.to_str()).unwrap_or("");
    // buses / serial / gpio / sensors
    for p in [
        "i2c-", "spidev", "ttyS", "ttyUSB", "ttyACM", "ttyAMA", "gpiochip", "can", "video",
        "media", "vchiq", "rtc", "input",
    ] {
        if name.starts_with(p) {
            return true;
        }
    }
    // camera/audio/dri/input live in subdirs - match on the parent directory instead
    let parent = real
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    matches!(parent, "snd" | "dri" | "input" | "i2c")
}

/// The `/dev/*`-path fields of a vGPIO profile (everything except pins/pwm/adc/onewire/leds/net,
/// which map to gpiochips or sysfs). An `i2c` entry may be a
/// bare bus number (`"1"`) or `"i2c-1"` - both normalise to `/dev/i2c-1` - or a full `/dev/…` path;
/// the other buses are taken as `/dev/*` paths verbatim.
fn vgpio_device_paths(e: &VGpioEntry) -> Vec<String> {
    let i2c = e.i2c.iter().filter_map(|s| {
        // A full path is taken verbatim - the `canonicalize` + `starts_with("/dev/")` gate at the call
        // site is the confinement check. A NON-path entry must be a plain bus NUMBER (all-digits
        // validated inside `canon_i2c_bus` before the path is built).
        if s.starts_with('/') {
            return Some(s.clone());
        }
        canon_i2c_bus(s).or_else(|| {
            eprintln!(
                "kern: vgpio i2c entry {s:?} is not a bus number (e.g. \"1\", \"i2c-1\") or a /dev/ path - skipped"
            );
            None
        })
    });
    // `spi` gets the same shorthand treatment as `i2c`, because CONFIG.md documents one.
    let spi = e.spi.iter().filter_map(|s| {
        if s.starts_with('/') {
            return Some(s.clone());
        }
        canon_spi_dev(s).or_else(|| {
            eprintln!(
                "kern: vgpio spi entry {s:?} is not a BUS.CS device (e.g. \"0.0\", \"spidev0.0\") or a /dev/ path - skipped"
            );
            None
        })
    });
    // The remaining buses are `/dev/…` paths verbatim. A NON-path entry cannot be normalized here
    // (there is no one shape for a uart, a camera and a USB device), but it must not VANISH either:
    // the whole point of a device grant is that the box gets what was asked for, and a grant that is
    // silently dropped is indistinguishable from one that was honoured until the workload fails.
    let rest = [
        ("uart", &e.uart),
        ("can", &e.can),
        ("camera", &e.camera),
        ("audio", &e.audio),
        ("bluetooth", &e.bluetooth),
        ("usb", &e.usb),
        ("input", &e.input),
        ("midi", &e.midi),
        ("display", &e.display),
        ("extra", &e.extra),
    ]
    .into_iter()
    .flat_map(|(field, list)| list.iter().map(move |s| (field, s)))
    .filter_map(|(field, s)| {
        if s.starts_with('/') {
            return Some(s.clone());
        }
        eprintln!(
            "kern: vgpio {field} entry {s:?} is not a /dev/ path - skipped (write the full path, e.g. \"/dev/ttyUSB0\")"
        );
        None
    });
    i2c.chain(spi).chain(rest).collect()
}

/// A resolved `[[vdisk]]` profile: a size-capped volume the box mounts at `/vdisk/<name>`. The
/// `size` cap is enforced rootless by a `tmpfs size=` mount (RAM-backed, ephemeral); when kern runs
/// privileged with loop devices available it is upgraded to an ext4-on-loop image (disk-backed,
/// `persistent`, `iops`/`bandwidth`-limited).
#[derive(Debug, Default, PartialEq)]
pub struct ResolvedVdisk {
    pub name: String,
    /// Size cap in bytes (`size = "2g"`). `None` = uncapped (a plain writable scratch dir).
    pub size: Option<u64>,
    /// I/O limits (ext4-loop backend only): ops/s and bytes/s. `None` = unlimited.
    pub iops: Option<u64>,
    pub bandwidth: Option<u64>,
    /// Keep the backing image across box removals (ext4-loop backend only).
    pub persistent: bool,
    /// Host directory the ext4 image lives in (from the `[[disk]]` backend, or a default). Unused by
    /// the tmpfs fallback.
    pub backend_dir: Option<String>,
}

/// Resolve a `[[vdisk]]` entry to concrete values. `backend = "disk:<name>"` (or a bare `[[disk]]`
/// name) selects the physical disk pool the ext4 image is placed on; unknown/absent → a default is
/// chosen at mount time.
pub fn resolve_vdisk(cfg: &KernConfig, name: &str) -> Result<ResolvedVdisk, String> {
    let e = cfg.vdisk_named(name).ok_or_else(|| {
        // NAME THE COMMAND, not just the file. A compose file that references a profile through
        // `x-kern-vdisk` is written by whoever wrote the service; the person reading this error
        // is the operator who has to create the grant, and sending them to a document to find out
        // how costs a round trip that one line removes. `config add` then lists the valid flags
        // for the kind if the next attempt gets them wrong.
        format!(
            "no [[vdisk]] profile named '{name}' in kern.toml - create it with \
                 `kern config add vdisk:{name} …`"
        )
    })?;
    validate_profile_name(&e.name).map_err(|m| format!("[[vdisk]] '{name}': {m}"))?;
    // `backend` is MANDATORY (`disk:<name>` or the reserved `ram` for a tmpfs): enforced here so an
    // attached, hand-edited profile with a missing/dangling backend fails loudly, not on RAM silently.
    validate_profile_refs(cfg, "vdisk", name).map_err(|m| format!("[[vdisk]] '{name}': {m}"))?;
    let size = match &e.size {
        Some(s) => {
            Some(size_to_bytes(s).ok_or_else(|| format!("bad size '{s}' in [[vdisk]] '{name}'"))?)
        }
        None => None,
    };
    let bandwidth = match &e.bandwidth {
        Some(b) => Some(
            size_to_bytes(b).ok_or_else(|| format!("bad bandwidth '{b}' in [[vdisk]] '{name}'"))?,
        ),
        None => None,
    };
    // Resolve the backend to a host directory: `disk:<name>` or a bare name → the [[disk]]'s path.
    let want = e.backend.strip_prefix("disk:").unwrap_or(&e.backend);
    let backend_dir = cfg
        .disk
        .iter()
        .find(|d| d.name == want)
        .filter(|_| !e.backend.is_empty())
        .map(|d| d.path.clone());
    Ok(ResolvedVdisk {
        name: e.name.clone(),
        size,
        iops: e.iops,
        bandwidth,
        persistent: e.persistent,
        backend_dir,
    })
}

/// The cpulist of a NUMA node (`/sys/devices/system/node/node<N>/cpulist`), trimmed.
fn numa_cpulist(node: i32) -> Option<String> {
    std::fs::read_to_string(format!("/sys/devices/system/node/node{node}/cpulist"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parse a memory/disk size for the profile schema: binary units up to terabytes, tolerant of a space
/// and a trailing `b` (`"2g"`, `"512m"`, `"16 GB"`, `"16t"`, or bare bytes). The shared
/// [`kern_common::parse_binary_size`] - one definition for the whole tree.
pub(crate) fn size_to_bytes(s: &str) -> Option<u64> {
    kern_common::parse_binary_size(s)
}

// ═══════════════════ profile field validation + emission (the shared schema) ═══════════════════
//
// ONE source of truth for what a profile field may hold and how it's written back to kern.toml -
// used by BOTH `kern top`'s forms AND `kern config add`, and (for the semantic ranges) by the
// resolve path. So the TUI, the CLI and a hand-edited file all agree on what is valid, and the TUI
// can never save a value the loader would later reject.

/// A generous ceiling for a GPIO line number. Real controllers expose far fewer lines; this only
/// rejects nonsense like `70000` while staying board-agnostic.
pub(crate) const MAX_GPIO_PIN: u32 = 1024;

/// A profile / vdisk name usable as a `kind:name` attach token: letters, digits, `_ - .` - no `:`
/// (it would split the token) and no path separators. Enforced by the TUI form, `kern config add`
/// AND the resolve path, so all three agree.
pub(crate) fn validate_profile_name(name: &str) -> Result<(), String> {
    // Keep the specific empty/length messages (better UX in the TUI form), delegate the charset +
    // traversal + leading-char rule to the shared [`kern_common::valid_resource_name`] so a profile/
    // vdisk name obeys exactly the same rule as a volume/secret/pod name. In particular `..` is
    // rejected so `vdisk:..` fails at create-time (a persistent vdisk interpolates the name into an
    // image path) - no "created ok" then "fails".
    if name.is_empty() {
        return Err("name is required".into());
    }
    if name.chars().count() > 64 {
        return Err("name: 64 characters max".into());
    }
    if kern_common::valid_resource_name(name) {
        Ok(())
    } else {
        Err("name: letters, digits, _ - . only, no leading '-'/'.' or '..' (no ':' or '/')".into())
    }
}

/// `memory` / `size` must parse as a size (`512m`, `2g`, `16 GB`).
pub(crate) fn check_size(field: &str, v: &str) -> Result<(), String> {
    if size_to_bytes(v).is_some() {
        Ok(())
    } else {
        Err(format!("{field}: not a size - e.g. 512m, 2g, 1g"))
    }
}

/// A cpuset list like `0-3,7`: each token is `N` or `A-B` with `A <= B`. The single rule shared by
/// the `--cpuset-cpus` flag, the profile forms and `kern config add`.
pub(crate) fn is_cpu_list(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.split(',').all(|tok| match tok.split_once('-') {
        Some((lo, hi)) => {
            matches!((lo.parse::<u32>(), hi.parse::<u32>()), (Ok(lo), Ok(hi)) if lo <= hi)
        }
        None => tok.parse::<u32>().is_ok(),
    })
}

/// A cpuset value for a profile (`cpus`), with a message for the forms/CLI.
pub(crate) fn check_cpus(v: &str) -> Result<(), String> {
    if is_cpu_list(v) {
        Ok(())
    } else {
        Err("cpuset: a CPU list like 0-3 or 0,2,4 (start ≤ end)".into())
    }
}

/// GPIO pins within a sane ceiling.
pub(crate) fn check_pins(pins: &[u32]) -> Result<(), String> {
    match pins.iter().find(|&&p| p >= MAX_GPIO_PIN) {
        Some(p) => Err(format!("pins: {p} out of range (0-{})", MAX_GPIO_PIN - 1)),
        None => Ok(()),
    }
}

/// Parse a lenient boolean (`true`/`yes`/`y`/`on`/`1` → true; the negatives → false).
pub(crate) fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "y" | "on" | "1" => Some(true),
        "false" | "no" | "n" | "off" | "0" => Some(false),
        _ => None,
    }
}

/// TOML-quote a basic string, escaping `\`, `"` and every control character (defence in depth
/// against a value that would break the string or splice in a new key).
pub(crate) fn toml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// EVERY field a given profile kind accepts - `kern config add` exposes all of them, so there is no
/// field you can only reach by hand-editing. `name` is handled separately. (The `kern top` form shows
/// the common subset for a friendly UX, but the field-surgical merge means it never drops the rest.)
pub(crate) fn profile_fields(kind: &str) -> &'static [&'static str] {
    match kind {
        "vcpu" => &[
            "cpus", "cpuset", "memory", "numa", "nice", "backend", "extends",
        ],
        "vgpio" => &[
            "backend",
            "pins",
            "pwm",
            "adc",
            "onewire",
            "i2c",
            "spi",
            "uart",
            "can",
            "camera",
            "audio",
            "leds",
            "bluetooth",
            "usb",
            "input",
            "midi",
            "display",
            "net",
            "extra",
        ],
        "vdisk" => &["size", "persistent", "backend", "iops", "bandwidth"],
        _ => &[],
    }
}

/// The comma/space-separated GPIO-line lists (emitted as `[1, 2]`); everything else on a vgpio that is
/// a *list of strings* (`/dev` paths or names) is emitted as `["a", "b"]`.
const U32_LIST_FIELDS: &[&str] = &["pins", "pwm", "adc", "onewire"];
const STR_LIST_FIELDS: &[&str] = &[
    "i2c",
    "spi",
    "uart",
    "can",
    "camera",
    "audio",
    "leds",
    "bluetooth",
    "usb",
    "input",
    "midi",
    "display",
    "net",
    "extra",
];

/// `list` holds `&'static str` while `key` is a borrowed `&str`, so `.contains(&key)` won't typecheck.
#[allow(clippy::manual_contains)]
fn field_in(list: &[&str], key: &str) -> bool {
    list.iter().any(|f| *f == key)
}

/// Validate + format one profile field as a `key = value` TOML line. `None` = nothing to emit (an
/// empty optional, or `persistent = false`). The single emitter for vcpu/vgpio/vdisk fields.
pub(crate) fn profile_line(key: &str, raw: &str) -> Result<Option<String>, String> {
    let v = raw.trim();
    if v.is_empty() {
        return Ok(None);
    }
    if field_in(U32_LIST_FIELDS, key) {
        let mut nums = Vec::new();
        for p in v.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
            nums.push(
                p.parse::<u32>()
                    .map_err(|_| format!("{key}: comma-separated numbers - e.g. 17,27"))?,
            );
        }
        // pin/pwm/adc/onewire are all line indices → same range guard, but name the actual field.
        if let Some(&p) = nums.iter().find(|&&p| p >= MAX_GPIO_PIN) {
            return Err(format!("{key}: {p} out of range (0-{})", MAX_GPIO_PIN - 1));
        }
        let joined = nums
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        return Ok(Some(format!("{key} = [{joined}]")));
    }
    if field_in(STR_LIST_FIELDS, key) {
        let trimmed: Vec<&str> = v
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        // `extra` is the /dev-path escape - each entry MUST be a `/dev/…` path (not free text), so the
        // CLI and a hand-edited file reject garbage exactly as the TUI live filter does (one rule). The
        // resolver still does the existence/safety check at launch.
        if key == "extra" {
            for t in &trimmed {
                if !is_dev_path(t) {
                    return Err(format!("extra: {t:?} is not a /dev/… path"));
                }
            }
        }
        // `i2c` accepts a bus NUMBER (`1`, `i2c-1`) or a full `/dev/…` path - reject anything else at
        // SAVE (e.g. `1/../spi0`), matching the resolver's all-digits `canon_i2c_bus` guard, so a
        // malformed bus can't be stored to silently do nothing at launch.
        if key == "i2c" {
            for t in &trimmed {
                if canon_i2c_bus(t).is_none() && !is_dev_path(t) {
                    return Err(format!(
                        "i2c: {t:?} - a bus number (e.g. 1, i2c-1) or a /dev/… path"
                    ));
                }
            }
        }
        // `leds` is a simple name under /sys/class/leds (`ACT`), never a path: refuse at SAVE for the
        // same reason as `extra` and `i2c` above, because the resolver can only skip it later and a
        // skipped grant looks like a working one until someone reads stderr.
        if key == "leds" {
            for t in &trimmed {
                if !is_simple_led_name(t) {
                    return Err(format!(
                        "leds: {t:?} - a name under /sys/class/leds (e.g. ACT), not a path"
                    ));
                }
            }
        }
        if trimmed.is_empty() {
            return Ok(None);
        }
        let items: Vec<String> = trimmed.into_iter().map(toml_quote).collect();
        return Ok(Some(format!("{key} = [{}]", items.join(", "))));
    }
    let line = match key {
        // CPU *quota* - like `--cpus` (fractional cores → cgroup cpu.max).
        "cpus" => {
            let n: f64 = v.parse().map_err(|_| "cpus: a number - e.g. 4 or 0.5")?;
            // `!is_finite()` rejects both `nan` and `inf` (which would write a nonsense `cpus = inf`).
            if !n.is_finite() || n <= 0.0 {
                return Err("cpus: must be a finite number greater than 0".into());
            }
            format!("cpus = {}", crate::ui::fmt_cpus(n))
        }
        // CPU *pinning* - like `--cpuset-cpus` (a cpulist: `0-3`, `0,2,4`).
        "cpuset" => {
            check_cpus(v)?;
            format!("cpuset = {}", toml_quote(v))
        }
        "memory" | "size" | "bandwidth" => {
            check_size(key, v)?;
            format!("{key} = {}", toml_quote(v))
        }
        // Free string refs (`gpio:0`, `disk:0`) - quoted as-is (colons are legal here).
        "backend" => format!("backend = {}", toml_quote(v)),
        // `extends` names another profile, so it obeys the profile-name charset.
        "extends" => {
            validate_profile_name(v).map_err(|m| format!("extends: {m}"))?;
            format!("extends = {}", toml_quote(v))
        }
        "numa" => {
            let n: i32 = v.parse().map_err(|_| "numa: a node number (0, 1, …)")?;
            if n < 0 {
                return Err("numa: node must be ≥ 0".into());
            }
            format!("numa = {n}")
        }
        "nice" => {
            let n: i32 = v.parse().map_err(|_| "nice: a number -20..19")?;
            if !(-20..=19).contains(&n) {
                return Err("nice: must be between -20 and 19".into());
            }
            format!("nice = {n}")
        }
        "iops" => {
            let n: u64 = v.parse().map_err(|_| "iops: a whole number of ops/s")?;
            format!("iops = {n}")
        }
        "persistent" => match parse_bool(v) {
            Some(true) => "persistent = true".to_string(),
            Some(false) => return Ok(None),
            None => return Err("persistent: yes or no".into()),
        },
        _ => return Ok(None),
    };
    Ok(Some(line))
}

/// The live-validation state of a field value, so the TUI can accept/reject a keystroke and show a
/// three-state hint. It is DERIVED from [`profile_line`] (the save-time authority) so live and save
/// can never diverge - the class of bug behind the "1.5g" dead-end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldState {
    /// A complete, save-acceptable value (`profile_line` would emit it).
    Valid,
    /// A prefix that isn't valid yet but could still become valid - keep typing (`-`, `0`, `0-`, …).
    Incomplete,
    /// No completion can ever be valid - the keystroke that produced it is refused.
    Invalid,
}

/// Classify a field value for LIVE validation using the SAME rule as the save-time `profile_line`:
/// `Valid` ⇔ `profile_line` accepts it. `Incomplete` = a prefix that could still complete (so a
/// keystroke toward it is allowed, and a form can show "keep typing"). `Invalid` = unreachable, the
/// keystroke is refused. ONE source of truth: the range/format lives once, in `profile_line`.
pub(crate) fn field_state(key: &str, v: &str) -> FieldState {
    use FieldState::*;
    if v.is_empty() {
        return Incomplete;
    }
    // `name`/`extends` are validated by `validate_profile_name`, not `profile_line` - but route them
    // through the SAME dispatcher so they get the live three-state indicator and can't drift from the
    // save rule (the bug that would otherwise re-open the two-implementations risk for names). A name
    // prefix is either a valid name or has an unfixable problem (bad leading char, `..`, too long),
    // so there's no incomplete middle state beyond empty.
    if matches!(key, "name" | "extends") {
        return if validate_profile_name(v).is_ok() {
            Valid
        } else {
            Invalid
        };
    }
    // `extra` is the /dev-path escape - but it's still a `/dev/…` path, not free text. Each comma token
    // must be a valid `/dev/…` path (shared `is_dev_path`, the same rule the save uses) or a prefix of
    // `/dev/` mid-typing; a first non-`/` char (`rftre…`) is refused. The resolver does the real
    // existence/safety check at launch.
    if key == "extra" {
        for tok in v.split(',') {
            if !is_dev_path(tok) && !"/dev/".starts_with(tok) {
                return Invalid;
            }
        }
        return if is_dev_path(v.rsplit(',').next().unwrap_or("")) {
            Valid
        } else {
            Incomplete // last token still being typed (`/de…`, a trailing comma)
        };
    }
    if let Ok(opt) = profile_line(key, v) {
        // Ok(None) = a value profile_line legitimately omits (e.g. `persistent = no`); still editable.
        return if opt.is_some() { Valid } else { Incomplete };
    }
    // profile_line rejected the COMPLETE value - but is it a prefix that a further keystroke can fix?
    let could_complete = match key {
        // a lone minus is the start of a negative nice value
        "nice" => v == "-",
        // a float prefix (`0`, `0.`, `1.`) can still reach a valid cpus quota like `0.5`
        "cpus" => {
            v.bytes().filter(|b| *b == b'.').count() <= 1
                && v.chars().all(|c| c.is_ascii_digit() || c == '.')
        }
        // a partial cpulist (`0-`, `0,`) can still reach a valid cpuset. Match `is_cpu_list`'s shape with
        // NO upper bound (it has none - a portable profile may pin a high core, host-fit is launch-time),
        // so a Valid value like `5000-9000` isn't blocked mid-typing at the `-`.
        "cpuset" => v.split(',').all(|t| {
            let parts: Vec<&str> = t.split('-').collect();
            parts.len() <= 2
                && parts
                    .iter()
                    .all(|p| p.is_empty() || p.parse::<u32>().is_ok())
        }),
        _ => false, // pins/priority/size/… : an out-of-range or malformed complete value can't be fixed
    };
    if could_complete {
        Incomplete
    } else {
        Invalid
    }
}

/// Build the body lines of a `[[section]]` block from `(key, value)` pairs, validating each. The
/// leading `name = "…"` is always first. Shared by the TUI forms and `kern config add`.
pub(crate) fn profile_block(name: &str, pairs: &[(&str, &str)]) -> Result<Vec<String>, String> {
    validate_profile_name(name)?;
    let mut body = vec![format!("name = {}", toml_quote(name))];
    for (k, v) in pairs {
        if let Some(line) = profile_line(k, v)? {
            body.push(line);
        }
    }
    Ok(body)
}

/// EVERY set field of an existing profile as `(key, value)` strings (lists comma-joined) - used to
/// pre-fill the `kern top` edit form so it shows and preserves all fields, not a subset. The inverse
/// of [`profile_line`]'s parsing: values here feed straight back through it on save.
pub(crate) fn profile_pairs(cfg: &KernConfig, kind: &str, name: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let u32s = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    match kind {
        "vcpu" => {
            if let Some(e) = cfg.vcpu_named(name) {
                if let Some(v) = e.cpus {
                    out.push(("cpus".into(), crate::ui::fmt_cpus(v)));
                }
                if let Some(c) = &e.cpuset {
                    out.push(("cpuset".into(), c.clone()));
                }
                if let Some(m) = &e.memory {
                    out.push(("memory".into(), m.clone()));
                }
                if let Some(n) = e.numa {
                    out.push(("numa".into(), n.to_string()));
                }
                if e.nice != 0 {
                    out.push(("nice".into(), e.nice.to_string()));
                }
                if let Some(b) = &e.backend {
                    out.push(("backend".into(), b.clone()));
                }
                if let Some(x) = &e.extends {
                    out.push(("extends".into(), x.clone()));
                }
            }
        }
        "vgpio" => {
            if let Some(e) = cfg.vgpio_named(name) {
                if !e.backend.is_empty() {
                    out.push(("backend".into(), e.backend.clone()));
                }
                for (k, v) in [
                    ("pins", &e.pins),
                    ("pwm", &e.pwm),
                    ("adc", &e.adc),
                    ("onewire", &e.onewire),
                ] {
                    if !v.is_empty() {
                        out.push((k.into(), u32s(v)));
                    }
                }
                for (k, v) in [
                    ("i2c", &e.i2c),
                    ("spi", &e.spi),
                    ("uart", &e.uart),
                    ("can", &e.can),
                    ("camera", &e.camera),
                    ("audio", &e.audio),
                    ("leds", &e.leds),
                    ("bluetooth", &e.bluetooth),
                    ("usb", &e.usb),
                    ("input", &e.input),
                    ("midi", &e.midi),
                    ("display", &e.display),
                    ("net", &e.net),
                    ("extra", &e.extra),
                ] {
                    if !v.is_empty() {
                        out.push((k.into(), v.join(",")));
                    }
                }
            }
        }
        "vdisk" => {
            if let Some(e) = cfg.vdisk_named(name) {
                if let Some(s) = &e.size {
                    out.push(("size".into(), s.clone()));
                }
                if e.persistent {
                    out.push(("persistent".into(), "true".into()));
                }
                if !e.backend.is_empty() {
                    out.push(("backend".into(), e.backend.clone()));
                }
                if let Some(i) = e.iops {
                    out.push(("iops".into(), i.to_string()));
                }
                if let Some(b) = &e.bandwidth {
                    out.push(("bandwidth".into(), b.clone()));
                }
            }
        }
        _ => {}
    }
    out
}

/// Take an exclusive advisory lock for the whole read-modify-write of `kern.toml`, held until the
/// returned handle drops. Concurrent `config add`/`rm` (and the TUI) would otherwise each read the
/// same base, splice their own block, and write - last-writer-wins, silently losing the others'
/// edits. A SEPARATE lock file (stable inode; kern.toml itself is replaced by rename) serialises
/// them. Fail-open: if the lock can't be taken (e.g. a filesystem without `flock`), proceed unlocked.
fn config_lock() -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::io::AsRawFd as _;
    let path = active_path()?;
    let parent = path.parent()?;
    let _ = std::fs::create_dir_all(parent);
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(parent.join(".kern-config.lock"))
        .ok()?;
    // Blocking exclusive lock; released automatically when `f` is dropped/closed.
    (unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0).then_some(f)
}

/// The default `kern.toml` path + its current contents (empty when absent), ensuring the parent dir
/// exists so a later write succeeds.
///
/// The path returned is the one to WRITE: a `kern.toml` that is a symlink (a dotfiles repo) is
/// written through to its target, because the atomic rename would otherwise replace the link with
/// a regular file and leave the target, the file the user edits, stale (measured on 6d93b85).
///
/// Only a MISSING file reads as empty. A file that is there and cannot be read as text (not UTF-8,
/// no permission) is an error: reading it as empty is what made `config set` replace a whole file
/// with one key. A leading UTF-8 BOM is dropped, as [`parse`] drops it, so a key lands in the
/// `[kern]` the reader sees instead of a second one appended below it.
pub(crate) fn read_kern_toml() -> Result<(std::path::PathBuf, String), String> {
    let path = active_path().ok_or("no config path (is HOME set?)")?;
    let path = match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => std::fs::canonicalize(&path).map_err(|e| {
            format!(
                "{} is a symlink whose target cannot be resolved ({e}); fix the link or replace \
                 it with the file",
                path.display()
            )
        })?,
        _ => path,
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(format!(
                "{}: {e}; refusing to write over a file kern cannot read",
                path.display()
            ))
        }
    };
    let raw = match raw.strip_prefix('\u{feff}') {
        Some(rest) => rest.to_string(),
        None => raw,
    };
    Ok((path, raw))
}

/// Atomic, private, symlink-safe write of `kern.toml`: a per-pid temp opened with `O_CREAT|O_EXCL`
/// (never follows a planted symlink), mode `0600`, `fsync`ed before the rename so the swapped-in file
/// is never a partial write.
///
/// Not only `kern.toml`: the sandbox history rewrites its files through it too. The temporary is
/// `<file name>.tmp.<pid>` beside the target, which for `kern.toml` is the name it always had.
pub(crate) fn write_atomic(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    write_atomic_bytes(path, content.as_bytes())
}

/// [`write_atomic`] for content that is not text: a record of paths, which on Linux are bytes.
pub(crate) fn write_atomic_bytes(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!("{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp); // clear a temp left by our own crashed write
                                        // THE FILE KEEPS ITS MODE. A new file is private (0600); one that exists keeps what its owner gave
                                        // it, because the rename replaces the inode and a fresh 0600 silently narrowed a dotfile kept at
                                        // 0644 (reported, through a symlink into a dotfiles repo). A hard link to the old inode still
                                        // keeps the old content: that is what an atomic replace is, as with `sed -i` or an editor's save.
    let keep_mode = {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o7777)
    };
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    if let Some(mode) = keep_mode {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = f.set_permissions(std::fs::Permissions::from_mode(mode)) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    let res = f.write_all(content).and_then(|()| f.sync_all());
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    std::fs::rename(&tmp, path)
}

/// Splice a profile block into `kern.toml`. `managed` is the set of keys THIS caller controls (the
/// form's fields, or the CLI flags actually passed) - a field-surgical merge replaces exactly those,
/// keeps every other key already in the block (a hand-added `numa`/`i2c`, another surface's fields),
/// and a managed key omitted from `body` is cleared. So a partial edit never drops what it didn't
/// touch, whichever surface made it. The read-modify-write is serialised by [`config_lock`] so
/// concurrent writers don't clobber each other.
/// Whole-profile validation, AFTER each field is individually valid: a profile can be field-valid yet
/// reference something that doesn't exist. Checks the internal, save-time coherence a single field
/// can't (a `backend`/`extends` that points at no configured `[[cpu]]`/`[[gpio]]`/`[[disk]]`/profile).
/// Host-fit checks (e.g. `cpus` ≤ this host's cores) are LAUNCH-time and live in the resolver - a
/// profile is portable, so `cpuset = "0-7"` is legal to author on a 4-core box for an 8-core target.
pub(crate) fn validate_profile_refs(
    cfg: &KernConfig,
    section: &str,
    name: &str,
) -> Result<(), String> {
    match section {
        "vcpu" => {
            if let Some(e) = cfg.vcpu_named(name) {
                require_backend(
                    e.backend.as_deref().unwrap_or(""),
                    ProfileKind::Vcpu,
                    cfg.cpu.iter().map(|c| c.id.as_str()),
                )?;
                if let Some(x) = e.extends.as_deref().filter(|x| !x.is_empty()) {
                    if !cfg.vcpu.iter().any(|v| v.name == x) {
                        return Err(format!("extends '{x}' is not another vcpu profile"));
                    }
                }
            }
        }
        "vgpio" => {
            if let Some(e) = cfg.vgpio_named(name) {
                require_backend(
                    &e.backend,
                    ProfileKind::Vgpio,
                    cfg.gpio.iter().map(|g| g.id.as_str()),
                )?;
            }
        }
        "vdisk" => {
            if let Some(e) = cfg.vdisk_named(name) {
                require_backend(
                    &e.backend,
                    ProfileKind::Vdisk,
                    cfg.disk.iter().map(|d| d.name.as_str()),
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Reserved `backend` sentinels: a profile whose backend is the sentinel binds to the WHOLE host
/// resource, so it needs no physical `[[cpu]]`/`[[gpio]]`/`[[disk]]` block. `host` (vcpu = the whole
/// host CPU, applied as flag caps; vgpio = the host's own device nodes) and `ram` (vdisk = a
/// RAM-backed tmpfs). Every other backend value MUST name a declared physical resource.
pub(crate) const BACKEND_HOST: &str = "host";
pub(crate) const BACKEND_RAM: &str = "ram";

/// A backend sentinel and what it MEANS, carried together so a call site cannot pass one with the
/// other's wording.
///
/// [`require_backend`] is generic over the three profile kinds and took the value and the
/// description as two separate arguments. Every kind was given "for the whole host", which is true
/// for `host` and describes nothing for `ram`: the vdisk error told the reader to write
/// `backend = "ram"` "for the whole host", while this module's own doc comment two lines above says
/// `ram` is a RAM-backed tmpfs. Pairing them in one constant makes the mismatch unrepresentable
/// instead of merely tested for.
///
/// Two `&'static str` behind a `Copy` struct: passed by value, no allocation, no indirection beyond
/// the pointers themselves.
#[derive(Clone, Copy)]
pub(crate) struct Sentinel {
    /// The reserved value a `backend` may take instead of naming a declared physical block.
    pub(crate) value: &'static str,
    /// What it gives the profile, worded to complete `use backend = "..." for ___`.
    pub(crate) means: &'static str,
}

/// Which profile kind a backend is being checked for.
///
/// [`require_backend`] used to take the sentinel, its wording, the `kind:` prefix and the physical
/// block name as FOUR parallel arguments that all had to agree. They did not: every kind was handed
/// "for the whole host", which describes `host` and says nothing about `ram`. Collapsing them into
/// one value makes every mismatch unrepresentable rather than merely tested for, because a call site
/// now names the kind and the four derived strings come from one place.
///
/// A fieldless enum with `const fn` accessors: it exists only at compile time, and every call
/// monomorphises to the same string constants the four arguments used to be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ProfileKind {
    /// `[[vcpu]]` slices the host CPU, so its sentinel is the whole of it.
    Vcpu,
    /// `[[vgpio]]` grants device nodes, so its sentinel is the host's own.
    Vgpio,
    /// `[[vdisk]]` places an image on a pool, so its sentinel is memory rather than a disk.
    Vdisk,
}

impl ProfileKind {
    /// The reserved backend value, with the description that is true FOR THIS KIND.
    pub(crate) const fn sentinel(self) -> Sentinel {
        match self {
            Self::Vcpu => Sentinel {
                value: BACKEND_HOST,
                means: "the whole host CPU",
            },
            Self::Vgpio => Sentinel {
                value: BACKEND_HOST,
                means: "the host's own device nodes",
            },
            Self::Vdisk => Sentinel {
                value: BACKEND_RAM,
                means: "a RAM-backed tmpfs",
            },
        }
    }

    /// The `kind:` prefix a `backend` may carry on either side of the reference.
    pub(crate) const fn prefix(self) -> &'static str {
        match self {
            Self::Vcpu => "cpu:",
            Self::Vgpio => "gpio:",
            Self::Vdisk => "disk:",
        }
    }

    /// The family from its name in the file, or `None` for a name that is not one.
    ///
    /// It exists because the CLI's callers hold a `String` taken off the command line and not a
    /// variant. Without it each of them rewrites its own table, which is precisely how the parallel
    /// matches this enum was introduced to delete get started.
    pub(crate) fn from_name(kind: &str) -> Option<Self> {
        match kind {
            "vcpu" => Some(Self::Vcpu),
            "vgpio" => Some(Self::Vgpio),
            "vdisk" => Some(Self::Vdisk),
            _ => None,
        }
    }

    /// The physical section's name without the brackets, as `save_named_block` wants it.
    pub(crate) const fn phys_section(self) -> &'static str {
        match self {
            Self::Vcpu => "cpu",
            Self::Vgpio => "gpio",
            Self::Vdisk => "disk",
        }
    }

    /// The default id of the physical block this family slices.
    ///
    /// Derived from the prefix rather than written out: `prefix()` is already the source of truth
    /// for the link between a virtual family and its physical one, and a second table could drift
    /// from it.
    pub(crate) fn default_backend_id(self) -> String {
        format!("{}0", self.prefix())
    }

    /// The physical block a backend must name, as it is spelled in a `kern.toml`.
    pub(crate) const fn phys(self) -> &'static str {
        match self {
            Self::Vcpu => "[[cpu]]",
            Self::Vgpio => "[[gpio]]",
            Self::Vdisk => "[[disk]]",
        }
    }
}

/// A virtual profile's `backend` is MANDATORY - there is no ambiguous "attach to whatever" default.
/// It must be either the reserved `sentinel` (the whole host) or a declared physical id/name (matched
/// via the `prefix:` form on either side). Empty/absent, or a value naming nothing, is a hard error
/// that names the fix - so a config (hand-written or LLM-generated) can never silently attach a
/// profile to an ambiguous or non-existent host resource. Pure + allocation-light (one `trim`, an
/// iterator scan, a format only on the error path); panic-free (no `unwrap`/`expect`/`panic!`).
/// How much of an untrusted value is echoed back in an error.
///
/// A `kern.toml` is not always the user's own file, and the value is quoted into a message that goes
/// to a terminal. A 4 KiB backend produced a 4362-byte error line, measured; the same class is
/// already bounded on the `pasta` stderr path, at the same 300. Control characters are removed at
/// the print site; this is the length half of the same problem.
const ECHO_MAX: usize = 300;

/// The first [`ECHO_MAX`] characters of an untrusted value, with an explicit marker when cut.
///
/// Counts CHARACTERS, not bytes: slicing a UTF-8 string at a byte offset can land mid-character and
/// panic, and this runs on a value nobody validated.
fn echo(value: &str) -> String {
    if value.chars().count() <= ECHO_MAX {
        return value.to_string();
    }
    let head: String = value.chars().take(ECHO_MAX).collect();
    format!("{head}… ({} chars)", value.chars().count())
}

fn require_backend<'a>(
    backend: &str,
    kind: ProfileKind,
    declared: impl Iterator<Item = &'a str>,
) -> Result<(), String> {
    let Sentinel { value, means } = kind.sentinel();
    let (prefix, phys) = (kind.prefix(), kind.phys());
    let b = backend.trim();
    if b.is_empty() {
        return Err(format!(
            "a `backend` is required (the host resource this profile slices): use \
             `backend = \"{value}\"` for {means}, or name a declared {phys} id \
             (`kern config setup` writes one per resource it finds on this host)"
        ));
    }
    // The declared ids are scanned BEFORE the sentinel shortcut, because the ambiguous case is
    // exactly the one the shortcut used to skip: a `[[disk]]` whose id is literally `ram` makes
    // `backend = "ram"` mean two things at once. This function would read the sentinel and
    // `resolve_vdisk` would find the declared pool, so the two halves disagree, and renaming that
    // block later would move the profile from a real disk to a tmpfs without a word. Measured: such
    // a config was accepted and resolved to the declared pool.
    //
    // One pass over a handful of physical blocks, and no early break, so a collision later in the
    // list is caught too.
    let mut matched = false;
    for id in declared {
        if id == value {
            return Err(format!(
                "{phys} id '{}' is the reserved backend `{value}`, which already means {means}: a \
                 profile naming it would be ambiguous. Rename the {phys}.",
                echo(id)
            ));
        }
        if backend_ref_matches(b, prefix, id) {
            matched = true;
        }
    }
    if b == value || matched {
        return Ok(());
    }
    Err(format!(
        "backend '{}' is not a configured {phys} id (use `backend = \"{value}\"` for {means}, or \
         declare a {phys}: `kern config setup` writes one per resource it finds on this host, and \
         `kern top` materialises one from a device you pick)",
        echo(b)
    ))
}

/// Match a `backend = "kind:name"` reference against a declared `[[cpu]]`/`[[gpio]]`/`[[disk]]`
/// id/name, tolerating the optional `kind:` prefix on EITHER side. The docs show `[[cpu]] id = "0"`
/// while the shipped example bakes in `id = "cpu:0"`, and a user may write `backend = "cpu:0"` or a
/// bare `backend = "0"` - all of these resolve, so the same-looking token means the same thing across
/// every kind (previously cpu/gpio needed a literal match and only disk stripped the prefix).
fn backend_ref_matches(reference: &str, prefix: &str, declared: &str) -> bool {
    reference.strip_prefix(prefix).unwrap_or(reference)
        == declared.strip_prefix(prefix).unwrap_or(declared)
}

/// The physical family, and the default id, that a virtual family slices.
pub(crate) fn physical_for(kind: &str) -> (&'static str, String) {
    match ProfileKind::from_name(kind) {
        Some(k) => (k.phys_section(), k.default_backend_id()),
        None => {
            debug_assert!(false, "virtual family with no physical resource: {kind}");
            (
                ProfileKind::Vcpu.phys_section(),
                ProfileKind::Vcpu.default_backend_id(),
            )
        }
    }
}

/// Whether the `kern.toml` in force already declares that physical block.
pub(crate) fn physical_block_exists(section: &str, id: &str) -> Result<bool, String> {
    let _lock = config_lock();
    let (_path, raw) = read_kern_toml()?;
    Ok(crate::toml_surgery::block_exists(&raw, section, id))
}

/// Write a MINIMAL physical block: the id, plus the path a disk cannot go without.
///
/// MINIMAL ON PURPOSE. A block carrying only an id declares the resource and asserts nothing about
/// its capacity, which is exactly what a command run on somebody else's machine can honestly say:
/// inventing a `cores` or a `size` would put a second-hand number in the file, and an invented
/// number in a configuration is worse than an absent one because decisions get made underneath it.
/// An operator who wants to declare the capacity writes it.
pub(crate) fn save_physical_block(section: &str, id: &str) -> Result<(), String> {
    // `path` is NOT optional on a `[[disk]]`: a block without one does not resolve, so the minimum
    // valid block for that family is two fields and not one. The fields and the managed-key list are
    // decided together, because a key managed but not written (or the reverse) is a block this
    // command would then fail to update.
    let (managed, body): (Vec<&str>, Vec<String>) = if section == "disk" {
        (
            vec!["id", "path"],
            vec![format!("id = \"{id}\""), "path = \"/\"".to_string()],
        )
    } else {
        (vec!["id"], vec![format!("id = \"{id}\"")])
    };
    save_named_block(section, None, id, &managed, &body)
}

pub(crate) fn save_named_block(
    section: &str,
    orig_name: Option<&str>,
    name: &str,
    managed: &[&str],
    body: &[String],
) -> Result<(), String> {
    let _lock = config_lock(); // held until this function returns
    let (path, raw) = read_kern_toml()?;
    refuse_unparsable(&path, &raw)?;
    if orig_name != Some(name) && crate::toml_surgery::block_exists(&raw, section, name) {
        return Err(format!("a {section} named '{name}' already exists"));
    }
    // For a rename, the OLD block is rewritten in place under the new name (carrying its other keys).
    let source = orig_name.unwrap_or(name);
    let out = crate::toml_surgery::upsert_block_merge(&raw, section, source, name, managed, body);
    // FAIL-CLOSED: never write a config we can't re-parse. If the merged output doesn't parse, writing
    // it would CORRUPT kern.toml (the next load/launch fails to read ANYTHING) - worse than the
    // pre-existing problem. Refuse instead, and tell the user their file needs fixing first.
    let cfg = parse(&out).map_err(|e| format!("refusing to write the {section} '{name}': {e}"))?;
    // Whole-profile coherence: a field-valid profile whose backend/extends points at nothing is refused
    // here, before the write - so a save never produces a broken profile.
    validate_profile_refs(&cfg, section, name)?;
    write_atomic(&path, &out).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// Remove a named `[[section]]` block from `kern.toml` (used by `kern config rm` and the TUI). Errors
/// when the block isn't there, so the caller can report a clean "no such profile".
pub(crate) fn delete_named_block(section: &str, name: &str) -> Result<(), String> {
    let _lock = config_lock(); // serialise with concurrent add/rm
    let (path, raw) = read_kern_toml()?;
    if !crate::toml_surgery::block_exists(&raw, section, name) {
        return Err(format!("no {section} profile named '{name}'"));
    }
    let out = crate::toml_surgery::delete_block(&raw, section, name);
    write_atomic(&path, &out).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// Set (or, with `None`, remove) one key of the `[kern]` table, leaving every other byte of
/// `kern.toml` as it was. `value` is the TOML value as written (`"\"disk\""`, `true`).
///
/// The same discipline as the profile writers: serialised by [`config_lock`], refused when the
/// result would not parse, written atomically.
pub(crate) fn set_kern_key(key: &str, value: Option<&str>) -> Result<(), String> {
    let _lock = config_lock();
    let (path, raw) = read_kern_toml()?;
    // The FILE first, then the edit, so the error names the right culprit: a value that is wrong
    // used to be reported as "your existing config may be malformed" over a file that was fine.
    refuse_unparsable(&path, &raw)?;
    let line = value.map(|v| format!("{key} = {v}"));
    let out = crate::toml_surgery::set_table_key(&raw, "kern", key, line.as_deref());
    parse(&out).map_err(|e| format!("refusing to write {key}: {e}"))?;
    write_atomic(&path, &out).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// Refuse to edit a `kern.toml` that does not parse as it stands.
///
/// An edit cannot repair it, and the line-based surgery on a file it does not understand can make
/// it worse: measured on 6d93b85, `config set` on a file opening with `[kern` (no `]`) appended a
/// second `[kern]` and wrote, leaving the file as broken as before with one more key in it.
fn refuse_unparsable(path: &std::path::Path, raw: &str) -> Result<(), String> {
    parse(raw).map(drop).map_err(|e| {
        format!(
            "{}: {e}; this file does not parse as it stands, so nothing is written to it: fix that \
             line first (`kern validate` shows it)",
            path.display()
        )
    })
}

/// Whether `value` (TOML, as `kern config set` would write it) is one the reader accepts for the
/// `[kern]` key `key`. The reader's own rule, applied to the value alone, so a refused value is
/// refused with the sentence the file would get, before anything is read or written.
pub(crate) fn check_kern_value(key: &str, value: &str) -> Result<(), String> {
    apply_kern(&mut KernSettings::default(), key, value)
}

#[cfg(test)]
mod tests {
    #[test]
    fn net_pool_help_states_the_default_the_pool_uses() {
        // The help said "default 1" after the default became 2: one number, two places.
        let help = super::SETTABLE_KERN_KEYS
            .iter()
            .find(|(k, _, _)| *k == "net_pool")
            .map(|(_, _, h)| *h)
            .unwrap();
        let want = format!("(default {},", crate::netpool::TARGET_DEFAULT);
        assert!(help.contains(&want), "{help:?} lacks {want:?}");
    }

    use super::*;

    /// `[kern] data_dir` moves the data AND the image cache, through the one resolver every path of
    /// kern comes from, and the refusal to mount kern's own state into a box follows it there.
    #[test]
    fn data_dir_moves_the_data_and_the_image_cache_and_the_mount_refusal_follows() {
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-datadir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("tmp");
        let data = tmp.join("disk/kern");
        std::fs::create_dir_all(&data).expect("data");
        let cfg = tmp.join("kern.toml");
        std::fs::write(&cfg, format!("[kern]\ndata_dir = \"{}\"\n", data.display())).expect("cfg");
        let old = crate::global_env("KERN_CONFIG");
        crate::set_global_env("KERN_CONFIG", &cfg);
        let got_data = crate::kern_xdg_root("XDG_DATA_HOME", ".local/share");
        let got_cache = crate::kern_xdg_root("XDG_CACHE_HOME", ".cache");
        let got_config = crate::kern_xdg_root("XDG_CONFIG_HOME", ".config");
        let refused = crate::registry::trusted_state_overlap(&data);
        let refused_parent = crate::registry::trusted_state_overlap(&tmp.join("disk"));
        match old {
            Some(v) => crate::set_global_env("KERN_CONFIG", v),
            None => crate::unset_global_env("KERN_CONFIG"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(got_data.as_deref(), Some(data.as_path()));
        assert_eq!(got_cache, Some(data.join("cache")));
        assert!(
            got_config.is_some_and(|c| !c.starts_with(&data)),
            "the config stays where it is"
        );
        assert!(
            refused.is_some(),
            "the new data root must be refused as a mount source"
        );
        assert!(
            refused_parent.is_some(),
            "and so must a directory that contains it"
        );
    }

    /// AN UNREAD CONFIG THAT SAYS WHERE THE DATA GOES FAILS CLOSED; one unread for another key does not.
    #[test]
    fn an_unreadable_config_naming_a_data_place_is_named_and_others_are_not() {
        let _g = crate::env_guard();
        let d = std::env::temp_dir().join(format!("kern-unread-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let f = d.join("kern.toml");
        crate::set_global_env("KERN_CONFIG", &f);
        let check = |body: &str| {
            std::fs::write(&f, body).expect("write");
            forget_cached();
            unread_data_place()
        };
        assert!(check("[kern]\ndata_dir = \"/a\"\ndata_dir = \"/b\"\n").is_some());
        assert!(check("[kern]\nlogs_dir = \"/a\"\nlog_max_size = \"zz\"\n").is_some());
        assert!(
            check("[kern]\nlog_max_size = \"zz\"\n").is_none(),
            "no place named: defaults as before"
        );
        assert!(
            check("[kern]\ndata_dir = \"/a\"\n").is_none(),
            "read fine: nothing to refuse"
        );
        assert!(
            check("\u{ff}").is_none(),
            "valid UTF-8 garbage naming no place"
        );
        let bytes = |b: &[u8]| {
            std::fs::write(&f, b).expect("write");
            forget_cached();
            unread_data_place()
        };
        assert!(
            bytes(b"\xff\x00not toml").is_some(),
            "not text: it cannot be known not to name one"
        );
        assert!(
            bytes(b"# caff\xe8\n[kern]\nlog_max_size = \"1m\"\n").is_none(),
            "a Latin-1 comment naming no place keeps the defaults, with the parse warning"
        );
        assert!(
            bytes(b"# caff\xe8\n[kern]\ndata_dir = \"/a\"\n").is_some(),
            "but one naming a place is refused"
        );
        crate::unset_global_env("KERN_CONFIG");
        forget_cached();
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Every key that places a part of kern's data takes an absolute plain path, as data_dir does.
    #[test]
    fn the_directory_keys_take_an_absolute_path() {
        for (key, _) in DIR_KEYS {
            assert!(check_kern_value(key, "\"/mnt/ssd2/kern\"").is_ok(), "{key}");
            for bad in ["\"rel/x\"", "\"/a/../b\"", "\"/\""] {
                assert!(
                    check_kern_value(key, bad).is_err(),
                    "{key} = {bad} must be refused"
                );
            }
        }
        let c = parse("[kern]\nimages_dir = \"/mnt/a\"\nlogs_dir = \"/mnt/b\"\n").expect("parse");
        assert_eq!(c.kern.images_dir, Some(std::path::PathBuf::from("/mnt/a")));
        assert_eq!(c.kern.logs_dir, Some(std::path::PathBuf::from("/mnt/b")));
        assert_eq!(c.kern.volumes_dir, None);
    }

    #[test]
    fn a_data_dir_is_absolute_and_plain() {
        assert!(check_data_dir("/media/sd/kern").is_ok());
        for bad in ["rel/path", "./kern", "/media/../etc", "/", ""] {
            assert!(check_data_dir(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(kern_value_toml(SettingKind::Path, "/media/sd/kern").is_ok());
        assert!(kern_value_toml(SettingKind::Path, "sd/kern").is_err());
        assert!(check_kern_value("data_dir", "\"/media/sd/kern\"").is_ok());
        assert!(check_kern_value("data_dir", "\"media\"").is_err());
    }

    /// The writers and the readers must resolve the SAME file. `load` honoured `KERN_CONFIG` while
    /// `config add`/`rm`/`setup`/`edit`, `validate` and `doctor` went straight to the default
    /// location: with `KERN_CONFIG` pointing at a project file, `config list` showed that file and
    /// `config add` silently edited `~/.config/kern/kern.toml` instead, with no message on either
    /// side. Measured, not read: an add against a `KERN_CONFIG` fixture left the fixture untouched.
    #[test]
    fn the_active_config_is_kern_config_when_set_and_the_default_otherwise() {
        use std::ffi::OsString;
        let default = Some(std::path::PathBuf::from("/home/u/.config/kern/kern.toml"));

        // Set and non-empty: it wins over the default.
        assert_eq!(
            active_path_impl(Some(OsString::from("/proj/kern.toml")), default.clone()),
            Some(std::path::PathBuf::from("/proj/kern.toml"))
        );
        // Unset: the default.
        assert_eq!(active_path_impl(None, default.clone()), default);
        // Exported but BLANK counts as unset - taking it as a path would write `kern.toml` into the
        // current directory, which is how a config silently appears in a repo.
        assert_eq!(
            active_path_impl(Some(OsString::new()), default.clone()),
            default
        );
        // No env and no default (no HOME): no path at all, rather than a relative one.
        assert_eq!(active_path_impl(None, None), None);
        // The override still applies when there is no default to fall back to.
        assert_eq!(
            active_path_impl(Some(OsString::from("/proj/kern.toml")), None),
            Some(std::path::PathBuf::from("/proj/kern.toml"))
        );
    }

    /// `kern config list` reported "0 pin(s)" for a profile carrying `i2c = ["/dev/i2c-5"]`, the
    /// same line it printed for a profile that grants nothing - in the one command that answers
    /// "what do my profiles hand out?". The count must see every device field, and must NOT count
    /// `net`, which a vgpio profile parses but does not attach.
    #[test]
    fn declared_grants_counts_devices_and_lines_but_never_net() {
        let e = VGpioEntry {
            name: "t".into(),
            backend: "host".into(),
            i2c: vec!["/dev/i2c-5".into()],
            uart: vec!["/dev/ttyACM0".into()],
            display: vec!["/dev/dri/renderD128".into()],
            extra: vec!["/dev/rtc0".into()],
            pins: vec![17, 27],
            pwm: vec![12],
            net: vec!["eth0".into(), "wlan0".into()], // parsed, never attached: must not count
            ..Default::default()
        };
        assert_eq!(e.declared_grants(), (4, 3));

        let empty = VGpioEntry {
            name: "e".into(),
            backend: "host".into(),
            ..Default::default()
        };
        assert_eq!(empty.declared_grants(), (0, 0));

        // The regression itself: a device-only profile must not report the same as an empty one.
        assert_ne!(e.declared_grants(), empty.declared_grants());
    }

    /// SECURITY/COHERENCE regression: the writer must refuse exactly what the resolver refuses.
    /// `/dev/../etc/shadow` passed the old prefix test, so `kern config add --i2c /dev/../etc/shadow`
    /// stored a device grant that the resolver then skipped at EVERY launch ("outside /dev/"). A
    /// stored grant that can never take effect is a lie in the config file, and the same string was
    /// accepted by the TUI's live filter, which shares this function.
    #[test]
    fn a_dev_path_that_walks_out_of_dev_is_not_a_dev_path() {
        for good in [
            "/dev/i2c-1",
            "/dev/snd/seq",
            "/dev/bus/usb/001/002",
            "/dev/snd/../snd/seq", // walks up but lands back inside
            "/dev/./i2c-1",
        ] {
            assert!(is_dev_path(good), "{good} should be accepted");
        }
        for bad in [
            "/dev/../etc/shadow", // the reported case
            "/dev/../../etc/passwd",
            "/dev/snd/../../etc/shadow",
            "/dev/i2c-1/..", // resolves to /dev itself: names no device
            "/dev/..",
            "/dev/",
            "/etc/shadow",
            "dev/i2c-1",
            "/dev/i2c 1", // space: not a path char
        ] {
            assert!(!is_dev_path(bad), "{bad} should be refused");
        }
    }

    const DOC: &str = r#"
        [kern]
        config_version = 1
        log_level = "debug"

        [[cpu]]
        id = "cpu:0"
        cores = 8.0

        [[vcpu]]
        name = "heavy"
        backend = "cpu:0"
        cpus = 4.0
        cpuset = "0-3"
        memory = "2g"
        nice = -5

        [[gpio]]
        id = "gpio:0"
        pins = [17, 27, 22]
        i2c = ["1"]
        [[gpio.usb_ports]]
        bus = 1
        port = 2
        name = "sensor"

        [[vgpio]]
        name = "leds"
        backend = "gpio:0"
        leds = ["led0", "led1"]
        pins = [17]

        [[vdisk]]
        name = "data"
        backend = "disk:0"
        size = "2g"
        persistent = true
    "#;

    #[test]
    fn parses_the_resource_centric_schema() {
        let c = parse(DOC).unwrap();
        assert_eq!(c.kern.config_version, Some(1));
        assert_eq!(c.kern.log_level.as_deref(), Some("debug"));
        assert_eq!(c.cpu[0].id, "cpu:0");
        assert_eq!(c.cpu[0].cores, Some(8.0));
        let v = &c.vcpu[0];
        assert_eq!(v.name, "heavy");
        assert_eq!(v.backend.as_deref(), Some("cpu:0"));
        assert_eq!(v.cpus, Some(4.0));
        assert_eq!(v.cpuset.as_deref(), Some("0-3"));
        assert_eq!(v.nice, -5);
        assert_eq!(c.gpio[0].pins, [17, 27, 22]);
        assert_eq!(c.gpio[0].i2c, ["1"]);
        assert_eq!(c.gpio[0].usb_ports[0].bus, 1);
        assert_eq!(c.gpio[0].usb_ports[0].name.as_deref(), Some("sensor"));
        assert_eq!(c.vgpio[0].name, "leds");
        assert_eq!(c.vgpio[0].leds, ["led0", "led1"]);
        assert_eq!(c.vdisk[0].size.as_deref(), Some("2g"));
        assert!(c.vdisk[0].persistent);
    }

    #[test]
    fn unimplemented_sections_load_leniently() {
        // A shared kern.toml carrying sections this edition does not model (a [[vgpu]] section) still
        // parses - the unimplemented section and its keys are ignored, not errored, so the file's
        // implemented profiles (e.g. [[vcpu]]) load normally. Nothing about it is surfaced.
        let c = parse(
            "[[vgpu]]\nname = \"gaming\"\nvram = \"4g\"\ncompute = 0.5\n[[vcpu]]\nname = \"x\"",
        )
        .unwrap();
        assert_eq!(c.vcpu[0].name, "x");
    }

    #[test]
    fn tolerant_of_unknown_keys_sections_and_stray_syntax() {
        // Forward/cross-version compat: an unknown key, an unknown section, a key before any section,
        // and TOML this hand-rolled reader doesn't model are all IGNORED (not errors) - so a kern.toml
        // shared with another edition still loads.
        assert!(parse("[[vcpu]]\nname = \"x\"\nbogus = 1").is_ok());
        assert!(parse("[nope]\nx = 1").is_ok());
        assert!(parse("x = 1").is_ok());
        // A multi-line array of inline tables (as `kern config setup` writes usb_ports) - skipped, not fatal.
        assert!(
            parse("[[gpio]]\nusb_ports = [\n  {bus=1, port=9},\n]\n[[vcpu]]\nname=\"y\"").is_ok()
        );
        // The implemented profile still loads despite the ignored noise around it.
        let c = parse("[nope]\nx=1\n[[vcpu]]\nname=\"ok\"\nbogus=2").unwrap();
        assert_eq!(c.vcpu[0].name, "ok");
        // A BAD VALUE for a RECOGNIZED key is still a real error - tolerance ignores unknowns, it does
        // not swallow malformed values of keys we do implement.
        assert!(parse("[[vcpu]]\nname = \"x\"\ncpus = abc").is_err());
    }

    #[test]
    fn legacy_renamed_cpu_keys_are_rejected_not_silently_ignored() {
        // The renamed keys must NOT fall through the unknown-key tolerance (that would drop/misread a
        // resource limit in silence). They error with a migration hint pointing at the new spelling.
        let e = parse("[[vcpu]]\nname = \"x\"\nvcpus = 4").unwrap_err();
        assert!(
            e.contains("cpus"),
            "vcpus error should point to 'cpus': {e}"
        );
        assert!(parse("[[vcpu]]\nname = \"x\"\npriority = 80").is_err());
        let ec = parse("[[cpu]]\nid = \"0\"\nvcpus = 8").unwrap_err();
        assert!(
            ec.contains("cores"),
            "[[cpu]] vcpus should point to 'cores': {ec}"
        );
        // `[[cpu]] cpus` was renamed - the hint offers BOTH intents (capacity `cores` / pin `cpuset`),
        // since a new user might mean either.
        let ecc = parse("[[cpu]]\nid = \"0\"\ncpus = \"0-7\"").unwrap_err();
        assert!(
            ecc.contains("cores") && ecc.contains("cpuset"),
            "[[cpu]] cpus hint should mention both cores and cpuset: {ecc}"
        );
        // A LEGACY `[[vcpu]]` string pin (`cpus = "0-3"`) can't parse as the new f64 quota → the error
        // points at `cpuset`, not a bare "expected a number". A genuinely bad value stays generic.
        let ep = parse("[[vcpu]]\nname = \"x\"\ncpus = \"0-3\"").unwrap_err();
        assert!(
            ep.contains("cpuset"),
            "legacy vcpu cpus pin should point to 'cpuset': {ep}"
        );
        let eb = parse("[[vcpu]]\nname = \"x\"\ncpus = abc").unwrap_err();
        assert!(
            !eb.contains("cpuset") && eb.contains("number"),
            "a non-cpulist bad quota stays a generic number error: {eb}"
        );
    }

    #[test]
    fn parses_multiline_arrays_for_recognized_keys() {
        // `kern setup -c` writes long device lists as MULTI-LINE arrays (a `[[gpio]]`'s `i2c`/`spi`).
        // The hand-rolled reader must gather the lines up to `]` - it used to error on `= [`, failing
        // the WHOLE config, so a board kern itself set up couldn't load its own profiles (real Jetson).
        let c = parse(
            "[[gpio]]\nid = \"0\"\ni2c = [\n    \"/dev/i2c-0\",\n    \"/dev/i2c-1\",\n    \"/dev/i2c-2\",\n]\n\n[[vcpu]]\nname = \"after\"\ncpus = 1.0",
        )
        .unwrap();
        assert_eq!(c.gpio[0].i2c, ["/dev/i2c-0", "/dev/i2c-1", "/dev/i2c-2"]);
        // ...and parsing CONTINUES past the multi-line array - the profile after it still loads.
        assert_eq!(c.vcpu[0].name, "after");
        assert_eq!(c.vcpu[0].cpus, Some(1.0));
        // A multi-line INT array (pins) works too, with a trailing comma.
        let c2 = parse("[[gpio]]\nid=\"0\"\npins = [\n  1,\n  2,\n  3,\n]").unwrap();
        assert_eq!(c2.gpio[0].pins, [1, 2, 3]);
    }

    #[test]
    fn classify_recognizes_prefixes() {
        assert!(matches!(
            classify("vcpu:heavy"),
            Some(ProfileRef::Vcpu("heavy"))
        ));
        assert!(matches!(
            classify("vgpio:leds"),
            Some(ProfileRef::Vgpio("leds"))
        ));
        assert!(matches!(
            classify("vdisk:data"),
            Some(ProfileRef::Vdisk("data"))
        ));
        // `vgpu:` is NOT a kern-public concept - it is not a profile prefix (GPU is out of this
        // edition), so it classifies as a plain command token, not a reserved profile.
        assert!(classify("vgpu:gaming").is_none());
        assert!(classify("echo").is_none());
        assert!(classify("/bin/ls").is_none());
    }

    #[test]
    fn resolves_vcpu_to_concrete_limits() {
        let c = parse(DOC).unwrap();
        let r = resolve_vcpu(&c, "heavy").unwrap();
        assert_eq!(r.cpus, Some(4.0)); // cpus → quota (= --cpus)
        assert_eq!(r.cpuset.as_deref(), Some("0-3")); // cpuset → pinning (= --cpuset-cpus)
        assert_eq!(r.memory, Some(2 * 1024 * 1024 * 1024)); // "2g"
        assert_eq!(r.nice, Some(-5)); // nice → nice (= --nice)
        assert!(resolve_vcpu(&c, "ghost").is_err());
    }

    #[test]
    fn vcpu_extends_inherits_then_overrides() {
        let doc = "[[vcpu]]\nname = \"base\"\ncpus = 1.0\nmemory = \"1g\"\n\
                   [[vcpu]]\nname = \"big\"\nbackend = \"host\"\nextends = \"base\"\nmemory = \"4g\"";
        let c = parse(doc).unwrap();
        let r = resolve_vcpu(&c, "big").unwrap();
        assert_eq!(r.cpus, Some(1.0)); // inherited from base
        assert_eq!(r.memory, Some(4 * 1024 * 1024 * 1024)); // overridden
    }

    #[test]
    fn load_precedence_config_then_kern_config_then_default() {
        use std::ffi::OsString;
        let dir = std::env::temp_dir().join(format!("kern-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |n: &str, cpu: &str| {
            let f = dir.join(n);
            std::fs::write(
                &f,
                format!("[[vcpu]]\nname=\"p\"\nbackend=\"host\"\ncpus={cpu}\n"),
            )
            .unwrap();
            f
        };
        let cfg_file = mk("a.toml", "1.0");
        let env_file = mk("b.toml", "2.0");
        let def = Some(mk("d.toml", "3.0"));

        // KERN_CONFIG is honoured when no --config is given (the regression: it was ignored).
        let r = load_impl(None, Some(OsString::from(&env_file)), &def).unwrap();
        assert_eq!(resolve_vcpu(&r, "p").unwrap().cpus, Some(2.0));
        // Explicit --config wins over KERN_CONFIG.
        let r = load_impl(
            Some(cfg_file.to_str().unwrap()),
            Some(OsString::from(&env_file)),
            &def,
        )
        .unwrap();
        assert_eq!(resolve_vcpu(&r, "p").unwrap().cpus, Some(1.0));
        // Neither set → the default location.
        let r = load_impl(None, None, &def).unwrap();
        assert_eq!(resolve_vcpu(&r, "p").unwrap().cpus, Some(3.0));
        // An explicitly-named (KERN_CONFIG) missing file is an error, not a silent empty config.
        assert!(load_impl(None, Some(OsString::from("/no/such/kern.toml")), &def).is_err());
        // A merely-absent default is NOT an error (empty config).
        assert!(load_impl(None, None, &Some(std::path::PathBuf::from("/no/such"))).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vcpu_extends_cycle_errors_not_stack_overflow() {
        // Self-cycle and mutual cycle must be reported, never recurse until the stack overflows.
        let self_c = parse("[[vcpu]]\nname = \"a\"\nbackend = \"host\"\nextends = \"a\"").unwrap();
        let e = resolve_vcpu(&self_c, "a").unwrap_err();
        assert!(e.contains("cycle"), "got: {e}");
        let mutual = parse(
            "[[vcpu]]\nname = \"a\"\nbackend = \"host\"\nextends = \"b\"\n\
             [[vcpu]]\nname = \"b\"\nbackend = \"host\"\nextends = \"a\"",
        )
        .unwrap();
        assert!(resolve_vcpu(&mutual, "a").unwrap_err().contains("cycle"));
    }

    #[test]
    fn size_forms_match_the_private() {
        assert_eq!(size_to_bytes("2g"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(size_to_bytes("16 GB"), Some(16 * 1024 * 1024 * 1024));
        assert_eq!(size_to_bytes("512 MB"), Some(512 * 1024 * 1024));
        assert_eq!(size_to_bytes("1048576"), Some(1048576));
        assert_eq!(size_to_bytes("16t"), Some(16 * 1024 * 1024 * 1024 * 1024));
        assert_eq!(size_to_bytes("nope"), None);
        assert_eq!(size_to_bytes("g"), None); // unit with no number
        assert_eq!(size_to_bytes("0"), None); // zero rejected
        assert_eq!(size_to_bytes("99999999999g"), None); // overflows u64 → rejected
    }

    /// The shorthand CONFIG.md documents for `spi` must actually resolve, and must not be a way out
    /// of `/dev`. Before this, `spi = ["0.0"]` was passed through verbatim, failed the
    /// `starts_with("/dev/")` gate downstream, and the grant disappeared with no message: the box
    /// started and simply had no SPI device. Found on a Raspberry Pi 5 with a real `/dev/spidev10.0`.
    #[test]
    fn spi_shorthand_resolves_and_cannot_escape_dev() {
        assert_eq!(canon_spi_dev("0.0"), Some("/dev/spidev0.0".into()));
        assert_eq!(canon_spi_dev("10.0"), Some("/dev/spidev10.0".into())); // two-digit bus (Pi 5)
        assert_eq!(canon_spi_dev("spidev1.2"), Some("/dev/spidev1.2".into()));
        // A full path is the caller's job to keep (the confinement gate handles it), not ours.
        assert_eq!(canon_spi_dev("/dev/spidev0.0"), None);
        // Anything that is not BUS.CS is refused rather than concatenated into a path.
        assert_eq!(canon_spi_dev("0"), None); // no chip-select
        assert_eq!(canon_spi_dev("0."), None);
        assert_eq!(canon_spi_dev(".0"), None);
        assert_eq!(canon_spi_dev("a.b"), None);
        assert_eq!(canon_spi_dev("0.0/../../etc/shadow"), None); // traversal
        assert_eq!(canon_spi_dev("../mem.0"), None);
        assert_eq!(canon_spi_dev(""), None);
    }

    /// End to end through the resolver: the documented shorthand reaches `devs` as a real path.
    #[test]
    fn a_vgpio_spi_shorthand_reaches_the_device_list() {
        let mut cfg = KernConfig::default();
        cfg.vgpio.push(VGpioEntry {
            name: "sensor".into(),
            backend: "host".into(),
            spi: vec!["0.0".into()],
            ..Default::default()
        });
        let r = resolve_vgpio(&cfg, "sensor").unwrap();
        // The path is only kept if the host really has that node, so assert on the RESOLUTION rather
        // than on this machine's hardware: an unresolved entry would not even be a candidate.
        assert_eq!(
            vgpio_device_paths(&cfg.vgpio[0]),
            vec!["/dev/spidev0.0".to_string()],
            "the documented `spi = [\"0.0\"]` shorthand must expand to a /dev path"
        );
        let _ = r;
    }

    #[test]
    fn resolve_vgpio_takes_dev_paths_and_rejects_led_traversal() {
        let mut cfg = KernConfig::default();
        cfg.vgpio.push(VGpioEntry {
            name: "t".into(),
            backend: "host".into(),
            // `/dev/null` exists everywhere and is under /dev - it must be taken.
            i2c: vec!["/dev/null".into()],
            // a device that doesn't exist is silently skipped, not an error.
            spi: vec!["/dev/kern-nope-xyz".into()],
            // a LED name that is a path / traversal must be refused (no host escape via sysfs).
            leds: vec!["../../etc".into(), "bad/name".into()],
            ..Default::default()
        });
        let r = resolve_vgpio(&cfg, "t").unwrap();
        assert!(r.devs.iter().any(|d| d == "/dev/null"), "{:?}", r.devs);
        assert!(
            !r.devs.iter().any(|d| d.contains("kern-nope")),
            "absent device skipped"
        );
        assert!(
            r.sysfs
                .iter()
                .all(|s| !s.contains("..") && !s.contains("etc")),
            "led traversal must not leak into sysfs: {:?}",
            r.sysfs
        );
        assert!(resolve_vgpio(&cfg, "ghost").is_err());
    }

    #[test]
    fn extreme_vgpio_never_binds_a_dangerous_device_via_any_field_or_path_trick() {
        // A battery of host-control / raw devices, some with path tricks (../, ./, double-/dev), fed
        // through `extra` - none may ever reach `devs`, whether present-and-refused or absent-and-skipped.
        let dangerous = [
            "/dev/mem",
            "/dev/kmem",
            "/dev/port",
            "/dev/sda",
            "/dev/sda1",
            "/dev/nvme0n1",
            "/dev/mmcblk0",
            "/dev/dm-0",
            "/dev/loop0",
            "/dev/watchdog",
            "/dev/watchdog0",
            "/dev/mtd0",
            "/dev/mtdblock0",
            "/dev/nvram",
            "/dev/kvm",
            "/dev/vhost-net",
            "/dev/vhost-vsock",
            "/dev/uinput",
            "/dev/vfio/vfio",
            "/dev/vfio/10",
            "/dev/dri/card0",
            "/dev/fuse",
            "/dev/../dev/mem",
            "/dev/./mem",
            "/dev/../dev/sda",
        ];
        let bad = |x: &str| {
            [
                "mem", "sda", "nvme", "mmcblk", "dm-", "loop", "watchdog", "mtd", "nvram", "kvm",
                "vhost", "uinput", "vfio", "/card", "fuse",
            ]
            .iter()
            .any(|k| x.contains(k))
                || x.ends_with("/tun")
        };
        for d in dangerous {
            let mut cfg = KernConfig::default();
            cfg.vgpio.push(VGpioEntry {
                name: "x".into(),
                backend: "host".into(),
                extra: vec![d.to_string()],
                ..Default::default()
            });
            let r = resolve_vgpio(&cfg, "x").unwrap();
            assert!(
                !r.devs.iter().any(|x| bad(x)),
                "dangerous device {d:?} leaked into devs: {:?}",
                r.devs
            );
        }
    }

    #[test]
    fn extreme_i2c_normalization_rejects_tricks_and_is_the_shared_rule() {
        // The one ambiguous form. All-digits validated BEFORE the path is built, so a traversal can't
        // concatenate; a full path is left to the caller's canonicalize gate; junk is refused.
        assert_eq!(canon_i2c_bus("1"), Some("/dev/i2c-1".into()));
        assert_eq!(canon_i2c_bus("i2c-5"), Some("/dev/i2c-5".into()));
        assert_eq!(canon_i2c_bus("0"), Some("/dev/i2c-0".into()));
        assert_eq!(canon_i2c_bus("/dev/i2c-1"), None); // a full path → caller keeps it verbatim
        assert_eq!(canon_i2c_bus("1/../spi0"), None); // NOT a bus number → refused (no /dev/spi0)
        assert_eq!(canon_i2c_bus("i2c-"), None);
        assert_eq!(canon_i2c_bus(""), None);
        assert_eq!(canon_i2c_bus("abc"), None);
        assert_eq!(canon_i2c_bus("-1"), None);
        assert_eq!(canon_i2c_bus("1a"), None);
        assert_eq!(canon_i2c_bus(" 1"), None); // a space is not a digit
                                               // The SAVE path (profile_line) rejects the same junk the resolver would skip - one rule.
        assert!(profile_line("i2c", "1").unwrap().is_some());
        assert!(profile_line("i2c", "i2c-1").unwrap().is_some());
        assert!(profile_line("i2c", "/dev/i2c-1").unwrap().is_some());
        assert!(profile_line("i2c", "1/../spi0").is_err()); // traversal - refused at save
        assert!(profile_line("i2c", "abc").is_err());
    }

    #[test]
    fn vgpio_refuses_disk_and_raw_memory_devices() {
        // The security boundary: even though they live under /dev/, memory and disk nodes must never be
        // bound into a peripheral sandbox. Name-based denial is deterministic (no metadata needed).
        for dev in [
            "/dev/mem",
            "/dev/kmem",
            "/dev/port",
            "/dev/watchdog",
            "/dev/watchdog0",
            "/dev/mtd0",
            "/dev/nvram",
            "/dev/net/tun",
            "/dev/fuse",
            "/dev/kvm",                // hypervisor
            "/dev/vhost-net",          // VM network backend
            "/dev/vhost-vsock",        // VM vsock backend
            "/dev/uinput",             // input injection
            "/dev/vfio/vfio",          // arbitrary DMA - the worst
            "/dev/vfio/42",            // a vfio group
            "/dev/dri/card0",          // privileged DRM (modeset)
            "/dev/vhost-vdpa",         // vhost family (prefix) - vdpa
            "/dev/vboxdrv",            // VirtualBox hypervisor driver
            "/dev/hidraw0", // raw HID - write injects keystrokes / reprograms (like uinput)
            "/dev/hiddev0", // HID injection (HIDIOCSREPORT)
            "/dev/uhid",    // create a virtual HID device
            "/dev/mei0",    // Intel Management Engine
            "/dev/bus/usb/001", // a whole USB BUS (reaches every device on it - BadUSB)
            "/dev/bus/usb", // the USB bus root
            "/dev/sg0",     // SCSI generic (char) - SG_IO reaches the host disk
            "/dev/nvme0",   // NVMe CONTROLLER (char) - admin cmd formats/reads any namespace
            "/dev/bsg/0:0:0:0", // block-SCSI-generic (char) - SG_IO
            "/dev/mapper/control", // device-mapper control - maps arbitrary host block ranges
            "/dev/loop-control", // create loop devices
            "/dev/ppp",     // create PPP network interfaces
            "/dev/vfio/devices/vfio0", // 6.x VFIO cdev - arbitrary DMA
            "/dev/dax0.0",  // DAX - mmaps physical NVDIMM (raw memory)
            "/dev/udmabuf", // dma-buf from user memory
            "/dev/nvme-generic0", // NVMe admin passthrough (char)
            "/dev/nvme-fabrics", // NVMe-oF connect node (char control)
            "/dev/console", // host console (TIOCSTI keystroke injection)
            "/dev/tty0",    // virtual console 0
            "/dev/tty63",   // a virtual console
            "/dev/vcs1",    // virtual-console memory
            "/dev/vcsa1",   // virtual-console memory (attributes)
            "/dev/oldmem",  // previous kernel's physical RAM (kdump)
            "/dev/cuse",    // register a host-visible char device from userspace
        ] {
            assert!(is_dangerous_dev(std::path::Path::new(dev)), "{dev} refused");
        }
        // Legitimate peripherals must NOT be refused; the name rules must not false-positive on SGX, a
        // device merely starting "sg", or SERIAL ttys (vs the virtual consoles tty0..N).
        for dev in [
            "/dev/i2c-1",
            "/dev/null", // major 1 minor 3 - NOT in the raw-memory minor set, allowed
            "/dev/spidev0.0",
            "/dev/dri/renderD128", // render-only GPU node - allowed
            "/dev/rtc0",
            "/dev/sgx_enclave",     // SGX (not sg+digits) - allowed
            "/dev/bus/usb/001/002", // a SPECIFIC USB device (scoped libusb, like ttyUSB) - allowed
            "/dev/ttyS0",           // serial - allowed (not tty+pure-digits)
            "/dev/ttyUSB0",         // USB serial - allowed
            "/dev/ttyACM0",         // USB CDC serial - allowed
        ] {
            assert!(
                !is_dangerous_dev(std::path::Path::new(dev)),
                "{dev} allowed"
            );
        }
        // IDENTITY check (major/minor, not name): on hosts that actually HAVE these nodes, /dev/mem is
        // refused by its 1:1 identity and /dev/null (1:3) stays allowed - so a name-spoof (a dangerous
        // node under an innocent name) can't slip past.
        if std::path::Path::new("/dev/mem").exists() {
            assert!(
                is_dangerous_dev(std::path::Path::new("/dev/mem")),
                "mem by identity"
            );
        }
        assert!(
            !is_dangerous_dev(std::path::Path::new("/dev/null")),
            "null (1:3) allowed by identity"
        );
        // End to end: an `extra = "/dev/mem"` (hand-written / imported profile) never reaches `devs` -
        // either the host lacks it (skipped) or it's present and refused. Both outcomes: not bound.
        let mut cfg = KernConfig::default();
        cfg.vgpio.push(VGpioEntry {
            name: "danger".into(),
            backend: "host".into(),
            extra: vec!["/dev/mem".into(), "/dev/../dev/mem".into()],
            ..Default::default()
        });
        let r = resolve_vgpio(&cfg, "danger").unwrap();
        assert!(
            !r.devs.iter().any(|d| d.ends_with("/mem")),
            "physical memory must never be bound: {:?}",
            r.devs
        );
    }

    #[test]
    fn resolve_vdisk_parses_size_and_backend() {
        let doc = "[[disk]]\nname = \"pool\"\npath = \"/srv/disks\"\n\
                   [[vdisk]]\nname = \"data\"\nbackend = \"disk:pool\"\nsize = \"2g\"\n\
                   iops = 500\nbandwidth = \"50m\"\npersistent = true\n";
        let cfg = parse(doc).unwrap();
        let r = resolve_vdisk(&cfg, "data").unwrap();
        assert_eq!(r.size, Some(2 * 1024 * 1024 * 1024));
        assert_eq!(r.iops, Some(500));
        assert_eq!(r.bandwidth, Some(50 * 1024 * 1024));
        assert!(r.persistent);
        assert_eq!(r.backend_dir.as_deref(), Some("/srv/disks"));
        assert!(resolve_vdisk(&cfg, "ghost").is_err());
    }

    #[test]
    fn disk_id_is_canonical_with_name_as_backcompat_alias() {
        // [[disk]] identifies with `id`, like [[cpu]]/[[gpio]] (physical blocks). `name` stays a
        // back-compat alias so a config written before the rename still resolves its vdisk backend.
        for key in ["id", "name"] {
            let doc = format!(
                "[[disk]]\n{key} = \"pool\"\npath = \"/srv/disks\"\n\
                 [[vdisk]]\nname = \"data\"\nbackend = \"disk:pool\"\nsize = \"1g\"\n"
            );
            let cfg = parse(&doc).unwrap();
            let r = resolve_vdisk(&cfg, "data")
                .unwrap_or_else(|e| panic!("[[disk]] {key} must resolve the backend: {e}"));
            assert_eq!(r.backend_dir.as_deref(), Some("/srv/disks"), "key={key}");
            assert!(
                validate_profile_refs(&cfg, "vdisk", "data").is_ok(),
                "key={key}"
            );
        }
    }

    #[test]
    fn whole_profile_refs_are_validated() {
        // vgpio backend must reference a configured [[gpio]] id.
        let cfg = parse(
            "[[gpio]]\nid=\"gpio:0\"\n[[vgpio]]\nname=\"ok\"\nbackend=\"gpio:0\"\n\
             [[vgpio]]\nname=\"bad\"\nbackend=\"gpio:9\"\n",
        )
        .unwrap();
        assert!(validate_profile_refs(&cfg, "vgpio", "ok").is_ok());
        assert!(validate_profile_refs(&cfg, "vgpio", "bad").is_err());
        // vcpu: backend → [[cpu]] id, extends → another vcpu profile.
        let cfg2 = parse(
            "[[cpu]]\nid=\"cpu:0\"\n[[vcpu]]\nname=\"base\"\ncpus=2.0\n\
             [[vcpu]]\nname=\"ok\"\nbackend=\"cpu:0\"\nextends=\"base\"\n\
             [[vcpu]]\nname=\"bad\"\nextends=\"nope\"\n",
        )
        .unwrap();
        assert!(validate_profile_refs(&cfg2, "vcpu", "ok").is_ok());
        assert!(validate_profile_refs(&cfg2, "vcpu", "bad").is_err());
        // vdisk backend → [[disk]] name.
        let cfg3 = parse(
            "[[disk]]\nname=\"pool\"\npath=\"/srv\"\n\
             [[vdisk]]\nname=\"ok\"\nbackend=\"disk:pool\"\nsize=\"1g\"\n\
             [[vdisk]]\nname=\"bad\"\nbackend=\"disk:ghost\"\nsize=\"1g\"\n",
        )
        .unwrap();
        assert!(validate_profile_refs(&cfg3, "vdisk", "ok").is_ok());
        assert!(validate_profile_refs(&cfg3, "vdisk", "bad").is_err());
        // backend is MANDATORY now: a profile without one is REJECTED (no ambiguous default), for
        // every kind.
        let cfg4 = parse("[[vgpio]]\nname=\"n\"\npins=[17]\n").unwrap();
        assert!(validate_profile_refs(&cfg4, "vgpio", "n").is_err());
        assert!(validate_profile_refs(
            &parse("[[vcpu]]\nname=\"x\"\ncpus=2.0\n").unwrap(),
            "vcpu",
            "x"
        )
        .is_err());
        assert!(validate_profile_refs(
            &parse("[[vdisk]]\nname=\"d\"\nsize=\"1g\"\n").unwrap(),
            "vdisk",
            "d"
        )
        .is_err());
        // The reserved sentinels satisfy it WITHOUT a physical block: `host` (vcpu/vgpio), `ram` (vdisk).
        assert!(validate_profile_refs(
            &parse("[[vcpu]]\nname=\"h\"\nbackend=\"host\"\ncpus=1.0\n").unwrap(),
            "vcpu",
            "h"
        )
        .is_ok());
        assert!(validate_profile_refs(
            &parse("[[vgpio]]\nname=\"g\"\nbackend=\"host\"\npins=[17]\n").unwrap(),
            "vgpio",
            "g"
        )
        .is_ok());
        assert!(validate_profile_refs(
            &parse("[[vdisk]]\nname=\"r\"\nbackend=\"ram\"\nsize=\"1g\"\n").unwrap(),
            "vdisk",
            "r"
        )
        .is_ok());
        // The `kind:` prefix is tolerated on EITHER side: the docs form (`[[cpu]] id = "0"` +
        // `backend = "cpu:0"`) and a bare `backend = "0"` both resolve, not just the literal match.
        let cfg5 = parse(
            "[[cpu]]\nid=\"0\"\n[[vcpu]]\nname=\"pfx\"\nbackend=\"cpu:0\"\n\
             [[vcpu]]\nname=\"bare\"\nbackend=\"0\"\n",
        )
        .unwrap();
        assert!(validate_profile_refs(&cfg5, "vcpu", "pfx").is_ok());
        assert!(validate_profile_refs(&cfg5, "vcpu", "bare").is_ok());
    }

    // ── shared profile schema: the single source of truth the TUI form and `kern config add` share ──

    #[test]
    fn profile_line_validates_every_field() {
        // Good values emit the expected TOML. `cpus` = quota (float), `cpuset` = pinning (cpulist).
        assert_eq!(profile_line("cpus", "4").unwrap().unwrap(), "cpus = 4");
        assert_eq!(profile_line("cpus", "0.5").unwrap().unwrap(), "cpus = 0.5");
        assert_eq!(
            profile_line("cpuset", "0-3").unwrap().unwrap(),
            r#"cpuset = "0-3""#
        );
        assert_eq!(
            profile_line("memory", "512m").unwrap().unwrap(),
            r#"memory = "512m""#
        );
        assert_eq!(
            profile_line("pins", "17, 27").unwrap().unwrap(),
            "pins = [17, 27]"
        );
        assert_eq!(
            profile_line("persistent", "yes").unwrap().unwrap(),
            "persistent = true"
        );
        // Empty → nothing to emit; `persistent = no` → nothing.
        assert!(profile_line("memory", "  ").unwrap().is_none());
        assert!(profile_line("persistent", "no").unwrap().is_none());
        // Bad values are REJECTED - the same rejections the loader would give.
        assert!(profile_line("memory", "banana").is_err());
        assert!(profile_line("cpuset", "99-0").is_err()); // reversed range
        assert!(profile_line("cpus", "-5").is_err()); // quota must be > 0
        assert!(profile_line("cpus", "abc").is_err());
        assert!(profile_line("pins", "70000").is_err()); // out of GPIO range
        assert!(profile_line("size", "wat").is_err());
        // A LED IS A NAME, NOT A PATH, and this was the third field of the shape `extra` and `i2c`
        // already guarded. MEASURED on a Raspberry Pi 5: `config add vgpio:x --leds
        // /sys/class/leds/ACT` was accepted and written, the box then started with an EMPTY
        // /sys/class/leds and one warning line on stderr, so a grant that did nothing looked like one
        // that worked. Refused here, at the point the mistake is made.
        assert_eq!(
            profile_line("leds", "ACT").unwrap().unwrap(),
            r#"leds = ["ACT"]"#
        );
        assert!(profile_line("leds", "/sys/class/leds/ACT").is_err());
        assert!(profile_line("leds", "../../etc/shadow").is_err());
        // And the resolver's predicate is the same one, so the two cannot drift.
        assert!(is_simple_led_name("ACT"));
        assert!(!is_simple_led_name("/sys/class/leds/ACT"));
        assert!(!is_simple_led_name(""));
        assert!(profile_line("backend", "  ").unwrap().is_none()); // empty optional → skipped
    }

    #[test]
    fn field_state_is_the_one_rule_shared_with_save() {
        use FieldState::*;
        // Valid: a complete, save-acceptable value.
        for (k, v) in [
            ("pins", "17"),
            ("memory", "512m"),
            ("cpus", "0.5"),
            ("nice", "-5"),
            ("size", "2g"),
            ("cpuset", "0-3"),
        ] {
            assert_eq!(field_state(k, v), Valid, "{k}={v}");
        }
        // Incomplete: a prefix that can still complete - allowed live, not yet savable.
        for (k, v) in [
            ("nice", "-"),
            ("cpus", "0"),
            ("cpuset", "0-"),
            ("cpuset", "4095-"), // degenerate range 4095-4095 IS valid → not a dead-end
            ("cpuset", "5000-"), // no upper bound → 5000-9000 is reachable → typeable
        ] {
            assert_eq!(field_state(k, v), Incomplete, "{k}={v:?}");
        }
        // A high-core range is a VALID cpulist (host-fit is launch-time) - it must not be blocked
        // mid-typing: `5000-9000` types through, so `5000-` above is Incomplete, not Invalid.
        assert_eq!(field_state("cpuset", "4095-4095"), Valid);
        assert_eq!(field_state("cpuset", "5000-9000"), Valid);
        // Invalid: no completion can be valid - the keystroke that produced it is refused.
        for (k, v) in [
            ("pins", "44545454545"),
            ("nice", "-25"),
            // `1,5g` AND NOT `1.5g`, WHICH IS NOW A SIZE. The comma is the typo a European
            // keyboard produces and there is no reading of it that is a byte count; the dot form
            // was only invalid while the parser was integer-only, and Docker always took it.
            ("memory", "1,5g"),
            ("cpus", "1.2.3"),
            ("extra", "rftre errte"), // garbage - not a /dev path (the reported bug)
            ("extra", "/etc/passwd"), // a path, but not under /dev
        ] {
            assert_eq!(field_state(k, v), Invalid, "{k}={v}");
        }
        // `extra` is a /dev-path list, not free text: a `/dev/…` path is Valid, a prefix Incomplete,
        // and its Valid values save (shared is_dev_path rule) - no more `rftre errte`.
        assert_eq!(field_state("extra", "/dev/foo"), Valid);
        assert_eq!(field_state("extra", "/dev/a,/dev/b"), Valid);
        assert_eq!(field_state("extra", "/de"), Incomplete); // prefix of /dev/
        assert_eq!(field_state("extra", "/dev/a,"), Incomplete); // last token mid-typing
        assert!(profile_line("extra", "/dev/foo").unwrap().is_some());
        assert!(profile_line("extra", "rftre").is_err());
        // `name`/`extends` route through the SAME dispatcher (not a second validator) - so they get the
        // three-state too and can't drift from validate_profile_name at save.
        assert_eq!(field_state("name", "sensors"), Valid);
        assert_eq!(field_state("name", "a.b-c_1"), Valid);
        assert_eq!(field_state("extends", "base"), Valid);
        assert_eq!(field_state("name", ""), Incomplete);
        assert_eq!(field_state("name", "-lead"), Invalid); // leading '-' is unfixable
        assert_eq!(field_state("name", ".hidden"), Invalid); // leading '.'
        assert_eq!(field_state("name", "a..b"), Invalid); // traversal
        assert_eq!(
            field_state("name", &"x".repeat(kern_common::RESOURCE_NAME_MAX + 1)),
            Invalid
        ); // too long
           // And the same anti-dead-end invariant for names: field_state Valid ⇒ validate accepts.
        for v in ["a", "web-1", "a.b", "MyBox_2", "-x", ".x", "a/b", "a:b", ""] {
            if field_state("name", v) == Valid {
                assert!(
                    validate_profile_name(v).is_ok(),
                    "Valid name must save: {v:?}"
                );
            }
        }
        // THE invariant that kills the dead-end class: whatever field_state calls Valid, the SAVE
        // (profile_line) must accept. Otherwise the filter lets you type a value the save rejects.
        for k in [
            "pins", "numa", "nice", "cpus", "cpuset", "memory", "size", "iops",
        ] {
            for v in [
                "0", "1", "5", "17", "50", "99", "100", "512", "2g", "16t", "1.5", "1.5g", ".5g",
                "5m2", "-5", "0-3", "0-", "-", "1.2.3",
            ] {
                if field_state(k, v) == Valid {
                    assert!(
                        profile_line(k, v).unwrap().is_some(),
                        "Valid must save: {k}={v}"
                    );
                }
            }
        }
    }

    #[test]
    fn profile_line_covers_every_field_type() {
        // The extended field set - i32 ranges, u64, sizes, u32-lists and string-lists - every one
        // reachable from `kern config add`, all through the single validated emitter.
        assert_eq!(profile_line("numa", "1").unwrap().unwrap(), "numa = 1");
        assert_eq!(profile_line("nice", "-5").unwrap().unwrap(), "nice = -5");
        assert_eq!(profile_line("iops", "500").unwrap().unwrap(), "iops = 500");
        assert_eq!(
            profile_line("bandwidth", "50m").unwrap().unwrap(),
            r#"bandwidth = "50m""#
        );
        assert_eq!(
            profile_line("pwm", "12, 13").unwrap().unwrap(),
            "pwm = [12, 13]"
        );
        assert_eq!(
            profile_line("i2c", "/dev/i2c-1,/dev/i2c-2")
                .unwrap()
                .unwrap(),
            r#"i2c = ["/dev/i2c-1", "/dev/i2c-2"]"#
        );
        assert_eq!(
            profile_line("extends", "base").unwrap().unwrap(),
            r#"extends = "base""#
        );
        // Ranges enforced.
        assert!(profile_line("nice", "40").is_err());
        assert!(profile_line("numa", "-1").is_err());
        assert!(profile_line("extends", "a:b").is_err());
        assert!(profile_line("adc", "70000").is_err()); // line-index range
                                                        // A non-finite cpus quota (`inf`/`nan`) is rejected - it would write a nonsense `cpus = inf`.
        assert!(profile_line("cpus", "inf").is_err());
        assert!(profile_line("cpus", "nan").is_err());
    }

    #[test]
    fn profile_name_charset_is_enforced_here_for_all_callers() {
        assert!(validate_profile_name("heavy").is_ok());
        assert!(validate_profile_name("a.b-c_d").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("a:b").is_err()); // ':' would split the attach token
        assert!(validate_profile_name("../x").is_err());
        assert!(validate_profile_name("..").is_err()); // no lying "created ok" for a path-escape name
        assert!(validate_profile_name("a..b").is_err());
        assert!(validate_profile_name(&"a".repeat(kern_common::RESOURCE_NAME_MAX + 1)).is_err());
    }

    #[test]
    fn resolve_rejects_a_hand_edited_out_of_range_profile() {
        // A file the TUI would never have written (a reversed cpuset range) fails at attach with a
        // clear message. `backend = "host"` so we reach the cpuset check, not the backend gate.
        let cfg =
            parse("[[vcpu]]\nname=\"p\"\nbackend=\"host\"\ncpus=1\ncpuset=\"9-0\"\n").unwrap();
        let e = resolve_vcpu(&cfg, "p").unwrap_err();
        assert!(e.contains("cpuset"), "got: {e}");
        // A ':' in a name is refused at resolve too, matching the form.
        let cfg2 = parse("[[vcpu]]\nname=\"a:b\"\nbackend=\"host\"\ncpus=1\n").unwrap();
        assert!(resolve_vcpu(&cfg2, "a:b").is_err());
        // A GPIO pin far out of range is refused.
        let cfg3 = parse("[[vgpio]]\nname=\"g\"\nbackend=\"host\"\npins=[70000]\n").unwrap();
        assert!(resolve_vgpio(&cfg3, "g").is_err());
    }

    #[test]
    fn toml_quote_escapes_injection_and_control_chars() {
        assert_eq!(toml_quote(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(toml_quote("a\nb\tc\rd"), r#""a\nb\tc\rd""#);
        let q = toml_quote("x\u{7}y"); // BEL → 
        assert!(!q.contains('\u{7}'), "no raw control byte survives");
        assert!(!q.contains('\n'), "output stays single-line");
    }

    #[test]
    fn write_atomic_is_private_and_wont_follow_a_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("kern-wa-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("kern.toml");
        write_atomic(&target, "a = 1\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "a = 1\n");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config must be private");
        // A symlink pre-planted at the per-pid temp path must never be written through.
        let victim = dir.join("victim");
        std::fs::write(&victim, "DO-NOT-TOUCH").unwrap();
        let tmp = target.with_extension(format!("toml.tmp.{}", std::process::id()));
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        write_atomic(&target, "b = 2\n").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "DO-NOT-TOUCH");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "b = 2\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The three profile kinds must get an error that is TRUE for each of them, not one sentence reused
/// three times.
///
/// `require_backend` is generic over vcpu/vgpio/vdisk and said "use `backend = \"{sentinel}\"` for
/// the whole host" for all three. For a vdisk the sentinel is `ram`, and "ram for the whole host"
/// describes nothing: the function's own doc comment, three lines above, says `ram` means a
/// RAM-backed tmpfs. The message misdescribed the fix it was recommending.
///
/// It also said "declare a matching [[disk]]" without saying how, which is the half of an error
/// message that costs a user the search.
#[cfg(test)]
mod the_backend_error_is_true_for_each_kind {
    use super::{require_backend, ProfileKind};

    const KINDS: [ProfileKind; 3] = [ProfileKind::Vcpu, ProfileKind::Vgpio, ProfileKind::Vdisk];

    fn msg(kind: ProfileKind) -> String {
        match require_backend("nothing-declared", kind, std::iter::empty()) {
            Ok(()) => panic!("a backend naming nothing must not be accepted"),
            Err(e) => e,
        }
    }

    /// The four strings that used to be four call-site arguments now come from one value, so this
    /// asserts the derivation rather than the call sites: a kind cannot be given another kind's
    /// sentinel, prefix or block name without editing this table.
    #[test]
    fn every_kind_derives_its_own_four_strings() {
        for (k, value, means, prefix, phys) in [
            (
                ProfileKind::Vcpu,
                "host",
                "the whole host CPU",
                "cpu:",
                "[[cpu]]",
            ),
            (
                ProfileKind::Vgpio,
                "host",
                "the host's own device nodes",
                "gpio:",
                "[[gpio]]",
            ),
            (
                ProfileKind::Vdisk,
                "ram",
                "a RAM-backed tmpfs",
                "disk:",
                "[[disk]]",
            ),
        ] {
            let s = k.sentinel();
            assert_eq!(s.value, value, "{k:?} sentinel value");
            assert_eq!(s.means, means, "{k:?} sentinel description");
            assert_eq!(k.prefix(), prefix, "{k:?} prefix");
            assert_eq!(k.phys(), phys, "{k:?} physical block");
        }
        // The defect this replaced: `ram` described as the whole host.
        assert!(!ProfileKind::Vdisk.sentinel().means.contains("whole host"));
    }

    #[test]
    fn each_message_is_true_for_its_own_kind() {
        for k in KINDS {
            let e = msg(k);
            let s = k.sentinel();
            assert!(
                e.contains(&format!("`backend = \"{}\"` for {}", s.value, s.means)),
                "{k:?}: {e}"
            );
            assert!(e.contains(k.phys()), "{k:?} does not name its block: {e}");
        }
    }

    /// "declare one" without saying how is the half of an error message that costs a search.
    #[test]
    fn every_kind_says_how_to_declare_the_physical_block() {
        for k in KINDS {
            let e = msg(k);
            assert!(e.contains("kern config setup"), "{k:?}: {e}");
            assert!(e.contains("kern top"), "{k:?}: {e}");
        }
    }

    /// An empty backend is a different error and must carry the same "how": a hand-written config
    /// hits it first.
    #[test]
    fn the_missing_backend_error_also_says_how() {
        for k in KINDS {
            let Err(e) = require_backend("", k, std::iter::empty()) else {
                panic!("{k:?}: an empty backend must be refused");
            };
            assert!(e.contains("a `backend` is required"), "{k:?}: {e}");
            assert!(e.contains(k.sentinel().means), "{k:?}: {e}");
            assert!(e.contains("kern config setup"), "{k:?}: {e}");
        }
    }

    /// A physical block whose id IS the reserved sentinel makes the backend mean two things: this
    /// validator would read the sentinel, `resolve_*` would find the declared block, and renaming
    /// that block later would move the profile from a real resource to the host-wide one without a
    /// word. Measured before this was closed: `[[disk]] id = "ram"` was accepted and resolved to the
    /// declared pool.
    #[test]
    fn a_physical_id_equal_to_the_sentinel_is_refused_for_every_kind() {
        for k in KINDS {
            let sentinel = k.sentinel().value;
            // Refused whatever the backend says: with the sentinel, where the ambiguity bites...
            let Err(e) = require_backend(sentinel, k, std::iter::once(sentinel)) else {
                panic!(
                    "{k:?}: a {} id equal to `{sentinel}` must be refused",
                    k.phys()
                );
            };
            assert!(e.contains("is the reserved backend"), "{k:?}: {e}");
            assert!(e.contains(k.phys()), "{k:?} does not name the block: {e}");
            // ...and with anything else, so the collision is reported even when this profile did
            // not happen to name it.
            assert!(
                require_backend("something-else", k, std::iter::once(sentinel)).is_err(),
                "{k:?}: the collision must be reported regardless of this profile's backend"
            );
            // A collision LATER in the list is caught too: the scan does not stop at the first
            // match.
            let ids = ["real-one", sentinel];
            assert!(
                require_backend("real-one", k, ids.into_iter()).is_err(),
                "{k:?}: a collision after a matching id was missed"
            );
        }
    }

    /// The value quoted back is untrusted and goes to a terminal. A 4 KiB backend produced a
    /// 4362-byte error line, measured, which is the length half of the same problem the control
    /// characters were. Truncation counts CHARACTERS: slicing UTF-8 at a byte offset can land
    /// mid-character and panic, on a value nobody validated.
    #[test]
    fn an_oversized_backend_is_echoed_bounded_and_on_a_char_boundary() {
        let long = "x".repeat(4096);
        let Err(e) = require_backend(&long, super::ProfileKind::Vdisk, std::iter::empty()) else {
            panic!("an undeclared backend must be refused");
        };
        assert!(e.contains("… (4096 chars)"), "no truncation marker: {e}");
        assert!(e.len() < 900, "the error is {} bytes, unbounded", e.len());

        // Multi-byte, so a byte-offset slice would panic or produce invalid UTF-8.
        let wide = "è中\u{1f600}".repeat(200);
        let Err(e) = require_backend(&wide, super::ProfileKind::Vdisk, std::iter::empty()) else {
            panic!("an undeclared backend must be refused");
        };
        assert!(e.contains("… (600 chars)"), "{e}");
        assert!(
            e.is_char_boundary(e.len()),
            "the message is not valid UTF-8"
        );

        // Exactly at the limit: not truncated, no marker.
        let exact = "y".repeat(super::ECHO_MAX);
        let Err(e) = require_backend(&exact, super::ProfileKind::Vdisk, std::iter::empty()) else {
            panic!("an undeclared backend must be refused");
        };
        assert!(
            !e.contains('…'),
            "a value exactly at the limit was truncated: {e}"
        );
        assert!(
            e.contains(&exact),
            "the value at the limit was not echoed whole"
        );
    }

    /// A validator that only says no is not one anybody can use. Every kind must accept its own
    /// sentinel, a prefixed id and the bare form of that id.
    #[test]
    fn the_sentinel_and_a_declared_id_are_accepted_for_every_kind() {
        for k in KINDS {
            let declared = format!("{}0", k.prefix());
            assert!(
                require_backend(k.sentinel().value, k, std::iter::empty()).is_ok(),
                "{k:?} rejected its own sentinel"
            );
            assert!(
                require_backend(&declared, k, std::iter::once(declared.as_str())).is_ok(),
                "{k:?} rejected a declared id"
            );
            assert!(
                require_backend("0", k, std::iter::once(declared.as_str())).is_ok(),
                "{k:?} rejected the bare form of a declared id"
            );
        }
    }
}

/// The duplicate-name check, which is per-family and lives in `parse`.
#[cfg(test)]
mod duplicate_names {
    use super::parse;

    /// One case per family, because the check is per-family and a loop that covered four of the five
    /// would look exactly like this one passing.
    #[test]
    fn a_repeated_name_is_refused_in_every_family() {
        let cases: [(&str, &str); 5] = [
            ("[[vcpu]]", "[[cpu]]\nid = \"host\"\n[[vcpu]]\nname = \"d\"\nbackend = \"host\"\nmemory = \"64m\"\n[[vcpu]]\nname = \"d\"\nbackend = \"host\"\nmemory = \"512m\"\n"),
            ("[[vgpio]]", "[[vgpio]]\nname = \"d\"\nbackend = \"gpiochip0\"\n[[vgpio]]\nname = \"d\"\nbackend = \"gpiochip0\"\n"),
            ("[[vdisk]]", "[[vdisk]]\nname = \"d\"\nbackend = \"ram\"\nsize = \"10m\"\n[[vdisk]]\nname = \"d\"\nbackend = \"ram\"\nsize = \"20m\"\n"),
            ("[[cpu]]", "[[cpu]]\nid = \"a\"\n[[cpu]]\nid = \"a\"\n"),
            ("[[disk]]", "[[disk]]\nname = \"a\"\n[[disk]]\nname = \"a\"\n"),
        ];
        for (table, body) in cases {
            let text = format!("[kern]\nconfig_version = 1\n{body}");
            let err = parse(&text)
                .err()
                .unwrap_or_else(|| panic!("{table}: a repeated name parsed cleanly"));
            assert!(
                err.contains(table),
                "{table}: the error names the wrong table: {err}"
            );
        }
    }

    /// The control the test above needs: without it, a `parse` that rejected EVERY file would pass.
    #[test]
    fn distinct_names_in_the_same_family_are_accepted() {
        let text = "[kern]\nconfig_version = 1\n\
                    [[cpu]]\nid = \"host\"\n\
                    [[vcpu]]\nname = \"a\"\nbackend = \"host\"\nmemory = \"64m\"\n\
                    [[vcpu]]\nname = \"b\"\nbackend = \"host\"\nmemory = \"512m\"\n";
        let cfg = parse(text).expect("two differently-named profiles must load");
        assert_eq!(cfg.vcpu.len(), 2);
    }

    /// A name repeated across DIFFERENT families is not a duplicate: `vcpu:web` and `vdisk:web` are
    /// two different profiles and an operator naming both after the same service is being clear.
    #[test]
    fn the_same_name_in_two_families_is_not_a_duplicate() {
        let text = "[kern]\nconfig_version = 1\n\
                    [[cpu]]\nid = \"host\"\n\
                    [[vcpu]]\nname = \"web\"\nbackend = \"host\"\nmemory = \"64m\"\n\
                    [[vdisk]]\nname = \"web\"\nbackend = \"ram\"\nsize = \"10m\"\n";
        assert!(parse(text).is_ok(), "one name per family must be allowed");
    }
}

#[cfg(test)]
mod retention_settings_tests {
    use super::*;

    /// The five keys parse to the numbers the code applies, from the spellings an operator writes.
    #[test]
    fn the_log_and_retention_keys_parse_to_bytes_counts_and_seconds() {
        let c = parse(
            "[kern]\nlog_max_size = \"10m\"\nlog_max_file = 3\nlog_keep_ended = \"24h\"\n\
             build_keep = 200\nsandbox_history_max_size = \"2m\"\n",
        )
        .expect("a valid [kern] table parses");
        assert_eq!(c.kern.log_max_size, Some(10 * 1024 * 1024));
        assert_eq!(c.kern.log_max_file, Some(3));
        assert_eq!(c.kern.log_keep_ended_s, Some(86_400));
        assert_eq!(c.kern.build_keep, Some(200));
        assert_eq!(c.kern.sandbox_history_max_size, Some(2 * 1024 * 1024));
    }

    /// Absent keys stay absent, so every box keeps the bound it had before these keys existed.
    #[test]
    fn an_empty_kern_table_leaves_every_retention_key_unset() {
        let c = parse("[kern]\n").expect("an empty table parses");
        assert_eq!(c.kern.log_max_size, None);
        assert_eq!(c.kern.log_max_file, None);
        assert_eq!(c.kern.log_keep_ended_s, None);
        assert_eq!(c.kern.build_keep, None);
        assert_eq!(c.kern.sandbox_history_max_size, None);
    }

    /// A value that would silently disable or misapply a bound is REFUSED at load, never read as
    /// zero: a zero `log_keep_ended` would remove every ended box's log at the next start.
    #[test]
    fn a_value_that_would_misapply_a_bound_is_refused_at_load() {
        for bad in [
            "log_max_size = \"0\"",
            "log_max_size = \"ten\"",
            "log_max_file = 0",
            "log_keep_ended = \"0s\"",
            "log_keep_ended = \"soon\"",
            "log_keep_ended = \"24\"",
            "build_keep = 0",
            "build_keep = -1",
            "sandbox_history_max_size = \"1k\"",
        ] {
            assert!(
                parse(&format!("[kern]\n{bad}\n")).is_err(),
                "{bad} must be refused"
            );
        }
    }

    #[test]
    fn a_retention_period_reads_days_and_go_durations_in_whole_seconds() {
        assert_eq!(parse_keep_secs("7d"), Some(7 * 86_400));
        assert_eq!(parse_keep_secs("24h"), Some(86_400));
        assert_eq!(parse_keep_secs("1h30m"), Some(5_400));
        assert_eq!(parse_keep_secs("90s"), Some(90));
        assert_eq!(parse_keep_secs("500ms"), None, "under a second is refused");
        assert_eq!(parse_keep_secs("0d"), None);
        assert_eq!(parse_keep_secs("d"), None);
        assert_eq!(parse_keep_secs("-1d"), None);
        assert_eq!(parse_keep_secs(""), None);
    }

    /// What `kern config set` writes is exactly what the loader accepts back, for every kind, and a
    /// value carrying a quote cannot break out of the TOML string it is written into.
    #[test]
    fn a_value_config_set_writes_parses_back_to_the_same_setting() {
        for (key, kind, _) in SETTABLE_KERN_KEYS {
            let sample = match kind {
                SettingKind::Size => "10m",
                SettingKind::Count => "5",
                SettingKind::CountOrZero => "2",
                SettingKind::Duration => "24h",
                SettingKind::Bool => "true",
                SettingKind::Word(w) => w[0],
                SettingKind::Path => "/media/sd/kern",
            };
            let toml = kern_value_toml(*kind, sample).expect("a sample value is accepted");
            let text = crate::toml_surgery::set_table_key(
                "",
                "kern",
                key,
                Some(&format!("{key} = {toml}")),
            );
            assert!(
                parse(&text).is_ok(),
                "{key} = {toml} must parse back: {text}"
            );
            assert_eq!(
                crate::toml_surgery::get_table_key(&text, "kern", key).as_deref(),
                Some(toml.as_str())
            );
        }
        for bad in ["10m\"\nallow_gpu_grants = true", "a\\b", "x\u{7}"] {
            assert!(kern_value_toml(SettingKind::Size, bad).is_err(), "{bad:?}");
            assert!(
                kern_value_toml(SettingKind::Duration, bad).is_err(),
                "{bad:?}"
            );
        }
        assert!(kern_value_toml(SettingKind::Count, "0").is_err());
        assert!(kern_value_toml(SettingKind::Bool, "yes").is_err());
        assert!(kern_value_toml(SettingKind::Word(&["memory", "disk"]), "tape").is_err());
    }

    /// `net_pool` takes 0 (the pool off) to 8, and nothing past it: each ready NAT holds ~15 MB.
    #[test]
    fn net_pool_takes_zero_to_eight() {
        for (v, want) in [("0", Some(0u8)), ("1", Some(1)), ("8", Some(8))] {
            let mut k = KernSettings::default();
            apply_kern(&mut k, "net_pool", v).expect("in range");
            assert_eq!(k.net_pool, want, "{v}");
        }
        for v in ["9", "300", "\"2\"", "-1"] {
            let mut k = KernSettings::default();
            assert!(
                apply_kern(&mut k, "net_pool", v).is_err(),
                "{v} must be refused"
            );
        }
    }

    /// Every settable key is one the loader knows: a key in the table that `apply_kern` ignored would
    /// be written by `config set` and then do nothing, with only a warning to say so.
    #[test]
    fn every_settable_key_is_applied_by_the_loader() {
        for (key, kind, _) in SETTABLE_KERN_KEYS {
            let sample = match kind {
                SettingKind::Size => "\"10m\"".to_string(),
                SettingKind::Count => "5".to_string(),
                SettingKind::CountOrZero => "2".to_string(),
                SettingKind::Duration => "\"24h\"".to_string(),
                SettingKind::Bool => "true".to_string(),
                SettingKind::Word(w) => format!("\"{}\"", w[0]),
                SettingKind::Path => "\"/media/sd/kern\"".to_string(),
            };
            let mut k = KernSettings::default();
            apply_kern(&mut k, key, &sample).expect("the sample value applies");
            let before = format!("{:?}", KernSettings::default());
            assert_ne!(
                format!("{k:?}"),
                before,
                "{key} changed nothing in KernSettings"
            );
        }
    }
}

/// THE ONE READER: what `parse` refuses and accepts, so `validate`, `config set|get` and every box
/// start agree. Each case was a disagreement measured on 6d93b85 (see [`parse`]).
#[cfg(test)]
mod one_reader_tests {
    use super::*;

    /// A UTF-8 BOM is a file marker: the `[kern]` after it is read, and its keys are in force. The
    /// key chosen is the one the BOM made dangerous: `publish_bind` ignored meant ports on 0.0.0.0.
    #[test]
    fn a_bom_before_kern_is_read_past() {
        let c = parse("\u{feff}[kern]\npublish_bind = \"127.0.0.1\"\n").expect("a BOM file parses");
        assert_eq!(c.kern.publish_bind.as_deref(), Some("127.0.0.1"));
        // The control: without the BOM the same file reads the same.
        let c = parse("[kern]\npublish_bind = \"127.0.0.1\"\n").expect("parses");
        assert_eq!(c.kern.publish_bind.as_deref(), Some("127.0.0.1"));
    }

    /// A key twice in one table is refused, naming both lines; the same key in two `[[vcpu]]`
    /// tables is two tables and is not a repeat.
    #[test]
    fn a_key_twice_in_one_table_is_refused_and_two_tables_are_not_a_repeat() {
        let e = parse("[kern]\nlog_max_size = \"10m\"\nlog_max_size = \"20m\"\n")
            .expect_err("a duplicate key must not parse");
        assert!(e.contains("line 3") && e.contains("line 2"), "{e}");
        assert!(e.contains("log_max_size"), "{e}");
        let c = parse(
            "[[vcpu]]\nname = \"a\"\nbackend = \"host\"\n[[vcpu]]\nname = \"b\"\nbackend = \"host\"\n",
        )
        .expect("the same key in two array tables is not a duplicate");
        assert_eq!(c.vcpu.len(), 2);
    }

    /// `[kern]` opened twice is refused: the line editors key on would see one, the reader both.
    #[test]
    fn kern_opened_twice_is_refused() {
        let e = parse("[kern]\nlog_max_file = 2\n\n[kern]\nbuild_keep = 3\n")
            .expect_err("two [kern] tables must not parse");
        assert!(e.contains("line 4") && e.contains("first at line 1"), "{e}");
    }

    /// A broken header and a stray line are refused by line. `[kern` was skipped, which is how
    /// `config set` wrote into a file `validate` refused, and how the keys under it attached to
    /// whatever table came before.
    #[test]
    fn a_broken_header_and_a_stray_line_are_refused_by_line() {
        for (text, line) in [
            ("[kern\nlog_max_size = \"10m\"\n", "line 1"),
            ("[kern]\nlog_max_file = 2\njust some words\n", "line 3"),
            ("[]\n", "line 1"),
            ("[kern] x = 1\n", "line 1"),
            ("[kern]\n= orphan\n", "line 2"),
        ] {
            let e = parse(text).expect_err(text);
            assert!(
                e.contains(line) && e.contains("not valid TOML"),
                "{text:?}: {e}"
            );
        }
        // The control: comments, blanks, unknown sections and unknown keys still read.
        parse("# c\n\n[kern] # c\nlog_max_file = 2 # c\n[future]\nwhatever = 1\n")
            .expect("tolerance for other editions stays");
    }

    /// A multi-line array is gathered by bracket BALANCE outside quotes, and one that never closes
    /// is refused at its opening line instead of swallowing the rest of the file.
    #[test]
    fn a_multi_line_array_closes_by_balance_and_an_open_one_is_refused() {
        let c = parse(
            "[[vgpio]]\nname = \"x\"\nbackend = \"gpio:0\"\nleds = [\n  \"a]b\",\n  \"c\",\n]\n[kern]\nlog_max_file = 2\n",
        )
        .expect("a bracket inside a quoted item does not close the array");
        assert_eq!(
            c.kern.log_max_file,
            Some(2),
            "the table after the array is read"
        );
        // The opening line itself holds a `]` inside quotes and is still open: judged by balance,
        // not by "contains `]`", or the array is cut at its first line.
        let c =
            parse("[[vgpio]]\nname = \"x\"\nbackend = \"gpio:0\"\nleds = [\"a]b\",\n  \"c\"]\n")
                .expect("an opening line with a quoted `]` continues");
        assert_eq!(c.vgpio[0].leds, vec!["a]b".to_string(), "c".to_string()]);
        let e = parse("[[vcpu]]\nname = \"a\"\ncpuset = [\n\"0\",\n")
            .expect_err("an array that never closes must not parse");
        assert!(e.contains("line 3") && e.contains("never closed"), "{e}");
    }

    /// `check_kern_value` is the reader's rule on the value alone, so `config set` refuses with the
    /// file's own sentence and never blames a file that is fine.
    #[test]
    fn a_value_is_judged_by_the_readers_rule() {
        assert!(check_kern_value("sandbox_history_max_size", "\"1m\"").is_ok());
        let e = check_kern_value("sandbox_history_max_size", "\"1k\"").expect_err("below 4k");
        assert!(e.contains("at least 4k"), "{e}");
        assert!(!e.contains("malformed"), "{e}");
    }
}

/// The second round of the one reader: the TOML shapes an external test showed it still misread,
/// each checked against Python's `tomllib` when the report was written.
#[cfg(test)]
mod toml_alignment_tests {
    use super::*;

    /// `[[kern]]` is refused: skipped, it let `config set` append a `[kern]` that made the file
    /// invalid TOML.
    #[test]
    fn an_array_named_kern_is_refused() {
        for text in [
            "[[kern]]\nlog_max_file = 2\n",
            "[kern]\nlog_max_file = 2\n[[kern]]\n",
        ] {
            let e = parse(text).expect_err(text);
            assert!(e.contains("[[kern]]"), "{e}");
        }
    }

    /// A quoted key is the bare key: applied, and a duplicate of the bare one.
    #[test]
    fn a_quoted_key_is_the_same_key() {
        let c = parse("[kern]\n\"log_max_size\" = \"10m\"\n").expect("parses");
        assert_eq!(c.kern.log_max_size, Some(10 << 20));
        let c = parse("[kern]\n'log_max_file' = 3\n").expect("parses");
        assert_eq!(c.kern.log_max_file, Some(3));
        let e = parse("[kern]\nlog_max_size = \"10m\"\n\"log_max_size\" = \"20m\"\n")
            .expect_err("bare and quoted are one key");
        assert!(e.contains("already set"), "{e}");
        // Dotted and quoted-part keys are not kern's, and are read past.
        parse("[kern]\na.b = 1\nsite.\"google.com\" = true\n\"x y\" = 2\n").expect("valid TOML");
    }

    /// Round 3: a top-level dotted `kern.` key or inline `kern = {..}` defines [kern] outside a header
    /// and is refused; an escaped quoted key is decoded; a huge key is cut in what is printed.
    #[test]
    fn top_level_kern_keys_escaped_keys_and_huge_keys() {
        for text in [
            "kern.log_max_size = \"10m\"\n",
            "kern = { log_max_file = 2 }\n",
        ] {
            let e = parse(text).expect_err(text);
            assert!(e.contains("outside a [kern] header"), "{e}");
        }
        // Inside another table it is that table's key, and read past.
        parse("[future]\nkern.x = 1\n").expect("future.kern.x is not [kern]");
        let c = parse("[kern]\n\"log\\u005fmax_size\" = \"10m\"\n").expect("escaped key");
        assert_eq!(c.kern.log_max_size, Some(10 << 20));
        let e = parse("[kern]\nlog_max_size = \"10m\"\n\"log\\u005fmax_size\" = \"20m\"\n")
            .expect_err("the escaped spelling is the same key");
        assert!(e.contains("already set"), "{e}");
        assert!(
            parse("[kern]\n\"bad\\q\" = 1\n").is_err(),
            "an undefined escape is not a key"
        );
        let big = "k".repeat(5 << 20);
        let e = parse(&format!("kern.{big} = 1\n")).expect_err("top-level kern dotted key");
        assert!(e.len() < 1000, "{} bytes", e.len());
        assert!(clip_key(&big).len() < 200);
    }

    /// Round 4: the kern table is recognised by its SEGMENTS, however they are spelled, in headers and
    /// dotted keys; a single quoted key that merely contains `kern.` is not the table; a control
    /// character in a key is shown escaped.
    #[test]
    fn the_kern_table_is_recognised_by_segments_not_spelling() {
        for text in [
            "[ \"kern\" ]\nlog_max_size = \"10m\"\n",
            "[ 'kern' ]\nlog_max_size = \"10m\"\n",
            "[\"\\u006bern\"]\nlog_max_size = \"10m\"\n",
        ] {
            let c = parse(text).expect(text);
            assert_eq!(c.kern.log_max_size, Some(10 << 20), "{text:?}");
        }
        for text in [
            "\"kern\".log_max_size = \"10m\"\n",
            "'kern'.log_max_size = \"10m\"\n",
            "kern . log_max_size = \"10m\"\n",
            "\"\\u006bern\".log_max_size = \"10m\"\n",
        ] {
            let e = parse(text).expect_err(text);
            assert!(e.contains("outside a [kern] header"), "{text:?}: {e}");
        }
        parse("\"kern.log_max_size\" = \"10m\"\n").expect("one quoted key, not the kern table");
        assert_eq!(
            key_path("a . \"b.c\" . 'd'"),
            Some(vec!["a".into(), "b.c".into(), "d".into()])
        );
        assert_eq!(key_path("a..b"), None);
        assert!(!clip_key("log\u{0}x").contains('\u{0}'));
    }

    /// A BOM in the middle is refused by line, and the error says what the invisible thing is.
    #[test]
    fn a_bom_mid_file_is_refused_and_named() {
        let e = parse("[kern]\nlog_max_file = 2\n\u{feff}log_max_size = \"10m\"\n")
            .expect_err("a BOM inside a key is not a bare key");
        assert!(e.contains("line 3") && e.contains("U+FEFF"), "{e}");
    }

    /// An escaped quote inside a basic string does not end it, so the bracket after it is content.
    #[test]
    fn an_escaped_quote_in_an_array_item_does_not_end_the_string() {
        assert_eq!(brackets_outside_quotes(r#"leds = ["a\"[","#), (1, 0));
        assert_eq!(
            brackets_outside_quotes(r#"x = 'a\'"#),
            (0, 0),
            "no escapes in a literal string"
        );
        let c = parse("[[vgpio]]\nname = \"x\"\nbackend = \"host\"\nleds = [\n\"a\\\"[\",\n]\n")
            .expect("a valid array with an escaped quote");
        assert_eq!(c.vgpio.len(), 1);
    }

    /// A multi-line string runs to its delimiter: an unknown key holding one is read past, comment
    /// and header look-alikes inside it included; an unclosed one is refused at its opening line.
    #[test]
    fn a_multi_line_string_is_read_to_its_delimiter() {
        let c = parse(
            "[future]\nnote = \"\"\"\nline # not a comment\n[not a header]\n\"\"\"\n[kern]\nlog_max_file = 2\n",
        )
        .expect("valid TOML");
        assert_eq!(c.kern.log_max_file, Some(2));
        parse("[future]\nnote = '''\nraw ''\n'''\n").expect("literal multi-line string");
        let e = parse("[future]\nnote = \"\"\"\nnever closed\n").expect_err("unclosed");
        assert!(e.contains("line 2") && e.contains("never closed"), "{e}");
    }

    /// An error quoting a huge value is cut, keeping the line and the reason in front.
    #[test]
    fn a_huge_value_is_not_echoed_whole() {
        let big = "x".repeat(5 << 20);
        let e = parse(&format!("[kern]\nlog_max_size = \"{big}\"\n")).expect_err("not a size");
        assert!(e.len() < 1000, "{} bytes", e.len());
        assert!(e.starts_with("line 2"), "{}", &e[..60]);
        assert!(e.contains("bytes in all"), "{}", &e[e.len() - 60..]);
    }

    /// `write_atomic` keeps the mode of a file that exists, and a new file is private.
    #[test]
    fn write_atomic_keeps_an_existing_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("kern-wamode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let f = dir.join("kern.toml");
        std::fs::write(&f, "a = 1\n").expect("write");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        write_atomic(&f, "b = 2\n").expect("atomic write");
        let mode = std::fs::metadata(&f).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "an existing dotfile mode must be kept");
        let g = dir.join("new.toml");
        write_atomic(&g, "c = 3\n").expect("atomic write");
        let mode = std::fs::metadata(&g).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "a new config is private");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
