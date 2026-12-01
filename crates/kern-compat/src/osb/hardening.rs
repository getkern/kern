//! OpenSandbox's workload hardening floor (OSEP-0018), answered by kern.
//!
//! OpenSandbox turns it on per sandbox with an isolation file named by `EXECD_ISOLATION_CONFIG`
//! (usually bound in by the server's `[docker] sandbox_binds`): `[hardening] enabled` drops every
//! capability but `keep_capabilities`, sets no-new-privileges and installs a seccomp floor on user
//! code; `[seccomp] deny` names syscalls refused on top; `[landlock] enabled` confines writes to
//! `/tmp`, `/run` and the writable workspaces. With `runtime.execd_run_as_init` (the default) the
//! entrypoint is covered too, otherwise only what execd launches.
//!
//! kern applies the same floor from outside the box, with its own mechanisms: the box is created
//! with `--cap-drop ALL` (and `--cap-add` for each kept capability the server's ceiling allows),
//! `--security-opt no-new-privileges`, `--security-opt seccomp-deny-extra=` and `--landlock-rw`;
//! every command, session and isolated session runs through `kern exec` with `KERN_EXEC_FLOOR`,
//! which can only narrow the box's posture. The capabilities endpoint reports what was applied.

use super::conf::{self, TVal};
use super::Config;
use kern_common::json_str;

/// The names execd strips from every command it launches under the floor, and from every isolated
/// session (`execdConfigEnvBlacklist`).
pub(crate) const COMMAND_ENV_STRIPPED: [&str; 9] = [
    "EXECD_ACCESS_TOKEN",
    "EXECD_ISOLATION_CONFIG",
    "JUPYTER_HOST",
    "JUPYTER_TOKEN",
    "EXECD_ENVS",
    "OPENSANDBOX_LIFECYCLE",
    "EXECD_LIFECYCLE_CONFIG",
    "EXECD_RUNTIME_INIT",
    "EXECD_INIT_AUTH",
];

/// execd's default writable workspaces (`allowed_writable`).
const DEFAULT_WRITABLE: [&str; 4] = ["/workspace", "/mnt", "/media", "/data"];

/// The largest isolation file read.
const MAX_FILE: u64 = 1 << 20;

/// An isolation file, as far as the floor goes.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Iso {
    pub(crate) hardening: bool,
    pub(crate) keep: Vec<String>,
    /// `[seccomp] deny`, `None` when the section is absent.
    pub(crate) deny: Option<Vec<String>>,
    pub(crate) landlock: bool,
    pub(crate) writable: Vec<String>,
}

fn strings(d: &conf::Doc, s: &str, k: &str) -> Result<Option<Vec<String>>, String> {
    match d.get(s, k) {
        None => Ok(None),
        Some(v) => v
            .strings()
            .map(Some)
            .ok_or_else(|| format!("[{s}] {k} must be a list of strings")),
    }
}

fn flag(d: &conf::Doc, s: &str, k: &str) -> Result<bool, String> {
    match d.get(s, k) {
        None => Ok(false),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("[{s}] {k} must be true or false")),
    }
}

/// A capability name as kern spells it (`CAP_NET_RAW` and `net_raw` are `NET_RAW`).
fn cap_name(n: &str) -> String {
    let n = n.trim().to_ascii_uppercase();
    n.strip_prefix("CAP_").map(str::to_string).unwrap_or(n)
}

/// Read an isolation file.
pub(crate) fn iso_of(text: &str) -> Result<Iso, String> {
    let d = conf::parse(text)?;
    let deny = strings(&d, "seccomp", "deny")?;
    if deny
        .as_ref()
        .is_some_and(|l| l.iter().any(|n| n == "execve"))
    {
        // execd reserves it (its launcher's own exec); a floor without execve runs nothing.
        return Err("[seccomp] deny must not name execve".into());
    }
    let mut writable = vec!["/tmp".to_string(), "/run".to_string()];
    for p in strings(&d, "", "allowed_writable")?
        .unwrap_or_else(|| DEFAULT_WRITABLE.iter().map(|s| s.to_string()).collect())
        .into_iter()
        .chain(strings(&d, "landlock", "extra_writable")?.unwrap_or_default())
    {
        if !p.starts_with('/') || p.split('/').any(|c| c == "..") {
            return Err(format!(
                "writable path {p:?} must be absolute, without '..'"
            ));
        }
        if !writable.contains(&p) {
            writable.push(p);
        }
    }
    Ok(Iso {
        hardening: flag(&d, "hardening", "enabled")?,
        keep: strings(&d, "hardening", "keep_capabilities")?
            .unwrap_or_default()
            .iter()
            .map(|c| cap_name(c))
            .collect(),
        deny,
        landlock: flag(&d, "landlock", "enabled")?,
        writable,
    })
}

/// What one sandbox gets: flags for its box, the floor of its commands, the report.
#[derive(Debug, Default)]
pub(crate) struct Applied {
    pub(crate) box_args: Vec<String>,
    /// `KERN_EXEC_FLOOR` for every command, `None` without a floor.
    pub(crate) floor: Option<String>,
    /// The `hardening` object of the capabilities answer.
    pub(crate) report: String,
}

fn layer(state: &str, message: &str) -> String {
    format!(
        "{{\"state\":\"{state}\",\"message\":{}}}",
        json_str(message)
    )
}

fn strs(v: &[String]) -> String {
    format!(
        "[{}]",
        v.iter().map(|s| json_str(s)).collect::<Vec<_>>().join(",")
    )
}

/// The host file behind `path` in the box: a bind whose destination is the file or a directory
/// above it. `binds` are `(host, box)` pairs.
fn host_file_of(path: &str, binds: &[(String, String)]) -> Option<String> {
    binds.iter().find_map(|(host, dst)| {
        let dst = dst.trim_end_matches('/');
        if path == dst {
            Some(host.clone())
        } else {
            path.strip_prefix(dst)
                .and_then(|rest| rest.strip_prefix('/'))
                .filter(|rest| !rest.split('/').any(|c| c == ".."))
                .map(|rest| format!("{}/{rest}", host.trim_end_matches('/')))
        }
    })
}

/// The `(host, box)` pairs of the server's `sandbox_binds` (`host:box[:ro|:rw]`).
pub(crate) fn split_bind(b: &str) -> Option<(String, String, bool)> {
    let mut parts = b.split(':');
    let host = parts.next()?.to_string();
    let dst = parts.next()?.to_string();
    let ro = match parts.next() {
        None | Some("rw") => false,
        Some("ro") => true,
        Some(_) => return None,
    };
    if parts.next().is_some() || !host.starts_with('/') || !dst.starts_with('/') {
        return None;
    }
    Some((host, dst, ro))
}

/// The floor for a sandbox with this environment and these binds, under this server's config.
pub(crate) fn plan(
    cfg: &Config,
    env: &[(String, String)],
    binds: &[(String, String)],
) -> Result<Applied, String> {
    let init = cfg.run_as_init;
    let mut out = Applied::default();
    let iso_path = env
        .iter()
        .find(|(k, _)| k == "EXECD_ISOLATION_CONFIG")
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty());
    let iso = match iso_path {
        None => None,
        Some(p) => {
            let host = host_file_of(p, binds).ok_or_else(|| {
                format!(
                    "EXECD_ISOLATION_CONFIG {p:?} is not under any bind of the sandbox (sandbox_binds \
                     or a host volume); kern reads the isolation file from the host before the \
                     sandbox starts"
                )
            })?;
            let text = read_capped(&host)
                .map_err(|e| format!("EXECD_ISOLATION_CONFIG {p:?} (host {host:?}): {e}"))?;
            Some(iso_of(&text).map_err(|e| format!("EXECD_ISOLATION_CONFIG {p:?}: {e}"))?)
        }
    };
    let off = |what: &str| {
        layer(
            "disabled",
            &format!("{what} not configured (no [hardening] in the isolation file); the box's own posture applies"),
        )
    };
    let Some(iso) = iso.filter(|i| i.hardening) else {
        out.report = format!(
            "{{\"init_mode\":\"{}\",\"signal_shield\":{init},\"cap_drop\":{},\"seccomp\":{},\"landlock\":{},\"ebpf\":{},\"cgroup_qos\":{}}}",
            if init { "pid1" } else { "none" },
            off("capability floor"),
            off("seccomp floor"),
            layer("disabled", "landlock not configured"),
            layer("disabled", "eBPF observation is not provided by kern"),
            layer("disabled", "QoS isolation not configured; the box's cgroup limits apply"),
        );
        return Ok(out);
    };
    // A kept capability the server's ceiling drops is not given back: left out, as execd's ambient
    // raise fails for it and the workload comes up fully reduced.
    let ceiling: Vec<String> = cfg.drop_capabilities.iter().map(|c| cap_name(c)).collect();
    let keep: Vec<String> = iso
        .keep
        .iter()
        .filter(|k| !ceiling.contains(k) && !ceiling.iter().any(|c| c == "ALL"))
        .cloned()
        .collect();
    let deny = iso.deny.clone().unwrap_or_default();
    let landlock_rw: Vec<String> = if iso.landlock {
        iso.writable.clone()
    } else {
        Vec::new()
    };
    let unset: Vec<String> = COMMAND_ENV_STRIPPED.iter().map(|s| s.to_string()).collect();
    out.floor = Some(format!(
        "{{\"keep\":{},\"nnp\":true,\"deny\":{},\"landlock_rw\":{},\"unset\":{}}}",
        strs(&keep),
        strs(&deny),
        strs(&landlock_rw),
        strs(&unset)
    ));
    if init {
        // The entrypoint too: the box itself starts under the floor.
        out.box_args.extend(["--cap-drop".into(), "ALL".into()]);
        for k in &keep {
            out.box_args.extend(["--cap-add".into(), k.clone()]);
        }
        out.box_args
            .extend(["--security-opt".into(), "no-new-privileges".into()]);
        if !deny.is_empty() {
            out.box_args.extend([
                "--security-opt".into(),
                format!("seccomp-deny-extra={}", deny.join(",")),
            ]);
        }
        for p in &landlock_rw {
            out.box_args.extend(["--landlock-rw".into(), p.clone()]);
        }
    }
    let (state, why) = if init {
        ("active", String::new())
    } else {
        (
            "degraded",
            "runtime.execd_run_as_init is off (EXECD_INIT unset): the entrypoint is not under the \
             floor, every command is"
                .to_string(),
        )
    };
    let msg = |active: &str| {
        if init {
            active.to_string()
        } else {
            why.clone()
        }
    };
    let kept = if keep.is_empty() {
        "every capability dropped, bounding set included".to_string()
    } else {
        format!("every capability dropped but {}", keep.join(", "))
    };
    out.report = format!(
        "{{\"init_mode\":\"{}\",\"signal_shield\":{init},\"cap_drop\":{},\"seccomp\":{},\"landlock\":{},\"ebpf\":{},\"cgroup_qos\":{}}}",
        if init { "pid1" } else { "none" },
        layer(state, &msg(&kept)),
        layer(
            state,
            &msg(&if deny.is_empty() {
                "the box's seccomp filter, no-new-privileges set".to_string()
            } else {
                format!(
                    "the box's seccomp filter, plus {} refused with EPERM; no-new-privileges set",
                    deny.join(", ")
                )
            })
        ),
        if iso.landlock {
            layer(
                state,
                &msg(&format!("writes confined to {}", landlock_rw.join(", "))),
            )
        } else {
            layer("disabled", "landlock not configured")
        },
        layer("disabled", "eBPF observation is not provided by kern"),
        layer("disabled", "QoS isolation not configured; the box's cgroup limits apply"),
    );
    Ok(out)
}

/// The floor of an isolated session: the sandbox's, or none, plus what bubblewrap gives every
/// session in execd (no-new-privileges, the execd config names stripped).
pub(crate) fn session_floor(sandbox_floor: Option<&str>) -> String {
    match sandbox_floor {
        Some(f) => f.to_string(),
        None => format!(
            "{{\"nnp\":true,\"unset\":{}}}",
            strs(
                &COMMAND_ENV_STRIPPED
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            )
        ),
    }
}

fn read_capped(path: &str) -> Result<String, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut s = String::new();
    f.take(MAX_FILE + 1)
        .read_to_string(&mut s)
        .map_err(|e| e.to_string())?;
    if s.len() as u64 > MAX_FILE {
        return Err("larger than 1 MiB".into());
    }
    Ok(s)
}

/// The server-side settings of an OpenSandbox server file (`~/.sandbox.toml`) that kern applies:
/// `[server] host/port/api_key`, `[runtime] execd_run_as_init`, `[docker] sandbox_env,
/// sandbox_binds, drop_capabilities, no_new_privileges`.
pub(crate) fn load_server_file(cfg: &mut Config, text: &str) -> Result<Vec<String>, String> {
    let d = conf::parse(text)?;
    let mut notes = Vec::new();
    if let Some(h) = d.get("server", "host").and_then(TVal::as_str) {
        cfg.host = h.to_string();
    }
    if let Some(p) = d.get("server", "port") {
        cfg.port = p
            .as_int()
            .and_then(|p| u16::try_from(p).ok())
            .ok_or("[server] port is not a port")?;
    }
    if let Some(k) = d.get("server", "api_key").and_then(TVal::as_str) {
        if k.is_empty() {
            notes.push("[server] api_key is empty: kern keeps its own key".to_string());
        } else {
            cfg.api_key = k.to_string();
        }
    }
    if let Some(v) = d.get("runtime", "execd_run_as_init") {
        cfg.run_as_init = v
            .as_bool()
            .ok_or("[runtime] execd_run_as_init must be true or false")?;
    }
    if let Some(v) = d.get("docker", "sandbox_env") {
        cfg.sandbox_env = v
            .string_pairs()
            .ok_or("[docker] sandbox_env must be a table of strings")?;
    }
    if let Some(v) = strings(&d, "docker", "sandbox_binds")? {
        for b in &v {
            if split_bind(b).is_none() {
                return Err(format!(
                    "[docker] sandbox_binds: {b:?} is not /host:/box[:ro|:rw]"
                ));
            }
        }
        cfg.sandbox_binds = v;
    }
    if let Some(v) = strings(&d, "docker", "drop_capabilities")? {
        cfg.drop_capabilities = v;
    }
    if let Some(v) = d.get("docker", "no_new_privileges") {
        cfg.no_new_privileges = v
            .as_bool()
            .ok_or("[docker] no_new_privileges must be true or false")?;
    }
    if let Some(p) = d.get("docker", "seccomp_profile").and_then(TVal::as_str) {
        notes.push(format!(
            "[docker] seccomp_profile {p:?} is not applied: every kern box runs kern's seccomp filter"
        ));
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            kern: "kern".into(),
            host: "127.0.0.1".into(),
            port: 8080,
            api_key: "k".into(),
            state_dir: "/nonexistent".into(),
            data_dir: "/nonexistent".into(),
            sandbox_env: Vec::new(),
            sandbox_binds: Vec::new(),
            drop_capabilities: Vec::new(),
            no_new_privileges: false,
            run_as_init: true,
            warm: Vec::new(),
        }
    }

    #[test]
    fn reads_the_hardened_and_custom_files() {
        let h = iso_of("[hardening]\nenabled = true\n[landlock]\nenabled = true\n").unwrap();
        assert!(h.hardening && h.landlock && h.deny.is_none());
        assert_eq!(
            h.writable,
            ["/tmp", "/run", "/workspace", "/mnt", "/media", "/data"]
        );
        let c = iso_of(
            "[hardening]\nenabled = true\nkeep_capabilities = [\"CAP_NET_RAW\"]\n[seccomp]\n\
             deny = [\"chmod\", \"fchmodat\", \"fchmodat2\"]\n",
        )
        .unwrap();
        assert_eq!(c.keep, ["NET_RAW"]);
        assert_eq!(
            c.deny.as_deref(),
            Some(&["chmod".to_string(), "fchmodat".into(), "fchmodat2".into()][..])
        );
        assert!(!c.landlock);
        assert!(iso_of("[seccomp]\ndeny = [\"execve\"]\n").is_err());
    }

    #[test]
    fn finds_the_file_through_a_bind() {
        let binds = vec![
            ("/h/ws".to_string(), "/workspace".to_string()),
            (
                "/h/iso.toml".to_string(),
                "/etc/opensandbox/isolation.toml".to_string(),
            ),
        ];
        assert_eq!(
            host_file_of("/etc/opensandbox/isolation.toml", &binds).as_deref(),
            Some("/h/iso.toml")
        );
        assert_eq!(
            host_file_of("/workspace/a/iso.toml", &binds).as_deref(),
            Some("/h/ws/a/iso.toml")
        );
        assert_eq!(host_file_of("/workspace/../etc/x", &binds), None);
        assert_eq!(host_file_of("/etc/other.toml", &binds), None);
    }

    #[test]
    fn a_kept_cap_the_ceiling_drops_is_left_out() {
        let dir = std::env::temp_dir().join(format!("kern-osb-h-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("iso.toml");
        std::fs::write(
            &f,
            "[hardening]\nenabled = true\nkeep_capabilities = [\"CAP_NET_RAW\"]\n",
        )
        .unwrap();
        let env = vec![(
            "EXECD_ISOLATION_CONFIG".to_string(),
            "/etc/iso.toml".to_string(),
        )];
        let binds = vec![(
            f.to_string_lossy().into_owned(),
            "/etc/iso.toml".to_string(),
        )];
        let mut c = cfg();
        let a = plan(&c, &env, &binds).unwrap();
        assert!(a
            .box_args
            .windows(2)
            .any(|w| w[0] == "--cap-add" && w[1] == "NET_RAW"));
        c.drop_capabilities = vec!["NET_RAW".into()];
        let a = plan(&c, &env, &binds).unwrap();
        assert!(!a.box_args.iter().any(|x| x == "--cap-add"));
        assert!(a.floor.as_deref().unwrap_or("").contains("\"keep\":[]"));
        c.run_as_init = false;
        let a = plan(&c, &env, &binds).unwrap();
        assert!(a.box_args.is_empty());
        assert!(a.report.contains("\"init_mode\":\"none\""));
        assert!(a.report.contains("degraded") && a.report.contains("EXECD_INIT"));
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn no_file_no_floor() {
        let a = plan(&cfg(), &[], &[]).unwrap();
        assert!(a.floor.is_none() && a.box_args.is_empty());
        assert!(a.report.contains("\"init_mode\":\"pid1\""));
        let bad = vec![(
            "EXECD_ISOLATION_CONFIG".to_string(),
            "/etc/x.toml".to_string(),
        )];
        assert!(plan(&cfg(), &bad, &[]).is_err());
    }
}
