//! `KERN_EXEC_ISOLATE` (set by `kern compat opensandbox`, read by `kern exec`): the nested isolation
//! of an isolated session, as JSON, turned into the prepared system calls of
//! `kern_isolation::nested::Plan`.
//!
//! `{"workspace":{"path":"/w","mode":"rw|ro|overlay"},"binds":[{"source":..,"dest":..,"readonly":..}],
//!   "share_net":false,"tmp":"private|shared","upper":"/dev/shm/.osb-iso"}`
//!
//! Every path is a path of the BOX (the exec has joined its mount namespace before the plan runs).
//! A plan can only add confinement to the exec: a new mount and pid namespace, a private `/tmp`, a
//! read-only or copy-on-write workspace, binds of the box's own directories.

use kern_common::json::{self, Value};
use kern_isolation::nested::{Plan, Step};
use std::ffi::CString;

fn c(s: &str) -> Result<CString, String> {
    CString::new(s).map_err(|_| format!("a path with a NUL byte: {s:?}"))
}

fn abs_clean(p: &str) -> Result<String, String> {
    if !p.starts_with('/') {
        return Err(format!("{p:?} is not an absolute path"));
    }
    if p.split('/').any(|x| x == "..") {
        return Err(format!("{p:?} has a '..'"));
    }
    if p.contains([',', ':', '\\']) {
        return Err(format!(
            "{p:?} has a character an overlay option cannot carry"
        ));
    }
    let parts: Vec<&str> = p
        .split('/')
        .filter(|x| !x.is_empty() && *x != ".")
        .collect();
    Ok(format!("/{}", parts.join("/")))
}

/// The `KERN_EXEC_ISOLATE` value of `kern exec --isolate`: a private /tmp, the box's network only
/// with `share_net`, and `workspace` as `PATH[:rw|:ro|:overlay]` (read-write by default).
pub fn isolate_json(
    workspace: Option<&str>,
    share_net: bool,
) -> Result<String, crate::error::Error> {
    let mut o = format!("{{\"share_net\":{share_net},\"tmp\":\"private\"");
    if let Some(w) = workspace {
        let (path, mode) = match w.rsplit_once(':') {
            Some((p, m @ ("rw" | "ro" | "overlay"))) => (p, m),
            // A suffix without a `/` is a mode, misspelled: said as one, not as a path with a
            // character in it (MEASURED: `/area:bad` answered "has a character an overlay option
            // cannot carry").
            Some((_, m)) if !m.contains('/') => {
                return Err(crate::error::Error::Cli(format!(
                    "exec --isolate-workspace {w:?}: unknown mode {m:?}; the modes are rw (the \
                     default), ro and overlay"
                )))
            }
            _ => (w, "rw"),
        };
        let path = abs_clean(path)
            .map_err(|e| crate::error::Error::Cli(format!("exec --isolate-workspace: {e}")))?;
        o.push_str(&format!(
            ",\"workspace\":{{\"path\":{},\"mode\":\"{mode}\"}}",
            kern_common::json_str(&path)
        ));
    }
    o.push('}');
    // Checked here, so a bad request is a usage error before anything starts.
    plan_of(&o).map_err(|e| crate::error::Error::Cli(format!("exec --isolate: {e}")))?;
    Ok(o)
}

/// The plan for one `KERN_EXEC_ISOLATE` value.
pub fn plan_of(text: &str) -> Result<Plan, String> {
    let v = json::parse(text).map_err(|e| format!("KERN_EXEC_ISOLATE is not JSON: {e}"))?;
    let mut steps = Vec::new();
    let ws = v.get("workspace");
    let ws_path = match ws.and_then(|w| w.get("path")).and_then(Value::as_str) {
        Some(p) => Some(abs_clean(p)?),
        None => None,
    };
    let ws_mode = ws
        .and_then(|w| w.get("mode"))
        .and_then(Value::as_str)
        .unwrap_or("rw")
        .to_string();
    let upper_root = abs_clean(
        v.get("upper")
            .and_then(Value::as_str)
            .unwrap_or("/dev/shm/.osb-iso"),
    )?;
    // A private /tmp unless the workspace IS /tmp (then it is what the mode makes it).
    let tmp_shared = v.get("tmp").and_then(Value::as_str) == Some("shared");
    if !tmp_shared && ws_path.as_deref() != Some("/tmp") {
        steps.push(Step::Mkdir(c("/tmp")?, 0o1777));
        steps.push(Step::Mount {
            source: Some(c("tmpfs")?),
            target: c("/tmp")?,
            fstype: Some(c("tmpfs")?),
            flags: libc::MS_NOSUID | libc::MS_NODEV,
            data: Some(c("mode=1777")?),
        });
    }
    if let Some(p) = &ws_path {
        // A read-write workspace is the box's own directory, made when missing (the session writes
        // into the box anyway). A read-only or copy-on-write one must already be there: making it
        // would leave a directory in the box that the session promised not to touch (MEASURED:
        // `--isolate-workspace /new:ro` created `/new` in the box).
        if ws_mode == "rw" {
            steps.push(Step::Mkdir(c(p)?, 0o755));
        } else {
            steps.push(Step::RequireDir(c(p)?));
        }
        match ws_mode.as_str() {
            "rw" => {}
            "ro" => steps.push(Step::ReadOnly(c(p)?)),
            "overlay" => {
                // The upper layer lives on a tmpfs of the session's own, over `/dev/shm`: private to
                // the session, gone with it, read by `diff` and `commit` from the host.
                steps.push(Step::Mkdir(c("/dev/shm")?, 0o1777));
                steps.push(Step::Mount {
                    source: Some(c("tmpfs")?),
                    target: c("/dev/shm")?,
                    fstype: Some(c("tmpfs")?),
                    flags: libc::MS_NOSUID | libc::MS_NODEV,
                    data: Some(c("mode=1777")?),
                });
                steps.push(Step::Mkdir(c(&upper_root)?, 0o700));
                steps.push(Step::Mkdir(c(&format!("{upper_root}/upper"))?, 0o755));
                steps.push(Step::Mkdir(c(&format!("{upper_root}/work"))?, 0o700));
                steps.push(Step::Mount {
                    source: Some(c("overlay")?),
                    target: c(p)?,
                    fstype: Some(c("overlay")?),
                    flags: 0,
                    data: Some(c(&format!(
                        "lowerdir={p},upperdir={upper_root}/upper,workdir={upper_root}/work"
                    ))?),
                });
            }
            other => return Err(format!("workspace mode {other:?} is not rw, ro or overlay")),
        }
    }
    for b in v.get("binds").and_then(Value::as_array).unwrap_or_default() {
        let src = abs_clean(b.get("source").and_then(Value::as_str).unwrap_or(""))?;
        let dest = abs_clean(b.get("dest").and_then(Value::as_str).unwrap_or(&src))?;
        if dest == "/" {
            return Err("a bind onto / would shadow the namespace root".into());
        }
        steps.push(Step::Mkdir(c(&dest)?, 0o755));
        steps.push(Step::Mount {
            source: Some(c(&src)?),
            target: c(&dest)?,
            fstype: None,
            flags: libc::MS_BIND | libc::MS_REC,
            data: None,
        });
        if b.get("readonly").and_then(Value::as_bool).unwrap_or(false) {
            steps.push(Step::ReadOnly(c(&dest)?));
        }
    }
    Ok(Plan {
        steps,
        new_net: !v.get("share_net").and_then(Value::as_bool).unwrap_or(false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_overlay_workspace_gets_a_private_upper_and_tmp() {
        let p = plan_of(r#"{"workspace":{"path":"/workspace","mode":"overlay"}}"#);
        let p = match p {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        assert!(p.new_net, "no network unless asked");
        let mounts = p
            .steps
            .iter()
            .filter(|s| matches!(s, Step::Mount { .. }))
            .count();
        assert_eq!(mounts, 3, "tmp, the upper's tmpfs, the overlay");
    }

    #[test]
    fn paths_that_climb_or_break_an_option_are_refused() {
        assert!(plan_of(r#"{"workspace":{"path":"/a/../etc","mode":"rw"}}"#).is_err());
        assert!(plan_of(r#"{"workspace":{"path":"/a,b","mode":"overlay"}}"#).is_err());
        assert!(plan_of(r#"{"binds":[{"source":"/data/x","dest":"/"}]}"#).is_err());
        assert!(plan_of(r#"{"workspace":{"path":"/w","mode":"wild"}}"#).is_err());
    }
}

/// `KERN_EXEC_FLOOR` (set by `kern compat opensandbox` for a sandbox whose isolation config asks
/// for the hardening floor, read by `kern exec`): what one exec runs under ON TOP of the box's own
/// posture. Every field can only take away:
///
/// `{"keep":["NET_RAW"],"nnp":true,"landlock_rw":["/tmp"],"unset":["NAME"]}`
///
/// - `keep` present: every capability is dropped but these, and of these only the ones the box
///   itself keeps (a kept cap the box dropped is not given back: it is left out, not an error);
/// - `nnp`: no-new-privileges for the exec, whatever the box's;
/// - `landlock_rw`: writes confined to these paths when the box has no Landlock set of its own;
/// - `unset`: names removed from the exec's environment;
/// - `deny`: syscalls refused with EPERM on top of the box's filter (and of its own extra denials).
#[derive(Debug, Default, PartialEq)]
pub struct Floor {
    pub keep: Option<Vec<u32>>,
    pub nnp: bool,
    pub landlock_rw: Vec<String>,
    pub unset: Vec<String>,
    pub deny: Vec<String>,
}

fn str_list(v: Option<&Value>, what: &str) -> Result<Vec<String>, String> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Arr(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("KERN_EXEC_FLOOR: {what} holds a non-string"))
            })
            .collect(),
        Some(_) => Err(format!("KERN_EXEC_FLOOR: {what} is not a list")),
    }
}

/// The floor for one `KERN_EXEC_FLOOR` value.
pub fn floor_of(text: &str) -> Result<Floor, String> {
    let v = json::parse(text).map_err(|e| format!("KERN_EXEC_FLOOR is not JSON: {e}"))?;
    let keep = match v.get("keep") {
        None | Some(Value::Null) => None,
        k => {
            let mut nrs = Vec::new();
            for n in str_list(k, "keep")? {
                let nr = crate::caps::cap_num(&n)
                    .ok_or_else(|| format!("KERN_EXEC_FLOOR: unknown capability {n:?}"))?;
                if !nrs.contains(&nr) {
                    nrs.push(nr);
                }
            }
            Some(nrs)
        }
    };
    let nnp = match v.get("nnp") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("KERN_EXEC_FLOOR: nnp is not a boolean".into()),
    };
    let landlock_rw = str_list(v.get("landlock_rw"), "landlock_rw")?
        .iter()
        .map(|p| abs_clean(p))
        .collect::<Result<Vec<_>, _>>()?;
    let unset = str_list(v.get("unset"), "unset")?;
    let deny = str_list(v.get("deny"), "deny")?;
    if let Some(n) = deny
        .iter()
        .find(|n| kern_isolation::syscall_number(n).is_none())
    {
        return Err(format!(
            "KERN_EXEC_FLOOR: {n:?} is not a syscall kern can deny by name"
        ));
    }
    Ok(Floor {
        keep,
        nnp,
        landlock_rw,
        unset,
        deny,
    })
}

impl Floor {
    /// The box's posture narrowed by this floor: never a cap, a privilege or a writable path more.
    pub fn narrow(
        &self,
        caps: kern_isolation::CapSpec,
        nnp: bool,
        landlock: Vec<String>,
    ) -> (kern_isolation::CapSpec, bool, Vec<String>) {
        let caps = match &self.keep {
            None => caps,
            Some(keep) => {
                let allowed = kern_isolation::cap_kept_mask(&caps);
                kern_isolation::CapSpec {
                    drop_all: true,
                    drops: Vec::new(),
                    adds: keep
                        .iter()
                        .copied()
                        .filter(|n| *n < 64 && allowed & (1u64 << n) != 0)
                        .collect(),
                }
            }
        };
        let landlock = if landlock.is_empty() {
            self.landlock_rw.clone()
        } else {
            landlock
        };
        (caps, nnp || self.nnp, landlock)
    }
}

#[cfg(test)]
mod floor_tests {
    use super::*;

    #[test]
    fn a_kept_cap_the_box_dropped_is_not_given_back() {
        let f = floor_of(r#"{"keep":["CAP_NET_RAW","SYS_ADMIN"],"nnp":true}"#).unwrap();
        let boxed = kern_isolation::CapSpec {
            drop_all: false,
            drops: vec![13], // NET_RAW dropped by the box
            adds: Vec::new(),
        };
        let (caps, nnp, _) = f.narrow(boxed, false, Vec::new());
        assert!(caps.drop_all);
        assert!(nnp);
        // NET_RAW (13) dropped by the box, SYS_ADMIN (21) in kern's default drop set: neither kept.
        assert!(caps.adds.is_empty(), "{:?}", caps.adds);
    }

    #[test]
    fn a_kept_cap_the_box_has_survives() {
        let f = floor_of(r#"{"keep":["NET_RAW"]}"#).unwrap();
        let (caps, nnp, _) = f.narrow(kern_isolation::CapSpec::default(), false, Vec::new());
        assert_eq!(caps.adds, vec![13]);
        assert!(caps.drop_all);
        assert!(!nnp);
    }

    #[test]
    fn the_box_landlock_set_is_never_widened() {
        let f = floor_of(r#"{"landlock_rw":["/tmp","/workspace"]}"#).unwrap();
        let (_, _, ll) = f.narrow(
            kern_isolation::CapSpec::default(),
            true,
            vec!["/data".to_string()],
        );
        assert_eq!(ll, vec!["/data".to_string()]);
        let (_, nnp, ll) = f.narrow(kern_isolation::CapSpec::default(), true, Vec::new());
        assert!(nnp);
        assert_eq!(ll, vec!["/tmp".to_string(), "/workspace".to_string()]);
    }

    #[test]
    fn a_malformed_floor_is_refused() {
        assert!(floor_of(r#"{"keep":["NOT_A_CAP"]}"#).is_err());
        assert!(floor_of(r#"{"nnp":"yes"}"#).is_err());
        assert!(floor_of(r#"{"landlock_rw":["relative"]}"#).is_err());
        assert!(floor_of(r#"{"deny":["no_such_syscall"]}"#).is_err());
        assert_eq!(
            floor_of(r#"{"deny":["fchmodat"]}"#).unwrap().deny,
            vec!["fchmodat".to_string()]
        );
        assert!(floor_of("not json").is_err());
        assert_eq!(floor_of("{}").unwrap(), Floor::default());
    }
}
