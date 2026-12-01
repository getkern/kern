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
        steps.push(Step::Mkdir(c(p)?, 0o755));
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
