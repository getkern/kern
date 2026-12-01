//! The server's records: one file per sandbox under the state directory (lost at reboot, as the
//! boxes are), one per snapshot and per template under the data directory (kept).
//!
//! A record holds what the protocol returns and kern does not keep itself: the sandbox id, its
//! metadata, the entrypoint as asked, the expiry, the execution token, the network policy and the
//! credential vault. Whether the sandbox is running is never stored: it is read from kern
//! (`kern ps --json`, 1 ms measured) every time it is asked, so the record cannot disagree with the
//! box.

use kern_common::json::{self, Value};
use kern_common::json_str;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// One sandbox.
#[derive(Clone, Debug, Default)]
pub(crate) struct Sbx {
    pub(crate) id: String,
    /// The kern box that is this sandbox.
    pub(crate) boxname: String,
    pub(crate) image: Option<String>,
    pub(crate) snapshot_id: Option<String>,
    pub(crate) template_id: Option<String>,
    pub(crate) entrypoint: Vec<String>,
    pub(crate) env: Vec<(String, String)>,
    pub(crate) metadata: Vec<(String, String)>,
    pub(crate) extensions: Vec<(String, String)>,
    /// The `platform` object as sent, re-emitted as it came.
    pub(crate) platform: Option<String>,
    pub(crate) created_ms: u64,
    /// `None`: no expiry (`timeout: null`).
    pub(crate) expires_ms: Option<u64>,
    /// The execution plane's token, sent back in the endpoint's `headers`.
    pub(crate) token: String,
    /// When the state last changed as far as this server did it (create, pause, resume).
    pub(crate) transition_ms: u64,
    pub(crate) limits: Vec<(String, String)>,
    /// The network policy as last set (a `NetworkPolicy` object), `None` when the sandbox has none.
    pub(crate) policy: Option<String>,
    /// The credential vault state (a `CredentialVaultState`-shaped object with the secret values,
    /// which never leave this file), `None` when there is none.
    pub(crate) vault: Option<String>,
    /// The shell commands run under (`/bin/bash` when the image has it, else `sh`), found once.
    pub(crate) shell: Option<String>,
    /// A delete was accepted: the sandbox answers as gone while the box is removed.
    pub(crate) deleting: bool,
    /// `lifecycle.renewalPolicy.extendSeconds`: traffic through this server moves the expiry to at
    /// least now plus this many seconds (OpenSandbox's renew-on-access).
    pub(crate) renew_extend_s: Option<u64>,
    /// `lifecycle.idlePolicy.idleTimeoutSeconds`: no traffic for this long pauses the sandbox.
    pub(crate) idle_timeout_s: Option<u64>,
    /// `lifecycle.idlePolicy.wakeOnAccess`: a request to a sandbox paused for idleness resumes it.
    pub(crate) wake_on_access: bool,
    /// The last request that reached the sandbox through this server, and the last renewal it made.
    pub(crate) last_access_ms: u64,
    pub(crate) last_renew_ms: u64,
    /// Paused by the idle policy (and so resumed by an access), not by a client.
    pub(crate) idle_paused: bool,
    /// The `lifecycle` object as sent (hooks and policies), re-read where it is used.
    pub(crate) lifecycle: Option<String>,
    /// Paused (by a client or by the idle policy): the execution plane answers 503 until resumed,
    /// as OpenSandbox's frozen execd does not answer.
    pub(crate) paused: bool,
    /// `KERN_EXEC_FLOOR` of every command (the isolation file's hardening floor), `None` for none.
    pub(crate) floor: Option<String>,
    /// The `hardening` object the capabilities endpoint answers, `None` for a record written before
    /// it was recorded.
    pub(crate) hardening: Option<String>,
}

fn pairs_json(p: &[(String, String)]) -> String {
    let mut s = String::from("{");
    for (i, (k, v)) in p.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&json_str(k));
        s.push(':');
        s.push_str(&json_str(v));
    }
    s.push('}');
    s
}

pub(crate) fn strs_json(v: &[String]) -> String {
    let inner: Vec<String> = v.iter().map(|x| json_str(x)).collect();
    format!("[{}]", inner.join(","))
}

pub(crate) fn pairs_of(v: Option<&Value>) -> Vec<(String, String)> {
    v.and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn strings_of(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// A JSON value written back as JSON.
pub(crate) fn to_json(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Num(n) => n.clone(),
        Value::Str(s) => json_str(s),
        Value::Arr(a) => {
            let inner: Vec<String> = a.iter().map(to_json).collect();
            format!("[{}]", inner.join(","))
        }
        Value::Obj(m) => {
            let inner: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("{}:{}", json_str(k), to_json(v)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    }
}

fn opt_str(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn opt_u64(v: &Value, k: &str) -> Option<u64> {
    v.get(k)
        .and_then(Value::as_i64)
        .and_then(|x| u64::try_from(x).ok())
}

fn opt_raw(v: &Value, k: &str) -> Option<String> {
    v.get(k).filter(|x| !x.is_null()).map(to_json)
}

impl Sbx {
    fn to_record(&self) -> String {
        let o = |v: &Option<String>| v.as_deref().map_or("null".to_string(), json_str);
        let raw = |v: &Option<String>| v.clone().unwrap_or_else(|| "null".into());
        format!(
            "{{\"id\":{},\"box\":{},\"image\":{},\"snapshotId\":{},\"templateId\":{},\"entrypoint\":{},\"env\":{},\"metadata\":{},\"extensions\":{},\"platform\":{},\"createdMs\":{},\"expiresMs\":{},\"token\":{},\"transitionMs\":{},\"limits\":{},\"policy\":{},\"vault\":{},\"shell\":{},\"deleting\":{},\"renewExtendS\":{},\"idleTimeoutS\":{},\"wakeOnAccess\":{},\"lastAccessMs\":{},\"lastRenewMs\":{},\"idlePaused\":{},\"lifecycle\":{},\"paused\":{},\"floor\":{},\"hardening\":{}}}\n",
            json_str(&self.id),
            json_str(&self.boxname),
            o(&self.image),
            o(&self.snapshot_id),
            o(&self.template_id),
            strs_json(&self.entrypoint),
            pairs_json(&self.env),
            pairs_json(&self.metadata),
            pairs_json(&self.extensions),
            raw(&self.platform),
            self.created_ms,
            self.expires_ms.map_or("null".into(), |x| x.to_string()),
            json_str(&self.token),
            self.transition_ms,
            pairs_json(&self.limits),
            raw(&self.policy),
            raw(&self.vault),
            o(&self.shell),
            self.deleting,
            self.renew_extend_s.map_or("null".into(), |x| x.to_string()),
            self.idle_timeout_s.map_or("null".into(), |x| x.to_string()),
            self.wake_on_access,
            self.last_access_ms,
            self.last_renew_ms,
            self.idle_paused,
            raw(&self.lifecycle),
            self.paused,
            o(&self.floor),
            raw(&self.hardening)
        )
    }

    fn from_record(v: &Value) -> Option<Sbx> {
        Some(Sbx {
            id: opt_str(v, "id")?,
            boxname: opt_str(v, "box")?,
            image: opt_str(v, "image"),
            snapshot_id: opt_str(v, "snapshotId"),
            template_id: opt_str(v, "templateId"),
            entrypoint: strings_of(v.get("entrypoint")),
            env: pairs_of(v.get("env")),
            metadata: pairs_of(v.get("metadata")),
            extensions: pairs_of(v.get("extensions")),
            platform: opt_raw(v, "platform"),
            created_ms: opt_u64(v, "createdMs").unwrap_or(0),
            expires_ms: opt_u64(v, "expiresMs"),
            token: opt_str(v, "token")?,
            transition_ms: opt_u64(v, "transitionMs").unwrap_or(0),
            limits: pairs_of(v.get("limits")),
            policy: opt_raw(v, "policy"),
            vault: opt_raw(v, "vault"),
            shell: opt_str(v, "shell"),
            deleting: v.get("deleting").and_then(Value::as_bool).unwrap_or(false),
            renew_extend_s: opt_u64(v, "renewExtendS"),
            idle_timeout_s: opt_u64(v, "idleTimeoutS"),
            wake_on_access: v
                .get("wakeOnAccess")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            last_access_ms: opt_u64(v, "lastAccessMs").unwrap_or(0),
            last_renew_ms: opt_u64(v, "lastRenewMs").unwrap_or(0),
            idle_paused: v
                .get("idlePaused")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            lifecycle: opt_raw(v, "lifecycle"),
            paused: v.get("paused").and_then(Value::as_bool).unwrap_or(false),
            floor: opt_str(v, "floor"),
            hardening: opt_raw(v, "hardening"),
        })
    }
}

/// One snapshot: a kern image committed from a sandbox.
#[derive(Clone, Debug, Default)]
pub(crate) struct Snap {
    pub(crate) id: String,
    pub(crate) sandbox_id: String,
    pub(crate) name: Option<String>,
    pub(crate) mode: String,
    /// `Creating`, `Ready`, `Failed`, `Deleting`.
    pub(crate) state: String,
    pub(crate) reason: Option<String>,
    pub(crate) message: Option<String>,
    pub(crate) created_ms: u64,
    pub(crate) transition_ms: u64,
    /// The kern image the snapshot is.
    pub(crate) image: String,
    /// What a sandbox restored from it starts with, when the source said.
    pub(crate) entrypoint: Vec<String>,
    pub(crate) env: Vec<(String, String)>,
}

impl Snap {
    fn to_record(&self) -> String {
        let o = |v: &Option<String>| v.as_deref().map_or("null".to_string(), json_str);
        format!(
            "{{\"id\":{},\"sandboxId\":{},\"name\":{},\"mode\":{},\"state\":{},\"reason\":{},\"message\":{},\"createdMs\":{},\"transitionMs\":{},\"image\":{},\"entrypoint\":{},\"env\":{}}}\n",
            json_str(&self.id),
            json_str(&self.sandbox_id),
            o(&self.name),
            json_str(&self.mode),
            json_str(&self.state),
            o(&self.reason),
            o(&self.message),
            self.created_ms,
            self.transition_ms,
            json_str(&self.image),
            strs_json(&self.entrypoint),
            pairs_json(&self.env)
        )
    }

    fn from_record(v: &Value) -> Option<Snap> {
        Some(Snap {
            id: opt_str(v, "id")?,
            sandbox_id: opt_str(v, "sandboxId").unwrap_or_default(),
            name: opt_str(v, "name"),
            mode: opt_str(v, "mode").unwrap_or_else(|| "full".into()),
            state: opt_str(v, "state").unwrap_or_else(|| "Ready".into()),
            reason: opt_str(v, "reason"),
            message: opt_str(v, "message"),
            created_ms: opt_u64(v, "createdMs").unwrap_or(0),
            transition_ms: opt_u64(v, "transitionMs").unwrap_or(0),
            image: opt_str(v, "image")?,
            entrypoint: strings_of(v.get("entrypoint")),
            env: pairs_of(v.get("env")),
        })
    }

    /// The protocol's `Snapshot` object.
    pub(crate) fn to_api(&self) -> String {
        let mut status = format!("{{\"state\":{}", json_str(&self.state));
        if let Some(r) = &self.reason {
            status.push_str(&format!(",\"reason\":{}", json_str(r)));
        }
        if let Some(m) = &self.message {
            status.push_str(&format!(",\"message\":{}", json_str(m)));
        }
        status.push_str(&format!(
            ",\"lastTransitionAt\":{}}}",
            json_str(&super::rfc3339_ms(self.transition_ms))
        ));
        let name = self
            .name
            .as_deref()
            .map_or(String::new(), |n| format!(",\"name\":{}", json_str(n)));
        format!(
            "{{\"id\":{},\"sandboxId\":{}{},\"mode\":{},\"status\":{},\"createdAt\":{}}}",
            json_str(&self.id),
            json_str(&self.sandbox_id),
            name,
            json_str(&self.mode),
            status,
            json_str(&super::rfc3339_ms(self.created_ms))
        )
    }
}

/// One template: an image prepared for sandboxes to start from.
#[derive(Clone, Debug, Default)]
pub(crate) struct Tmpl {
    pub(crate) id: String,
    /// The whole `FsbTemplate` object but `status`/`updatedAt`, as sent at create.
    pub(crate) spec: String,
    pub(crate) image: String,
    pub(crate) entrypoint: Vec<String>,
    pub(crate) env: Vec<(String, String)>,
    pub(crate) limits: Vec<(String, String)>,
    pub(crate) metadata: Vec<(String, String)>,
    /// `Pending`, `Building`, `Succeeded`, `Failed`.
    pub(crate) phase: String,
    pub(crate) manifest_ref: Option<String>,
    pub(crate) message: Option<String>,
    pub(crate) created_ms: u64,
    pub(crate) updated_ms: u64,
}

impl Tmpl {
    fn to_record(&self) -> String {
        let o = |v: &Option<String>| v.as_deref().map_or("null".to_string(), json_str);
        format!(
            "{{\"id\":{},\"spec\":{},\"image\":{},\"entrypoint\":{},\"env\":{},\"limits\":{},\"metadata\":{},\"phase\":{},\"manifestRef\":{},\"message\":{},\"createdMs\":{},\"updatedMs\":{}}}\n",
            json_str(&self.id),
            self.spec,
            json_str(&self.image),
            strs_json(&self.entrypoint),
            pairs_json(&self.env),
            pairs_json(&self.limits),
            pairs_json(&self.metadata),
            json_str(&self.phase),
            o(&self.manifest_ref),
            o(&self.message),
            self.created_ms,
            self.updated_ms
        )
    }

    fn from_record(v: &Value) -> Option<Tmpl> {
        Some(Tmpl {
            id: opt_str(v, "id")?,
            spec: opt_raw(v, "spec").unwrap_or_else(|| "{}".into()),
            image: opt_str(v, "image")?,
            entrypoint: strings_of(v.get("entrypoint")),
            env: pairs_of(v.get("env")),
            limits: pairs_of(v.get("limits")),
            metadata: pairs_of(v.get("metadata")),
            phase: opt_str(v, "phase").unwrap_or_else(|| "Succeeded".into()),
            manifest_ref: opt_str(v, "manifestRef"),
            message: opt_str(v, "message"),
            created_ms: opt_u64(v, "createdMs").unwrap_or(0),
            updated_ms: opt_u64(v, "updatedMs").unwrap_or(0),
        })
    }

    /// The protocol's `FsbTemplate` object: the spec as sent, its id, status and times.
    pub(crate) fn to_api(&self) -> String {
        let mut members: Vec<(String, String)> = match json::parse(&self.spec) {
            Ok(Value::Obj(m)) => m.iter().map(|(k, v)| (k.clone(), to_json(v))).collect(),
            _ => Vec::new(),
        };
        members.retain(|(k, _)| {
            !matches!(
                k.as_str(),
                "templateId" | "status" | "createdAt" | "updatedAt" | "format"
            )
        });
        let mut status = format!("{{\"phase\":{}", json_str(&self.phase));
        if let Some(m) = &self.manifest_ref {
            status.push_str(&format!(",\"manifestRef\":{}", json_str(m)));
        }
        if let Some(m) = &self.message {
            status.push_str(&format!(",\"message\":{}", json_str(m)));
        }
        status.push('}');
        let format = json::parse(&self.spec)
            .ok()
            .and_then(|v| v.get("format").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| "overlaybd".into());
        let mut out = format!("{{\"templateId\":{}", json_str(&self.id));
        for (k, v) in members {
            out.push_str(&format!(",{}:{}", json_str(&k), v));
        }
        out.push_str(&format!(
            ",\"format\":{},\"status\":{},\"createdAt\":{},\"updatedAt\":{}}}",
            json_str(&format),
            status,
            json_str(&super::rfc3339_ms(self.created_ms)),
            json_str(&super::rfc3339_ms(self.updated_ms))
        ));
        out
    }
}

/// All records, in memory and on disk.
pub(crate) struct Store {
    state_dir: PathBuf,
    data_dir: PathBuf,
    sbx: Mutex<HashMap<String, Sbx>>,
    snaps: Mutex<HashMap<String, Snap>>,
    tmpls: Mutex<HashMap<String, Tmpl>>,
}

/// A lock that a panicked holder did not poison for the others: the data is records, each written
/// whole, so the state after a panic is still a valid one.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Write `text` to `dir/name` by a rename, so a reader never sees half a record.
fn write_atomic(dir: &Path, name: &str, text: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = dir.join(format!(".{name}.{}", super::random_hex(6)));
    let ok = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()));
    if ok.is_ok() {
        if std::fs::rename(&tmp, dir.join(name)).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// A record name kern made: a UUID-ish id, nothing that could leave the directory.
fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn load_dir<T>(dir: &Path, prefix: &str, parse: fn(&Value) -> Option<T>) -> Vec<T> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(prefix) || !name.ends_with(".json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(e.path()) else {
            continue;
        };
        if let Some(t) = json::parse(text.trim()).ok().as_ref().and_then(parse) {
            out.push(t);
        }
    }
    out
}

impl Store {
    pub(crate) fn load(state_dir: &Path, data_dir: &Path) -> Store {
        let sbx = load_dir(state_dir, "sbx-", Sbx::from_record)
            .into_iter()
            .map(|s| (s.id.clone(), s))
            .collect();
        let snaps = load_dir(data_dir, "snap-", Snap::from_record)
            .into_iter()
            .map(|s| (s.id.clone(), s))
            .collect();
        let tmpls = load_dir(data_dir, "tmpl-", Tmpl::from_record)
            .into_iter()
            .map(|s| (s.id.clone(), s))
            .collect();
        Store {
            state_dir: state_dir.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
            sbx: Mutex::new(sbx),
            snaps: Mutex::new(snaps),
            tmpls: Mutex::new(tmpls),
        }
    }

    pub(crate) fn get(&self, id: &str) -> Option<Sbx> {
        lock(&self.sbx).get(id).filter(|s| !s.deleting).cloned()
    }

    pub(crate) fn all(&self) -> Vec<Sbx> {
        let mut v: Vec<Sbx> = lock(&self.sbx)
            .values()
            .filter(|s| !s.deleting)
            .cloned()
            .collect();
        v.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then(a.id.cmp(&b.id)));
        v
    }

    /// Every record, a deleting one included (for the reaper).
    pub(crate) fn every(&self) -> Vec<Sbx> {
        lock(&self.sbx).values().cloned().collect()
    }

    pub(crate) fn put(&self, s: Sbx) {
        if !safe_id(&s.id) {
            return;
        }
        write_atomic(
            &self.state_dir,
            &format!("sbx-{}.json", s.id),
            &s.to_record(),
        );
        lock(&self.sbx).insert(s.id.clone(), s);
    }

    /// Change one record under the lock and write it; `None` when there is no such sandbox.
    pub(crate) fn update<T>(&self, id: &str, f: impl FnOnce(&mut Sbx) -> T) -> Option<T> {
        let mut g = lock(&self.sbx);
        let s = g.get_mut(id).filter(|s| !s.deleting)?;
        let out = f(s);
        let text = s.to_record();
        drop(g);
        if safe_id(id) {
            write_atomic(&self.state_dir, &format!("sbx-{id}.json"), &text);
        }
        Some(out)
    }

    pub(crate) fn remove(&self, id: &str) {
        lock(&self.sbx).remove(id);
        if safe_id(id) {
            let _ = std::fs::remove_file(self.state_dir.join(format!("sbx-{id}.json")));
        }
    }

    pub(crate) fn snap(&self, id: &str) -> Option<Snap> {
        lock(&self.snaps).get(id).cloned()
    }

    pub(crate) fn snaps(&self) -> Vec<Snap> {
        let mut v: Vec<Snap> = lock(&self.snaps).values().cloned().collect();
        v.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then(a.id.cmp(&b.id)));
        v
    }

    pub(crate) fn put_snap(&self, s: Snap) {
        if !safe_id(&s.id) {
            return;
        }
        write_atomic(
            &self.data_dir,
            &format!("snap-{}.json", s.id),
            &s.to_record(),
        );
        lock(&self.snaps).insert(s.id.clone(), s);
    }

    pub(crate) fn remove_snap(&self, id: &str) {
        lock(&self.snaps).remove(id);
        if safe_id(id) {
            let _ = std::fs::remove_file(self.data_dir.join(format!("snap-{id}.json")));
        }
    }

    pub(crate) fn tmpl(&self, id: &str) -> Option<Tmpl> {
        lock(&self.tmpls).get(id).cloned()
    }

    pub(crate) fn tmpls(&self) -> Vec<Tmpl> {
        let mut v: Vec<Tmpl> = lock(&self.tmpls).values().cloned().collect();
        v.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then(a.id.cmp(&b.id)));
        v
    }

    pub(crate) fn put_tmpl(&self, t: Tmpl) {
        if !safe_id(&t.id) {
            return;
        }
        write_atomic(
            &self.data_dir,
            &format!("tmpl-{}.json", t.id),
            &t.to_record(),
        );
        lock(&self.tmpls).insert(t.id.clone(), t);
    }

    pub(crate) fn remove_tmpl(&self, id: &str) {
        lock(&self.tmpls).remove(id);
        if safe_id(id) {
            let _ = std::fs::remove_file(self.data_dir.join(format!("tmpl-{id}.json")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sandbox_record_reads_back_the_same() {
        let s = Sbx {
            id: "f1531b0e-1ab6-426f-85af-8c16d0b5f21f".into(),
            boxname: "osb-f1531b0e1ab6".into(),
            image: Some("alpine".into()),
            entrypoint: vec!["tail".into(), "-f".into(), "/dev/null".into()],
            env: vec![("A".into(), "1".into())],
            metadata: vec![("team".into(), "x \"y\"".into())],
            created_ms: 1,
            expires_ms: Some(2),
            token: "t".into(),
            policy: Some("{\"defaultAction\":\"deny\"}".into()),
            floor: Some("{\"nnp\":true}".into()),
            hardening: Some("{\"init_mode\":\"pid1\"}".into()),
            ..Sbx::default()
        };
        let text = s.to_record();
        let back = json::parse(text.trim())
            .ok()
            .as_ref()
            .and_then(Sbx::from_record);
        let back = back.unwrap_or_default();
        assert_eq!(back.id, s.id);
        assert_eq!(back.metadata, s.metadata);
        assert_eq!(back.entrypoint, s.entrypoint);
        assert_eq!(back.expires_ms, Some(2));
        assert_eq!(back.policy.as_deref(), Some("{\"defaultAction\":\"deny\"}"));
        assert_eq!(back.floor, s.floor);
        assert_eq!(back.hardening, s.hardening);
    }

    #[test]
    fn only_plain_ids_name_a_record_file() {
        assert!(safe_id("f1531b0e-1ab6-426f-85af-8c16d0b5f21f"));
        assert!(!safe_id("../x"));
        assert!(!safe_id(""));
        assert!(!safe_id("a/b"));
    }
}
