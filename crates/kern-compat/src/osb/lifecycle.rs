//! The Lifecycle API (`/v1/...`): sandboxes, snapshots, templates, network policy, credential
//! vault, diagnostics, as OpenSandbox's server answers them, each one done by a `kern` verb.

use super::http::{self, Body, Req, Resp};
use super::store::{self, pairs_of, strings_of, to_json, Sbx, Snap, Tmpl};
use super::{kern, kern_error, now_ms, rfc3339_ms, Done, Server};
use kern_common::json::{self, Value};
use kern_common::json_str;
use std::sync::Arc;

/// The shortest expiry a create may ask for, in seconds (the spec's `minimum: 60`).
const MIN_TIMEOUT_S: i64 = 60;
/// The longest expiry, in seconds (OpenSandbox's `max_sandbox_timeout_seconds` default).
const MAX_TIMEOUT_S: i64 = 86_400;

fn bad(msg: &str) -> Done {
    Done::Resp(http::err(400, "SANDBOX::INVALID_PARAMETER", msg))
}

fn not_found(id: &str) -> Done {
    Done::Resp(http::err(
        404,
        "KERN::SANDBOX_NOT_FOUND",
        &format!("Sandbox {id} not found"),
    ))
}

fn method_not_allowed() -> Done {
    Done::Resp(http::err(
        405,
        "SANDBOX::METHOD_NOT_ALLOWED",
        "method not allowed",
    ))
}

/// The body as JSON; an empty body is `{}`.
pub(crate) fn json_body(body: &mut Body<'_>) -> Result<Value, Done> {
    let bytes = body
        .read_all(http::MAX_JSON)
        .map_err(|e| Done::Resp(http::err(400, "SANDBOX::INVALID_PARAMETER", e)))?;
    let text = String::from_utf8_lossy(&bytes);
    if text.trim().is_empty() {
        return Ok(Value::Obj(Vec::new()));
    }
    json::parse(text.trim()).map_err(|e| {
        Done::Resp(Resp::json(
            422,
            format!(
                "{{\"detail\":[{{\"type\":\"json_invalid\",\"loc\":[\"body\",{}],\"msg\":{},\"input\":{{}}}}]}}",
                e.at,
                json_str(&format!("JSON decode error: {}", e.what))
            ),
        ))
    })
}

pub(crate) fn route(srv: &Arc<Server>, req: &Req, body: &mut Body<'_>, seg: &[&str]) -> Done {
    let m = req.method.as_str();
    match seg {
        ["sandboxes"] => match m {
            "POST" => create(srv, body),
            "GET" => list(srv, req),
            _ => method_not_allowed(),
        },
        ["sandboxes", id] => match m {
            "GET" => get(srv, id),
            "DELETE" => delete(srv, id),
            _ => method_not_allowed(),
        },
        ["sandboxes", id, "metadata"] if m == "PATCH" => patch_metadata(srv, id, body),
        ["sandboxes", id, "pause"] if m == "POST" => pause(srv, id, true),
        ["sandboxes", id, "resume"] if m == "POST" => pause(srv, id, false),
        ["sandboxes", id, "renew-expiration"] if m == "POST" => renew(srv, id, body),
        ["sandboxes", id, "endpoints", port] if m == "GET" => endpoint(srv, req, id, port),
        ["sandboxes", id, "snapshots"] if m == "POST" => snapshot_create(srv, id, body),
        ["sandboxes", id, "networkpolicy"] => super::execd::policy_route(srv, m, id, body),
        ["sandboxes", id, "credential-vault", rest @ ..] => {
            super::execd::vault_route(srv, m, id, rest, body)
        }
        ["sandboxes", id, "diagnostics", what] if m == "GET" => diagnostics(srv, req, id, what),
        ["snapshots"] if m == "GET" => snapshot_list(srv, req),
        ["snapshots", sid] => match m {
            "GET" => match srv.store.snap(sid) {
                Some(s) => Done::Resp(Resp::json(200, s.to_api())),
                None => snap_not_found(sid),
            },
            "DELETE" => snapshot_delete(srv, sid),
            _ => method_not_allowed(),
        },
        ["templates"] => match m {
            "POST" => template_create(srv, body),
            "GET" => template_list(srv, req),
            _ => method_not_allowed(),
        },
        ["templates", tid] => match m {
            "GET" => match srv.store.tmpl(tid) {
                Some(t) => Done::Resp(Resp::json(200, t.to_api())),
                None => tmpl_not_found(tid),
            },
            "DELETE" => template_delete(srv, tid),
            _ => method_not_allowed(),
        },
        ["metrics", "events"] if m == "POST" => {
            // The SDK reports its own create latency here; there is nothing for kern to keep.
            let _ = body.drain();
            Done::Resp(Resp::empty(204))
        }
        _ => Done::Resp(http::err(
            404,
            "SANDBOX::NOT_FOUND",
            &format!("no route for {} {}", req.method, req.path),
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// State, read from kern.

/// A box as `kern ps -a --json` reports it.
#[derive(Clone, Debug)]
pub(crate) struct BoxState {
    pub(crate) status: String,
    pub(crate) exit_code: Option<i64>,
    pub(crate) pid: i64,
}

/// Every box this user has, running or recently exited, by name. One `kern ps` (1 ms measured).
pub(crate) fn boxes(srv: &Server) -> std::collections::HashMap<String, BoxState> {
    boxes_read(srv).unwrap_or_default()
}

/// [`boxes`], with `None` when `kern ps` could not be read: for a caller that acts on a box being
/// ABSENT, to whom "no answer" must not read as "no box".
pub(crate) fn boxes_read(srv: &Server) -> Option<std::collections::HashMap<String, BoxState>> {
    let (code, out, _) = kern(srv, &["ps", "-a", "--json"]);
    let mut m = std::collections::HashMap::new();
    if code != 0 {
        return None;
    }
    let v = json::parse(out.trim()).ok()?;
    for b in v.as_array().unwrap_or_default() {
        let Some(name) = b.get("name").and_then(Value::as_str) else {
            continue;
        };
        m.insert(
            name.to_string(),
            BoxState {
                status: b
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                exit_code: b.get("exit_code").and_then(Value::as_i64),
                pid: b.get("pid").and_then(Value::as_i64).unwrap_or(0),
            },
        );
    }
    Some(m)
}

/// The protocol's state of a sandbox whose box is `b` (`None`: no box at all), as OpenSandbox's
/// Docker backend classifies a container: (state, reason, message).
fn classify(b: Option<&BoxState>) -> (&'static str, &'static str, String) {
    let Some(b) = b else {
        return (
            "Terminated",
            "BOX_GONE",
            "The sandbox's box is gone.".into(),
        );
    };
    match b.status.as_str() {
        "running" | "healthy" | "unhealthy" | "starting" => (
            "Running",
            "CONTAINER_RUNNING",
            "Sandbox container is running.".into(),
        ),
        "paused" => (
            "Paused",
            "CONTAINER_PAUSED",
            "Sandbox container is paused.".into(),
        ),
        "restarting" => (
            "Running",
            "CONTAINER_RESTARTING",
            "Sandbox container is restarting.".into(),
        ),
        "created" => (
            "Pending",
            "CONTAINER_STARTING",
            "Sandbox container is starting.".into(),
        ),
        "exited" | "dead" | "stopped" => match b.exit_code {
            Some(0) => (
                "Terminated",
                "CONTAINER_EXITED",
                "Sandbox container exited successfully.".into(),
            ),
            c => (
                "Failed",
                "CONTAINER_EXITED_ERROR",
                format!(
                    "Sandbox container exited with code {}.",
                    c.map_or("unknown".to_string(), |c| c.to_string())
                ),
            ),
        },
        other => (
            "Unknown",
            "CONTAINER_STATE_UNKNOWN",
            format!("Sandbox container is in state '{other}'."),
        ),
    }
}

fn pairs_obj(p: &[(String, String)]) -> String {
    let inner: Vec<String> = p
        .iter()
        .map(|(k, v)| format!("{}:{}", json_str(k), json_str(v)))
        .collect();
    format!("{{{}}}", inner.join(","))
}

/// The protocol's `Sandbox` object.
fn sandbox_json(s: &Sbx, b: Option<&BoxState>) -> String {
    let (state, reason, message) = classify(b);
    let mut o = format!("{{\"id\":{}", json_str(&s.id));
    if let Some(img) = &s.image {
        o.push_str(&format!(",\"image\":{{\"uri\":{}}}", json_str(img)));
    }
    if let Some(sid) = &s.snapshot_id {
        o.push_str(&format!(",\"snapshotId\":{}", json_str(sid)));
    }
    if let Some(p) = &s.platform {
        o.push_str(&format!(",\"platform\":{p}"));
    }
    o.push_str(&format!(
        ",\"status\":{{\"state\":\"{state}\",\"reason\":\"{reason}\",\"message\":{},\"lastTransitionAt\":{}}}",
        json_str(&message),
        json_str(&rfc3339_ms(s.transition_ms.max(s.created_ms)))
    ));
    o.push_str(&format!(",\"metadata\":{}", pairs_obj(&s.metadata)));
    if !s.extensions.is_empty() {
        o.push_str(&format!(",\"extensions\":{}", pairs_obj(&s.extensions)));
    }
    o.push_str(&format!(
        ",\"entrypoint\":{}",
        store::strs_json(&s.entrypoint)
    ));
    if let Some(e) = s.expires_ms {
        o.push_str(&format!(",\"expiresAt\":{}", json_str(&rfc3339_ms(e))));
    }
    o.push_str(&format!(
        ",\"createdAt\":{}}}",
        json_str(&rfc3339_ms(s.created_ms))
    ));
    o
}

// ---------------------------------------------------------------------------------------------
// Create.

/// A Kubernetes-style quantity (`2Gi`, `512Mi`, `1G`, `1000000`) as bytes.
pub(crate) fn quantity_bytes(q: &str) -> Option<u64> {
    let q = q.trim();
    let split = q
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(q.len());
    let (num, unit) = q.split_at(split);
    let n: f64 = num.parse().ok()?;
    let mult: f64 = match unit {
        "" => 1.0,
        "Ki" => 1024.0,
        "Mi" => 1024.0 * 1024.0,
        "Gi" => 1024.0 * 1024.0 * 1024.0,
        "Ti" => 1024.0_f64.powi(4),
        "k" | "K" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        _ => return None,
    };
    let b = n * mult;
    (b.is_finite() && b >= 1.0).then_some(b as u64)
}

/// A Kubernetes CPU quantity (`1`, `0.5`, `500m`) as cores.
pub(crate) fn cpu_cores(q: &str) -> Option<f64> {
    let q = q.trim();
    let c = match q.strip_suffix('m') {
        Some(m) => m.parse::<f64>().ok()? / 1000.0,
        None => q.parse::<f64>().ok()?,
    };
    (c.is_finite() && c > 0.0).then_some(c)
}

/// What a sandbox starts from: the image, and the entrypoint, environment and limits it brings.
type Start = (
    String,
    Vec<String>,
    Vec<(String, String)>,
    Vec<(String, String)>,
);

/// The extension that asks for a sandbox's interpreter contexts started at once (empty: none,
/// over the server's `--warm`).
const WARM_EXTENSION: &str = "kern.interpreter.warm";

fn create(srv: &Arc<Server>, body: &mut Body<'_>) -> Done {
    let v = match json_body(body) {
        Ok(v) => v,
        Err(d) => return d,
    };
    let image_uri = v
        .get("image")
        .and_then(|i| i.get("uri"))
        .and_then(Value::as_str);
    let snapshot_id = v.get("snapshotId").and_then(Value::as_str);
    let template_id = v.get("templateId").and_then(Value::as_str);
    let given = [
        image_uri.is_some(),
        snapshot_id.is_some(),
        template_id.is_some(),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    if given != 1 {
        return bad("exactly one of image, snapshotId or templateId is required");
    }
    // What the sandbox starts from, and what it defaults to.
    let (image, mut entrypoint, mut env, mut limits): Start = if let Some(uri) = image_uri {
        if uri.trim().is_empty() {
            return bad("image.uri must not be empty");
        }
        (uri.to_string(), Vec::new(), Vec::new(), Vec::new())
    } else if let Some(sid) = snapshot_id {
        match srv.store.snap(sid) {
            Some(s) if s.state == "Ready" => (
                s.image.clone(),
                s.entrypoint.clone(),
                s.env.clone(),
                Vec::new(),
            ),
            Some(s) => {
                return Done::Resp(http::err(
                    409,
                    "SNAPSHOT::NOT_READY",
                    &format!("snapshot {sid} is {}", s.state),
                ))
            }
            None => return snap_not_found(sid),
        }
    } else {
        let tid = template_id.unwrap_or_default();
        match srv.store.tmpl(tid) {
            Some(t) if t.phase == "Succeeded" => (
                t.image.clone(),
                t.entrypoint.clone(),
                t.env.clone(),
                t.limits.clone(),
            ),
            Some(t) => {
                return Done::Resp(http::err(
                    409,
                    "TEMPLATE::NOT_READY",
                    &format!("template {tid} is {}", t.phase),
                ))
            }
            None => return tmpl_not_found(tid),
        }
    };
    let asked_entry = strings_of(v.get("entrypoint"));
    if !asked_entry.is_empty() {
        entrypoint = asked_entry;
    }
    if v.get("entrypoint")
        .is_some_and(|e| e.as_array().is_some_and(|a| a.is_empty()))
    {
        return bad("entrypoint must have at least one item");
    }
    if entrypoint.is_empty() {
        if image_uri.is_some() {
            return bad("entrypoint is required when image is given");
        }
        entrypoint = vec!["tail".into(), "-f".into(), "/dev/null".into()];
    }
    // What the box runs: the entrypoint, behind the preStart hook when there is one.
    let mut entrypoint_run = entrypoint.clone();
    // The server's own environment for every sandbox (`[docker] sandbox_env`), under the request's.
    for (k, val) in &srv.cfg.sandbox_env {
        env.retain(|(ek, _)| ek != k);
        env.push((k.clone(), val.clone()));
    }
    for (k, val) in pairs_of(v.get("env")) {
        env.retain(|(ek, _)| ek != &k);
        env.push((k, val));
    }
    // Where `set_env` writes and every command reads (execd's default).
    if !env.iter().any(|(k, _)| k == "EXECD_ENVS") {
        env.push(("EXECD_ENVS".into(), super::envfile::DEFAULT_PATH.into()));
    }
    for (k, val) in pairs_of(v.get("resourceLimits")) {
        limits.retain(|(lk, _)| lk != &k);
        limits.push((k, val));
    }
    // Expiry: a number of seconds (>= 60), `null` for none; absent is the SDK's 10 minutes, which
    // the SDK always sends.
    let timeout_s: Option<i64> = match v.get("timeout") {
        None => Some(600),
        Some(Value::Null) => None,
        Some(t) => match t.as_i64() {
            Some(n) if n < MIN_TIMEOUT_S => {
                return bad(&format!("timeout must be at least {MIN_TIMEOUT_S} seconds"))
            }
            Some(n) if n > MAX_TIMEOUT_S => {
                return bad(&format!("timeout must not exceed {MAX_TIMEOUT_S} seconds"))
            }
            Some(n) => Some(n),
            None => return bad("timeout must be an integer number of seconds or null"),
        },
    };
    let metadata = pairs_of(v.get("metadata"));
    for (k, _) in &metadata {
        if !valid_label_key(k) {
            return Done::Resp(http::err(
                400,
                "SANDBOX::INVALID_METADATA_LABEL",
                &format!("metadata key {k:?} is not a valid label key"),
            ));
        }
    }
    // The lifecycle: policies the server applies, hooks run in the box.
    let lc = v.get("lifecycle").filter(|l| !l.is_null()).cloned();
    let mut renew_extend_s: Option<u64> = None;
    let mut idle_timeout_s: Option<u64> = None;
    let mut wake_on_access = true;
    if let Some(l) = &lc {
        if let Some(r) = l.get("renewalPolicy").filter(|r| !r.is_null()) {
            match r.get("extendSeconds").and_then(Value::as_i64) {
                Some(x) if (300..=86_400).contains(&x) => renew_extend_s = u64::try_from(x).ok(),
                _ => {
                    return bad(
                        "lifecycle.renewalPolicy.extendSeconds must be between 300 and 86400",
                    )
                }
            }
        }
        if let Some(ip) = l.get("idlePolicy").filter(|r| !r.is_null()) {
            let t = ip.get("idleTimeoutSeconds").and_then(Value::as_i64);
            let on = ip.get("onIdle").and_then(Value::as_str);
            match (t, on) {
                (Some(t), Some("pause")) if (30..=86_400).contains(&t) => {
                    idle_timeout_s = u64::try_from(t).ok()
                }
                (Some(_), Some("pause")) => {
                    return bad(
                        "lifecycle.idlePolicy.idleTimeoutSeconds must be between 30 and 86400",
                    )
                }
                (None, None) => {}
                _ => {
                    return bad(
                        "lifecycle.idlePolicy: idleTimeoutSeconds and onIdle (pause) go together",
                    )
                }
            }
            wake_on_access = ip
                .get("wakeOnAccess")
                .and_then(Value::as_bool)
                .unwrap_or(true);
        }
        if let Err(e) = super::lifehooks::periodic_of(l) {
            return bad(&e);
        }
        if let Some(pre) = l.get("preStart").filter(|r| !r.is_null()) {
            let cmd = strings_of(pre.get("command"));
            if cmd.is_empty() {
                return bad("lifecycle.preStart.command must have at least one item");
            }
            let t = match pre.get("timeoutSeconds").and_then(Value::as_i64) {
                None => 60,
                Some(t) if (1..=10_800).contains(&t) => u64::try_from(t).unwrap_or(60),
                Some(_) => return bad("lifecycle.preStart.timeoutSeconds must be 1 to 10800"),
            };
            entrypoint_run = super::lifehooks::wrap_prestart(&cmd, t, &entrypoint);
        }
    }
    // The deprecated spelling of the renewal policy, still read by OpenSandbox's server.
    if renew_extend_s.is_none() {
        if let Some(x) = v
            .get("extensions")
            .and_then(|e| e.get("access.renew.extend.seconds"))
            .and_then(Value::as_str)
            .and_then(|x| x.trim().parse::<u64>().ok())
        {
            renew_extend_s = Some(x);
        }
    }
    // `kern.interpreter.warm` (this sandbox) over `serve --warm` (every sandbox): see `interp::warm`.
    let warm = match v
        .get("extensions")
        .and_then(|e| e.get(WARM_EXTENSION))
        .and_then(Value::as_str)
    {
        Some(x) if x.trim().is_empty() => Vec::new(),
        Some(x) => match super::interp::warm_languages(x) {
            Ok(l) => l,
            Err(e) => return bad(&format!("extensions.{WARM_EXTENSION}: {e}")),
        },
        None => srv.cfg.warm.clone(),
    };
    let id = super::uuid4();
    let boxname = super::box_name(&id);
    let token = super::random_hex(24);
    let mut argv: Vec<String> = vec![
        "box".into(),
        "-d".into(),
        "-q".into(),
        "--name".into(),
        boxname.clone(),
        "--label".into(),
        format!("opensandbox.id={id}"),
        "--hostname".into(),
        id.get(0..12).unwrap_or(&id).to_string(),
        // PID 1 reaps the orphans a command leaves and forwards signals to the entrypoint, as
        // OpenSandbox's execd does as the container's init.
        "--init".into(),
        // The sandbox's id, as OpenSandbox's backends give every sandbox.
        "-e".into(),
        format!("OPENSANDBOX_ID={id}"),
    ];
    // The server's ceiling (`[docker] drop_capabilities`, `no_new_privileges`) and its binds.
    for c in &srv.cfg.drop_capabilities {
        argv.push("--cap-drop".into());
        argv.push(c.clone());
    }
    if srv.cfg.no_new_privileges {
        argv.push("--security-opt".into());
        argv.push("no-new-privileges".into());
    }
    let mut binds: Vec<(String, String)> = Vec::new();
    for b in &srv.cfg.sandbox_binds {
        if let Some((host, dst, ro)) = super::hardening::split_bind(b) {
            argv.push("-v".into());
            argv.push(format!("{host}:{dst}{}", if ro { ":ro" } else { "" }));
            binds.push((host, dst));
        }
    }
    if let Some(t) = timeout_s {
        argv.push("--timeout".into());
        argv.push(t.to_string());
    }
    for (k, q) in &limits {
        match k.as_str() {
            "memory" => match quantity_bytes(q) {
                Some(b) => {
                    argv.push("--memory".into());
                    argv.push(b.to_string());
                }
                None => return bad(&format!("resourceLimits.memory {q:?} is not a quantity")),
            },
            "cpu" => match cpu_cores(q) {
                Some(c) => {
                    argv.push("--cpus".into());
                    argv.push(format!("{c}"));
                }
                None => return bad(&format!("resourceLimits.cpu {q:?} is not a quantity")),
            },
            "gpu" | "nvidia.com/gpu" => {
                let n = q.trim();
                if n != "0" {
                    argv.push("--gpus".into());
                    argv.push(if n.is_empty() {
                        "all".into()
                    } else {
                        n.to_string()
                    });
                }
            }
            "pids" => {
                argv.push("--pids-limit".into());
                argv.push(q.trim().to_string());
            }
            // Disk and ephemeral storage bound the container's writable layer in Kubernetes; a kern
            // box's layer is a directory of this user's and is not size-capped by kern. Accepted,
            // recorded, and reported back, as OpenSandbox's Docker backend also accepts it.
            _ => {}
        }
    }
    for (k, val) in &env {
        argv.push("-e".into());
        argv.push(format!("{k}={val}"));
    }
    for (k, val) in &metadata {
        argv.push("--label".into());
        argv.push(format!("opensandbox.meta.{k}={val}"));
    }
    // A network policy (or a credential proxy) puts the box behind kern's egress proxy, whose lists
    // can then change while it runs. "Deny everything" is a proxy that opens nothing, not a box
    // without a network, so a later rule can still open a host.
    let mut policy_raw = None;
    let credential_proxy = v
        .get("credentialProxy")
        .and_then(|c| c.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let policy_v = v
        .get("networkPolicy")
        .filter(|p| !p.is_null())
        .cloned()
        .or_else(|| {
            credential_proxy.then(|| {
                Value::Obj(vec![
                    ("defaultAction".into(), Value::Str("allow".into())),
                    ("egress".into(), Value::Arr(Vec::new())),
                ])
            })
        });
    if let Some(p) = &policy_v {
        let default_allow = match p
            .get("defaultAction")
            .and_then(Value::as_str)
            .unwrap_or("deny")
        {
            "allow" => true,
            "deny" => false,
            other => return bad(&format!("defaultAction must be allow or deny, not {other}")),
        };
        if let Err(e) = super::egress::check_policy(p) {
            return bad(&e);
        }
        let (allow, deny) = super::egress::lists_for(p);
        let allow = if default_allow {
            vec!["*".to_string()]
        } else if allow.is_empty() {
            vec![super::egress::DENY_ALL_ENTRY.to_string()]
        } else {
            allow
        };
        argv.push("--egress-allow".into());
        argv.push(allow.join(","));
        if !deny.is_empty() {
            argv.push("--egress-deny".into());
            argv.push(deny.join(","));
        }
        policy_raw = Some(to_json(&super::egress_policy_norm(p)));
    }
    // Volumes: a host path is a bind (kern's own refusals apply: a credential directory, the home,
    // kern's state), a PVC is a kern named volume.
    for vol in v
        .get("volumes")
        .and_then(Value::as_array)
        .unwrap_or_default()
    {
        let mount = vol.get("mountPath").and_then(Value::as_str).unwrap_or("");
        if !mount.starts_with('/') {
            return Done::Resp(http::err(
                400,
                "VOLUME::INVALID_MOUNT_PATH",
                "mountPath must be absolute",
            ));
        }
        let ro = vol
            .get("readOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let sub = vol.get("subPath").and_then(Value::as_str).unwrap_or("");
        if sub.split('/').any(|c| c == "..") {
            return Done::Resp(http::err(
                400,
                "VOLUME::INVALID_SUB_PATH",
                "subPath must stay inside the volume",
            ));
        }
        let src = if let Some(h) = vol
            .get("host")
            .and_then(|h| h.get("path"))
            .and_then(Value::as_str)
        {
            if !h.starts_with('/') {
                return Done::Resp(http::err(
                    400,
                    "VOLUME::INVALID_HOST_PATH",
                    "host.path must be absolute",
                ));
            }
            if sub.is_empty() {
                h.to_string()
            } else {
                format!(
                    "{}/{}",
                    h.trim_end_matches('/'),
                    sub.trim_start_matches('/')
                )
            }
        } else if let Some(c) = vol
            .get("pvc")
            .and_then(|p| p.get("claimName"))
            .and_then(Value::as_str)
        {
            if !sub.is_empty() {
                // A directory inside kern's named volume, confined to it by kern itself.
                argv.push("--mount".into());
                argv.push(format!(
                    "type=volume,src={c},dst={mount},volume-subpath={}{}",
                    sub.trim_matches('/'),
                    if ro { ",ro" } else { "" }
                ));
                continue;
            }
            c.to_string()
        } else if vol.get("ossfs").is_some() {
            return Done::Resp(http::err(
                400,
                "VOLUME::INVALID_BACKEND",
                "an OSSFS volume mounts an Alibaba Cloud OSS bucket through a FUSE daemon on the host; mount the bucket on the host and pass it as a host volume",
            ));
        } else {
            return Done::Resp(http::err(
                400,
                "VOLUME::INVALID_BACKEND",
                "a volume needs host or pvc",
            ));
        };
        argv.push("-v".into());
        argv.push(format!("{src}:{mount}{}", if ro { ":ro" } else { "" }));
        if vol.get("host").is_some() {
            binds.push((src.clone(), mount.to_string()));
        }
    }
    // The hardening floor the sandbox's isolation file asks for (`EXECD_ISOLATION_CONFIG`).
    let applied = match super::hardening::plan(&srv.cfg, &env, &binds) {
        Ok(a) => a,
        Err(e) => {
            return Done::Resp(http::err(400, "SANDBOX::INVALID_PARAMETER", &e));
        }
    };
    argv.extend(applied.box_args.iter().cloned());
    if let Some(e) = entrypoint_run.first() {
        argv.push("--entrypoint".into());
        argv.push(e.clone());
    }
    argv.push("--image".into());
    argv.push(image.clone());
    argv.push("--".into());
    argv.extend(entrypoint_run.iter().skip(1).cloned());
    let created = now_ms();
    let argv_ref: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (code, _, err) = kern(srv, &argv_ref);
    if code != 0 {
        let msg = kern_error(&err);
        let (status, ecode) =
            if msg.contains("pull") || msg.contains("manifest") || msg.contains("not found in") {
                (500, "KERN::SANDBOX_IMAGE_PULL_FAILED")
            } else if msg.contains("refus") || msg.contains("not allowed") {
                (400, "SANDBOX::INVALID_PARAMETER")
            } else {
                (500, "KERN::SANDBOX_START_FAILED")
            };
        return Done::Resp(http::err(
            status,
            ecode,
            &format!("Failed to start sandbox: {msg}"),
        ));
    }
    let s = Sbx {
        id: id.clone(),
        boxname,
        image: image_uri
            .map(str::to_string)
            .or_else(|| (snapshot_id.is_none()).then(|| image.clone())),
        snapshot_id: snapshot_id.map(str::to_string),
        template_id: template_id.map(str::to_string),
        entrypoint,
        env,
        metadata,
        extensions: pairs_of(v.get("extensions")),
        platform: v.get("platform").filter(|p| !p.is_null()).map(to_json),
        created_ms: created,
        expires_ms: timeout_s.map(|t| created + u64::try_from(t).unwrap_or(0) * 1000),
        token,
        transition_ms: created,
        limits,
        policy: policy_raw,
        vault: None,
        shell: None,
        deleting: false,
        renew_extend_s,
        idle_timeout_s,
        wake_on_access,
        last_access_ms: created,
        last_renew_ms: 0,
        idle_paused: false,
        lifecycle: lc.as_ref().map(to_json),
        paused: false,
        floor: applied.floor,
        hardening: Some(applied.report),
    };
    srv.store.put(s.clone());
    super::lifehooks::start_for(srv, &s);
    if !warm.is_empty() {
        super::interp::warm(Arc::clone(srv), s.clone(), warm);
    }
    let b = BoxState {
        status: "running".into(),
        exit_code: None,
        pid: 0,
    };
    let (state, reason, message) = classify(Some(&b));
    let mut o = format!(
        "{{\"id\":{},\"status\":{{\"state\":\"{state}\",\"reason\":\"{reason}\",\"message\":{},\"lastTransitionAt\":{}}}",
        json_str(&s.id),
        json_str(&message),
        json_str(&rfc3339_ms(created))
    );
    if !s.metadata.is_empty() {
        o.push_str(&format!(",\"metadata\":{}", pairs_obj(&s.metadata)));
    }
    if !s.extensions.is_empty() {
        o.push_str(&format!(",\"extensions\":{}", pairs_obj(&s.extensions)));
    }
    if let Some(p) = &s.platform {
        o.push_str(&format!(",\"platform\":{p}"));
    }
    if let Some(e) = s.expires_ms {
        o.push_str(&format!(",\"expiresAt\":{}", json_str(&rfc3339_ms(e))));
    }
    o.push_str(&format!(
        ",\"createdAt\":{},\"entrypoint\":{}}}",
        json_str(&rfc3339_ms(created)),
        store::strs_json(&s.entrypoint)
    ));
    Done::Resp(Resp::json(202, o))
}

/// A label key as Kubernetes allows one (`prefix/name`, the name 1-63 of `[A-Za-z0-9._-]` starting
/// and ending alphanumeric), which OpenSandbox enforces on metadata keys.
fn valid_label_key(k: &str) -> bool {
    let name = k.rsplit('/').next().unwrap_or(k);
    let prefix_ok = match k.rsplit_once('/') {
        Some((p, _)) => {
            !p.is_empty()
                && p.len() <= 253
                && p.split('.').all(|l| {
                    !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
        None => true,
    };
    let nb = name.as_bytes();
    prefix_ok
        && !nb.is_empty()
        && nb.len() <= 63
        && nb.first().is_some_and(u8::is_ascii_alphanumeric)
        && nb.last().is_some_and(u8::is_ascii_alphanumeric)
        && nb
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

// ---------------------------------------------------------------------------------------------
// Read, list, delete.

/// The sandbox, or `None` when it is unknown, being deleted or past its expiry (expired is gone:
/// OpenSandbox removes an expired sandbox).
pub(crate) fn lookup(srv: &Server, id: &str) -> Option<Sbx> {
    let s = srv.store.get(id)?;
    if s.expires_ms.is_some_and(|e| now_ms() >= e) {
        expire(srv, &s);
        return None;
    }
    Some(s)
}

fn get(srv: &Arc<Server>, id: &str) -> Done {
    let Some(s) = lookup(srv, id) else {
        return not_found(id);
    };
    let all = boxes(srv);
    Done::Resp(Resp::json(200, sandbox_json(&s, all.get(&s.boxname))))
}

fn list(srv: &Arc<Server>, req: &Req) -> Done {
    let page = match req.param("page").map(str::parse::<u64>) {
        None => 1,
        Some(Ok(p)) if p >= 1 => p,
        _ => return bad("page must be an integer >= 1"),
    };
    let size = match req.param("pageSize").map(str::parse::<u64>) {
        None => 20,
        Some(Ok(p)) if (1..=1000).contains(&p) => p,
        _ => return bad("pageSize must be an integer between 1 and 1000"),
    };
    let states: Vec<String> = req
        .params("state")
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    // `metadata=k1=v1&k2=v2`, url-encoded as one parameter; every pair must match.
    let want_meta: Vec<(String, String)> = req
        .param("metadata")
        .map(|m| {
            m.split('&')
                .filter(|kv| !kv.is_empty())
                .map(|kv| {
                    let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                    (http::decode(k, true), http::decode(v, true))
                })
                .collect()
        })
        .unwrap_or_default();
    let all = boxes(srv);
    let now = now_ms();
    let mut items = Vec::new();
    for s in srv.store.all() {
        if s.expires_ms.is_some_and(|e| now >= e) {
            expire(srv, &s);
            continue;
        }
        let b = all.get(&s.boxname);
        let (state, _, _) = classify(b);
        if !states.is_empty() && !states.iter().any(|w| w == &state.to_ascii_lowercase()) {
            continue;
        }
        if !want_meta.iter().all(|(k, v)| {
            s.metadata
                .iter()
                .any(|(mk, mv)| mk == k && (v.is_empty() || mv == v))
        }) {
            continue;
        }
        items.push(sandbox_json(&s, b));
    }
    Done::Resp(Resp::json(200, page_json(items, page, size)))
}

/// `{items, pagination}` for page `page` of size `size`.
fn page_json(items: Vec<String>, page: u64, size: u64) -> String {
    let total = items.len() as u64;
    let pages = total.div_ceil(size);
    let start = usize::try_from((page - 1).saturating_mul(size)).unwrap_or(usize::MAX);
    let slice: Vec<String> = items
        .into_iter()
        .skip(start)
        .take(usize::try_from(size).unwrap_or(usize::MAX))
        .collect();
    format!(
        "{{\"items\":[{}],\"pagination\":{{\"page\":{page},\"pageSize\":{size},\"totalItems\":{total},\"totalPages\":{pages},\"hasNextPage\":{}}}}}",
        slice.join(","),
        page < pages
    )
}

/// Remove the sandbox's box and record, in the background: `DELETE` answers 204 at once ("deletion
/// accepted"), as OpenSandbox's does.
///
/// THE REMOVAL IS STARTED BEFORE THE ANSWER, as a process of its own group, so it outlives this
/// server: started from a thread after the answer, a server stopped right after a `DELETE` (Ctrl-C,
/// a `kill`) ended before the removal began or took it down with the terminal's signal, and the box
/// stayed running (MEASURED, intermittent, on WSL2). A thread only waits for it to drop the record;
/// if the server is gone by then, the record of a box that no longer exists is dropped by the reaper
/// at the next start.
fn remove_sandbox(srv: &Arc<Server>, s: &Sbx) {
    use std::os::unix::process::CommandExt;
    srv.store.update(&s.id, |r| r.deleting = true);
    super::execd::forget_sandbox(srv, &s.id);
    super::proxy::close_direct(&s.id);
    let child = std::process::Command::new(&srv.cfg.kern)
        .args(["rm", "-f", &s.boxname])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(_) => {
            let _ = kern(srv, &["rm", "-f", &s.boxname]);
            srv.store.remove(&s.id);
            return;
        }
    };
    let srv2 = Arc::clone(srv);
    let id = s.id.clone();
    // Without a thread to wait in, the removal still runs, and the reaper drops the record once
    // the box is gone.
    let _ = std::thread::Builder::new()
        .name("osb-delete".into())
        .spawn(move || {
            let _ = child.wait();
            srv2.store.remove(&id);
        });
}

fn delete(srv: &Arc<Server>, id: &str) -> Done {
    let Some(s) = srv.store.get(id) else {
        return not_found(id);
    };
    remove_sandbox(srv, &s);
    Done::Resp(Resp::empty(204))
}

/// An expired sandbox: its box and record go, synchronously (the caller is about to answer 404).
fn expire(srv: &Server, s: &Sbx) {
    super::proxy::close_direct(&s.id);
    let _ = kern(srv, &["rm", "-f", &s.boxname]);
    srv.store.remove(&s.id);
}

/// Expire sandboxes on time even when nobody asks about them, and drop the records of boxes that
/// are gone. Once a second; one `kern ps` per round.
pub(crate) fn start_reaper(srv: Arc<Server>) {
    let _ = std::thread::Builder::new()
        .name("osb-reaper".into())
        .spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let now = now_ms();
            let recs = srv.store.every();
            if recs.is_empty() {
                continue;
            }
            for s in &recs {
                if !s.deleting && s.expires_ms.is_some_and(|e| now >= e) {
                    expire(&srv, s);
                }
            }
            // A deletion this server started and did not see end (it was stopped meanwhile, see
            // `remove_sandbox`): once the box is gone the record goes. One `kern ps`, and only
            // while a deletion is pending.
            // ONE `kern ps` a round, read only when a deletion or an idle timeout needs it.
            let deleting = recs.iter().any(|s| s.deleting);
            let idle = recs.iter().any(|s| s.idle_timeout_s.is_some());
            let read = (deleting || idle).then(|| boxes_read(&srv)).flatten();
            if deleting {
                if let Some(alive) = &read {
                    for s in recs.iter().filter(|s| s.deleting) {
                        if !alive.contains_key(&s.boxname) {
                            srv.store.remove(&s.id);
                        }
                    }
                }
            }
            super::execd::sweep(&srv);
            super::isolated::idle_round(&srv);
            if idle {
                let states: std::collections::HashMap<String, String> = read
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(k, b)| (k, b.status))
                    .collect();
                super::lifehooks::idle_round(&srv, &recs, &states);
            }
        });
}

fn patch_metadata(srv: &Arc<Server>, id: &str, body: &mut Body<'_>) -> Done {
    let v = match json_body(body) {
        Ok(v) => v,
        Err(d) => return d,
    };
    let Some(patch) = v.as_object() else {
        return bad("the body must be an object of string or null values");
    };
    for (k, val) in patch {
        if !val.is_null() && val.as_str().is_none() {
            return bad(&format!(
                "metadata value for {k:?} must be a string or null"
            ));
        }
        if !valid_label_key(k) {
            return Done::Resp(http::err(
                400,
                "SANDBOX::INVALID_METADATA_LABEL",
                &format!("metadata key {k:?} is not a valid label key"),
            ));
        }
    }
    if lookup(srv, id).is_none() {
        return not_found(id);
    }
    let updated = srv.store.update(id, |s| {
        for (k, val) in patch {
            s.metadata.retain(|(mk, _)| mk != k);
            if let Some(x) = val.as_str() {
                s.metadata.push((k.clone(), x.to_string()));
            }
        }
        s.clone()
    });
    match updated {
        Some(s) => {
            let all = boxes(srv);
            Done::Resp(Resp::json(200, sandbox_json(&s, all.get(&s.boxname))))
        }
        None => not_found(id),
    }
}

fn pause(srv: &Arc<Server>, id: &str, pausing: bool) -> Done {
    let Some(s) = lookup(srv, id) else {
        return not_found(id);
    };
    let all = boxes(srv);
    let status = all.get(&s.boxname).map(|b| b.status.as_str()).unwrap_or("");
    if pausing {
        if status == "paused" {
            return Done::Resp(Resp::empty(202));
        }
        if !matches!(status, "running" | "healthy" | "unhealthy" | "starting") {
            return Done::Resp(http::err(
                409,
                "KERN::SANDBOX_NOT_RUNNING",
                &format!("Sandbox {id} is not running"),
            ));
        }
    } else if status != "paused" {
        return Done::Resp(http::err(
            409,
            "KERN::SANDBOX_NOT_PAUSED",
            &format!("Sandbox {id} is not paused"),
        ));
    }
    let verb = if pausing { "pause" } else { "unpause" };
    let (code, _, err) = kern(srv, &[verb, &s.boxname]);
    if code != 0 {
        let what = if pausing { "PAUSE" } else { "RESUME" };
        return Done::Resp(http::err(
            500,
            &format!("KERN::SANDBOX_{what}_FAILED"),
            &kern_error(&err),
        ));
    }
    srv.store.update(id, |r| {
        r.transition_ms = now_ms();
        r.paused = pausing;
        r.idle_paused = false;
        r.last_access_ms = now_ms();
    });
    Done::Resp(Resp::empty(202))
}

fn renew(srv: &Arc<Server>, id: &str, body: &mut Body<'_>) -> Done {
    let v = match json_body(body) {
        Ok(v) => v,
        Err(d) => return d,
    };
    let Some(at) = v.get("expiresAt").and_then(Value::as_str) else {
        return bad("expiresAt is required");
    };
    let Some(at_ms) = super::parse_rfc3339(at) else {
        return Done::Resp(http::err(
            400,
            "KERN::INVALID_EXPIRATION",
            &format!("expiresAt {at:?} is not an RFC 3339 time"),
        ));
    };
    let Some(s) = lookup(srv, id) else {
        return not_found(id);
    };
    let now = now_ms();
    if at_ms <= now {
        return Done::Resp(http::err(
            400,
            "KERN::INVALID_EXPIRATION",
            "New expiration time must be in the future.",
        ));
    }
    if at_ms - now > u64::try_from(MAX_TIMEOUT_S).unwrap_or(0) * 1000 {
        return Done::Resp(http::err(
            400,
            "KERN::INVALID_EXPIRATION",
            &format!("New expiration time is more than {MAX_TIMEOUT_S} seconds away."),
        ));
    }
    // The box's own deadline moves with it, rounded up to a whole second, so the box outlives the
    // record by less than a second and never ends before it.
    let secs = (at_ms - now).div_ceil(1000).max(1).to_string();
    let (code, _, err) = kern(srv, &["update", "--timeout", &secs, &s.boxname]);
    if code != 0 {
        return Done::Resp(http::err(
            500,
            "KERN::SANDBOX_RENEW_FAILED",
            &kern_error(&err),
        ));
    }
    srv.store.update(id, |r| r.expires_ms = Some(at_ms));
    Done::Resp(Resp::json(
        200,
        format!("{{\"expiresAt\":{}}}", json_str(&rfc3339_ms(at_ms))),
    ))
}

fn endpoint(srv: &Arc<Server>, req: &Req, id: &str, port: &str) -> Done {
    let Ok(p) = port.parse::<u16>() else {
        return Done::Resp(http::err(
            400,
            "KERN::INVALID_PORT",
            "port must be between 1 and 65535",
        ));
    };
    if p == 0 {
        return Done::Resp(http::err(
            400,
            "KERN::INVALID_PORT",
            "port must be between 1 and 65535",
        ));
    }
    let Some(s) = lookup(srv, id) else {
        return not_found(id);
    };
    if let Some(e) = req.param("expires") {
        if e.is_empty() || e.len() > 20 || !e.bytes().all(|b| b.is_ascii_digit()) {
            return bad("expires must be a decimal number of seconds since the epoch");
        }
    }
    // The sandbox's HTTP port, asked for without the server proxy: a direct address with no
    // header, as OpenSandbox's Docker backend publishes it (see `proxy::direct_endpoint`).
    let server_proxy = req
        .param("use_server_proxy")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if p == DIRECT_PORT && !server_proxy {
        return match super::proxy::direct_endpoint(srv, &s, p) {
            Ok(addr) => Done::Resp(Resp::json(
                200,
                format!("{{\"endpoint\":{},\"headers\":{{}}}}", json_str(&addr)),
            )),
            Err(e) => Done::Resp(http::err(
                500,
                "KERN::SANDBOX_PORT_UNREACHABLE",
                &format!("cannot open a direct address for port {p}: {e}"),
            )),
        };
    }
    Done::Resp(Resp::json(
        200,
        format!(
            "{{\"endpoint\":{},\"headers\":{{\"X-EXECD-ACCESS-TOKEN\":{}}}}}",
            json_str(&format!("{}/sandboxes/{}/proxy/{p}", srv.authority, s.id)),
            json_str(&s.token)
        ),
    ))
}

/// The one sandbox port OpenSandbox's Docker backend publishes directly (its HTTP port).
const DIRECT_PORT: u16 = 8080;

// ---------------------------------------------------------------------------------------------
// Diagnostics.

/// A container-style id for a box (64 hex), stable for its name: the identifier a Docker-shaped
/// diagnostics client reads, `runtime: kern` beside it saying what answered.
fn box_id(name: &str) -> String {
    let mut h: [u64; 4] = [
        0xcbf2_9ce4_8422_2325,
        0x1000_0000_01b3,
        0x9e37_79b9_7f4a_7c15,
        0x2545_f491_4f6c_dd1d,
    ];
    for (i, b) in name.bytes().enumerate() {
        let k = i % 4;
        h[k] ^= u64::from(b);
        h[k] = h[k].wrapping_mul(0x0100_0000_01b3).rotate_left(13) ^ h[(k + 1) % 4];
    }
    h.iter().map(|x| format!("{x:016x}")).collect()
}

/// The diagnostics of a sandbox. `backendType` is `docker`: the Docker-shaped backend this protocol
/// knows (container id and name), which kern also answers through `compat docker`; the identifiers
/// carry `runtime: kern` and the box's pid, so no reader mistakes what runs it.
fn diagnostics(srv: &Arc<Server>, req: &Req, id: &str, what: &str) -> Done {
    let Some(s) = lookup(srv, id) else {
        return not_found(id);
    };
    let all = boxes(srv);
    let b = all.get(&s.boxname);
    let (state, _, _) = classify(b);
    // `{sandboxId, kind, scope, delivery, contentType, content, truncated}`: the content inline,
    // as OpenSandbox's Docker backend delivers it.
    let content = |kind: &str, scope: &str, text: &str, truncated: bool| {
        Done::Resp(Resp::json(
            200,
            format!(
                "{{\"sandboxId\":{},\"kind\":\"{kind}\",\"scope\":{},\"delivery\":\"inline\",\"contentType\":\"text/plain; charset=utf-8\",\"content\":{},\"truncated\":{truncated}}}",
                json_str(&s.id),
                json_str(scope),
                json_str(text)
            ),
        ))
    };
    let unsupported = |scope: &str, supported: &str| {
        Done::Resp(http::err(
            400,
            "DIAGNOSTICS_SCOPE_UNSUPPORTED",
            &format!("scope {scope:?} is not supported; supported scopes: {supported}"),
        ))
    };
    match what {
        "context" => Done::Resp(Resp::json(
            200,
            format!(
                "{{\"sandboxId\":{},\"state\":\"{state}\",\"backendType\":\"docker\",\"backendIdentifiers\":{{\"containerId\":{},\"containerName\":{},\"runtime\":\"kern\",\"pid\":\"{}\"}}}}",
                json_str(&s.id),
                json_str(&box_id(&s.boxname)),
                json_str(&s.boxname),
                b.map_or(0, |b| b.pid)
            ),
        )),
        "logs" => {
            let scope = req.param("scope").unwrap_or("container");
            if !matches!(scope, "container" | "all") {
                return unsupported(scope, "container, all");
            }
            // The last 100 lines, as OpenSandbox's Docker backend keeps them.
            let (_, out, err) = kern(srv, &["logs", "--tail", "100", &s.boxname]);
            let mut text = out;
            text.push_str(&err);
            content("logs", scope, &text, false)
        }
        "events" => {
            let scope = req.param("scope").unwrap_or("runtime");
            if !matches!(scope, "runtime" | "all") {
                return unsupported(scope, "runtime, all");
            }
            let mut lines = vec![format!(
                "{} created box={} image={}",
                rfc3339_ms(s.created_ms),
                s.boxname,
                s.image.as_deref().unwrap_or("")
            )];
            if s.transition_ms > s.created_ms {
                lines.push(format!("{} state={state}", rfc3339_ms(s.transition_ms)));
            }
            if let Some(b) = b {
                if let Some(c) = b.exit_code {
                    lines.push(format!("exited code={c}"));
                }
            }
            content("events", scope, &lines.join("\n"), false)
        }
        _ => Done::Resp(http::err(404, "SANDBOX::NOT_FOUND", "no such diagnostic")),
    }
}

// ---------------------------------------------------------------------------------------------
// Snapshots: `kern commit`.

fn snap_not_found(id: &str) -> Done {
    Done::Resp(http::err(
        404,
        "SNAPSHOT::NOT_FOUND",
        &format!("Snapshot {id} not found"),
    ))
}

fn snapshot_create(srv: &Arc<Server>, id: &str, body: &mut Body<'_>) -> Done {
    let v = match json_body(body) {
        Ok(v) => v,
        Err(d) => return d,
    };
    if let Some(obj) = v.as_object() {
        if let Some((k, _)) = obj.iter().find(|(k, _)| k != "name" && k != "mode") {
            return bad(&format!("unknown field {k:?}"));
        }
    }
    let mode = v.get("mode").and_then(Value::as_str).unwrap_or("full");
    if !matches!(mode, "full" | "rootfsOnly") {
        return bad("mode must be full or rootfsOnly");
    }
    let name = v.get("name").and_then(Value::as_str).map(str::to_string);
    if name.as_deref() == Some("") {
        return bad("name must not be empty");
    }
    let Some(s) = lookup(srv, id) else {
        return not_found(id);
    };
    let sid = super::uuid4();
    let image = format!("opensandbox-snapshot:{}", sid.replace('-', ""));
    let now = now_ms();
    let snap = Snap {
        id: sid.clone(),
        sandbox_id: s.id.clone(),
        name,
        mode: mode.to_string(),
        state: "Creating".into(),
        reason: None,
        message: None,
        created_ms: now,
        transition_ms: now,
        image: image.clone(),
        entrypoint: s.entrypoint.clone(),
        env: s.env.clone(),
    };
    srv.store.put_snap(snap.clone());
    let srv2 = Arc::clone(srv);
    let boxname = s.boxname.clone();
    let spawned = std::thread::Builder::new()
        .name("osb-snapshot".into())
        .spawn(move || {
            let (code, _, err) = kern(&srv2, &["commit", &boxname, &image]);
            let mut done = snap;
            done.transition_ms = now_ms();
            if code == 0 {
                done.state = "Ready".into();
                done.reason = Some("SNAPSHOT_READY".into());
            } else {
                done.state = "Failed".into();
                done.reason = Some("SNAPSHOT_COMMIT_FAILED".into());
                done.message = Some(kern_error(&err));
            }
            // A snapshot deleted while it was being taken stays deleted.
            if srv2.store.snap(&done.id).is_some() {
                srv2.store.put_snap(done);
            } else if code == 0 {
                let _ = kern(&srv2, &["rmi", &image]);
            }
        });
    if spawned.is_err() {
        return Done::Resp(http::err(
            500,
            "SANDBOX::INTERNAL_ERROR",
            "cannot start the snapshot",
        ));
    }
    match srv.store.snap(&sid) {
        Some(s) => Done::Resp(Resp::json(202, s.to_api())),
        None => snap_not_found(&sid),
    }
}

fn snapshot_list(srv: &Arc<Server>, req: &Req) -> Done {
    let page = req
        .param("page")
        .and_then(|p| p.parse::<u64>().ok())
        .filter(|p| *p >= 1)
        .unwrap_or(1);
    let size = req
        .param("pageSize")
        .and_then(|p| p.parse::<u64>().ok())
        .filter(|p| (1..=1000).contains(p))
        .unwrap_or(20);
    let states: Vec<String> = req
        .params("state")
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let items: Vec<String> = srv
        .store
        .snaps()
        .into_iter()
        .filter(|s| req.param("sandboxId").is_none_or(|w| w == s.sandbox_id))
        .filter(|s| {
            req.param("name")
                .is_none_or(|w| s.name.as_deref() == Some(w))
        })
        .filter(|s| states.is_empty() || states.contains(&s.state.to_ascii_lowercase()))
        .map(|s| s.to_api())
        .collect();
    Done::Resp(Resp::json(200, page_json(items, page, size)))
}

fn snapshot_delete(srv: &Arc<Server>, sid: &str) -> Done {
    let Some(s) = srv.store.snap(sid) else {
        return snap_not_found(sid);
    };
    srv.store.remove_snap(sid);
    if s.state == "Ready" {
        let _ = kern(srv, &["rmi", &s.image]);
    }
    Done::Resp(Resp::empty(204))
}

// ---------------------------------------------------------------------------------------------
// Templates: an image pulled ahead, started from with its own defaults.

fn tmpl_not_found(id: &str) -> Done {
    Done::Resp(http::err(
        404,
        "KERN::TEMPLATE_NOT_FOUND",
        &format!("Template {id} not found"),
    ))
}

fn template_create(srv: &Arc<Server>, body: &mut Body<'_>) -> Done {
    let v = match json_body(body) {
        Ok(v) => v,
        Err(d) => return d,
    };
    let Some(image) = v
        .get("image")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return bad("image is required");
    };
    let Some(publish) = v
        .get("publish")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return bad("publish is required");
    };
    if let Some(f) = v.get("format").and_then(Value::as_str) {
        if !matches!(f, "native" | "overlaybd") {
            return bad("format must be native or overlaybd");
        }
    }
    let tid = format!("tmpl-{}", super::random_hex(8));
    let now = now_ms();
    let mut spec = v.clone();
    if let Value::Obj(m) = &mut spec {
        m.retain(|(k, _)| k != "status");
    }
    let t = Tmpl {
        id: tid.clone(),
        spec: to_json(&spec),
        image: image.to_string(),
        entrypoint: strings_of(v.get("entrypoint")),
        env: pairs_of(v.get("env")),
        limits: pairs_of(v.get("resourceLimits")),
        metadata: pairs_of(v.get("metadata")),
        phase: "Building".into(),
        manifest_ref: None,
        message: None,
        created_ms: now,
        updated_ms: now,
    };
    srv.store.put_tmpl(t.clone());
    // The build: pull the image (kern's cache is what a sandbox from the template starts from),
    // then tag it under the published name, so the manifest it names exists here.
    let srv2 = Arc::clone(srv);
    let publish = publish.to_string();
    let spawned = std::thread::Builder::new()
        .name("osb-template".into())
        .spawn(move || {
            let mut done = t;
            let (code, _, err) = kern(&srv2, &["pull", &done.image]);
            let (code, err) = if code == 0 {
                let (c, _, e) = kern(&srv2, &["tag", &done.image, &publish]);
                (c, e)
            } else {
                (code, err)
            };
            done.updated_ms = now_ms();
            if code == 0 {
                done.phase = "Succeeded".into();
                done.manifest_ref = Some(publish);
            } else {
                done.phase = "Failed".into();
                done.message = Some(kern_error(&err));
            }
            if srv2.store.tmpl(&done.id).is_some() {
                srv2.store.put_tmpl(done);
            }
        });
    if spawned.is_err() {
        return Done::Resp(http::err(
            500,
            "SANDBOX::INTERNAL_ERROR",
            "cannot start the build",
        ));
    }
    match srv.store.tmpl(&tid) {
        Some(t) => Done::Resp(Resp::json(201, t.to_api())),
        None => tmpl_not_found(&tid),
    }
}

fn template_list(srv: &Arc<Server>, req: &Req) -> Done {
    let page = req
        .param("page")
        .and_then(|p| p.parse::<u64>().ok())
        .filter(|p| *p >= 1)
        .unwrap_or(1);
    let size = req
        .param("pageSize")
        .and_then(|p| p.parse::<u64>().ok())
        .filter(|p| (1..=1000).contains(p))
        .unwrap_or(20);
    let want: Vec<(String, String)> = req
        .param("metadata")
        .map(|m| {
            m.split('&')
                .filter(|kv| !kv.is_empty())
                .map(|kv| {
                    let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                    (http::decode(k, true), http::decode(v, true))
                })
                .collect()
        })
        .unwrap_or_default();
    let items: Vec<String> = srv
        .store
        .tmpls()
        .into_iter()
        .filter(|t| {
            want.iter()
                .all(|(k, v)| t.metadata.iter().any(|(mk, mv)| mk == k && mv == v))
        })
        .map(|t| t.to_api())
        .collect();
    Done::Resp(Resp::json(200, page_json(items, page, size)))
}

fn template_delete(srv: &Arc<Server>, tid: &str) -> Done {
    if srv.store.tmpl(tid).is_none() {
        return tmpl_not_found(tid);
    }
    srv.store.remove_tmpl(tid);
    Done::Resp(Resp::empty(204))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantities_read_as_kubernetes_writes_them() {
        assert_eq!(quantity_bytes("2Gi"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(quantity_bytes("512Mi"), Some(512 * 1024 * 1024));
        assert_eq!(quantity_bytes("1G"), Some(1_000_000_000));
        assert_eq!(quantity_bytes("100"), Some(100));
        assert_eq!(quantity_bytes("2Xi"), None);
        assert_eq!(cpu_cores("500m"), Some(0.5));
        assert_eq!(cpu_cores("2"), Some(2.0));
        assert_eq!(cpu_cores("0"), None);
    }

    #[test]
    fn a_page_says_whether_another_follows() {
        let items: Vec<String> = (0..5).map(|i| i.to_string()).collect();
        let p = page_json(items.clone(), 1, 2);
        assert!(
            p.contains("\"items\":[0,1]") && p.contains("\"hasNextPage\":true"),
            "{p}"
        );
        let p = page_json(items, 3, 2);
        assert!(
            p.contains("\"items\":[4]") && p.contains("\"hasNextPage\":false"),
            "{p}"
        );
    }

    #[test]
    fn label_keys_follow_the_kubernetes_rule() {
        assert!(valid_label_key("team"));
        assert!(valid_label_key("example.com/team-a"));
        assert!(!valid_label_key("-x"));
        assert!(!valid_label_key(""));
        assert!(!valid_label_key("a b"));
    }
}
