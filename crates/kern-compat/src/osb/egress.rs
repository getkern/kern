//! Network policy and credential vault: the lifecycle's `/sandboxes/<id>/networkpolicy` and
//! `/sandboxes/<id>/credential-vault`, and the egress sidecar port (`/proxy/18080/policy`,
//! `/proxy/18080/credential-vault`) the SDK reaches directly. Both are kern's egress proxy
//! (`--egress-allow`, `--egress-deny`, `--egress-secret`), its lists replaced while the box runs
//! (`kern __egress-set`).
//!
//! A sandbox created with a `networkPolicy` (or `credentialProxy.enabled`) has the proxy; one
//! created without has the box's ordinary network, which no rule list governs, and answers these
//! endpoints `409` saying so.
//!
//! The vault's bindings become header rules: `bearer` is `Authorization: Bearer <value>`, `basic`
//! is `Authorization: Basic <base64>`, `apiKey` is the named header, one `customHeaders` entry is
//! that header, `passthrough` only opens the host. The box never holds a value: the proxy adds it
//! on the way out and scrubs it from the answer, as `--egress-secret` does. What kern's proxy does
//! not do is refused with the reason rather than accepted and ignored: substitutions into the
//! path, query or body, more than one header per host, method or path matching, an `exchange`
//! credential source, port-scoped rules.

use super::http::{self, Body, Resp};
use super::lifecycle::{json_body, lookup};
use super::store::{to_json, Sbx};
use super::{Done, Server};
use kern_common::json::{self, Value};
use kern_common::json_str;
use std::io::Write;
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Arc;

/// The allow entry a "deny everything" policy is written as: a name in the `.invalid` TLD
/// (RFC 2606) never resolves, so it opens nothing, and the proxy stays there for a later change.
pub(crate) const DENY_ALL_ENTRY: &str = "kern-no-egress.invalid";

fn conflict(msg: &str) -> Done {
    Done::Resp(http::err(409, "KERN::EGRESS_NOT_ENABLED", msg))
}

fn not_enabled(id: &str) -> Done {
    conflict(&format!(
        "sandbox {id} was created without a networkPolicy or credentialProxy: its network is the box's own and has no egress proxy to change"
    ))
}

/// The rules of a policy object, in order.
fn rules_of(p: &Value) -> Vec<Value> {
    p.get("egress")
        .and_then(Value::as_array)
        .map(<[Value]>::to_vec)
        .unwrap_or_default()
}

fn default_of(p: &Value) -> String {
    p.get("defaultAction")
        .and_then(Value::as_str)
        .unwrap_or("deny")
        .to_string()
}

fn policy_obj(default: &str, rules: &[Value]) -> Value {
    Value::Obj(vec![
        ("defaultAction".into(), Value::Str(default.into())),
        ("egress".into(), Value::Arr(rules.to_vec())),
    ])
}

fn target_of(r: &Value) -> String {
    r.get("target")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// A rule's port scope, sorted (empty: every port).
fn ports_of(r: &Value) -> Vec<u16> {
    let mut p: Vec<u16> = r
        .get("ports")
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_i64)
        .filter_map(|x| u16::try_from(x).ok())
        .collect();
    p.sort_unstable();
    p.dedup();
    p
}

/// OpenSandbox's `mergeKey`: the target, and the port scope when there is one.
fn merge_key(r: &Value) -> String {
    let p = ports_of(r);
    if p.is_empty() {
        target_of(r)
    } else {
        let ps: Vec<String> = p.iter().map(u16::to_string).collect();
        format!("{}|ports={}", target_of(r), ps.join(","))
    }
}

fn is_address(t: &str) -> bool {
    let t = t.trim_start_matches('[').trim_end_matches(']');
    let host = t.split('/').next().unwrap_or(t);
    host.parse::<std::net::IpAddr>().is_ok()
}

fn check_rules(rules: &[Value]) -> Result<(), String> {
    for r in rules {
        match r.get("action").and_then(Value::as_str) {
            Some("allow" | "deny") => {}
            other => {
                return Err(format!(
                    "a rule's action must be allow or deny, not {other:?}"
                ))
            }
        }
        let t = target_of(r);
        if let Some(ports) = r.get("ports").filter(|p| !p.is_null()) {
            let list = ports.as_array().unwrap_or_default();
            if list.is_empty() || list.len() > 256 {
                return Err("ports must list 1 to 256 ports".into());
            }
            if list
                .iter()
                .any(|x| x.as_i64().is_none_or(|n| !(1..=65535).contains(&n)))
            {
                return Err("a port must be between 1 and 65535".into());
            }
            if !t.is_empty() && !is_address(&t) {
                return Err(format!(
                    "egress target {t:?}: ports are not supported for domain targets yet"
                ));
            }
        } else if t.is_empty() {
            return Err("a rule needs a target or ports".into());
        }
    }
    Ok(())
}

/// `allow_all`, `deny_all` or `enforcing`, as OpenSandbox's egress names a policy.
fn mode_of(default: &str, rules: &[Value]) -> &'static str {
    match (default, rules.is_empty()) {
        ("allow", true) => "allow_all",
        ("deny", true) => "deny_all",
        _ => "enforcing",
    }
}

/// The lists kern's proxy takes for a policy, the vault's hosts opened.
fn lists_of(default: &str, rules: &[Value], vault_hosts: &[String]) -> (Vec<String>, Vec<String>) {
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    for r in rules {
        let t = target_of(r);
        let t = t.strip_prefix("*.").unwrap_or(&t).to_string();
        let ports = ports_of(r);
        // kern's entry: `target`, `target@443|80` (an address with a port scope), `*@443` (ports
        // alone).
        let entry = if ports.is_empty() {
            t
        } else {
            let ps: Vec<String> = ports.iter().map(u16::to_string).collect();
            format!("{}@{}", if t.is_empty() { "*" } else { &t }, ps.join("|"))
        };
        if r.get("action").and_then(Value::as_str) == Some("allow") {
            allow.push(entry);
        } else {
            deny.push(entry);
        }
    }
    if default == "allow" {
        allow = vec!["*".into()];
    }
    for h in vault_hosts {
        if !allow.contains(h) && !allow.iter().any(|a| a == "*") {
            allow.push(h.clone());
        }
    }
    if allow.is_empty() {
        allow.push(DENY_ALL_ENTRY.into());
    }
    (allow, deny)
}

/// Run `kern __egress-set <box>` with `request`; `Err(message)` when it refused.
fn egress_set(srv: &Server, s: &Sbx, request: &str) -> Result<(), String> {
    let child = Command::new(&srv.cfg.kern)
        .args(["__egress-set", &s.boxname])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = child.map_err(|e| e.to_string())?;
    if let Some(mut i) = child.stdin.take() {
        let _ = i.write_all(request.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Err(json::parse(text.trim())
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| text.trim().to_string()))
}

/// A policy's rules checked as OpenSandbox checks them (for create).
pub(crate) fn check_policy(p: &Value) -> Result<(), String> {
    check_rules(&rules_of(p))
}

/// kern's allow and deny lists for a policy's rules alone (for create; the default action is the
/// caller's).
pub(crate) fn lists_for(p: &Value) -> (Vec<String>, Vec<String>) {
    let (allow, deny) = lists_of("deny", &rules_of(p), &[]);
    (
        allow.into_iter().filter(|a| a != DENY_ALL_ENTRY).collect(),
        deny,
    )
}

/// Apply `policy` (and the vault in the record) to the running box.
fn apply(srv: &Server, s: &Sbx, policy: &Value, vault: Option<&Value>) -> Result<(), String> {
    let rules = rules_of(policy);
    check_rules(&rules)?;
    let (secrets, hosts) = match vault {
        Some(v) => secrets_of(v)?,
        None => (Vec::new(), Vec::new()),
    };
    let (allow, deny) = lists_of(&default_of(policy), &rules, &hosts);
    let strs = |v: &[String]| {
        let inner: Vec<String> = v.iter().map(|x| json_str(x)).collect();
        format!("[{}]", inner.join(","))
    };
    let mut req = format!("{{\"allow\":{},\"deny\":{}", strs(&allow), strs(&deny));
    req.push_str(&format!(",\"secrets\":[{}]}}", secrets.join(",")));
    egress_set(srv, s, &req)
}

fn status_json(policy: &Value, with_policy: bool) -> String {
    let rules = rules_of(policy);
    let default = default_of(policy);
    let mut o = format!(
        "{{\"status\":\"ok\",\"mode\":\"{}\",\"enforcementMode\":\"proxy\"",
        mode_of(&default, &rules)
    );
    if with_policy {
        o.push_str(&format!(",\"policy\":{}", to_json(policy)));
    }
    o.push('}');
    o
}

fn current_policy(s: &Sbx) -> Option<Value> {
    s.policy.as_deref().and_then(|p| json::parse(p).ok())
}

fn current_vault(s: &Sbx) -> Option<Value> {
    s.vault.as_deref().and_then(|p| json::parse(p).ok())
}

/// One policy operation, shared by the lifecycle route and the sidecar route.
fn policy_op(srv: &Arc<Server>, method: &str, s: &Sbx, body: &mut Body<'_>, sidecar: bool) -> Done {
    let Some(cur) = current_policy(s) else {
        return not_enabled(&s.id);
    };
    let bad = |m: &str| -> Done {
        if sidecar {
            Done::Resp(Resp::text(400, format!("{m}\n").into_bytes()))
        } else {
            Done::Resp(http::err(400, "SANDBOX::INVALID_PARAMETER", m))
        }
    };
    let next = match method {
        "GET" => return Done::Resp(Resp::json(200, status_json(&cur, true))),
        "PUT" | "POST" => {
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            if v.as_object().is_none() {
                return bad("the body must be a NetworkPolicy object");
            }
            let d = default_of(&v);
            if !matches!(d.as_str(), "allow" | "deny") {
                return bad("defaultAction must be allow or deny");
            }
            policy_obj(&d, &rules_of(&v))
        }
        "PATCH" => {
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            let Some(add) = v.as_array() else {
                return bad("invalid patch rules: the body must be an array of rules");
            };
            if add.is_empty() {
                return bad("invalid patch rules: empty array");
            }
            let keys: Vec<String> = add.iter().map(merge_key).collect();
            let mut merged: Vec<Value> = Vec::new();
            let mut seen = Vec::new();
            for r in add {
                let k = merge_key(r);
                if !seen.contains(&k) {
                    seen.push(k);
                    merged.push(r.clone());
                }
            }
            for r in rules_of(&cur) {
                if !keys.contains(&merge_key(&r)) {
                    merged.push(r);
                }
            }
            policy_obj(&default_of(&cur), &merged)
        }
        "DELETE" => {
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            let Some(targets) = v.as_array() else {
                return bad("the body must be an array of targets");
            };
            if targets.is_empty() {
                return bad("empty array");
            }
            let drop: Vec<String> = targets
                .iter()
                .filter_map(Value::as_str)
                .map(|t| t.trim().to_ascii_lowercase())
                .collect();
            let kept: Vec<Value> = rules_of(&cur)
                .into_iter()
                .filter(|r| !drop.contains(&target_of(r)))
                .collect();
            policy_obj(&default_of(&cur), &kept)
        }
        _ => {
            return Done::Resp(http::err(
                405,
                "SANDBOX::METHOD_NOT_ALLOWED",
                "method not allowed",
            ))
        }
    };
    if let Err(e) = apply(srv, s, &next, current_vault(s).as_ref()) {
        return bad(&e);
    }
    srv.store.update(&s.id, |r| r.policy = Some(to_json(&next)));
    Done::Resp(Resp::json(
        200,
        status_json(&next, !sidecar || method != "PATCH"),
    ))
}

/// `/v1/sandboxes/<id>/networkpolicy`.
pub(crate) fn policy_route(srv: &Arc<Server>, method: &str, id: &str, body: &mut Body<'_>) -> Done {
    let Some(s) = lookup(srv, id) else {
        return Done::Resp(http::err(
            404,
            "KERN::SANDBOX_NOT_FOUND",
            &format!("Sandbox {id} not found"),
        ));
    };
    policy_op(srv, method, &s, body, false)
}

/// The egress sidecar the SDK reaches at the endpoint of port 18080.
pub(crate) fn egress_route(
    srv: &Arc<Server>,
    req: &super::http::Req,
    body: &mut Body<'_>,
    _w: &mut TcpStream,
    id: &str,
    rest: &[&str],
) -> Done {
    let Some(s) = lookup(srv, id) else {
        return Done::Resp(http::err(
            404,
            "KERN::SANDBOX_NOT_FOUND",
            &format!("Sandbox {id} not found"),
        ));
    };
    let ok = req
        .header("x-execd-access-token")
        .or_else(|| req.header("opensandbox-egress-auth"))
        .is_some_and(|t| super::same_secret(t, &s.token))
        || req
            .header("open-sandbox-api-key")
            .is_some_and(|k| super::same_secret(k, &srv.cfg.api_key));
    if !ok {
        return Done::Resp(Resp::text(401, b"unauthorized\n".to_vec()));
    }
    match rest {
        ["policy"] => policy_op(srv, &req.method, &s, body, true),
        ["healthz"] => Done::Resp(Resp::text(200, b"ok".to_vec())),
        ["credential-vault", tail @ ..] => vault_op(srv, &req.method, &s, tail, body),
        _ => Done::Resp(Resp::text(404, b"404 page not found\n".to_vec())),
    }
}

// ---------------------------------------------------------------------------------------------
// The credential vault.

/// The vault record: `{"revision":n,"credentials":[{name,sourceType,value,revision}],
/// "bindings":[{name,match,auth,revision}]}`. Values stay in the server's record (0600, this
/// user's runtime directory) and in the proxy; no answer carries one.
fn vault_state_json(v: &Value) -> String {
    let rev = v.get("revision").and_then(Value::as_i64).unwrap_or(1);
    let creds: Vec<String> = v
        .get("credentials")
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .map(cred_meta)
        .collect();
    let binds: Vec<String> = v
        .get("bindings")
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .map(binding_meta)
        .collect();
    format!(
        "{{\"revision\":{rev},\"credentials\":[{}],\"bindings\":[{}]}}",
        creds.join(","),
        binds.join(",")
    )
}

fn cred_meta(c: &Value) -> String {
    format!(
        "{{\"name\":{},\"sourceType\":{},\"revision\":{}}}",
        json_str(c.get("name").and_then(Value::as_str).unwrap_or("")),
        json_str(
            c.get("sourceType")
                .and_then(Value::as_str)
                .unwrap_or("inline")
        ),
        c.get("revision").and_then(Value::as_i64).unwrap_or(1)
    )
}

fn binding_meta(b: &Value) -> String {
    let auth = b.get("auth").cloned().unwrap_or(Value::Obj(Vec::new()));
    let mut a = format!(
        "{{\"type\":{}",
        json_str(auth.get("type").and_then(Value::as_str).unwrap_or(""))
    );
    if let Some(n) = auth.get("name").and_then(Value::as_str) {
        a.push_str(&format!(",\"name\":{}", json_str(n)));
    }
    if let Some(c) = auth.get("credential").and_then(Value::as_str) {
        a.push_str(&format!(",\"credential\":{}", json_str(c)));
    }
    a.push('}');
    format!(
        "{{\"name\":{},\"revision\":{},\"match\":{},\"auth\":{a}}}",
        json_str(b.get("name").and_then(Value::as_str).unwrap_or("")),
        b.get("revision").and_then(Value::as_i64).unwrap_or(1),
        to_json(b.get("match").unwrap_or(&Value::Obj(Vec::new())))
    )
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// The proxy's header rules and the hosts they open, from a vault. Refuses what kern's proxy does
/// not do.
fn secrets_of(v: &Value) -> Result<(Vec<String>, Vec<String>), String> {
    let creds = v
        .get("credentials")
        .and_then(Value::as_array)
        .unwrap_or_default();
    let value_of = |name: &str| -> Result<String, String> {
        let c = creds
            .iter()
            .find(|c| c.get("name").and_then(Value::as_str) == Some(name))
            .ok_or_else(|| format!("binding references unknown credential {name:?}"))?;
        c.get("value")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("credential {name:?} has no value"))
    };
    let mut rules = Vec::new();
    let mut hosts = Vec::new();
    let mut per_host: Vec<String> = Vec::new();
    for b in v
        .get("bindings")
        .and_then(Value::as_array)
        .unwrap_or_default()
    {
        let name = b.get("name").and_then(Value::as_str).unwrap_or("");
        let m = b.get("match").cloned().unwrap_or(Value::Null);
        let auth = b.get("auth").cloned().unwrap_or(Value::Null);
        if auth
            .get("substitutions")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            return Err(format!("binding {name:?}: substitutions into the path, query or body are not supported by kern's egress proxy, which adds headers"));
        }
        let default_methods = ["GET", "POST", "PUT", "PATCH", "DELETE"];
        if let Some(ms) = m.get("methods").and_then(Value::as_array) {
            let given: Vec<&str> = ms.iter().filter_map(Value::as_str).collect();
            if !given.is_empty() && !default_methods.iter().all(|d| given.contains(d)) {
                return Err(format!("binding {name:?}: matching by method is not supported; kern adds the header to every request to the host"));
            }
        }
        if let Some(ps) = m.get("paths").and_then(Value::as_array) {
            let given: Vec<&str> = ps.iter().filter_map(Value::as_str).collect();
            if !given.is_empty() && given != ["/*"] {
                return Err(format!("binding {name:?}: matching by path is not supported; kern adds the header to every request to the host"));
            }
        }
        let bhosts: Vec<String> = m
            .get("hosts")
            .and_then(Value::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(Value::as_str)
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        if bhosts.is_empty() {
            return Err(format!(
                "binding {name:?}: match.hosts must name at least one host"
            ));
        }
        let kind = auth.get("type").and_then(Value::as_str).unwrap_or("");
        let headers: Vec<(String, String, String)> = match kind {
            "bearer" => {
                let c = value_of(auth.get("credential").and_then(Value::as_str).unwrap_or(""))?;
                vec![("Authorization".into(), format!("Bearer {c}"), c)]
            }
            "basic" => {
                let c = value_of(auth.get("credential").and_then(Value::as_str).unwrap_or(""))?;
                let b64 = base64(c.as_bytes());
                vec![("Authorization".into(), format!("Basic {b64}"), b64)]
            }
            "apiKey" => {
                let c = value_of(auth.get("credential").and_then(Value::as_str).unwrap_or(""))?;
                let h = auth
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("X-API-Key");
                vec![(h.to_string(), c.clone(), c)]
            }
            "customHeaders" => {
                let mut out = Vec::new();
                for e in auth
                    .get("headers")
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                {
                    let h = e.get("name").and_then(Value::as_str).unwrap_or("");
                    let c = value_of(e.get("credential").and_then(Value::as_str).unwrap_or(""))?;
                    out.push((h.to_string(), c.clone(), c));
                }
                out
            }
            "passthrough" => Vec::new(),
            other => {
                return Err(format!(
                    "binding {name:?}: auth type {other:?} is not one kern knows"
                ))
            }
        };
        if headers.len() > 1 {
            return Err(format!(
                "binding {name:?}: kern's egress proxy adds one header per host"
            ));
        }
        for h in &bhosts {
            let host = h.strip_prefix("*.").unwrap_or(h).to_string();
            if h.starts_with("*.") && !headers.is_empty() {
                return Err(format!(
                    "binding {name:?}: a key is added for an exact host, not {h:?}"
                ));
            }
            if !hosts.contains(&host) {
                hosts.push(host.clone());
            }
            if let Some((hn, val, sec)) = headers.first() {
                if per_host.contains(&host) {
                    return Err(format!("host {host:?} has a header from two bindings; kern's egress proxy adds one header per host"));
                }
                per_host.push(host.clone());
                rules.push(format!(
                    "{{\"host\":{},\"header\":{},\"value\":{},\"secret\":{}}}",
                    json_str(&host),
                    json_str(hn),
                    json_str(val),
                    json_str(sec)
                ));
            }
        }
    }
    Ok((rules, hosts))
}

/// A credential as sent, checked and given its revision.
fn checked_credential(c: &Value, rev: i64) -> Result<Value, String> {
    let name = c.get("name").and_then(Value::as_str).unwrap_or("");
    if name.is_empty() {
        return Err("a credential needs a name".into());
    }
    let src = c.get("source").cloned().unwrap_or(Value::Null);
    match src.get("type").and_then(Value::as_str) {
        Some("inline") => {}
        Some("exchange") => {
            return Err(format!("credential {name:?}: an exchange source (a token fetched from an endpoint) is not supported; give the value inline"))
        }
        other => return Err(format!("credential {name:?}: source.type must be inline, not {other:?}")),
    }
    let value = src.get("value").and_then(Value::as_str).unwrap_or("");
    if value.is_empty() {
        return Err(format!("credential {name:?}: source.value is required"));
    }
    Ok(Value::Obj(vec![
        ("name".into(), Value::Str(name.into())),
        ("sourceType".into(), Value::Str("inline".into())),
        ("value".into(), Value::Str(value.into())),
        ("revision".into(), Value::Num(rev.to_string())),
    ]))
}

fn checked_binding(b: &Value, rev: i64) -> Result<Value, String> {
    let name = b.get("name").and_then(Value::as_str).unwrap_or("");
    if name.is_empty() {
        return Err("a binding needs a name".into());
    }
    if b.get("match").and_then(|m| m.get("hosts")).is_none() {
        return Err(format!("binding {name:?}: match.hosts is required"));
    }
    if b.get("auth").is_none() {
        return Err(format!("binding {name:?}: auth is required"));
    }
    let mut out: Vec<(String, Value)> = b
        .as_object()
        .unwrap_or_default()
        .iter()
        .filter(|(k, _)| k == "name" || k == "match" || k == "auth")
        .cloned()
        .collect();
    out.push(("revision".into(), Value::Num(rev.to_string())));
    Ok(Value::Obj(out))
}

fn named<'v>(list: &'v [Value], name: &str) -> Option<&'v Value> {
    list.iter()
        .find(|x| x.get("name").and_then(Value::as_str) == Some(name))
}

/// The lifecycle's `/v1/sandboxes/<id>/credential-vault[/...]`.
pub(crate) fn vault_route(
    srv: &Arc<Server>,
    method: &str,
    id: &str,
    rest: &[&str],
    body: &mut Body<'_>,
) -> Done {
    let Some(s) = lookup(srv, id) else {
        return Done::Resp(http::err(
            404,
            "KERN::SANDBOX_NOT_FOUND",
            &format!("Sandbox {id} not found"),
        ));
    };
    vault_op(srv, method, &s, rest, body)
}

fn vault_op(srv: &Arc<Server>, method: &str, s: &Sbx, rest: &[&str], body: &mut Body<'_>) -> Done {
    let Some(policy) = current_policy(s) else {
        return not_enabled(&s.id);
    };
    let vault = current_vault(s);
    let none = || {
        Done::Resp(http::err(
            404,
            "CREDENTIAL_VAULT::NOT_FOUND",
            "the sandbox has no credential vault",
        ))
    };
    let bad = |m: &str| Done::Resp(http::err(400, "CREDENTIAL_VAULT::INVALID", m));
    match (method, rest) {
        ("GET", []) => match vault {
            Some(v) => Done::Resp(Resp::json(200, vault_state_json(&v))),
            None => none(),
        },
        ("GET", ["credentials"]) => match vault {
            Some(v) => {
                let list: Vec<String> = v
                    .get("credentials")
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                    .iter()
                    .map(cred_meta)
                    .collect();
                Done::Resp(Resp::json(
                    200,
                    format!(
                        "{{\"revision\":{},\"credentials\":[{}]}}",
                        v.get("revision").and_then(Value::as_i64).unwrap_or(1),
                        list.join(",")
                    ),
                ))
            }
            None => none(),
        },
        ("GET", ["credentials", name]) => match vault.as_ref().and_then(|v| {
            v.get("credentials")
                .and_then(Value::as_array)
                .and_then(|l| named(l, name))
                .map(cred_meta)
        }) {
            Some(m) => Done::Resp(Resp::json(200, m)),
            None => Done::Resp(http::err(
                404,
                "CREDENTIAL_VAULT::NOT_FOUND",
                &format!("credential {name} not found"),
            )),
        },
        ("GET", ["bindings"]) => match vault {
            Some(v) => {
                let list: Vec<String> = v
                    .get("bindings")
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                    .iter()
                    .map(binding_meta)
                    .collect();
                Done::Resp(Resp::json(
                    200,
                    format!(
                        "{{\"revision\":{},\"bindings\":[{}]}}",
                        v.get("revision").and_then(Value::as_i64).unwrap_or(1),
                        list.join(",")
                    ),
                ))
            }
            None => none(),
        },
        ("GET", ["bindings", name]) => match vault.as_ref().and_then(|v| {
            v.get("bindings")
                .and_then(Value::as_array)
                .and_then(|l| named(l, name))
                .map(binding_meta)
        }) {
            Some(m) => Done::Resp(Resp::json(200, m)),
            None => Done::Resp(http::err(
                404,
                "CREDENTIAL_VAULT::NOT_FOUND",
                &format!("binding {name} not found"),
            )),
        },
        ("POST", []) => {
            if vault.is_some() {
                return Done::Resp(http::err(
                    409,
                    "CREDENTIAL_VAULT::EXISTS",
                    "the sandbox already has a credential vault; PATCH it",
                ));
            }
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            let mut creds = Vec::new();
            for c in v
                .get("credentials")
                .and_then(Value::as_array)
                .unwrap_or_default()
            {
                match checked_credential(c, 1) {
                    Ok(x) => creds.push(x),
                    Err(e) => return bad(&e),
                }
            }
            let mut binds = Vec::new();
            for b in v
                .get("bindings")
                .and_then(Value::as_array)
                .unwrap_or_default()
            {
                match checked_binding(b, 1) {
                    Ok(x) => binds.push(x),
                    Err(e) => return bad(&e),
                }
            }
            let state = Value::Obj(vec![
                ("revision".into(), Value::Num("1".into())),
                ("credentials".into(), Value::Arr(creds)),
                ("bindings".into(), Value::Arr(binds)),
            ]);
            if let Err(e) = apply(srv, s, &policy, Some(&state)) {
                return bad(&e);
            }
            srv.store.update(&s.id, |r| r.vault = Some(to_json(&state)));
            Done::Resp(Resp::json(201, vault_state_json(&state)))
        }
        ("PATCH", []) => {
            let Some(cur) = vault else {
                return none();
            };
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            let rev = cur.get("revision").and_then(Value::as_i64).unwrap_or(1);
            if let Some(exp) = v.get("expectedRevision").and_then(Value::as_i64) {
                if exp != rev {
                    return Done::Resp(http::err(
                        412,
                        "CREDENTIAL_VAULT::REVISION_MISMATCH",
                        &format!("expected revision {exp}, the vault is at {rev}"),
                    ));
                }
            }
            let next = rev + 1;
            let mut creds: Vec<Value> = cur
                .get("credentials")
                .and_then(Value::as_array)
                .map(<[Value]>::to_vec)
                .unwrap_or_default();
            let mut binds: Vec<Value> = cur
                .get("bindings")
                .and_then(Value::as_array)
                .map(<[Value]>::to_vec)
                .unwrap_or_default();
            let set = |list: &mut Vec<Value>,
                       key: &str,
                       checker: fn(&Value, i64) -> Result<Value, String>|
             -> Result<(), String> {
                let Some(m) = v.get(key) else { return Ok(()) };
                for d in m
                    .get("delete")
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(Value::as_str)
                {
                    if named(list, d).is_none() {
                        return Err(format!("{key}: {d:?} does not exist"));
                    }
                    list.retain(|x| x.get("name").and_then(Value::as_str) != Some(d));
                }
                for a in m.get("add").and_then(Value::as_array).unwrap_or_default() {
                    let x = checker(a, next)?;
                    let n = x
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if named(list, &n).is_some() {
                        return Err(format!("{key}: {n:?} already exists; replace it"));
                    }
                    list.push(x);
                }
                for r in m
                    .get("replace")
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                {
                    let x = checker(r, next)?;
                    let n = x
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if named(list, &n).is_none() {
                        return Err(format!("{key}: {n:?} does not exist; add it"));
                    }
                    list.retain(|y| y.get("name").and_then(Value::as_str) != Some(n.as_str()));
                    list.push(x);
                }
                Ok(())
            };
            if let Err(e) = set(&mut creds, "credentials", checked_credential) {
                return bad(&e);
            }
            if let Err(e) = set(&mut binds, "bindings", checked_binding) {
                return bad(&e);
            }
            let state = Value::Obj(vec![
                ("revision".into(), Value::Num(next.to_string())),
                ("credentials".into(), Value::Arr(creds)),
                ("bindings".into(), Value::Arr(binds)),
            ]);
            if let Err(e) = apply(srv, s, &policy, Some(&state)) {
                return bad(&e);
            }
            srv.store.update(&s.id, |r| r.vault = Some(to_json(&state)));
            Done::Resp(Resp::json(200, vault_state_json(&state)))
        }
        ("DELETE", []) => {
            if vault.is_none() {
                return none();
            }
            if let Err(e) = apply(srv, s, &policy, None) {
                return bad(&e);
            }
            srv.store.update(&s.id, |r| r.vault = None);
            Done::Resp(Resp::empty(204))
        }
        _ => Done::Resp(http::err(
            405,
            "SANDBOX::METHOD_NOT_ALLOWED",
            "method not allowed",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_rfc_4648() {
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b"ab"), "YWI=");
    }

    #[test]
    fn a_deny_all_policy_keeps_a_proxy_that_opens_nothing() {
        let (allow, deny) = lists_of("deny", &[], &[]);
        assert_eq!(allow, vec![DENY_ALL_ENTRY.to_string()]);
        assert!(deny.is_empty());
        let (allow, _) = lists_of("allow", &[], &[]);
        assert_eq!(allow, vec!["*".to_string()]);
    }

    #[test]
    fn a_vault_becomes_header_rules() {
        let v = json::parse(
            r#"{"credentials":[{"name":"k","value":"sk-1"}],"bindings":[{"name":"b","match":{"hosts":["api.example.com"]},"auth":{"type":"bearer","credential":"k"}}]}"#,
        )
        .unwrap_or(Value::Null);
        let (rules, hosts) = secrets_of(&v).unwrap_or_default();
        assert_eq!(hosts, vec!["api.example.com"]);
        assert_eq!(rules.len(), 1);
        assert!(
            rules[0].contains("\"value\":\"Bearer sk-1\""),
            "{}",
            rules[0]
        );
    }

    #[test]
    fn what_the_proxy_cannot_do_is_refused() {
        let v = json::parse(
            r#"{"credentials":[{"name":"k","value":"x"}],"bindings":[{"name":"b","match":{"hosts":["h.example"]},"auth":{"type":"bearer","credential":"k","substitutions":[{"credential":"k","placeholder":"X","in":["body"]}]}}]}"#,
        )
        .unwrap_or(Value::Null);
        assert!(secrets_of(&v).is_err());
    }
}
