//! A sandbox's `lifecycle`: what happens to it without a client asking.
//!
//! * `renewalPolicy` (OSEP-0009): every request that reaches the sandbox through this server moves
//!   its expiry to `max(now + extendSeconds, expiresAt)`, at most once a minute.
//! * `idlePolicy` (OSEP-0024): with `idleTimeoutSeconds`, a sandbox that saw no request for that
//!   long is paused (`kern pause`); `activeProbe` asked inside the box can keep it awake; with
//!   `wakeOnAccess` (the default) a request resumes it before it is served.
//! * `preStart`: a command run before the entrypoint at every start of the box; when it fails or
//!   times out, the entrypoint does not run (the sandbox ends `Failed`).
//! * `periodic`: named commands on a cron schedule (five fields, `@hourly`, `@every 30s`), a run
//!   skipped while the previous run of the same hook is still going.
//!
//! OpenSandbox's Docker backend refuses `idlePolicy` and the hooks; kern runs them.

use super::store::Sbx;
use super::{kern, now_ms, Server};
use kern_common::json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The shortest gap between two access renewals of one sandbox (OpenSandbox's
/// `renew_intent.min_interval_seconds` default).
const RENEW_MIN_INTERVAL_MS: u64 = 60_000;

/// A request reached sandbox `id` through this server: wake it if the idle policy paused it, renew
/// it if its renewal policy says so, and reset its idle clock. The wake is done before returning (the
/// request needs the box running); the renewal is not waited for.
pub(crate) fn touch(srv: &Arc<Server>, id: &str) {
    let now = now_ms();
    let Some(s) = srv.store.get(id) else {
        return;
    };
    let mut wake = false;
    let mut renew: Option<u64> = None;
    srv.store.update(id, |r| {
        r.last_access_ms = now;
        if r.idle_paused && r.wake_on_access {
            wake = true;
            r.idle_paused = false;
            r.paused = false;
        }
        if let (Some(ext), Some(exp)) = (r.renew_extend_s, r.expires_ms) {
            if now.saturating_sub(r.last_renew_ms) >= RENEW_MIN_INTERVAL_MS {
                let candidate = now + ext * 1000;
                if candidate > exp {
                    r.last_renew_ms = now;
                    renew = Some(candidate);
                }
            }
        }
    });
    if wake {
        let _ = kern(srv, &["unpause", &s.boxname]);
        srv.store.update(id, |r| r.transition_ms = now_ms());
    }
    if let Some(at) = renew {
        let srv2 = Arc::clone(srv);
        let (id2, boxname) = (s.id.clone(), s.boxname.clone());
        let _ = std::thread::Builder::new()
            .name("osb-renew".into())
            .spawn(move || {
                let secs = at
                    .saturating_sub(now_ms())
                    .div_ceil(1000)
                    .max(1)
                    .to_string();
                let (code, _, _) = kern(&srv2, &["update", "--timeout", &secs, &boxname]);
                if code == 0 {
                    srv2.store.update(&id2, |r| {
                        if r.expires_ms.is_some_and(|e| e < at) {
                            r.expires_ms = Some(at);
                        }
                    });
                }
            });
    }
}

/// The idle policy's round, once a second from the reaper: pause what has been idle long enough
/// (unless its activity probe says it is busy).
pub(crate) fn idle_round(srv: &Arc<Server>, recs: &[Sbx], states: &HashMap<String, String>) {
    let now = now_ms();
    for s in recs {
        let Some(idle) = s.idle_timeout_s else {
            continue;
        };
        if s.deleting || s.idle_paused {
            continue;
        }
        if !matches!(
            states.get(&s.boxname).map(String::as_str),
            Some("running" | "healthy" | "unhealthy")
        ) {
            continue;
        }
        let since = s.last_access_ms.max(s.created_ms).max(s.transition_ms);
        if now.saturating_sub(since) < idle * 1000 {
            continue;
        }
        if probe_says_active(srv, s) {
            srv.store.update(&s.id, |r| r.last_access_ms = now);
            continue;
        }
        let (code, _, _) = kern(srv, &["pause", &s.boxname]);
        if code == 0 {
            srv.store.update(&s.id, |r| {
                r.idle_paused = true;
                r.paused = true;
                r.transition_ms = now_ms();
            });
        }
    }
}

/// `GET {path}` on `{port}` inside the box answered `200 {"active": true}`.
fn probe_says_active(srv: &Server, s: &Sbx) -> bool {
    let Some((port, path, timeout)) = probe_of(s) else {
        return false;
    };
    use std::io::{Read, Write};
    let Ok(mut c) = super::proxy::connect(srv, s, port) else {
        return false;
    };
    let _ = c.set_read_timeout(Some(Duration::from_secs(timeout)));
    let head =
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if c.write_all(head.as_bytes()).is_err() {
        return false;
    }
    let mut buf = Vec::new();
    let _ = c.take(64 * 1024).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    (head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200"))
        && kern_common::json::parse(body.trim())
            .ok()
            .and_then(|v| v.get("active").and_then(Value::as_bool))
            .unwrap_or(false)
}

/// The sandbox's `lifecycle` object, as it was sent.
fn lifecycle_of(s: &Sbx) -> Option<Value> {
    s.lifecycle
        .as_deref()
        .and_then(|l| kern_common::json::parse(l).ok())
}

/// `idlePolicy.activeProbe`: `(port, path, timeout seconds)`.
fn probe_of(s: &Sbx) -> Option<(u16, String, u64)> {
    let p = lifecycle_of(s)?
        .get("idlePolicy")?
        .get("activeProbe")?
        .clone();
    let port = u16::try_from(p.get("port")?.as_i64()?).ok()?;
    let path = p.get("path")?.as_str()?.to_string();
    let t = p
        .get("timeoutSeconds")
        .and_then(Value::as_i64)
        .and_then(|x| u64::try_from(x).ok())
        .unwrap_or(2);
    Some((port, path, t))
}

/// The periodic hooks of a lifecycle object, checked: `Err` names the first one that is not valid.
pub(crate) fn periodic_of(l: &Value) -> Result<Vec<Periodic>, String> {
    let mut out = Vec::new();
    for h in l
        .get("periodic")
        .and_then(Value::as_array)
        .unwrap_or_default()
    {
        let name = h
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if name.is_empty() || out.iter().any(|p: &Periodic| p.name == name) {
            return Err("every periodic hook needs a name unique in the sandbox".into());
        }
        let sch = h.get("schedule").and_then(Value::as_str).unwrap_or("");
        let schedule = parse_schedule(sch)
            .ok_or_else(|| format!("periodic hook {name:?}: schedule {sch:?} is not a five-field cron expression, @hourly or @every <n>s"))?;
        let command = super::store::strings_of(h.get("command"));
        if command.is_empty() {
            return Err(format!(
                "periodic hook {name:?}: command must have at least one item"
            ));
        }
        let timeout_s = match h.get("timeoutSeconds").and_then(Value::as_i64) {
            None => 60,
            Some(t) if (1..=300).contains(&t) => u64::try_from(t).unwrap_or(60),
            Some(_) => {
                return Err(format!(
                    "periodic hook {name:?}: timeoutSeconds must be 1 to 300"
                ))
            }
        };
        out.push(Periodic {
            name,
            schedule,
            command,
            timeout_s,
        });
    }
    Ok(out)
}

/// Start the periodic hooks of a sandbox (at create, and for the sandboxes found at server start).
pub(crate) fn start_for(srv: &Arc<Server>, s: &Sbx) {
    if let Some(l) = lifecycle_of(s) {
        if let Ok(hooks) = periodic_of(&l) {
            start_periodic(srv, &s.id, hooks);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// preStart.

/// `'…'` with every `'` closed, escaped and reopened.
fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The entrypoint argv that runs `hook` (with its timeout) first and the entrypoint only when the
/// hook succeeded: one `sh -c` the box starts with, so the hook runs at every start of the box.
pub(crate) fn wrap_prestart(hook: &[String], timeout_s: u64, entry: &[String]) -> Vec<String> {
    let hook_cmd: Vec<String> = hook.iter().map(|a| q(a)).collect();
    let entry_cmd: Vec<String> = entry.iter().map(|a| q(a)).collect();
    let script = format!(
        "{} & h=$!; (sleep {timeout_s}; kill -9 $h 2>/dev/null) & w=$!; wait $h; rc=$?; kill $w 2>/dev/null; \
         if [ $rc -ne 0 ]; then echo \"preStart hook failed with exit code $rc\" >&2; exit $rc; fi; exec {}",
        hook_cmd.join(" "),
        entry_cmd.join(" ")
    );
    vec!["sh".into(), "-c".into(), script]
}

// ---------------------------------------------------------------------------------------------
// periodic.

/// One cron field: the values it allows, within `lo..=hi`.
fn cron_field(f: &str, lo: u32, hi: u32) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    for part in f.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, s.parse::<u32>().ok().filter(|s| *s > 0)?),
            None => (part, 1),
        };
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once('-') {
            (a.parse().ok()?, b.parse().ok()?)
        } else {
            let v: u32 = range.parse().ok()?;
            (v, if part.contains('/') { hi } else { v })
        };
        if a < lo || b > hi || a > b {
            return None;
        }
        let mut v = a;
        while v <= b {
            out.push(v);
            v += step;
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// A schedule: every `n` seconds, or five cron fields.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Schedule {
    Every(u64),
    Cron(Vec<u32>, Vec<u32>, Vec<u32>, Vec<u32>, Vec<u32>),
}

pub(crate) fn parse_schedule(s: &str) -> Option<Schedule> {
    let s = s.trim();
    if let Some(d) = s.strip_prefix("@every ") {
        let d = d.trim();
        let secs = if let Some(n) = d.strip_suffix("ms") {
            let ms: u64 = n.parse().ok()?;
            (ms % 1000 == 0).then_some(ms / 1000)?
        } else if let Some(n) = d.strip_suffix('s') {
            n.parse().ok()?
        } else if let Some(n) = d.strip_suffix('m') {
            n.parse::<u64>().ok()? * 60
        } else {
            d.strip_suffix('h')?.parse::<u64>().ok()? * 3600
        };
        return (secs >= 1).then_some(Schedule::Every(secs));
    }
    let five = match s {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        other => other,
    };
    let f: Vec<&str> = five.split_whitespace().collect();
    if f.len() != 5 {
        return None;
    }
    Some(Schedule::Cron(
        cron_field(f[0], 0, 59)?,
        cron_field(f[1], 0, 23)?,
        cron_field(f[2], 1, 31)?,
        cron_field(f[3], 1, 12)?,
        cron_field(f[4], 0, 6)?,
    ))
}

/// Does a cron schedule fire in the minute starting at `secs` (UTC)?
fn cron_due(sch: &Schedule, secs: u64) -> bool {
    let Schedule::Cron(mi, h, dom, mo, dow) = sch else {
        return false;
    };
    let t = kern_common::rfc3339(secs);
    let n = |r: std::ops::Range<usize>| t.get(r).and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
    let (month, day, hour, minute) = (n(5..7), n(8..10), n(11..13), n(14..16));
    // 1970-01-01 was a Thursday (4).
    let weekday = u32::try_from((secs / 86_400 + 4) % 7).unwrap_or(0);
    mi.contains(&minute)
        && h.contains(&hour)
        && dom.contains(&day)
        && mo.contains(&month)
        && dow.contains(&weekday)
}

/// A periodic hook of a sandbox.
pub(crate) struct Periodic {
    pub(crate) name: String,
    pub(crate) schedule: Schedule,
    pub(crate) command: Vec<String>,
    pub(crate) timeout_s: u64,
}

/// The scheduler thread of one sandbox's periodic hooks: it ends when the sandbox does.
pub(crate) fn start_periodic(srv: &Arc<Server>, id: &str, hooks: Vec<Periodic>) {
    if hooks.is_empty() {
        return;
    }
    let srv = Arc::clone(srv);
    let id = id.to_string();
    let running: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>> = Arc::default();
    let _ = std::thread::Builder::new()
        .name("osb-periodic".into())
        .spawn(move || {
            let mut last_every: HashMap<String, u64> = HashMap::new();
            let mut last_minute = 0u64;
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let Some(s) = super::lifecycle::lookup(&srv, &id) else {
                    return;
                };
                let now_s = now_ms() / 1000;
                let minute = now_s / 60;
                for h in &hooks {
                    let due = match &h.schedule {
                        Schedule::Every(n) => {
                            let last = *last_every.entry(h.name.clone()).or_insert(now_s);
                            now_s >= last + n
                        }
                        cron => minute != last_minute && cron_due(cron, minute * 60),
                    };
                    if !due {
                        continue;
                    }
                    last_every.insert(h.name.clone(), now_s);
                    let flag = {
                        let mut g = running
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        Arc::clone(g.entry(h.name.clone()).or_default())
                    };
                    // A run still going: this one is skipped, as execd skips it.
                    if flag.swap(true, Ordering::AcqRel) {
                        continue;
                    }
                    let srv2 = Arc::clone(&srv);
                    let s2 = s.clone();
                    let cmd = h.command.clone();
                    let timeout = h.timeout_s;
                    let _ = std::thread::Builder::new()
                        .name("osb-hook".into())
                        .spawn(move || {
                            run_hook(&srv2, &s2, &cmd, timeout);
                            flag.store(false, Ordering::Release);
                        });
                }
                last_minute = minute;
            }
        });
}

/// Run one hook command in the box with its timeout (the marker kills it when it overruns).
fn run_hook(srv: &Server, s: &Sbx, cmd: &[String], timeout_s: u64) {
    let marker = super::random_hex(12);
    let spec = super::execd::CmdSpec {
        argv: cmd.to_vec(),
        content: cmd.join(" "),
        cwd: None,
        env: Vec::new(),
        user: None,
        timeout: Some(Duration::from_secs(timeout_s)),
        background: false,
        interactive: false,
        isolate: None,
    };
    let mut c = super::execd::exec_command(srv, s, &spec, &marker);
    c.stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let Ok(mut child) = c.spawn() else {
        return;
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_s);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {}
        }
        if std::time::Instant::now() >= deadline {
            super::execd::kill_marker(srv, s, &marker, libc::SIGKILL);
            let _ = child.wait();
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules_read_as_robfig_cron_reads_them() {
        assert_eq!(parse_schedule("@every 30s"), Some(Schedule::Every(30)));
        assert_eq!(parse_schedule("@every 2m"), Some(Schedule::Every(120)));
        assert_eq!(parse_schedule("@every 0s"), None);
        assert!(parse_schedule("*/5 * * * *").is_some());
        assert!(parse_schedule("@hourly").is_some());
        assert!(parse_schedule("61 * * * *").is_none());
        assert!(parse_schedule("* * *").is_none());
        let sch = parse_schedule("*/15 * * * *").unwrap_or(Schedule::Every(1));
        assert!(cron_due(&sch, 1_796_112_000), "a quarter hour");
        assert!(!cron_due(&sch, 1_796_112_060));
    }

    #[test]
    fn a_failed_prestart_stops_the_entrypoint() {
        let w = wrap_prestart(
            &["sh".into(), "-c".into(), "exit 3".into()],
            5,
            &["echo".into(), "it's".into()],
        );
        assert_eq!(&w[..2], &["sh".to_string(), "-c".to_string()]);
        assert!(w[2].contains("exec 'echo' 'it'\\''s'"), "{}", w[2]);
        assert!(w[2].contains("sleep 5"));
    }
}
