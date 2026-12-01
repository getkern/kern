//! Isolated sessions (`/v1/isolated/...`, OSEP-0013): a nested sandbox INSIDE a sandbox, as
//! OpenSandbox's execd builds with bubblewrap. Here kern builds it: a session is a shell started by
//! `kern exec -i` with `KERN_EXEC_ISOLATE`, which puts it in its own mount and pid namespace (and its
//! own network namespace unless `share_net`) nested in the box's, with a private `/tmp`, the
//! workspace as the box's own (`rw`), read-only (`ro`) or a copy-on-write layer (`overlay`), and the
//! binds asked for. The box's seccomp filter, capabilities and limits apply to everything in it.
//!
//! Each run is written to the session's shell, followed by a line that prints an end marker and the
//! exit code, so variables and the working directory persist between runs; an `exit` in a run ends
//! the shell and so the session, as it does in OpenSandbox. The events are OpenSandbox's for these
//! runs: `ping`, one `stdout` per line without its line ending (stderr folded in), then
//! `execution_complete`, or an `error` named `ExitError` with the exit code.
//!
//! A background run is a separate `kern exec` with the same nesting: same workspace, binds and
//! limits, its own `/tmp`. Its output and status are kept as a command's are.
//!
//! `diff` and `commit` read the overlay's upper layer (which lives on a tmpfs of the session's own):
//! what the session changed, and those changes written into the box's workspace.

use super::execd::{exec_command, kill_marker, shell_of, start_stream, CmdSpec, VIEW_PID};
use super::http::{self, Body, Req, Resp};
use super::lifecycle::json_body;
use super::store::{to_json, Sbx};
use super::{now_ms, rfc3339_ms, Done, Server};
use kern_common::json::{self, Value};
use kern_common::json_str;
use std::collections::HashMap;
use std::io::Write;
use std::net::TcpStream;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Where a bind's source may be, as OpenSandbox's execd allows it (`allowed_writable`).
const ALLOWED_BIND_ROOTS: [&str; 4] = ["/workspace", "/mnt", "/media", "/data"];
/// Where an overlay session keeps its upper layer, in its own view.
const UPPER: &str = "/dev/shm/.osb-iso";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Shell {
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<(u8, Vec<u8>)>,
}

/// One session.
pub(crate) struct Session {
    id: String,
    sandbox: String,
    /// The request as it was accepted (re-emitted by `GET`).
    spec: Value,
    /// `KERN_EXEC_ISOLATE` for its shell and background runs.
    plan: String,
    created_ms: u64,
    last_run_ms: AtomicU64,
    idle_timeout_s: Option<u64>,
    marker: String,
    shell: Mutex<Option<Shell>>,
    busy: AtomicBool,
    /// Background runs: run id -> command run id in `srv.runs`.
    runs: Mutex<HashMap<String, String>>,
    ws_path: Option<String>,
    overlay: bool,
}

static SESSIONS: Mutex<Option<HashMap<String, Arc<Session>>>> = Mutex::new(None);

fn sessions() -> MutexGuard<'static, Option<HashMap<String, Arc<Session>>>> {
    lock(&SESSIONS)
}

fn get(sandbox: &str, id: &str) -> Option<Arc<Session>> {
    sessions()
        .as_ref()
        .and_then(|m| m.get(id).filter(|s| s.sandbox == sandbox).cloned())
}

fn remove(id: &str) -> Option<Arc<Session>> {
    sessions().as_mut().and_then(|m| m.remove(id))
}

/// A sandbox is gone: its sessions go with it (their processes went with the box).
pub(crate) fn forget(sandbox: &str) {
    if let Some(m) = sessions().as_mut() {
        m.retain(|_, s| s.sandbox != sandbox);
    }
}

/// Sessions idle past their `idle_timeout_seconds` end (from the reaper).
pub(crate) fn idle_round(srv: &Arc<Server>) {
    let now = now_ms();
    let expired: Vec<Arc<Session>> = sessions()
        .as_ref()
        .map(|m| {
            m.values()
                .filter(|s| {
                    s.idle_timeout_s.is_some_and(|t| {
                        now.saturating_sub(s.last_run_ms.load(Ordering::Acquire).max(s.created_ms))
                            >= t * 1000
                    })
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    for s in expired {
        if let Some(sbx) = srv.store.get(&s.sandbox) {
            end(srv, &sbx, &s);
        }
        remove(&s.id);
    }
}

fn not_found() -> Done {
    Done::Resp(http::err(404, "SESSION_NOT_FOUND", "session not found"))
}

fn bad(msg: &str) -> Done {
    Done::Resp(http::err(400, "INVALID_REQUEST", msg))
}

pub(crate) fn route(
    srv: &Arc<Server>,
    s: &Sbx,
    req: &Req,
    body: &mut Body<'_>,
    w: &mut TcpStream,
    rest: &[&str],
) -> Done {
    let m = req.method.as_str();
    match (m, rest) {
        ("GET", ["capabilities"]) => capabilities(),
        ("POST", ["session"]) => create(srv, s, body),
        ("GET", ["sessions"]) => list(s),
        ("GET", ["session", id]) => match get(&s.id, id) {
            Some(sess) => Done::Resp(Resp::json(200, state_json(&sess))),
            None => not_found(),
        },
        ("DELETE", ["session", id]) => match get(&s.id, id) {
            Some(sess) => {
                end(srv, s, &sess);
                remove(id);
                Done::Resp(Resp::empty(200))
            }
            None => not_found(),
        },
        ("POST", ["session", id, "run"]) => match get(&s.id, id) {
            Some(sess) => run(srv, s, &sess, body, w),
            None => not_found(),
        },
        ("GET", ["session", id, "runs", rid]) => match get(&s.id, id) {
            Some(sess) => run_status(srv, &sess, rid),
            None => not_found(),
        },
        ("GET", ["session", id, "runs", rid, "logs"]) => match get(&s.id, id) {
            Some(sess) => run_logs(srv, req, &sess, rid),
            None => not_found(),
        },
        ("GET", ["session", id, "diff"]) => match get(&s.id, id) {
            Some(sess) => diff_or_commit(srv, s, &sess, false),
            None => not_found(),
        },
        ("POST", ["session", id, "commit"]) => match get(&s.id, id) {
            Some(sess) => diff_or_commit(srv, s, &sess, true),
            None => not_found(),
        },
        (_, ["session", id, tail @ ..])
            if matches!(tail.first(), Some(&"files" | &"directories")) =>
        {
            let Some(sess) = get(&s.id, id) else {
                return not_found();
            };
            let Some(pid) = shell_pid(srv, s, &sess) else {
                return Done::Resp(http::err(
                    503,
                    "SESSION_DEAD",
                    "the session's process is gone",
                ));
            };
            VIEW_PID.with(|v| v.set(Some(pid)));
            let done = super::execd::files(srv, s, req, body, w, tail, None);
            VIEW_PID.with(|v| v.set(None));
            done
        }
        _ => Done::Resp(http::err(
            404,
            "INVALID_REQUEST",
            &format!("no route for {} {}", req.method, req.path),
        )),
    }
}

fn capabilities() -> Done {
    Done::Resp(Resp::json(
        200,
        format!(
            "{{\"available\":true,\"isolator\":\"kern\",\"version\":{},\"setpriv_available\":true,\"userns_available\":true,\"setpriv_net_available\":false,\"userns_net_available\":true,\"commit_supported\":true,\"diff_supported\":true,\"hardening\":{{\"init_mode\":\"pid1\",\"signal_shield\":true,\"cap_drop\":{{\"state\":\"active\",\"message\":\"the box's capability set\"}},\"seccomp\":{{\"state\":\"active\",\"message\":\"the box's seccomp filter\"}},\"landlock\":{{\"state\":\"disabled\",\"message\":\"the box's own, when it has one\"}},\"ebpf\":{{\"state\":\"unsupported\"}},\"cgroup_qos\":{{\"state\":\"active\",\"message\":\"the box's cgroup limits\"}}}},\"runtimeInit\":{{\"version\":1}}}}",
            json_str(env!("CARGO_PKG_VERSION"))
        ),
    ))
}

fn under_allowed(p: &str) -> bool {
    ALLOWED_BIND_ROOTS
        .iter()
        .any(|r| p == *r || p.strip_prefix(r).is_some_and(|rest| rest.starts_with('/')))
}

fn clean(p: &str) -> Option<String> {
    if !p.starts_with('/') || p.split('/').any(|x| x == "..") {
        return None;
    }
    let parts: Vec<&str> = p
        .split('/')
        .filter(|x| !x.is_empty() && *x != ".")
        .collect();
    Some(format!("/{}", parts.join("/")))
}

fn create(srv: &Arc<Server>, s: &Sbx, body: &mut Body<'_>) -> Done {
    let v = match json_body(body) {
        Ok(v) => v,
        Err(d) => return d,
    };
    let profile = v.get("profile").and_then(Value::as_str).unwrap_or("strict");
    if !matches!(profile, "strict" | "balanced") {
        return bad("profile must be strict or balanced");
    }
    let ws = v.get("workspace").filter(|w| !w.is_null());
    let ws_path = match ws.and_then(|w| w.get("path")).and_then(Value::as_str) {
        Some(p) => match clean(p) {
            Some(c) => Some(c),
            None => return bad("workspace.path must be an absolute path without '..'"),
        },
        None => None,
    };
    let ws_mode = ws
        .and_then(|w| w.get("mode"))
        .and_then(Value::as_str)
        .unwrap_or("rw")
        .to_string();
    if !matches!(ws_mode.as_str(), "rw" | "ro" | "overlay") {
        return bad("workspace.mode must be rw, ro or overlay");
    }
    let mut binds = Vec::new();
    for b in v.get("binds").and_then(Value::as_array).unwrap_or_default() {
        let Some(src) = b.get("source").and_then(Value::as_str).and_then(clean) else {
            return bad("isolation: bind.source must be an absolute path");
        };
        if !under_allowed(&src) {
            return bad(&format!(
                "isolation: bind.source {src:?} is outside the allowed roots ({})",
                ALLOWED_BIND_ROOTS.join(", ")
            ));
        }
        let dest = match b.get("dest").and_then(Value::as_str) {
            Some(d) => match clean(d) {
                Some(c) => c,
                None => return bad("isolation: bind.dest must be an absolute path"),
            },
            None => src.clone(),
        };
        if dest == "/" {
            return bad("isolation: bind.dest \"/\" would shadow the namespace root");
        }
        binds.push(format!(
            "{{\"source\":{},\"dest\":{},\"readonly\":{}}}",
            json_str(&src),
            json_str(&dest),
            b.get("readonly").and_then(Value::as_bool).unwrap_or(false)
        ));
    }
    let share_net = v.get("share_net").and_then(Value::as_bool).unwrap_or(false);
    let plan = format!(
        "{{{}\"binds\":[{}],\"share_net\":{share_net},\"tmp\":\"{}\",\"upper\":{}}}",
        ws_path
            .as_ref()
            .map(|p| format!(
                "\"workspace\":{{\"path\":{},\"mode\":{}}},",
                json_str(p),
                json_str(&ws_mode)
            ))
            .unwrap_or_default(),
        binds.join(","),
        if profile == "balanced" {
            "shared"
        } else {
            "private"
        },
        json_str(UPPER)
    );
    let id = super::uuid4();
    let marker = format!("iso-{}", id);
    let idle = v
        .get("idle_timeout_seconds")
        .and_then(Value::as_i64)
        .and_then(|t| u64::try_from(t).ok())
        .filter(|t| *t > 0);
    let user = match (
        v.get("uid").and_then(Value::as_i64),
        v.get("gid").and_then(Value::as_i64),
    ) {
        (Some(u), Some(g)) => Some(format!("{u}:{g}")),
        (Some(u), None) => Some(u.to_string()),
        _ => None,
    };
    let sess = Arc::new(Session {
        id: id.clone(),
        sandbox: s.id.clone(),
        spec: v.clone(),
        plan: plan.clone(),
        created_ms: now_ms(),
        last_run_ms: AtomicU64::new(now_ms()),
        idle_timeout_s: idle,
        marker: marker.clone(),
        shell: Mutex::new(None),
        busy: AtomicBool::new(false),
        runs: Mutex::new(HashMap::new()),
        ws_path,
        overlay: ws_mode == "overlay",
    });
    // The shell, started now: the session exists when its namespaces do.
    let mut env: Vec<(String, String)> = Vec::new();
    if let Some(ep) = v.get("env_passthrough").filter(|e| !e.is_null()) {
        // Applied by the shell's first lines below; recorded here only for GET.
        let _ = ep;
    }
    env.extend(super::execd::file_env(srv, s));
    let spec = CmdSpec {
        argv: shell_of(srv, s),
        content: String::new(),
        cwd: None,
        env,
        user,
        timeout: None,
        background: false,
        interactive: true,
        isolate: Some(plan),
    };
    let mut cmd = exec_command(srv, s, &spec, &marker);
    let mut fds = [0i32; 2];
    // SAFETY: a valid two-element array for the kernel to fill.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Done::Resp(http::err(
            503,
            "ISOLATION_UNAVAILABLE",
            "cannot make the session's pipe",
        ));
    }
    use std::os::fd::FromRawFd;
    // SAFETY: both descriptors were just made and are owned once each.
    let (rd, wr) = unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::os::fd::OwnedFd::from_raw_fd(fds[1]),
        )
    };
    let Ok(wr2) = wr.try_clone() else {
        return Done::Resp(http::err(
            503,
            "ISOLATION_UNAVAILABLE",
            "cannot make the session's pipe",
        ));
    };
    cmd.stdout(Stdio::from(wr)).stderr(Stdio::from(wr2));
    let child = cmd.spawn();
    drop(cmd);
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            return Done::Resp(http::err(
                503,
                "ISOLATION_UNAVAILABLE",
                &format!("cannot start the session: {e}"),
            ))
        }
    };
    let Some(mut stdin) = child.stdin.take() else {
        return Done::Resp(http::err(
            503,
            "ISOLATION_UNAVAILABLE",
            "the session has no stdin",
        ));
    };
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("osb-iso-out".into())
        .spawn(move || super::execd::pump_lines(rd, 1, tx));
    // The environment passthrough: `deny` unsets the named variables, `allow` keeps only them.
    if let Some(ep) = v.get("env_passthrough").filter(|e| !e.is_null()) {
        let keys: Vec<String> = super::store::strings_of(ep.get("keys"))
            .into_iter()
            .filter(|k| k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .collect();
        let line = match ep.get("mode").and_then(Value::as_str).unwrap_or("deny") {
            "allow" => format!(
                "for __k in $(env | sed 's/=.*//'); do case \" {} PATH HOME PWD \" in *\" $__k \"*) ;; *) unset \"$__k\" ;; esac; done; unset __k\n",
                keys.join(" ")
            ),
            _ if !keys.is_empty() => format!("unset {}\n", keys.join(" ")),
            _ => String::new(),
        };
        let _ = stdin.write_all(line.as_bytes());
    }
    // A first round trip: the session is answered as created only once its shell answers.
    let probe = format!("printf '%s0\\n' '__OSB_END_{}__:'\n", sess.id);
    if stdin.write_all(probe.as_bytes()).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Done::Resp(http::err(
            503,
            "ISOLATION_UNAVAILABLE",
            "the session's shell did not start",
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut up = false;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok((_, line)) => {
                if String::from_utf8_lossy(&line).contains(&format!("__OSB_END_{}__:", sess.id)) {
                    up = true;
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    if !up {
        let _ = child.kill();
        let status = child.wait();
        return Done::Resp(http::err(
            503,
            "ISOLATION_UNAVAILABLE",
            &format!("the session's namespaces could not be built ({status:?})"),
        ));
    }
    *lock(&sess.shell) = Some(Shell { child, stdin, rx });
    sessions()
        .get_or_insert_with(HashMap::new)
        .insert(id.clone(), Arc::clone(&sess));
    Done::Resp(Resp::json(
        201,
        format!(
            "{{\"session_id\":{},\"created_at\":{}}}",
            json_str(&id),
            json_str(&rfc3339_ms(sess.created_ms))
        ),
    ))
}

fn idle_remaining(s: &Session) -> String {
    match s.idle_timeout_s {
        Some(t) => {
            let since = now_ms().saturating_sub(s.last_run_ms.load(Ordering::Acquire)) / 1000;
            t.saturating_sub(since).to_string()
        }
        None => "null".into(),
    }
}

fn status_of(s: &Session) -> &'static str {
    let mut g = lock(&s.shell);
    match g.as_mut() {
        Some(sh) => match sh.child.try_wait() {
            Ok(None) => "active",
            _ => "dead",
        },
        None => "dead",
    }
}

fn state_json(s: &Session) -> String {
    let mut o = format!(
        "{{\"status\":\"{}\",\"created_at\":{},\"last_run_at\":{},\"idle_remaining_seconds\":{}",
        status_of(s),
        json_str(&rfc3339_ms(s.created_ms)),
        json_str(&rfc3339_ms(s.last_run_ms.load(Ordering::Acquire))),
        idle_remaining(s)
    );
    o.push_str(&format!(
        ",\"profile\":{}",
        json_str(
            s.spec
                .get("profile")
                .and_then(Value::as_str)
                .unwrap_or("strict")
        )
    ));
    for k in [
        "workspace",
        "overlays",
        "extra_writable",
        "binds",
        "env_passthrough",
    ] {
        if let Some(v) = s.spec.get(k).filter(|v| !v.is_null()) {
            o.push_str(&format!(",{}:{}", json_str(k), to_json(v)));
        }
    }
    o.push_str(&format!(
        ",\"share_net\":{}",
        s.spec
            .get("share_net")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    ));
    for k in ["uid", "gid", "idle_timeout_seconds"] {
        if let Some(v) = s.spec.get(k).and_then(Value::as_i64) {
            o.push_str(&format!(",{}:{v}", json_str(k)));
        }
    }
    o.push_str(&format!(
        ",\"uid_mode\":{}}}",
        json_str(
            s.spec
                .get("uid_mode")
                .and_then(Value::as_str)
                .unwrap_or("userns")
        )
    ));
    o
}

fn list(s: &Sbx) -> Done {
    let all: Vec<Arc<Session>> = sessions()
        .as_ref()
        .map(|m| m.values().filter(|x| x.sandbox == s.id).cloned().collect())
        .unwrap_or_default();
    let items: Vec<String> = all
        .iter()
        .map(|x| {
            format!(
                "{{\"session_id\":{},\"status\":\"{}\",\"created_at\":{},\"last_run_at\":{},\"idle_remaining_seconds\":{}}}",
                json_str(&x.id),
                status_of(x),
                json_str(&rfc3339_ms(x.created_ms)),
                json_str(&rfc3339_ms(x.last_run_ms.load(Ordering::Acquire))),
                idle_remaining(x)
            )
        })
        .collect();
    Done::Resp(Resp::json(
        200,
        format!("{{\"sessions\":[{}]}}", items.join(",")),
    ))
}

/// End a session: every process it started, its shell included.
fn end(srv: &Server, s: &Sbx, sess: &Session) {
    if let Some(mut sh) = lock(&sess.shell).take() {
        drop(sh.stdin);
        let _ = sh.child.kill();
        let _ = sh.child.wait();
    }
    kill_marker(srv, s, &sess.marker, libc::SIGKILL);
}

/// The host pid of the session's shell (the root of its view of the files).
fn shell_pid(srv: &Server, s: &Sbx, sess: &Session) -> Option<i32> {
    let line = super::execd::fs_call(
        srv,
        s,
        "findpid",
        &format!("{{\"marker\":{}}}", json_str(&sess.marker)),
        None,
    )
    .ok()?;
    line.trim().parse().ok()
}

fn ev(kind: &str, extra: &str) -> Vec<u8> {
    let mut e = format!("{{\"type\":\"{kind}\"");
    if !extra.is_empty() {
        e.push(',');
        e.push_str(extra);
    }
    e.push_str(&format!(",\"timestamp\":{}}}\n\n", now_ms()));
    e.into_bytes()
}

fn run(
    srv: &Arc<Server>,
    s: &Sbx,
    sess: &Arc<Session>,
    body: &mut Body<'_>,
    w: &mut TcpStream,
) -> Done {
    let v = match json_body(body) {
        Ok(v) => v,
        Err(d) => return d,
    };
    let code = v.get("code").and_then(Value::as_str).unwrap_or("");
    if code.trim().is_empty() {
        return bad("code cannot be empty");
    }
    let envs = super::store::pairs_of(v.get("envs"));
    sess.last_run_ms.store(now_ms(), Ordering::Release);
    if v.get("background")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return background(srv, s, sess, code, envs, v.get("timeout_seconds"));
    }
    if sess.busy.swap(true, Ordering::AcqRel) {
        return Done::Resp(http::err(
            409,
            "SESSION_BUSY",
            "the session is running another command",
        ));
    }
    let done = foreground(
        srv,
        s,
        sess,
        code,
        &envs,
        v.get("timeout_seconds").and_then(Value::as_i64),
        w,
    );
    sess.busy.store(false, Ordering::Release);
    done
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn foreground(
    srv: &Arc<Server>,
    s: &Sbx,
    sess: &Arc<Session>,
    code: &str,
    envs: &[(String, String)],
    timeout_s: Option<i64>,
    w: &mut TcpStream,
) -> Done {
    let nonce = super::random_hex(8);
    let mark = format!("__OSB_END_{nonce}__:");
    let mut script = String::new();
    let valid = |k: &str| {
        !k.is_empty()
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !k.as_bytes()[0].is_ascii_digit()
    };
    for (k, val) in envs.iter().filter(|(k, _)| valid(k)) {
        script.push_str(&format!("export {k}={}\n", sh_quote(val)));
    }
    script.push_str(code);
    if !code.ends_with('\n') {
        script.push('\n');
    }
    script.push_str(&format!("printf '%s%s\\n' '{mark}' \"$?\"\n"));
    let unset: Vec<&str> = envs
        .iter()
        .filter(|(k, _)| valid(k))
        .map(|(k, _)| k.as_str())
        .collect();
    if !unset.is_empty() {
        script.push_str(&format!("unset {}\n", unset.join(" ")));
    }
    let mut out = start_stream(w);
    out.send(&ev("ping", "\"text\":\"pong\""));
    let mut guard = lock(&sess.shell);
    let Some(sh) = guard.as_mut() else {
        drop(guard);
        out.send(&dead_event());
        remove(&sess.id);
        return Done::Streamed(out.finish());
    };
    if sh
        .stdin
        .write_all(script.as_bytes())
        .and_then(|()| sh.stdin.flush())
        .is_err()
    {
        drop(guard);
        out.send(&dead_event());
        end(srv, s, sess);
        remove(&sess.id);
        return Done::Streamed(out.finish());
    }
    let deadline = timeout_s
        .filter(|t| *t > 0)
        .map(|t| Instant::now() + Duration::from_secs(u64::try_from(t).unwrap_or(0)));
    let mut last_ping = Instant::now();
    let result: Result<i32, &'static str> = loop {
        match sh.rx.recv_timeout(Duration::from_millis(200)) {
            Ok((_, frag)) => {
                let text = String::from_utf8_lossy(&frag).into_owned();
                let line = text.trim_end_matches(['\n', '\r']);
                if let Some(at) = line.find(&mark) {
                    let before = &line[..at];
                    if !before.is_empty() {
                        out.send(&ev("stdout", &format!("\"text\":{}", json_str(before))));
                    }
                    break Ok(line[at + mark.len()..].trim().parse().unwrap_or(1));
                }
                out.send(&ev("stdout", &format!("\"text\":{}", json_str(line))));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    break Err("timeout");
                }
                if last_ping.elapsed() >= Duration::from_secs(3) {
                    last_ping = Instant::now();
                    out.send(&ev("ping", "\"text\":\"pong\""));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break Err("dead"),
        }
    };
    drop(guard);
    match result {
        Ok(0) => {
            out.send(&ev("execution_complete", ""));
        }
        Ok(c) => {
            out.send(&ev(
                "error",
                &format!(
                    "\"text\":\"{c}\",\"error\":{{\"ename\":\"ExitError\",\"evalue\":\"{c}\",\"traceback\":null}}"
                ),
            ));
        }
        Err(why) => {
            if why == "timeout" {
                let msg = format!(
                    "run timed out after {}s; the session was ended",
                    timeout_s.unwrap_or(0)
                );
                out.send(&ev(
                    "error",
                    &format!(
                        "\"text\":{m},\"error\":{{\"ename\":\"TimeoutError\",\"evalue\":{m},\"traceback\":null}}",
                        m = json_str(&msg)
                    ),
                ));
            } else {
                out.send(&dead_event());
            }
            end(srv, s, sess);
            remove(&sess.id);
        }
    }
    Done::Streamed(out.finish())
}

fn dead_event() -> Vec<u8> {
    let m = "session process exited without end marker (process may have died or called exit)";
    ev(
        "error",
        &format!(
            "\"text\":{m},\"error\":{{\"ename\":\"RuntimeError\",\"evalue\":{m},\"traceback\":null}}",
            m = json_str(m)
        ),
    )
}

fn background(
    srv: &Arc<Server>,
    s: &Sbx,
    sess: &Arc<Session>,
    code: &str,
    envs: Vec<(String, String)>,
    timeout: Option<&Value>,
) -> Done {
    let mut argv = shell_of(srv, s);
    argv.push("-c".into());
    argv.push(code.to_string());
    let mut env = super::execd::file_env(srv, s);
    env.extend(envs);
    let spec = CmdSpec {
        argv,
        content: code.to_string(),
        cwd: None,
        env,
        user: None,
        timeout: timeout
            .and_then(Value::as_i64)
            .filter(|t| *t > 0)
            .map(|t| Duration::from_secs(u64::try_from(t).unwrap_or(0))),
        background: true,
        interactive: false,
        isolate: Some(sess.plan.clone()),
    };
    match super::execd::spawn_background(srv, s, &spec) {
        Ok(run) => {
            let rid = super::uuid4();
            lock(&sess.runs).insert(rid.clone(), run.id.clone());
            Done::Resp(Resp::json(
                202,
                format!(
                    "{{\"session_id\":{},\"run_id\":{},\"started_at\":{}}}",
                    json_str(&sess.id),
                    json_str(&rid),
                    json_str(&rfc3339_ms(run.started_ms))
                ),
            ))
        }
        Err(e) => Done::Resp(http::err(500, "RUNTIME_ERROR", &e)),
    }
}

fn run_status(srv: &Arc<Server>, sess: &Session, rid: &str) -> Done {
    let Some(cid) = lock(&sess.runs).get(rid).cloned() else {
        return Done::Resp(http::err(
            404,
            "RUN_NOT_FOUND",
            &format!("run {rid} not found"),
        ));
    };
    let Some((running, exit, error, started, finished)) = super::execd::run_snapshot(srv, &cid)
    else {
        return Done::Resp(http::err(
            404,
            "RUN_NOT_FOUND",
            &format!("run {rid} not found"),
        ));
    };
    let mut o = format!(
        "{{\"session_id\":{},\"run_id\":{},\"running\":{running}",
        json_str(&sess.id),
        json_str(rid)
    );
    match exit {
        Some(c) if !running => o.push_str(&format!(",\"exit_code\":{c}")),
        _ => o.push_str(",\"exit_code\":null"),
    }
    // An exit code is not an error here: `error` names what went wrong around the run (it did not
    // start, it timed out), as OpenSandbox reports it.
    if !error.is_empty() && !error.starts_with("exit status ") {
        o.push_str(&format!(",\"error\":{}", json_str(&error)));
    }
    o.push_str(&format!(
        ",\"started_at\":{}",
        json_str(&rfc3339_ms(started))
    ));
    match finished {
        Some(f) => o.push_str(&format!(",\"finished_at\":{}}}", json_str(&rfc3339_ms(f)))),
        None => o.push_str(",\"finished_at\":null}"),
    }
    Done::Resp(Resp::json(200, o))
}

fn run_logs(srv: &Arc<Server>, req: &Req, sess: &Session, rid: &str) -> Done {
    let Some(cid) = lock(&sess.runs).get(rid).cloned() else {
        return Done::Resp(http::err(
            404,
            "RUN_NOT_FOUND",
            &format!("run {rid} not found"),
        ));
    };
    super::execd::logs_of(srv, req, &cid)
}

fn diff_or_commit(srv: &Arc<Server>, s: &Sbx, sess: &Session, commit: bool) -> Done {
    if !sess.overlay {
        return Done::Resp(http::err(
            400,
            "INVALID_REQUEST",
            "diff and commit apply to a session whose workspace mode is overlay",
        ));
    }
    let Some(ws) = &sess.ws_path else {
        return Done::Resp(http::err(
            400,
            "INVALID_REQUEST",
            "the session has no workspace",
        ));
    };
    let Some(pid) = shell_pid(srv, s, sess) else {
        return Done::Resp(http::err(
            503,
            "SESSION_DEAD",
            "the session's process is gone",
        ));
    };
    let upper = format!("{UPPER}/upper");
    let (op, req) = if commit {
        (
            "commit",
            format!(
                "{{\"path\":{},\"upper\":{},\"session_pid\":{pid}}}",
                json_str(ws),
                json_str(&upper)
            ),
        )
    } else {
        (
            "diff",
            format!(
                "{{\"path\":{},\"upper\":{},\"root_pid\":{pid}}}",
                json_str(ws),
                json_str(&upper)
            ),
        )
    };
    match super::execd::fs_call(srv, s, op, &req, None) {
        Ok(line) => {
            let body = json::parse(line.trim())
                .map(|v| {
                    let mut m = v.as_object().map(<[_]>::to_vec).unwrap_or_default();
                    m.insert(0, ("session_id".into(), Value::Str(sess.id.clone())));
                    to_json(&Value::Obj(m))
                })
                .unwrap_or_else(|_| line.trim().to_string());
            Done::Resp(Resp::json(200, body))
        }
        Err(e) => Done::Resp(http::err(e.status, &e.code, &e.message)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_come_only_from_the_allowed_roots() {
        assert!(under_allowed("/data/x"));
        assert!(under_allowed("/workspace"));
        assert!(!under_allowed("/etc"));
        assert!(!under_allowed("/database"));
        assert_eq!(clean("/a/./b//c"), Some("/a/b/c".into()));
        assert_eq!(clean("/a/../b"), None);
    }
}
