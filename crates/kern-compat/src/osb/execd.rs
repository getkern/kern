//! The execution plane of one sandbox (`/sandboxes/<id>/proxy/44772/...`): what OpenSandbox's
//! `execd` answers from inside a container, answered here from outside the box.
//!
//! * A command is `kern exec <box> -- <shell> -c <command>` (`bash --noprofile --norc` when the image
//!   has bash, `sh` otherwise: execd's own choice). Its output is streamed as execd streams it: bare
//!   JSON events separated by a blank line, one `stdout`/`stderr` event per line, `init` with the
//!   command id first, a `ping` every 3 s, `execution_complete` or an `error` carrying the exit code.
//! * A signal to `kern exec` does not reach the process inside the box (measured: TERM, KILL and INT
//!   all left an in-box `sleep` running), so every command carries a marker in its environment and
//!   a timeout or an interrupt kills every process in the box that has it (`__osb-fs kill`).
//! * A file request is `kern __osb-fs <box> <op>`: one process that joins the box's user namespace
//!   and resolves every path inside the box.

use super::http::{self, Body, Chunked, Req, Resp};
use super::lifecycle::{json_body, lookup};
use super::store::{to_json, Sbx};
use super::{kern, now_ms, rfc3339_ms, Done, Server};
use kern_common::json::{self, Value};
use kern_common::json_str;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How long a finished command's status and output are kept (execd keeps them 24 hours).
const KEEP_FINISHED: Duration = Duration::from_secs(24 * 3600);
/// The most bytes one log read returns (execd's `maxBackgroundLogReadBytes`).
const MAX_LOG_READ: usize = 16 << 20;
/// The most output kept for one background command; beyond it the oldest bytes are dropped.
const MAX_LOG_KEEP: usize = 64 << 20;
/// The interval between `ping` events.
const PING_EVERY: Duration = Duration::from_secs(3);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------------
// Commands that are running or finished.

#[derive(Default)]
pub(crate) struct RunState {
    pub(crate) running: bool,
    pub(crate) exit_code: Option<i32>,
    pub(crate) error: String,
    pub(crate) finished_ms: Option<u64>,
}

/// One command.
pub(crate) struct Run {
    pub(crate) id: String,
    pub(crate) sandbox: String,
    pub(crate) boxname: String,
    pub(crate) content: String,
    pub(crate) background: bool,
    pub(crate) started_ms: u64,
    /// The environment marker the command's processes carry, which a kill finds them by.
    pub(crate) marker: String,
    pub(crate) state: Mutex<RunState>,
    /// The combined output of a background command, and how many bytes before it were dropped.
    pub(crate) log: Mutex<(u64, Vec<u8>)>,
}

#[derive(Default)]
pub(crate) struct Runs {
    m: Mutex<HashMap<String, Arc<Run>>>,
}

impl Runs {
    fn get(&self, id: &str) -> Option<Arc<Run>> {
        lock(&self.m).get(id).cloned()
    }
    fn put(&self, r: Arc<Run>) {
        lock(&self.m).insert(r.id.clone(), r);
    }
}

/// Drop finished commands older than a day, and those of sandboxes that are gone.
pub(crate) fn sweep(srv: &Server) {
    let now = now_ms();
    let keep_ms = u64::try_from(KEEP_FINISHED.as_millis()).unwrap_or(u64::MAX);
    lock(&srv.runs.m).retain(|_, r| {
        let st = lock(&r.state);
        st.running
            || st
                .finished_ms
                .is_none_or(|f| now.saturating_sub(f) < keep_ms)
    });
}

/// A sandbox was deleted: its commands are killed by the box going away; their records go now.
pub(crate) fn forget_sandbox(srv: &Server, id: &str) {
    lock(&srv.runs.m).retain(|_, r| r.sandbox != id);
    super::interp::forget(id);
    super::isolated::forget(id);
}

// ---------------------------------------------------------------------------------------------
// Routing.

/// execd's `RespondSuccess`: `null` data is a 200 with no body, anything else is its JSON.
pub(crate) fn success(json_line: &str) -> Resp {
    if json_line == "null" {
        Resp::empty(200)
    } else {
        Resp::json(200, json_line.to_string())
    }
}

fn execd_err(status: u16, code: &str, msg: &str) -> Done {
    Done::Resp(http::err(status, code, msg))
}

/// The sandbox an execution request is for, its token checked.
fn sandbox_for(srv: &Server, req: &Req, id: &str) -> Result<Sbx, Done> {
    let Some(s) = lookup(srv, id) else {
        return Err(execd_err(
            404,
            "KERN::SANDBOX_NOT_FOUND",
            &format!("Sandbox {id} not found"),
        ));
    };
    let presented = req
        .header("x-execd-access-token")
        .or_else(|| req.header("x-access-token"));
    let by_key = req
        .header("open-sandbox-api-key")
        .is_some_and(|k| super::same_secret(k, &srv.cfg.api_key));
    if !by_key && !presented.is_some_and(|t| super::same_secret(t, &s.token)) {
        return Err(execd_err(
            401,
            "UNAUTHORIZED",
            "missing or invalid X-EXECD-ACCESS-TOKEN for this sandbox",
        ));
    }
    if s.paused {
        return Err(execd_err(
            503,
            "SANDBOX_PAUSED",
            &format!("sandbox {id} is paused; resume it to run commands or reach its files"),
        ));
    }
    Ok(s)
}

pub(crate) fn route(
    srv: &Arc<Server>,
    req: &Req,
    body: &mut Body<'_>,
    w: &mut TcpStream,
    id: &str,
    rest: &[&str],
) -> Done {
    let s = match sandbox_for(srv, req, id) {
        Ok(s) => s,
        Err(d) => return d,
    };
    let m = req.method.as_str();
    match rest {
        ["ping"] => Done::Resp(Resp::empty(200)),
        ["command"] if m == "POST" => run_command(srv, &s, body, w),
        ["command"] if m == "DELETE" => interrupt(srv, req),
        ["command", "status", cid] if m == "GET" => command_status(srv, cid),
        ["command", cid, "logs"] if m == "GET" => command_logs(srv, req, cid),
        ["files", ..] | ["directories", ..] => files(srv, &s, req, body, w, rest, None),
        ["v1", "filesystem", uid, gid, tail @ ..] => {
            let (Ok(u), Ok(g)) = (uid.parse::<u32>(), gid.parse::<u32>()) else {
                return execd_err(400, "INVALID_REQUEST", "uid and gid must be numbers");
            };
            files(srv, &s, req, body, w, tail, Some((u, g)))
        }
        ["metrics"] if m == "GET" => metrics(srv, &s),
        ["metrics", "watch"] if m == "GET" => metrics_watch(srv, &s, w),
        ["code", ..] => super::interp::code_route(srv, &s, req, body, w, &rest[1..]),
        ["session", ..] => super::interp::session_route(srv, &s, req, body, w, &rest[1..]),
        ["v1", "isolated", ..] => super::interp::isolated_route(srv, &s, req, body, w, &rest[2..]),
        _ => execd_err(
            404,
            "INVALID_REQUEST",
            &format!("no route for {} {}", req.method, req.path),
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// Events.

pub(crate) fn event(kind: &str, extra: &str) -> Vec<u8> {
    let mut e = format!("{{\"type\":\"{kind}\"");
    if !extra.is_empty() {
        e.push(',');
        e.push_str(extra);
    }
    e.push_str(&format!(",\"timestamp\":{}}}\n\n", now_ms()));
    e.into_bytes()
}

pub(crate) fn text_event(kind: &str, text: &str) -> Vec<u8> {
    event(kind, &format!("\"text\":{}", json_str(text)))
}

/// The answer head of an event stream, as execd writes it.
pub(crate) fn start_stream(w: &mut TcpStream) -> Chunked<'_> {
    Chunked::start(
        w,
        200,
        "text/event-stream",
        &[
            ("Cache-Control", "no-cache".to_string()),
            ("X-Accel-Buffering", "no".to_string()),
        ],
    )
}

/// The `error` event of a command that did not exit 0.
pub(crate) fn error_event(
    ename: &str,
    evalue: &str,
    traceback: &str,
    code: Option<i32>,
) -> Vec<u8> {
    let mut e = format!(
        "\"error\":{{\"ename\":{},\"evalue\":{},\"traceback\":[{}]",
        json_str(ename),
        json_str(evalue),
        json_str(traceback)
    );
    if let Some(c) = code {
        e.push_str(&format!(",\"exit_code\":{c}"));
    }
    e.push('}');
    event("error", &e)
}

// ---------------------------------------------------------------------------------------------
// Running a command.

/// The shell a sandbox's commands run under: bash when the image has it, as execd chooses.
pub(crate) fn shell_of(srv: &Server, s: &Sbx) -> Vec<String> {
    let found = match &s.shell {
        Some(sh) => sh.clone(),
        None => {
            let probe = fs_call(
                srv,
                s,
                "which",
                "{\"paths\":[\"/bin/bash\",\"/usr/bin/bash\",\"/usr/local/bin/bash\"]}",
                None,
            );
            let sh = match probe {
                Ok(line) => json::parse(line.trim())
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_else(|| "sh".to_string()),
                Err(_) => "sh".to_string(),
            };
            srv.store.update(&s.id, |r| r.shell = Some(sh.clone()));
            sh
        }
    };
    if found == "sh" {
        vec!["sh".into()]
    } else {
        vec![found, "--noprofile".into(), "--norc".into()]
    }
}

/// What a command request asks for.
pub(crate) struct CmdSpec {
    pub(crate) argv: Vec<String>,
    pub(crate) content: String,
    pub(crate) cwd: Option<String>,
    pub(crate) env: Vec<(String, String)>,
    pub(crate) user: Option<String>,
    pub(crate) timeout: Option<Duration>,
    pub(crate) background: bool,
    /// Keep stdin attached (`kern exec -i`), for a session's shell.
    pub(crate) interactive: bool,
    /// An isolated session's nested namespaces (`KERN_EXEC_ISOLATE`).
    pub(crate) isolate: Option<String>,
}

/// The variables of the sandbox's `EXECD_ENVS` file, read now (a command sees a `set_env` made just
/// before it). Empty when the file is not there.
pub(crate) fn file_env(srv: &Server, s: &Sbx) -> Vec<(String, String)> {
    let path = s
        .env
        .iter()
        .rev()
        .find(|(k, _)| k == "EXECD_ENVS")
        .map_or(super::envfile::DEFAULT_PATH, |(_, v)| v.as_str());
    match read_text(srv, s, path, 1 << 20) {
        Some(text) => super::envfile::parse(&text, &s.env),
        None => Vec::new(),
    }
}

/// A text file of the box, at most `max` bytes, `None` when it is not there or not readable.
pub(crate) fn read_text(srv: &Server, s: &Sbx, path: &str, max: u64) -> Option<String> {
    let mut child = Command::new(&srv.cfg.kern)
        .args(["__osb-fs", &s.boxname, "read"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut i) = child.stdin.take() {
        let _ = writeln!(i, "{{\"path\":{},\"limit\":{max}}}", json_str(path));
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.split_once('\n').map(|(_, b)| b.to_string())
}

/// `kern exec` for `spec` in sandbox `s`, with the marker set; stdin closed.
pub(crate) fn exec_command(srv: &Server, s: &Sbx, spec: &CmdSpec, marker: &str) -> Command {
    let mut c = Command::new(&srv.cfg.kern);
    c.arg("exec").arg(&s.boxname);
    if spec.interactive {
        c.arg("-i");
    }
    if let Some(iso) = &spec.isolate {
        c.env("KERN_EXEC_ISOLATE", iso);
        // An isolated session always runs under bubblewrap's floor in execd, and the sandbox's.
        c.env(
            "KERN_EXEC_FLOOR",
            super::hardening::session_floor(s.floor.as_deref()),
        );
    } else if let Some(f) = &s.floor {
        c.env("KERN_EXEC_FLOOR", f);
    }
    if let Some(u) = &spec.user {
        c.arg("-u").arg(u);
    }
    if let Some(d) = &spec.cwd {
        c.arg("-w").arg(d);
    }
    for (k, v) in &spec.env {
        c.arg("--env").arg(format!("{k}={v}"));
    }
    c.arg("--env").arg(format!("KERN_OSB_RUN={marker}"));
    c.arg("--").args(&spec.argv);
    c.stdin(if spec.interactive {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    c
}

/// Kill every process of the box that carries `marker`.
pub(crate) fn kill_marker(srv: &Server, s: &Sbx, marker: &str, signal: i32) {
    let _ = fs_call(
        srv,
        s,
        "kill",
        &format!("{{\"marker\":{},\"signal\":{signal}}}", json_str(marker)),
        None,
    );
}

fn run_command(srv: &Arc<Server>, s: &Sbx, body: &mut Body<'_>, w: &mut TcpStream) -> Done {
    let v = match json_body(body) {
        Ok(v) => v,
        Err(d) => return d,
    };
    let command = v.get("command").and_then(Value::as_str).unwrap_or("");
    let argv_req: Vec<String> = super::store::strings_of(v.get("argv"));
    if command.is_empty() == argv_req.is_empty() {
        return execd_err(
            400,
            "INVALID_REQUEST",
            "invalid request, validation error exactly one of command or argv is required",
        );
    }
    let argv = if argv_req.is_empty() {
        let mut a = shell_of(srv, s);
        a.push("-c".into());
        a.push(command.to_string());
        a
    } else {
        argv_req.clone()
    };
    let user = match (
        v.get("uid").and_then(Value::as_i64),
        v.get("gid").and_then(Value::as_i64),
    ) {
        (Some(u), Some(g)) if u >= 0 && g >= 0 => Some(format!("{u}:{g}")),
        (Some(u), None) if u >= 0 => Some(u.to_string()),
        (None, Some(g)) if g >= 0 => Some(format!("0:{g}")),
        (None, None) => None,
        _ => return execd_err(400, "INVALID_REQUEST", "uid and gid must not be negative"),
    };
    let timeout = v
        .get("timeout")
        .and_then(Value::as_i64)
        .filter(|t| *t > 0)
        .map(|t| Duration::from_millis(u64::try_from(t).unwrap_or(0)));
    let spec = CmdSpec {
        content: if command.is_empty() {
            argv_req.join(" ")
        } else {
            command.to_string()
        },
        argv,
        cwd: v
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
            .map(str::to_string),
        // The env file first, the request's own `envs` over it (execd's order).
        env: {
            let mut e = file_env(srv, s);
            e.extend(super::store::pairs_of(v.get("envs")));
            e
        },
        user,
        timeout,
        background: v
            .get("background")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        interactive: false,
        isolate: None,
    };
    if let Some(cwd) = &spec.cwd {
        // execd refuses a working directory that is not there before any event.
        let probe = fs_call(
            srv,
            s,
            "info",
            &format!("{{\"paths\":[{}]}}", json_str(cwd)),
            None,
        );
        if probe.is_err() {
            return Done::Resp(http::err(
                400,
                "INVALID_REQUEST_BODY",
                &format!(
                    "invalid request, validation error working directory does not exist: {cwd}: stat {cwd}: no such file or directory"
                ),
            ));
        }
    }
    if spec.background {
        Done::Streamed(run_background(srv, s, spec, w))
    } else {
        Done::Streamed(run_foreground(srv, s, &spec, w))
    }
}

/// The longest piece of a line sent as one event (execd's `maxScanLineBytes`): a command that never
/// writes a newline is delivered in pieces of this size.
const MAX_LINE: usize = 16 << 20;

/// Output from `r` into `tx` as `(kind, fragment)`, cut as execd 1.3.0 cuts it: after every `\n` and
/// every `\r`, the terminator kept in the fragment (the spec: "event text preserves the original line
/// endings"), an over-long line in pieces that end on a character boundary, the unterminated tail
/// last.
pub(crate) fn pump_lines(r: impl Read, kind: u8, tx: mpsc::Sender<(u8, Vec<u8>)>) {
    let mut r = BufReader::with_capacity(64 * 1024, r);
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let buf = match r.fill_buf() {
            Ok(b) if !b.is_empty() => b,
            _ => break,
        };
        let mut used = 0;
        for (i, &b) in buf.iter().enumerate() {
            if b == b'\n' || b == b'\r' {
                pending.extend_from_slice(&buf[used..=i]);
                used = i + 1;
                if tx.send((kind, std::mem::take(&mut pending))).is_err() {
                    return;
                }
            }
        }
        pending.extend_from_slice(&buf[used..]);
        let n = buf.len();
        r.consume(n);
        while pending.len() > MAX_LINE {
            let cut = last_rune_boundary(&pending[..MAX_LINE]);
            let rest = pending.split_off(cut.max(1));
            if tx
                .send((kind, std::mem::replace(&mut pending, rest)))
                .is_err()
            {
                return;
            }
        }
    }
    if !pending.is_empty() {
        let _ = tx.send((kind, pending));
    }
}

/// A duration as Go's `time.Duration.String` writes it (`500ms`, `1s`, `1.5s`, `2m0s`, `1h1m1s`),
/// which execd's timeout message carries.
pub(crate) fn go_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms == 0 {
        return "0s".into();
    }
    if ms < 1000 {
        return format!("{ms}ms");
    }
    let total_s = d.as_secs();
    let frac_ms = (ms % 1000) as u64;
    let (h, m, s) = (total_s / 3600, (total_s % 3600) / 60, total_s % 60);
    let secs = if frac_ms == 0 {
        format!("{s}s")
    } else {
        let f = format!("{frac_ms:03}");
        format!("{s}.{}s", f.trim_end_matches('0'))
    };
    match (h, m) {
        (0, 0) => secs,
        (0, m) => format!("{m}m{secs}"),
        (h, m) => format!("{h}h{m}m{secs}"),
    }
}

fn exit_of(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| status.signal().map_or(-1, |s| 128 + s))
}

/// A command whose events are streamed until it exits.
fn run_foreground(srv: &Arc<Server>, s: &Sbx, spec: &CmdSpec, w: &mut TcpStream) -> bool {
    let id = super::random_hex(16);
    let marker = super::random_hex(12);
    let started = now_ms();
    let t0 = Instant::now();
    let mut cmd = exec_command(srv, s, spec, &marker);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = cmd.spawn();
    let run = Arc::new(Run {
        id: id.clone(),
        sandbox: s.id.clone(),
        boxname: s.boxname.clone(),
        content: spec.content.clone(),
        background: false,
        started_ms: started,
        marker: marker.clone(),
        state: Mutex::new(RunState {
            running: true,
            ..RunState::default()
        }),
        log: Mutex::new((0, Vec::new())),
    });
    srv.runs.put(Arc::clone(&run));
    let mut out = start_stream(w);
    out.send(&text_event("init", &id));
    let mut child: Child = match child {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("start: {e}");
            out.send(&error_event("CommandExecError", &msg, &msg, None));
            finish(&run, 255, &msg);
            return out.finish();
        }
    };
    out.send(&text_event("ping", "pong"));
    let mut transcript = super::Transcript::new(&s.boxname, "sh", &spec.content);
    let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
    let mut readers = Vec::new();
    if let Some(o) = child.stdout.take() {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || pump_lines(o, 1, tx)));
    }
    if let Some(e) = child.stderr.take() {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || pump_lines(e, 2, tx)));
    }
    drop(tx);
    let deadline = spec.timeout.map(|t| t0 + t);
    let mut last_ping = Instant::now();
    let mut timed_out = false;
    let mut client_gone = false;
    loop {
        let wait = match deadline {
            Some(d) => PING_EVERY
                .saturating_sub(last_ping.elapsed())
                .min(d.saturating_duration_since(Instant::now())),
            None => PING_EVERY.saturating_sub(last_ping.elapsed()),
        };
        match rx.recv_timeout(wait.max(Duration::from_millis(1))) {
            Ok((kind, line)) => {
                let k = if kind == 1 { "stdout" } else { "stderr" };
                transcript.push(kind != 1, &line);
                if !out.send(&text_event(k, &String::from_utf8_lossy(&line))) && !client_gone {
                    // The client is gone: execd's request context ends and the command is killed.
                    client_gone = true;
                    kill_marker(srv, s, &marker, libc::SIGKILL);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if deadline.is_some_and(|d| Instant::now() >= d) && !timed_out {
                    timed_out = true;
                    kill_marker(srv, s, &marker, libc::SIGKILL);
                }
                if last_ping.elapsed() >= PING_EVERY {
                    last_ping = Instant::now();
                    if !out.send(&text_event("ping", "pong")) && !client_gone {
                        client_gone = true;
                        kill_marker(srv, s, &marker, libc::SIGKILL);
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    for r in readers {
        let _ = r.join();
    }
    let code = child.wait().map(exit_of).unwrap_or(-1);
    let elapsed = u64::try_from(t0.elapsed().as_millis()).unwrap_or(0);
    let interrupted = lock(&run.state).exit_code == Some(-1);
    if timed_out || interrupted {
        let what = if timed_out {
            format!(
                "command timed out after {}: signal: killed",
                go_duration(spec.timeout.unwrap_or_default())
            )
        } else {
            "signal: killed".to_string()
        };
        let ename = if timed_out {
            "CommandTimeout"
        } else {
            "CommandExecError"
        };
        out.send(&error_event(ename, "-1", &what, Some(-1)));
        finish(&run, -1, &what);
        transcript.push(true, what.as_bytes());
        transcript.keep(srv, -1);
    } else if code == 0 {
        let extra = if elapsed > 0 {
            format!("\"execution_time\":{elapsed},\"exit_code\":0")
        } else {
            "\"exit_code\":0".to_string()
        };
        out.send(&event("execution_complete", &extra));
        finish(&run, 0, "");
        transcript.keep(srv, 0);
    } else {
        let msg = format!("exit status {code}");
        out.send(&error_event(
            "CommandExecError",
            &code.to_string(),
            &msg,
            Some(code),
        ));
        finish(&run, code, &msg);
        transcript.keep(srv, code);
    }
    out.finish() && !client_gone
}

fn finish(run: &Run, code: i32, error: &str) {
    let mut st = lock(&run.state);
    st.running = false;
    if st.exit_code.is_none() {
        st.exit_code = Some(code);
    }
    if st.error.is_empty() {
        st.error = error.to_string();
    }
    st.finished_ms = Some(now_ms());
}

/// Start `spec` in the background: its combined output kept for the logs route, its end recorded
/// for the status route. The run, or why it could not start.
pub(crate) fn spawn_background(
    srv: &Arc<Server>,
    s: &Sbx,
    spec: &CmdSpec,
) -> Result<Arc<Run>, String> {
    let id = super::random_hex(16);
    let marker = super::random_hex(12);
    // One pipe for both streams, so the log keeps the order the command wrote in.
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid two-element array for the kernel to fill.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    use std::os::fd::FromRawFd;
    // SAFETY: both descriptors were just made by `pipe2` and are owned here once each.
    let (mut r, wfd) = unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::os::fd::OwnedFd::from_raw_fd(fds[1]),
        )
    };
    let w2 = wfd.try_clone().map_err(|e| e.to_string())?;
    let mut cmd = exec_command(srv, s, spec, &marker);
    cmd.stdout(Stdio::from(wfd)).stderr(Stdio::from(w2));
    let run = Arc::new(Run {
        id,
        sandbox: s.id.clone(),
        boxname: s.boxname.clone(),
        content: spec.content.clone(),
        background: true,
        started_ms: now_ms(),
        marker,
        state: Mutex::new(RunState {
            running: true,
            ..RunState::default()
        }),
        log: Mutex::new((0, Vec::new())),
    });
    let spawned = cmd.spawn();
    // The parent's copies of the write end must close, or the reader never sees the end.
    drop(cmd);
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("failed to start commands: {e}");
            finish(&run, 255, &msg);
            srv.runs.put(Arc::clone(&run));
            return Err(msg);
        }
    };
    srv.runs.put(Arc::clone(&run));
    let run2 = Arc::clone(&run);
    let _ = std::thread::Builder::new()
        .name("osb-bg-log".into())
        .spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut l = lock(&run2.log);
                        l.1.extend_from_slice(&buf[..n]);
                        if l.1.len() > MAX_LOG_KEEP {
                            let cut = l.1.len() - MAX_LOG_KEEP;
                            l.1.drain(..cut);
                            l.0 += cut as u64;
                        }
                    }
                }
            }
        });
    let srv2 = Arc::clone(srv);
    let s2 = s.clone();
    let run2 = Arc::clone(&run);
    let timeout = spec.timeout;
    let _ = std::thread::Builder::new()
        .name("osb-bg-wait".into())
        .spawn(move || {
            if let Some(t) = timeout {
                let deadline = Instant::now() + t;
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => break,
                        Ok(None) => {}
                    }
                    if Instant::now() >= deadline {
                        kill_marker(&srv2, &s2, &run2.marker, libc::SIGKILL);
                        let mut st = lock(&run2.state);
                        st.error =
                            format!("command timed out after {}: signal: killed", go_duration(t));
                        st.exit_code = Some(-1);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            let code = child.wait().map(exit_of).unwrap_or(-1);
            let err = if code == 0 {
                String::new()
            } else {
                format!("exit status {code}")
            };
            finish(&run2, code, &err);
        });
    Ok(run)
}

/// A command left running: `init` and `execution_complete` are sent at once, its combined output
/// is kept for `/command/<id>/logs`, its end for `/command/status/<id>`.
fn run_background(srv: &Arc<Server>, s: &Sbx, spec: CmdSpec, w: &mut TcpStream) -> bool {
    let t0 = Instant::now();
    let started = spawn_background(srv, s, &spec);
    let mut out = start_stream(w);
    match started {
        Ok(run) => {
            out.send(&text_event("init", &run.id));
            let elapsed = u64::try_from(t0.elapsed().as_millis()).unwrap_or(0);
            let extra = if elapsed > 0 {
                format!("\"execution_time\":{elapsed}")
            } else {
                String::new()
            };
            out.send(&event("execution_complete", &extra));
        }
        Err(msg) => {
            out.send(&text_event("init", &super::random_hex(16)));
            out.send(&error_event("CommandExecError", &msg, &msg, None));
        }
    }
    out.finish()
}

fn interrupt(srv: &Arc<Server>, req: &Req) -> Done {
    let Some(id) = req.param("id").filter(|x| !x.is_empty()) else {
        return execd_err(400, "MISSING_QUERY", "missing query parameter 'id'");
    };
    let Some(run) = srv.runs.get(id) else {
        return execd_err(
            500,
            "RUNTIME_ERROR",
            &format!("error interruptting code context. command not found: {id}"),
        );
    };
    if let Some(s) = lookup(srv, &run.sandbox) {
        {
            let mut st = lock(&run.state);
            if st.running {
                st.exit_code = Some(-1);
                st.error = "signal: killed".into();
            }
        }
        kill_marker(srv, &s, &run.marker, libc::SIGKILL);
    }
    Done::Resp(Resp::empty(200))
}

fn command_status(srv: &Arc<Server>, cid: &str) -> Done {
    let Some(run) = srv.runs.get(cid) else {
        return execd_err(404, "INVALID_REQUEST", &format!("command not found: {cid}"));
    };
    let st = lock(&run.state);
    let mut o = format!(
        "{{\"id\":{},\"content\":{},\"running\":{}",
        json_str(&run.id),
        json_str(&run.content),
        st.running
    );
    match st.exit_code {
        Some(c) if !st.running => o.push_str(&format!(",\"exit_code\":{c}")),
        _ => o.push_str(",\"exit_code\":null"),
    }
    if !st.error.is_empty() {
        o.push_str(&format!(",\"error\":{}", json_str(&st.error)));
    }
    o.push_str(&format!(
        ",\"started_at\":{}",
        json_str(&rfc3339_ms(run.started_ms))
    ));
    match st.finished_ms {
        Some(f) => o.push_str(&format!(",\"finished_at\":{}}}", json_str(&rfc3339_ms(f)))),
        None => o.push_str(",\"finished_at\":null}"),
    }
    let _ = &run.boxname;
    Done::Resp(Resp::json(200, o))
}

/// The end of the last whole UTF-8 sequence in `b`.
fn last_rune_boundary(b: &[u8]) -> usize {
    let mut i = b.len();
    let mut back = 0;
    while i > 0 && back < 4 {
        i -= 1;
        back += 1;
        let c = b[i];
        if c & 0xC0 != 0x80 {
            let need = if c < 0x80 {
                1
            } else if c >> 5 == 0b110 {
                2
            } else if c >> 4 == 0b1110 {
                3
            } else if c >> 3 == 0b11110 {
                4
            } else {
                1
            };
            return if b.len() - i >= need { b.len() } else { i };
        }
    }
    b.len()
}

/// A run's state as the status routes report it: running, exit code, error, start, end.
pub(crate) type RunSnapshot = (bool, Option<i32>, String, u64, Option<u64>);

/// A run's state for the isolated sessions' status route.
pub(crate) fn run_snapshot(srv: &Server, id: &str) -> Option<RunSnapshot> {
    let run = srv.runs.get(id)?;
    let st = lock(&run.state);
    Some((
        st.running,
        st.exit_code,
        st.error.clone(),
        run.started_ms,
        st.finished_ms,
    ))
}

/// A background run's output from `cursor` on (the isolated sessions' logs route).
pub(crate) fn logs_of(srv: &Arc<Server>, req: &Req, id: &str) -> Done {
    command_logs(srv, req, id)
}

fn command_logs(srv: &Arc<Server>, req: &Req, cid: &str) -> Done {
    let cursor = match req.param("cursor") {
        None | Some("") => 0i64,
        Some(c) => match c.parse::<i64>() {
            Ok(x) if x >= 0 => x,
            Ok(_) => return execd_err(400, "INVALID_REQUEST", "cursor cannot be negative"),
            Err(_) => return execd_err(400, "INVALID_REQUEST", "cursor must be an integer"),
        },
    };
    let Some(run) = srv.runs.get(cid) else {
        return execd_err(404, "INVALID_REQUEST", &format!("command not found: {cid}"));
    };
    if !run.background {
        return execd_err(
            404,
            "INVALID_REQUEST",
            &format!("command {cid} is not running in background"),
        );
    }
    let l = lock(&run.log);
    let (dropped, buf) = (&l.0, &l.1);
    let end = dropped + buf.len() as u64;
    let cursor = u64::try_from(cursor).unwrap_or(0).min(end).max(*dropped);
    let start = usize::try_from(cursor - dropped).unwrap_or(0);
    let mut data = &buf[start..];
    if data.len() >= MAX_LOG_READ {
        data = &data[..MAX_LOG_READ];
        data = &data[..last_rune_boundary(data)];
    }
    let next = cursor + data.len() as u64;
    Done::Resp(
        Resp::text(200, data.to_vec()).with_header("EXECD-COMMANDS-TAIL-CURSOR", next.to_string()),
    )
}

// ---------------------------------------------------------------------------------------------
// Files: `kern __osb-fs`.

/// A failed file operation, as `__osb-fs` reported it.
pub(crate) struct FsErr {
    pub(crate) status: u16,
    pub(crate) code: String,
    pub(crate) message: String,
}

impl FsErr {
    fn resp(&self) -> Resp {
        http::err(self.status, &self.code, &self.message)
    }
}

fn fs_err_of(line: &str) -> FsErr {
    match json::parse(line.trim()) {
        Ok(v) => FsErr {
            status: v
                .get("status")
                .and_then(Value::as_i64)
                .and_then(|x| u16::try_from(x).ok())
                .unwrap_or(500),
            code: v
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("RUNTIME_ERROR")
                .to_string(),
            message: v
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("file operation failed")
                .to_string(),
        },
        Err(_) => FsErr {
            status: 500,
            code: "RUNTIME_ERROR".into(),
            message: format!("file operation failed: {}", line.trim()),
        },
    }
}

/// Run one `__osb-fs` operation with a JSON request; its JSON answer.
pub(crate) fn fs_call(
    srv: &Server,
    s: &Sbx,
    op: &str,
    request: &str,
    ident: Option<(u32, u32)>,
) -> Result<String, FsErr> {
    let request = with_ident(request, ident);
    let child = Command::new(&srv.cfg.kern)
        .args(["__osb-fs", &s.boxname, op])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            return Err(FsErr {
                status: 500,
                code: "RUNTIME_ERROR".into(),
                message: e.to_string(),
            })
        }
    };
    if let Some(mut i) = child.stdin.take() {
        let _ = i.write_all(request.as_bytes());
        let _ = i.write_all(b"\n");
    }
    let out = child.wait_with_output();
    match out {
        Ok(o) => {
            let text = String::from_utf8_lossy(&o.stdout).into_owned();
            if o.status.success() {
                Ok(text)
            } else {
                Err(fs_err_of(&text))
            }
        }
        Err(e) => Err(FsErr {
            status: 500,
            code: "RUNTIME_ERROR".into(),
            message: e.to_string(),
        }),
    }
}

thread_local! {
    /// The process whose view of the files a request of this thread is answered in (an isolated
    /// session's shell), set by the isolated routes around their call to [`files`].
    pub(crate) static VIEW_PID: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

/// The request with the identity the `/v1/filesystem/<uid>/<gid>` routes ask for, and the view of
/// an isolated session when this thread is answering one.
fn with_ident(request: &str, ident: Option<(u32, u32)>) -> String {
    let mut extra = String::new();
    if let Some((u, g)) = ident {
        extra.push_str(&format!("\"uid\":{u},\"gid\":{g}"));
    }
    if let Some(p) = VIEW_PID.with(std::cell::Cell::get) {
        if !extra.is_empty() {
            extra.push(',');
        }
        extra.push_str(&format!("\"root_pid\":{p}"));
    }
    if extra.is_empty() {
        return request.to_string();
    }
    match request.trim().strip_suffix('}') {
        Some(head) if head.trim() == "{" => format!("{{{extra}}}"),
        Some(head) => format!("{head},{extra}}}"),
        None => request.to_string(),
    }
}

fn paths_json<'a>(it: impl Iterator<Item = &'a str>) -> String {
    let v: Vec<String> = it.map(json_str).collect();
    format!("[{}]", v.join(","))
}

pub(crate) fn files(
    srv: &Arc<Server>,
    s: &Sbx,
    req: &Req,
    body: &mut Body<'_>,
    w: &mut TcpStream,
    rest: &[&str],
    ident: Option<(u32, u32)>,
) -> Done {
    let m = req.method.as_str();
    let simple = |op: &str, request: String| -> Done {
        match fs_call(srv, s, op, &request, ident) {
            Ok(line) => Done::Resp(success(line.trim())),
            Err(e) => Done::Resp(e.resp()),
        }
    };
    let need_path = |key: &'static str| need_param(req, key);
    match (m, rest) {
        ("GET", ["files", "info"]) => match need_path("path") {
            Ok(p) => simple(
                "info",
                format!("{{\"paths\":{}}}", paths_json(p.into_iter())),
            ),
            Err(d) => d,
        },
        ("DELETE", ["files"]) => match need_path("path") {
            Ok(p) => simple("rm", format!("{{\"paths\":{}}}", paths_json(p.into_iter()))),
            Err(d) => d,
        },
        ("DELETE", ["directories"]) => match need_path("path") {
            Ok(p) => simple(
                "rmdir",
                format!("{{\"paths\":{}}}", paths_json(p.into_iter())),
            ),
            Err(d) => d,
        },
        ("POST", ["files", "permissions"]) | ("POST", ["directories"]) => {
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            if v.as_object().is_none() {
                return execd_err(
                    400,
                    "INVALID_REQUEST",
                    "error parsing request, MAYBE invalid body format. expected an object",
                );
            }
            let op = if rest == ["directories"] {
                "mkdir"
            } else {
                "chmod"
            };
            simple(op, format!("{{\"perms\":{}}}", to_json(&v)))
        }
        ("POST", ["files", "mv"]) => {
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            if v.as_array().is_none() {
                return execd_err(
                    400,
                    "INVALID_REQUEST",
                    "error parsing request, MAYBE invalid body format. expected an array",
                );
            }
            simple("mv", format!("{{\"items\":{}}}", to_json(&v)))
        }
        ("GET", ["files", "search"]) => {
            let Some(path) = req.param("path").filter(|p| !p.is_empty()) else {
                return execd_err(400, "MISSING_QUERY", "missing query parameter 'path'");
            };
            simple(
                "search",
                format!(
                    "{{\"path\":{},\"pattern\":{}}}",
                    json_str(path),
                    json_str(req.param("pattern").unwrap_or("**"))
                ),
            )
        }
        ("POST", ["files", "replace"]) => {
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            if v.as_object().is_none() {
                return execd_err(
                    400,
                    "INVALID_REQUEST",
                    "error parsing request, MAYBE invalid body format. expected an object",
                );
            }
            let verbose = req.param("verbose") == Some("true");
            match fs_call(
                srv,
                s,
                "replace",
                &format!("{{\"items\":{}}}", to_json(&v)),
                ident,
            ) {
                Ok(line) if verbose => Done::Resp(Resp::json(200, line.trim().to_string())),
                Ok(_) => Done::Resp(Resp::empty(200)),
                Err(e) => Done::Resp(e.resp()),
            }
        }
        ("GET", ["directories", "list"]) => {
            let Some(path) = req.param("path").filter(|p| !p.is_empty()) else {
                return execd_err(400, "MISSING_QUERY", "missing query parameter 'path'");
            };
            let depth = match req.param("depth") {
                None | Some("") => 1,
                Some(d) => match d.parse::<i64>() {
                    Ok(x) if x >= 0 => x,
                    _ => {
                        return execd_err(
                            400,
                            "INVALID_REQUEST",
                            &format!("invalid query parameter 'depth': {d}"),
                        )
                    }
                },
            };
            simple(
                "ls",
                format!("{{\"path\":{},\"depth\":{depth}}}", json_str(path)),
            )
        }
        ("POST", ["files", "upload"]) => upload(srv, s, req, body, ident),
        ("GET", ["files", "download"]) | ("HEAD", ["files", "download"]) => {
            download(srv, s, req, w, ident)
        }
        _ => execd_err(
            404,
            "INVALID_REQUEST",
            &format!("no route for {} {}", req.method, req.path),
        ),
    }
}

/// Every value of a required repeated query parameter, `400 MISSING_QUERY` when there is none.
fn need_param<'a>(req: &'a Req, key: &'static str) -> Result<Vec<&'a str>, Done> {
    let v: Vec<&str> = req.params(key).collect();
    if v.is_empty() || v.iter().all(|p| p.is_empty()) {
        Err(execd_err(
            400,
            "MISSING_QUERY",
            &format!("missing query parameter '{key}'"),
        ))
    } else {
        Ok(v)
    }
}

/// `multipart/form-data` read as it arrives: parts in order, each a set of headers and a body.
struct Multipart<'b, 'a> {
    body: &'b mut Body<'a>,
    /// `\r\n--<boundary>`, what ends a part.
    delim: Vec<u8>,
    buf: Vec<u8>,
    /// The start of the unread data in `buf`.
    pos: usize,
    eof: bool,
    done: bool,
}

impl<'b, 'a> Multipart<'b, 'a> {
    fn new(body: &'b mut Body<'a>, boundary: &str) -> Self {
        let mut delim = b"\r\n--".to_vec();
        delim.extend_from_slice(boundary.as_bytes());
        // The first boundary has no CRLF before it; a leading CRLF is put in front so every
        // boundary looks the same.
        Multipart {
            body,
            delim,
            buf: b"\r\n".to_vec(),
            pos: 0,
            eof: false,
            done: false,
        }
    }

    fn fill(&mut self) -> bool {
        if self.eof {
            return false;
        }
        if self.pos > 0 && self.pos > self.buf.len() / 2 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut tmp = [0u8; 64 * 1024];
        match self.body.read(&mut tmp) {
            Ok(0) | Err(_) => {
                self.eof = true;
                false
            }
            Ok(n) => {
                self.buf.extend_from_slice(&tmp[..n]);
                true
            }
        }
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    /// Skip to the next part and read its headers. `None` at the end.
    fn next_part(&mut self) -> Option<Vec<(String, String)>> {
        if self.done {
            return None;
        }
        // Find the delimiter.
        loop {
            if let Some(i) = Self::find(&self.buf[self.pos..], &self.delim) {
                self.pos += i + self.delim.len();
                break;
            }
            let keep = self.delim.len();
            if self.buf.len() - self.pos > keep {
                self.pos = self.buf.len() - keep;
            }
            if !self.fill() {
                return None;
            }
        }
        // `--` after the delimiter ends the body; `\r\n` starts a part.
        while self.buf.len() - self.pos < 2 {
            if !self.fill() {
                return None;
            }
        }
        if &self.buf[self.pos..self.pos + 2] == b"--" {
            self.done = true;
            return None;
        }
        // Headers up to a blank line.
        loop {
            if let Some(i) = Self::find(&self.buf[self.pos..], b"\r\n\r\n") {
                let text = String::from_utf8_lossy(&self.buf[self.pos..self.pos + i]).into_owned();
                self.pos += i + 4;
                let headers = text
                    .split("\r\n")
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                    .collect();
                return Some(headers);
            }
            if self.buf.len() - self.pos > 64 * 1024 || !self.fill() {
                return None;
            }
        }
    }

    /// Read the current part's body into `out`, up to its delimiter (left for `next_part`).
    fn copy_part(&mut self, out: &mut dyn Write) -> std::io::Result<u64> {
        let mut n = 0u64;
        loop {
            if let Some(i) = Self::find(&self.buf[self.pos..], &self.delim) {
                out.write_all(&self.buf[self.pos..self.pos + i])?;
                n += i as u64;
                self.pos += i;
                return Ok(n);
            }
            // Everything but a tail that might be the start of the delimiter is part data.
            let avail = self.buf.len() - self.pos;
            if avail > self.delim.len() {
                let take = avail - self.delim.len();
                out.write_all(&self.buf[self.pos..self.pos + take])?;
                n += take as u64;
                self.pos += take;
            }
            if !self.fill() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the multipart body ends inside a part",
                ));
            }
        }
    }
}

fn part_name(headers: &[(String, String)]) -> Option<String> {
    let cd = headers
        .iter()
        .find(|(k, _)| k == "content-disposition")
        .map(|(_, v)| v.as_str())?;
    for p in cd.split(';') {
        let p = p.trim();
        if let Some(v) = p.strip_prefix("name=") {
            return Some(v.trim_matches('"').to_string());
        }
    }
    None
}

/// `POST /files/upload`: `metadata` then `file` parts, in pairs, each file streamed into the box.
fn upload(
    srv: &Arc<Server>,
    s: &Sbx,
    req: &Req,
    body: &mut Body<'_>,
    ident: Option<(u32, u32)>,
) -> Done {
    let ct = req.header("content-type").unwrap_or("");
    let Some(boundary) = ct
        .split(';')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("boundary="))
        .map(|b| b.trim_matches('"').to_string())
    else {
        return execd_err(
            400,
            "INVALID_REQUEST",
            "error parsing multipart form: no boundary",
        );
    };
    let mut mp = Multipart::new(body, &boundary);
    let mut pending_meta: Option<String> = None;
    let mut files = 0usize;
    while let Some(headers) = mp.next_part() {
        let name = part_name(&headers).unwrap_or_default();
        match name.as_str() {
            "metadata" => {
                let mut meta = Vec::new();
                if mp.copy_part(&mut meta).is_err() || meta.len() > 1 << 20 {
                    return execd_err(
                        400,
                        "INVALID_FILE_METADATA",
                        "error reading metadata content.",
                    );
                }
                let text = String::from_utf8_lossy(&meta).into_owned();
                match json::parse(text.trim()) {
                    Ok(v)
                        if v.get("path")
                            .and_then(Value::as_str)
                            .is_some_and(|p| !p.is_empty()) =>
                    {
                        pending_meta = Some(to_json(&v));
                    }
                    Ok(_) => {
                        return execd_err(400, "INVALID_FILE_METADATA", "metadata path is empty")
                    }
                    Err(e) => {
                        return execd_err(
                            400,
                            "INVALID_FILE_METADATA",
                            &format!("invalid metadata format. {e}"),
                        )
                    }
                }
            }
            "file" => {
                let Some(meta) = pending_meta.take() else {
                    return execd_err(400, "INVALID_FILE_METADATA", "metadata file is missing");
                };
                let meta = with_ident(&meta, ident);
                let child = Command::new(&srv.cfg.kern)
                    .args(["__osb-fs", &s.boxname, "write"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn();
                let mut child = match child {
                    Ok(c) => c,
                    Err(e) => return execd_err(500, "RUNTIME_ERROR", &e.to_string()),
                };
                let copied = match child.stdin.take() {
                    Some(mut i) => {
                        let head = i
                            .write_all(meta.as_bytes())
                            .and_then(|()| i.write_all(b"\n"));
                        let r = head.and_then(|()| mp.copy_part(&mut i));
                        drop(i);
                        r
                    }
                    None => Err(std::io::Error::other("no stdin")),
                };
                let out = child.wait_with_output();
                match (copied, out) {
                    (_, Ok(o)) if !o.status.success() => {
                        return Done::Resp(fs_err_of(&String::from_utf8_lossy(&o.stdout)).resp())
                    }
                    (Err(e), _) => {
                        return execd_err(500, "RUNTIME_ERROR", &format!("error writing file: {e}"))
                    }
                    (_, Err(e)) => return execd_err(500, "RUNTIME_ERROR", &e.to_string()),
                    _ => files += 1,
                }
            }
            _ => {
                // A field this endpoint does not take is read past.
                let _ = mp.copy_part(&mut std::io::sink());
            }
        }
    }
    if files == 0 && pending_meta.is_none() {
        return execd_err(400, "INVALID_FILE_METADATA", "metadata file is missing");
    }
    if pending_meta.is_some() {
        return execd_err(
            400,
            "INVALID_FILE_METADATA",
            "metadata and file count mismatch",
        );
    }
    Done::Resp(Resp::empty(200))
}

/// `GET /files/download`: the file's bytes, a `Range` or `offset`/`limit` honoured.
fn download(
    srv: &Arc<Server>,
    s: &Sbx,
    req: &Req,
    w: &mut TcpStream,
    ident: Option<(u32, u32)>,
) -> Done {
    let Some(path) = req.param("path").filter(|p| !p.is_empty()) else {
        return execd_err(400, "MISSING_QUERY", "missing query parameter 'path'");
    };
    let num = |k: &str| -> Result<Option<u64>, Done> {
        match req.param(k) {
            None | Some("") => Ok(None),
            Some(x) => match x.parse::<u64>() {
                Ok(n) if n >= 1 => Ok(Some(n)),
                _ => Err(execd_err(
                    400,
                    "INVALID_REQUEST",
                    &format!("invalid query parameter '{k}': {x}"),
                )),
            },
        }
    };
    let offset = match num("offset") {
        Ok(x) => x,
        Err(d) => return d,
    };
    let limit = match num("limit") {
        Ok(x) => x,
        Err(d) => return d,
    };
    // One process reads the size, applies the Range (or `offset`, 1-based as execd reads it, and
    // `limit`) and sends the bytes.
    // `offset`/`limit` are LINES (1-based), execd's `serveLineRange`; `Range` is bytes. The two are
    // refused together, as execd refuses them.
    if (offset.is_some() || limit.is_some()) && req.header("range").is_some() {
        return execd_err(
            400,
            "INVALID_REQUEST",
            "line-based reading (offset/limit) and byte range (Range header) are mutually exclusive",
        );
    }
    let mut request = format!("{{\"path\":{}", json_str(path));
    if let Some(r) = req.header("range") {
        request.push_str(&format!(",\"range\":{}", json_str(r)));
    } else if offset.is_some() || limit.is_some() {
        request.push_str(&format!(
            ",\"line_offset\":{},\"line_limit\":{}",
            offset.unwrap_or(1),
            limit.map_or(-1, |l| i64::try_from(l).unwrap_or(-1))
        ));
    }
    request.push('}');
    let request = with_ident(&request, ident);
    let child = Command::new(&srv.cfg.kern)
        .args(["__osb-fs", &s.boxname, "read"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return execd_err(500, "RUNTIME_ERROR", &e.to_string()),
    };
    if let Some(mut i) = child.stdin.take() {
        let _ = i.write_all(request.as_bytes());
        let _ = i.write_all(b"\n");
    }
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return execd_err(500, "RUNTIME_ERROR", "no output from the file reader");
    };
    let mut r = BufReader::with_capacity(256 * 1024, stdout);
    let mut head = String::new();
    if r.read_line(&mut head).is_err() {
        let _ = child.wait();
        return execd_err(500, "RUNTIME_ERROR", "the file reader stopped");
    }
    let hv = json::parse(head.trim()).ok();
    if hv.as_ref().and_then(|v| v.get("status")).is_some() {
        let _ = child.wait();
        return Done::Resp(fs_err_of(&head).resp());
    }
    let num = |k: &str| {
        hv.as_ref()
            .and_then(|v| v.get(k).and_then(Value::as_i64))
            .and_then(|x| u64::try_from(x).ok())
            .unwrap_or(0)
    };
    let (size, start, length) = (num("size"), num("start"), num("length"));
    if hv.as_ref().and_then(|v| v.get("unsatisfiable")).is_some() {
        let _ = child.wait();
        let r = req.header("range").unwrap_or("");
        return Done::Resp(
            http::err(
                416,
                "INVALID_RANGE",
                &format!("range {r} not satisfiable for size {size}"),
            )
            .with_header("Content-Range", format!("bytes */{size}")),
        );
    }
    let partial = hv
        .as_ref()
        .and_then(|v| v.get("partial").and_then(Value::as_bool))
        .unwrap_or(false);
    if hv.as_ref().and_then(|v| v.get("lines")).is_some() {
        // Lines: the length is not known before they are read; the answer is chunked.
        let mut out = Chunked::start(w, 200, "text/plain; charset=utf-8", &[]);
        let mut buf = [0u8; 64 * 1024];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !out.send(&buf[..n]) {
                        break;
                    }
                }
            }
        }
        let _ = child.wait();
        return Done::Streamed(out.finish());
    }
    let mtime = hv
        .as_ref()
        .and_then(|v| v.get("modified").and_then(Value::as_i64))
        .unwrap_or(0);
    let fname = path.rsplit('/').next().unwrap_or(path);
    let status = if partial { 206 } else { 200 };
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Disposition: attachment; filename={}\r\nLast-Modified: {}\r\nContent-Length: {length}\r\n",
        http::reason(status),
        json_str(fname),
        http_date(mtime)
    );
    if partial {
        head.push_str(&format!(
            "Content-Range: bytes {start}-{}/{size}\r\n",
            start + length.saturating_sub(1)
        ));
    }
    head.push_str("\r\n");
    if w.write_all(head.as_bytes()).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Done::Streamed(false);
    }
    if req.method == "HEAD" {
        let _ = child.kill();
        let _ = child.wait();
        return Done::Streamed(true);
    }
    let copied = std::io::copy(&mut r.by_ref().take(length), w).unwrap_or(0);
    let _ = w.flush();
    let _ = child.wait();
    Done::Streamed(copied == length)
}

/// An HTTP date (`Tue, 01 Dec 2026 07:54:30 GMT`).
fn http_date(secs: i64) -> String {
    let t = kern_common::rfc3339(u64::try_from(secs).unwrap_or(0));
    // `YYYY-MM-DDTHH:MM:SSZ`.
    let (y, mo, d) = (
        t.get(0..4)
            .and_then(|x| x.parse::<i64>().ok())
            .unwrap_or(1970),
        t.get(5..7)
            .and_then(|x| x.parse::<usize>().ok())
            .unwrap_or(1),
        t.get(8..10)
            .and_then(|x| x.parse::<i64>().ok())
            .unwrap_or(1),
    );
    let days = secs.div_euclid(86_400);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"]
        [usize::try_from(days.rem_euclid(7)).unwrap_or(0)];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{wd}, {d:02} {} {y:04} {} GMT",
        months.get(mo.saturating_sub(1)).copied().unwrap_or("Jan"),
        t.get(11..19).unwrap_or("00:00:00")
    )
}

// ---------------------------------------------------------------------------------------------
// Metrics.

fn metrics_json(srv: &Server, s: &Sbx) -> Option<String> {
    let (code, out, _) = kern(srv, &["stats", "--json", "--no-stream", &s.boxname]);
    if code != 0 {
        return None;
    }
    let v = json::parse(out.trim()).ok()?;
    let b = v.as_array()?.first()?.clone();
    let n = |k: &str| b.get(k).and_then(Value::as_f64);
    let host_cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
    let cpus = n("cpus").filter(|c| *c > 0.0).unwrap_or(host_cpus);
    let mem_total = n("mem_limit")
        .filter(|m| *m > 0.0)
        .unwrap_or_else(host_mem_bytes)
        / (1024.0 * 1024.0);
    let mem_used = n("mem_bytes").unwrap_or(0.0) / (1024.0 * 1024.0);
    let cpu_pct = n("cpu_percent").or_else(|| n("cpu_pct")).unwrap_or(0.0);
    Some(format!(
        "{{\"cpu_count\":{cpus},\"cpu_used_pct\":{cpu_pct},\"mem_total_mib\":{mem_total:.2},\"mem_used_mib\":{mem_used:.2},\"timestamp\":{}}}",
        now_ms()
    ))
}

fn host_mem_bytes() -> f64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|x| x.parse::<f64>().ok())
        })
        .map_or(0.0, |kb| kb * 1024.0)
}

fn metrics(srv: &Arc<Server>, s: &Sbx) -> Done {
    match metrics_json(srv, s) {
        Some(m) => Done::Resp(Resp::json(200, m)),
        None => execd_err(500, "RUNTIME_ERROR", "error reading the sandbox's metrics"),
    }
}

fn metrics_watch(srv: &Arc<Server>, s: &Sbx, w: &mut TcpStream) -> Done {
    let mut out = start_stream(w);
    while let Some(m) = metrics_json(srv, s) {
        let mut e = m.into_bytes();
        e.extend_from_slice(b"\n\n");
        if !out.send(&e) {
            return Done::Streamed(false);
        }
        std::thread::sleep(Duration::from_secs(1));
        if lookup(srv, &s.id).is_none() {
            break;
        }
    }
    Done::Streamed(out.finish())
}

// ---------------------------------------------------------------------------------------------
// The egress sidecar (`/sandboxes/<id>/proxy/18080/...`) and the lifecycle's network policy and
// credential vault: kern's egress proxy, its lists changed while the box runs.

pub(crate) use super::egress::{egress_route, policy_route, vault_route};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_as_go_writes_them() {
        assert_eq!(go_duration(Duration::from_millis(500)), "500ms");
        assert_eq!(go_duration(Duration::from_secs(1)), "1s");
        assert_eq!(go_duration(Duration::from_millis(1500)), "1.5s");
        assert_eq!(go_duration(Duration::from_secs(120)), "2m0s");
        assert_eq!(go_duration(Duration::from_secs(3661)), "1h1m1s");
    }

    #[test]
    fn output_is_cut_after_each_line_ending_as_execd_cuts_it() {
        let (tx, rx) = mpsc::channel();
        pump_lines(&b"a\rb\nc"[..], 1, tx);
        let got: Vec<Vec<u8>> = rx.iter().map(|(_, f)| f).collect();
        assert_eq!(got, vec![b"a\r".to_vec(), b"b\n".to_vec(), b"c".to_vec()]);
    }

    #[test]
    fn a_log_page_never_ends_inside_a_character() {
        let s = "aè".as_bytes();
        assert_eq!(last_rune_boundary(s), 3);
        assert_eq!(last_rune_boundary(&s[..2]), 1);
        assert_eq!(last_rune_boundary(b"abc"), 3);
    }

    #[test]
    fn an_identity_is_added_to_a_request() {
        assert_eq!(
            with_ident("{\"a\":1}", Some((1, 2))),
            "{\"a\":1,\"uid\":1,\"gid\":2}"
        );
        assert_eq!(with_ident("{}", Some((1, 2))), "{\"uid\":1,\"gid\":2}");
        assert_eq!(with_ident("{}", None), "{}");
    }

    #[test]
    fn an_http_date_is_rfc_7231() {
        assert_eq!(http_date(1_796_111_670), "Tue, 01 Dec 2026 07:54:30 GMT");
    }
}
