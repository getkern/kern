//! The interpreters of the execution plane: code contexts (`/code`), bash sessions (`/session`)
//! and isolated sessions (`/v1/isolated`).
//!
//! CODE CONTEXTS are Jupyter kernels, as in OpenSandbox: their `code-interpreter` image starts a
//! Jupyter server on the sandbox's own loopback (`127.0.0.1:44771`), and execd drives it. Here the
//! server is reached from the host inside the box's network namespace
//! (`kern_isolation::connect_in_box`), its token read from the runtime file Jupyter writes in the
//! box (`/tmp/opensandbox-jupyter.*/jpserver-*.json`, found the way execd finds it), and a context is
//! a Jupyter session whose kernel is driven over its WebSocket channel. The events are execd's:
//! `stdout`/`stderr` for each stream message, `execution_count` and `result` for an
//! `execute_result` (its `text/plain` named `text`), and at the end `execution_count`, `status ok`,
//! then `error` or `execution_complete`.
//!
//! BASH SESSIONS are execd's: each run is a fresh shell given the session's environment and working
//! directory, the command, then `export -p`, `pwd` and the exit code between markers, which become
//! the session's state for the next run.

use super::execd::{
    error_event, event, exec_command, kill_marker, shell_of, start_stream, text_event, CmdSpec,
};
use super::http::{self, Body, Req, Resp};
use super::lifecycle::json_body;
use super::store::Sbx;
use super::{now_ms, Done, Server};
use kern_common::json::{self, Value};
use kern_common::json_str;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One code context: a Jupyter session and its kernel.
pub(crate) struct Ctx {
    pub(crate) sandbox: String,
    pub(crate) language: String,
    pub(crate) id: String,
    kernel: String,
    busy: AtomicBool,
    /// The context's WebSocket to its kernel, kept open between runs (see `open_ready`), and the
    /// Jupyter session every message of the context carries.
    ws: Mutex<Option<Ws>>,
    session: String,
}

/// One bash session: its environment and working directory between runs.
pub(crate) struct BashSession {
    pub(crate) sandbox: String,
    state: Mutex<(Vec<(String, String)>, String)>,
    busy: AtomicBool,
}

static CONTEXTS: Mutex<Option<HashMap<String, Arc<Ctx>>>> = Mutex::new(None);
static DEFAULTS: Mutex<Option<HashMap<(String, String), String>>> = Mutex::new(None);
/// The `(sandbox, language)` default contexts a warm-up is still making (`warm`).
static WARMING: Mutex<Option<HashSet<(String, String)>>> = Mutex::new(None);
static SESSIONS: Mutex<Option<HashMap<String, Arc<BashSession>>>> = Mutex::new(None);
/// `(port, token)` of each sandbox's Jupyter server, once found.
static JUPYTER: Mutex<Option<HashMap<String, (u16, String)>>> = Mutex::new(None);

fn ctxs() -> MutexGuard<'static, Option<HashMap<String, Arc<Ctx>>>> {
    lock(&CONTEXTS)
}

/// A sandbox is gone: its contexts and sessions go.
pub(crate) fn forget(sandbox: &str) {
    if let Some(m) = ctxs().as_mut() {
        m.retain(|_, c| c.sandbox != sandbox);
    }
    if let Some(m) = lock(&DEFAULTS).as_mut() {
        m.retain(|(s, _), _| s != sandbox);
    }
    if let Some(m) = lock(&SESSIONS).as_mut() {
        m.retain(|_, s| s.sandbox != sandbox);
    }
    if let Some(m) = lock(&JUPYTER).as_mut() {
        m.remove(sandbox);
    }
}

fn err(status: u16, code: &str, msg: &str) -> Done {
    Done::Resp(http::err(status, code, msg))
}

// ---------------------------------------------------------------------------------------------
// Jupyter over the box's loopback.

/// The default port of the Jupyter server OpenSandbox's image starts (`JUPYTER_PORT`).
const JUPYTER_PORT: u16 = 44771;

/// The token OpenSandbox's image gives its Jupyter server when `JUPYTER_TOKEN` is not set
/// (`code-interpreter.sh`: `--NotebookApp.token=${JUPYTER_TOKEN:-opensandboxcodeinterpreterjupyter}`).
const IMAGE_DEFAULT_TOKEN: &str = "opensandboxcodeinterpreterjupyter";

/// The Jupyter server's port and token: the sandbox's own `JUPYTER_PORT`/`JUPYTER_TOKEN` when it
/// sets them, else the runtime file a server writes (found as execd finds it), else the image's
/// defaults. A candidate is used only once the server accepted it.
fn jupyter_of(srv: &Server, s: &Sbx) -> Result<(u16, String), String> {
    if let Some(found) = lock(&JUPYTER).as_ref().and_then(|m| m.get(&s.id).cloned()) {
        return Ok(found);
    }
    let env = |k: &str| s.env.iter().find(|(ek, _)| ek == k).map(|(_, v)| v.clone());
    let port = env("JUPYTER_PORT")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(JUPYTER_PORT);
    let mut tokens: Vec<String> = Vec::new();
    if let Some(t) = env("JUPYTER_TOKEN").filter(|t| !t.is_empty()) {
        tokens.push(t);
    }
    if let Ok((_, t)) = jupyter_runtime_file(srv, s, port) {
        tokens.push(t);
    }
    tokens.push(IMAGE_DEFAULT_TOKEN.to_string());
    for t in tokens {
        if jupyter_accepts(srv, s, port, &t) {
            lock(&JUPYTER)
                .get_or_insert_with(HashMap::new)
                .insert(s.id.clone(), (port, t.clone()));
            return Ok((port, t));
        }
    }
    Err("language runtime server not configured, please check your image runtime".into())
}

/// Does the server on `port` answer `token` (its kernel specs, 200)?
fn jupyter_accepts(srv: &Server, s: &Sbx, port: u16, token: &str) -> bool {
    let Ok(mut c) = super::proxy::connect(srv, s, port) else {
        return false;
    };
    let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
    let head = format!(
        "GET /api/kernelspecs HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: token {token}\r\nConnection: close\r\n\r\n"
    );
    if c.write_all(head.as_bytes()).is_err() {
        return false;
    }
    let mut line = String::new();
    BufReader::new(c).read_line(&mut line).is_ok() && line.split_whitespace().nth(1) == Some("200")
}

/// The token of a runtime file a Jupyter server wrote under `/tmp/opensandbox-jupyter.*`.
fn jupyter_runtime_file(srv: &Server, s: &Sbx, want_port: u16) -> Result<(u16, String), String> {
    let fs = |op: &str, req: String| super::execd::fs_call(srv, s, op, &req, None);
    let listing = fs("ls", "{\"path\":\"/tmp\",\"depth\":2}".into()).map_err(|_| {
        "language runtime server not configured, please check your image runtime".to_string()
    })?;
    let v = json::parse(listing.trim()).map_err(|e| e.to_string())?;
    let mut candidates: Vec<(String, String)> = Vec::new();
    for f in v.as_array().unwrap_or_default() {
        let path = f.get("path").and_then(Value::as_str).unwrap_or("");
        let parent_ok = path
            .strip_prefix("/tmp/opensandbox-jupyter.")
            .is_some_and(|r| r.contains('/'));
        let name = path.rsplit('/').next().unwrap_or("");
        if parent_ok && name.starts_with("jpserver-") && name.ends_with(".json") {
            let modified = f
                .get("modified_at")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            candidates.push((modified, path.to_string()));
        }
    }
    candidates.sort();
    candidates.reverse();
    for (_, path) in candidates {
        let Ok(text) = read_small(srv, s, &path) else {
            continue;
        };
        let Ok(info) = json::parse(text.trim()) else {
            continue;
        };
        let port = info
            .get("port")
            .and_then(Value::as_i64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        let token = info
            .get("token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if port == want_port && !token.is_empty() {
            return Ok((port, token));
        }
    }
    Err("no runtime file".into())
}

/// A small file of the box, read whole.
fn read_small(srv: &Server, s: &Sbx, path: &str) -> Result<String, String> {
    let mut child = std::process::Command::new(&srv.cfg.kern)
        .args(["__osb-fs", &s.boxname, "read"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut i) = child.stdin.take() {
        let _ = writeln!(i, "{{\"path\":{},\"limit\":65536}}", json_str(path));
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("unreadable".into());
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok(text
        .split_once('\n')
        .map(|(_, b)| b.to_string())
        .unwrap_or_default())
}

/// One HTTP request to the sandbox's Jupyter server: `(status, body)`.
fn jupyter_http(
    srv: &Server,
    s: &Sbx,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let (port, token) = jupyter_of(srv, s)?;
    let mut c = super::proxy::connect(srv, s, port)
        .map_err(|e| format!("cannot reach the sandbox's Jupyter server: {e}"))?;
    let _ = c.set_read_timeout(Some(Duration::from_secs(120)));
    let b = body.unwrap_or("");
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: token {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        b.len()
    );
    c.write_all(head.as_bytes())
        .and_then(|()| c.write_all(b.as_bytes()))
        .map_err(|e| e.to_string())?;
    let mut r = BufReader::new(c);
    let mut status_line = String::new();
    r.read_line(&mut status_line).map_err(|e| e.to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|x| x.parse().ok())
        .ok_or_else(|| format!("not an HTTP answer: {status_line:?}"))?;
    let mut length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).map_err(|e| e.to_string())? == 0 || l == "\r\n" || l == "\n" {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if k == "content-length" {
                length = v.trim().parse().ok();
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let mut out = Vec::new();
    if chunked {
        loop {
            let mut size = String::new();
            r.read_line(&mut size).map_err(|e| e.to_string())?;
            let n = usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            if n == 0 {
                break;
            }
            let mut chunk = vec![0u8; n];
            r.read_exact(&mut chunk).map_err(|e| e.to_string())?;
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = r.read_exact(&mut crlf);
        }
    } else if let Some(n) = length {
        out.resize(n, 0);
        r.read_exact(&mut out).map_err(|e| e.to_string())?;
    } else {
        r.read_to_end(&mut out).map_err(|e| e.to_string())?;
    }
    Ok((status, String::from_utf8_lossy(&out).into_owned()))
}

/// The kernel spec for `language`, chosen as execd chooses it (by the spec's language, `python3`
/// passed over when another Python kernel is there).
fn kernel_for(srv: &Server, s: &Sbx, language: &str) -> Result<String, String> {
    let (st, body) = jupyter_http(srv, s, "GET", "/api/kernelspecs", None)?;
    if st != 200 {
        return Err(format!("kernel specs: HTTP {st}"));
    }
    let v = json::parse(body.trim()).map_err(|e| e.to_string())?;
    let specs = v
        .get("kernelspecs")
        .and_then(Value::as_object)
        .ok_or_else(|| "no kernel specs found".to_string())?;
    let mut fallback = None;
    let mut found = None;
    for (name, spec) in specs {
        let lang = spec
            .get("spec")
            .and_then(|x| x.get("language"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if lang.eq_ignore_ascii_case(language) {
            if name == "python3" {
                fallback = Some(name.clone());
            } else {
                found = Some(name.clone());
            }
        }
    }
    found
        .or(fallback)
        .ok_or_else(|| format!("unsupported language: no kernel spec for {language:?}"))
}

/// Take a context for one run, waiting up to three seconds for the run before it to let go. A
/// client that gave up on a run is noticed within a second and the kernel is then interrupted,
/// so a call right after an abandoned one waited out here instead of answering "session is busy"
/// (MEASURED: the first call on a fresh sandbox cut by a 12 s client limit made the next one
/// fail). A context still running a live client's cell after that is busy, as execd says.
fn acquire(busy: &AtomicBool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if !busy.swap(true, Ordering::AcqRel) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The languages OpenSandbox's code interpreter names (its SDK's `SupportedLanguage`).
const LANGUAGES: [&str; 6] = ["python", "java", "go", "typescript", "javascript", "bash"];

/// The code-interpreter languages of `serve --warm` or of a sandbox's `kern.interpreter.warm`
/// extension: `python` or `python,java`, each one the interpreter names, none twice. MEASURED: a
/// name that only had to be lowercase (`sbagliato`) was accepted, and its warm-up failed unseen.
pub(crate) fn warm_languages(v: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for l in v.split(',').map(str::trim) {
        if !LANGUAGES.contains(&l) {
            return Err(format!(
                "{l:?} is not a language of the code interpreter ({})",
                LANGUAGES.join(", ")
            ));
        }
        if !out.iter().any(|x| x == l) {
            out.push(l.to_string());
        }
    }
    Ok(out)
}

/// OPT-IN: start the default context of each of `languages` for a sandbox just created, in the
/// background, so its first `/code` finds the kernel running and connected. Without it the first
/// call pays the image's Jupyter server and first kernel starting (MEASURED: 3.6 s on a desktop,
/// 12.5 s with cpu 0.25), which a client with a short timeout of its own gives up on. The cost is
/// a kernel per language for a sandbox that may never run code (MEASURED: 59 MB for Python, the
/// sandbox at 164 MB instead of 105 MB), hence not the default (execd does
/// not do it either). A failure here leaves nothing: the first call then makes the context itself.
pub(crate) fn warm(srv: Arc<Server>, s: Sbx, languages: Vec<String>) {
    let s = Arc::new(s);
    // One thread a language, each its own: with `--warm python,java` the first java run waits for
    // java's kernel and not for python's to finish first.
    for language in languages {
        let key = (s.id.clone(), language);
        lock(&WARMING)
            .get_or_insert_with(HashSet::new)
            .insert(key.clone());
        let (srv, s, k) = (Arc::clone(&srv), Arc::clone(&s), key.clone());
        let spawned = std::thread::Builder::new()
            .name("osb-warm".into())
            .spawn(move || {
                warm_one(&srv, &s, &k.1);
                if let Some(set) = lock(&WARMING).as_mut() {
                    set.remove(&k);
                }
            });
        if spawned.is_err() {
            if let Some(set) = lock(&WARMING).as_mut() {
                set.remove(&key);
            }
        }
    }
}

fn warm_one(srv: &Server, s: &Sbx, language: &str) {
    let Ok(c) = create_context(srv, s, language, "") else {
        return;
    };
    let cid = c.id.clone();
    let mut still_there = || ctxs().as_ref().is_some_and(|m| m.contains_key(&cid));
    let Ok(ws) = open_ready(srv, s, &c, &mut still_there) else {
        // Not left behind as a context nobody can name: the first call makes its own.
        if let Some(m) = ctxs().as_mut() {
            m.remove(&cid);
        }
        return;
    };
    *lock(&c.ws) = Some(ws);
    if still_there() {
        lock(&DEFAULTS)
            .get_or_insert_with(HashMap::new)
            .insert((s.id.clone(), language.to_string()), cid);
    }
}

/// A first call for a default context a warm-up is making waits for it instead of making a
/// second one: the warm-up is already the first call's work, started earlier. Bounded by the
/// longest a warm-up can take (the context, then the kernel's handshake).
fn wait_for_warm_up(key: &(String, String)) {
    let deadline = Instant::now() + Duration::from_secs(60) + KERNEL_READY_WAIT;
    while Instant::now() < deadline && lock(&WARMING).as_ref().is_some_and(|w| w.contains(key)) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Create a context (a Jupyter session) for `language`, retrying while the server starts.
fn create_context(
    srv: &Server,
    s: &Sbx,
    language: &str,
    cwd: &str,
) -> Result<Arc<Ctx>, (u16, String)> {
    // The image's Jupyter server can take minutes to come up on a slow host (see
    // `KERNEL_READY_WAIT`); a server that never comes is reported once this is over.
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut last = String::new();
    while Instant::now() < deadline {
        match try_create_context(srv, s, language, cwd) {
            Ok(c) => return Ok(c),
            Err((fatal, e)) => {
                if fatal {
                    return Err((400, e));
                }
                last = e;
                // The server may not have written its runtime file yet.
                if let Some(m) = lock(&JUPYTER).as_mut() {
                    m.remove(&s.id);
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
    Err((500, last))
}

fn try_create_context(
    srv: &Server,
    s: &Sbx,
    language: &str,
    cwd: &str,
) -> Result<Arc<Ctx>, (bool, String)> {
    let kernel = kernel_for(srv, s, language).map_err(|e| (e.starts_with("unsupported"), e))?;
    let sid = super::uuid4();
    let path = if cwd.is_empty() {
        format!("{sid}.ipynb")
    } else {
        format!("{}/{sid}.ipynb", cwd.trim_end_matches('/'))
    };
    let body = format!(
        "{{\"path\":{},\"name\":{},\"type\":\"notebook\",\"kernel\":{{\"name\":{}}}}}",
        json_str(&path),
        json_str(&format!("{sid}.ipynb")),
        json_str(&kernel)
    );
    let (st, text) =
        jupyter_http(srv, s, "POST", "/api/sessions", Some(&body)).map_err(|e| (false, e))?;
    if st != 201 && st != 200 {
        return Err((false, format!("create session: HTTP {st}: {}", text.trim())));
    }
    let v = json::parse(text.trim()).map_err(|e| (false, e.to_string()))?;
    let id = v
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let kid = v
        .get("kernel")
        .and_then(|k| k.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if id.is_empty() || kid.is_empty() {
        return Err((
            false,
            "the Jupyter server answered without a session or kernel id".into(),
        ));
    }
    let c = Arc::new(Ctx {
        sandbox: s.id.clone(),
        language: language.to_string(),
        id: id.clone(),
        kernel: kid,
        busy: AtomicBool::new(false),
        ws: Mutex::new(None),
        session: super::uuid4(),
    });
    ctxs()
        .get_or_insert_with(HashMap::new)
        .insert(id, Arc::clone(&c));
    Ok(c)
}

fn delete_context(srv: &Server, s: &Sbx, id: &str) {
    let _ = jupyter_http(srv, s, "DELETE", &format!("/api/sessions/{id}"), None);
    if let Some(m) = ctxs().as_mut() {
        m.remove(id);
    }
    if let Some(m) = lock(&DEFAULTS).as_mut() {
        m.retain(|_, v| v != id);
    }
}

fn ctx_json(c: &Ctx) -> String {
    format!(
        "{{\"id\":{},\"language\":{}}}",
        json_str(&c.id),
        json_str(&c.language)
    )
}

fn contexts_of(sandbox: &str, language: &str) -> Vec<Arc<Ctx>> {
    let mut v: Vec<Arc<Ctx>> = ctxs()
        .as_ref()
        .map(|m| {
            m.values()
                .filter(|c| c.sandbox == sandbox && c.language == language)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| a.id.cmp(&b.id));
    v
}

// ---------------------------------------------------------------------------------------------
// A minimal WebSocket client (RFC 6455): text frames, masked as a client must, pings answered.

struct Ws {
    s: TcpStream,
    r: BufReader<TcpStream>,
    /// The connection ended (EOF, an error, a close frame). A read timeout does not set it.
    closed: bool,
    /// The last `recv` ended on a read timeout before any byte of a frame.
    idle_timeout: bool,
}

impl Ws {
    fn connect(srv: &Server, s: &Sbx, kernel: &str) -> Result<Ws, String> {
        let (port, token) = jupyter_of(srv, s)?;
        let c = super::proxy::connect(srv, s, port)
            .map_err(|e| format!("cannot reach the sandbox's Jupyter server: {e}"))?;
        let mut w = c.try_clone().map_err(|e| e.to_string())?;
        let key = {
            let mut b = [0u8; 16];
            for (i, x) in super::random_hex(16)
                .as_bytes()
                .chunks(2)
                .enumerate()
                .take(16)
            {
                b[i] = u8::from_str_radix(std::str::from_utf8(x).unwrap_or("00"), 16).unwrap_or(0);
            }
            super::egress::base64(&b)
        };
        let head = format!(
            "GET /api/kernels/{kernel}/channels?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: token {token}\r\n\r\n"
        );
        w.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
        let mut r = BufReader::new(c);
        let mut status = String::new();
        r.read_line(&mut status).map_err(|e| e.to_string())?;
        if !status.contains(" 101") {
            return Err(format!("the kernel's channel answered {}", status.trim()));
        }
        loop {
            let mut l = String::new();
            if r.read_line(&mut l).map_err(|e| e.to_string())? == 0 || l == "\r\n" {
                break;
            }
        }
        Ok(Ws {
            s: w,
            r,
            closed: false,
            idle_timeout: false,
        })
    }

    fn send(&mut self, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
        let mut f = vec![0x80 | opcode];
        let n = payload.len();
        if n < 126 {
            f.push(0x80 | n as u8);
        } else if n <= 0xffff {
            f.push(0x80 | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            f.push(0x80 | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        let h = super::random_hex(4);
        for (i, x) in h.as_bytes().chunks(2).enumerate().take(4) {
            mask[i] = u8::from_str_radix(std::str::from_utf8(x).unwrap_or("00"), 16).unwrap_or(0);
        }
        f.extend_from_slice(&mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.s.write_all(&f)
    }

    /// The next text message, pings answered and continuations joined. `None` at close, and on a
    /// read timeout BEFORE a frame starts (the caller tells the two apart).
    ///
    /// A TIMEOUT INSIDE A FRAME IS NOT AN END. The socket's 3 s read timeout used to apply to every
    /// read, so a frame whose bytes arrived across it lost what had been read and the stream fell
    /// out of step with the frames. Once the first byte of a frame is in, the rest is read through
    /// timeouts, for up to `FRAME_PATIENCE`.
    fn recv(&mut self) -> Option<String> {
        let got = self.recv_inner();
        if got.is_none() && !self.idle_timeout {
            self.closed = true;
        }
        got
    }

    fn recv_inner(&mut self) -> Option<String> {
        self.idle_timeout = false;
        let mut msg = Vec::new();
        loop {
            let mut h = [0u8; 2];
            if msg.is_empty() {
                // The one read that may time out: nothing of a frame has arrived yet.
                match self.r.read(&mut h[..1]) {
                    Ok(1) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        self.idle_timeout = true;
                        return None;
                    }
                    _ => return None,
                }
            } else {
                read_patient(&mut self.r, &mut h[..1])?;
            }
            read_patient(&mut self.r, &mut h[1..])?;
            let fin = h[0] & 0x80 != 0;
            let op = h[0] & 0x0f;
            let masked = h[1] & 0x80 != 0;
            let mut len = u64::from(h[1] & 0x7f);
            if len == 126 {
                let mut b = [0u8; 2];
                read_patient(&mut self.r, &mut b)?;
                len = u64::from(u16::from_be_bytes(b));
            } else if len == 127 {
                let mut b = [0u8; 8];
                read_patient(&mut self.r, &mut b)?;
                len = u64::from_be_bytes(b);
            }
            if len > 256 << 20 {
                return None;
            }
            let mut mask = [0u8; 4];
            if masked {
                read_patient(&mut self.r, &mut mask)?;
            }
            let mut data = vec![0u8; usize::try_from(len).ok()?];
            read_patient(&mut self.r, &mut data)?;
            if masked {
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            match op {
                0x8 => return None,
                0x9 => {
                    let _ = self.send(0xA, &data);
                    continue;
                }
                0xA => continue,
                _ => msg.extend_from_slice(&data),
            }
            if fin {
                return Some(String::from_utf8_lossy(&msg).into_owned());
            }
        }
    }
}

/// The longest wait for a kernel connection that answers. Long, because the wait ends earlier on
/// its own: a client that gave up is seen within a second (`open_ready`'s `still_wanted`), and a
/// warm-up ends with its sandbox. MEASURED at 60 s: a sandbox with cpu 0.25 on WSL2 took over 71 s
/// to install and start its kernels, and the call waiting for it, with its client still there, got
/// an error instead of its result.
const KERNEL_READY_WAIT: Duration = Duration::from_secs(300);
/// How long one fresh connection is given to answer its `kernel_info_request`.
const KERNEL_INFO_WAIT: Duration = Duration::from_secs(5);
/// The pause between opening a connection and the first message on it.
const FRESH_CHANNEL_SETTLE: Duration = Duration::from_millis(100);
/// The longest wait for the first message of a run after its `execute_request` was written.
const FIRST_MESSAGE_WAIT: Duration = Duration::from_secs(10);

/// A connection to the context's kernel that has answered a `kernel_info_request`.
///
/// A MESSAGE WRITTEN ON A FRESH JUPYTER WEBSOCKET CAN BE LOST. OpenSandbox measured it in their
/// issue #3070 (about 2.6% of calls with a new websocket per call and an immediate send), traced
/// the loss below jupyter_server's channel write, and found that resending on the same socket is
/// lost too while a short pause before the first send avoids it. kern had the same race: MEASURED,
/// one call in about 600 hung, and the context answered "busy" until the client gave up. So: the
/// connection is opened once per context and kept (`Ctx::ws`), each fresh one waits
/// `FRESH_CHANNEL_SETTLE` and must answer a `kernel_info_request` within `KERNEL_INFO_WAIT`, and one
/// that does not is dropped for a NEW connection, never asked again.
fn open_ready(
    srv: &Server,
    s: &Sbx,
    c: &Ctx,
    still_wanted: &mut dyn FnMut() -> bool,
) -> Result<Ws, String> {
    let started = Instant::now();
    let mut last = String::from("the context's kernel did not answer within 60 s");
    // THE CLIENT IS ASKED ONCE A SECOND WHETHER IT IS STILL THERE, through every wait below. A client
    // that gave up (a timeout of its own) used to leave this loop waiting out its full minute with the
    // context marked busy: MEASURED on WSL2, a first `/code` on a fresh sandbox whose kernel was slow
    // to start was abandoned by its 12 s client, and the next nine calls answered "session is busy".
    // (`still_wanted` is that question; for a warm-up it is whether the sandbox is still there.)
    let mut last_ask = Instant::now();
    let mut gone = || -> bool {
        if last_ask.elapsed() < Duration::from_secs(1) {
            return false;
        }
        last_ask = Instant::now();
        !still_wanted()
    };
    while started.elapsed() < KERNEL_READY_WAIT {
        if gone() {
            return Err("the client went away".into());
        }
        let mut ws = match Ws::connect(srv, s, &c.kernel) {
            Ok(w) => w,
            Err(e) => {
                last = e;
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        let _ = ws.s.set_read_timeout(Some(Duration::from_secs(1)));
        std::thread::sleep(FRESH_CHANNEL_SETTLE);
        let id = super::uuid4();
        let req = format!(
            "{{\"header\":{{\"msg_id\":{},\"username\":\"kern\",\"session\":{},\"date\":{},\"msg_type\":\"kernel_info_request\",\"version\":\"5.3\"}},\"parent_header\":{{}},\"metadata\":{{}},\"content\":{{}},\"channel\":\"shell\",\"buffers\":[]}}",
            json_str(&id),
            json_str(&c.session),
            json_str(&super::rfc3339_ms(now_ms()))
        );
        if ws.send(0x1, req.as_bytes()).is_err() {
            continue;
        }
        let round = Instant::now();
        while round.elapsed() < KERNEL_INFO_WAIT && !ws.closed {
            if gone() {
                return Err("the client went away".into());
            }
            let Some(text) = ws.recv() else { continue };
            let Ok(m) = json::parse(&text) else { continue };
            let parent = m
                .get("parent_header")
                .and_then(|p| p.get("msg_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let kind = m
                .get("header")
                .and_then(|h| h.get("msg_type"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if kind == "kernel_info_reply" && parent == id {
                let _ = ws.s.set_read_timeout(Some(Duration::from_secs(3)));
                return Ok(ws);
            }
        }
    }
    Err(last)
}

/// How long the rest of a started WebSocket frame may take to arrive.
const FRAME_PATIENCE: Duration = Duration::from_secs(60);

/// `read_exact` that keeps reading through read timeouts, for up to `FRAME_PATIENCE`: the bytes
/// of a frame already started are in flight. `None` at close, on an error, or past the patience.
fn read_patient<R: Read>(r: &mut R, mut buf: &mut [u8]) -> Option<()> {
    let started = Instant::now();
    while !buf.is_empty() {
        match r.read(buf) {
            Ok(0) => return None,
            Ok(n) => buf = &mut buf[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if started.elapsed() > FRAME_PATIENCE {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    Some(())
}

/// Run `code` in context `c`, streaming execd's events to `out`.
fn run_in_context(srv: &Server, s: &Sbx, c: &Ctx, code: &str, out: &mut http::Chunked<'_>) {
    let started = Instant::now();
    // The context's open connection, or a new one that answered (`open_ready`). Runs of one
    // context are serialized by `Ctx::busy`, so the lock is never contended.
    let kept =
        c.ws.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .filter(|w| !w.closed);
    let mut ws = match kept {
        Some(w) => w,
        None => match open_ready(srv, s, c, &mut || out.send(&text_event("ping", "pong"))) {
            Ok(w) => w,
            Err(e) => {
                out.send(&error_event("KernelNotReady", &e, &e, None));
                return;
            }
        },
    };
    let mut transcript = super::Transcript::new(&s.boxname, &c.language, code);
    let msg_id = super::uuid4();
    let session = c.session.clone();
    let req = format!(
        "{{\"header\":{{\"msg_id\":{},\"username\":\"kern\",\"session\":{},\"date\":{},\"msg_type\":\"execute_request\",\"version\":\"5.3\"}},\"parent_header\":{{}},\"metadata\":{{}},\"content\":{{\"code\":{},\"silent\":false,\"store_history\":true,\"user_expressions\":{{}},\"allow_stdin\":false,\"stop_on_error\":true}},\"channel\":\"shell\",\"buffers\":[]}}",
        json_str(&msg_id),
        json_str(&session),
        json_str(&super::rfc3339_ms(now_ms())),
        json_str(code)
    );
    if ws.send(0x1, req.as_bytes()).is_err() {
        out.send(&error_event(
            "KernelConnectionLost",
            "send failed",
            "send failed",
            None,
        ));
        return;
    }
    let mut count: i64 = 0;
    let mut error: Option<String> = None;
    let mut reply = false;
    let mut idle = false;
    let mut last_ping = Instant::now();
    let sent_at = Instant::now();
    let mut acked = false;
    while !(reply && idle) {
        // NOTHING OF THIS RUN CAME BACK: the request was lost on its way to the kernel. Said as an
        // error and the connection dropped, never sent again: a lost request can still reach the
        // kernel later (OpenSandbox saw one run minutes after), and a second send would run the
        // code twice.
        if !acked && sent_at.elapsed() > FIRST_MESSAGE_WAIT {
            error = Some(
                "\"error\":{\"ename\":\"KernelNoResponse\",\"evalue\":\"the kernel did not acknowledge the execution within 10 s\",\"traceback\":[]}"
                    .into(),
            );
            ws.closed = true;
            reply = true;
            break;
        }
        // Once a second: a client that gave up is seen within that, the kernel is interrupted and the
        // context is free again for the next call (at 3 s, a burst of calls after an abandoned one
        // answered "session is busy" for up to three seconds).
        if last_ping.elapsed() >= Duration::from_secs(1) {
            last_ping = Instant::now();
            if !out.send(&text_event("ping", "pong")) {
                let _ = jupyter_http(
                    srv,
                    s,
                    "POST",
                    &format!("/api/kernels/{}/interrupt", c.kernel),
                    None,
                );
                return;
            }
        }
        let Some(text) = ws.recv() else {
            // A read timeout: keep waiting while the connection is open. It used to be told apart
            // with `peer_addr()`, which still succeeds on a connection the other side has closed:
            // a Jupyter that died left the run spinning on EOF forever (MEASURED, a `kill -9` of the
            // Jupyter server mid-run answered pings until the client gave up).
            if !ws.closed && !(reply && idle) {
                continue;
            }
            break;
        };
        let Ok(m) = json::parse(&text) else {
            continue;
        };
        let parent = m
            .get("parent_header")
            .and_then(|p| p.get("msg_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if parent != msg_id {
            continue;
        }
        acked = true;
        let kind = m
            .get("header")
            .and_then(|h| h.get("msg_type"))
            .and_then(Value::as_str)
            .or_else(|| m.get("msg_type").and_then(Value::as_str))
            .unwrap_or("");
        let content = m.get("content").cloned().unwrap_or(Value::Null);
        match kind {
            "stream" => {
                let name = content
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("stdout");
                let t = content.get("text").and_then(Value::as_str).unwrap_or("");
                if !t.is_empty() {
                    transcript.push(name == "stderr", t.as_bytes());
                    out.send(&text_event(
                        if name == "stderr" { "stderr" } else { "stdout" },
                        t,
                    ));
                }
            }
            "execute_result" => {
                let n = content
                    .get("execution_count")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if n > 0 {
                    count = n;
                    out.send(&event(
                        "execution_count",
                        &format!("\"execution_count\":{n}"),
                    ));
                }
                if let Some(t) = content
                    .get("data")
                    .and_then(|d| d.get("text/plain"))
                    .and_then(Value::as_str)
                {
                    transcript.push(false, t.as_bytes());
                    transcript.push(false, b"\n");
                }
                if let Some(data) = content.get("data").and_then(Value::as_object) {
                    let members: Vec<String> = data
                        .iter()
                        .map(|(k, v)| {
                            let k = if k == "text/plain" {
                                "text"
                            } else {
                                k.as_str()
                            };
                            format!("{}:{}", json_str(k), super::store::to_json(v))
                        })
                        .collect();
                    if !members.is_empty() {
                        out.send(&event(
                            "result",
                            &format!("\"results\":{{{}}}", members.join(",")),
                        ));
                    }
                }
            }
            "error" => {
                let tb: Vec<String> = content
                    .get("traceback")
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(Value::as_str)
                    .map(json_str)
                    .collect();
                let (ename, evalue) = (
                    content.get("ename").and_then(Value::as_str).unwrap_or(""),
                    content.get("evalue").and_then(Value::as_str).unwrap_or(""),
                );
                transcript.push(true, format!("{ename}: {evalue}\n").as_bytes());
                error = Some(format!(
                    "\"error\":{{\"ename\":{},\"evalue\":{},\"traceback\":[{}]}}",
                    json_str(ename),
                    json_str(evalue),
                    tb.join(",")
                ));
            }
            "execute_reply" => {
                reply = true;
                if let Some(n) = content.get("execution_count").and_then(Value::as_i64) {
                    count = n;
                }
                let st = content
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("ok");
                if st != "ok" && error.is_none() {
                    let ename = content
                        .get("ename")
                        .and_then(Value::as_str)
                        .unwrap_or("ExecutionError");
                    let evalue = content
                        .get("evalue")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("kernel execution returned status: {st}"));
                    error = Some(format!(
                        "\"error\":{{\"ename\":{},\"evalue\":{},\"traceback\":[]}}",
                        json_str(ename),
                        json_str(&evalue)
                    ));
                }
            }
            "status" => match content.get("execution_state").and_then(Value::as_str) {
                Some("idle") => idle = true,
                Some("restarting" | "dead") => {
                    error = Some("\"error\":{\"ename\":\"KernelDied\",\"evalue\":\"the kernel restarted or died\",\"traceback\":[]}".into());
                    reply = true;
                    idle = true;
                }
                _ => {}
            },
            _ => {}
        }
    }
    // KEPT for the context's next run when this one ended as a run ends (its reply and the
    // kernel back to idle); otherwise closed, and the next run opens a new one.
    let healthy = reply && idle && !ws.closed;
    // THE KERNEL NEVER ANSWERED: the connection to it closed first. That is an error, said as one;
    // it used to end as `status ok` and `execution_complete` with no output at all, a run that
    // looked successful and had printed nothing.
    if !reply && error.is_none() {
        error = Some(
            "\"error\":{\"ename\":\"KernelConnectionLost\",\"evalue\":\"the connection to the kernel closed before the execution finished\",\"traceback\":[]}"
                .into(),
        );
    }
    if healthy {
        *c.ws
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ws);
    } else {
        let _ = ws.send(0x8, &[]);
    }
    if count > 0 {
        out.send(&event(
            "execution_count",
            &format!("\"execution_count\":{count}"),
        ));
    }
    out.send(&text_event("status", "ok"));
    let failed = error.is_some();
    match error {
        Some(e) => {
            out.send(&event("error", &e));
        }
        None => {
            let ms = u64::try_from(started.elapsed().as_millis())
                .unwrap_or(0)
                .max(1);
            out.send(&event(
                "execution_complete",
                &format!("\"execution_time\":{ms}"),
            ));
        }
    }
    transcript.keep(srv, i32::from(failed));
}

/// `/code...` (the part after `code`).
pub(crate) fn code_route(
    srv: &Arc<Server>,
    s: &Sbx,
    req: &Req,
    body: &mut Body<'_>,
    w: &mut TcpStream,
    rest: &[&str],
) -> Done {
    let m = req.method.as_str();
    match (m, rest) {
        ("POST", ["context"]) => {
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            let language = v
                .get("language")
                .and_then(Value::as_str)
                .unwrap_or("python")
                .to_string();
            let cwd = v
                .get("cwd")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            match create_context(srv, s, &language, &cwd) {
                Ok(c) => Done::Resp(Resp::json(200, ctx_json(&c))),
                Err((st, e)) => err(
                    st,
                    "RUNTIME_ERROR",
                    &format!("error creating code context. {e}"),
                ),
            }
        }
        ("GET", ["contexts"]) => {
            let Some(language) = req.param("language").filter(|l| !l.is_empty()) else {
                return err(400, "MISSING_QUERY", "missing query parameter 'language'");
            };
            let list: Vec<String> = contexts_of(&s.id, language)
                .iter()
                .map(|c| ctx_json(c))
                .collect();
            Done::Resp(Resp::json(200, format!("[{}]", list.join(","))))
        }
        ("DELETE", ["contexts"]) => {
            let Some(language) = req.param("language").filter(|l| !l.is_empty()) else {
                return err(400, "MISSING_QUERY", "missing query parameter 'language'");
            };
            for c in contexts_of(&s.id, language) {
                delete_context(srv, s, &c.id);
            }
            Done::Resp(Resp::empty(200))
        }
        ("GET", ["contexts", id]) => match ctxs()
            .as_ref()
            .and_then(|m| m.get(*id).filter(|c| c.sandbox == s.id).cloned())
        {
            Some(c) => Done::Resp(Resp::json(200, ctx_json(&c))),
            None => err(404, "CONTEXT_NOT_FOUND", &format!("context {id} not found")),
        },
        ("DELETE", ["contexts", id]) => {
            let found = ctxs()
                .as_ref()
                .and_then(|m| m.get(*id).filter(|c| c.sandbox == s.id).cloned());
            match found {
                Some(c) => {
                    delete_context(srv, s, &c.id);
                    Done::Resp(Resp::empty(200))
                }
                None => err(404, "CONTEXT_NOT_FOUND", &format!("context {id} not found")),
            }
        }
        ("DELETE", []) => {
            let Some(id) = req.param("id").filter(|x| !x.is_empty()) else {
                return err(400, "MISSING_QUERY", "missing query parameter 'id'");
            };
            if let Some(c) = ctxs().as_ref().and_then(|m| m.get(id).cloned()) {
                let _ = jupyter_http(
                    srv,
                    s,
                    "POST",
                    &format!("/api/kernels/{}/interrupt", c.kernel),
                    None,
                );
            } else if let Some(sess) = lock(&SESSIONS).as_ref().and_then(|m| m.get(id).cloned()) {
                let _ = sess;
                kill_marker(srv, s, &format!("sess-{id}"), libc::SIGKILL);
            }
            Done::Resp(Resp::empty(200))
        }
        ("POST", []) => {
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            let code = v
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if code.is_empty() {
                return err(
                    400,
                    "INVALID_REQUEST",
                    "invalid request, validation error code is required",
                );
            }
            let cv = v.get("context").cloned().unwrap_or(Value::Null);
            let id = cv
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let language = cv
                .get("language")
                .and_then(Value::as_str)
                .unwrap_or("python")
                .to_string();
            let c = if id.is_empty() {
                let key = (s.id.clone(), language.clone());
                wait_for_warm_up(&key);
                let existing = lock(&DEFAULTS)
                    .as_ref()
                    .and_then(|m| m.get(&key).cloned())
                    .and_then(|cid| ctxs().as_ref().and_then(|m| m.get(&cid).cloned()));
                match existing {
                    Some(c) => c,
                    None => match create_context(srv, s, &language, "") {
                        Ok(c) => {
                            lock(&DEFAULTS)
                                .get_or_insert_with(HashMap::new)
                                .insert(key, c.id.clone());
                            c
                        }
                        Err((st, e)) => {
                            return err(st, "RUNTIME_ERROR", &format!("error running codes {e}"))
                        }
                    },
                }
            } else {
                match ctxs()
                    .as_ref()
                    .and_then(|m| m.get(&id).filter(|c| c.sandbox == s.id).cloned())
                {
                    Some(c) => c,
                    None => {
                        return err(404, "CONTEXT_NOT_FOUND", &format!("context {id} not found"))
                    }
                }
            };
            if !acquire(&c.busy) {
                return err(500, "RUNTIME_ERROR", "error running codes session is busy");
            }
            let mut out = start_stream(w);
            out.send(&text_event("init", &c.id));
            out.send(&text_event("ping", "pong"));
            run_in_context(srv, s, &c, &code, &mut out);
            c.busy.store(false, Ordering::Release);
            Done::Streamed(out.finish())
        }
        _ => err(
            404,
            "INVALID_REQUEST",
            &format!("no route for {} {}", req.method, req.path),
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// Bash sessions.

const ENV_START: &str = "__ENV_DUMP_START__";
const ENV_END: &str = "__ENV_DUMP_END__";
const PWD_MARK: &str = "__PWD__:";
const EXIT_MARK: &str = "__EXIT_CODE__:";

/// `'…'` with every `'` closed, escaped and reopened.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn valid_env_key(k: &str) -> bool {
    let b = k.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// execd's wrapped script: the session's exports, `cd`, the command, then the state markers.
fn wrapped(command: &str, env: &[(String, String)], cwd: &str) -> String {
    let mut b = String::new();
    let mut keys: Vec<&(String, String)> = env
        .iter()
        .filter(|(k, v)| {
            valid_env_key(k)
                && !matches!(k.as_str(), "PS1" | "PS2" | "PS3" | "PS4" | "PROMPT_COMMAND")
                && v.len() <= 8192
        })
        .collect();
    keys.sort();
    for (k, v) in keys {
        b.push_str(&format!("export {k}={}\n", sh_quote(v)));
    }
    if !cwd.is_empty() {
        b.push_str(&format!("cd {}\n", sh_quote(cwd)));
    }
    b.push_str(command);
    if !command.ends_with('\n') {
        b.push('\n');
    }
    b.push_str("__USER_EXIT_CODE__=$?\n");
    b.push_str(&format!("printf \"%s\\n\" \"{ENV_START}\"\n"));
    b.push_str("export -p\n");
    b.push_str(&format!("printf \"%s\\n\" \"{ENV_END}\"\n"));
    b.push_str(&format!("printf \"{PWD_MARK}%s\\n\" \"$(pwd)\"\n"));
    b.push_str(&format!(
        "printf \"{EXIT_MARK}%s\\n\" \"$__USER_EXIT_CODE__\"\n"
    ));
    b.push_str("exit \"$__USER_EXIT_CODE__\"\n");
    b
}

/// One line of `export -p`: bash writes `declare -x K="v"`, ash and dash `export K='v'`.
fn parse_export(line: &str) -> Option<(String, String)> {
    let rest = line
        .strip_prefix("declare -x ")
        .or_else(|| line.strip_prefix("export "))?;
    let (k, v) = rest.split_once('=')?;
    if !valid_env_key(k) {
        return None;
    }
    let v = if let Some(inner) = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        let mut out = String::new();
        let mut esc = false;
        for ch in inner.chars() {
            if esc {
                out.push(ch);
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else {
                out.push(ch);
            }
        }
        out
    } else if v.starts_with('\'') {
        // `'a'\''b'` is `a'b`.
        let mut out = String::new();
        let mut in_q = false;
        let mut chars = v.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '\'' => in_q = !in_q,
                '\\' if !in_q => {
                    if let Some(n) = chars.next() {
                        out.push(n);
                    }
                }
                c => out.push(c),
            }
        }
        out
    } else {
        v.to_string()
    };
    Some((k.to_string(), v))
}

pub(crate) fn session_route(
    srv: &Arc<Server>,
    s: &Sbx,
    req: &Req,
    body: &mut Body<'_>,
    w: &mut TcpStream,
    rest: &[&str],
) -> Done {
    let m = req.method.as_str();
    match (m, rest) {
        ("POST", []) => {
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            // The session's environment is the env file's; its cwd expands `$NAME` against the
            // sandbox's environment and that file (execd's `ExpandPathWithEnv`).
            let fenv = super::execd::file_env(srv, s);
            let mut all = s.env.clone();
            all.extend(fenv.iter().cloned());
            let cwd =
                super::envfile::expand(v.get("cwd").and_then(Value::as_str).unwrap_or(""), &all);
            if !cwd.is_empty() {
                let mk = super::execd::fs_call(
                    srv,
                    s,
                    "mkdir",
                    &format!("{{\"perms\":{{{}:{{\"mode\":0}}}}}}", json_str(&cwd)),
                    None,
                );
                if let Err(e) = mk {
                    return err(
                        500,
                        "RUNTIME_ERROR",
                        &format!("error creating session. {}", e.message),
                    );
                }
            }
            let id = super::uuid4();
            lock(&SESSIONS).get_or_insert_with(HashMap::new).insert(
                id.clone(),
                Arc::new(BashSession {
                    sandbox: s.id.clone(),
                    state: Mutex::new((fenv, cwd)),
                    busy: AtomicBool::new(false),
                }),
            );
            Done::Resp(Resp::json(
                200,
                format!("{{\"session_id\":{}}}", json_str(&id)),
            ))
        }
        ("DELETE", [id]) => {
            let removed = lock(&SESSIONS).as_mut().and_then(|m| m.remove(*id));
            match removed {
                Some(_) => {
                    kill_marker(srv, s, &format!("sess-{id}"), libc::SIGKILL);
                    Done::Resp(Resp::empty(200))
                }
                None => err(404, "SESSION_NOT_FOUND", &format!("session {id} not found")),
            }
        }
        ("POST", [id, "run"]) => {
            let Some(sess) = lock(&SESSIONS)
                .as_ref()
                .and_then(|m| m.get(*id).filter(|x| x.sandbox == s.id).cloned())
            else {
                return err(404, "SESSION_NOT_FOUND", &format!("session {id} not found"));
            };
            let v = match json_body(body) {
                Ok(v) => v,
                Err(d) => return d,
            };
            let Some(command) = v
                .get("command")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
            else {
                return err(
                    400,
                    "INVALID_REQUEST",
                    "invalid request, validation error command is required",
                );
            };
            if sess.busy.swap(true, Ordering::AcqRel) {
                return err(500, "RUNTIME_ERROR", "session is busy");
            }
            let timeout = v
                .get("timeout")
                .and_then(Value::as_i64)
                .filter(|t| *t > 0)
                .map(|t| Duration::from_millis(u64::try_from(t).unwrap_or(0)));
            let done = run_session(
                srv,
                s,
                id,
                &sess,
                command,
                v.get("cwd").and_then(Value::as_str),
                timeout,
                w,
            );
            sess.busy.store(false, Ordering::Release);
            Done::Streamed(done)
        }
        _ => err(
            404,
            "INVALID_REQUEST",
            &format!("no route for {} {}", req.method, req.path),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_session(
    srv: &Arc<Server>,
    s: &Sbx,
    id: &str,
    sess: &BashSession,
    command: &str,
    cwd_override: Option<&str>,
    timeout: Option<Duration>,
    w: &mut TcpStream,
) -> bool {
    let started = Instant::now();
    let (env, cwd) = {
        let st = lock(&sess.state);
        let mut all = s.env.clone();
        all.extend(st.0.iter().cloned());
        let cwd = cwd_override
            .filter(|c| !c.is_empty())
            .map_or_else(|| st.1.clone(), |c| super::envfile::expand(c, &all));
        (st.0.clone(), cwd)
    };
    let script = wrapped(command, &env, &cwd);
    let mut argv = shell_of(srv, s);
    argv.push("-c".into());
    argv.push(script);
    let spec = CmdSpec {
        argv,
        content: command.to_string(),
        cwd: None,
        env: Vec::new(),
        user: None,
        timeout,
        background: false,
        interactive: false,
        isolate: None,
    };
    let marker = format!("sess-{id}");
    let mut cmd = exec_command(srv, s, &spec, &marker);
    // One pipe for both streams, as execd gives the session's script one.
    let mut fds = [0i32; 2];
    // SAFETY: a valid two-element array for the kernel to fill.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return {
            let mut out = start_stream(w);
            out.send(&error_event("RuntimeError", "pipe", "pipe", None));
            out.finish()
        };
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
        return false;
    };
    cmd.stdout(Stdio::from(wr)).stderr(Stdio::from(wr2));
    let mut out = start_stream(w);
    out.send(&text_event("init", id));
    out.send(&text_event("ping", "pong"));
    let child = cmd.spawn();
    drop(cmd);
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            let m = format!("start: {e}");
            out.send(&error_event("RuntimeError", &m, &m, None));
            return out.finish();
        }
    };
    // Cut as execd cuts a session's output: after each `\n` and `\r`, the terminator kept.
    let (tx, rx) = std::sync::mpsc::channel::<(u8, Vec<u8>)>();
    let reader = std::thread::spawn(move || super::execd::pump_lines(rd, 1, tx));
    let deadline = timeout.map(|t| started + t);
    let mut new_env: Vec<(String, String)> = Vec::new();
    let mut in_env = false;
    let mut pwd = None;
    let mut code: Option<i32> = None;
    let mut timed_out = false;
    let mut last_ping = Instant::now();
    let mut transcript = super::Transcript::new(&s.boxname, "bash", command);
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok((_, frag)) => {
                let text = String::from_utf8_lossy(&frag).into_owned();
                let content = text.trim_end_matches(['\n', '\r']);
                if content == ENV_START {
                    in_env = true;
                } else if let Some(prefix) = content.strip_suffix(ENV_START) {
                    in_env = true;
                    if !prefix.is_empty() {
                        transcript.push(false, prefix.as_bytes());
                        out.send(&text_event("stdout", prefix));
                    }
                } else if content == ENV_END {
                    in_env = false;
                } else if let Some(c) = content.strip_prefix(EXIT_MARK) {
                    code = c.trim().parse().ok();
                } else if let Some(p) = content.strip_prefix(PWD_MARK) {
                    pwd = Some(p.to_string());
                } else if in_env {
                    if let Some(kv) = parse_export(content) {
                        new_env.push(kv);
                    }
                } else {
                    transcript.push(false, text.as_bytes());
                    out.send(&text_event("stdout", &text));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if deadline.is_some_and(|d| Instant::now() >= d) && !timed_out {
            timed_out = true;
            kill_marker(srv, s, &marker, libc::SIGKILL);
        }
        if last_ping.elapsed() >= Duration::from_secs(3) {
            last_ping = Instant::now();
            out.send(&text_event("ping", "pong"));
        }
    }
    let _ = reader.join();
    let status = child.wait();
    if timed_out {
        let m = format!("timeout after {}ms", timeout.map_or(0, |t| t.as_millis()));
        out.send(&error_event("RuntimeError", &m, &m, None));
        transcript.push(true, m.as_bytes());
        transcript.keep(srv, -1);
        return out.finish();
    }
    {
        let mut st = lock(&sess.state);
        if !new_env.is_empty() {
            st.0 = new_env;
        }
        if let Some(p) = pwd {
            st.1 = p;
        }
    }
    let code = code
        .or_else(|| status.ok().and_then(|x| x.code()))
        .unwrap_or(0);
    if code != 0 {
        let m = format!("exit status {code}");
        out.send(&error_event(
            "CommandExecError",
            &code.to_string(),
            &m,
            Some(code),
        ));
    } else {
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
        let extra = if ms > 0 {
            format!("\"execution_time\":{ms}")
        } else {
            String::new()
        };
        out.send(&event("execution_complete", &extra));
    }
    transcript.keep(srv, code);
    out.finish()
}

// ---------------------------------------------------------------------------------------------
// Isolated sessions.

pub(crate) fn isolated_route(
    srv: &Arc<Server>,
    s: &Sbx,
    req: &Req,
    body: &mut Body<'_>,
    w: &mut TcpStream,
    rest: &[&str],
) -> Done {
    super::isolated::route(srv, s, req, body, w, rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_lines_of_bash_and_ash_read_back() {
        assert_eq!(
            parse_export("declare -x A=\"x \\\"y\\\"\""),
            Some(("A".into(), "x \"y\"".into()))
        );
        assert_eq!(
            parse_export("export B='it'\\''s'"),
            Some(("B".into(), "it's".into()))
        );
        assert_eq!(parse_export("export 9X='a'"), None);
        assert_eq!(parse_export("declare -x C"), None);
    }

    #[test]
    fn a_wrapped_script_restores_then_reports() {
        let w = wrapped("echo hi", &[("K".into(), "v'q".into())], "/tmp");
        assert!(
            w.starts_with("export K='v'\\''q'\ncd '/tmp'\necho hi\n"),
            "{w}"
        );
        assert!(w.contains(EXIT_MARK) && w.contains(PWD_MARK) && w.contains("export -p"));
    }
}

#[cfg(test)]
mod warm_tests {
    use super::warm_languages;

    #[test]
    fn warm_languages_are_lowercase_names_once_each() {
        assert_eq!(warm_languages("python").unwrap(), ["python"]);
        assert_eq!(
            warm_languages("python, java,python").unwrap(),
            ["python", "java"]
        );
        assert_eq!(
            warm_languages("go,typescript,javascript,bash").unwrap(),
            ["go", "typescript", "javascript", "bash"]
        );
        assert!(warm_languages("").is_err());
        assert!(warm_languages("py,").is_err());
        assert!(warm_languages("Python").is_err());
        assert!(warm_languages("py thon").is_err());
        assert!(warm_languages("sbagliato").is_err());
    }
}
