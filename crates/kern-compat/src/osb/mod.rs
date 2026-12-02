//! `kern compat opensandbox`: the OpenSandbox protocol (Lifecycle API 0.1.0, Execd API 1.0.0,
//! Egress API, Diagnostics API, as published by OpenSandbox 1.3.0) answered by kern, so a program
//! written against OpenSandbox's SDKs, CLI or MCP server drives kern's boxes with no change.
//!
//! WHAT IT IS. A translator, as `compat docker` is: a sandbox is a kern box (`kern box -d`), a command
//! is a `kern exec`, a file request is `kern __osb-fs` (paths resolved inside the box), a snapshot is
//! `kern commit`, expiry is the box's own `--timeout` (moved with `kern update --timeout`). Every rule
//! kern applies to a box applies here: the mount refusals, the caps, seccomp.
//!
//! WHAT IS DIFFERENT FROM OPENSANDBOX'S OWN SERVER, on purpose:
//!
//! * No program runs inside the sandbox. OpenSandbox copies a daemon (`execd`) into every container
//!   and the SDK talks to it directly; here the endpoint the SDK is given for the execution port is
//!   this server, which runs the command from outside. An image with no shell still gets files.
//! * The execution plane is authenticated. OpenSandbox's `execd` answers anyone who reaches its port
//!   ("in direct mode execd performs no auth", their SDK's own words); here each sandbox's endpoint
//!   carries a token of its own in the `headers` the protocol already returns, and the SDK sends it.
//! * It listens on the loopback only. OpenSandbox's server binds `0.0.0.0` by default.

mod conf;
mod egress;
mod envfile;
mod execd;
mod hardening;
mod http;
mod interp;
mod isolated;
mod lifecycle;
mod lifehooks;
mod proxy;
mod store;

use http::{Body, Head, Req, Resp};
use std::io::BufReader;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The protocol versions this server answers, for `status --json`.
pub const PROTOCOL: &str = "OpenSandbox 1.3.0 (lifecycle 0.1.0, execd 1.0.0)";
/// The port OpenSandbox's SDKs reach when none is configured (`localhost:8080`).
pub const DEFAULT_PORT: u16 = 8080;
/// The execution port the SDK asks an endpoint for (`DEFAULT_EXECD_PORT`).
pub(crate) const EXECD_PORT: u16 = 44772;
/// The egress sidecar port the SDK asks an endpoint for (`DEFAULT_EGRESS_PORT`).
pub(crate) const EGRESS_PORT: u16 = 18080;
/// Connections served at once; one more is answered 503 and closed.
const MAX_CONNECTIONS: usize = 1024;

/// What the server needs from its caller.
pub struct Config {
    /// This kern binary: every sandbox operation is one of its verbs.
    pub kern: PathBuf,
    /// The address it binds (`127.0.0.1` unless asked).
    pub host: String,
    pub port: u16,
    /// The API key every lifecycle request must carry in `OPEN-SANDBOX-API-KEY`.
    pub api_key: String,
    /// Where the sandbox records live (a directory of this user's, `0700`).
    pub state_dir: PathBuf,
    /// Where snapshot and template records live (they outlive a reboot).
    pub data_dir: PathBuf,
    /// `[docker] sandbox_env` of an OpenSandbox server file: environment every sandbox gets, under
    /// the request's own.
    pub sandbox_env: Vec<(String, String)>,
    /// `[docker] sandbox_binds`: `/host:/box[:ro]` binds every sandbox gets.
    pub sandbox_binds: Vec<String>,
    /// `[docker] drop_capabilities`: capabilities no sandbox has (its ceiling).
    pub drop_capabilities: Vec<String>,
    /// `[docker] no_new_privileges`: every sandbox's box runs with no-new-privileges.
    pub no_new_privileges: bool,
    /// `[runtime] execd_run_as_init` (default true): the hardening floor covers the entrypoint too.
    pub run_as_init: bool,
    /// `serve --warm LANG,...`: the code-interpreter languages whose default context every new
    /// sandbox starts at once, in the background (see `interp::warm`). Empty: none, as execd.
    pub warm: Vec<String>,
}

/// The state shared by every connection.
pub(crate) struct Server {
    pub(crate) cfg: Config,
    pub(crate) store: store::Store,
    pub(crate) runs: execd::Runs,
    /// The address an endpoint names (`127.0.0.1:8080`), as the SDK will dial it.
    pub(crate) authority: String,
    live: AtomicUsize,
}

/// The kern box of an OpenSandbox sandbox: `osb-` and the first 20 hex digits of its id. THE ONE
/// statement of that name, and [`is_box_name`] the one test of it: `kern sandbox ls`, `kern top` and
/// the sandbox history tell an OpenSandbox sandbox by it.
pub fn box_name(id: &str) -> String {
    format!("osb-{}", id.replace('-', "").get(0..20).unwrap_or(id))
}

/// Is `name` a box [`box_name`] made? Exactly `osb-` and 20 lowercase hex digits, so a box someone
/// names `osb-test` by hand is not taken for one.
pub fn is_box_name(name: &str) -> bool {
    name.strip_prefix("osb-").is_some_and(|rest| {
        rest.len() == 20
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Bind and serve until killed.
/// Apply an OpenSandbox server file (`~/.sandbox.toml`) to `cfg`; the notes name what kern reads
/// but does not apply. See `hardening::load_server_file`.
pub fn load_server_file(cfg: &mut Config, text: &str) -> Result<Vec<String>, String> {
    hardening::load_server_file(cfg, text)
}

/// `serve --warm python,java`: the languages read as the `kern.interpreter.warm` extension is.
pub fn warm_languages(v: &str) -> Result<Vec<String>, String> {
    interp::warm_languages(v)
}

pub fn serve(cfg: Config) -> Result<(), String> {
    let addr = format!("{}:{}", cfg.host, cfg.port);
    let listener = TcpListener::bind(&addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    serve_on(listener, cfg)
}

/// Serve on a listener already bound (a socket systemd passed, or a test's).
pub fn serve_on(listener: TcpListener, mut cfg: Config) -> Result<(), String> {
    let local = listener
        .local_addr()
        .map_err(|e| format!("listener address: {e}"))?;
    cfg.port = local.port();
    let host = match local.ip() {
        std::net::IpAddr::V4(ip) if ip.is_unspecified() => "127.0.0.1".to_string(),
        std::net::IpAddr::V6(ip) if ip.is_unspecified() => "[::1]".to_string(),
        std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        ip => ip.to_string(),
    };
    for d in [&cfg.state_dir, &cfg.data_dir] {
        make_private_dir(d)?;
    }
    let store = store::Store::load(&cfg.state_dir, &cfg.data_dir);
    let server = Arc::new(Server {
        authority: format!("{host}:{}", local.port()),
        cfg,
        store,
        runs: execd::Runs::default(),
        live: AtomicUsize::new(0),
    });
    lifecycle::start_reaper(Arc::clone(&server));
    for s in server.store.all() {
        lifehooks::start_for(&server, &s);
    }
    for conn in listener.incoming() {
        let Ok(stream) = conn else {
            continue;
        };
        if server.live.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
            server.live.fetch_sub(1, Ordering::AcqRel);
            let mut s = stream;
            let _ = http::write_resp(
                &mut s,
                &http::err(503, "SANDBOX::OVERLOADED", "too many connections"),
                false,
                true,
            );
            continue;
        }
        let srv = Arc::clone(&server);
        let spawned = std::thread::Builder::new()
            .name("osb-conn".into())
            .spawn(move || {
                serve_connection(&srv, stream);
                srv.live.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            server.live.fetch_sub(1, Ordering::AcqRel);
        }
    }
    Ok(())
}

/// A directory only this user can enter.
fn make_private_dir(d: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(d)
        .map_err(|e| format!("{}: {e}", d.display()))?;
    let meta = std::fs::symlink_metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", d.display()));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", d.display()))?;
    }
    Ok(())
}

/// One connection: requests in order until the client closes or a body cannot be drained.
fn serve_connection(srv: &Arc<Server>, stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    // A client that opens a connection and sends nothing does not hold a thread for ever.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let Ok(mut w) = stream.try_clone() else {
        return;
    };
    let mut r = BufReader::with_capacity(64 * 1024, stream);
    loop {
        let req = match http::read_head(&mut r) {
            Head::Req(req) => req,
            Head::Closed => return,
            Head::Bad(why) => {
                let _ =
                    http::write_resp(&mut w, &http::err(400, "INVALID_REQUEST", why), false, true);
                return;
            }
        };
        let close = req.close;
        let mut body = Body::new(&mut r, req.framing);
        let keep = route(srv, &req, &mut body, &mut w);
        let drained = body.drain();
        if !keep || close || !drained {
            return;
        }
    }
}

/// What a handler did with the connection.
pub(crate) enum Done {
    /// A whole answer to write.
    Resp(Resp),
    /// The handler wrote its own answer (a stream); `false` when the connection must close.
    Streamed(bool),
}

/// Constant-time comparison of a presented secret with the expected one.
pub(crate) fn same_secret(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8 | u8::from(a.len() != b.len());
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0xff);
    }
    diff == 0
}

/// Route one request. `false` when the connection must close after it.
fn route(srv: &Arc<Server>, req: &Req, body: &mut Body<'_>, w: &mut TcpStream) -> bool {
    let head_only = req.method == "HEAD";
    let segs: Vec<String> = req
        .path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| http::decode(s, false))
        .collect();
    let seg: Vec<&str> = segs.iter().map(String::as_str).collect();
    let done = match seg.as_slice() {
        // The execution plane of one sandbox: `/sandboxes/<id>/proxy/<port>/...`, the address the
        // endpoint answer names. Authenticated by the sandbox's own token.
        ["sandboxes", id, "proxy", port, rest @ ..] => {
            match port.parse::<u16>().inspect(|_| lifehooks::touch(srv, id)) {
                Ok(EXECD_PORT) => execd::route(srv, req, body, w, id, rest),
                Ok(EGRESS_PORT) => execd::egress_route(srv, req, body, w, id, rest),
                Ok(p) => proxy::forward(srv, req, body, w, id, p, rest),
                Err(_) => Done::Resp(http::err(
                    400,
                    "SANDBOX::INVALID_PARAMETER",
                    "the port is not a number",
                )),
            }
        }
        ["v1", rest @ ..] => {
            if let Some(refusal) = check_key(srv, req) {
                Done::Resp(refusal)
            } else {
                lifecycle::route(srv, req, body, rest)
            }
        }
        // The same API without the `/v1` prefix, as OpenSandbox's server also answers it.
        ["sandboxes", ..] | ["snapshots", ..] | ["templates", ..] | ["metrics", ..] => {
            if let Some(refusal) = check_key(srv, req) {
                Done::Resp(refusal)
            } else {
                lifecycle::route(srv, req, body, &seg)
            }
        }
        ["health"] | ["ping"] | [] => {
            Done::Resp(Resp::json(200, "{\"status\":\"healthy\"}".into()))
        }
        _ => Done::Resp(http::err(
            404,
            "SANDBOX::NOT_FOUND",
            &format!("no route for {} {}", req.method, req.path),
        )),
    };
    match done {
        Done::Resp(r) => {
            // The request id the client sent comes back on the answer, as OpenSandbox's server
            // echoes it (errors included); one is made when the client sent none.
            let rid = req
                .header("x-request-id")
                .filter(|v| {
                    !v.is_empty() && v.len() <= 200 && v.bytes().all(|b| b.is_ascii_graphic())
                })
                .map_or_else(|| random_hex(16), str::to_string);
            http::write_resp(w, &r.with_header("X-Request-ID", rid), head_only, false)
        }
        Done::Streamed(keep) => keep,
    }
}

/// The lifecycle API's key check: `401 MISSING_API_KEY` or `401 INVALID_API_KEY`, as OpenSandbox's
/// server answers them.
fn check_key(srv: &Server, req: &Req) -> Option<Resp> {
    match req.header("open-sandbox-api-key") {
        None | Some("") => Some(http::err(
            401,
            "MISSING_API_KEY",
            "Authentication credentials are missing. Provide API key via OPEN-SANDBOX-API-KEY header.",
        )),
        Some(k) if same_secret(k, &srv.cfg.api_key) => None,
        Some(_) => Some(http::err(
            401,
            "INVALID_API_KEY",
            "Authentication credentials are invalid. Check your API key and try again.",
        )),
    }
}

/// A policy as it is kept: `defaultAction` (deny when absent) and `egress` (empty when absent).
pub(crate) fn egress_policy_norm(p: &kern_common::json::Value) -> kern_common::json::Value {
    use kern_common::json::Value;
    let d = p
        .get("defaultAction")
        .and_then(Value::as_str)
        .unwrap_or("deny")
        .to_string();
    let rules = p
        .get("egress")
        .and_then(Value::as_array)
        .map(<[Value]>::to_vec)
        .unwrap_or_default();
    Value::Obj(vec![
        ("defaultAction".into(), Value::Str(d)),
        ("egress".into(), Value::Arr(rules)),
    ])
}

/// Run `kern <args>` and collect it: exit code, stdout, stderr.
pub(crate) fn kern(srv: &Server, args: &[&str]) -> (i32, String, String) {
    match std::process::Command::new(&srv.cfg.kern)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(o) => (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => (-1, String::new(), e.to_string()),
    }
}

/// What one call ran and printed, kept for `kern sandbox show` as the SDKs keep theirs: the code, its
/// output and how it ended, handed to `kern sandbox record` (the same limits, file modes, place and
/// `[kern] sandbox_transcripts` switch as every transcript). In a thread of its own, AFTER the
/// answer: a call does not wait for its record. MEASURED before: `kern sandbox show` of an
/// OpenSandbox sandbox said "no transcript recorded" while the SDKs' sandboxes showed every call.
pub(crate) struct Transcript {
    pub(crate) boxname: String,
    pub(crate) language: String,
    pub(crate) code: String,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// The most of one stream a transcript is fed: one byte past `kern sandbox record`'s own bound, so
/// that it still marks the record as cut, and no more held in this server for a long output.
pub(crate) const TRANSCRIPT_STREAM_MAX: usize = 256 * 1024 + 1;

impl Transcript {
    pub(crate) fn new(boxname: &str, language: &str, code: &str) -> Self {
        Self {
            boxname: boxname.to_string(),
            language: language.to_string(),
            code: code.to_string(),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    /// Add output to stdout (`err` false) or stderr, up to [`TRANSCRIPT_STREAM_MAX`].
    pub(crate) fn push(&mut self, err: bool, bytes: &[u8]) {
        let v = if err {
            &mut self.stderr
        } else {
            &mut self.stdout
        };
        let room = TRANSCRIPT_STREAM_MAX.saturating_sub(v.len());
        v.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    /// Hand the record to `kern sandbox record`, in the background.
    pub(crate) fn keep(self, srv: &Server, exit: i32) {
        let kern = srv.cfg.kern.clone();
        let _ = std::thread::Builder::new()
            .name("osb-transcript".into())
            .spawn(move || {
                use std::io::Write;
                let child = std::process::Command::new(&kern)
                    .args([
                        "sandbox",
                        "record",
                        &self.boxname,
                        "--exit",
                        &exit.to_string(),
                        "--language",
                        &self.language,
                    ])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn();
                let Ok(mut child) = child else {
                    return;
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let head = format!(
                        "v1 {} {} {}\n",
                        self.code.len(),
                        self.stdout.len(),
                        self.stderr.len()
                    );
                    let _ = stdin
                        .write_all(head.as_bytes())
                        .and_then(|()| stdin.write_all(self.code.as_bytes()))
                        .and_then(|()| stdin.write_all(&self.stdout))
                        .and_then(|()| stdin.write_all(&self.stderr));
                }
                let _ = child.wait();
            });
    }
}

/// The text kern printed for a failure, without its `error:` prefix and hint lines.
pub(crate) fn kern_error(stderr: &str) -> String {
    let mut lines = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("hint:"));
    let first = lines.next().unwrap_or("kern failed");
    first
        .strip_prefix("error: ")
        .or_else(|| first.strip_prefix("kern: "))
        .unwrap_or(first)
        .to_string()
}

/// Milliseconds since the epoch.
pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// RFC 3339 with microseconds, as OpenSandbox's server writes its times.
pub(crate) fn rfc3339_ms(ms: u64) -> String {
    let base = kern_common::rfc3339(ms / 1000);
    match base.strip_suffix('Z') {
        Some(b) => format!("{b}.{:06}Z", (ms % 1000) * 1000),
        None => base,
    }
}

/// An RFC 3339 time (`2026-12-01T08:04:29.565781Z`, `+02:00` offsets, no fraction) as epoch
/// milliseconds. `None` for anything else.
pub(crate) fn parse_rfc3339(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse().ok() };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut i = 19;
    let mut frac_ms: i64 = 0;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let digits = s.get(start..i)?;
        if digits.is_empty() {
            return None;
        }
        let padded = format!("{digits:0<3}");
        frac_ms = padded.get(0..3)?.parse().ok()?;
    }
    let offset_s: i64 = match s.get(i..)? {
        "Z" | "z" => 0,
        "" => 0,
        o if o.len() == 6 && (o.starts_with('+') || o.starts_with('-')) => {
            let sign = if o.starts_with('-') { -1 } else { 1 };
            let oh: i64 = o.get(1..3)?.parse().ok()?;
            let om: i64 = o.get(4..6)?.parse().ok()?;
            sign * (oh * 3600 + om * 60)
        }
        _ => return None,
    };
    // Days from civil (Howard Hinnant).
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + se - offset_s;
    u64::try_from(secs * 1000 + frac_ms).ok()
}

/// A random UUID (version 4), from the kernel's generator.
pub(crate) fn uuid4() -> String {
    let mut b = [0u8; 16];
    fill_random(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// `n` random bytes as hex.
pub(crate) fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    fill_random(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn fill_random(buf: &mut [u8]) {
    let mut off = 0;
    while off < buf.len() {
        // SAFETY: the pointer and length name the unfilled tail of `buf`.
        let n = unsafe { libc::getrandom(buf[off..].as_mut_ptr().cast(), buf.len() - off, 0) };
        if n <= 0 {
            // getrandom does not fail on a kernel kern runs on; stated rather than assumed.
            let t = now_ms() ^ u64::from(std::process::id()).rotate_left(32);
            for (i, x) in buf[off..].iter_mut().enumerate() {
                *x = (t >> ((i % 8) * 8)) as u8 ^ (i as u8).wrapping_mul(151);
            }
            return;
        }
        off += n as usize;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_sandbox_box_name_is_recognised_and_a_lookalike_is_not() {
        let n = super::box_name("8afb4bdd-e942-48e1-904b-79a96a459e7a");
        assert_eq!(n, "osb-8afb4bdde94248e1904b");
        assert!(super::is_box_name(&n));
        assert!(!super::is_box_name("osb-test"));
        assert!(!super::is_box_name("osb-8AFB4BDDE94248E1904B"));
    }

    #[test]
    fn a_transcript_holds_one_byte_past_the_record_bound_and_no_more() {
        let mut t = super::Transcript::new("osb-0123456789abcdef0123", "python", "print(1)");
        t.push(false, &vec![b'x'; super::TRANSCRIPT_STREAM_MAX + 100]);
        t.push(false, b"more");
        t.push(true, b"err");
        assert_eq!(t.stdout.len(), super::TRANSCRIPT_STREAM_MAX);
        assert_eq!(t.stderr, b"err");
    }

    use super::*;

    #[test]
    fn rfc3339_round_trips_through_its_parser() {
        let ms = 1_796_111_669_874;
        assert_eq!(parse_rfc3339(&rfc3339_ms(ms)), Some(ms));
        assert_eq!(
            parse_rfc3339("2026-12-01T08:04:29Z"),
            Some(1_796_112_269_000)
        );
        assert_eq!(
            parse_rfc3339("2026-12-01T10:04:29+02:00"),
            parse_rfc3339("2026-12-01T08:04:29Z")
        );
        assert_eq!(
            parse_rfc3339("2026-12-01T08:04:29.5Z"),
            Some(1_796_112_269_500)
        );
        assert_eq!(parse_rfc3339("yesterday"), None);
        assert_eq!(parse_rfc3339("2026-13-01T00:00:00Z"), None);
    }

    #[test]
    fn same_secret_needs_the_same_bytes_and_length() {
        assert!(same_secret("abc", "abc"));
        assert!(!same_secret("abc", "abd"));
        assert!(!same_secret("abc", "abcd"));
        assert!(!same_secret("", "a"));
    }

    #[test]
    fn a_uuid_is_version_4() {
        let u = uuid4();
        assert_eq!(u.len(), 36);
        assert_eq!(u.as_bytes()[14], b'4');
        assert!(matches!(u.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    }
}
