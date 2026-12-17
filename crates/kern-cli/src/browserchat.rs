//! `kern browser` with no name: Kern Browser in one window, the agent's browser on the left and a
//! chat on the right. Type (or say) what you want, an AI model drives the browser, you watch and can
//! take over. Ctrl-C closes it.
//!
//! WHAT RUNS WHERE. The browser is an ordinary `kern browser` (its own box, Chromium's sandbox on,
//! the desktop shown through noVNC), started by this process with `--close-with` its own pid, so it
//! ends when this process ends, Ctrl-C included. This process serves ONE page on this host's
//! loopback and relays two things for it: the browser's DevTools target list, and the model's chat
//! completions. The agent's loop runs in that page: it asks the model for one step at a time and
//! performs it over the DevTools protocol (CDP).
//!
//! WHO CAN USE IT. The page and its two relays answer only with the random token in the page's URL
//! (a header for the relays), so another site open in the same browser cannot read the target list
//! or spend the model. Chromium accepts a DevTools WebSocket only from the origins `kern browser`
//! names (`--remote-allow-origins`); this page's exact origin is added with `--allow-origin`, which
//! takes a loopback `http://127.0.0.1:PORT` or `http://localhost:PORT` and nothing else.
//!
//! THE MODEL is found by itself: `KERN_AGENT_URL` (with `KERN_AGENT_MODEL`, `KERN_AGENT_KEY`) when
//! set, else a local Ollama (11434), llama-server (8080) or LM Studio (1234), else OpenAI with
//! `OPENAI_API_KEY`. A key never reaches the page: it is added here, and for HTTPS it goes to curl
//! through a file of mode 0600, not its argv.

use crate::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

/// The browser this window drives. One at a time: a second `kern browser` says it is open already.
pub const CHAT_BROWSER: &str = "kern-browser";

/// The page, its script included. Filled with [`Config`] at start.
const PAGE: &str = include_str!("browserchat.html");

/// Request headers larger than this are refused: the page sends a few hundred bytes.
const MAX_HEADERS: usize = 64 << 10;
/// A chat request larger than this is refused: a conversation of 15 steps is tens of kilobytes.
const MAX_BODY: usize = 4 << 20;
/// A model may think for minutes on a slow machine; the page shows that it is waiting.
const MODEL_TIMEOUT: Duration = Duration::from_secs(300);

/// The model the agent talks to.
#[derive(Debug, Clone, PartialEq)]
pub struct Model {
    /// The OpenAI-compatible base, ending in `/v1` (no trailing slash).
    pub base: String,
    /// The model's name as its server lists it.
    pub name: String,
    /// The bearer key, when the server needs one. Never sent to the page.
    pub key: Option<String>,
}

impl Model {
    /// What the page shows: the file name of a local model (llama-server lists the path), and where.
    fn label(&self) -> String {
        let short = self
            .name
            .rsplit('/')
            .next()
            .unwrap_or(&self.name)
            .trim_end_matches(".gguf");
        let place = if is_loopback_base(&self.base) {
            "on this computer"
        } else {
            "online"
        };
        format!("{short}, {place}")
    }
}

/// What the request handler needs, shared by every connection.
struct Ctx {
    token: String,
    page: String,
    cdp_port: u16,
    model: Option<Model>,
}

/// Start the browser, serve the page, open it, and serve until this process is stopped.
pub fn run(v: &crate::browsercli::Verb) -> Result<i32, Error> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| Error::Sandbox(format!("browser: cannot open the page's port: {e}")))?;
    let page_port = listener
        .local_addr()
        .map_err(|e| Error::Sandbox(format!("browser: the page's port: {e}")))?
        .port();
    let origin = format!("http://127.0.0.1:{page_port}");
    let token = random_token()?;
    let model = find_model();

    let up = start_browser(v, &origin)?;
    let Some(up) = up else {
        // The start said why on stderr (a browser of that name running, no user namespace, ...).
        return Ok(1);
    };
    let cdp_port = port_of(&up.cdp).ok_or_else(|| {
        Error::Sandbox(format!(
            "browser: the DevTools address {:?} has no port",
            up.cdp
        ))
    })?;
    let reach = if v.egress_allow.is_empty() {
        "any public site".to_string()
    } else {
        v.egress_allow.join(", ")
    };
    let config = Config {
        desktop: &up.desktop,
        token: &token,
        model: model.as_ref(),
        reach: &reach,
    };
    let page = PAGE.replace("__KERN_CONFIG__", &config.json());
    let ctx = Arc::new(Ctx {
        token: token.clone(),
        page,
        cdp_port,
        model: model.clone(),
    });

    let url = format!("{origin}/?t={token}");
    println!("Kern Browser is open in your browser: {url}");
    match &model {
        Some(m) => println!("AI model: {} ({})", m.label(), m.base),
        None => println!("AI model: none found yet; the page says how to add one"),
    }
    println!("Ctrl-C closes it.");
    let _ = std::io::stdout().flush();
    if !crate::browsercli::open_in_browser(&url) {
        eprintln!("kern: could not open a browser here; open the link above");
    }

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let ctx = Arc::clone(&ctx);
        // One thread per connection: the page makes a handful, and a model's answer can take
        // minutes, which must not hold the page itself.
        std::thread::spawn(move || {
            let _ = handle(stream, &ctx);
        });
    }
    Ok(0)
}

/// The browser's addresses, as `kern browser --json` prints them.
struct BrowserUp {
    cdp: String,
    desktop: String,
}

/// Start [`CHAT_BROWSER`] with its desktop, this page's origin allowed, ended with this process.
/// `None` when the start failed (it said why on the inherited stderr).
fn start_browser(v: &crate::browsercli::Verb, origin: &str) -> Result<Option<BrowserUp>, Error> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::Sandbox(format!("locating this kern binary: {e}")))?;
    let mut argv: Vec<String> = vec!["browser".into(), CHAT_BROWSER.into()];
    if let Some(u) = &v.url {
        argv.push(u.clone());
    }
    argv.extend([
        "--desktop".into(),
        "--json".into(),
        "--close-with".into(),
        std::process::id().to_string(),
        "--allow-origin".into(),
        origin.to_string(),
    ]);
    for h in &v.egress_allow {
        argv.extend(["--egress-allow".into(), h.clone()]);
    }
    let pairs = [
        ("--profile", &v.profile),
        ("--image", &v.image),
        ("--memory", &v.memory),
        ("--cpus", &v.cpus),
        ("--network", &v.network),
    ];
    for (flag, value) in pairs {
        if let Some(x) = value {
            argv.extend([flag.to_string(), x.clone()]);
        }
    }
    if v.profile_readonly {
        argv.push("--profile-readonly".into());
    }
    let out = Command::new(exe)
        .args(&argv)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| Error::Sandbox(format!("browser: starting the browser: {e}")))?;
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let parsed = kern_common::json::parse(text.trim())
        .map_err(|_| Error::Sandbox("browser: the start printed no JSON".into()))?;
    let field = |k: &str| parsed.get(k).and_then(|x| x.as_str()).map(str::to_string);
    match (field("cdp"), field("desktop")) {
        (Some(cdp), Some(desktop)) => Ok(Some(BrowserUp { cdp, desktop })),
        _ => Err(Error::Sandbox(
            "browser: the start's JSON has no DevTools or desktop address".into(),
        )),
    }
}

/// The values the page reads, as one JSON object.
struct Config<'a> {
    desktop: &'a str,
    token: &'a str,
    model: Option<&'a Model>,
    reach: &'a str,
}

impl Config<'_> {
    /// One JSON object, safe inside a `<script>` element: `<` is escaped so no value can close it.
    fn json(&self) -> String {
        let (name, label) = match self.model {
            Some(m) => (
                kern_common::json_str(&m.name),
                kern_common::json_str(&m.label()),
            ),
            None => ("null".to_string(), "null".to_string()),
        };
        format!(
            "{{\"desktop\":{},\"token\":{},\"model\":{},\"modelLabel\":{},\"reach\":{}}}",
            kern_common::json_str(self.desktop),
            kern_common::json_str(self.token),
            name,
            label,
            kern_common::json_str(self.reach),
        )
        .replace('<', "\\u003c")
    }
}

/// 24 hex characters from the kernel's random source.
fn random_token() -> Result<String, Error> {
    let mut b = [0u8; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| Error::Sandbox(format!("browser: reading /dev/urandom: {e}")))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Equal, in a time that does not depend on where they differ.
fn same_secret(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The port of `http://HOST:PORT[/...]`.
fn port_of(url: &str) -> Option<u16> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let hostport = rest.split('/').next()?;
    hostport.rsplit_once(':')?.1.parse().ok()
}

/// `http://host:port/path` split; `None` for anything that is not plain `http://`.
fn split_http(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (hostport, 80),
    };
    if host.is_empty() {
        return None;
    }
    Some((
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
        port,
        path.trim_end_matches('/').to_string(),
    ))
}

fn is_loopback_base(base: &str) -> bool {
    split_http(base).is_some_and(|(h, _, _)| h == "127.0.0.1" || h == "localhost" || h == "::1")
}

/// The model: the one `KERN_AGENT_URL` names, else the first local server that answers, else
/// OpenAI with `OPENAI_API_KEY`. `None` when there is none.
pub fn find_model() -> Option<Model> {
    let env = |k: &str| {
        crate::global_env(k)
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
    };
    let key = env("KERN_AGENT_KEY");
    if let Some(base) = env("KERN_AGENT_URL") {
        let base = base.trim_end_matches('/').to_string();
        let name = env("KERN_AGENT_MODEL").or_else(|| first_model(&base, key.as_deref()))?;
        return Some(Model { base, name, key });
    }
    for port in [11434u16, 8080, 1234] {
        let base = format!("http://127.0.0.1:{port}/v1");
        if let Some(name) = env("KERN_AGENT_MODEL").or_else(|| first_model(&base, None)) {
            return Some(Model {
                base,
                name,
                key: None,
            });
        }
    }
    env("OPENAI_API_KEY").map(|k| Model {
        base: "https://api.openai.com/v1".into(),
        name: env("KERN_AGENT_MODEL").unwrap_or_else(|| "gpt-4.1-mini".into()),
        key: Some(k),
    })
}

/// The first model a plain-HTTP OpenAI-compatible server lists, asked within a second.
fn first_model(base: &str, key: Option<&str>) -> Option<String> {
    let (host, port, path) = split_http(base)?;
    let (status, body) = http_request(
        &host,
        port,
        "GET",
        &format!("{path}/models"),
        key,
        None,
        Duration::from_secs(1),
    )
    .ok()?;
    if status != 200 {
        return None;
    }
    let v = kern_common::json::parse(&body).ok()?;
    v.get("data")?
        .as_array()?
        .first()?
        .get("id")?
        .as_str()
        .map(str::to_string)
}

/// The model's answer to one chat request (the page's JSON body, the model's name added there).
fn chat_completion(m: &Model, body: &str) -> Result<String, String> {
    if let Some((host, port, path)) = split_http(&m.base) {
        let (status, text) = http_request(
            &host,
            port,
            "POST",
            &format!("{path}/chat/completions"),
            m.key.as_deref(),
            Some(body),
            MODEL_TIMEOUT,
        )?;
        return if status == 200 {
            Ok(text)
        } else {
            Err(format!("the model answered HTTP {status}: {}", clip(&text)))
        };
    }
    if m.base.starts_with("https://") {
        return https_post(
            &format!("{}/chat/completions", m.base),
            m.key.as_deref(),
            body,
        );
    }
    Err(format!("{} is neither http:// nor https://", m.base))
}

fn clip(s: &str) -> String {
    s.chars().take(300).collect()
}

/// One HTTP/1.1 request over plain TCP, read to the end (`Connection: close`). `(status, body)`.
fn http_request(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    key: Option<&str>,
    body: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("{host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host}:{port}: no address"))?;
    let mut s = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(5)))
        .map_err(|e| format!("{host}:{port}: {e}"))?;
    s.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: application/json\r\n",
        if path.is_empty() { "/" } else { path }
    );
    if let Some(k) = key {
        req.push_str(&format!("Authorization: Bearer {k}\r\n"));
    }
    let payload = body.unwrap_or_default();
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())
        .and_then(|()| s.write_all(payload.as_bytes()))
        .map_err(|e| format!("{host}:{port}: {e}"))?;
    let mut raw = Vec::new();
    s.take((MAX_BODY * 4) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("{host}:{port}: {e}"))?;
    parse_response(&raw).ok_or_else(|| format!("{host}:{port}: not an HTTP answer"))
}

/// `(status, body)` of a whole HTTP/1.x response, a chunked body joined.
fn parse_response(raw: &[u8]) -> Option<(u16, String)> {
    let end = find(raw, b"\r\n\r\n")?;
    let head = std::str::from_utf8(raw.get(..end)?).ok()?;
    let body = raw.get(end + 4..)?;
    let status: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
    let chunked = head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    let body = if chunked {
        dechunk(body)?
    } else {
        body.to_vec()
    };
    Some((status, String::from_utf8_lossy(&body).into_owned()))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A chunked body, its chunks joined.
fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = find(b, b"\r\n")?;
        let size_line = std::str::from_utf8(b.get(..eol)?).ok()?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        b = b.get(eol + 2..)?;
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

/// POST over HTTPS with curl, the key in a header file of mode 0600 (never in curl's argv).
fn https_post(url: &str, key: Option<&str>, body: &str) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--proto",
        "=https",
        "--max-time",
        "300",
        "-H",
        "Content-Type: application/json",
        "--data-binary",
        "@-",
    ]);
    let header_file = match key {
        Some(k) => {
            let path = std::env::temp_dir().join(format!(
                ".kern-agent-key-{}-{}",
                std::process::id(),
                random_token().map_err(|e| e.to_string())?
            ));
            write_private(&path, &format!("Authorization: Bearer {k}\n"))?;
            cmd.arg("-H").arg(format!("@{}", path.display()));
            Some(path)
        }
        None => None,
    };
    cmd.arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let result = (|| {
        let mut child = cmd.spawn().map_err(|e| format!("curl: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(body.as_bytes())
                .map_err(|e| format!("curl: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "the model's server refused: {}{}",
                clip(&String::from_utf8_lossy(&out.stderr)),
                clip(&String::from_utf8_lossy(&out.stdout))
            ))
        }
    })();
    if let Some(p) = header_file {
        let _ = std::fs::remove_file(p);
    }
    result
}

/// Create `path` with mode 0600 and `text` in it; refused if it exists.
fn write_private(path: &std::path::Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// One request from the page.
struct Request {
    method: String,
    path: String,
    token: Option<String>,
    body: Vec<u8>,
}

/// Read one request: headers up to [`MAX_HEADERS`], a body up to [`MAX_BODY`].
fn read_request(s: &mut TcpStream) -> Option<Request> {
    s.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(e) = find(&buf, b"\r\n\r\n") {
            break e;
        }
        if buf.len() > MAX_HEADERS {
            return None;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n)?);
    };
    let head = std::str::from_utf8(buf.get(..end)?).ok()?.to_string();
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_string();
    let path = first.next()?.to_string();
    let mut length = 0usize;
    let mut token = None;
    for l in lines {
        let Some((k, val)) = l.split_once(':') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "content-length" => length = val.trim().parse().ok()?,
            "x-kern-token" => token = Some(val.trim().to_string()),
            _ => {}
        }
    }
    if length > MAX_BODY {
        return None;
    }
    let mut body = buf.get(end + 4..)?.to_vec();
    while body.len() < length {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(chunk.get(..n)?);
    }
    body.truncate(length);
    Some(Request {
        method,
        path,
        token,
        body,
    })
}

fn respond(s: &mut TcpStream, status: &str, kind: &str, body: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(body.as_bytes())
}

/// The token in `/?t=TOKEN`.
fn query_token(path: &str) -> Option<&str> {
    path.split_once('?')?
        .1
        .split('&')
        .find_map(|kv| kv.strip_prefix("t="))
}

fn handle(mut s: TcpStream, ctx: &Ctx) -> std::io::Result<()> {
    let Some(req) = read_request(&mut s) else {
        return respond(&mut s, "400 Bad Request", "text/plain", "bad request");
    };
    let route = req.path.split('?').next().unwrap_or_default();
    let header_ok = req
        .token
        .as_deref()
        .is_some_and(|t| same_secret(t, &ctx.token));
    match (req.method.as_str(), route) {
        ("GET", "/") => {
            if query_token(&req.path).is_some_and(|t| same_secret(t, &ctx.token)) {
                respond(&mut s, "200 OK", "text/html; charset=utf-8", &ctx.page)
            } else {
                respond(
                    &mut s,
                    "403 Forbidden",
                    "text/plain; charset=utf-8",
                    "Open the link `kern browser` printed: it carries this page's key.",
                )
            }
        }
        ("GET", "/api/targets") if header_ok => {
            match crate::browsercli::http_get(ctx.cdp_port, "/json/list") {
                Some(body) => respond(&mut s, "200 OK", "application/json", &body),
                None => respond(
                    &mut s,
                    "502 Bad Gateway",
                    "application/json",
                    "{\"error\":\"the browser did not answer\"}",
                ),
            }
        }
        ("POST", "/api/chat") if header_ok => {
            let Some(model) = &ctx.model else {
                return respond(
                    &mut s,
                    "503 Service Unavailable",
                    "application/json",
                    "{\"error\":\"no AI model was found\"}",
                );
            };
            let body = String::from_utf8_lossy(&req.body);
            match chat_completion(model, &body) {
                Ok(answer) => respond(&mut s, "200 OK", "application/json", &answer),
                Err(e) => respond(
                    &mut s,
                    "502 Bad Gateway",
                    "application/json",
                    &format!("{{\"error\":{}}}", kern_common::json_str(&e)),
                ),
            }
        }
        (_, "/api/targets" | "/api/chat") => respond(
            &mut s,
            "403 Forbidden",
            "application/json",
            "{\"error\":\"missing or wrong key\"}",
        ),
        _ => respond(&mut s, "404 Not Found", "text/plain", "not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_split_into_host_port_and_path() {
        assert_eq!(
            split_http("http://127.0.0.1:8080/v1"),
            Some(("127.0.0.1".into(), 8080, "/v1".into()))
        );
        assert_eq!(
            split_http("http://localhost/v1/"),
            Some(("localhost".into(), 80, "/v1".into()))
        );
        assert_eq!(split_http("https://api.openai.com/v1"), None);
        assert_eq!(split_http("http://:80/v1"), None);
        assert_eq!(port_of("http://127.0.0.1:43207"), Some(43207));
        assert_eq!(port_of("http://127.0.0.1"), None);
    }

    #[test]
    fn a_chunked_answer_is_joined_and_a_plain_one_kept() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(parse_response(raw), Some((200, "{\"a\":1}".into())));
        let raw = b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno";
        assert_eq!(parse_response(raw), Some((404, "no".into())));
        assert_eq!(parse_response(b"garbage"), None);
    }

    #[test]
    fn the_token_must_match_exactly() {
        assert!(same_secret("abc", "abc"));
        assert!(!same_secret("abc", "abd"));
        assert!(!same_secret("abc", "abcd"));
        assert_eq!(query_token("/?t=xyz"), Some("xyz"));
        assert_eq!(query_token("/?a=1&t=xyz"), Some("xyz"));
        assert_eq!(query_token("/"), None);
    }

    #[test]
    fn the_config_cannot_close_its_script_element() {
        let m = Model {
            base: "http://127.0.0.1:8080/v1".into(),
            name: "/models/</script><b>x.gguf".into(),
            key: Some("secret".into()),
        };
        let c = Config {
            desktop: "http://127.0.0.1:1/vnc.html",
            token: "t",
            model: Some(&m),
            reach: "any public site",
        };
        let j = c.json();
        assert!(!j.contains('<'), "{j}");
        assert!(
            !j.contains("secret"),
            "the key must never reach the page: {j}"
        );
        assert!(j.contains("on this computer"));
    }

    #[test]
    fn a_local_model_is_labelled_by_its_file_name() {
        let m = Model {
            base: "http://127.0.0.1:8080/v1".into(),
            name: "/home/u/models/Qwen2.5-7B-Instruct-Q4_K_M.gguf".into(),
            key: None,
        };
        assert_eq!(m.label(), "Qwen2.5-7B-Instruct-Q4_K_M, on this computer");
        let m = Model {
            base: "https://api.openai.com/v1".into(),
            name: "gpt-4.1-mini".into(),
            key: Some("k".into()),
        };
        assert_eq!(m.label(), "gpt-4.1-mini, online");
    }
}
