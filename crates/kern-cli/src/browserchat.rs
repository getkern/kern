//! `kern browser` with no name: Kern Browser in one window, the agent's browser on the left and a
//! chat on the right. Type (or say) what you want, an AI model drives the browser, you watch and can
//! take over. Ctrl-C closes it.
//!
//! WHAT RUNS WHERE. The browser is an ordinary `kern browser` (its own box, Chromium's sandbox on,
//! the desktop shown through noVNC), started by this process with `--close-with` its own pid, so it
//! ends when this process ends, Ctrl-C included. This process serves ONE page on this host's
//! loopback and relays for it: the browser's DevTools target list, the model's answers, and the
//! page's settings. The agent's loop runs in the page: it asks the model for one step at a time and
//! performs it over the DevTools protocol (CDP).
//!
//! WHO CAN USE IT. The page and its relays answer only with the random token in the page's URL (a
//! header for the relays), compared in constant time, so another site open in the same browser
//! cannot read the target list, spend the model or change the settings. Chromium accepts a DevTools
//! WebSocket only from the origins `kern browser` names (`--remote-allow-origins`); this page's exact
//! origin is added with `--allow-origin`, which takes a loopback `http://127.0.0.1:PORT` or
//! `http://localhost:PORT` and nothing else.
//!
//! THE MODEL. In order: `KERN_AGENT_URL` (with `KERN_AGENT_MODEL`, `KERN_AGENT_KEY`) when set; the
//! one saved from the page's settings; a local Ollama (11434), llama-server (8080) or LM Studio
//! (1234); OpenAI with `OPENAI_API_KEY`; Claude with `ANTHROPIC_API_KEY`. Claude is asked through
//! Anthropic's own Messages API, the others through the OpenAI-compatible chat API.
//!
//! A KEY NEVER REACHES THE PAGE. It is kept in `~/.config/kern/browser-agent.json` (mode 0600),
//! added here to each request, and for HTTPS handed to curl in a header file of mode 0600, never in
//! an argv a `ps` could read.

use crate::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// The browser this window drives. One at a time: a second `kern browser` says it is open already.
pub const CHAT_BROWSER: &str = "kern-browser";

/// The page, its script included. Filled with the page's configuration at start.
const PAGE: &str = include_str!("browserchat.html");

/// Request headers larger than this are refused: the page sends a few hundred bytes.
const MAX_HEADERS: usize = 64 << 10;
/// A request larger than this is refused: 15 steps and one screenshot are well under it.
const MAX_BODY: usize = 8 << 20;
/// A model may think for minutes on a slow machine; the page shows that it is waiting.
const MODEL_TIMEOUT: Duration = Duration::from_secs(300);

/// Anthropic's Messages API: its base and the version header it asks for.
const ANTHROPIC_BASE: &str = "https://api.anthropic.com/v1";
const ANTHROPIC_VERSION: &str = "2023-06-01";
/// The server-side fallback beta: a request a model declines is answered by another one instead
/// of failing (the request opts in with `"fallbacks": "default"`, see the page).
const ANTHROPIC_BETA: &str = "server-side-fallback-2026-07-01";

/// Which wire format a model speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Api {
    /// OpenAI's `/chat/completions`: Ollama, llama-server, LM Studio, OpenAI, Gemini, OpenRouter.
    Chat,
    /// Anthropic's `/messages`.
    Anthropic,
}

impl Api {
    fn word(self) -> &'static str {
        match self {
            Api::Chat => "chat",
            Api::Anthropic => "anthropic",
        }
    }
}

/// The model the agent talks to.
#[derive(Debug, Clone, PartialEq)]
pub struct Model {
    /// Where it was chosen: `local`, `anthropic`, `openai`, `google`, `openrouter`, `custom`, `env`.
    pub provider: String,
    pub api: Api,
    /// The API's base, ending in `/v1` or the provider's equivalent (no trailing slash).
    pub base: String,
    /// The model's name as its server knows it.
    pub name: String,
    /// The key, when the server needs one. Never sent to the page.
    pub key: Option<String>,
    /// Whether it reads images: the agent then gets a screenshot with every step and can click and
    /// drag at a point, which is what a game needs.
    pub vision: bool,
}

/// Whether a model of this name reads images, by the names vision models carry. A name it does not
/// know is "no": the agent then reads the page's text, which every model can.
pub fn sees_images(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let file = n.rsplit('/').next().unwrap_or(&n);
    [
        "-vl",
        "vl-",
        "vl:",
        "_vl",
        "qwen2.5vl",
        "vision",
        "llava",
        "minicpm-v",
        "pixtral",
        "moondream",
        "gemma3",
        "gemma-3",
        "gpt-4o",
        "gpt-4.1",
        "gpt-5",
        "claude",
        "gemini",
    ]
    .iter()
    .any(|k| file.contains(k))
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

    /// The settings the page may see: everything but the key, which is only said to be there.
    fn view_json(&self) -> String {
        format!(
            "{{\"provider\":{},\"api\":{},\"base\":{},\"model\":{},\"label\":{},\"vision\":{},\"hasKey\":{}}}",
            kern_common::json_str(&self.provider),
            kern_common::json_str(self.api.word()),
            kern_common::json_str(&self.base),
            kern_common::json_str(&self.name),
            kern_common::json_str(&self.label()),
            self.vision,
            self.key.is_some(),
        )
    }

    /// The file form, key included (the file is mode 0600).
    fn file_json(&self) -> String {
        format!(
            "{{\"provider\":{},\"api\":{},\"base\":{},\"model\":{},\"key\":{},\"vision\":{}}}\n",
            kern_common::json_str(&self.provider),
            kern_common::json_str(self.api.word()),
            kern_common::json_str(&self.base),
            kern_common::json_str(&self.name),
            self.key
                .as_deref()
                .map_or_else(|| "null".to_string(), kern_common::json_str),
            self.vision,
        )
    }

    fn from_file_json(text: &str) -> Option<Model> {
        let v = kern_common::json::parse(text).ok()?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
        let api = match s("api").as_deref() {
            Some("anthropic") => Api::Anthropic,
            _ => Api::Chat,
        };
        Some(Model {
            provider: s("provider")?,
            api,
            base: s("base")?,
            name: s("model")?,
            key: s("key").filter(|k| !k.is_empty()),
            vision: v.get("vision").and_then(|x| x.as_bool()).unwrap_or(false),
        })
    }
}

/// What the request handler needs, shared by every connection.
struct Ctx {
    token: String,
    page: String,
    cdp_port: u16,
    /// Changed by the page's settings; read for every request.
    model: RwLock<Option<Model>>,
}

impl Ctx {
    fn model(&self) -> Option<Model> {
        match self.model.read() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn set_model(&self, m: Model) {
        match self.model.write() {
            Ok(mut g) => *g = Some(m),
            Err(poisoned) => *poisoned.into_inner() = Some(m),
        }
    }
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

    // A WINDOW CLOSED THE HARD WAY leaves its browser ended under the same name, and the start
    // would refuse the name: what a person did last time is not theirs to clean up.
    crate::browsercli::forget_ended(CHAT_BROWSER);
    // A WINDOW STILL OPEN elsewhere keeps its browser; one whose window is gone (a terminal closed,
    // its watcher gone with it) left a browser nobody drives, which is removed and started again.
    if crate::registry::find(CHAT_BROWSER).is_some() {
        if chat_window_alive() {
            eprintln!(
                "kern: Kern Browser is already open in another terminal; close it there with Ctrl-C, \
                 then run `kern browser` again"
            );
            return Ok(1);
        }
        let _ = crate::browsercli::run(&crate::browsercli::Verb {
            action: crate::browsercli::Action::Rm(vec![CHAT_BROWSER.to_string()]),
            ..crate::browsercli::Verb::default()
        });
    }
    let Some(up) = start_browser(v, &origin)? else {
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
    let config = format!(
        "{{\"desktop\":{},\"token\":{},\"reach\":{},\"settings\":{},\"keyFile\":{}}}",
        kern_common::json_str(&up.desktop),
        kern_common::json_str(&token),
        kern_common::json_str(&reach),
        model
            .as_ref()
            .map_or_else(|| "null".to_string(), Model::view_json),
        kern_common::json_str(&settings_path().map_or_else(
            || "~/.config/kern/browser-agent.json".to_string(),
            |p| p.display().to_string()
        )),
    );
    // `<` escaped: no value can close the page's <script> element.
    let page = PAGE.replace("__KERN_CONFIG__", &config.replace('<', "\\u003c"));
    let ctx = Arc::new(Ctx {
        token: token.clone(),
        page,
        cdp_port,
        model: RwLock::new(model.clone()),
    });

    let url = format!("{origin}/?t={token}");
    println!("Kern Browser is open in your browser: {url}");
    match &model {
        Some(m) => println!("AI model: {} ({})", m.label(), m.base),
        None => println!("AI model: none yet; the page's settings add one"),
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

/// Whether a chat window drives [`CHAT_BROWSER`] now: the `--close-with` watcher it left
/// (`kern browser __watch kern-browser OWNER_PID OWNER_START ...`) runs, and its owner is alive.
fn chat_window_alive() -> bool {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return false;
    };
    dir.filter_map(Result::ok).any(|e| {
        let Ok(raw) = std::fs::read(e.path().join("cmdline")) else {
            return false;
        };
        let args: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
        args.windows(4).any(|w| match w {
            [watch, name, pid, start]
                if *watch == b"__watch" && *name == CHAT_BROWSER.as_bytes() =>
            {
                let pid = std::str::from_utf8(pid)
                    .ok()
                    .and_then(|p| p.parse::<i32>().ok());
                let start = std::str::from_utf8(start)
                    .ok()
                    .and_then(|p| p.parse::<u64>().ok());
                matches!((pid, start), (Some(p), Some(st)) if crate::registry::is_alive(p, st))
            }
            _ => false,
        })
    })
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
        Some(i) => rest.split_at(i),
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

/// Where the page's settings are kept: `~/.config/kern/browser-agent.json`.
fn settings_path() -> Option<std::path::PathBuf> {
    crate::kern_xdg_root("XDG_CONFIG_HOME", ".config").map(|d| d.join("browser-agent.json"))
}

fn env_value(k: &str) -> Option<String> {
    crate::global_env(k)
        .and_then(|s| s.into_string().ok())
        .filter(|s| !s.is_empty())
}

/// The model: the environment's, else the saved one, else a local server, else OpenAI or Claude
/// with a key in the environment. `None` when there is none.
pub fn find_model() -> Option<Model> {
    if let Some(base) = env_value("KERN_AGENT_URL") {
        let base = base.trim_end_matches('/').to_string();
        let key = env_value("KERN_AGENT_KEY");
        let api = if base.starts_with(ANTHROPIC_BASE) {
            Api::Anthropic
        } else {
            Api::Chat
        };
        let name = env_value("KERN_AGENT_MODEL").or_else(|| first_model(&base, key.as_deref()))?;
        let vision = env_vision().unwrap_or_else(|| sees_images(&name));
        return Some(Model {
            provider: "env".into(),
            api,
            base,
            name,
            key,
            vision,
        });
    }
    if let Some(m) = settings_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| Model::from_file_json(&t))
    {
        return Some(m);
    }
    if let Some(m) = local_models().into_iter().next() {
        return Some(m);
    }
    if let Some(k) = env_value("OPENAI_API_KEY") {
        return Some(Model {
            provider: "openai".into(),
            api: Api::Chat,
            base: "https://api.openai.com/v1".into(),
            name: env_value("KERN_AGENT_MODEL").unwrap_or_else(|| "gpt-4.1-mini".into()),
            key: Some(k),
            vision: true,
        });
    }
    env_value("ANTHROPIC_API_KEY").map(|k| Model {
        provider: "anthropic".into(),
        api: Api::Anthropic,
        base: ANTHROPIC_BASE.into(),
        name: env_value("KERN_AGENT_MODEL").unwrap_or_else(|| "claude-opus-5-5".into()),
        key: Some(k),
        vision: true,
    })
}

fn env_vision() -> Option<bool> {
    env_value("KERN_AGENT_VISION").map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// Every model the local servers list (Ollama, llama-server, LM Studio), first server first.
fn local_models() -> Vec<Model> {
    let mut out = Vec::new();
    for port in [11434u16, 8080, 1234] {
        let base = format!("http://127.0.0.1:{port}/v1");
        for name in list_models(&base, None) {
            let vision = env_vision().unwrap_or_else(|| sees_images(&name));
            out.push(Model {
                provider: "local".into(),
                api: Api::Chat,
                base: base.clone(),
                name,
                key: None,
                vision,
            });
        }
    }
    out
}

/// The models a plain-HTTP OpenAI-compatible server lists, asked within a second.
fn list_models(base: &str, key: Option<&str>) -> Vec<String> {
    let Some((host, port, path)) = split_http(base) else {
        return Vec::new();
    };
    let Ok((200, body)) = http_request(
        &host,
        port,
        "GET",
        &format!("{path}/models"),
        &auth_headers(key),
        None,
        Duration::from_secs(1),
    ) else {
        return Vec::new();
    };
    let Ok(v) = kern_common::json::parse(&body) else {
        return Vec::new();
    };
    v.get("data")
        .and_then(|d| d.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|m| m.get("id").and_then(|i| i.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn first_model(base: &str, key: Option<&str>) -> Option<String> {
    list_models(base, key).into_iter().next()
}

fn auth_headers(key: Option<&str>) -> Vec<String> {
    key.map(|k| vec![format!("Authorization: Bearer {k}")])
        .unwrap_or_default()
}

/// The headers a model's server needs, the key among them.
fn model_headers(m: &Model) -> Vec<String> {
    match m.api {
        Api::Chat => auth_headers(m.key.as_deref()),
        Api::Anthropic => {
            let mut h = vec![
                format!("anthropic-version: {ANTHROPIC_VERSION}"),
                format!("anthropic-beta: {ANTHROPIC_BETA}"),
            ];
            if let Some(k) = &m.key {
                h.push(format!("x-api-key: {k}"));
            }
            h
        }
    }
}

/// The model's answer to one request body (the page builds it in the model's own format).
fn relay(m: &Model, body: &str) -> Result<String, String> {
    let path = match m.api {
        Api::Chat => "/chat/completions",
        Api::Anthropic => "/messages",
    };
    let headers = model_headers(m);
    if let Some((host, port, base_path)) = split_http(&m.base) {
        let (status, text) = http_request(
            &host,
            port,
            "POST",
            &format!("{base_path}{path}"),
            &headers,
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
        return https_post(&format!("{}{path}", m.base), &headers, body);
    }
    Err(format!("{} is neither http:// nor https://", m.base))
}

/// Ask the model for one word, to tell the person their settings work.
fn test_model(m: &Model) -> Result<String, String> {
    let body = match m.api {
        Api::Chat => format!(
            "{{\"model\":{},\"messages\":[{{\"role\":\"user\",\"content\":\"Reply with the word OK.\"}}],\"max_tokens\":16}}",
            kern_common::json_str(&m.name)
        ),
        Api::Anthropic => format!(
            "{{\"model\":{},\"max_tokens\":1024,\"messages\":[{{\"role\":\"user\",\"content\":\"Reply with the word OK.\"}}]}}",
            kern_common::json_str(&m.name)
        ),
    };
    let answer = relay(m, &body)?;
    let v = kern_common::json::parse(&answer)
        .map_err(|_| format!("the answer was not JSON: {}", clip(&answer)))?;
    let said = match m.api {
        Api::Chat => v
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|c| c.first())
            .and_then(|c| c.get("message"))
            .and_then(|c| c.get("content"))
            .and_then(|c| c.as_str())
            .map(str::to_string),
        Api::Anthropic => v.get("content").and_then(|c| c.as_array()).map(|blocks| {
            blocks
                .iter()
                .filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
                .filter_map(|b| b.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("")
        }),
    };
    match said {
        Some(s) if !s.trim().is_empty() => Ok(s.trim().chars().take(80).collect()),
        _ => Err(format!(
            "the model answered without text: {}",
            clip(&answer)
        )),
    }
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
    headers: &[String],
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
    for h in headers {
        req.push_str(h);
        req.push_str("\r\n");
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
    s.take((MAX_BODY * 2) as u64)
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

/// POST over HTTPS with curl. Every header goes through a file of mode 0600 (the key is among
/// them), never curl's argv; the body goes through its stdin.
fn https_post(url: &str, headers: &[String], body: &str) -> Result<String, String> {
    let path = std::env::temp_dir().join(format!(
        ".kern-agent-headers-{}-{}",
        std::process::id(),
        random_token().map_err(|e| e.to_string())?
    ));
    let mut text = String::from("Content-Type: application/json\n");
    for h in headers {
        text.push_str(h);
        text.push('\n');
    }
    write_private(&path, &text)?;
    let result = (|| {
        let mut child = Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--proto",
                "=https",
                "--max-time",
                "300",
                "--write-out",
                "\n%{http_code}",
                "--data-binary",
                "@-",
            ])
            .arg("-H")
            .arg(format!("@{}", path.display()))
            .arg(url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("curl: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(body.as_bytes())
                .map_err(|e| format!("curl: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            return Err(format!(
                "could not reach the model's server: {}",
                clip(String::from_utf8_lossy(&out.stderr).trim())
            ));
        }
        let (answer, code) = text.rsplit_once('\n').unwrap_or((text.as_str(), "0"));
        match code.trim() {
            "200" => Ok(answer.to_string()),
            c => Err(format!(
                "the model's server answered HTTP {c}: {}",
                clip(answer)
            )),
        }
    })();
    let _ = std::fs::remove_file(&path);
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

/// Save the settings, key included, as a file of mode 0600 (written beside, then renamed).
fn save_settings(m: &Model) -> Result<(), String> {
    let path = settings_path().ok_or("no home directory to keep the settings in")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension(format!(
        "json.{}",
        random_token().map_err(|e| e.to_string())?
    ));
    write_private(&tmp, &m.file_json())?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

/// The model the page's settings describe. A key left empty keeps the one already kept for the
/// same provider.
fn model_from_settings(body: &str, current: Option<&Model>) -> Result<Model, String> {
    let v = kern_common::json::parse(body).map_err(|_| "the settings were not JSON".to_string())?;
    let s = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
    };
    let provider = s("provider").ok_or("choose where the AI runs")?;
    let name = s("model").ok_or("choose a model")?;
    let kept = current
        .filter(|c| c.provider == provider)
        .and_then(|c| c.key.clone());
    let key = s("key").or(kept);
    let (api, base, vision) = match provider.as_str() {
        "local" => {
            let base = s("base").ok_or("choose a model on this computer")?;
            if !is_loopback_base(&base) {
                return Err("a model on this computer has an http://127.0.0.1 address".into());
            }
            (Api::Chat, base, sees_images(&name))
        }
        "anthropic" => (Api::Anthropic, ANTHROPIC_BASE.to_string(), true),
        "openai" => (Api::Chat, "https://api.openai.com/v1".to_string(), true),
        "google" => (
            Api::Chat,
            "https://generativelanguage.googleapis.com/v1beta/openai".to_string(),
            true,
        ),
        "openrouter" => (
            Api::Chat,
            "https://openrouter.ai/api/v1".to_string(),
            sees_images(&name),
        ),
        "custom" => {
            let base = s("base").ok_or("write the server's address")?;
            if !(base.starts_with("https://") || split_http(&base).is_some()) {
                return Err(
                    "the address starts with https:// (or http:// for one on your network)".into(),
                );
            }
            (
                Api::Chat,
                base.trim_end_matches('/').to_string(),
                sees_images(&name),
            )
        }
        _ => return Err(format!("unknown choice {provider:?}")),
    };
    if provider != "local" && provider != "custom" && key.is_none() {
        return Err("paste your API key".into());
    }
    let vision = v.get("vision").and_then(|x| x.as_bool()).unwrap_or(vision);
    Ok(Model {
        provider,
        api,
        base,
        name,
        key,
        vision,
    })
}

/// What the settings screen shows: the current model (no key) and the models on this computer.
fn settings_view(ctx: &Ctx) -> String {
    let local: Vec<String> = local_models()
        .iter()
        .map(|m| {
            format!(
                "{{\"base\":{},\"model\":{},\"label\":{},\"vision\":{}}}",
                kern_common::json_str(&m.base),
                kern_common::json_str(&m.name),
                kern_common::json_str(&m.label()),
                m.vision
            )
        })
        .collect();
    format!(
        "{{\"current\":{},\"local\":[{}]}}",
        ctx.model()
            .as_ref()
            .map_or_else(|| "null".to_string(), Model::view_json),
        local.join(",")
    )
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
    let mut chunk = [0u8; 8192];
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

fn error_json(e: &str) -> String {
    format!("{{\"error\":{}}}", kern_common::json_str(e))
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
    let json = "application/json";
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
                Some(body) => respond(&mut s, "200 OK", json, &body),
                None => respond(
                    &mut s,
                    "502 Bad Gateway",
                    json,
                    &error_json("the browser did not answer"),
                ),
            }
        }
        ("POST", "/api/chat") if header_ok => {
            let Some(model) = ctx.model() else {
                return respond(
                    &mut s,
                    "503 Service Unavailable",
                    json,
                    &error_json("no AI model is set; open the settings"),
                );
            };
            match relay(&model, &String::from_utf8_lossy(&req.body)) {
                Ok(answer) => respond(&mut s, "200 OK", json, &answer),
                Err(e) => respond(&mut s, "502 Bad Gateway", json, &error_json(&e)),
            }
        }
        // Bring a tab to the front, so the person sees the one the agent works in.
        ("POST", "/api/activate") if header_ok => {
            let id = String::from_utf8_lossy(&req.body).trim().to_string();
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return respond(&mut s, "400 Bad Request", json, &error_json("not a tab id"));
            }
            match crate::browsercli::http_get(ctx.cdp_port, &format!("/json/activate/{id}")) {
                Some(_) => respond(&mut s, "200 OK", json, "{\"ok\":true}"),
                None => respond(
                    &mut s,
                    "502 Bad Gateway",
                    json,
                    &error_json("the browser did not answer"),
                ),
            }
        }
        ("GET", "/api/settings") if header_ok => {
            respond(&mut s, "200 OK", json, &settings_view(ctx))
        }
        ("POST", "/api/settings" | "/api/test") if header_ok => {
            let current = ctx.model();
            let model =
                match model_from_settings(&String::from_utf8_lossy(&req.body), current.as_ref()) {
                    Ok(m) => m,
                    Err(e) => return respond(&mut s, "400 Bad Request", json, &error_json(&e)),
                };
            if route == "/api/test" {
                return match test_model(&model) {
                    Ok(said) => respond(
                        &mut s,
                        "200 OK",
                        json,
                        &format!("{{\"ok\":true,\"said\":{}}}", kern_common::json_str(&said)),
                    ),
                    Err(e) => respond(&mut s, "200 OK", json, &error_json(&e)),
                };
            }
            if let Err(e) = save_settings(&model) {
                return respond(&mut s, "500 Internal Server Error", json, &error_json(&e));
            }
            ctx.set_model(model);
            respond(&mut s, "200 OK", json, &settings_view(ctx))
        }
        (_, r) if r.starts_with("/api/") => respond(
            &mut s,
            "403 Forbidden",
            json,
            &error_json("missing or wrong key"),
        ),
        _ => respond(&mut s, "404 Not Found", "text/plain", "not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(name: &str) -> Model {
        Model {
            provider: "local".into(),
            api: Api::Chat,
            base: "http://127.0.0.1:8080/v1".into(),
            name: name.into(),
            key: None,
            vision: false,
        }
    }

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
    fn the_page_never_gets_the_key_and_the_file_keeps_it() {
        let mut m = local("/models/x.gguf");
        m.provider = "anthropic".into();
        m.api = Api::Anthropic;
        m.base = ANTHROPIC_BASE.into();
        m.name = "claude-opus-5-5".into();
        m.key = Some("sk-secret".into());
        let view = m.view_json();
        assert!(!view.contains("sk-secret"), "{view}");
        assert!(view.contains("\"hasKey\":true"));
        let back = Model::from_file_json(&m.file_json()).expect("reads back");
        assert_eq!(back, m);
    }

    #[test]
    fn vision_models_are_told_by_their_names() {
        for yes in [
            "/m/Qwen2.5-VL-7B-Instruct-Q4_K_M.gguf",
            "qwen2.5vl:7b",
            "llava:13b",
            "gpt-4.1-mini",
            "gemma3:12b",
            "claude-opus-5-5",
        ] {
            assert!(sees_images(yes), "{yes}");
        }
        for no in [
            "/m/Qwen2.5-7B-Instruct-Q4_K_M.gguf",
            "qwen2.5:7b",
            "llama3.2",
            "qwen2.5-coder:7b",
            "/models/devel/x.gguf",
        ] {
            assert!(!sees_images(no), "{no}");
        }
    }

    #[test]
    fn a_model_is_labelled_by_its_file_name_and_place() {
        assert_eq!(
            local("/home/u/models/Qwen2.5-7B-Instruct-Q4_K_M.gguf").label(),
            "Qwen2.5-7B-Instruct-Q4_K_M, on this computer"
        );
        let mut m = local("gpt-4.1-mini");
        m.base = "https://api.openai.com/v1".into();
        assert_eq!(m.label(), "gpt-4.1-mini, online");
    }

    #[test]
    fn settings_need_a_key_online_and_keep_the_kept_one() {
        let claude = r#"{"provider":"anthropic","model":"claude-opus-5-5"}"#;
        assert!(
            model_from_settings(claude, None).is_err(),
            "no key, no model"
        );
        let with = r#"{"provider":"anthropic","model":"claude-opus-5-5","key":"sk-1"}"#;
        let m = model_from_settings(with, None).expect("with a key");
        assert_eq!(m.api, Api::Anthropic);
        assert!(m.vision);
        let again = model_from_settings(claude, Some(&m)).expect("the kept key");
        assert_eq!(again.key.as_deref(), Some("sk-1"));
        let other = r#"{"provider":"openai","model":"gpt-4.1-mini"}"#;
        assert!(
            model_from_settings(other, Some(&m)).is_err(),
            "a key is kept for its own provider only"
        );
        let far = r#"{"provider":"local","model":"x","base":"http://192.168.1.9:8080/v1"}"#;
        assert!(
            model_from_settings(far, None).is_err(),
            "local means this computer"
        );
        let near = r#"{"provider":"local","model":"x","base":"http://127.0.0.1:8080/v1"}"#;
        assert!(model_from_settings(near, None).is_ok());
    }

    #[test]
    fn anthropic_headers_carry_the_version_and_the_key() {
        let mut m = local("claude-opus-5-5");
        m.api = Api::Anthropic;
        m.key = Some("k".into());
        let h = model_headers(&m);
        assert!(h.contains(&format!("anthropic-version: {ANTHROPIC_VERSION}")));
        assert!(h.contains(&"x-api-key: k".to_string()));
        assert!(!h.iter().any(|x| x.starts_with("Authorization")));
    }
}
