//! A model on this computer, set up step by step for Kern Browser's guide (its owner, 18/12: "a
//! guide for someone who does not know what to do"): whether Ollama is installed, whether it runs,
//! which models it has; starting it; downloading a model with its progress.
//!
//! Ollama is the person's own program, run as them; kern only starts it and asks it, on this
//! host's loopback (11434), to download a model by name.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

const PORT: u16 = 11434;

/// A download under way or just ended: the model, bytes done and in all, Ollama's words, an error.
#[derive(Default, Clone)]
struct Pull {
    model: String,
    done: u64,
    total: u64,
    status: String,
    error: String,
    finished: bool,
}

static PULL: Mutex<Option<Pull>> = Mutex::new(None);

fn pull_state() -> Option<Pull> {
    match PULL.lock() {
        Ok(g) => g.clone(),
        Err(p) => p.into_inner().clone(),
    }
}

fn set_pull(p: Option<Pull>) {
    match PULL.lock() {
        Ok(mut g) => *g = p,
        Err(e) => *e.into_inner() = p,
    }
}

/// Where the `ollama` program is, on the PATH or where its installers put it.
fn ollama_bin() -> Option<std::path::PathBuf> {
    let on_path = crate::global_env("PATH")
        .and_then(|p| p.into_string().ok())
        .and_then(|p| {
            p.split(':')
                .map(|d| std::path::Path::new(d).join("ollama"))
                .find(|f| f.is_file())
        });
    on_path.or_else(|| {
        [
            "/usr/local/bin/ollama",
            "/usr/bin/ollama",
            "/opt/homebrew/bin/ollama",
            "/Applications/Ollama.app/Contents/Resources/ollama",
        ]
        .iter()
        .map(std::path::PathBuf::from)
        .find(|f| f.is_file())
    })
}

pub fn installed() -> bool {
    ollama_bin().is_some()
}

/// One plain-HTTP request to Ollama on the loopback: `(status, body)`, the body read to its end.
fn ask(method: &str, path: &str, body: Option<&str>, within: Duration) -> Option<(u16, String)> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], PORT));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(400)).ok()?;
    s.set_read_timeout(Some(within)).ok()?;
    let b = body.unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
        b.len()
    );
    s.write_all(req.as_bytes()).ok()?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut s, &mut text).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, body.to_string()))
}

pub fn running() -> bool {
    ask("GET", "/api/version", None, Duration::from_secs(1)).is_some_and(|(st, _)| st == 200)
}

/// The models Ollama has, by name.
pub fn models() -> Vec<String> {
    let Some((200, body)) = ask("GET", "/api/tags", None, Duration::from_secs(2)) else {
        return Vec::new();
    };
    // A chunked body is read as text: the JSON object is found in it.
    let json = body
        .find('{')
        .and_then(|a| body.rfind('}').map(|b| (a, b)))
        .and_then(|(a, b)| body.get(a..=b))
        .unwrap_or_default();
    kern_common::json::parse(json)
        .ok()
        .and_then(|v| {
            v.get("models").and_then(|m| m.as_array()).map(|a| {
                a.iter()
                    .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(str::to_string))
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// The guide's view: `{"installed","running","models":[..],"pull":{..}|null}`.
pub fn status_json() -> String {
    let inst = installed();
    let run = running();
    let models: Vec<String> = if run {
        models().iter().map(|m| kern_common::json_str(m)).collect()
    } else {
        Vec::new()
    };
    let pull = pull_state().map_or_else(
        || "null".to_string(),
        |p| {
            format!(
                "{{\"model\":{},\"done\":{},\"total\":{},\"status\":{},\"error\":{},\"finished\":{}}}",
                kern_common::json_str(&p.model),
                p.done,
                p.total,
                kern_common::json_str(&p.status),
                kern_common::json_str(&p.error),
                p.finished
            )
        },
    );
    let (mem, kind) = graphics_memory();
    format!(
        "{{\"installed\":{inst},\"running\":{run},\"models\":[{}],\"pull\":{pull},\"gpu_mb\":{mem},\"gpu_kind\":{}}}",
        models.join(","),
        kern_common::json_str(kind)
    )
}

/// Memory a model can sit in, in MiB, and where it is: the largest NVIDIA card ("nvidia"), the
/// shared memory of a Mac ("unified"), or none (0, ""). Asked once: it does not change while
/// Kern Browser runs, and `nvidia-smi` costs tens of milliseconds.
fn graphics_memory() -> (u64, &'static str) {
    static MEM: std::sync::OnceLock<(u64, &'static str)> = std::sync::OnceLock::new();
    *MEM.get_or_init(|| {
        if cfg!(target_os = "macos") {
            let out = std::process::Command::new("sysctl")
                .args(["-n", "hw.memsize"])
                .output();
            let bytes = out
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|t| t.trim().parse::<u64>().ok())
                .unwrap_or(0);
            return (bytes / (1 << 20), if bytes > 0 { "unified" } else { "" });
        }
        let out = std::process::Command::new("nvidia-smi")
            .args(["--query-gpu=memory.total", "--format=csv,noheader,nounits"])
            .stderr(std::process::Stdio::null())
            .output();
        let mb = out
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map_or(0, |t| largest_mib(&t));
        (mb, if mb > 0 { "nvidia" } else { "" })
    })
}

/// The largest of the per-card numbers `nvidia-smi` prints, one per line.
fn largest_mib(text: &str) -> u64 {
    text.lines()
        .filter_map(|l| l.trim().parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}

/// Start Ollama (`ollama serve`) as the person, on its own: it outlives Kern Browser, as when the
/// person starts it. Returns once it answers, or after 15 s.
pub fn start() -> Result<(), String> {
    if running() {
        return Ok(());
    }
    let bin = ollama_bin().ok_or("Ollama is not installed")?;
    let mut cmd = Command::new(bin);
    cmd.arg("serve")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` is async-signal-safe and touches no memory of this process; it only puts
        // the child in a session of its own, so the chat's end or its terminal does not end it.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    cmd.spawn().map_err(|e| format!("could not start Ollama: {e}"))?;
    let t0 = std::time::Instant::now();
    while t0.elapsed() < Duration::from_secs(15) {
        if running() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err("Ollama was started but does not answer yet".into())
}

/// A model name Ollama takes ("qwen2.5vl:7b", "library/gemma3:4b"): letters, digits, . _ - : /.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_:/".contains(&b))
}

/// Download `model` through Ollama, in the background; its progress is in [`status_json`].
pub fn pull(model: &str) -> Result<(), String> {
    if !name_ok(model) {
        return Err("not a model name".into());
    }
    if !running() {
        return Err("Ollama is not running".into());
    }
    if pull_state().is_some_and(|p| !p.finished) {
        return Err("a download is already under way".into());
    }
    set_pull(Some(Pull {
        model: model.to_string(),
        status: "starting".into(),
        ..Pull::default()
    }));
    let model = model.to_string();
    std::thread::spawn(move || {
        let result = pull_stream(&model);
        let mut p = pull_state().unwrap_or_default();
        p.finished = true;
        if let Err(e) = result {
            p.error = e;
        } else if p.status.is_empty() {
            p.status = "success".into();
        }
        set_pull(Some(p));
    });
    Ok(())
}

/// Ollama's `/api/pull`, read line by line as it streams (JSON lines; the chunk sizes between them
/// are skipped).
fn pull_stream(model: &str) -> Result<(), String> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], PORT));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(300))).map_err(|e| e.to_string())?;
    let body = format!("{{\"model\":{},\"stream\":true}}", kern_common::json_str(model));
    let req = format!(
        "POST /api/pull HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    for line in BufReader::new(s).lines() {
        let line = line.map_err(|e| e.to_string())?;
        let Some(json) = line.trim().strip_prefix('{').map(|_| line.trim()) else {
            continue;
        };
        let Ok(v) = kern_common::json::parse(json) else {
            continue;
        };
        let mut p = pull_state().unwrap_or_default();
        if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
            return Err(e.to_string());
        }
        if let Some(st) = v.get("status").and_then(|x| x.as_str()) {
            p.status = st.to_string();
        }
        if let Some(t) = v.get("total").and_then(|x| x.as_f64()) {
            p.total = t as u64;
        }
        if let Some(c) = v.get("completed").and_then(|x| x.as_f64()) {
            p.done = c as u64;
        }
        set_pull(Some(p));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_card_is_the_one_counted() {
        assert_eq!(largest_mib("16311\n8188\n"), 16311);
        assert_eq!(largest_mib(""), 0);
        assert_eq!(largest_mib("[N/A]\n"), 0);
    }

    #[test]
    fn a_model_name_is_checked() {
        assert!(name_ok("qwen2.5vl:7b"));
        assert!(name_ok("library/gemma3:4b"));
        assert!(!name_ok("x; rm -rf /"));
        assert!(!name_ok(""));
        assert!(!name_ok("a b"));
    }
}
