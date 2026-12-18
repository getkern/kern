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
    /// Times the download was started again after the connection dropped.
    retries: u32,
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

/// The models Ollama has, newest download first: name, when it was downloaded (Ollama's
/// `modified_at`, RFC 3339) and its size in bytes.
pub fn models_detail() -> Vec<(String, String, u64)> {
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
                    .filter_map(|m| {
                        let name = m.get("name").and_then(|n| n.as_str())?.to_string();
                        let at = m.get("modified_at").and_then(|n| n.as_str()).unwrap_or("");
                        let size = m.get("size").and_then(|n| n.as_f64()).unwrap_or(0.0);
                        Some((name, at.to_string(), size as u64))
                    })
                    .collect::<Vec<_>>()
            })
        })
        .map(newest_first)
        .unwrap_or_default()
}

/// Sorted by download time, newest first. The times carry their own UTC offset (a model downloaded
/// in summer is +02:00, in winter +01:00), so they are compared as instants, not as text.
fn newest_first(mut list: Vec<(String, String, u64)>) -> Vec<(String, String, u64)> {
    list.sort_by_key(|m| std::cmp::Reverse(instant(&m.1)));
    list
}

/// Seconds since 1970 of an RFC 3339 time (`2026-12-18T17:05:31.77+01:00`); 0 when it is not one.
fn instant(t: &str) -> i64 {
    let num = |a: usize, b: usize| t.get(a..b).and_then(|x| x.parse::<i64>().ok());
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) = (
        num(0, 4),
        num(5, 7),
        num(8, 10),
        num(11, 13),
        num(14, 16),
        num(17, 19),
    ) else {
        return 0;
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y2, m2) = if mo <= 2 {
        (y - 1, mo + 9)
    } else {
        (y, mo - 3)
    };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    let tail = t.get(19..).unwrap_or("");
    let offset = tail
        .find(['+', '-'])
        .and_then(|i| {
            let sign = if tail[i..].starts_with('-') { -1 } else { 1 };
            let oh = tail.get(i + 1..i + 3)?.parse::<i64>().ok()?;
            let om = tail.get(i + 4..i + 6)?.parse::<i64>().ok()?;
            Some(sign * (oh * 3600 + om * 60))
        })
        .unwrap_or(0);
    days * 86_400 + h * 3600 + mi * 60 + se - offset
}

/// The guide's view: `{"installed","running","models":[..],"pull":{..}|null}`.
pub fn status_json() -> String {
    let inst = installed();
    let run = running();
    let detail = if run { models_detail() } else { Vec::new() };
    let models: Vec<String> = detail.iter().map(|m| kern_common::json_str(&m.0)).collect();
    let when: Vec<String> = detail
        .iter()
        .map(|m| {
            format!(
                "{{\"name\":{},\"at\":{},\"size\":{}}}",
                kern_common::json_str(&m.0),
                kern_common::json_str(&m.1),
                m.2
            )
        })
        .collect();
    let pull = pull_state().map_or_else(
        || "null".to_string(),
        |p| {
            format!(
                "{{\"model\":{},\"done\":{},\"total\":{},\"status\":{},\"error\":{},\"finished\":{},\"retries\":{}}}",
                kern_common::json_str(&p.model),
                p.done,
                p.total,
                kern_common::json_str(&p.status),
                kern_common::json_str(&p.error),
                p.finished,
                p.retries
            )
        },
    );
    let (mem, kind) = graphics_memory();
    format!(
        "{{\"installed\":{inst},\"running\":{run},\"models\":[{}],\"pull\":{pull},\"gpu_mb\":{mem},\"gpu_kind\":{},\"models_dir\":{},\"detail\":[{}]}}",
        models.join(","),
        kern_common::json_str(kind),
        kern_common::json_str(&models_dir()),
        when.join(",")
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
    cmd.spawn()
        .map_err(|e| format!("could not start Ollama: {e}"))?;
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
        let mut retries = 0u32;
        let result = loop {
            match pull_stream(&model) {
                Ok(()) if pull_state().is_some_and(|p| p.status == "success") => break Ok(()),
                // The stream ended without "success": the connection went, as with an error.
                Ok(()) => {}
                Err(e) if !worth_retrying(&e) => break Err(e),
                Err(_) => {}
            }
            // A dropped connection (Wi-Fi changed, the line went for a moment): ask again, and
            // Ollama goes on from the parts it already finished, for up to an hour.
            retries += 1;
            if retries > RETRIES || !running() {
                break Err("the connection dropped and did not come back".into());
            }
            let mut p = pull_state().unwrap_or_default();
            p.status = "retry".into();
            p.retries = retries;
            set_pull(Some(p));
            std::thread::sleep(Duration::from_secs(u64::from(retries.min(6)) * 5));
        };
        let mut p = pull_state().unwrap_or_default();
        p.finished = true;
        if let Err(e) = result {
            p.error = e;
        }
        set_pull(Some(p));
    });
    Ok(())
}

/// How many times a dropped download is asked for again: about an hour at 30 s apart.
const RETRIES: u32 = 120;

/// A download error worth asking again for: anything but a name Ollama does not have.
fn worth_retrying(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    !(e.contains("not found") || e.contains("does not exist") || e.contains("invalid"))
}

/// Where Ollama keeps the models it downloads: `OLLAMA_MODELS`, or its folder in the home of the
/// person (or of the `ollama` service user, when it was installed as a Linux service).
fn models_dir() -> String {
    if let Some(d) = crate::global_env("OLLAMA_MODELS").filter(|d| !d.is_empty()) {
        return d.to_string_lossy().into_owned();
    }
    let home =
        crate::global_env(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default();
    let mine = std::path::Path::new(&home).join(".ollama").join("models");
    let service = std::path::Path::new("/usr/share/ollama/.ollama/models");
    if !mine.exists() && service.exists() {
        return service.to_string_lossy().into_owned();
    }
    mine.to_string_lossy().into_owned()
}

/// Ollama's `/api/pull`, read line by line as it streams (JSON lines; the chunk sizes between them
/// are skipped).
fn pull_stream(model: &str) -> Result<(), String> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], PORT));
    let mut s =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(300)))
        .map_err(|e| e.to_string())?;
    let body = format!(
        "{{\"model\":{},\"stream\":true}}",
        kern_common::json_str(model)
    );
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
    fn a_dropped_connection_is_retried_a_wrong_name_is_not() {
        assert!(worth_retrying(
            "max retries exceeded: read tcp: connection reset by peer"
        ));
        assert!(worth_retrying("unexpected EOF"));
        assert!(!worth_retrying("pull model manifest: file does not exist"));
        assert!(!worth_retrying("model \"x\" not found"));
    }

    #[test]
    fn the_newest_download_comes_first_across_utc_offsets() {
        let l = newest_first(vec![
            ("summer".into(), "2026-08-28T14:35:31.9+02:00".into(), 1),
            ("winter".into(), "2026-12-18T17:05:31.7+01:00".into(), 2),
            (
                "same-hour-later".into(),
                "2026-12-18T17:30:00+02:00".into(),
                3,
            ),
            ("bad".into(), String::new(), 4),
        ]);
        let names: Vec<&str> = l.iter().map(|m| m.0.as_str()).collect();
        assert_eq!(names, ["winter", "same-hour-later", "summer", "bad"]);
        assert_eq!(instant("1970-01-01T00:00:00Z"), 0);
        assert_eq!(instant("1970-01-02T01:00:00+01:00"), 86_400);
    }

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
