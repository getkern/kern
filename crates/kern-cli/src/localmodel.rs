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

/// Where kern itself runs, for the guide's words: "windows" (in WSL: Ollama for Windows is on the
/// Windows side), "mac" (in the Mac's Lima VM: Ollama is on the Mac), else "linux".
pub fn host_os() -> &'static str {
    static OS: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    OS.get_or_init(|| {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        if release.to_ascii_lowercase().contains("microsoft") {
            "windows"
        } else if std::fs::read_to_string("/etc/hosts")
            .unwrap_or_default()
            .contains("host.lima.internal")
        {
            "mac"
        } else {
            "linux"
        }
    })
}

/// The addresses Ollama may answer on: this host's loopback, and the computer around kern when kern
/// runs in a VM (MEASURED 18/12 on Windows 11: Ollama for Windows was never found from WSL, which
/// looked only at its own loopback). In WSL that is the default gateway (Windows), in Lima the Mac
/// (`host.lima.internal`, 192.168.5.2, which reaches the Mac's own loopback).
fn candidates() -> Vec<std::net::SocketAddr> {
    let mut out = vec![std::net::SocketAddr::from(([127, 0, 0, 1], PORT))];
    match host_os() {
        "windows" => {
            if let Some(gw) = default_gateway() {
                out.push(std::net::SocketAddr::from((gw, PORT)));
            }
        }
        "mac" => out.push(std::net::SocketAddr::from(([192, 168, 5, 2], PORT))),
        _ => {}
    }
    out
}

/// The computer around kern, as kern reaches it, when kern runs in a VM: the Mac from its Lima VM
/// (192.168.5.2), Windows from WSL (the default gateway); `None` on Linux, where kern runs on the
/// computer itself. Nothing is asked over the network.
pub fn host_address() -> Option<String> {
    match host_os() {
        "mac" => Some("192.168.5.2".to_string()),
        "windows" => default_gateway().map(|g| std::net::Ipv4Addr::from(g).to_string()),
        _ => None,
    }
}

/// The IPv4 default gateway, from `/proc/net/route` (little-endian hex).
fn default_gateway() -> Option<[u8; 4]> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    gateway_in(&text)
}

fn gateway_in(text: &str) -> Option<[u8; 4]> {
    text.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() > 2 && f[1] == "00000000" {
            let g = u32::from_str_radix(f[2], 16).ok()?;
            (g != 0).then(|| g.to_le_bytes())
        } else {
            None
        }
    })
}

/// The address that answered last (0: none yet), so the usual case costs one connect.
static FOUND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A connection to Ollama, wherever it answers; the address is remembered.
fn connect(within: Duration) -> Option<(TcpStream, std::net::SocketAddr)> {
    use std::sync::atomic::Ordering;
    let all = candidates();
    let last = FOUND.load(Ordering::Relaxed);
    let mut order: Vec<std::net::SocketAddr> = all
        .iter()
        .copied()
        .filter(|a| addr_key(a) == last)
        .collect();
    order.extend(all.iter().copied().filter(|a| addr_key(a) != last));
    for a in order {
        if let Ok(s) = TcpStream::connect_timeout(&a, within) {
            FOUND.store(addr_key(&a), Ordering::Relaxed);
            return Some((s, a));
        }
    }
    None
}

fn addr_key(a: &std::net::SocketAddr) -> u64 {
    match a.ip() {
        std::net::IpAddr::V4(v) => u64::from(u32::from(v)) + 1,
        std::net::IpAddr::V6(_) => 0,
    }
}

/// The OpenAI-compatible address of the Ollama that answers (for the model chosen in the guide).
pub fn base() -> String {
    let ip = connect(Duration::from_millis(400))
        .map_or_else(|| "127.0.0.1".to_string(), |(_, a)| a.ip().to_string());
    format!("http://{ip}:{PORT}/v1")
}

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
    ollama_bin().is_some() || (host_os() == "windows" && windows_ollama())
}

/// Ollama for Windows, seen from WSL: its installer puts it in each person's `AppData`.
fn windows_ollama() -> bool {
    std::fs::read_dir("/mnt/c/Users").is_ok_and(|users| {
        users.flatten().any(|u| {
            u.path()
                .join("AppData/Local/Programs/Ollama/ollama.exe")
                .is_file()
        })
    })
}

/// One plain-HTTP request to Ollama on the loopback: `(status, body)`, the body read to its end.
fn ask(method: &str, path: &str, body: Option<&str>, within: Duration) -> Option<(u16, String)> {
    let (mut s, addr) = connect(Duration::from_millis(400))?;
    s.set_read_timeout(Some(within)).ok()?;
    let b = body.unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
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
    let run = running();
    // Answering is installed, wherever it is (the Mac's Ollama is not seen from its VM).
    let inst = run || installed();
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
        "{{\"installed\":{inst},\"running\":{run},\"models\":[{}],\"pull\":{pull},\"gpu_mb\":{mem},\"gpu_kind\":{},\"models_dir\":{},\"detail\":[{}],\"os\":{},\"base\":{}}}",
        models.join(","),
        kern_common::json_str(kind),
        kern_common::json_str(&models_dir()),
        when.join(","),
        kern_common::json_str(host_os()),
        kern_common::json_str(&if run { base() } else { String::new() })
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
        // OLLAMA RUNS ON THE HOST of kern's WSL distro or Mac VM, whose card the guest cannot see
        // (MEASURED 19/12: Windows 11 with an RTX 3060 was told "no graphics card found": no
        // nvidia-smi in the distro, Windows' programs not started from it; in the Mac's VM the
        // Mac's branch above is not built). The host says it: kern.exe in KERN_HOST_GPU, the
        // Mac's app in a file of the Mac's home.
        let told = match host_os() {
            "windows" => crate::global_env("KERN_HOST_GPU").and_then(|v| v.into_string().ok()),
            "mac" => crate::browserchat::mac_home()
                .and_then(|h| std::fs::read_to_string(h.join(HOST_GPU_FILE)).ok()),
            _ => None,
        };
        if let Some(said) = told.as_deref().and_then(host_gpu) {
            return said;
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

/// Where the Mac's app writes the Mac's memory, in its home (see `MAC_APP_SCRIPT`).
pub(crate) const HOST_GPU_FILE: &str = "Library/Logs/kern-host-gpu.txt";

/// `nvidia:MIB` or `unified:MIB`, as the host says it, read as [`graphics_memory`] gives it.
fn host_gpu(said: &str) -> Option<(u64, &'static str)> {
    let (kind, mib) = said.trim().split_once(':')?;
    let mib = mib.trim().parse::<u64>().ok().filter(|m| *m > 0)?;
    match kind {
        "nvidia" => Some((mib, "nvidia")),
        "unified" => Some((mib, "unified")),
        _ => None,
    }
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
    // OLLAMA OF WINDOWS OR THE MAC (kern in WSL or the Mac's VM): its folder is in that computer's
    // home (MEASURED 18/12 on Windows 11: the guide named /home/kern/.ollama/models, inside WSL).
    match host_os() {
        "windows" => {
            // kern.exe hands over Windows' Downloads folder: the profile is two levels up.
            if let Some(profile) = crate::global_env("KERN_BROWSER_WIN_DOWNLOADS")
                .map(std::path::PathBuf::from)
                .and_then(|d| {
                    d.parent()
                        .and_then(|p| p.parent())
                        .map(std::path::Path::to_path_buf)
                })
                .and_then(|p| {
                    p.strip_prefix("/mnt/c")
                        .ok()
                        .map(std::path::Path::to_path_buf)
                })
            {
                return format!(
                    "C:\\{}\\.ollama\\models",
                    profile
                        .display()
                        .to_string()
                        .trim_start_matches('/')
                        .replace('/', "\\")
                );
            }
            return "%USERPROFILE%\\.ollama\\models".into();
        }
        "mac" => {
            if let Ok(m) = std::fs::read_to_string("/proc/mounts") {
                if let Some(home) = m.lines().find_map(|l| {
                    let at = l.split_whitespace().nth(1)?;
                    let name = at.strip_prefix("/Users/")?;
                    (!name.is_empty() && !name.contains('/')).then(|| at.to_string())
                }) {
                    return format!("{home}/.ollama/models");
                }
            }
            return "~/.ollama/models".into();
        }
        _ => {}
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
    let (mut s, addr) = connect(Duration::from_secs(2)).ok_or("Ollama does not answer")?;
    s.set_read_timeout(Some(Duration::from_secs(300)))
        .map_err(|e| e.to_string())?;
    let body = format!(
        "{{\"model\":{},\"stream\":true}}",
        kern_common::json_str(model)
    );
    let req = format!(
        "POST /api/pull HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

    #[test]
    fn the_hosts_card_is_read_as_it_says_it() {
        assert_eq!(host_gpu("nvidia:6144\n"), Some((6144, "nvidia")));
        assert_eq!(host_gpu("unified:16384"), Some((16384, "unified")));
        assert_eq!(host_gpu("nvidia:0"), None);
        assert_eq!(host_gpu("amd:8192"), None);
        assert_eq!(host_gpu("6144"), None);
        assert_eq!(host_gpu(""), None);
    }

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
    fn the_default_gateway_is_read_from_the_route_table() {
        let t = "Iface\tDestination\tGateway \tFlags\n\
                 eth0\t00000000\t0170A8C0\t0003\n\
                 eth0\t0070A8C0\t00000000\t0001\n";
        assert_eq!(gateway_in(t), Some([192, 168, 112, 1]));
        assert_eq!(gateway_in("Iface\tDestination\tGateway\n"), None);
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
