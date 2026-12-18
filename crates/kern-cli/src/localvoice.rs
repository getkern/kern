//! Speech to text on this computer, for Kern Browser: NVIDIA Parakeet TDT 0.6B v3 (int8, CPU),
//! in a kern box named `kern-voice`, answering OpenAI's `/v1/audio/transcriptions` on this host's
//! loopback.
//!
//! ONLY WHEN THE PERSON ASKS. Nothing is downloaded until Settings' "Download" is pressed: then the
//! box installs its packages and the model (about 810 MB, kept in the volume `kern-voice`). After
//! that it starts in about 2 s, with the chat, and ends with it.
//!
//! MEASURED on 18/12 (same 20 Italian sentences, clean and with noise, plus noise alone): 20 of 20
//! word for word, nothing on noise alone, 0.16 to 0.34 s a sentence in the box on this CPU. The
//! audio does not leave the computer.

use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

/// The box, and its volume (the packages and the model).
pub const NAME: &str = "kern-voice";
const VOLUME: &str = "kern-voice";
const IMAGE: &str = "python:3.12-slim";
/// The server the box runs (stdlib Python + onnx-asr), handed over in an environment variable.
const SERVER: &str = include_str!("voicebox.py");
/// This host's port for it, next to the chat's 47807; `KERN_VOICE_PORT` moves it.
const DEFAULT_PORT: u16 = 47808;

/// When it last wrote something down, in seconds since this process started (see [`touch`]).
static LAST_USE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// How long it stays up with nothing to write down: then it is stopped, and its memory (about
/// 1 GB) given back; the next microphone starts it again (about 2 s). 5 minutes;
/// `KERN_VOICE_IDLE` (seconds) changes it.
fn idle_stop() -> u64 {
    crate::global_env("KERN_VOICE_IDLE")
        .and_then(|v| v.to_str().and_then(|v| v.trim().parse::<u64>().ok()))
        .unwrap_or(300)
}

fn now_secs() -> u64 {
    EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

/// It was used (or is about to be): the idle stop counts from now.
pub fn touch() {
    LAST_USE.store(now_secs(), std::sync::atomic::Ordering::Release);
}

/// Stop the box when it was not used for [`idle_stop`]; checked every 30 s, for the whole run.
pub fn stop_when_idle() {
    loop {
        let limit = idle_stop();
        std::thread::sleep(Duration::from_secs(limit.clamp(1, 30)));
        let idle = now_secs().saturating_sub(LAST_USE.load(std::sync::atomic::Ordering::Acquire));
        if idle >= limit && running() && starting().is_empty() {
            stop();
        }
    }
}

/// The model the box runs: 0 Parakeet (the default), 1 Whisper (see `voicebox.py`'s SPECS).
static WANTED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Choose the model ("parakeet" or "whisper"; anything else is Parakeet). A box running another
/// one is started again with it at its next start.
pub fn set_model(name: &str) {
    WANTED.store(
        u8::from(name == "whisper"),
        std::sync::atomic::Ordering::Release,
    );
}

/// The chosen model's name, as the box knows it.
pub fn model() -> &'static str {
    if WANTED.load(std::sync::atomic::Ordering::Acquire) == 1 {
        "whisper"
    } else {
        "parakeet"
    }
}

/// What a start in progress is doing, or why the last one failed; empty when none.
static STARTING: Mutex<String> = Mutex::new(String::new());

fn set_starting(s: &str) {
    match STARTING.lock() {
        Ok(mut g) => *g = s.to_string(),
        Err(p) => *p.into_inner() = s.to_string(),
    }
}

fn starting() -> String {
    match STARTING.lock() {
        Ok(g) => g.clone(),
        Err(p) => p.into_inner().clone(),
    }
}

pub fn port() -> u16 {
    crate::global_env("KERN_VOICE_PORT")
        .and_then(|p| p.to_str().and_then(|p| p.trim().parse::<u16>().ok()))
        .filter(|p| *p > 0)
        .unwrap_or(DEFAULT_PORT)
}

/// The address the chat sends speech to.
pub fn base() -> String {
    format!("http://127.0.0.1:{}/v1", port())
}

/// Whether the person downloaded it (its volume is there).
pub fn installed() -> bool {
    crate::volume::entries_with(crate::volume::Sizes::Skip)
        .iter()
        .any(|e| e.raw == VOLUME)
}

/// Whether its box runs.
pub fn running() -> bool {
    crate::registry::find(NAME).is_some()
}

/// The box's own `/status` (`{"state":"installing"|"downloading"|"ready"|"error",...}`), when it answers.
fn box_status() -> Option<kern_common::json::Value> {
    crate::browsercli::http_get(port(), "/status").and_then(|b| kern_common::json::parse(&b).ok())
}

/// Whether it can hear now.
pub fn ready() -> bool {
    box_status()
        .and_then(|v| {
            v.get("state")
                .and_then(|s| s.as_str())
                .map(|s| s == "ready")
        })
        .unwrap_or(false)
}

/// For Settings: `{"installed":..,"running":..,"state":..,"detail":..,"bytes":..,"of":..}`.
pub fn status_json() -> String {
    let installed = installed();
    let running = running();
    let (state, detail, bytes, of) = match box_status().filter(|_| running) {
        Some(v) => {
            let s = |k: &str| {
                v.get(k)
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let n = |k: &str| v.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0) as u64;
            (s("state"), s("detail"), n("bytes"), n("of"))
        }
        None => {
            let st = starting();
            match st.split_once(':') {
                Some(("error", why)) => ("error".to_string(), why.trim().to_string(), 0, 0),
                _ if !st.is_empty() => (st, String::new(), 0, 0),
                _ if running => ("starting".to_string(), String::new(), 0, 0),
                _ => ("stopped".to_string(), String::new(), 0, 0),
            }
        }
    };
    format!(
        "{{\"installed\":{installed},\"running\":{running},\"model\":{},\"state\":{},\"detail\":{},\"bytes\":{bytes},\"of\":{of},\"base\":{}}}",
        kern_common::json_str(model()),
        kern_common::json_str(&state),
        kern_common::json_str(&detail),
        kern_common::json_str(&base())
    )
}

/// Run this binary with `argv`: `(exit code, stderr)`.
fn kern(argv: &[&str]) -> Result<(i32, String), String> {
    let exe = std::env::current_exe().map_err(|e| format!("locating this kern binary: {e}"))?;
    let out = Command::new(exe)
        .args(argv)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            format!(
                "running kern {}: {e}",
                argv.first().copied().unwrap_or_default()
            )
        })?;
    Ok((
        out.status.code().unwrap_or(1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// The `kern run` arguments of the box. Hardened as a browser box is: no capabilities, no new
/// privileges, a read-only root, its writes in the volume and a small /tmp; this host's loopback
/// only. The network is on: the first start downloads the packages and the model.
fn run_argv() -> Vec<String> {
    let server = kern_common::registry_auth::b64_encode(SERVER.as_bytes());
    [
        "run",
        "-d",
        "--name",
        NAME,
        "--security-opt",
        "no-new-privileges",
        "--cap-drop",
        "ALL",
        "--ro",
        "--tmpfs",
        "/tmp:256m",
        "--memory",
        // MEASURED 18/12: Parakeet about 1.0 GB in the box, Whisper turbo about 2.7 GB.
        if model() == "whisper" { "4g" } else { "3g" },
        "--label",
        "kern.voice=1",
        "-e",
        "HOME=/tmp",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .chain([
        "-p".to_string(),
        format!("127.0.0.1:{}:8000", port()),
        "-v".to_string(),
        format!("{VOLUME}:/data"),
        "-e".to_string(),
        format!("KERN_VOICE_MODEL={}", model()),
        "-e".to_string(),
        format!("KERN_VOICE_PY={server}"),
        IMAGE.to_string(),
        "python3".to_string(),
        "-c".to_string(),
        "import base64,os;exec(compile(base64.b64decode(os.environ['KERN_VOICE_PY']),'voicebox.py','exec'))"
            .to_string(),
    ])
    .collect()
}

/// Start the box (the first time: it downloads), and have it end with process `owner`. Returns once
/// the box runs; its `/status` says when it can hear. Waits on the image's download, if any.
pub fn start(owner: u32) -> Result<(), String> {
    touch();
    // Running the chosen model: nothing to do. Another one: started again with this one.
    let runs =
        box_status().and_then(|v| v.get("model").and_then(|m| m.as_str()).map(str::to_string));
    if running() && runs.as_deref() == Some(model()) {
        return Ok(());
    }
    set_starting("starting");
    // A box of that name that ended, or does not answer: removed, the volume kept.
    let _ = kern(&["rm", "-f", NAME]);
    let argv = run_argv();
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (code, err) = match kern(&refs) {
        Ok(r) => r,
        Err(e) => {
            set_starting(&format!("error: {e}"));
            return Err(e);
        }
    };
    if code != 0 {
        let why = err.lines().last().unwrap_or("kern run failed").to_string();
        set_starting(&format!("error: {why}"));
        return Err(why);
    }
    let pid = i32::try_from(owner).unwrap_or(0);
    let st = crate::registry::proc_starttime(pid);
    if pid > 0 && st != 0 {
        if let Err(e) = crate::browsercli::start_watch(NAME, (pid, st)) {
            let _ = kern(&["rm", "-f", NAME]);
            let why = e.to_string();
            set_starting(&format!("error: {why}"));
            return Err(why);
        }
    }
    set_starting("");
    Ok(())
}

/// Wait up to `within` for the box to hear; whether it does.
pub fn wait_ready(within: Duration) -> bool {
    let t0 = std::time::Instant::now();
    while t0.elapsed() < within {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Stop the box (the download is kept).
pub fn stop() {
    let _ = kern(&["rm", "-f", NAME]);
    set_starting("");
}

/// Stop the box and delete the download.
pub fn remove() -> Result<(), String> {
    stop();
    if !installed() {
        return Ok(());
    }
    let (code, err) = kern(&["volume", "rm", VOLUME])?;
    if code == 0 {
        Ok(())
    } else {
        Err(err
            .lines()
            .last()
            .unwrap_or("kern volume rm failed")
            .to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_box_is_hardened_on_the_loopback_with_its_volume() {
        let _g = crate::env_guard();
        let a = run_argv().join(" ");
        assert!(a.starts_with("run -d --name kern-voice "));
        for want in [
            "--cap-drop ALL",
            "--security-opt no-new-privileges",
            "--ro",
            "-v kern-voice:/data",
            "python:3.12-slim python3 -c",
        ] {
            assert!(a.contains(want), "{want} missing in {a}");
        }
        let published: Vec<&str> = a
            .split(" -p ")
            .skip(1)
            .map(|r| r.split(' ').next().unwrap_or(""))
            .collect();
        assert_eq!(published.len(), 1);
        assert!(published.iter().all(|p| p.starts_with("127.0.0.1:")));
    }

    #[test]
    fn the_server_is_the_one_in_the_tree() {
        assert!(SERVER.contains("/v1/audio/transcriptions"));
        assert!(SERVER.contains("nemo-parakeet-tdt-0.6b-v3"));
    }
}
