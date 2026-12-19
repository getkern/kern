//! Kern Browser as a service: `kern browser` makes sure it runs, opens its page, and returns.
//!
//! WHY. Kern Browser used to live as long as the `kern browser` that started it: a terminal kept
//! open, or on a Mac an app with two launchd jobs of its own, because macOS ends what an app started
//! when the app ends (MEASURED 18/12). Now the first `kern browser` starts it DETACHED (its own
//! session, its output in [`log_path`]) under a small supervisor that starts it again if it ends by
//! itself, and every `kern browser` after that only opens the page of the one already running.
//! ⏻ in its panel or `kern browser stop` ends it, its isolated browser with it.
//!
//! HOW, in three processes:
//! - the `kern browser` a person runs (an icon, a terminal): takes [`lock_path`] (two clicks at once
//!   start one service), finds a running one by its page answering, or starts the supervisor, shows
//!   the service's first lines as they come, opens the page, and ends;
//! - the supervisor (`KERN_BROWSER_SERVE=supervisor`, same arguments): starts the service, and
//!   again when it ends by itself (a crash, a kill), at most [`QUICK_ENDS`] times in a row when each
//!   ran less than [`QUICK`]; it ends when the service ends asked to (exit 0: ⏻, `kern browser stop`);
//! - the service (`KERN_BROWSER_SERVE=child`): `kern browser --foreground` as before, minus the
//!   window, which the first process opens.
//!
//! WHERE IT LIVES: on Linux on the desktop's host; on a Mac in kern's VM (MEASURED 19/12: a process
//! detached there outlives the `limactl shell` that started it); on Windows in kern's WSL distro,
//! which WSL shuts down about 15 s after its last `wsl.exe` ends, everything in it with it
//! (MEASURED 19/12 on Windows 11). So kern.exe keeps one `kern browser __follow` running while Kern
//! Browser does: it holds the distro up and passes on the folders to open in Explorer ([`follow`]).

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use crate::browserchat;
use crate::error::Error;

/// The environment word that tells the supervisor and the service from a person's `kern browser`.
pub(crate) const SERVE_ENV: &str = "KERN_BROWSER_SERVE";

/// The page's key, made once by the supervisor and handed to every start of the service, so a page
/// open across a start again works on with a reload. In the environment only this user can read.
pub(crate) const TOKEN_ENV: &str = "KERN_BROWSER_SERVE_TOKEN";

/// Ends quicker than this count as "ended at once": a service that cannot start.
const QUICK: Duration = Duration::from_secs(30);

/// That many quick ends in a row and the supervisor gives up (the reason is in [`log_path`]).
const QUICK_ENDS: u32 = 3;

/// How long a first start may take before its page is up: the browser's image is pulled the first
/// time (minutes on a slow line).
const START_WAIT: Duration = Duration::from_secs(600);

/// The last line of the service's start: the first process stops showing lines there.
const LAST_START_LINE: &str = "closes it.";

/// How often a start looks at the service's log and page. MEASURED 19/12: at 100 ms the window
/// opened about 90 ms after the page was up; a look is a read of the log's new bytes and one
/// loopback connection.
const START_POLL: Duration = Duration::from_millis(10);

/// How often `kern browser stop` looks whether everything ended. MEASURED 19/12: at 200 ms it
/// returned at 602 ms for an end done at 482-495 ms.
const STOP_POLL: Duration = Duration::from_millis(20);

/// How often `kern browser __follow` looks for folders to open and for Kern Browser's end.
const FOLLOW_POLL: Duration = Duration::from_millis(200);

fn cache_file(name: &str) -> Option<std::path::PathBuf> {
    crate::kern_xdg_root("XDG_CACHE_HOME", ".cache").map(|d| d.join(name))
}

/// The service's output, and the supervisor's: `~/.cache/kern/browser-service.log`.
pub(crate) fn log_path() -> Option<std::path::PathBuf> {
    cache_file("browser-service.log")
}

/// Held while a `kern browser` finds or starts the service.
fn lock_path() -> Option<std::path::PathBuf> {
    cache_file("browser-service.lock")
}

/// The supervisor's pid, for `kern browser stop` to wait for it.
fn pid_path() -> Option<std::path::PathBuf> {
    cache_file("browser-service.pid")
}

/// Folders the page asked to open, one per line, for kern.exe's [`follow`] (Windows only).
pub(crate) fn open_requests_path() -> Option<std::path::PathBuf> {
    cache_file("browser-open.txt")
}

/// The running Kern Browser's page, `(link, port, token)`, when one answers.
fn running() -> Option<(String, u16, String)> {
    let url = std::fs::read_to_string(browserchat::chat_url_path()?).ok()?;
    let url = url.trim().to_string();
    let rest = url.strip_prefix("http://127.0.0.1:")?;
    let (port, query) = rest.split_once('/')?;
    let port = port.parse::<u16>().ok()?;
    let token = query.strip_prefix("?t=")?.to_string();
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (request(port, "GET", "/api/alive", &token) == Some(200)).then_some((url, port, token))
}

/// One request to the page's server with its key; the answer's status code.
fn request(port: u16, method: &str, path: &str, token: &str) -> Option<u16> {
    let mut s = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(1),
    )
    .ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kern-Token: {token}\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut head = [0u8; 64];
    let n = s.read(&mut head).ok()?;
    let line = std::str::from_utf8(head.get(..n)?).ok()?;
    line.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()
}

/// The lock file held for as long as the returned file lives.
fn lock() -> Option<std::fs::File> {
    use std::os::fd::AsRawFd;
    let path = lock_path()?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .ok()?;
    // SAFETY: flock(2) takes a descriptor and flags, no pointer: nothing is read or written in this
    // process's memory. The descriptor is `f`'s, open for this whole call and returned with it.
    let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
    (r == 0).then_some(f)
}

/// This kern's binary, to start the supervisor and the service with. Replaced meanwhile (an update
/// while Kern Browser runs), the running file is gone: the one on PATH then.
fn kern_binary() -> Result<std::path::PathBuf, Error> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::Sandbox(format!("locating this kern binary: {e}")))?;
    if exe.is_file() {
        return Ok(exe);
    }
    browserchat::which_kern().ok_or_else(|| {
        Error::Sandbox("browser: this kern binary is gone and none is on PATH".into())
    })
}

/// `kern browser` with no name: Kern Browser, as a service unless `--foreground` (or this is the
/// service itself, or its supervisor).
pub fn run(v: &crate::browsercli::Verb) -> Result<i32, Error> {
    match crate::global_env(SERVE_ENV)
        .and_then(|v| v.into_string().ok())
        .as_deref()
    {
        Some("supervisor") => return Ok(supervise()),
        Some("child") => return browserchat::run(v),
        _ => {}
    }
    if v.launcher || v.foreground {
        return browserchat::run(v);
    }
    let _held = lock();
    // THE MAC'S APP, BROUGHT UP TO THIS KERN on every `kern browser` its icon runs, not only when
    // Kern Browser starts (MEASURED 19/12: kern updated while Kern Browser ran left the app's old
    // window script in place). A comparison of files when nothing changed.
    if let Some(mac) = browserchat::mac_home() {
        browserchat::install_mac_app(&mac);
    }
    if let Some((url, port, _)) = running() {
        if v.downloads.is_some() || v.url.is_some() || !v.egress_allow.is_empty() {
            eprintln!(
                "kern: Kern Browser already runs; its settings apply at its next start \
                 (`kern browser stop`, then `kern browser` again)"
            );
        }
        show(&url, port, true);
        return Ok(0);
    }
    start()
}

/// The page of a running Kern Browser, shown as each system needs: on a Mac and on Windows a line
/// with its link (the Mac's app and kern.exe open it), on Linux its window.
fn show(url: &str, port: u16, already: bool) {
    match crate::localmodel::host_os() {
        // Just started, its own lines (shown above) said the link already.
        "mac" | "windows" if !already => {}
        "mac" => println!("Open Kern Browser on your Mac (Cmd+double-click): {url}"),
        "windows" => println!("Kern Browser opens in your browser: {url}"),
        // The window opened BY KERN BROWSER (its `/api/reopen`), not by this process: one opened
        // from a terminal is in the terminal's process group, and closing the terminal ended it
        // (MEASURED 19/12: the page's Chrome window gone with the terminal, Kern Browser alive).
        // Nothing opened (no desktop, over SSH): the link, to open where there is one. An answer
        // without `opened` is from an earlier kern, which opened as it could.
        _ => match crate::browsercli::http_get(port, "/api/reopen") {
            Some(body) if !body.contains("\"opened\":false") => {
                if already {
                    println!("Kern Browser is already running: its window is shown again.");
                }
            }
            Some(_) if already => println!("Kern Browser is already running: {url}"),
            Some(_) => eprintln!("kern: could not open a browser here; open the link above"),
            None => {
                if already {
                    println!("Kern Browser is already running: {url}");
                } else if !browserchat::open_chat_window(url)
                    && !crate::browsercli::open_in_browser(url)
                {
                    eprintln!("kern: could not open a browser here; open the link above");
                }
            }
        },
    }
    let _ = std::io::stdout().flush();
}

/// `systemd-run`, when this Linux has a systemd user session to put Kern Browser in a scope of its
/// own. Otherwise it stays in the cgroup of whatever started it (a terminal's, an editor's), and
/// systemd-oomd ends a whole cgroup under memory pressure: Kern Browser would end with the editor
/// (MEASURED 19/12: started from VS Code's terminal, it sat in `app-com.microsoft.VSCode-*.scope`;
/// this computer's OOM ended VS Code twice on 17/12). Not under WSL or in a VM with no user bus.
///
/// Only where the user's systemd outlives the session that starts it: a desktop session, or
/// lingering (kern's Mac VM has it, MEASURED 19/12). Over SSH with no lingering systemd ends the
/// user's scopes at logout, while a process merely detached lives on.
fn own_scope() -> Option<std::path::PathBuf> {
    let runtime = crate::global_env("XDG_RUNTIME_DIR")?;
    if !std::path::Path::new(&runtime).join("bus").exists() {
        return None;
    }
    let desktop =
        crate::global_env("DISPLAY").is_some() || crate::global_env("WAYLAND_DISPLAY").is_some();
    let lingers = user_name().is_some_and(|name| {
        std::path::Path::new("/var/lib/systemd/linger")
            .join(name)
            .exists()
    });
    if !desktop && !lingers {
        return None;
    }
    ["/usr/bin/systemd-run", "/bin/systemd-run"]
        .iter()
        .map(std::path::PathBuf::from)
        .find(|p| p.is_file())
}

/// This user's name, from /etc/passwd (systemd names its lingering users there by name).
fn user_name() -> Option<String> {
    // SAFETY: getuid(2) takes no argument, cannot fail and touches no memory of this process.
    let uid = unsafe { libc::getuid() }.to_string();
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        (f.nth(1)? == uid).then(|| name.to_string())
    })
}

/// No Kern Browser runs: start its supervisor, detached, show the service's start as it comes, and
/// open the page once it answers.
fn start() -> Result<i32, Error> {
    use std::os::unix::process::CommandExt;
    let log = log_path().ok_or_else(|| Error::Sandbox("browser: no home directory".into()))?;
    if let Some(dir) = log.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| Error::Sandbox(format!("{}: {e}", dir.display())))?;
    }
    // A link left by a Kern Browser that ended is not this one's.
    if let Some(p) = browserchat::chat_url_path() {
        let _ = std::fs::remove_file(p);
    }
    let out = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log)
        .map_err(|e| Error::Sandbox(format!("{}: {e}", log.display())))?;
    let err = out
        .try_clone()
        .map_err(|e| Error::Sandbox(format!("{}: {e}", log.display())))?;
    let mut cmd = match own_scope() {
        // `systemd-run --scope` makes the scope and becomes the supervisor (it execs it).
        Some(run) => {
            let mut c = std::process::Command::new(run);
            c.args(["--user", "--scope", "--quiet", "--collect"])
                .arg(format!("--unit=kern-browser-{}", std::process::id()))
                .arg("--description=Kern Browser")
                .arg(kern_binary()?);
            c
        }
        None => std::process::Command::new(kern_binary()?),
    };
    cmd.args(std::env::args_os().skip(1))
        .env(SERVE_ENV, "supervisor")
        .stdin(std::process::Stdio::null())
        .stdout(out)
        .stderr(err);
    // SAFETY: the closure runs in the child between fork and exec, where only async-signal-safe
    // calls are allowed: setsid(2) is one, takes no pointer and touches no memory; the error is
    // built from errno only. The supervisor leaves this terminal's session, so closing the terminal
    // (SIGHUP) or a Ctrl-C there does not reach it.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut sup = cmd
        .spawn()
        .map_err(|e| Error::Sandbox(format!("browser: starting Kern Browser: {e}")))?;
    let t0 = Instant::now();
    let mut lines = LogTail::new(&log);
    let mut url_at: Option<Instant> = None;
    let mut done = false;
    loop {
        // The service's lines as they come (its image pulled the first time, its link, where its
        // downloads go): what `kern browser` said before, said here too.
        for line in lines.complete_lines() {
            println!("{line}");
            done |= line.ends_with(LAST_START_LINE);
        }
        let _ = std::io::stdout().flush();
        if url_at.is_none() && running().is_some() {
            url_at = Some(Instant::now());
        }
        if url_at.is_some_and(|t| done || t.elapsed() > Duration::from_secs(3)) {
            break;
        }
        if let Ok(Some(status)) = sup.try_wait() {
            eprintln!(
                "kern: Kern Browser ended while starting ({status}); its log: {}",
                shown_log()
            );
            return Ok(1);
        }
        if t0.elapsed() > START_WAIT {
            eprintln!(
                "kern: Kern Browser did not answer in {} s; its log: {}",
                START_WAIT.as_secs(),
                shown_log()
            );
            return Ok(1);
        }
        std::thread::sleep(START_POLL);
    }
    let Some((url, port, _)) = running() else {
        eprintln!(
            "kern: Kern Browser stopped answering; its log: {}",
            shown_log()
        );
        return Ok(1);
    };
    show(&url, port, false);
    Ok(0)
}

/// The lines a file gains, read from where the last look ended: a start shows the service's log
/// as it grows, and kern.exe's `__follow` reads the folders asked for.
struct LogTail {
    path: std::path::PathBuf,
    at: u64,
    partial: String,
}

impl LogTail {
    fn new(path: &std::path::Path) -> Self {
        LogTail {
            path: path.to_path_buf(),
            at: 0,
            partial: String::new(),
        }
    }

    /// The lines completed since the last look; a file cut shorter is read again from its start.
    fn complete_lines(&mut self) -> Vec<String> {
        use std::io::Seek;
        let Ok(mut f) = std::fs::File::open(&self.path) else {
            return Vec::new();
        };
        if f.metadata().is_ok_and(|m| m.len() < self.at) {
            self.at = 0;
            self.partial.clear();
        }
        let mut new = Vec::new();
        if f.seek(std::io::SeekFrom::Start(self.at)).is_err() || f.read_to_end(&mut new).is_err() {
            return Vec::new();
        }
        self.at = self.at.saturating_add(new.len() as u64);
        self.partial.push_str(&String::from_utf8_lossy(&new));
        let Some(end) = self.partial.rfind('\n') else {
            return Vec::new();
        };
        let rest = self.partial.split_off(end + 1);
        let done = std::mem::replace(&mut self.partial, rest);
        done.lines().map(str::to_string).collect()
    }
}

/// The supervisor: the service started, and again when it ends by itself. Its exit code: 0 when
/// the service ended asked to, 1 when it gave up.
fn supervise() -> i32 {
    if let Some(p) = pid_path() {
        let _ = std::fs::write(&p, format!("{}\n", std::process::id()));
    }
    let code = supervise_loop();
    if let Some(p) = pid_path() {
        if std::fs::read_to_string(&p).is_ok_and(|t| t.trim() == std::process::id().to_string()) {
            let _ = std::fs::remove_file(p);
        }
    }
    code
}

fn supervise_loop() -> i32 {
    let token = match browserchat::random_token() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("kern: Kern Browser's supervisor: {e}");
            return 1;
        }
    };
    let mut quick = 0u32;
    loop {
        let Ok(mut cmd) = crate::browsercli::kern_command() else {
            eprintln!("kern: Kern Browser's supervisor: no kern binary to start it with");
            return 1;
        };
        let started = Instant::now();
        // stdout and stderr: this supervisor's, the log. This supervisor's own image, also after
        // an update replaced the file (see `kern_command`); the new version runs from the next start.
        let status = cmd
            .args(std::env::args_os().skip(1))
            .env(SERVE_ENV, "child")
            .env(TOKEN_ENV, &token)
            .stdin(std::process::Stdio::null())
            .status();
        let status = match status {
            Ok(s) => s,
            Err(e) => {
                eprintln!("kern: Kern Browser's supervisor: starting it: {e}");
                return 1;
            }
        };
        if status.success() {
            return 0;
        }
        quick = if started.elapsed() < QUICK {
            quick + 1
        } else {
            0
        };
        if quick >= QUICK_ENDS {
            eprintln!(
                "kern: Kern Browser ended {QUICK_ENDS} times in a row within {} s of starting ({status}); \
                 not started again",
                QUICK.as_secs()
            );
            return 1;
        }
        eprintln!("kern: Kern Browser ended by itself ({status}); starting it again");
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `kern browser stop`: the running Kern Browser ends (as ⏻ ends it), its isolated browser with it;
/// returns once both are gone. Nothing running is not an error.
pub fn stop() -> Result<i32, Error> {
    let Some((_, port, token)) = running() else {
        println!("Kern Browser is not running.");
        return Ok(0);
    };
    if request(port, "POST", "/api/quit", &token) != Some(200) {
        eprintln!(
            "kern: Kern Browser did not take the stop; its log: {}",
            shown_log()
        );
        return Ok(1);
    }
    let sup = pid_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| t.trim().parse::<i32>().ok())
        .filter(|p| *p > 0);
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(20) {
        let page = running().is_some();
        let boxed = crate::registry::find(browserchat::CHAT_BROWSER).is_some();
        // SAFETY: kill(2) takes a pid and a signal, no pointer; signal 0 sends nothing and only
        // asks whether the pid exists. A pid reused meanwhile is told apart by `is_supervisor`.
        let sup_alive = sup.is_some_and(|p| unsafe { libc::kill(p, 0) } == 0 && is_supervisor(p));
        if !page && !boxed && !sup_alive {
            println!("Kern Browser stopped.");
            return Ok(0);
        }
        std::thread::sleep(STOP_POLL);
    }
    eprintln!(
        "kern: Kern Browser is still ending after 20 s; its log: {}",
        shown_log()
    );
    Ok(1)
}

/// Whether pid `p` is still Kern Browser's supervisor (a pid reused meanwhile is not).
fn is_supervisor(p: i32) -> bool {
    std::fs::read(format!("/proc/{p}/environ")).is_ok_and(|env| {
        env.split(|b| *b == 0)
            .any(|kv| kv == format!("{SERVE_ENV}=supervisor").as_bytes())
    })
}

/// The line kern.exe says first on its follower's input (see [`follow`]).
pub(crate) const FOLLOW_HELLO: &str = "kern.exe follows";

/// Whether a follower holds the lock: someone on Windows reads the folders to open (see [`follow`]).
pub(crate) fn follower_reads() -> bool {
    use std::os::fd::AsRawFd;
    let Some(f) = cache_file("browser-follow.lock").and_then(|p| std::fs::File::open(p).ok())
    else {
        return false;
    };
    // SAFETY: flock(2) takes a descriptor and flags, no pointer. The descriptor is `f`'s, alive
    // here; a lock taken is let go at once (and with `f` at the end of this function).
    let free = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    if free {
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
    }
    !free
}

/// Whether pid `p` is a `kern browser __follow` (a pid reused meanwhile is not).
fn is_follower(p: i32) -> bool {
    std::fs::read(format!("/proc/{p}/cmdline")).is_ok_and(|cmd| {
        cmd.split(|b| *b == 0)
            .any(|arg| arg == crate::browsercli::FOLLOW_WORD.as_bytes())
    })
}

/// The log, as said in a message.
fn shown_log() -> String {
    log_path().map_or_else(
        || "~/.cache/kern/browser-service.log".into(),
        |p| p.display().to_string(),
    )
}

/// `kern browser __follow`, held by kern.exe while Kern Browser runs: its session holds kern's WSL
/// distro up (WSL ends it about 15 s after its last `wsl.exe`), and each folder the page asks to
/// open is said as `kern: open folder DIR`, which kern.exe opens in Explorer. Ends once Kern Browser
/// no longer answers. One at a time, the newest: it ends the one before, whose kern.exe may be gone
/// (MEASURED 19/12 on Windows 11: kern.exe ended from the Task Manager left its follower running,
/// holding the lock, its output read by nobody; every click after found it there and ended, and the
/// page's "open the folder" opened nothing until the distro restarted).
///
/// kern.exe says [`FOLLOW_HELLO`] on this one's input and keeps it open: once it closes, kern.exe
/// is gone, and this one stops saying folders and lets the lock go, so the page tells the person to
/// open Kern Browser again from its icon ([`follower_reads`]); it keeps running, holding the distro
/// up, until Kern Browser ends (else the page left open would die with the distro 15 s later).
/// A kern.exe that says nothing (an older one) is taken as there for as long as this runs.
pub fn follow() -> i32 {
    use std::os::fd::AsRawFd;
    let Some(req) = open_requests_path() else {
        return 1;
    };
    let Some(mut lock) = cache_file("browser-follow.lock").and_then(|p| {
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(p)
            .ok()
    }) else {
        return 1;
    };
    let fd = lock.as_raw_fd();
    // SAFETY (each flock below): flock(2) takes a descriptor and flags, no pointer: nothing is read
    // or written in this process's memory. The descriptor is `lock`'s, which lives until this
    // function returns.
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let mut text = String::new();
        let _ = lock.read_to_string(&mut text);
        if let Some(old) = text.trim().parse::<i32>().ok().filter(|p| *p > 0) {
            if is_follower(old) {
                // SAFETY: kill(2) takes a pid and a signal, no pointer. The pid was read from
                // this lock and checked just now to be a follower, not a pid reused by another.
                unsafe { libc::kill(old, libc::SIGTERM) };
            }
        }
        let t0 = Instant::now();
        while unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            if t0.elapsed() > Duration::from_secs(2) {
                return 0;
            }
            std::thread::sleep(STOP_POLL);
        }
    }
    let _ = lock.set_len(0);
    let _ = std::io::Seek::rewind(&mut lock);
    let _ = write!(lock, "{}", std::process::id());
    let deaf = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let deaf = deaf.clone();
        std::thread::spawn(move || {
            use std::io::BufRead as _;
            let mut input = std::io::stdin().lock();
            let mut line = String::new();
            if input.read_line(&mut line).is_ok() && line.trim_end() == FOLLOW_HELLO {
                while matches!(input.read_line(&mut line), Ok(n) if n > 0) {
                    line.clear();
                }
                deaf.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
    }
    let mut locked = true;
    // Only what is asked from now on.
    let _ = std::fs::write(&req, "");
    let mut asked = LogTail::new(&req);
    let mut gone = 0u32;
    loop {
        let reader_gone = deaf.load(std::sync::atomic::Ordering::SeqCst);
        if reader_gone && locked {
            // SAFETY: as the flocks above.
            unsafe { libc::flock(fd, libc::LOCK_UN) };
            locked = false;
        }
        for dir in asked.complete_lines() {
            let dir = dir.trim_end();
            // Nobody reads this output any more: a full pipe would hang this loop.
            if !dir.is_empty() && !reader_gone {
                println!("kern: open folder {dir}");
            }
        }
        let _ = std::io::stdout().flush();
        // Three looks in a row with no answer: a moment's hiccup is not an end.
        gone = if running().is_some() { 0 } else { gone + 1 };
        if gone >= 3 {
            return 0;
        }
        std::thread::sleep(FOLLOW_POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("kern-browserservice-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir.join("log")
    }

    #[test]
    fn kern_exe_says_the_hello_this_follower_waits_for() {
        let win = include_str!("../../kern-win/src/browserwin.rs");
        assert!(
            win.contains(&format!("const FOLLOW_HELLO: &str = \"{FOLLOW_HELLO}\";")),
            "kern-win's FOLLOW_HELLO differs from {FOLLOW_HELLO:?}"
        );
    }

    #[test]
    fn a_follower_is_told_apart_by_its_word() {
        // `; :` keeps sh from becoming `sleep`; each is looked at once it runs `-c` (before its
        // exec, its /proc cmdline is this test's).
        let start = |zero: &str| {
            let c = std::process::Command::new("sh")
                .args(["-c", "sleep 5; :", zero])
                .spawn()
                .expect("sh");
            let t0 = Instant::now();
            while !std::fs::read(format!("/proc/{}/cmdline", c.id()))
                .is_ok_and(|b| b.windows(2).any(|w| w == b"-c"))
                && t0.elapsed() < Duration::from_secs(5)
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            c
        };
        let mut other = start("sh");
        let mut follower = start(crate::browsercli::FOLLOW_WORD);
        let (o, f) = (other.id() as i32, follower.id() as i32);
        let seen = (is_follower(o), is_follower(f));
        let _ = other.kill();
        let _ = follower.kill();
        let _ = other.wait();
        let _ = follower.wait();
        assert_eq!(seen, (false, true));
        assert!(!is_follower(f), "a pid gone is no follower");
    }

    #[test]
    fn a_tail_gives_complete_lines_once_and_keeps_a_partial_one() {
        let p = scratch("partial");
        std::fs::write(&p, "one\ntw").expect("write");
        let mut t = LogTail::new(&p);
        assert_eq!(t.complete_lines(), ["one"]);
        assert!(t.complete_lines().is_empty(), "nothing new, nothing again");
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&p)
            .expect("open");
        f.write_all(b"o\nthree\n").expect("append");
        assert_eq!(t.complete_lines(), ["two", "three"]);
    }

    #[test]
    fn a_tail_reads_a_file_cut_shorter_from_its_start() {
        let p = scratch("cut");
        std::fs::write(&p, "a long first line\n").expect("write");
        let mut t = LogTail::new(&p);
        assert_eq!(t.complete_lines(), ["a long first line"]);
        std::fs::write(&p, "new\n").expect("truncate");
        assert_eq!(t.complete_lines(), ["new"]);
    }

    #[test]
    fn a_missing_file_gives_nothing() {
        let p = scratch("missing");
        assert!(LogTail::new(&p).complete_lines().is_empty());
    }
}
