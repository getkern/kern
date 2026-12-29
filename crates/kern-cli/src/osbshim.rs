//! `kern compat opensandbox`: the OpenSandbox protocol on this machine's loopback, answered by kern
//! (`kern_compat::osb`). A program written for OpenSandbox's SDKs, CLI or MCP server points at it
//! (`OPEN_SANDBOX_DOMAIN`, default `localhost:8080`) and its sandboxes are kern boxes.
//!
//! The API key is this user's, made once and kept `0600` in kern's config directory; a client
//! sends it as `OPEN-SANDBOX-API-KEY` (`export OPEN_SANDBOX_API_KEY=$(kern compat opensandbox key)`).
//! The server listens on `127.0.0.1` unless `--host` says otherwise.

use crate::error::Error;
use std::path::PathBuf;

const SOCKET_UNIT: &str = "kern-opensandbox.socket";
const SERVICE_UNIT: &str = "kern-opensandbox.service";
const UNIT_MARK: &str =
    "# Written by kern (kern compat opensandbox enable). kern removes it on disable.";

fn usage() -> Error {
    Error::Usage(
        "compat opensandbox serve [--port N] [--host ADDR] [--config FILE] [--warm LANG,...] | status [--json] | key | enable [--port N] | disable",
    )
}

/// `$XDG_CONFIG_HOME/kern/opensandbox.key`, made on first use (32 random bytes as hex, `0600`).
fn key_path() -> Result<PathBuf, Error> {
    crate::xdg_base("XDG_CONFIG_HOME", ".config")
        .map(|c| c.join("kern").join("opensandbox.key"))
        .ok_or_else(|| {
            Error::Cli("compat opensandbox: neither XDG_CONFIG_HOME nor HOME is set".into())
        })
}

/// The key in `p`, when `p` is there: `None` when it is not.
fn read_key(p: &std::path::Path) -> Result<Option<String>, Error> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::Cli(format!(
                "compat opensandbox: {}: {e}",
                p.display()
            )))
        }
    };
    if !meta.is_file() {
        return Err(Error::Cli(format!(
            "compat opensandbox: {} is not a regular file",
            p.display()
        )));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
    }
    let k = std::fs::read_to_string(p)
        .map_err(|e| Error::Cli(format!("compat opensandbox: {}: {e}", p.display())))?;
    let k = k.trim().to_string();
    if k.len() >= 32 && k.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Ok(Some(k));
    }
    Err(Error::Cli(format!(
        "compat opensandbox: {} does not hold a key; remove it and a new one is made",
        p.display()
    )))
}

/// This user's API key, made on first use.
///
/// MADE ATOMICALLY, because two kern processes ask for it at once on a fresh machine (`serve` in
/// the background and `key` right after it). MEASURED on a VPS where the file did not exist yet:
/// the two raced on `create_new`, `key` won and `serve` died with `File exists`. The key is now
/// written whole to a private temporary file and published with `link(2)`, which refuses an
/// existing name: the file under the real name is always complete, and the process that loses the
/// race reads the winner's key.
fn api_key() -> Result<String, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let p = key_path()?;
    if let Some(k) = read_key(&p)? {
        return Ok(k);
    }
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| Error::Cli(format!("compat opensandbox: {}: {e}", dir.display())))?;
    }
    let mut b = [0u8; 32];
    // SAFETY: `b` is a valid buffer of its length.
    let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
    if n != 32 {
        return Err(Error::Cli(
            "compat opensandbox: the kernel gave no random bytes for a key".into(),
        ));
    }
    let k: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let tmp = p.with_file_name(format!(".opensandbox.key.{}", std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| {
            std::io::Write::write_all(&mut f, format!("{k}\n").as_bytes())?;
            f.sync_all()
        });
    let published = written.and_then(|()| std::fs::hard_link(&tmp, &p));
    let _ = std::fs::remove_file(&tmp);
    match published {
        Ok(()) => Ok(k),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_key(&p)?.ok_or_else(|| {
            Error::Cli(format!(
                "compat opensandbox: {} vanished while being read",
                p.display()
            ))
        }),
        Err(e) => Err(Error::Cli(format!(
            "compat opensandbox: {}: {e}",
            p.display()
        ))),
    }
}

fn dirs() -> Result<(PathBuf, PathBuf), Error> {
    let state = crate::registry::runtime_subdir_public("compat-opensandbox")
        .map_err(|e| Error::Cli(format!("compat opensandbox: runtime directory: {e}")))?;
    let data = crate::kern_xdg_root("XDG_DATA_HOME", ".local/share")
        .map(|d| d.join("compat-opensandbox"))
        .ok_or_else(|| {
            Error::Cli("compat opensandbox: no data directory (XDG_DATA_HOME or HOME)".into())
        })?;
    Ok((state, data))
}

/// systemd passed the listening socket to THIS process.
fn socket_activated() -> bool {
    // SAFETY: getpid has no preconditions.
    let me = unsafe { libc::getpid() }.to_string();
    crate::global_env("LISTEN_PID").is_some_and(|p| p == std::ffi::OsStr::new(&me))
        && crate::global_env("LISTEN_FDS").is_some_and(|n| n == "1")
}

fn parse_port(v: &str) -> Result<u16, Error> {
    v.parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| Error::Cli(format!("compat opensandbox: --port {v:?} is not a port")))
}

fn serve(args: &[String]) -> Result<(), Error> {
    let mut port = None;
    let mut host = None;
    let mut config = None;
    let mut warm = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => port = Some(parse_port(it.next().ok_or_else(usage)?)?),
            "--host" => host = Some(it.next().ok_or_else(usage)?.clone()),
            "--config" => config = Some(it.next().ok_or_else(usage)?.clone()),
            "--warm" => {
                warm = kern_compat::osb::warm_languages(it.next().ok_or_else(usage)?)
                    .map_err(|e| Error::Cli(format!("compat opensandbox serve: --warm: {e}")))?
            }
            _ => return Err(usage()),
        }
    }
    let kern = std::env::current_exe().map_err(|e| {
        Error::Cli(format!(
            "compat opensandbox: cannot name kern's own binary: {e}"
        ))
    })?;
    let (state_dir, data_dir) = dirs()?;
    let mut cfg = kern_compat::osb::Config {
        kern,
        host: "127.0.0.1".to_string(),
        port: kern_compat::osb::DEFAULT_PORT,
        api_key: api_key()?,
        state_dir,
        data_dir,
        sandbox_env: Vec::new(),
        sandbox_binds: Vec::new(),
        drop_capabilities: Vec::new(),
        no_new_privileges: false,
        run_as_init: true,
        warm,
    };
    // An OpenSandbox server file, read for what kern applies; `--port`/`--host` win over it.
    if let Some(path) = &config {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Cli(format!("compat opensandbox serve: --config {path}: {e}")))?;
        for note in kern_compat::osb::load_server_file(&mut cfg, &text)
            .map_err(|e| Error::Cli(format!("compat opensandbox serve: --config {path}: {e}")))?
        {
            eprintln!("  note: {note}");
        }
    }
    if let Some(p) = port {
        cfg.port = p;
    }
    if let Some(h) = host {
        cfg.host = h;
    }
    let (host, port) = (cfg.host.clone(), cfg.port);
    if socket_activated() {
        use std::os::fd::FromRawFd;
        // SAFETY: systemd hands descriptor 3 to this process (LISTEN_PID checked above).
        let l = unsafe { std::net::TcpListener::from_raw_fd(3) };
        return kern_compat::osb::serve_on(l, cfg)
            .map_err(|e| Error::Cli(format!("compat opensandbox serve: {e}")));
    }
    eprintln!(
        "  OpenSandbox API ({}) on http://{host}:{port}\n  export OPEN_SANDBOX_DOMAIN={host}:{port} OPEN_SANDBOX_API_KEY=$(kern compat opensandbox key)",
        kern_compat::osb::PROTOCOL
    );
    kern_compat::osb::serve(cfg).map_err(|e| Error::Cli(format!("compat opensandbox serve: {e}")))
}

/// Is a server answering on `port`? (its health route, 300 ms at most)
fn probe(port: u16) -> bool {
    use std::io::{Read, Write};
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut s) =
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300))
    else {
        return false;
    };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(300)));
    if s.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    // The head and the body may arrive apart; the answer is read to its end (the request asked to
    // close), 1 KiB at most.
    let mut buf = Vec::new();
    let _ = s.take(1024).read_to_end(&mut buf);
    let head = String::from_utf8_lossy(&buf);
    head.starts_with("HTTP/1.1 200") && head.contains("healthy")
}

/// The one line `kern info` shows. An installed socket unit is NOT probed: a connection would start
/// the server just to answer `kern info`.
pub(crate) fn status_line() -> String {
    if let Some(port) = enabled_port() {
        return format!(
            "enabled on 127.0.0.1:{port} (starts at the first connection); OPEN_SANDBOX_DOMAIN=localhost:{port}"
        );
    }
    let port = kern_compat::osb::DEFAULT_PORT;
    if probe(port) {
        format!("answering on 127.0.0.1:{port} (`kern compat opensandbox serve`)")
    } else {
        "off (`kern compat opensandbox serve`, or `enable` for a socket unit)".to_string()
    }
}

fn status(json: bool) -> Result<(), Error> {
    let port = enabled_port().unwrap_or(kern_compat::osb::DEFAULT_PORT);
    let up = probe(port);
    let enabled = enabled_port().is_some();
    if json {
        println!(
            "{{\"protocol\":{},\"port\":{port},\"listening\":{up},\"enabled\":{enabled},\"key_file\":{}}}",
            kern_common::json_str(kern_compat::osb::PROTOCOL),
            kern_common::json_str(&key_path().map(|p| p.display().to_string()).unwrap_or_default())
        );
    } else {
        println!("protocol   {}", kern_compat::osb::PROTOCOL);
        println!(
            "server     {}",
            if up {
                format!("answering on http://127.0.0.1:{port}")
            } else {
                format!("not answering on 127.0.0.1:{port}")
            }
        );
        println!(
            "start      {}",
            if enabled {
                "at the first connection (systemd socket unit)"
            } else {
                "`kern compat opensandbox serve`, or `enable` for a socket unit"
            }
        );
        println!("client     export OPEN_SANDBOX_DOMAIN=localhost:{port} OPEN_SANDBOX_API_KEY=$(kern compat opensandbox key)");
    }
    Ok(())
}

fn unit_dir() -> Result<PathBuf, Error> {
    crate::xdg_base("XDG_CONFIG_HOME", ".config")
        .map(|c| c.join("systemd").join("user"))
        .ok_or_else(|| {
            Error::Cli("compat opensandbox: neither XDG_CONFIG_HOME nor HOME is set".into())
        })
}

/// The port the socket unit listens on, when kern's unit is installed.
fn enabled_port() -> Option<u16> {
    let t = std::fs::read_to_string(unit_dir().ok()?.join(SOCKET_UNIT)).ok()?;
    if t.lines().next() != Some(UNIT_MARK) {
        return None;
    }
    t.lines()
        .find_map(|l| l.strip_prefix("ListenStream=127.0.0.1:"))
        .and_then(|p| p.trim().parse().ok())
}

fn systemctl_user(args: &[&str]) -> (bool, String) {
    match std::process::Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).trim().to_string(),
        ),
        Err(e) => (false, format!("cannot run systemctl: {e}")),
    }
}

fn write_unit(path: &std::path::Path, text: &str) -> Result<(), Error> {
    if std::fs::symlink_metadata(path).is_ok()
        && std::fs::read_to_string(path)
            .map(|t| t.lines().next() != Some(UNIT_MARK))
            .unwrap_or(true)
    {
        return Err(Error::Cli(format!(
            "compat opensandbox enable: {} exists and kern did not write it: not replaced",
            path.display()
        )));
    }
    std::fs::write(path, text).map_err(|e| {
        Error::Cli(format!(
            "compat opensandbox enable: cannot write {}: {e}",
            path.display()
        ))
    })
}

/// `enable`: a socket unit on `127.0.0.1:<port>`; the server starts at the first connection and
/// keeps running (it is what expires sandboxes on time and keeps their records).
fn enable(args: &[String]) -> Result<(), Error> {
    let port = match args {
        [] => kern_compat::osb::DEFAULT_PORT,
        [f, p] if f == "--port" => parse_port(p)?,
        _ => return Err(usage()),
    };
    let (reachable, why) = systemctl_user(&["show-environment"]);
    if !reachable {
        return Err(Error::Cli(format!(
            "compat opensandbox enable: no systemd user manager here ({why}): run `kern compat opensandbox serve` in the foreground instead"
        )));
    }
    let kern = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map(crate::selfupdate::lasting_path)
        .map_err(|e| {
            Error::Cli(format!(
                "compat opensandbox enable: cannot name kern's own binary: {e}"
            ))
        })?;
    let kern = kern
        .to_str()
        .filter(|k| !k.contains(char::is_whitespace))
        .ok_or_else(|| {
            Error::Cli("compat opensandbox enable: kern's path has a space or is not UTF-8".into())
        })?
        .to_string();
    api_key()?;
    let dir = unit_dir()?;
    std::fs::create_dir_all(&dir)
        .map_err(|e| Error::Cli(format!("compat opensandbox enable: {}: {e}", dir.display())))?;
    write_unit(
        &dir.join(SOCKET_UNIT),
        &format!(
            "{UNIT_MARK}\n[Unit]\nDescription=kern: the OpenSandbox API (kern compat opensandbox)\n\n[Socket]\nListenStream=127.0.0.1:{port}\n\n[Install]\nWantedBy=sockets.target\n"
        ),
    )?;
    write_unit(
        &dir.join(SERVICE_UNIT),
        &format!(
            "{UNIT_MARK}\n[Unit]\nDescription=kern: the OpenSandbox API, answered by kern\nRequires={SOCKET_UNIT}\n\n[Service]\nExecStart={kern} compat opensandbox serve\n# The sandboxes it started outlive it.\nKillMode=process\n"
        ),
    )?;
    let (ok, why) = systemctl_user(&["daemon-reload"]);
    if !ok {
        return Err(Error::Cli(format!(
            "compat opensandbox enable: systemctl --user daemon-reload: {why}"
        )));
    }
    let (ok, why) = systemctl_user(&["enable", "--now", SOCKET_UNIT]);
    if !ok {
        return Err(Error::Cli(format!(
            "compat opensandbox enable: systemctl --user enable --now {SOCKET_UNIT}: {why}"
        )));
    }
    println!("OpenSandbox API on http://127.0.0.1:{port}, started at the first connection");
    println!("export OPEN_SANDBOX_DOMAIN=localhost:{port} OPEN_SANDBOX_API_KEY=$(kern compat opensandbox key)");
    Ok(())
}

fn disable() -> Result<(), Error> {
    let dir = unit_dir()?;
    let _ = systemctl_user(&["disable", "--now", SOCKET_UNIT]);
    let _ = systemctl_user(&["stop", SERVICE_UNIT]);
    for u in [SOCKET_UNIT, SERVICE_UNIT] {
        let p = dir.join(u);
        if std::fs::read_to_string(&p).is_ok_and(|t| t.lines().next() == Some(UNIT_MARK)) {
            let _ = std::fs::remove_file(&p);
        }
    }
    let _ = systemctl_user(&["daemon-reload"]);
    println!("OpenSandbox API socket unit removed; sandboxes still running were left as they are");
    Ok(())
}

/// `kern compat opensandbox <args>`.
pub(crate) fn compat(args: &[String]) -> Result<(), Error> {
    match args.split_first() {
        Some((w, tail)) if w == "serve" => serve(tail),
        Some((w, tail)) if w == "status" && tail.is_empty() => status(false),
        Some((w, tail)) if w == "status" && tail == ["--json"] => status(true),
        Some((w, tail)) if w == "key" && tail.is_empty() => {
            println!("{}", api_key()?);
            Ok(())
        }
        Some((w, tail)) if w == "enable" => enable(tail),
        Some((w, tail)) if w == "disable" && tail.is_empty() => disable(),
        _ => Err(usage()),
    }
}
