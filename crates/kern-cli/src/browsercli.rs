//! `kern browser NAME`: a browser for AI agents, in a kern container.
//!
//! Chromium in a box of its own (the `kern-browser` image, `images/browser`), with its own sandbox
//! on inside the box, its DevTools protocol (CDP) on a port of this host's loopback for an agent to
//! drive (Playwright's `connectOverCDP`, Puppeteer's `connect`, any CDP client), and with `--desktop`
//! a visible browser on a virtual display, shown in a web page behind a password made for the box.
//!
//! A thin layer over `kern run -d`, re-run as this same binary, as `kern sandbox` is over `kern box`:
//! every flag below is parsed and enforced by the code that parses the command line's. What this
//! layer adds is the posture, the ports and the wait.
//!
//! THE POSTURE. `--security-opt nested-userns` (Chromium's sandbox makes a user, pid and network
//! namespace per renderer; see `kern_isolation::set_seccomp_nested_userns`), no new privileges,
//! every capability dropped (the renderers hold theirs inside their own namespaces), a read-only
//! root with a `/tmp` of its own for the profile, a memory cap (2 GiB unless given) and a process
//! cap. The network is ON, as a browser's is; `--network none` or `--egress-allow HOST` narrow it.
//!
//! THE PORTS ARE THIS HOST'S LOOPBACK ONLY, never every interface (a box's `-p` default): whoever
//! reaches the DevTools port drives the browser, as with Chrome's own `--remote-debugging-port`.
//! The DevTools WebSocket accepts the published port's own origins and no other (a web page in
//! another tab cannot open it), and the desktop asks for a password made for this box.

use crate::error::Error;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The image, unless `--image` or `KERN_BROWSER_IMAGE` names another.
const IMAGE_REPO: &str = "ghcr.io/getkern/kern-browser";

/// The memory cap unless `--memory` is given: Chromium with a few tabs, measured at 240 MB for one
/// page with the desktop, and room for a heavy one.
const DEFAULT_MEMORY: &str = "2g";

/// How long the browser has to answer on its DevTools port once the box is up.
const READY_WITHIN: Duration = Duration::from_secs(60);

/// What the entry point prints once DevTools answers (`images/browser/entry.sh`).
const READY_LINE: &str = "kern-browser: ready";

/// The posture every browser box gets, before the caller's own flags.
const POSTURE: &[&str] = &[
    "--security-opt",
    "nested-userns",
    "--security-opt",
    "no-new-privileges",
    "--cap-drop",
    "ALL",
    "--ro",
    "--tmpfs",
    "/tmp:512m",
    // TASKS, NOT PROCESSES: a cgroup counts every thread. MEASURED: 152 for the browser, about 11 a
    // tab; with 1024 a session of about 50 heavy tabs hit the cap, Chromium's zygote could not fork
    // and died, and the browser stayed up answering DevTools with no renderer left. 8192 is about 700
    // tabs, past what 2 GiB holds, so memory, which says so by name, is the limit met first; it still
    // stops a fork bomb.
    "--pids-limit",
    "8192",
    "--label",
    "kern.browser=1",
    "-e",
    "HOME=/tmp",
];

/// `kern browser NAME [URL] [flags]`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Verb {
    pub name: String,
    pub url: Option<String>,
    pub desktop: bool,
    pub image: Option<String>,
    pub memory: Option<String>,
    pub cpus: Option<String>,
    pub network: Option<String>,
    pub egress_allow: Vec<String>,
    pub env: Vec<String>,
    pub volumes: Vec<String>,
    pub port: Option<u16>,
    pub desktop_port: Option<u16>,
    pub size: Option<String>,
    pub json: bool,
    /// `kern browser ls`: the running browsers and their URLs, instead of starting one.
    pub list: bool,
    /// `--profile NAME`: cookies and logins kept in the volume `kern-browser-profile-NAME`.
    pub profile: Option<String>,
    /// `--ca FILE` (repeatable): certificate authorities Chromium trusts besides its own.
    pub ca: Vec<String>,
}

/// The volume a profile is kept in.
fn profile_volume(name: &str) -> String {
    format!("kern-browser-profile-{name}")
}

/// A profile's name: a letter or digit, then letters, digits, `_`, `.` or `-`, at most 64. It is a
/// volume's name and a file's, so nothing that could be a path.
fn profile_name_ok(name: &str) -> bool {
    let mut b = name.bytes();
    name.len() <= 64
        && b.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// Why a `--ca` file cannot be read. ON A MAC kern reads it in its VM, which sees the Mac's home and
/// nothing else: a file outside it was "No such file or directory" with no word of why (MEASURED on a
/// Mac mini). The check `-v` makes names the shared folders instead.
fn ca_unreadable(f: &str, e: &std::io::Error) -> Error {
    if crate::commands::mac_unshared_source(f, f).is_none() {
        return Error::Cli(format!("browser: --ca {f}: {e}"));
    }
    let shared = crate::global_env("KERN_HOST_SHARED")
        .map(|s| s.to_string_lossy().replace(':', ", "))
        .unwrap_or_default();
    Error::Cli(format!(
        "browser: --ca {f}: the file is on the Mac outside what kern's VM shares with it ({shared}), \
         so kern cannot read it. Put it under your home"
    ))
}

/// What all `--ca` files together may hold: a system's whole bundle (167 KB measured on Ubuntu) and
/// more, and still within what one `kern run` may carry in its environment.
const CA_MAX_BYTES: usize = 1 << 20;

/// The certificates in `files`, as one base64 string for the image (`KERN_BROWSER_CA`, in parts: see
/// `ca_env`).
///
/// CERTIFICATES ONLY. A file that holds a private key is refused by name before anything starts: an
/// authority's key handed to a browser box would let whatever runs there sign for every site that
/// authority covers. MEASURED need: a company network's authority is what a browser in a box does not
/// trust (Chromium answered `ERR_CERT_AUTHORITY_INVALID`).
///
/// A REGULAR FILE, READ TO A BOUND. MEASURED before: `--ca /dev/zero` (length 0 to `stat`) read until
/// the host ran out of memory, and `--ca` on a FIFO waited forever.
fn read_ca(files: &[String]) -> Result<Option<String>, Error> {
    use std::io::Read;
    if files.is_empty() {
        return Ok(None);
    }
    let mut all = String::new();
    for f in files {
        let meta = std::fs::metadata(f).map_err(|e| ca_unreadable(f, &e))?;
        if !meta.is_file() {
            return Err(Error::Cli(format!(
                "browser: --ca {f} is not a regular file (a certificate file, PEM)"
            )));
        }
        let mut raw = Vec::new();
        std::fs::File::open(f)
            .and_then(|h| h.take(CA_MAX_BYTES as u64 + 1).read_to_end(&mut raw))
            .map_err(|e| Error::Cli(format!("browser: --ca {f}: {e}")))?;
        if all.len() + raw.len() > CA_MAX_BYTES {
            return Err(Error::Cli(format!(
                "browser: --ca {f}: the certificate files together are larger than 1 MiB"
            )));
        }
        let text = String::from_utf8(raw)
            .map_err(|_| Error::Cli(format!("browser: --ca {f} is not text (PEM)")))?;
        if text.contains("PRIVATE KEY") {
            return Err(Error::Cli(format!(
                "browser: --ca {f} holds a private key; give the authority's certificate alone"
            )));
        }
        if !text.contains("-----BEGIN CERTIFICATE-----") {
            return Err(Error::Cli(format!(
                "browser: --ca {f} holds no PEM certificate (-----BEGIN CERTIFICATE-----)"
            )));
        }
        all.push_str(&text);
        if !all.ends_with('\n') {
            all.push('\n');
        }
    }
    Ok(Some(kern_common::registry_auth::b64_encode(all.as_bytes())))
}

/// The base64 certificates as `-e` values: `KERN_BROWSER_CA`, then `KERN_BROWSER_CA_1`, `_2`... of at
/// most `CA_PART` characters each, which the image's entry point joins. ONE VALUE IS LIMITED TO 128 KiB
/// by the kernel (MAX_ARG_STRLEN): MEASURED, Ubuntu's own bundle (167 KB, 223 KB as base64) made
/// `kern run` fail to start with E2BIG.
const CA_PART: usize = 100_000;

fn ca_env(b64: &str) -> Vec<String> {
    b64.as_bytes()
        .chunks(CA_PART)
        .enumerate()
        .map(|(i, part)| {
            let part = String::from_utf8_lossy(part);
            if i == 0 {
                format!("KERN_BROWSER_CA={part}")
            } else {
                format!("KERN_BROWSER_CA_{i}={part}")
            }
        })
        .collect()
}

const USAGE: &str =
    "browser ls [--json] | browser NAME [URL] [--desktop] [--profile P] [--ca FILE]... [--image I] \
     [--memory M] [--cpus N] [--network MODE] [--egress-allow HOST]... [-e K=V]... [-v SRC:DST]... \
     [--port P] [--desktop-port P] [--size WxH] [--json]";

/// Parse `rest` (what follows `browser`).
pub fn parse(rest: &[&str]) -> Result<Verb, Error> {
    let mut v = Verb::default();
    let mut i = 0usize;
    let value = |i: &mut usize, flag: &str| -> Result<String, Error> {
        *i += 1;
        rest.get(*i)
            .map(|s| (*s).to_string())
            .ok_or_else(|| Error::Cli(format!("browser: {flag} needs a value")))
    };
    let port = |s: String, flag: &str| -> Result<u16, Error> {
        s.parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| Error::Cli(format!("browser: {flag} {s:?} is not a port (1-65535)")))
    };
    while i < rest.len() {
        let a = rest.get(i).copied().unwrap_or_default();
        match a {
            "--desktop" => v.desktop = true,
            "--json" => v.json = true,
            "--image" => v.image = Some(value(&mut i, a)?),
            "--memory" | "-m" => v.memory = Some(value(&mut i, a)?),
            "--cpus" => v.cpus = Some(value(&mut i, a)?),
            "--network" | "--net" => v.network = Some(value(&mut i, a)?),
            "--egress-allow" => {
                let h = value(&mut i, a)?;
                // Refused here as `kern run` refuses it: an empty list is no restriction at all.
                if h.split(',').all(|x| x.trim().is_empty()) {
                    return Err(Error::Cli(format!(
                        "browser: --egress-allow {h:?} names no host; give one, or use --network none"
                    )));
                }
                v.egress_allow.push(h);
            }
            "-e" | "--env" => v.env.push(value(&mut i, a)?),
            "-v" | "--volume" => v.volumes.push(value(&mut i, a)?),
            "--port" => v.port = Some(port(value(&mut i, a)?, a)?),
            "--desktop-port" => v.desktop_port = Some(port(value(&mut i, a)?, a)?),
            "--profile" => {
                let p = value(&mut i, a)?;
                if !profile_name_ok(&p) {
                    return Err(Error::Cli(format!(
                        "browser: --profile {p:?}: a letter or digit, then letters, digits, _ . -, \
                         at most 64"
                    )));
                }
                v.profile = Some(p);
            }
            "--ca" => v.ca.push(value(&mut i, a)?),
            "--size" => {
                let s = value(&mut i, a)?;
                let ok = s
                    .split_once('x')
                    // At least 1x1: MEASURED, 0x0 started a browser with no window to draw in.
                    .is_some_and(|(w, h)| {
                        w.parse::<u16>().is_ok_and(|n| n > 0)
                            && h.parse::<u16>().is_ok_and(|n| n > 0)
                    });
                if !ok {
                    return Err(Error::Cli(format!(
                        "browser: --size {s:?} is not WIDTHxHEIGHT"
                    )));
                }
                v.size = Some(s);
            }
            f if f.starts_with('-') => {
                return Err(Error::Cli(format!(
                    "browser: unknown flag {f:?}; usage: kern {USAGE}"
                )))
            }
            w if v.name.is_empty() => v.name = w.to_string(),
            w if v.url.is_none() => v.url = Some(w.to_string()),
            w => {
                return Err(Error::Cli(format!(
                    "browser: {w:?} after the URL; usage: kern {USAGE}"
                )))
            }
        }
        i += 1;
    }
    // `ls` lists; a browser cannot be named `ls`, as a sandbox cannot.
    if v.name == "ls" {
        if v.url.is_some() || v.desktop || v.image.is_some() || v.port.is_some() {
            return Err(Error::Cli(format!(
                "browser ls takes --json only; usage: kern {USAGE}"
            )));
        }
        v.list = true;
        return Ok(v);
    }
    if v.name.is_empty() {
        return Err(Error::Usage(USAGE));
    }
    if v.desktop_port.is_some() && !v.desktop {
        return Err(Error::Cli(
            "browser: --desktop-port without --desktop: there is no desktop to publish".into(),
        ));
    }
    Ok(v)
}

/// The image: `--image`, else `KERN_BROWSER_IMAGE`, else this release's (`latest` for a build that
/// is not a release, whose version is a `git describe`).
fn image(v: &Verb) -> String {
    if let Some(i) = &v.image {
        return i.clone();
    }
    if let Some(i) = crate::global_env("KERN_BROWSER_IMAGE").and_then(|s| s.into_string().ok()) {
        if !i.is_empty() {
            return i;
        }
    }
    default_image(kern_common::VERSION)
}

/// The image a kern of version `ver` runs: its own tag for a release (`0.63.0`), `latest` for any
/// other build (a `git describe`, `v0.62.0-5-g…`), which has no image of its own.
fn default_image(ver: &str) -> String {
    // `0.0.0` is a build with no git to ask (`kern-common`'s build script), not a release.
    let release = ver != "0.0.0"
        && ver.split('.').count() == 3
        && ver
            .split('.')
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    format!("{IMAGE_REPO}:{}", if release { ver } else { "latest" })
}

/// A port free on this host's loopback now, for `-p 127.0.0.1:PORT:...`. Picked here, not by `-p`,
/// because the browser has to be told its own origin before it starts (see the module doc).
///
/// FREE ON ::1 TOO when this host has IPv6 (`v6`): the port is published on both loopbacks, because
/// a client that writes `localhost` may resolve it to `::1` first (macOS, Windows), where a port
/// published on 127.0.0.1 alone answers nothing (MEASURED: `curl http://[::1]:PORT` got no answer).
fn free_port(v6: bool) -> Result<u16, Error> {
    for _ in 0..32 {
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .map_err(|e| Error::Sandbox(format!("browser: no free port on 127.0.0.1: {e}")))?;
        if !v6 || std::net::TcpListener::bind(("::1", port)).is_ok() {
            return Ok(port);
        }
    }
    Err(Error::Sandbox(
        "browser: no port free on both 127.0.0.1 and ::1 in 32 tries".into(),
    ))
}

/// Whether this host has an IPv6 loopback to publish on. MEASURED: a VPS with `disable_ipv6=1` has
/// none, and a `-p [::1]:...` there would make the whole start fail.
fn has_ipv6_loopback() -> bool {
    std::net::TcpListener::bind(("::1", 0)).is_ok()
}

/// A password for the desktop: 24 hex digits from the kernel's random source. No fallback: a
/// guessable password is worse than none said out loud.
fn password() -> Result<String, Error> {
    let mut b = [0u8; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| Error::Sandbox(format!("browser: reading /dev/urandom: {e}")))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// The `kern run` argv of a browser box.
fn run_argv(
    v: &Verb,
    port: u16,
    desktop: Option<(u16, &str)>,
    v6: bool,
    ca: Option<&str>,
) -> Vec<String> {
    let mut a: Vec<String> = ["run", "-d", "--name", v.name.as_str()]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    a.extend(POSTURE.iter().map(|s| (*s).to_string()));
    a.extend([
        "--memory".into(),
        v.memory
            .clone()
            .unwrap_or_else(|| DEFAULT_MEMORY.to_string()),
    ]);
    if let Some(c) = &v.cpus {
        a.extend(["--cpus".into(), c.clone()]);
    }
    if let Some(n) = &v.network {
        a.extend(["--network".into(), n.clone()]);
    }
    for h in &v.egress_allow {
        a.extend(["--egress-allow".into(), h.clone()]);
    }
    let mut origins = format!("http://127.0.0.1:{port},http://localhost:{port}");
    a.extend(["-p".into(), format!("127.0.0.1:{port}:9222")]);
    if v6 {
        a.extend(["-p".into(), format!("[::1]:{port}:9222")]);
        origins.push_str(&format!(",http://[::1]:{port}"));
    }
    a.extend(["-e".into(), format!("KERN_BROWSER_ALLOW_ORIGINS={origins}")]);
    if let Some((dport, pw)) = desktop {
        if v6 {
            a.extend(["-p".into(), format!("[::1]:{dport}:6080")]);
        }
        a.extend([
            "-p".into(),
            format!("127.0.0.1:{dport}:6080"),
            "-e".into(),
            "KERN_BROWSER_DESKTOP=1".into(),
            "-e".into(),
            format!("KERN_BROWSER_VNC_PASSWORD={pw}"),
        ]);
    }
    if let Some(s) = &v.size {
        a.extend(["-e".into(), format!("KERN_BROWSER_SIZE={s}")]);
    }
    if let Some(p) = &v.profile {
        a.extend([
            "-v".into(),
            format!("{}:/profile", profile_volume(p)),
            "-e".into(),
            "KERN_BROWSER_PROFILE=/profile".into(),
            "--label".into(),
            format!("kern.browser.profile={p}"),
        ]);
    }
    if let Some(c) = ca {
        for e in ca_env(c) {
            a.extend(["-e".into(), e]);
        }
    }
    for e in &v.env {
        a.extend(["-e".into(), e.clone()]);
    }
    for m in &v.volumes {
        a.extend(["-v".into(), m.clone()]);
    }
    a.push(image(v));
    if let Some(u) = &v.url {
        a.push(u.clone());
    }
    a
}

/// Run this binary with `argv`; `(exit code, stdout, stderr)`. The `kern run -d` it is used for
/// returns once the box is up, so its pipes close.
fn kern(argv: &[String]) -> Result<(i32, String, String), Error> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::Sandbox(format!("locating this kern binary: {e}")))?;
    let out = Command::new(exe)
        .args(argv)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error::Sandbox(format!("browser: running kern {}: {e}", argv.join(" "))))?;
    Ok((
        out.status.code().unwrap_or(1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// `GET path` on 127.0.0.1:`port`, the body, within a second.
///
/// READ TO `Content-Length`, NOT TO THE END. MEASURED against Chromium 156's DevTools server: an
/// HTTP/1.0 request is closed with no answer, and HTTP/1.1 with `Connection: close` is answered and
/// then held open, so reading to EOF waited for the timeout and `read_to_string` threw the answer
/// away with it. The answer carries `Content-Length` (written `Content-Length:444`).
fn http_get(port: u16, path: &str) -> Option<String> {
    let mut s = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(1),
    )
    .ok()?;
    s.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut got: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if let Some(body) = complete_body(&got) {
            return body;
        }
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return complete_body(&got).flatten(),
            Ok(n) => got.extend_from_slice(buf.get(..n)?),
        }
    }
}

/// The body of a 200 answer in `got` once all of it has arrived (`Some(Some(body))`), `Some(None)`
/// for a complete answer that is not a 200, `None` while more is due.
fn complete_body(got: &[u8]) -> Option<Option<String>> {
    let end = got.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(got.get(..end)?);
    let body = got.get(end + 4..)?;
    let len = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())?;
    if body.len() < len {
        return None;
    }
    let ok = head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200");
    Some(ok.then(|| String::from_utf8_lossy(body.get(..len).unwrap_or(body)).into_owned()))
}

/// The string value of `"key": "..."` in a flat JSON object (DevTools' `/json/version`).
fn json_field(json: &str, key: &str) -> Option<String> {
    let at = json.find(&format!("\"{key}\""))?;
    let rest = json.get(at + key.len() + 2..)?;
    let rest = rest
        .trim_start()
        .strip_prefix(':')?
        .trim_start()
        .strip_prefix('"')?;
    Some(rest.get(..rest.find('"')?)?.to_string())
}

/// The lines of a box's log that are kern's own warnings about it.
fn warnings(log: &str) -> impl Iterator<Item = &str> {
    log.lines().filter(|l| l.starts_with("kern: warning:"))
}

/// What a running browser is reached by.
struct Up {
    cdp: String,
    ws: String,
    desktop: Option<String>,
    /// The desktop at its `.localhost` name over HTTPS, when `kern proxy trust` turned that on.
    desktop_https: Option<String>,
    /// The kept profile it runs with (`--profile`), if any.
    profile: Option<String>,
    ms: u128,
}

/// The desktop at `https://6080.NAME.kern.localhost[:PORT]/`, through kern's local router, when it
/// answers HTTPS (`kern proxy trust`, which made a certificate authority that signs names under
/// `localhost` only and put it in this user's browsers). `None` when it does not, or when the name is
/// not one the router takes.
fn desktop_https_url(name: &str, pw: &str, tls_port: Option<u16>) -> Option<String> {
    let port = tls_port?;
    if !crate::localrouter::label_ok(name) {
        return None;
    }
    let at = if port == 443 {
        String::new()
    } else {
        format!(":{port}")
    };
    Some(format!(
        "https://6080.{name}.kern.localhost{at}/{}",
        desktop_page(pw)
    ))
}

/// What a browser was started with, kept so `kern browser ls` can say it again: the desktop's
/// password exists nowhere else kern can read back. One file per browser, mode 0600, in the
/// runtime directory's `browsers/` (authoritative: no box mounts it).
#[derive(Debug, PartialEq, Eq)]
struct Record {
    port: u16,
    desktop: Option<(u16, String)>,
    profile: Option<String>,
}

impl Record {
    fn render(&self) -> String {
        let mut s = format!("port={}\n", self.port);
        if let Some((p, pw)) = &self.desktop {
            s.push_str(&format!("desktop_port={p}\npassword={pw}\n"));
        }
        if let Some(p) = &self.profile {
            s.push_str(&format!("profile={p}\n"));
        }
        s
    }

    fn parse(text: &str) -> Option<Record> {
        let field = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix('=')))
        };
        let port = field("port")?.parse().ok()?;
        let desktop = match (field("desktop_port"), field("password")) {
            (Some(p), Some(pw)) => Some((p.parse().ok()?, pw.to_string())),
            _ => None,
        };
        let profile = field("profile").map(str::to_string);
        Some(Record {
            port,
            desktop,
            profile,
        })
    }
}

/// The running browser that uses profile `p`, if one does: its box carries the profile's label.
fn profile_in_use(p: &str) -> Option<String> {
    let label = format!("kern.browser.profile={p}");
    crate::registry::list()
        .into_iter()
        .find(|b| b.labels.split(',').any(|l| l == label))
        .map(|b| b.name)
}

/// An exclusive lock on profile `p` among this user's `kern browser` commands, released when the file
/// is dropped (or the process ends). Blocks while another start on the same profile holds it.
fn profile_lock(p: &str) -> Result<std::fs::File, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let dir = records_dir()
        .ok_or_else(|| Error::Cli("browser: kern's runtime directory is not available".into()))?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join(format!(".profile-{p}.lock")))
        .map_err(|e| Error::Cli(format!("browser: cannot lock profile {p:?}: {e}")))?;
    // SAFETY: `f` is an open file this function owns for the duration of the call; flock takes a
    // valid descriptor and an operation flag, and touches no memory of ours.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(Error::Cli(format!(
            "browser: cannot lock profile {p:?}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(f)
}

fn records_dir() -> Option<std::path::PathBuf> {
    crate::registry::runtime_subdir_public("browsers").ok()
}

fn save_record(name: &str, r: &Record) {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(dir) = records_dir() else { return };
    let path = dir.join(name);
    let _ = std::fs::remove_file(&path);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        let _ = f.write_all(r.render().as_bytes());
    }
}

/// `kern browser ls`: every running browser this user started, with its URLs. A record whose box is
/// gone (removed, or replaced by a box that is not a browser) is dropped as it is met.
fn list(json: bool) -> Result<i32, Error> {
    let mut rows: Vec<(String, Up)> = Vec::new();
    if let Some(dir) = records_dir() {
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    // `.profile-NAME.lock` is a lock (see `profile_lock`), not a record: removing it
                    // while held would let the next start lock a new file beside the held one.
                    .filter(|n| !n.starts_with('.'))
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        for name in names {
            let path = dir.join(&name);
            let live =
                crate::registry::find(&name).is_some_and(|i| i.labels.contains("kern.browser"));
            let rec = std::fs::read_to_string(&path)
                .ok()
                .as_deref()
                .and_then(Record::parse);
            match (live, rec) {
                (true, Some(r)) => {
                    let version = http_get(r.port, "/json/version").unwrap_or_default();
                    let tls = crate::localrouter::running_tls_port();
                    let desktop_https = r
                        .desktop
                        .as_ref()
                        .and_then(|(_, pw)| desktop_https_url(&name, pw, tls));
                    rows.push((
                        name,
                        Up {
                            cdp: format!("http://127.0.0.1:{}", r.port),
                            ws: json_field(&version, "webSocketDebuggerUrl").unwrap_or_default(),
                            desktop: r.desktop.map(|(p, pw)| desktop_url(p, &pw)),
                            desktop_https,
                            profile: r.profile,
                            ms: 0,
                        },
                    ));
                }
                _ => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
    if json {
        let items: Vec<String> = rows
            .iter()
            .map(|(n, u)| {
                format!(
                    "{{\"name\":{},\"cdp\":{},\"ws\":{},\"desktop\":{},\"desktop_https\":{},\"profile\":{}}}",
                    kern_common::json_str(n),
                    kern_common::json_str(&u.cdp),
                    kern_common::json_str(&u.ws),
                    u.desktop
                        .as_deref()
                        .map_or_else(|| "null".to_string(), kern_common::json_str),
                    u.desktop_https
                        .as_deref()
                        .map_or_else(|| "null".to_string(), kern_common::json_str),
                    u.profile
                        .as_deref()
                        .map_or_else(|| "null".to_string(), kern_common::json_str)
                )
            })
            .collect();
        println!("[{}]", items.join(","));
        return Ok(0);
    }
    if rows.is_empty() {
        println!("no browsers running (start one: kern browser NAME)");
        return Ok(0);
    }
    for (n, u) in &rows {
        println!("{n}");
        println!("  DevTools   {}", u.cdp);
        if !u.ws.is_empty() {
            println!("  WebSocket  {}", u.ws);
        }
        if let Some(p) = &u.profile {
            println!("  Profile    {p}");
        }
        if let Some(d) = &u.desktop_https {
            println!("  Desktop    {d}");
        }
        if let Some(d) = &u.desktop {
            println!(
                "  {}{d}",
                if u.desktop_https.is_some() {
                    "           "
                } else {
                    "Desktop    "
                }
            );
        }
    }
    Ok(0)
}

fn desktop_url(port: u16, pw: &str) -> String {
    format!("http://127.0.0.1:{port}/{}", desktop_page(pw))
}

/// The desktop's page with its secret twice: as the WebSocket's token (`path`), which the box's
/// websockify checks whole before it relays anything, and as the VNC password, of which the VNC
/// protocol reads only the first 8 characters (see the image's entry point).
fn desktop_page(pw: &str) -> String {
    format!("vnc.html?autoconnect=1&resize=scale&path=websockify%3Ftoken%3D{pw}&password={pw}")
}

/// Start the browser `v` names and wait for it; the exit code to end with.
pub fn run(v: &Verb) -> Result<i32, Error> {
    if v.list {
        return list(v.json);
    }
    let t0 = Instant::now();
    let v6 = has_ipv6_loopback();
    let port = match v.port {
        Some(p) => p,
        None => free_port(v6)?,
    };
    let desktop = if v.desktop {
        let dport = match v.desktop_port {
            Some(p) => p,
            None => free_port(v6)?,
        };
        Some((dport, password()?))
    } else {
        None
    };
    let ca = read_ca(&v.ca)?;
    // ONE BROWSER PER PROFILE: Chromium keeps a profile for one process at a time, and two boxes on
    // one volume would each take the other's lock for a dead run's (see the image's entry point).
    // THE CHECK AND THE START UNDER ONE LOCK PER PROFILE, held until `kern run` has registered the box
    // (with its profile label): MEASURED, ten `kern browser --profile race` started at once all passed
    // the check, ten boxes started, and only Chromium's own lock kept one; the entry point removes a
    // dead run's lock, so with other timings two Chromiums would have shared the profile.
    let _profile_lock = match &v.profile {
        Some(p) => Some(profile_lock(p)?),
        None => None,
    };
    if let Some(p) = &v.profile {
        if let Some(other) = profile_in_use(p) {
            return Err(Error::Cli(format!(
                "browser: profile {p:?} is in use by the running browser '{other}'; stop it first \
                 (kern rm -f {other}) or name another profile"
            )));
        }
    }
    let argv = run_argv(
        v,
        port,
        desktop.as_ref().map(|(p, pw)| (*p, pw.as_str())),
        v6,
        ca.as_deref(),
    );
    let (code, _out, err) = kern(&argv)?;
    // WHAT `kern run` SAID GOES TO THE CALLER, a success included: its warnings are about this
    // browser. MEASURED on a host without passt: the box had no outbound network, `kern run` warned
    // so, and `kern browser` printed "is up" alone, the warning dropped. stderr, so `--json` keeps
    // stdout to the one object the SDKs read.
    eprint!("{err}");
    if code != 0 {
        return Ok(code);
    }
    // READY WHEN THE ENTRY POINT SAYS SO, which it does once DevTools answers; a box that ended
    // first is reported with its log, which says why (no user namespace, Chromium's own words).
    let logs = vec!["logs".to_string(), v.name.clone()];
    loop {
        let (_, out, lerr) = kern(&logs)?;
        if out.contains(READY_LINE) {
            // A DETACHED BOX'S WARNINGS ARE IN ITS LOG, not on `kern run -d`'s stderr: MEASURED on a
            // host without passt, "no outbound" was there and nowhere the caller looked. Said here.
            for line in warnings(&out).chain(warnings(&lerr)) {
                eprintln!("{line}");
            }
            break;
        }
        let running = crate::registry::find(&v.name).is_some();
        if !running || t0.elapsed() > READY_WITHIN {
            eprintln!(
                "kern browser: '{}' did not become ready{}; its log:",
                v.name,
                if running {
                    " in 60 s"
                } else {
                    " (the box ended)"
                }
            );
            eprint!("{out}{lerr}");
            return Ok(1);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let version = http_get(port, "/json/version").unwrap_or_default();
    // THE DESKTOP'S .localhost NAME: kern's local router (the one `compose up` starts) forwards
    // `6080.NAME.kern.localhost` to the desktop's published port, over HTTPS once `kern proxy trust`
    // made its certificate authority. Started here as compose starts it; it leaves by itself a few
    // seconds after the last box with a published port.
    let tls = if desktop.is_some() {
        let _ = crate::localrouter::ensure();
        crate::localrouter::running_tls_port()
    } else {
        None
    };
    let up = Up {
        cdp: format!("http://127.0.0.1:{port}"),
        ws: json_field(&version, "webSocketDebuggerUrl").unwrap_or_default(),
        desktop: desktop.as_ref().map(|(p, pw)| desktop_url(*p, pw)),
        desktop_https: desktop
            .as_ref()
            .and_then(|(_, pw)| desktop_https_url(&v.name, pw, tls)),
        profile: v.profile.clone(),
        ms: t0.elapsed().as_millis(),
    };
    save_record(
        &v.name,
        &Record {
            port,
            desktop: desktop.clone(),
            profile: v.profile.clone(),
        },
    );
    print_up(v, &up);
    Ok(0)
}

fn print_up(v: &Verb, up: &Up) {
    if v.json {
        println!(
            "{{\"name\":{},\"cdp\":{},\"ws\":{},\"desktop\":{},\"desktop_https\":{},\"profile\":{},\"ready_ms\":{}}}",
            kern_common::json_str(&v.name),
            kern_common::json_str(&up.cdp),
            kern_common::json_str(&up.ws),
            up.desktop
                .as_deref()
                .map_or_else(|| "null".to_string(), kern_common::json_str),
            up.desktop_https
                .as_deref()
                .map_or_else(|| "null".to_string(), kern_common::json_str),
            up.profile
                .as_deref()
                .map_or_else(|| "null".to_string(), kern_common::json_str),
            up.ms
        );
        return;
    }
    println!("kern browser '{}' is up in {} ms", v.name, up.ms);
    println!("  DevTools   {}", up.cdp);
    println!("  WebSocket  {}", up.ws);
    match (&up.desktop_https, &up.desktop) {
        (Some(h), Some(d)) => {
            println!("  Desktop    {h}");
            println!("             {d}");
        }
        (None, Some(d)) => {
            println!("  Desktop    {d}");
            println!("             (`kern proxy trust` once gives it an https://NAME.kern.localhost address)");
        }
        _ => {}
    }
    if let Some(p) = &up.profile {
        println!(
            "  Profile    {p} (cookies and logins kept in the volume {})",
            profile_volume(p)
        );
    }
    println!("  Playwright chromium.connectOverCDP(\"{}\")", up.cdp);
    if up.profile.is_some() {
        // A STOP LETS CHROMIUM WRITE THE PROFILE (the image asks it to close); `rm -f` kills, and
        // what it had not written yet (it writes cookies about every 30 s) is lost.
        println!("  Stop       kern stop {0} && kern rm {0}", v.name);
    } else {
        println!("  Stop       kern rm -f {}", v.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flags_parse_and_a_wrong_shape_is_refused() {
        let v = parse(&[
            "web",
            "https://example.com",
            "--desktop",
            "--memory",
            "1g",
            "--json",
        ])
        .expect("parses");
        assert_eq!(v.name, "web");
        assert_eq!(v.url.as_deref(), Some("https://example.com"));
        assert!(v.desktop && v.json);
        assert_eq!(v.memory.as_deref(), Some("1g"));
        assert!(parse(&[]).is_err());
        assert!(parse(&["web", "--port", "0"]).is_err());
        assert!(parse(&["web", "--port", "70000"]).is_err());
        assert!(parse(&["web", "--size", "big"]).is_err());
        assert!(parse(&["web", "--size", "0x0"]).is_err());
        assert!(parse(&["web", "--egress-allow", ""]).is_err());
        assert!(parse(&["web", "--egress-allow", " , "]).is_err());
        assert!(parse(&["web", "--desktop-port", "6080"]).is_err());
        assert!(parse(&["web", "--frobnicate"]).is_err());
        assert!(parse(&["web", "u1", "u2"]).is_err());
    }

    #[test]
    fn the_box_gets_the_posture_and_loopback_ports_only() {
        let v = parse(&[
            "web",
            "https://example.com",
            "--egress-allow",
            "example.com",
            "--image",
            "img:1",
        ])
        .expect("parses");
        let a = run_argv(&v, 40001, Some((40002, "pw")), true, None);
        let s = a.join(" ");
        assert!(s.starts_with("run -d --name web "));
        assert!(s.contains("--security-opt nested-userns"));
        assert!(s.contains("--security-opt no-new-privileges"));
        assert!(s.contains("--cap-drop ALL"));
        assert!(s.contains("--ro"));
        assert!(s.contains("--memory 2g"));
        assert!(s.contains("-p 127.0.0.1:40001:9222"));
        assert!(s.contains("-p 127.0.0.1:40002:6080"));
        assert!(
            s.contains("KERN_BROWSER_ALLOW_ORIGINS=http://127.0.0.1:40001,http://localhost:40001,http://[::1]:40001")
        );
        assert!(s.contains("KERN_BROWSER_VNC_PASSWORD=pw"));
        assert!(s.contains("--egress-allow example.com"));
        assert!(s.ends_with("img:1 https://example.com"));
        // Every published port is on the loopback.
        let ports: Vec<&String> = a
            .iter()
            .zip(a.iter().skip(1))
            .filter(|(f, _)| *f == "-p")
            .map(|(_, p)| p)
            .collect();
        assert_eq!(ports.len(), 4);
        assert!(ports
            .iter()
            .all(|p| p.starts_with("127.0.0.1:") || p.starts_with("[::1]:")));
        // Without IPv6, the IPv4 loopback alone.
        let a4 = run_argv(&v, 40001, Some((40002, "pw")), false, None).join(" ");
        assert!(!a4.contains("[::1]") && a4.contains("-p 127.0.0.1:40001:9222"));
    }

    #[test]
    fn the_websocket_url_is_read_from_devtools_answer() {
        let j = "{\n   \"Browser\": \"Chrome/156\",\n   \"webSocketDebuggerUrl\": \"ws://127.0.0.1:4/devtools/browser/ab-12\"\n}";
        assert_eq!(
            json_field(j, "webSocketDebuggerUrl").as_deref(),
            Some("ws://127.0.0.1:4/devtools/browser/ab-12")
        );
        assert_eq!(json_field(j, "missing"), None);
    }

    #[test]
    fn a_release_runs_its_own_image_and_any_other_build_latest() {
        assert_eq!(
            default_image("0.63.0"),
            "ghcr.io/getkern/kern-browser:0.63.0"
        );
        assert_eq!(
            default_image("v0.62.0-5-ge60e2ca8"),
            "ghcr.io/getkern/kern-browser:latest"
        );
        assert_eq!(
            default_image("0.0.0-dirty"),
            "ghcr.io/getkern/kern-browser:latest"
        );
        assert_eq!(default_image("1..2"), "ghcr.io/getkern/kern-browser:latest");
        assert_eq!(
            default_image("0.0.0"),
            "ghcr.io/getkern/kern-browser:latest"
        );
    }

    #[test]
    fn an_answer_is_complete_at_its_content_length() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type:application/json\r\nContent-Length:5\r\n\r\n";
        let mut a = head.to_vec();
        assert_eq!(complete_body(&a), None);
        a.extend_from_slice(b"{\"a\"");
        assert_eq!(complete_body(&a), None);
        a.push(b'}');
        assert_eq!(complete_body(&a), Some(Some("{\"a\"}".to_string())));
        let nf = b"HTTP/1.1 404 Not Found\r\nContent-Length:0\r\n\r\n";
        assert_eq!(complete_body(nf), Some(None));
    }

    #[test]
    fn kerns_warnings_are_picked_from_a_box_log() {
        let log = "kern: warning: box 'b': no outbound - pasta (passt) is not installed\n\
                   kern-browser: ready, DevTools on port 9222\n\
                   a page said kern: warning: in the middle\n";
        let w: Vec<&str> = warnings(log).collect();
        assert_eq!(
            w,
            vec!["kern: warning: box 'b': no outbound - pasta (passt) is not installed"]
        );
    }

    #[test]
    fn a_record_reads_back_as_written_and_ls_parses() {
        let r = Record {
            port: 4001,
            desktop: Some((4002, "abc".into())),
            profile: Some("work".into()),
        };
        assert_eq!(Record::parse(&r.render()), Some(r));
        let plain = Record {
            port: 7,
            desktop: None,
            profile: None,
        };
        assert_eq!(Record::parse(&plain.render()), Some(plain));
        assert_eq!(Record::parse("garbage"), None);
        let v = parse(&["ls", "--json"]).expect("parses");
        assert!(v.list && v.json);
        assert!(parse(&["ls", "--desktop"]).is_err());
    }

    #[test]
    fn the_desktops_https_name_is_the_routers() {
        assert_eq!(
            desktop_https_url("web", "pw", Some(8443)).as_deref(),
            Some("https://6080.web.kern.localhost:8443/vnc.html?autoconnect=1&resize=scale&path=websockify%3Ftoken%3Dpw&password=pw")
        );
        assert_eq!(
            desktop_https_url("web", "pw", Some(443)).as_deref(),
            Some("https://6080.web.kern.localhost/vnc.html?autoconnect=1&resize=scale&path=websockify%3Ftoken%3Dpw&password=pw")
        );
        assert_eq!(desktop_https_url("web", "pw", None), None);
        assert_eq!(desktop_https_url("a.b", "pw", Some(8443)), None);
    }

    #[test]
    fn a_profile_is_a_volume_and_a_ca_is_certificates_only() {
        assert!(profile_name_ok("work") && profile_name_ok("a.b-c_1"));
        assert!(!profile_name_ok("") && !profile_name_ok("../x") && !profile_name_ok("-x"));
        assert!(!profile_name_ok(&"a".repeat(65)) && !profile_name_ok("a/b"));
        assert!(parse(&["web", "--profile", "../etc"]).is_err());
        let v = parse(&["web", "--profile", "work", "--image", "i"]).expect("parses");
        let a = run_argv(&v, 1, None, false, Some("Q0E=")).join(" ");
        assert!(a.contains("-v kern-browser-profile-work:/profile"), "{a}");
        assert!(a.contains("KERN_BROWSER_PROFILE=/profile"));
        assert!(a.contains("--label kern.browser.profile=work"));
        assert!(a.contains("KERN_BROWSER_CA=Q0E="));
        let dir = std::env::temp_dir().join(format!("kern-ca-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let cert = dir.join("ca.pem");
        std::fs::write(
            &cert,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write");
        let key = dir.join("key.pem");
        std::fs::write(&key, "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n").expect("write");
        let junk = dir.join("junk.txt");
        std::fs::write(&junk, "hello").expect("write");
        let path = |p: &std::path::Path| p.to_string_lossy().into_owned();
        assert!(read_ca(&[path(&cert)]).expect("a certificate").is_some());
        assert!(
            read_ca(&[path(&key)]).is_err(),
            "a private key must be refused"
        );
        assert!(read_ca(&[path(&junk)]).is_err());
        assert!(read_ca(&[]).expect("none").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ON A MAC, A --ca FILE OUTSIDE THE SHARED HOME IS NAMED AS SUCH: MEASURED before, "No such file
    /// or directory" for a file that was there on the Mac. A missing file off a Mac stays the OS's
    /// own error.
    #[test]
    fn a_ca_outside_the_macs_shared_home_says_so() {
        let _g = crate::env_guard();
        let before = crate::global_env("KERN_HOST_SHARED");
        let missing = format!("/tmp/kern-ca-missing-{}.pem", std::process::id());
        crate::unset_global_env("KERN_HOST_SHARED");
        let linux = format!("{:?}", read_ca(std::slice::from_ref(&missing)).err());
        crate::set_global_env("KERN_HOST_SHARED", "/Users/u");
        let mac = format!("{:?}", read_ca(std::slice::from_ref(&missing)).err());
        let under_home = format!("{:?}", read_ca(&["/Users/u/missing.pem".to_string()]).err());
        match before {
            Some(v) => crate::set_global_env("KERN_HOST_SHARED", v),
            None => crate::unset_global_env("KERN_HOST_SHARED"),
        }
        assert!(
            mac.contains("outside what kern's VM shares with it (/Users/u)"),
            "{mac}"
        );
        assert!(!linux.contains("outside"), "{linux}");
        assert!(!under_home.contains("outside"), "{under_home}");
    }

    /// A bundle larger than one environment value goes in parts, each under the kernel's 128 KiB, and
    /// the parts join back to the whole; `/dev/zero` and a directory are refused without reading.
    #[test]
    fn a_large_bundle_goes_in_parts_and_a_device_is_refused() {
        let b64 = "A".repeat(250_001);
        let parts = ca_env(&b64);
        assert_eq!(parts.len(), 3);
        assert!(
            parts[0].starts_with("KERN_BROWSER_CA=") && parts[2].starts_with("KERN_BROWSER_CA_2=")
        );
        assert!(parts.iter().all(|p| p.len() < 128 * 1024));
        let joined: String = parts
            .iter()
            .map(|p| p.split_once('=').map(|(_, v)| v).unwrap_or(""))
            .collect();
        assert_eq!(joined, b64);
        assert!(read_ca(&["/dev/zero".to_string()]).is_err());
        assert!(read_ca(&["/".to_string()]).is_err());
    }

    #[test]
    fn a_password_is_24_hex_digits() {
        let p = password().expect("urandom");
        assert_eq!(p.len(), 24);
        assert!(p.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(p, password().expect("urandom"));
    }
}
