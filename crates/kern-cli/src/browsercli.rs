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
use std::io::{IsTerminal, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The image, unless `--image` or `KERN_BROWSER_IMAGE` names another.
const IMAGE_REPO: &str = "ghcr.io/getkern/kern-browser";

/// The memory cap unless `--memory` is given: Chromium with a few tabs, measured at 240 MB for one
/// page with the desktop, and room for a heavy one.
const DEFAULT_MEMORY: &str = "2g";
/// The box's task cap when `--pids-limit` is not given. TASKS, NOT PROCESSES: a cgroup counts every
/// thread. MEASURED: 152 for the browser, about 11 a tab; with 1024 a session of about 50 heavy tabs
/// hit the cap, Chromium's zygote could not fork and died, and the browser stayed up answering
/// DevTools with no renderer left. 8192 is about 700 tabs, past what 2 GiB holds, so memory, which
/// says so by name, is the limit met first; it still stops a fork bomb.
const DEFAULT_PIDS_LIMIT: u64 = 8192;

/// How long the browser has to answer on its DevTools port once the box is up.
const READY_WITHIN: Duration = Duration::from_secs(60);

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
    "--label",
    "kern.browser=1",
    "-e",
    "HOME=/tmp",
];

/// What `kern browser` was asked to do.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Action {
    /// `kern browser NAME [URL]`: start one.
    #[default]
    Start,
    /// `kern browser ls`: the running browsers and their URLs, then those that ended by themselves.
    List,
    /// `kern browser rm NAME...`: end and remove, a profile written first.
    Rm(Vec<String>),
    /// `kern browser` with no name: one window, the browser and a chat to tell an agent what to do
    /// (see `browserchat.rs`).
    Chat,
    /// `kern browser profile ls`: the kept profiles and who uses them.
    ProfileLs,
    /// `kern browser profile copy SRC DST`: a new profile from an existing one.
    ProfileCopy(String, String),
    /// `kern browser profile rm NAME...`: delete kept profiles.
    ProfileRm(Vec<String>),
    /// `kern browser __watch ...`: the process `--close-with` leaves behind (see [`watch`]).
    Watch(Watch),
    /// `kern browser stop`: Kern Browser (the chat window's service) ends, its browser with it.
    Stop,
    /// `kern browser __follow`: held open by kern.exe while Kern Browser runs (see
    /// `browserservice::follow`).
    Follow,
}

/// What `--close-with` hands its watcher: the browser, its box and the process it lives as long as,
/// each by pid AND kernel start time, so a pid reused meanwhile is never taken for either.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Watch {
    name: String,
    owner: (i32, u64),
    boxed: (i32, u64),
}

/// `kern browser NAME [URL] [flags]`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Verb {
    pub name: String,
    pub url: Option<String>,
    pub desktop: bool,
    /// `--open`: the desktop (implied), opened in this machine's own browser once it is up.
    pub open: bool,
    /// `kern browser --launcher`: put Kern Browser in the desktop's applications (an icon).
    pub launcher: bool,
    /// `kern browser --foreground`: Kern Browser in this terminal until Ctrl-C, not as a service.
    pub foreground: bool,
    /// `kern browser --downloads DIR|off`: where Kern Browser saves what its browser downloads.
    pub downloads: Option<String>,
    pub image: Option<String>,
    pub memory: Option<String>,
    pub cpus: Option<String>,
    /// `--pids-limit N`: the box's task cap (threads count), [`DEFAULT_PIDS_LIMIT`] when not given.
    pub pids_limit: Option<u64>,
    pub network: Option<String>,
    pub egress_allow: Vec<String>,
    pub env: Vec<String>,
    pub volumes: Vec<String>,
    pub port: Option<u16>,
    pub desktop_port: Option<u16>,
    pub size: Option<String>,
    pub json: bool,
    pub action: Action,
    /// `--profile NAME`: cookies and logins kept in the volume `kern-browser-profile-NAME`.
    pub profile: Option<String>,
    /// `--profile-readonly`: start from a copy of the profile; nothing is written back.
    pub profile_readonly: bool,
    /// `--desktop-ttl DURATION`: the desktop's links stop working after this many seconds.
    pub desktop_ttl: Option<u64>,
    /// `--ca FILE` (repeatable): certificate authorities Chromium trusts besides its own.
    pub ca: Vec<String>,
    /// `--close-with PID`: the browser is removed when that process ends, however it ends.
    pub close_with: Option<i32>,
    /// `--allow-origin ORIGIN` (repeatable): a loopback page allowed to open the DevTools WebSocket,
    /// besides the DevTools address itself. `kern browser` with no name passes its chat page's.
    pub allow_origins: Vec<String>,
}

/// `http://127.0.0.1:PORT` or `http://localhost:PORT`, and nothing else: an origin given DevTools
/// can drive the browser, so only a page on this host's loopback may be one.
fn loopback_origin(s: &str) -> bool {
    let Some(rest) = s
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| s.strip_prefix("http://localhost:"))
    else {
        return false;
    };
    rest.parse::<u16>().is_ok_and(|p| p > 0)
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
    "browser [URL] [--egress-allow HOST]... [--profile P] [--foreground] (one window: the browser and a \
     chat; it keeps running until ⏻ or `browser stop`) | browser stop | browser ls [--json] | browser rm NAME... | browser profile ls [--json] | browser profile copy SRC \
     DST | browser profile rm NAME... | browser NAME [URL] [--desktop] [--open] [--desktop-ttl DURATION] \
     [--profile P [--profile-readonly]] [--ca FILE]... [--image I] [--memory M] [--cpus N] [--pids-limit N] \
     [--network MODE] [--egress-allow HOST]... [-e K=V]... [-v SRC:DST]... [--port P] \
     [--desktop-port P] [--size WxH] [--close-with PID] [--allow-origin ORIGIN] [--json]";

/// `NAME...` after `browser rm` or `browser profile rm`: names, no flags, at least one.
fn names_after(rest: &[&str], what: &str, profiles: bool) -> Result<Vec<String>, Error> {
    if rest.is_empty() {
        return Err(Error::Cli(format!(
            "{what} needs a name; usage: kern {USAGE}"
        )));
    }
    rest.iter()
        .map(|n| {
            if n.starts_with('-') {
                Err(Error::Cli(format!(
                    "{what}: unknown flag {n:?}; usage: kern {USAGE}"
                )))
            } else if profiles && !profile_name_ok(n) {
                Err(Error::Cli(format!("{what}: {n:?} is not a profile's name")))
            } else {
                Ok((*n).to_string())
            }
        })
        .collect()
}

/// `browser rm ...` and `browser profile ...`; `None` for a start or `ls`.
fn parse_verb_words(rest: &[&str]) -> Option<Result<Verb, Error>> {
    let tail = |from: usize| rest.get(from..).unwrap_or_default();
    let action = match (rest.first().copied(), rest.get(1).copied()) {
        (Some("rm"), _) => names_after(tail(1), "browser rm", false).map(Action::Rm),
        (Some("profile"), Some("ls")) => {
            let json = match tail(2) {
                [] => false,
                ["--json"] => true,
                _ => {
                    return Some(Err(Error::Cli(format!(
                        "browser profile ls takes --json only; usage: kern {USAGE}"
                    ))))
                }
            };
            return Some(Ok(Verb {
                action: Action::ProfileLs,
                json,
                ..Verb::default()
            }));
        }
        (Some("profile"), Some("copy")) => match names_after(tail(2), "browser profile copy", true)
        {
            Ok(n) => match n.as_slice() {
                [a, b] if a != b => Ok(Action::ProfileCopy(a.clone(), b.clone())),
                [_, _] => Err(Error::Cli(
                    "browser profile copy: SRC and DST are the same".into(),
                )),
                _ => Err(Error::Cli(format!(
                    "browser profile copy takes SRC and DST; usage: kern {USAGE}"
                ))),
            },
            Err(e) => Err(e),
        },
        (Some("profile"), Some("rm")) => {
            names_after(tail(2), "browser profile rm", true).map(Action::ProfileRm)
        }
        (Some(WATCH_WORD), _) => parse_watch(tail(1)).map(Action::Watch),
        (Some("stop"), _) if rest.len() == 1 => Ok(Action::Stop),
        (Some("stop"), _) => Err(Error::Cli(format!(
            "browser stop takes nothing else; usage: kern {USAGE}"
        ))),
        (Some(FOLLOW_WORD), _) if rest.len() == 1 => Ok(Action::Follow),
        (Some("profile"), _) => Err(Error::Cli(format!(
            "browser profile ls | copy SRC DST | rm NAME...; usage: kern {USAGE}"
        ))),
        _ => return None,
    };
    Some(action.map(|action| Verb {
        action,
        ..Verb::default()
    }))
}

/// The hidden word of the watcher `--close-with` starts: `kern browser __watch NAME OWNER_PID
/// OWNER_START BOX_PID BOX_START`. Not a name a browser can take, as `ls` is not.
const WATCH_WORD: &str = "__watch";

/// The hidden word kern.exe holds Kern Browser's distro up with: `kern browser __follow`.
pub(crate) const FOLLOW_WORD: &str = "__follow";

fn parse_watch(rest: &[&str]) -> Result<Watch, Error> {
    let bad = || Error::Cli("browser __watch: internal; started by --close-with".into());
    let [name, op, os, bp, bs] = rest else {
        return Err(bad());
    };
    let pid = |s: &str| s.parse::<i32>().ok().filter(|p| *p > 0).ok_or_else(bad);
    let st = |s: &str| s.parse::<u64>().map_err(|_| bad());
    Ok(Watch {
        name: (*name).to_string(),
        owner: (pid(op)?, st(os)?),
        boxed: (pid(bp)?, st(bs)?),
    })
}

/// Parse `rest` (what follows `browser`).
pub fn parse(rest: &[&str]) -> Result<Verb, Error> {
    // `rm` and `profile` are verbs, as `ls` is: a browser cannot be named after one.
    if let Some(v) = parse_verb_words(rest) {
        return v;
    }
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
            "--launcher" => v.launcher = true,
            "--foreground" => v.foreground = true,
            "--downloads" => v.downloads = Some(value(&mut i, a)?),
            "--open" => {
                v.open = true;
                v.desktop = true;
            }
            "--json" => v.json = true,
            "--allow-origin" => {
                let o = value(&mut i, a)?;
                if !loopback_origin(&o) {
                    return Err(Error::Cli(format!(
                        "browser: --allow-origin {o:?}: only http://127.0.0.1:PORT or \
                         http://localhost:PORT, a page on this host's loopback"
                    )));
                }
                v.allow_origins.push(o);
            }
            "--image" => v.image = Some(value(&mut i, a)?),
            "--memory" | "-m" => v.memory = Some(value(&mut i, a)?),
            "--cpus" => v.cpus = Some(value(&mut i, a)?),
            // `kern run`'s rule: at least 2. Reaching it ends the browser, which says so by name.
            "--pids-limit" => {
                let s = value(&mut i, a)?;
                v.pids_limit =
                    Some(s.parse::<u64>().ok().filter(|n| *n >= 2).ok_or_else(|| {
                        Error::Cli(format!(
                        "browser: --pids-limit {s:?} is not a task cap (a whole number, 2 or more)"
                    ))
                    })?);
            }
            "--network" | "--net" => v.network = Some(value(&mut i, a)?),
            "--egress-allow" => {
                let h = value(&mut i, a)?;
                // Refused here, by `kern run`'s own rule, before anything starts.
                crate::cli::egress_allow_hosts(&h)?;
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
            "--close-with" => {
                let s = value(&mut i, a)?;
                v.close_with = Some(s.parse::<i32>().ok().filter(|p| *p > 0).ok_or_else(|| {
                    Error::Cli(format!("browser: --close-with {s:?} is not a process id"))
                })?);
            }
            "--profile-readonly" => v.profile_readonly = true,
            "--desktop-ttl" => {
                let d = value(&mut i, a)?;
                v.desktop_ttl = Some(
                    crate::cli::secs_or_duration(&d)
                        .filter(|s| *s > 0)
                        .ok_or_else(|| {
                            Error::Cli(format!(
                                "browser: --desktop-ttl {d:?} is not a duration (30m, 2h, 90s, or seconds)"
                            ))
                        })?,
                );
            }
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
            // A URL FIRST is the chat window's start page (`kern browser https://...`), not a name.
            w if v.name.is_empty() && v.url.is_none() && w.contains("://") => {
                v.url = Some(w.to_string());
            }
            w if v.name.is_empty() && v.url.is_none() => v.name = w.to_string(),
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
        let only_json = Verb {
            name: v.name.clone(),
            json: v.json,
            ..Verb::default()
        };
        if v != only_json {
            return Err(Error::Cli(format!(
                "browser ls takes --json only; usage: kern {USAGE}"
            )));
        }
        v.action = Action::List;
        return Ok(v);
    }
    // NO NAME: the window with the browser and the chat. What a person types first, so it needs
    // nothing else; the flags that shape the browser itself still apply.
    if v.name.is_empty() {
        if v.desktop_port.is_some() || v.port.is_some() || v.close_with.is_some() || v.json {
            return Err(Error::Cli(format!(
                "browser: with no name kern opens its own window; --port, --desktop-port, \
                 --close-with and --json need a named browser; usage: kern {USAGE}"
            )));
        }
        v.name = crate::browserchat::CHAT_BROWSER.to_string();
        v.action = Action::Chat;
        return Ok(v);
    }
    if v.foreground {
        return Err(Error::Cli(
            "browser: --foreground is for Kern Browser (no name); a named browser runs detached"
                .into(),
        ));
    }
    if v.desktop_port.is_some() && !v.desktop {
        return Err(Error::Cli(
            "browser: --desktop-port without --desktop: there is no desktop to publish".into(),
        ));
    }
    if v.desktop_ttl.is_some() && !v.desktop {
        return Err(Error::Cli(
            "browser: --desktop-ttl without --desktop: there is no desktop to expire".into(),
        ));
    }
    if v.profile_readonly && v.profile.is_none() {
        return Err(Error::Cli(
            "browser: --profile-readonly without --profile: name the profile to start from".into(),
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

/// The desktop a browser was started with: its port and its two passwords.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Desktop {
    port: u16,
    /// Watches, types and clicks.
    pw: String,
    /// Watches only (the box's second x11vnc, `-viewonly`). `None` in a record of a kern from before
    /// the view-only desktop.
    view_pw: Option<String>,
}

/// The `kern run` argv of a browser box.
fn run_argv(
    v: &Verb,
    port: u16,
    desktop: Option<&Desktop>,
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
    a.extend([
        "--pids-limit".into(),
        v.pids_limit.unwrap_or(DEFAULT_PIDS_LIMIT).to_string(),
    ]);
    if let Some(c) = &v.cpus {
        a.extend(["--cpus".into(), c.clone()]);
    }
    // A BROWSER GIVES WAY TO THE PERSON'S OWN PROGRAMS: a fifth of a normal box's share when the CPU
    // is contended, all of it when it is free.
    a.extend(["--cpu-weight".into(), BROWSER_CPU_WEIGHT.to_string()]);
    if let Some(n) = &v.network {
        a.extend(["--network".into(), n.clone()]);
    }
    for h in &v.egress_allow {
        a.extend(["--egress-allow".into(), h.clone()]);
    }
    let mut origins = format!("http://127.0.0.1:{port},http://localhost:{port}");
    for o in &v.allow_origins {
        origins.push(',');
        origins.push_str(o);
    }
    publish(&mut a, port, 9222, v6);
    if v6 {
        origins.push_str(&format!(",http://[::1]:{port}"));
    }
    a.extend(["-e".into(), format!("KERN_BROWSER_ALLOW_ORIGINS={origins}")]);
    if let Some(d) = desktop {
        publish(&mut a, d.port, 6080, v6);
        // `localhost` FOR THE IPv6 LOOPBACK TOO, in this box only. x11vnc's `-localhost` also asks
        // for `localhost` as an IPv6 address at its start; a box's hosts file names `::1` only as
        // `ip6-localhost` (kern's rule for every box, see `setup_etc_identity`), so the question
        // went to the network's DNS. MEASURED 14/12: on a router that does not answer it, 10.0 s
        // (two 5 s timeouts) before the desktop took its first connection, every cold start; with
        // the line, 0 ms. The browser box runs no `wget localhost` check the rule protects.
        a.extend([
            "--add-host".into(),
            "localhost:::1".into(),
            "-e".into(),
            "KERN_BROWSER_DESKTOP=1".into(),
            "-e".into(),
            format!("KERN_BROWSER_VNC_PASSWORD={}", d.pw),
        ]);
        if let Some(vpw) = &d.view_pw {
            a.extend(["-e".into(), format!("KERN_BROWSER_VNC_VIEW_PASSWORD={vpw}")]);
        }
        if let Some(ttl) = v.desktop_ttl {
            a.extend(["-e".into(), format!("KERN_BROWSER_DESKTOP_TTL={ttl}")]);
        }
    }
    if let Some(s) = &v.size {
        a.extend(["-e".into(), format!("KERN_BROWSER_SIZE={s}")]);
    }
    if let Some(p) = &v.profile {
        if v.profile_readonly {
            // READ, NOT WRITTEN: mounted read-only and copied into the box's /tmp by the entry point.
            a.extend([
                "-v".into(),
                format!("{}:/profile-src:ro", profile_volume(p)),
                "-e".into(),
                "KERN_BROWSER_PROFILE_FROM=/profile-src".into(),
                "--label".into(),
                format!("kern.browser.profile={p}"),
                "--label".into(),
                format!("{READONLY_LABEL}=1"),
            ]);
        } else {
            a.extend([
                "-v".into(),
                format!("{}:/profile", profile_volume(p)),
                "-e".into(),
                "KERN_BROWSER_PROFILE=/profile".into(),
                "--label".into(),
                format!("kern.browser.profile={p}"),
            ]);
        }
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
    // COMPOSITED BY THE CPU, NOT BY SWIFTSHADER'S EMULATED GPU (the desktop has no GPU). MEASURED
    // 19/12, a news site full of ads on a 1920x1152 desktop: 10.2 cores, 1.03 with this flag; left
    // open, it had taken 8.5 cores of its owner's computer for 2 h 40 min. WebGL still draws with
    // SwiftShader (both versions, checked by their pixels) and a WebGL demo ran at 32.7 frames per
    // second, 20.3 without. Here, not only in the image's entry point: an image pulled before has it
    // too.
    if desktop.is_some() {
        a.push(SOFTWARE_COMPOSITING.into());
    }
    if let Some(u) = &v.url {
        a.push(u.clone());
    }
    a
}

/// The browser box's cgroup `cpu.weight` (100 = a normal box's share).
const BROWSER_CPU_WEIGHT: u32 = 20;

/// Chromium's flag that composites the desktop's frames on the CPU (see [`run_argv`]).
const SOFTWARE_COMPOSITING: &str = "--disable-gpu-compositing";

/// `-p` for `inner` on this host's loopback at `host`: 127.0.0.1, and ::1 too when it has one.
fn publish(a: &mut Vec<String>, host: u16, inner: u16, v6: bool) {
    a.extend(["-p".into(), format!("127.0.0.1:{host}:{inner}")]);
    if v6 {
        a.extend(["-p".into(), format!("[::1]:{host}:{inner}")]);
    }
}

/// Run this binary with `argv`; `(exit code, stdout, stderr)`. The `kern run -d` it is used for
/// returns once the box is up, so its pipes close.
/// A command that runs this kern again. A binary replaced while this process runs (an update) has
/// a path that names nothing (`... (deleted)`), and running it failed: MEASURED 19/12, Kern
/// Browser's watcher could not remove its browser after an update, Chromium ran on, and `kern
/// browser stop` waited 20 s. `/proc/self/exe` still runs this same image; it is named `kern`, as
/// the name decides who answers (`kern` or the docker shim).
pub(crate) fn kern_command() -> Result<Command, Error> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe()
        .map_err(|e| Error::Sandbox(format!("locating this kern binary: {e}")))?;
    if exe.is_file() {
        return Ok(Command::new(exe));
    }
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg0("kern");
    Ok(cmd)
}

fn kern(argv: &[String]) -> Result<(i32, String, String), Error> {
    let out = kern_command()?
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

/// Whether `img` is in the image cache whole, as `kern images` lists it: two `stat`s, no process.
fn image_here(img: &str) -> bool {
    let cache = crate::commands::cache_dir();
    crate::commands::image_present(&cache, &crate::commands::cache_entry_for(&cache, img))
}

/// `kern pull img` with this command's stderr, so its progress is seen as it happens. Its stdout
/// (the lines about running the image in a box) is dropped, so a `--json` caller's stdout stays one
/// object. NOT `-q`: that silences the progress too. The exit code.
fn kern_pull_in_sight(img: &str) -> Result<i32, Error> {
    let status = kern_command()?
        .args(["pull", img])
        // PLAIN LINES WHEN THE CALLER IS NOT A TERMINAL, unless it chose a mode: an agent starts
        // `kern browser` from a tool with its stderr in a pipe, and a minute of nothing there
        // reads as a hang. A terminal keeps the line redrawn in place.
        .envs(
            (crate::global_env("KERN_PROGRESS").is_none() && !std::io::stderr().is_terminal())
                .then_some(("KERN_PROGRESS", "plain")),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(|e| Error::Sandbox(format!("browser: running kern pull {img}: {e}")))?;
    Ok(status.code().unwrap_or(1))
}

/// `GET path` on 127.0.0.1:`port`, the body, within a second.
///
/// READ TO `Content-Length`, NOT TO THE END. MEASURED against Chromium 156's DevTools server: an
/// HTTP/1.0 request is closed with no answer, and HTTP/1.1 with `Connection: close` is answered and
/// then held open, so reading to EOF waited for the timeout and `read_to_string` threw the answer
/// away with it. The answer carries `Content-Length` (written `Content-Length:444`).
pub(crate) fn http_get(port: u16, path: &str) -> Option<String> {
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

/// The browser's DevTools WebSocket in its `/json/version` answer; empty when it does not say.
fn ws_of(version: &str) -> String {
    kern_common::json::parse(version)
        .ok()
        .and_then(|j| j.get("webSocketDebuggerUrl")?.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// The lines of a box's log that are kern's own warnings about it.
fn warnings(log: &str) -> impl Iterator<Item = &str> {
    log.lines().filter(|l| l.starts_with("kern: warning:"))
}

/// The label a browser started with `--profile-readonly` carries besides `kern.browser.profile`.
const READONLY_LABEL: &str = "kern.browser.profile-readonly";

/// Seconds since the epoch, for a desktop's expiry.
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What a running browser is reached by.
struct Up {
    cdp: String,
    ws: String,
    desktop: Option<String>,
    /// The desktop at its `.localhost` name over HTTPS, when `kern proxy trust` turned that on.
    desktop_https: Option<String>,
    /// The desktop to watch only (`-viewonly` on the box's side), and its HTTPS name.
    desktop_view: Option<String>,
    desktop_view_https: Option<String>,
    /// When the desktop's links stop working (`--desktop-ttl`), in seconds since the epoch.
    desktop_expires: Option<u64>,
    /// The kept profile it runs with (`--profile`), if any, and whether it only reads it.
    profile: Option<String>,
    profile_readonly: bool,
}

impl Up {
    /// What the browser `name`, started as `r` says, is reached by; `version` is its DevTools
    /// `/json/version` answer, `tls` the local router's HTTPS port (`localrouter::running_tls_port`).
    /// AN EXPIRED DESKTOP HAS NO LINKS: they no longer open anything (the box emptied its tokens).
    fn of(name: &str, r: &Record, version: &str, tls: Option<u16>) -> Up {
        let live = r
            .desktop
            .as_ref()
            .filter(|_| r.expires.is_none_or(|e| now_unix() < e));
        let page = |pw: &str, view: bool| desktop_page(pw, view);
        let https = |pw: &str, view: bool| desktop_https_url(name, &page(pw, view), tls);
        let http = |d: &Desktop, pw: &str, view: bool| {
            format!("http://127.0.0.1:{}/{}", d.port, page(pw, view))
        };
        Up {
            cdp: format!("http://127.0.0.1:{}", r.port),
            ws: ws_of(version),
            desktop: live.map(|d| http(d, &d.pw, false)),
            desktop_https: live.and_then(|d| https(&d.pw, false)),
            desktop_view: live.and_then(|d| d.view_pw.as_deref().map(|v| http(d, v, true))),
            desktop_view_https: live
                .and_then(|d| d.view_pw.as_deref().and_then(|v| https(v, true))),
            desktop_expires: r.desktop.as_ref().and(r.expires),
            profile: r.profile.clone(),
            profile_readonly: r.profile_readonly,
        }
    }

    /// The JSON object the SDKs read, for `ls --json` and a start's `--json` (with `ready_ms`).
    fn json(&self, name: &str, ready_ms: Option<u128>) -> String {
        let opt = |o: &Option<String>| {
            o.as_deref()
                .map_or_else(|| "null".to_string(), kern_common::json_str)
        };
        format!(
            "{{\"name\":{},\"cdp\":{},\"ws\":{},\"desktop\":{},\"desktop_https\":{},\
             \"desktop_view\":{},\"desktop_view_https\":{},\"desktop_expires\":{},\"profile\":{},\
             \"profile_readonly\":{}{}}}",
            kern_common::json_str(name),
            kern_common::json_str(&self.cdp),
            kern_common::json_str(&self.ws),
            opt(&self.desktop),
            opt(&self.desktop_https),
            opt(&self.desktop_view),
            opt(&self.desktop_view_https),
            self.desktop_expires
                .map_or_else(|| "null".to_string(), |e| e.to_string()),
            opt(&self.profile),
            self.profile_readonly,
            ready_ms.map_or_else(String::new, |ms| format!(",\"ready_ms\":{ms}"))
        )
    }
}

/// The desktop at `https://6080.NAME.kern.localhost[:PORT]/PAGE`, through kern's local router, when it
/// answers HTTPS (`kern proxy trust`, which made a certificate authority that signs names under
/// `localhost` only and put it in this user's browsers). `None` when it does not, or when the name is
/// not one the router takes.
fn desktop_https_url(name: &str, page: &str, tls_port: Option<u16>) -> Option<String> {
    let port = tls_port?;
    if !crate::localrouter::label_ok(name) {
        return None;
    }
    let at = if port == 443 {
        String::new()
    } else {
        format!(":{port}")
    };
    Some(format!("https://6080.{name}.kern.localhost{at}/{page}"))
}

/// What a browser was started with, kept so `kern browser ls` can say it again: the desktop's
/// passwords exist nowhere else kern can read back. One file per browser, mode 0600, in the
/// runtime directory's `browsers/` (authoritative: no box mounts it).
#[derive(Debug, PartialEq, Eq)]
struct Record {
    port: u16,
    desktop: Option<Desktop>,
    /// When the desktop's links stop working, in seconds since the epoch (`--desktop-ttl`).
    expires: Option<u64>,
    profile: Option<String>,
    profile_readonly: bool,
}

impl Record {
    fn render(&self) -> String {
        let mut s = format!("port={}\n", self.port);
        if let Some(d) = &self.desktop {
            s.push_str(&format!("desktop_port={}\npassword={}\n", d.port, d.pw));
            if let Some(v) = &d.view_pw {
                s.push_str(&format!("view_password={v}\n"));
            }
        }
        if let Some(e) = self.expires {
            s.push_str(&format!("expires={e}\n"));
        }
        if let Some(p) = &self.profile {
            s.push_str(&format!("profile={p}\n"));
        }
        if self.profile_readonly {
            s.push_str("profile_readonly=1\n");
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
            (Some(p), Some(pw)) => Some(Desktop {
                port: p.parse().ok()?,
                pw: pw.to_string(),
                view_pw: field("view_password").map(str::to_string),
            }),
            _ => None,
        };
        Some(Record {
            port,
            desktop,
            expires: field("expires").and_then(|e| e.parse().ok()),
            profile: field("profile").map(str::to_string),
            profile_readonly: field("profile_readonly") == Some("1"),
        })
    }
}

/// The browsers whose name passes `name_ok` that ended by themselves (the task cap, a part that
/// stopped answering, Chromium closing): the box is kept, stopped, under its name, so `kern logs NAME`
/// still says why, until `kern browser rm NAME` removes it. Each with its last exit code, sorted.
/// MEASURED: listed nowhere but `kern ps -a`, such boxes outlived a cleanup done with `kern browser
/// ls` and `rm`, and held their names (a new browser of the same name was refused).
/// Remove the browser `name` when it ended by itself (a closed laptop, a killed terminal) and was
/// never removed, so its name is free again. A running one is left alone. Whether one was removed.
pub(crate) fn forget_ended(name: &str) -> bool {
    if ended_browsers(|n| n == name).is_empty() {
        return false;
    }
    rm(&[name.to_string()]).is_ok()
}

fn ended_browsers(name_ok: impl Fn(&str) -> bool) -> Vec<(String, Option<i32>)> {
    let mut out: Vec<(String, Option<i32>)> = crate::keepbox::list_matching(name_ok)
        .into_iter()
        .filter(|k| k.labels.iter().any(|l| l == "kern.browser=1"))
        .filter(|k| crate::registry::find(&k.name).is_none())
        .map(|k| (k.name, k.meta.last_exit))
        .collect();
    out.sort();
    out
}

/// Whether an ended browser's log says the task cap was reached: by the entry point (exit 75), or by
/// kern from outside the box, which counts the refusals in the box's cgroup whatever ended it. MEASURED:
/// browsers refused at their cap ended by another part first (`socat ended`, exit 74) in 5 of 5 runs of
/// one tester's campaign, and only kern's own line named the cap there. The log's last 4 KiB: both lines
/// are written as the box ends.
fn log_says_cap(name: &str) -> bool {
    crate::commands::boxlog::newest_log(name)
        .ok()
        .flatten()
        .and_then(|p| crate::commands::boxlog::read_log_tail(&p, 4096))
        .is_some_and(|t| t.contains("pids cap was reached") || t.contains("hit its task limit"))
}

/// How an ended browser's exit reads: the task cap when its log says so, else the entry point's two
/// codes by their cause.
fn ended_how(code: Option<i32>, cap: bool) -> String {
    match code {
        Some(c) if cap => format!("ended at its task cap (exit {c})"),
        Some(75) => "ended at its task cap (exit 75)".into(),
        Some(74) => "ended when a part of it stopped answering (exit 74)".into(),
        Some(c) => format!("ended (exit {c})"),
        None => "ended".into(),
    }
}

/// Whether a box's labels (the registry's encoded field) mark it a `kern browser` box.
pub(crate) fn is_browser(labels: &str) -> bool {
    crate::commands::inspect::label_value(labels, "kern.browser").as_deref() == Some("1")
}

/// The profile a browser box uses and whether it writes it, from its labels: `(name, writes)`.
fn profile_of(labels: &str) -> Option<(String, bool)> {
    let p = crate::commands::inspect::label_value(labels, "kern.browser.profile")?;
    let reads_only = crate::commands::inspect::label_value(labels, READONLY_LABEL).is_some();
    Some((p, !reads_only))
}

/// The running browsers on profile `p`: the one that writes it (at most one), and those that only
/// read a copy of it (`--profile-readonly`).
fn profile_users(p: &str) -> (Option<String>, Vec<String>) {
    let mut writer = None;
    let mut readers = Vec::new();
    for b in crate::registry::list() {
        match profile_of(&b.labels) {
            Some((q, true)) if q == p => writer = Some(b.name),
            Some((q, false)) if q == p => readers.push(b.name),
            _ => {}
        }
    }
    readers.sort();
    (writer, readers)
}

/// Whether profile `p` has been kept (its volume exists).
pub(crate) fn profile_exists(p: &str) -> bool {
    let vol = profile_volume(p);
    crate::volume::entries_with(crate::volume::Sizes::Skip)
        .iter()
        .any(|e| e.raw == vol)
}

/// An exclusive lock on profile `p` among this user's `kern browser` commands, released when the file
/// is dropped (or the process ends). Blocks while another command on the same profile holds it.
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

/// Written whole or not at all: a temporary file beside it, renamed over it. A `kern browser ls`
/// meanwhile reads the old record or the new one, never half of one (which it would drop as broken,
/// with the desktop's password). The temporary's name starts with `.`, which `ls` skips.
fn save_record(name: &str, r: &Record) {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(dir) = records_dir() else { return };
    let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(r.render().as_bytes()));
    if written.is_err() || std::fs::rename(&tmp, dir.join(name)).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// `kern browser ls`: every running browser this user started, with its URLs, then each that ended by
/// itself ([`ended_browsers`]; text only). A record whose box is
/// gone (removed, or replaced by a box that is not a browser) is dropped as it is met.
fn list(json: bool) -> Result<i32, Error> {
    let mut rows: Vec<(String, Up)> = Vec::new();
    if let Some(dir) = records_dir() {
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    // `.profile-NAME.lock` is a lock (see `profile_lock`) and `.NAME.tmp.PID` a record
                    // being written (see `save_record`), not records: removing a held lock would let the
                    // next start lock a new file beside it.
                    .filter(|n| !n.starts_with('.'))
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        let tls = crate::localrouter::running_tls_port();
        for name in names {
            let path = dir.join(&name);
            let live = crate::registry::find(&name).is_some_and(|i| is_browser(&i.labels));
            let rec = std::fs::read_to_string(&path)
                .ok()
                .as_deref()
                .and_then(Record::parse);
            match (live, rec) {
                (true, Some(r)) => {
                    let version = http_get(r.port, "/json/version").unwrap_or_default();
                    let up = Up::of(&name, &r, &version, tls);
                    rows.push((name, up));
                }
                _ => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
    // A BROWSER WHOSE START ENDED BEFORE IT WAS READY: its box runs and holds the name, and it has
    // no record, which is written once it answers. MEASURED: a start killed after 0.15 s left one;
    // `ls` said "no browsers running" while a new start of that name was refused as "already
    // running". Listed, so the two agree, with the way to end it.
    let incomplete: Vec<String> = crate::registry::list()
        .into_iter()
        .filter(|i| is_browser(&i.labels))
        .map(|i| i.name)
        .filter(|n| !rows.iter().any(|(r, _)| r == n))
        .collect();
    if json {
        let mut items: Vec<String> = rows
            .iter()
            .map(|(n, u)| {
                let j = u.json(n, None);
                format!("{},\"state\":\"ready\"}}", j.trim_end_matches('}'))
            })
            .collect();
        items.extend(incomplete.iter().map(|n| {
            format!(
                "{{\"name\":{},\"cdp\":\"\",\"ws\":\"\",\"desktop\":null,\"desktop_https\":null,\
                 \"desktop_view\":null,\"desktop_view_https\":null,\"desktop_expires\":null,\
                 \"profile\":null,\"profile_readonly\":false,\"state\":\"incomplete\"}}",
                kern_common::json_str(n)
            )
        }));
        println!("[{}]", items.join(","));
        return Ok(0);
    }
    if rows.is_empty() && incomplete.is_empty() {
        println!("no browsers running (start one: kern browser NAME)");
    }
    for n in &incomplete {
        println!("{n}");
        println!(
            "  not ready: its start ended before the browser answered; `kern browser rm {n}` ends it"
        );
    }
    for (n, u) in &rows {
        println!("{n}");
        println!("  DevTools   {}", u.cdp);
        if !u.ws.is_empty() {
            println!("  WebSocket  {}", u.ws);
        }
        if let Some(p) = &u.profile {
            println!(
                "  Profile    {p}{}",
                if u.profile_readonly {
                    " (read-only)"
                } else {
                    ""
                }
            );
        }
        print_desktop(u, false);
    }
    // After the running ones, in the text only: `--json` lists what is up, which callers rely on.
    for (n, code) in ended_browsers(|_| true) {
        println!(
            "{n}  {}: kern logs {n} says why, kern browser rm {n} removes it",
            ended_how(code, log_says_cap(&n))
        );
    }
    Ok(0)
}

/// The desktop's lines of `ls` and of a start: its links, the view-only ones, and when they expire.
/// `hint`: say under the links how to get an HTTPS name, when there is none (a start's, not `ls`'s).
fn print_desktop(u: &Up, hint: bool) {
    let mut label = "Desktop    ";
    for d in [&u.desktop_https, &u.desktop].into_iter().flatten() {
        println!("  {label}{d}");
        label = "           ";
    }
    if hint && u.desktop.is_some() && u.desktop_https.is_none() {
        println!("             (`kern proxy trust` once gives it an https://NAME.kern.localhost address)");
    }
    let mut label = "View only  ";
    for d in [&u.desktop_view_https, &u.desktop_view]
        .into_iter()
        .flatten()
    {
        println!("  {label}{d}");
        label = "           ";
    }
    if let Some(e) = u.desktop_expires {
        let now = now_unix();
        if now < e {
            println!(
                "  Expires    in {} s (the desktop's links; the browser keeps running)",
                e - now
            );
        } else {
            println!(
                "  Desktop    expired {} s ago (--desktop-ttl); the browser keeps running",
                now - e
            );
        }
    }
}

/// The desktop's page with its secret twice: as the WebSocket's token (`path`), which the box's
/// websockify checks whole before it relays anything, and as the VNC password, of which the VNC
/// protocol reads only the first 8 characters (see the image's entry point). `view`: the view-only
/// desktop's page, which also tells noVNC to send no input (the box's x11vnc drops it anyway).
fn desktop_page(pw: &str, view: bool) -> String {
    format!(
        "vnc.html?autoconnect=1&resize=scale&path=websockify%3Ftoken%3D{pw}&password={pw}{}",
        if view { "&view_only=1" } else { "" }
    )
}

/// `kern browser rm NAME...`: each browser ended and removed. ONE VERB, as a stop and a remove are one
/// thing to whoever is done with a browser: one that writes a kept profile is STOPPED FIRST, so
/// Chromium writes its cookies (a kill loses what it had not written, about the last 30 s), and every
/// one is removed with its record. A name that is a box but not a browser is refused, not removed.
fn rm(names: &[String]) -> Result<i32, Error> {
    let mut code = 0;
    let mut stop: Vec<String> = Vec::new();
    let mut remove: Vec<String> = Vec::new();
    let mut gone: Vec<String> = Vec::new();
    let dir = records_dir();
    for n in names {
        match crate::registry::find(n) {
            Some(i) if is_browser(&i.labels) => {
                if profile_of(&i.labels).is_some_and(|(_, writes)| writes) {
                    stop.push(n.clone());
                }
                remove.push(n.clone());
            }
            Some(_) => {
                eprintln!(
                    "kern browser rm: '{n}' is not a kern browser; `kern rm` removes other boxes"
                );
                code = 1;
            }
            // A browser that ended by itself (its box stopped) still has its record, and its box.
            // The record may be gone (`kern browser ls` drops it) while the box is kept.
            None if dir.as_ref().is_some_and(|d| d.join(n).is_file())
                || !ended_browsers(|x| x == n).is_empty() =>
            {
                gone.push(n.clone())
            }
            None => {
                eprintln!("kern browser rm: no browser named '{n}'");
                code = 1;
            }
        }
    }
    if !stop.is_empty() {
        let argv: Vec<String> = std::iter::once("stop".to_string()).chain(stop).collect();
        let (c, _, err) = kern(&argv)?;
        if c != 0 {
            eprint!("{err}");
        }
    }
    if !remove.is_empty() {
        let argv: Vec<String> = ["rm", "-f"]
            .iter()
            .map(|s| (*s).to_string())
            .chain(remove.iter().cloned())
            .collect();
        let (c, _, err) = kern(&argv)?;
        if c != 0 {
            eprint!("{err}");
            code = c;
        }
    }
    if !gone.is_empty() {
        // Its box may be gone too (removed by hand): nothing to report then, the record goes.
        let argv: Vec<String> = ["rm", "-f"]
            .iter()
            .map(|s| (*s).to_string())
            .chain(gone.iter().cloned())
            .collect();
        let _ = kern(&argv)?;
    }
    for n in remove.iter().chain(gone.iter()) {
        if let Some(d) = &dir {
            let _ = std::fs::remove_file(d.join(n));
        }
        println!("{n}");
    }
    Ok(code)
}

/// `kern browser profile ls`: every kept profile, the browser writing it and those reading a copy.
fn profile_ls(json: bool) -> Result<i32, Error> {
    let prefix = profile_volume("");
    let mut rows: Vec<(String, Option<String>, Vec<String>)> = Vec::new();
    let boxes = crate::registry::list();
    for e in crate::volume::entries_with(crate::volume::Sizes::Skip) {
        let Some(p) = e.raw.strip_prefix(&prefix) else {
            continue;
        };
        if !profile_name_ok(p) {
            continue;
        }
        let mut writer = None;
        let mut readers = Vec::new();
        for b in &boxes {
            match profile_of(&b.labels) {
                Some((q, true)) if q == p => writer = Some(b.name.clone()),
                Some((q, false)) if q == p => readers.push(b.name.clone()),
                _ => {}
            }
        }
        readers.sort();
        rows.push((p.to_string(), writer, readers));
    }
    if json {
        println!(
            "{}",
            kern_common::json_array(&rows, |(p, w, r)| format!(
                "{{\"name\":{},\"volume\":{},\"writer\":{},\"readers\":{}}}",
                kern_common::json_str(p),
                kern_common::json_str(&profile_volume(p)),
                w.as_deref()
                    .map_or_else(|| "null".to_string(), kern_common::json_str),
                kern_common::json_array(r, |n| kern_common::json_str(n))
            ))
        );
        return Ok(0);
    }
    if rows.is_empty() {
        println!("no kept profiles (keep one: kern browser NAME --profile P)");
        return Ok(0);
    }
    println!("{:<24} {:<20} READ BY", "PROFILE", "WRITTEN BY");
    for (p, w, r) in &rows {
        println!(
            "{:<24} {:<20} {}",
            p,
            w.as_deref().unwrap_or("-"),
            if r.is_empty() {
                "-".to_string()
            } else {
                r.join(", ")
            }
        );
    }
    Ok(0)
}

/// `kern browser profile copy SRC DST`: a new kept profile holding what SRC holds, cookies and logins
/// included (caches left out, as a read-only start leaves them), made in a box of the browser's own
/// image by its entry point, so the copy is the one a `--profile-readonly` start makes. Refused while
/// a browser writes SRC (the copy would be of files being written) and when DST already exists.
fn profile_copy(src: &str, dst: &str) -> Result<i32, Error> {
    // Both locks, in one order whoever takes them, so two copies cannot wait on each other.
    let (first, second) = if src < dst { (src, dst) } else { (dst, src) };
    let _a = profile_lock(first)?;
    let _b = profile_lock(second)?;
    if !profile_exists(src) {
        return Err(Error::Cli(format!(
            "browser profile copy: no profile {src:?}"
        )));
    }
    if profile_exists(dst) {
        return Err(Error::Cli(format!(
            "browser profile copy: profile {dst:?} exists already; name another, or remove it first \
             (kern browser profile rm {dst})"
        )));
    }
    if let (Some(w), _) = profile_users(src) {
        return Err(Error::Cli(format!(
            "browser profile copy: profile {src:?} is being written by the running browser '{w}'; \
             remove it first (kern browser rm {w}), which writes its cookies"
        )));
    }
    let argv: Vec<String> = [
        "run",
        "--rm",
        "--network",
        "none",
        "--security-opt",
        "no-new-privileges",
        "--cap-drop",
        "ALL",
        "-v",
        &format!("{}:/profile-src:ro", profile_volume(src)),
        "-v",
        &format!("{}:/profile", profile_volume(dst)),
        "-e",
        "KERN_BROWSER_PROFILE_FROM=/profile-src",
        "-e",
        "KERN_BROWSER_PROFILE=/profile",
        "-e",
        "KERN_BROWSER_COPY_ONLY=1",
        &image(&Verb::default()),
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let (code, out, err) = kern(&argv)?;
    if code != 0 || !out.contains("kern-browser: profile copied") {
        eprint!("{out}{err}");
        // What was made of DST goes: a profile half copied is not one to start from.
        let _ = kern(&["volume".to_string(), "rm".to_string(), profile_volume(dst)]);
        return Ok(if code != 0 { code } else { 1 });
    }
    println!("copied profile {src} to {dst}");
    Ok(0)
}

/// `kern browser profile rm NAME...`: kept profiles deleted, cookies and logins with them. Refused for
/// one a running browser uses, writing or reading.
fn profile_rm(names: &[String]) -> Result<i32, Error> {
    let mut code = 0;
    for p in names {
        let _lock = profile_lock(p)?;
        if !profile_exists(p) {
            eprintln!("kern browser profile rm: no profile {p:?}");
            code = 1;
            continue;
        }
        let (w, r) = profile_users(p);
        let users: Vec<String> = w.into_iter().chain(r).collect();
        if !users.is_empty() {
            eprintln!(
                "kern browser profile rm: profile {p:?} is in use by {}; remove {} first (kern browser rm {})",
                users.join(", "),
                if users.len() == 1 { "it" } else { "them" },
                users.join(" ")
            );
            code = 1;
            continue;
        }
        let (c, _, err) = kern(&["volume".to_string(), "rm".to_string(), profile_volume(p)])?;
        if c == 0 {
            println!("{p}");
        } else {
            eprint!("{err}");
            code = c;
        }
    }
    Ok(code)
}

/// Run what `v` asks; for a start, start the browser and wait for it. The exit code to end with.
pub fn run(v: &Verb) -> Result<i32, Error> {
    match &v.action {
        Action::Start => {}
        Action::Chat => return crate::browserservice::run(v),
        Action::Stop => return crate::browserservice::stop(),
        Action::Follow => return Ok(crate::browserservice::follow()),
        Action::List => return list(v.json),
        Action::Rm(names) => return rm(names),
        Action::ProfileLs => return profile_ls(v.json),
        Action::ProfileCopy(src, dst) => return profile_copy(src, dst),
        Action::ProfileRm(names) => return profile_rm(names),
        Action::Watch(w) => return Ok(watch(w)),
    }
    // A BROWSER OF THAT NAME RUNS ALREADY: said with the browser's own verbs (`kern run` would say
    // `kern rm -f`, which kills a browser before it writes its profile). MEASURED: a second start of
    // the same command got "already running" and `kern rm -f` as the way out.
    if let Some(i) = crate::registry::find(&v.name) {
        return Err(Error::Cli(if is_browser(&i.labels) {
            format!(
                "browser: a browser named '{0}' is already running; `kern browser ls` prints its \
                 links, `kern browser rm {0}` ends it",
                v.name
            )
        } else {
            format!(
                "browser: a box named '{0}' is already running (not a browser); name the browser \
                 another way",
                v.name
            )
        }));
    }
    if let Some((_, code)) = ended_browsers(|n| n == v.name).into_iter().next() {
        return Err(Error::Cli(format!(
            "browser: the browser named '{0}' {1}; `kern logs {0}` says why, `kern browser rm {0}` \
             removes it and frees the name",
            v.name,
            ended_how(code, log_says_cap(&v.name))
        )));
    }
    // THE OWNER IS PINNED BEFORE ANYTHING STARTS: a process already gone would leave a browser no
    // watcher ever removes, so it is refused here, by pid and start time both.
    let owner = match v.close_with {
        Some(pid) => {
            let st = crate::registry::proc_starttime(pid);
            if st == 0 || !crate::registry::is_alive(pid, st) {
                return Err(Error::Cli(format!(
                    "browser: --close-with {pid}: no such process"
                )));
            }
            Some((pid, st))
        }
        None => None,
    };
    let mut t0 = Instant::now();
    let v6 = has_ipv6_loopback();
    let port = v.port.map_or_else(|| free_port(v6), Ok)?;
    let desktop = if v.desktop {
        Some(Desktop {
            port: v.desktop_port.map_or_else(|| free_port(v6), Ok)?,
            pw: password()?,
            view_pw: Some(password()?),
        })
    } else {
        None
    };
    let ca = read_ca(&v.ca)?;
    // ONE BROWSER WRITES A PROFILE AT A TIME: Chromium keeps a profile for one process at a time, and
    // two boxes on one volume would each take the other's lock for a dead run's (see the image's entry
    // point). Readers (`--profile-readonly`) each start from a copy of their own, as many as wanted,
    // but not while one writes it (the copy would be of files being written).
    // THE CHECK AND THE START UNDER ONE LOCK PER PROFILE, held until `kern run` has registered the box
    // (with its profile label): MEASURED, ten `kern browser --profile race` started at once all passed
    // the check, ten boxes started, and only Chromium's own lock kept one; the entry point removes a
    // dead run's lock, so with other timings two Chromiums would have shared the profile.
    let _profile_lock = match &v.profile {
        Some(p) => {
            let lock = profile_lock(p)?;
            let (writer, _) = profile_users(p);
            if v.profile_readonly {
                if !profile_exists(p) {
                    return Err(Error::Cli(format!(
                        "browser: profile {p:?} does not exist yet, so there is nothing to read; start \
                         a browser with --profile {p} once to make it"
                    )));
                }
                if let Some(w) = writer {
                    return Err(Error::Cli(format!(
                        "browser: profile {p:?} is being written by the running browser '{w}'; a \
                         read-only start would copy it mid-write. Remove that one first (kern browser \
                         rm {w}), or name another profile"
                    )));
                }
            } else if let Some(other) = writer {
                return Err(Error::Cli(format!(
                    "browser: profile {p:?} is in use by the running browser '{other}'; stop it first \
                     (kern browser rm {other}), start this one with --profile-readonly, or name another \
                     profile"
                )));
            }
            Some(lock)
        }
        None => None,
    };
    // THE IMAGE IS PULLED HERE, IN SIGHT, WHEN IT IS NOT IN THE CACHE: `kern run` below would pull it
    // too, but with its stderr captured, so the first start was a silent wait. MEASURED (16/12, an
    // empty home, 0.63.5): `kern browser web --desktop` printed nothing for 45.6 s, the 365 MB
    // download inside them. `kern pull` writes its progress to the caller's own stderr; stdout stays
    // the one object `--json` prints.
    let img = image(v);
    if !image_here(&img) {
        let code = kern_pull_in_sight(&img)?;
        if code != 0 {
            return Ok(code);
        }
        // "up in N ms" is the browser's start, as on every later start; the download said its own.
        t0 = Instant::now();
    }
    let argv = run_argv(v, port, desktop.as_ref(), v6, ca.as_deref());
    let expires = v.desktop_ttl.map(|t| now_unix().saturating_add(t));
    let (code, _out, err) = kern(&argv)?;
    // WHAT `kern run` SAID GOES TO THE CALLER, a success included: its warnings are about this
    // browser. MEASURED on a host without passt: the box had no outbound network, `kern run` warned
    // so, and `kern browser` printed "is up" alone, the warning dropped. stderr, so `--json` keeps
    // stdout to the one object the SDKs read.
    eprint!("{err}");
    if code != 0 {
        return Ok(code);
    }
    // THE DEADLINE COUNTS FROM THE BOX UP, as `READY_WITHIN` says, not from this command: `kern run`
    // above pulled the image first when it was not here. MEASURED (14/12, the Mac's pre-release
    // round from an empty home): the first `kern browser` ended "did not become ready in 60 s" at
    // 61 s, with nothing in its log, the image's download inside those 60 s; the same command again
    // was up in 93 ms.
    let box_up = Instant::now();
    // READY WHEN DEVTOOLS ANSWERS ON THE PUBLISHED PORT, asked here with no process started per try
    // (a `kern logs` every 25 ms was 20 to 40 of them per start). The entry point says it is ready only
    // once Chromium answers inside, so an answer here comes no earlier than its line. A box that ended
    // first is reported with its log, which says why (no user namespace, Chromium's own words).
    let logs = vec!["logs".to_string(), v.name.clone()];
    let version = loop {
        if let Some(version) = http_get(port, "/json/version") {
            // A DETACHED BOX'S WARNINGS ARE IN ITS LOG, not on `kern run -d`'s stderr: MEASURED on a
            // host without passt, "no outbound" was there and nowhere the caller looked. Said here.
            let (_, out, lerr) = kern(&logs)?;
            for line in warnings(&out).chain(warnings(&lerr)) {
                eprintln!("{line}");
            }
            break version;
        }
        let running = crate::registry::find(&v.name).is_some();
        if !running || box_up.elapsed() > READY_WITHIN {
            let (_, out, lerr) = kern(&logs)?;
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
    };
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
    let rec = Record {
        port,
        desktop,
        expires,
        profile: v.profile.clone(),
        profile_readonly: v.profile_readonly,
    };
    let up = Up::of(&v.name, &rec, &version, tls);
    save_record(&v.name, &rec);
    if let Some(owner) = owner {
        if let Err(e) = start_watch(&v.name, owner) {
            // A browser that would outlive its owner unwatched is not left running.
            let _ = rm(std::slice::from_ref(&v.name));
            return Err(e);
        }
    }
    print_up(v, &up, t0.elapsed().as_millis());
    if v.open {
        if let Some(url) = &up.desktop {
            if !open_in_browser(url) {
                eprintln!("kern: could not open a browser here; open the Desktop link above");
            }
        }
    }
    Ok(0)
}

/// Open `url` in this machine's own browser, not waiting for it: `wslview` or Windows' `explorer.exe`
/// under WSL (the browser is Windows'), `xdg-open` elsewhere. Whether one of them started.
pub(crate) fn open_in_browser(url: &str) -> bool {
    let wsl = crate::global_env("WSL_DISTRO_NAME").is_some();
    let openers: &[&str] = if wsl {
        &["wslview", "explorer.exe"]
    } else {
        &["xdg-open"]
    };
    openers.iter().any(|o| {
        Command::new(o)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(reap)
            .is_ok()
    })
}

/// A child nobody waits for, collected when it ends: in a process that lives long (Kern Browser's
/// service opens a window at every click) each would stay a zombie, and a zombie still has its
/// `/proc/PID` (see `browserchat::process_lives`).
pub(crate) fn reap(mut child: std::process::Child) {
    std::thread::spawn(move || {
        let _ = child.wait();
    });
}

/// Start the `--close-with` watcher, detached: a session of its own (a signal to the caller's process
/// group does not reach it), no terminal, nothing inherited on its pipes (the SDKs read this command's
/// stdout to its end, so a watcher holding it would keep them waiting).
pub(crate) fn start_watch(name: &str, owner: (i32, u64)) -> Result<(), Error> {
    use std::os::unix::process::CommandExt;
    let b = crate::registry::find(name).ok_or_else(|| {
        Error::Cli(format!(
            "browser: '{name}' ended before it could be watched"
        ))
    })?;
    let mut cmd = kern_command()?;
    cmd.args([
        "browser",
        WATCH_WORD,
        name,
        &owner.0.to_string(),
        &owner.1.to_string(),
        &b.pid.to_string(),
        &b.starttime.to_string(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    // SAFETY: `setsid` is async-signal-safe and touches no memory of this process.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn()
        .map(drop)
        .map_err(|e| Error::Sandbox(format!("browser: starting the --close-with watcher: {e}")))
}

/// How often the watcher looks whether its browser is still there (it ends when it is not): the
/// owner's end itself is seen at once, through a pidfd, where the kernel has one.
const WATCH_EVERY_MS: i32 = 2000;

/// `--close-with`'s watcher: waits for the owner to end and then removes the browser, as `kern browser
/// rm` does (a profile is written first). MEASURED before it: the SDKs closed their browsers at the
/// interpreter's exit, and a SIGTERM (the default action, no exit handler runs) left the browser
/// running, 4 of 4. Ends by itself, removing nothing, once the box is gone or is not the one it
/// watched (a browser removed, and a new one started under the same name). SIGTERM, SIGINT and SIGHUP
/// are ignored: a service manager stopping the owner's whole group is the case this is for, and the
/// watcher must outlive the owner by the second it takes to remove the browser.
fn watch(w: &Watch) -> i32 {
    // SAFETY: setting a signal's disposition to SIG_IGN touches no memory of this process.
    unsafe {
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::signal(s, libc::SIG_IGN);
        }
    }
    let ours = || crate::registry::find(&w.name).is_some_and(|b| (b.pid, b.starttime) == w.boxed);
    // Opened AFTER the pid could have been reused: the start time read once it is pinned says it is
    // the owner still (see `pidfd::PidFd`).
    let pidfd = crate::pidfd::PidFd::open(w.owner.0)
        .filter(|_| crate::registry::is_alive(w.owner.0, w.owner.1));
    loop {
        let owner_gone = match &pidfd {
            Some(p) => p.wait_exit(WATCH_EVERY_MS),
            None => {
                std::thread::sleep(Duration::from_millis(WATCH_EVERY_MS as u64));
                !crate::registry::is_alive(w.owner.0, w.owner.1)
            }
        };
        if !ours() {
            return 0;
        }
        if owner_gone {
            // Kern Browser's own helper boxes (its local voice, `kern-voice`) end with it too.
            let browser = crate::registry::find(&w.name).is_some_and(|b| is_browser(&b.labels));
            if browser {
                let _ = rm(std::slice::from_ref(&w.name));
            } else {
                let _ = kern(&["rm".to_string(), "-f".to_string(), w.name.clone()]);
            }
            return 0;
        }
    }
}

fn print_up(v: &Verb, up: &Up, ms: u128) {
    if v.json {
        println!("{}", up.json(&v.name, Some(ms)));
        return;
    }
    println!("kern browser '{}' is up in {} ms", v.name, ms);
    println!("  DevTools   {}", up.cdp);
    println!("  WebSocket  {}", up.ws);
    print_desktop(up, true);
    if let Some(p) = &up.profile {
        if up.profile_readonly {
            println!(
                "  Profile    {p}, read-only (started from a copy; nothing of this run is kept)"
            );
        } else {
            println!(
                "  Profile    {p} (cookies and logins kept in the volume {})",
                profile_volume(p)
            );
        }
    }
    println!("  Playwright chromium.connectOverCDP(\"{}\")", up.cdp);
    // THE LINE AN AGENT NEEDS, the port filled in: Claude Code (or any MCP client) drives this
    // browser through Playwright's MCP server over its DevTools address.
    println!(
        "  Claude     claude mcp add kern-browser -- npx -y @playwright/mcp --cdp-endpoint {}",
        up.cdp
    );
    // ONE VERB TO END IT: with a kept profile it stops the browser first, so Chromium writes its
    // cookies; `kern rm -f` alone kills, and what it had not written yet (about the last 30 s) is lost.
    println!("  Stop       kern browser rm {}", v.name);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--open` asks for the desktop too: there is nothing to open without it.
    /// Only a loopback page may be given DevTools: it can drive the browser.
    #[test]
    fn allow_origin_takes_a_loopback_page_only() {
        let v = parse(&["web", "--allow-origin", "http://127.0.0.1:4000"]).expect("parses");
        assert_eq!(v.allow_origins, ["http://127.0.0.1:4000"]);
        assert!(parse(&["web", "--allow-origin", "http://localhost:4000"]).is_ok());
        for bad in [
            "*",
            "http://evil.example:80",
            "https://127.0.0.1:4000",
            "http://127.0.0.1:0",
            "http://127.0.0.1:4000/x",
        ] {
            assert!(parse(&["web", "--allow-origin", bad]).is_err(), "{bad}");
        }
        let chat = parse(&["--egress-allow", "wikipedia.org"]).expect("flags with no name");
        assert_eq!(chat.action, Action::Chat);
        let chat = parse(&["https://example.com"]).expect("a URL with no name");
        assert_eq!(chat.action, Action::Chat);
        assert_eq!(chat.url.as_deref(), Some("https://example.com"));
        assert!(parse(&["--json"]).is_err());
        let fg = parse(&["--foreground"]).expect("Kern Browser in this terminal");
        assert!(fg.foreground && fg.action == Action::Chat);
        assert!(parse(&["web", "--foreground"]).is_err());
        assert_eq!(parse(&["stop"]).expect("stop").action, Action::Stop);
        assert!(parse(&["stop", "now"]).is_err());
        assert_eq!(parse(&["__follow"]).expect("follow").action, Action::Follow);
    }

    #[test]
    fn open_implies_the_desktop() {
        let v = parse(&["web", "--open"]).expect("parses");
        assert!(v.open && v.desktop);
        let v = parse(&["web", "--desktop"]).expect("parses");
        assert!(v.desktop && !v.open);
    }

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
        let chat = parse(&[]).expect("no name is the chat window");
        assert_eq!(chat.action, Action::Chat);
        assert_eq!(chat.name, crate::browserchat::CHAT_BROWSER);
        assert!(parse(&["web", "--port", "0"]).is_err());
        assert!(parse(&["web", "--port", "70000"]).is_err());
        assert!(parse(&["web", "--size", "big"]).is_err());
        assert!(parse(&["web", "--size", "0x0"]).is_err());
        assert!(parse(&["web", "--egress-allow", ""]).is_err());
        assert!(parse(&["web", "--egress-allow", " , "]).is_err());
        assert!(parse(&["web", "--desktop-port", "6080"]).is_err());
        assert!(parse(&["web", "--frobnicate"]).is_err());
        assert!(parse(&["web", "u1", "u2"]).is_err());
        assert_eq!(
            parse(&["web", "--close-with", "4242"])
                .expect("parses")
                .close_with,
            Some(4242)
        );
        for bad in ["0", "-1", "pid", ""] {
            assert!(parse(&["web", "--close-with", bad]).is_err(), "{bad:?}");
        }
    }

    /// The watcher's hidden word carries the browser and both identities, pid AND start time, and
    /// nothing else; a name cannot be taken for it.
    #[test]
    fn the_close_with_watcher_is_a_hidden_verb_with_both_identities() {
        let v = parse(&["__watch", "web", "10", "11", "20", "21"]).expect("parses");
        assert_eq!(
            v.action,
            Action::Watch(Watch {
                name: "web".into(),
                owner: (10, 11),
                boxed: (20, 21),
            })
        );
        assert!(parse(&["__watch", "web", "10", "11", "20"]).is_err());
        assert!(parse(&["__watch", "web", "0", "11", "20", "21"]).is_err());
        assert!(parse(&["__watch", "web", "10", "x", "20", "21"]).is_err());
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
        let d = Desktop {
            port: 40002,
            pw: "pw".into(),
            view_pw: Some("vw".into()),
        };
        let a = run_argv(&v, 40001, Some(&d), true, None);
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
        assert!(s.contains("KERN_BROWSER_VNC_VIEW_PASSWORD=vw"));
        assert!(!s.contains("KERN_BROWSER_DESKTOP_TTL"));
        assert!(s.contains("--egress-allow example.com"));
        assert!(s.contains("--cpu-weight 20"));
        // The desktop composited on the CPU, its flag before the address.
        assert!(s.ends_with("img:1 --disable-gpu-compositing https://example.com"));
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
        let a4 = run_argv(&v, 40001, Some(&d), false, None).join(" ");
        assert!(!a4.contains("[::1]") && a4.contains("-p 127.0.0.1:40001:9222"));
    }

    #[test]
    fn the_websocket_url_is_read_from_devtools_answer() {
        let j = "{\n   \"Browser\": \"Chrome/156\",\n   \"webSocketDebuggerUrl\": \"ws://127.0.0.1:4/devtools/browser/ab-12\"\n}";
        assert_eq!(ws_of(j), "ws://127.0.0.1:4/devtools/browser/ab-12");
        // Escapes are read as JSON reads them, and an answer without the key gives nothing.
        assert_eq!(
            ws_of(r#"{"webSocketDebuggerUrl":"ws:\/\/h\/x"}"#),
            "ws://h/x"
        );
        assert_eq!(ws_of("{}"), "");
        assert_eq!(ws_of(""), "");
    }

    #[test]
    fn ls_and_start_print_one_json_shape() {
        let r = Record {
            port: 4,
            desktop: Some(Desktop {
                port: 5,
                pw: "pw".into(),
                view_pw: Some("vw".into()),
            }),
            expires: None,
            profile: None,
            profile_readonly: false,
        };
        let up = Up::of("b", &r, "", None);
        assert_eq!(
            up.json("b", None),
            r#"{"name":"b","cdp":"http://127.0.0.1:4","ws":"","desktop":"http://127.0.0.1:5/vnc.html?autoconnect=1&resize=scale&path=websockify%3Ftoken%3Dpw&password=pw","desktop_https":null,"desktop_view":"http://127.0.0.1:5/vnc.html?autoconnect=1&resize=scale&path=websockify%3Ftoken%3Dvw&password=vw&view_only=1","desktop_view_https":null,"desktop_expires":null,"profile":null,"profile_readonly":false}"#
        );
        assert!(up
            .json("b", Some(7))
            .ends_with(r#""profile_readonly":false,"ready_ms":7}"#));
    }

    #[test]
    fn a_browser_is_known_by_its_label_not_by_a_substring() {
        assert!(is_browser("kern.browser=1"));
        assert!(is_browser("a=b,kern.browser=1,kern.browser.profile=w"));
        assert!(!is_browser("kern.browser.profile=w"));
        assert!(!is_browser("note=kern.browser"));
        assert!(!is_browser("kern.browserx=1"));
        assert!(!is_browser(""));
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
            desktop: Some(Desktop {
                port: 4002,
                pw: "abc".into(),
                view_pw: Some("def".into()),
            }),
            expires: Some(1_900_000_000),
            profile: Some("work".into()),
            profile_readonly: true,
        };
        assert_eq!(Record::parse(&r.render()), Some(r));
        // A record of a kern from before the view-only desktop still reads, with no view password.
        let old = Record::parse("port=1\ndesktop_port=2\npassword=x\n").expect("parses");
        assert_eq!(old.desktop.and_then(|d| d.view_pw), None);
        let plain = Record {
            port: 7,
            desktop: None,
            expires: None,
            profile: None,
            profile_readonly: false,
        };
        assert_eq!(Record::parse(&plain.render()), Some(plain));
        assert_eq!(Record::parse("garbage"), None);
        let v = parse(&["ls", "--json"]).expect("parses");
        assert!(v.action == Action::List && v.json);
        assert!(parse(&["ls", "--desktop"]).is_err());
        // Anything but --json, every flag alike.
        assert!(parse(&["ls", "--profile", "work"]).is_err());
        assert!(parse(&["ls", "--memory", "1g"]).is_err());
        assert!(parse(&["ls", "-e", "A=1"]).is_err());
    }

    #[test]
    fn the_desktops_https_name_is_the_routers() {
        assert_eq!(
            desktop_https_url("web", &desktop_page("pw", false), Some(8443)).as_deref(),
            Some("https://6080.web.kern.localhost:8443/vnc.html?autoconnect=1&resize=scale&path=websockify%3Ftoken%3Dpw&password=pw")
        );
        assert_eq!(
            desktop_https_url("web", &desktop_page("pw", false), Some(443)).as_deref(),
            Some("https://6080.web.kern.localhost/vnc.html?autoconnect=1&resize=scale&path=websockify%3Ftoken%3Dpw&password=pw")
        );
        assert_eq!(desktop_https_url("web", "p", None), None);
        assert_eq!(desktop_https_url("a.b", "p", Some(8443)), None);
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

    #[test]
    fn rm_and_profile_are_verbs_with_names() {
        assert_eq!(
            parse(&["rm", "a", "b"]).expect("parses").action,
            Action::Rm(vec!["a".into(), "b".into()])
        );
        assert!(parse(&["rm"]).is_err());
        assert!(parse(&["rm", "-f", "a"]).is_err());
        let ls = parse(&["profile", "ls", "--json"]).expect("parses");
        assert!(ls.action == Action::ProfileLs && ls.json);
        assert!(parse(&["profile", "ls", "x"]).is_err());
        assert_eq!(
            parse(&["profile", "copy", "a", "b"])
                .expect("parses")
                .action,
            Action::ProfileCopy("a".into(), "b".into())
        );
        assert!(parse(&["profile", "copy", "a", "a"]).is_err());
        assert!(parse(&["profile", "copy", "a"]).is_err());
        assert!(parse(&["profile", "copy", "a", "../b"]).is_err());
        assert_eq!(
            parse(&["profile", "rm", "a"]).expect("parses").action,
            Action::ProfileRm(vec!["a".into()])
        );
        assert!(parse(&["profile"]).is_err());
        assert!(parse(&["profile", "mv", "a", "b"]).is_err());
    }

    #[test]
    fn a_read_only_profile_is_mounted_read_only_and_labelled() {
        let v = parse(&[
            "web",
            "--profile",
            "work",
            "--profile-readonly",
            "--image",
            "i",
        ])
        .expect("parses");
        let a = run_argv(&v, 1, None, false, None).join(" ");
        assert!(
            a.contains("-v kern-browser-profile-work:/profile-src:ro"),
            "{a}"
        );
        // Headless composites nothing on a display: no flag for it.
        assert!(!a.contains("--disable-gpu-compositing"), "{a}");
        assert!(a.contains("KERN_BROWSER_PROFILE_FROM=/profile-src"));
        assert!(!a.contains("KERN_BROWSER_PROFILE=/profile"));
        assert!(a.contains("--label kern.browser.profile=work"));
        assert!(a.contains("--label kern.browser.profile-readonly=1"));
        assert!(parse(&["web", "--profile-readonly"]).is_err());
        assert_eq!(
            profile_of("kern.browser=1,kern.browser.profile=w"),
            Some(("w".into(), true))
        );
        assert_eq!(
            profile_of("kern.browser.profile=w,kern.browser.profile-readonly=1"),
            Some(("w".into(), false))
        );
        assert_eq!(profile_of("kern.browser=1"), None);
    }

    /// An ended browser's line names its cause by the entry point's codes, and any other code as is.
    #[test]
    fn an_ended_browser_says_how_it_ended() {
        assert!(ended_how(Some(75), false).contains("task cap"));
        assert!(ended_how(Some(74), false).contains("stopped answering"));
        assert_eq!(ended_how(Some(137), false), "ended (exit 137)");
        assert_eq!(ended_how(None, false), "ended");
        // A log that names the cap wins over the code: another part may have ended first.
        assert_eq!(ended_how(Some(74), true), "ended at its task cap (exit 74)");
    }

    /// The task cap is the browser's to set, as `--memory` is: 8192 when not given, `--pids-limit N`
    /// passed to the box once, and `kern run`'s floor of 2 kept. MEASURED before: a tester's
    /// `kern browser NAME --pids-limit 400` was refused as an unknown flag, 3 of 3.
    #[test]
    fn the_task_cap_is_a_flag_with_a_default() {
        let count = |a: &str| a.matches("--pids-limit").count();
        let a = run_argv(
            &parse(&["web", "--image", "i"]).expect("parses"),
            1,
            None,
            false,
            None,
        )
        .join(" ");
        assert!(a.contains("--pids-limit 8192"), "{a}");
        assert_eq!(count(&a), 1, "{a}");
        let v = parse(&["web", "--pids-limit", "400", "--image", "i"]).expect("parses");
        assert_eq!(v.pids_limit, Some(400));
        let a = run_argv(&v, 1, None, false, None).join(" ");
        assert!(a.contains("--pids-limit 400"), "{a}");
        assert_eq!(count(&a), 1, "{a}");
        for bad in ["1", "0", "-5", "many", ""] {
            assert!(parse(&["web", "--pids-limit", bad]).is_err(), "{bad}");
        }
        assert!(parse(&["web", "--pids-limit"]).is_err());
    }

    #[test]
    fn a_desktop_ttl_is_a_duration_and_an_expired_desktop_has_no_links() {
        let v =
            parse(&["web", "--desktop", "--desktop-ttl", "30m", "--image", "i"]).expect("parses");
        assert_eq!(v.desktop_ttl, Some(1800));
        assert_eq!(
            parse(&["web", "--desktop", "--desktop-ttl", "90"])
                .expect("parses")
                .desktop_ttl,
            Some(90)
        );
        assert!(parse(&["web", "--desktop", "--desktop-ttl", "0"]).is_err());
        assert!(parse(&["web", "--desktop", "--desktop-ttl", "soon"]).is_err());
        assert!(parse(&["web", "--desktop-ttl", "30m"]).is_err());
        let d = Desktop {
            port: 2,
            pw: "p".into(),
            view_pw: Some("q".into()),
        };
        let a = run_argv(&v, 1, Some(&d), false, None).join(" ");
        assert!(a.contains("KERN_BROWSER_DESKTOP_TTL=1800"), "{a}");
        assert!(a.contains("--add-host localhost:::1"), "{a}");
        assert!(
            !run_argv(&v, 1, None, false, None)
                .join(" ")
                .contains("--add-host"),
            "only a desktop needs it"
        );
        let mut r = Record {
            port: 1,
            desktop: Some(d),
            expires: Some(now_unix() + 60),
            profile: None,
            profile_readonly: false,
        };
        let up = Up::of("b", &r, "", None);
        assert!(up.desktop.is_some() && up.desktop_view.is_some());
        r.expires = Some(now_unix().saturating_sub(1));
        let up = Up::of("b", &r, "", None);
        assert!(up.desktop.is_none() && up.desktop_view.is_none());
        assert!(up.desktop_expires.is_some());
    }
}
