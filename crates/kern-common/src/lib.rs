//! Shared types and utilities for kern.
//!
//! Newtypes live here so units (bytes vs MiB, names vs paths) can't be mixed up by accident.
//! This is a 0.1 scaffold - see the roadmap in README.md / .github/CONTRIBUTING.md.

// NOT AUDITED for the process-global environment race that `clippy.toml` guards against, and
// exempted EXPLICITLY rather than by the lint quietly not applying. The reasoning, and the list of
// every exemption, is in `scripts/test-env-lock.py`. Remove this when this crate's tests are audited.
#![allow(clippy::disallowed_methods)]
/// The kern version. On a release binary this is the tag, exactly as before: the release workflow
/// rewrites `Cargo.toml` from the tag and `build.rs` passes that through untouched. On a build from
/// source, where `Cargo.toml` still reads the de-versioned `0.0.0`, this is `git describe` instead
/// (`v0.9.2-45-gf7622ee-dirty`), because a binary that cannot say which build it is turns any
/// comparison of two builds into a guess. See `build.rs` for why that is not a hypothetical.
pub const VERSION: &str = env!("KERN_VERSION");

/// The one-line description of kern, as every surface that prints one must print it.
///
/// IT WAS WRITTEN TWICE and the copies could diverge in silence: `kern --help`'s header and the
/// banner `kern` prints with no arguments each carried their own literal, and on 2026-09-22 both
/// still said "a fast, rootless sandbox & virtual resource runtime", a tagline removed from the
/// README, the site, the blog and the GitHub description two days earlier. Two strings for one
/// fact is the defect this repository has a gate for everywhere except here, where no gate looks:
/// a `.md` check cannot read a Rust literal. One constant cannot drift from itself.
///
/// KEPT SHORT because of where it is printed: a terminal header, above a usage line. The full
/// sentence, with what a workload is and where the containers come from, is the README's first
/// line; this is the part that fits.
pub const TAGLINE: &str = "a fast, rootless container runtime and sandbox, no daemon";

pub mod attempt;
pub mod httphead;
pub mod json;
/// Registry credentials shared by `kern login`/`logout` and the OCI pull path.
pub mod registry_auth;

/// The filesystem magic (`statfs.f_type`) of `path`'s deepest EXISTING ancestor, `path` itself
/// included: the path a caller asks about often does not exist yet. `None` only when nothing up to
/// `/` can be stat'd.
///
/// ONE READER FOR EVERY CRATE. The same `statfs` and cast lived in four places (the overlay-upper
/// check, the WSL 9p warning on pull, the build scratch, the log store's tmpfs row), and `f_type` is
/// `i64` on x86_64 glibc and another width elsewhere, so the cast is needed on some targets and
/// redundant on others: clippy 1.93 refused the redundant one in each crate in turn (measured on the
/// VPS). Silenced here, once, with the reason.
#[allow(clippy::unnecessary_cast)]
#[must_use]
pub fn fs_magic(path: &std::path::Path) -> Option<i64> {
    let mut cur = path;
    loop {
        if let Ok(c) = std::ffi::CString::new(cur.as_os_str().as_encoded_bytes()) {
            // SAFETY: a zeroed `statfs` the kernel writes, and a NUL-terminated path.
            let mut st: libc::statfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statfs(c.as_ptr(), &mut st) } == 0 {
                return Some(st.f_type as i64);
            }
        }
        cur = cur.parent()?;
    }
}

/// The tiny TOML-ish value readers (quoted string / bool / `[...]` array / `#` comment) shared by the
/// `kern.toml` profile loader and the `kern-compose` file parser.
pub mod toml_lite;

/// A validated sandbox / box name. Newtype so a raw `String` can't be passed where a vetted
/// name is required.
///
/// The name becomes a real filesystem path component and may reach a command line, so the
/// charset is deliberately conservative: ASCII letters, digits, `_`, `.`, `-` only, no leading
/// `-` (argument-injection) or `.` (`.`/`..` and hidden dirs), bounded length. This blocks path
/// traversal, NUL, whitespace, control characters and shell metacharacters by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxName(String);

impl BoxName {
    /// Maximum length, in bytes, DERIVED from the longest name kern builds out of it rather than
    /// picked for being small.
    ///
    /// Every derived name is `kern-box-<name>-<pid>` or shorter: 9 bytes of prefix, the name, a
    /// separator and a pid (10 digits covers any `pid_max`), plus `.scope` when it becomes a systemd
    /// unit. At 200 that is 226 bytes, inside both `NAME_MAX` (255, the filesystem limit on the
    /// registry entry, the cgroup leaf, the log and the health sidecar) and systemd's 256.
    ///
    /// IT WAS 64, "conservative", and 64 is what `<project>-<service>` exceeds on any real compose
    /// project: MEASURED on Sentry self-hosted, where
    /// `sentry-self-hosted-snuba-subscription-consumer-generic-metrics-counters` is 71 bytes and the
    /// service simply refused to start, on a name Docker Compose generates and accepts. The box's
    /// hostname is a separate matter and always was: `set_hostname` truncates to `HOST_NAME_MAX`,
    /// which is 64 and is the kernel's limit, not this one.
    pub const MAX_LEN: usize = 200;

    /// Parse a box name under the conservative rules above.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        if s.is_empty() {
            return Err("box name is empty");
        }
        if s.len() > Self::MAX_LEN {
            return Err("box name is too long (max 200 characters)");
        }
        // First char gates the two injection-class footguns: leading '-' (looks like a flag)
        // and leading '.' (`.`, `..`, hidden dirs).
        let first = s.as_bytes()[0];
        if !(first.is_ascii_alphanumeric() || first == b'_') {
            return Err("box name must start with a letter, digit or '_'");
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        {
            return Err("box name allows only letters, digits, '_', '.' and '-'");
        }
        Ok(BoxName(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The smallest memory cap kern accepts, and it exists because A BARE NUMBER IS BYTES.
///
/// `--memory 64` caps the box at 64 bytes, not at 64 MiB. Every box given it dies in ~3 ms with
/// kern's own OOM message, which tells the reader to raise the cap: they raise it to `128`, and it
/// happens again. The message is true and it sends the reader in a circle, because the mistake is the
/// missing unit and nothing in the output says so.
///
/// MEASURED on this host (x86_64, kernel 7.0, `--image alpine`), which is where the number comes
/// from rather than from another runtime's choice:
///
/// | cap | what starts |
/// |---|---|
/// | 4 KiB, 64 KiB, 128 KiB | nothing: exit 137 with the OOM message |
/// | 256 KiB | `/bin/true`, but not a shell |
/// | 384 KiB | `/bin/sh -c 'echo hi'` and `busybox ls` |
///
/// So the floor sits AT the largest measured value where nothing ran, and the refusal is `< FLOOR`:
/// it can only ever reject a cap that cannot start a box, and never one that measurably works. It is
/// deliberately NOT docker's 6 MiB minimum, which would refuse the 384 KiB case that runs here.
pub const MIN_MEMORY_CAP_BYTES: u64 = 128 * 1024;

/// Is this memory cap below the floor a box needs to start? See [`MIN_MEMORY_CAP_BYTES`]. One
/// definition, so the CLI flag, a compose file's keys and a profile's `memory` field cannot disagree
/// about which caps are impossible.
#[must_use]
pub fn memory_cap_below_floor(bytes: u64) -> bool {
    bytes < MIN_MEMORY_CAP_BYTES
}

/// Parse a binary size like `512m`, `1g`, `512mb`, `2t`, or a bare byte count (`268435456`) into
/// bytes. Units are binary (`k`=1024). An optional trailing `b` is accepted (`mb`==`m`), as is
/// surrounding whitespace. Returns `None` on a malformed, zero, or overflowing value - callers layer
/// their own upper cap / `Result` / error message. One source of truth for `--memory`, `--size`,
/// vdisk sizes and profile size fields, so they can never disagree on what `512m` means.
///
/// NO FLOOR HERE, on purpose: a 64 KiB `--tmpfs` or `--shm-size` is a legitimate size, and only a
/// memory CAP is impossible that small. The floor is [`memory_cap_below_floor`], applied by the
/// callers that parse a cap.
pub fn parse_binary_size(s: &str) -> Option<u64> {
    const K: u64 = 1024;
    let lower = s.trim().to_ascii_lowercase();
    // "gib"→"g", "gb"→"g", "512 b"→"512". THE IEC FORM IS STRIPPED FIRST, and it has to be: one pass
    // of `strip_suffix('b')` turns "2gib" into "2gi", whose last character is not a unit, so the most
    // precise spelling of a binary size was the one form this parser refused while it accepted the
    // sloppier "2gb". An operator who writes what they mean got an error; one who writes "2gb" did
    // not. The units here have always been binary, so "gib" and "gb" name the same number and both
    // are taken.
    let t = lower
        .strip_suffix("ib")
        .or_else(|| lower.strip_suffix('b'))
        .unwrap_or(&lower)
        .trim_end();
    let (num, mult) = match t.chars().last()? {
        'k' => (&t[..t.len() - 1], K),
        'm' => (&t[..t.len() - 1], K * K),
        'g' => (&t[..t.len() - 1], K * K * K),
        't' => (&t[..t.len() - 1], K * K * K * K),
        '0'..='9' => (t, 1),
        _ => return None,
    };
    let num = num.trim();
    if let Some(n) = num.parse::<u64>().ok().and_then(|n| n.checked_mul(mult)) {
        return Some(n).filter(|b| *b > 0);
    }
    // A FRACTIONAL SIZE, WHICH DOCKER ACCEPTS AND THIS PARSER REFUSED. Compose sizes go through
    // go-units, whose `RAMInBytes` parses a float, so `1.5g` is an ordinary thing to write in a
    // compose file. MEASURED on Docker's OWN `minecraft` sample, which sets
    // `deploy.resources.limits.memory: 1.5G`: the stack died with `usage: kern --memory <size>`,
    // an error about kern's flag for a value the user never typed.
    //
    // THE CHARSET IS CHECKED EXPLICITLY rather than left to `f64::from_str`, which also accepts
    // `1e3`, `inf`, `NaN` and a sign. A size is digits with at most one dot; everything else is a
    // typo, and a parser that silently read `inf` or `-1` as a memory cap would be worse than one
    // that refuses a fraction.
    let mut dots = 0usize;
    if num.is_empty()
        || !num.bytes().all(|c| {
            if c == b'.' {
                dots += 1;
                true
            } else {
                c.is_ascii_digit()
            }
        })
        || dots != 1
    {
        return None;
    }
    let f: f64 = num.parse().ok()?;
    // Truncating, which is what go-units does: `1.5g` is 1610612736 bytes under both.
    let bytes = f * mult as f64;
    if !bytes.is_finite() || bytes < 1.0 || bytes >= u64::MAX as f64 {
        return None;
    }
    Some(bytes as u64)
}

/// The longest pod, volume, network, secret or profile name, in bytes: the same bound and the same
/// derivation as [`BoxName::MAX_LEN`]. Each becomes a directory or a cgroup leaf with a short prefix,
/// inside `NAME_MAX` (255); no unix socket path and no interface name is built from it (bridges are
/// `kbr<N>`).
///
/// IT WAS 64, and a compose project name becomes the pod's name: MEASURED against Docker, a
/// 72-character `COMPOSE_PROJECT_NAME` that Docker Compose accepted was refused by kern with
/// "invalid pod name ... max 64", before a single service started.
pub const RESOURCE_NAME_MAX: usize = 200;

/// `v` on one line of a record: its tabs, line breaks and backslashes escaped.
#[must_use]
pub fn on_one_line(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

/// What [`on_one_line`] was given.
#[must_use]
pub fn off_one_line(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut it = v.chars();
    while let Some(ch) = it.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match it.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// A line of an image's record, its key `k` and its value `v`: under a key that ends in `+` the value is one of several lines,
/// as [`on_one_line`] wrote it.
#[must_use]
pub fn record_value<'a>(k: &'a str, v: &'a str) -> (&'a str, std::borrow::Cow<'a, str>) {
    match k.strip_suffix('+') {
        Some(k) => (k, off_one_line(v).into()),
        None => (k, v.into()),
    }
}

/// The shared rule for a kern resource name - volume, secret, pod, profile/vdisk. Each becomes a
/// filesystem path component and/or a `kind:name` attach token, so: non-empty, at most
/// [`RESOURCE_NAME_MAX`] bytes, charset
/// `[A-Za-z0-9_.-]`, no `..` substring (path escape), no leading `-` (argument injection) or `.`
/// (dotfiles / `.`/`..`). One definition so the four callers can't drift into subtly different rules
/// (a name valid for a pod but not a volume, etc.). Callers layer their own error message / type.
pub fn valid_resource_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= RESOURCE_NAME_MAX
        && !name.contains("..")
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// Format a byte count for display with binary units: an exact multiple prints as an integer
/// (`512M`, `2G`), otherwise one decimal (`1.5G`), and anything below 1 KiB as `N B` (so `0` reads
/// `0 B`, not `0K`). One convention for the box banner, `ps`/`stats`, `top` and volume sizes, so the
/// same `512 MiB` never renders three different ways.
pub fn fmt_bytes(b: u64) -> String {
    const K: u64 = 1024;
    for (unit, sz) in [("T", K.pow(4)), ("G", K.pow(3)), ("M", K.pow(2)), ("K", K)] {
        if b >= sz {
            return if b % sz == 0 {
                format!("{}{unit}", b / sz)
            } else {
                format!("{:.1}{unit}", b as f64 / sz as f64)
            };
        }
    }
    format!("{b} B")
}

/// Right-pad `text` to `width` VISIBLE columns (Unicode scalar count), returning `pad + text`. Use this
/// instead of `{:>width}` when the cell may contain a multi-byte glyph like `∞` (1 column, 3 bytes):
/// the `{:>N}` formatter counts bytes, so it would misalign the column. Apply any colour AFTER padding
/// (colour codes are zero-width and must not count toward the field). One helper for the volume QUOTA
/// cell in `kern volume ls` and the `kern top` Storage tab, so the two can't drift.
pub fn pad_visible(text: &str, width: usize) -> String {
    let pad = width.saturating_sub(text.chars().count());
    format!("{}{}", " ".repeat(pad), text)
}

/// Whether `c` must never reach a terminal inside a string kern did not write.
///
/// THREE FILTERS HAD THE SAME JOB AND THE SAME GAP. `kern-oci`'s `without_control_chars`, and
/// `scrub`/`scrub_message` in the CLI, each tested `char::is_control()` and each therefore drew the
/// line at the same wrong place. `is_control()` is the `Cc` category: C0, DEL and C1. That stops the
/// attack they were written for, which is measured and still stopped: a registry answering a failed
/// login with `denied\e[2K\e[1A\e[32m logged in` repaints the line above it, and ESC and carriage
/// return are `Cc`.
///
/// IT DOES NOT STOP THE `Cf` CATEGORY, which is where the bidirectional overrides live. MEASURED on
/// 2026-09-19 against a hostile registry on loopback: a token-endpoint body carrying U+202E reached
/// the terminal intact through `kern pull`, as did U+200B, U+200E and U+200F. U+202E does not move a
/// cursor; it changes the ORDER the characters after it are drawn in, so a refusal can be made to
/// read as something else without a single control character. That is the CVE-2021-42574 class, and
/// it defeats a filter aimed at escape sequences precisely because it is not one.
///
/// WHAT IS DROPPED, and why the list is explicit rather than "every `Cf`". The embedding, override
/// and isolate controls (U+202A-U+202E, U+2066-U+2069), the implicit marks (U+200E, U+200F, U+061C),
/// the zero-width characters that hide a difference between two strings (U+200B-U+200D), and the
/// byte-order mark (U+FEFF). `Cf` also holds characters that legitimately shape text in languages
/// kern's users write, so the rule names what it removes instead of removing a whole category.
///
/// A NEWLINE IS STILL A CONTROL CHARACTER HERE. Whether to keep one is the caller's decision, not
/// this predicate's: a table cell must not carry it and a multi-line error message must, which is
/// exactly the distinction `scrub` and `scrub_message` already draw.
pub fn is_terminal_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}')
}

/// Render `items` as a JSON array, `render` producing each element.
///
/// Eight emitters had written the same loop by hand: open a `[`, `enumerate`, push a `,` when the
/// index is non-zero, close with `]`. The separator is the whole risk. Getting it wrong in one of
/// eight places produces output that is not JSON at all, and the consumer that finds out is a script
/// in someone else's pipeline. Written once, it cannot be got wrong in the ninth.
///
/// `render` returns an owned `String` because that is what every caller already builds with
/// `format!`. These run once per invocation over a list a human asked for, never in a box-start
/// path, so the allocation per element is not on any hot path; the array itself reserves once.
pub fn json_array<T>(items: &[T], mut render: impl FnMut(&T) -> String) -> String {
    let mut out = String::with_capacity(items.len() * 64 + 2);
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&render(item));
    }
    out.push(']');
    out
}

/// `$XDG_CACHE_HOME`, or `$HOME/.cache` when it is unset or empty: the user's cache directory, which
/// is where kern's image cache and the Docker API's staged archives live. `None` without either.
pub fn xdg_cache_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".cache"))
        })
}

/// `$XDG_DATA_HOME` (absolute, as the spec has it) else `~/.local/share`: where kern keeps its
/// persistent data under `kern/` (kept boxes, volumes, builds), as `xdg_cache_dir` is for the cache.
pub fn xdg_data_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .filter(|h| h.is_absolute())
                .map(|h| h.join(".local/share"))
        })
}

/// `$XDG_CONFIG_HOME` (absolute) else `~/.config`: where the systemd user units kern writes live
/// (`systemd/user/`).
pub fn xdg_config_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .filter(|h| h.is_absolute())
                .map(|h| h.join(".config"))
        })
}

/// Unix seconds as RFC 3339 UTC (`2026-11-21T12:00:00Z`), which Docker clients parse: one formatter
/// for kern's Docker API and the image history kern records.
pub fn rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Docker's `RepoDigests` entry for image `name` pulled by `digest`: the repository without its tag,
/// `@`, the digest (`alpine:3.19` + `sha256:ab` -> `alpine@sha256:ab`). A `localhost:5000/app` keeps
/// its port, and a reference already `repo@sha256:...` keeps its repository. One rule for the CLI
/// (`kern inspect`) and the Docker API, so the two cannot spell the same image differently.
pub fn repo_digest_ref(name: &str, digest: &str) -> String {
    let repo = name.split('@').next().unwrap_or(name);
    let repo = match repo.rsplit_once(':') {
        Some((r, t)) if !t.contains('/') => r,
        _ => repo,
    };
    format!("{repo}@{digest}")
}

/// Escape `s` as a JSON string literal, quotes included.
///
/// Lives here and not next to one emitter because FIVE verbs print JSON (`ps`, `images`, `stats`,
/// `inspect`, `volume ls`) and a second copy of an escaper is how one of them ends up not escaping
/// something. The control-character branch is the security-relevant one: a box name or a volume
/// name is attacker-influenced in the case kern exists for, and a raw `0x1b` reaching a terminal
/// that cats the output is a repaint of kern's own words. Same defect class as the `kern.toml`
/// backend field, closed here by construction for every caller at once.
///
/// Not zero-copy on purpose: the escaped form is a different length than the input in the general
/// case, and these emitters run once per invocation on a list a human asked for, not in a box-start
/// path. The capacity is pre-reserved so the common case (nothing to escape) is a single allocation.
pub fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c.is_control() => o.push_str(&format!("\\u{:04x}", c as u32)),
            _ => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Is this boolean env flag SET? A variable exported but EMPTY counts as unset.
///
/// `KERN_NO_SCOPE= kern box …`, and the `export FOO=${FOO:-}` idiom every CI script uses, both leave the
/// name present with an empty value. Read with a bare `is_some()`, which meant "the flag is on", so on a
/// host where the systemd scope IS the enforcement (a Raspberry Pi 5, measured 2026-07-30) an empty
/// `KERN_NO_SCOPE` left `--memory` at `max` and a workload 3x over its cap exited 0, with nothing
/// printed. The project already treats an exported-but-blank `KERN_CONFIG` and `XDG_CONFIG_HOME` as
/// unset for exactly this reason; the boolean flags had never been given the rule.
pub fn env_flag(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// Is kern's own PROGRESS output wanted here? True only when stderr is a terminal.
///
/// kern and a box's workload share one stderr, and kern's launcher writes progress into it: pull
/// steps, layer lines, per-service compose bring-up. In a terminal that is the point. Anywhere else
/// it is contamination of someone else's stream, and the SDK made the cost concrete: `run_code` on an
/// uncached image came back with six `→ layer …` lines sitting in front of the program's own output,
/// and an agent reading that result spent its context on kern's housekeeping.
///
/// The repo already had this rule for the `kern box` status panel ("ONLY when stderr is a terminal, so
/// pipes/scripts/`kern logs` stay clean"); the pull and compose paths never adopted it. One predicate
/// now, so a new progress line inherits the rule instead of having to remember it. `scripts/progress-
/// is-tty-gated.py` fails the build on a progress line that goes out any other way.
///
/// NOT for errors, warnings or `kern: note:` advice. Those are how kern reports something the user has
/// to act on, and a pipe is exactly where they must still arrive: silence there would trade one wrong
/// behaviour for a worse one. This gates the narrator, not the messenger.
pub fn progress_wanted() -> bool {
    use std::io::IsTerminal;
    match progress_mode() {
        ProgressMode::Quiet | ProgressMode::Json => return false,
        ProgressMode::Plain | ProgressMode::Tty => return true,
        ProgressMode::Auto => {}
    }
    match PROGRESS_TERMINAL.load(std::sync::atomic::Ordering::Acquire) {
        PROGRESS_NOT_TERMINAL => false,
        PROGRESS_IS_TERMINAL => true,
        _ => std::io::stderr().is_terminal(),
    }
}

/// How kern reports its progress: `--progress` on `kern build` and `kern compose`, or
/// `KERN_PROGRESS` (which the flag sets for every kern it starts).
///
/// * `auto` (default): `tty` when stderr is a terminal, else `plain`.
/// * `tty`: the lines, plus a live view on the terminal where a command draws one.
/// * `plain`: the lines, never redrawn: what a log file or CI reads.
/// * `json`: nothing on stderr from the narrator; one JSON object per event on stdout (`"schema":1`).
/// * `quiet`: no progress at all. Errors, warnings and notes are never progress, and still arrive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressMode {
    Auto,
    Tty,
    Plain,
    Json,
    Quiet,
}

impl ProgressMode {
    pub const WORDS: [&'static str; 5] = ["auto", "tty", "plain", "json", "quiet"];

    pub fn parse(w: &str) -> Option<Self> {
        match w.trim() {
            "auto" => Some(Self::Auto),
            "tty" => Some(Self::Tty),
            "plain" => Some(Self::Plain),
            "json" => Some(Self::Json),
            "quiet" => Some(Self::Quiet),
            _ => None,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Tty => "tty",
            Self::Plain => "plain",
            Self::Json => "json",
            Self::Quiet => "quiet",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Auto => 1,
            Self::Tty => 2,
            Self::Plain => 3,
            Self::Json => 4,
            Self::Quiet => 5,
        }
    }

    fn of_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Self::Auto),
            2 => Some(Self::Tty),
            3 => Some(Self::Plain),
            4 => Some(Self::Json),
            5 => Some(Self::Quiet),
            _ => None,
        }
    }
}

/// 0 = not decided yet (read `KERN_PROGRESS` on first use), else [`ProgressMode::code`].
static PROGRESS_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The mode in force: what [`set_progress_mode`] set, else `KERN_PROGRESS`, else `auto`. A value
/// `KERN_PROGRESS` does not name is `auto`: a narrator setting must never stop a command.
pub fn progress_mode() -> ProgressMode {
    if let Some(m) = ProgressMode::of_code(PROGRESS_MODE.load(std::sync::atomic::Ordering::Acquire))
    {
        return m;
    }
    let m = std::env::var("KERN_PROGRESS")
        .ok()
        .and_then(|v| ProgressMode::parse(&v))
        .unwrap_or(ProgressMode::Auto);
    PROGRESS_MODE.store(m.code(), std::sync::atomic::Ordering::Release);
    m
}

/// Set the mode for this process (the `--progress` flag).
pub fn set_progress_mode(m: ProgressMode) {
    PROGRESS_MODE.store(m.code(), std::sync::atomic::Ordering::Release);
}

/// The mode with `auto` resolved: `tty` when the user's stderr is a terminal, else `plain`.
pub fn progress_mode_resolved() -> ProgressMode {
    use std::io::IsTerminal;
    match progress_mode() {
        ProgressMode::Auto => {
            let tty = match PROGRESS_TERMINAL.load(std::sync::atomic::Ordering::Acquire) {
                PROGRESS_NOT_TERMINAL => false,
                PROGRESS_IS_TERMINAL => true,
                _ => std::io::stderr().is_terminal(),
            };
            if tty {
                ProgressMode::Tty
            } else {
                ProgressMode::Plain
            }
        }
        m => m,
    }
}

/// Write one progress EVENT as a JSON line on stdout, in `json` mode only (`body` is the object's
/// fields after `"type"`, already JSON, e.g. `"step":1`). Every event carries `"schema":1`, its type
/// and the time in ms; one `write` per line, so events from threads never interleave.
/// Called by the image pull after each layer is in place: `(image, layers done, layers in all)`.
/// kern-cli registers one to update a service's row; nothing is called before that.
pub type PullLayerHook = fn(&str, usize, usize);

static PULL_LAYER_HOOK: std::sync::OnceLock<PullLayerHook> = std::sync::OnceLock::new();

/// Register the [`PullLayerHook`] (once per process).
pub fn set_pull_layer_hook(f: PullLayerHook) {
    let _ = PULL_LAYER_HOOK.set(f);
}

/// The pull finished layer `done` of `total` of `image`: tell the hook, when one is registered.
pub fn pull_layer_done(image: &str, done: usize, total: usize) {
    if let Some(f) = PULL_LAYER_HOOK.get() {
        f(image, done, total);
    }
}

/// Where [`progress_event`] writes: the process's ORIGINAL stdout, which a command that moves its
/// narration onto stderr (compose's `narration_to_stderr`) records here; `-1` means fd 1.
static PROGRESS_EVENT_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Record the descriptor events go to (the original stdout), see [`PROGRESS_EVENT_FD`].
pub fn set_progress_event_fd(fd: i32) {
    PROGRESS_EVENT_FD.store(fd, std::sync::atomic::Ordering::Release);
}

pub fn progress_event(kind: &str, body: &str) {
    use std::io::Write;
    if progress_mode() != ProgressMode::Json {
        return;
    }
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let sep = if body.is_empty() { "" } else { "," };
    let line = format!(
        "{{\"schema\":1,\"type\":{},\"t\":{ms}{sep}{body}}}\n",
        json_str(kind)
    );
    let fd = PROGRESS_EVENT_FD.load(std::sync::atomic::Ordering::Acquire);
    if fd >= 0 {
        use std::os::fd::FromRawFd;
        // SAFETY: `fd` is the descriptor `set_progress_event_fd` was given, owned elsewhere for the
        // life of the process; `ManuallyDrop` keeps this temporary `File` from closing it.
        let mut f = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
        let _ = f.write_all(line.as_bytes());
        return;
    }
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    let _ = out.flush();
}

/// What [`progress_wanted`] answers while this process's fd 2 is NOT the stream the user is reading.
///
/// `kern build` points fd 2 at a pipe for its whole life, teed to the real stderr and to the build's
/// log (`kern build logs`). Asked of fd 2, "is this a terminal?" was then always no, so a build on a
/// terminal printed none of its step lines, the one that says why it took the flat path included,
/// and its log held none either. MEASURED on 0.30.2 under a pty: `built '<tag>'` and nothing before
/// it. The redirecting code records what the REAL stderr was before it redirects, and clears it when
/// it restores fd 2. One atomic, so the gate stays lock-free and cannot fail.
static PROGRESS_TERMINAL: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(PROGRESS_ASK_FD2);
const PROGRESS_ASK_FD2: u8 = 0;
const PROGRESS_NOT_TERMINAL: u8 = 1;
const PROGRESS_IS_TERMINAL: u8 = 2;

/// Set ([`Some`]) or clear ([`None`]) the answer [`progress_wanted`] gives instead of asking fd 2.
/// For the one caller that redirects fd 2 and tees it to the user: see [`PROGRESS_TERMINAL`].
pub fn set_progress_terminal(real_stderr_is_terminal: Option<bool>) {
    let v = match real_stderr_is_terminal {
        None => PROGRESS_ASK_FD2,
        Some(false) => PROGRESS_NOT_TERMINAL,
        Some(true) => PROGRESS_IS_TERMINAL,
    };
    PROGRESS_TERMINAL.store(v, std::sync::atomic::Ordering::Release);
}

/// Whether a build's STEP LINES (`[2/5] RUN ...`) are printed: in every mode but `quiet` and `json`.
///
/// Not [`progress_wanted`], which answers for the decorative narration and is off when stderr is not a
/// terminal. A step line is what a CI log or a pipe needs to show where a build is, so `auto` writes
/// it there as `plain` does. MEASURED on 0.51.3: `kern build ... 2>&1 | cat` printed no step at all.
pub fn build_steps_wanted() -> bool {
    !matches!(progress_mode(), ProgressMode::Quiet | ProgressMode::Json)
        && !LIVE_VIEW.load(std::sync::atomic::Ordering::Acquire)
}

/// Whether a live view is drawing the steps on the terminal: the step lines are its rows then, and
/// printing them too would say everything twice.
static LIVE_VIEW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by the live view when it starts and when it ends.
pub fn set_live_view(on: bool) {
    LIVE_VIEW.store(on, std::sync::atomic::Ordering::Release);
}

/// [`progress`] for a build's step lines; see [`build_steps_wanted`].
#[macro_export]
macro_rules! progress_step {
    ($($arg:tt)*) => {{
        if $crate::build_steps_wanted() {
            eprintln!($($arg)*);
        }
    }};
}

/// Write one line of kern's own progress to stderr, and ONLY when [`progress_wanted`].
///
/// Same arguments as `eprintln!`. Every progress line in the workspace goes through this; the gate
/// script enforces it, because the failure it prevents is a line nobody thought of as output.
#[macro_export]
macro_rules! progress {
    ($($arg:tt)*) => {{
        if $crate::progress_wanted() {
            eprintln!($($arg)*);
        }
    }};
}

#[cfg(test)]
mod tests {

    /// Docker's `RepoDigests` shape: the repository, its registry port kept, without the tag.
    #[test]
    fn repo_digest_ref_drops_the_tag_and_keeps_a_port() {
        assert_eq!(
            repo_digest_ref("alpine:3.19", "sha256:ab"),
            "alpine@sha256:ab"
        );
        assert_eq!(repo_digest_ref("alpine", "sha256:ab"), "alpine@sha256:ab");
        assert_eq!(
            repo_digest_ref("localhost:5000/app:1", "sha256:ab"),
            "localhost:5000/app@sha256:ab"
        );
        assert_eq!(
            repo_digest_ref("localhost:5000/app", "sha256:ab"),
            "localhost:5000/app@sha256:ab"
        );
        assert_eq!(
            repo_digest_ref("ghcr.io/o/a@sha256:ab", "sha256:ab"),
            "ghcr.io/o/a@sha256:ab"
        );
    }

    use super::*;

    /// THE GATE ANSWERS FOR THE STREAM THE USER READS, once someone has said what it is.
    ///
    /// `kern build` points fd 2 at a pipe it tees to the terminal, so asked of fd 2 the gate said
    /// "not a terminal" for every build and none printed a step line (measured on 0.30.2 under a
    /// pty). The override is set by that one caller and cleared when it restores fd 2; cleared, the
    /// gate asks fd 2 again, which under `cargo test` is not a terminal.
    #[test]
    fn the_progress_gate_answers_for_the_real_stderr_while_fd2_is_redirected() {
        use std::io::IsTerminal;
        let asked_fd2 = std::io::stderr().is_terminal();
        set_progress_terminal(Some(true));
        assert!(progress_wanted(), "the override says a terminal");
        set_progress_terminal(Some(false));
        assert!(!progress_wanted(), "the override says not a terminal");
        set_progress_terminal(None);
        assert_eq!(
            progress_wanted(),
            asked_fd2,
            "cleared, the gate asks fd 2 again"
        );
    }

    #[test]
    fn fmt_bytes_convention() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(256 * 1024), "256K");
        assert_eq!(fmt_bytes(512 * 1024 * 1024), "512M");
        assert_eq!(fmt_bytes(1024 * 1024 * 1024), "1G");
        assert_eq!(fmt_bytes(1536 * 1024 * 1024), "1.5G"); // non-exact → one decimal
        assert_eq!(fmt_bytes(2 * 1024u64.pow(4)), "2T");
    }

    #[test]
    fn pad_visible_counts_columns_not_bytes() {
        // A 3-byte 1-column glyph pads by COLUMN width, so the field is 10 columns wide (not 8).
        assert_eq!(pad_visible("∞", 10), "         ∞"); // 9 spaces + ∞ = 10 columns
        assert_eq!(pad_visible("∞", 10).chars().count(), 10);
        assert_eq!(pad_visible("2G", 10), "        2G");
        // Text already at/over width isn't truncated (saturating pad = 0).
        assert_eq!(pad_visible("1234567890", 10), "1234567890");
        assert_eq!(pad_visible("overlong", 3), "overlong");
    }

    #[test]
    fn parse_binary_size_units_and_forms() {
        assert_eq!(parse_binary_size("512"), Some(512));
        assert_eq!(parse_binary_size("1k"), Some(1024));
        assert_eq!(parse_binary_size("512m"), Some(512 * 1024 * 1024));
        assert_eq!(parse_binary_size("2g"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_binary_size("64t"), Some(64 * 1024u64.pow(4)));
        assert_eq!(parse_binary_size("512mb"), parse_binary_size("512m")); // trailing 'b' allowed
        assert_eq!(parse_binary_size(" 1G "), Some(1024 * 1024 * 1024)); // whitespace tolerant
        assert_eq!(parse_binary_size("0"), None); // zero rejected
        assert_eq!(parse_binary_size("abc"), None);
        assert_eq!(parse_binary_size(""), None);
        assert_eq!(parse_binary_size("b"), None);
    }

    /// A FRACTIONAL SIZE IS A SIZE, because Docker's own samples write one.
    ///
    /// Compose sizes are parsed by go-units, which takes a float, so `1.5G` is ordinary in a compose
    /// file. MEASURED on Docker's `minecraft` sample (`deploy.resources.limits.memory: 1.5G`): the
    /// stack died with a usage error about kern's `--memory` flag. After the change the box comes up
    /// and its own cgroup reads `memory.max` = 1610612736, which is the number this test asserts.
    #[test]
    fn parse_binary_size_takes_a_fraction_and_still_refuses_a_non_number() {
        assert_eq!(parse_binary_size("1.5g"), Some(1_610_612_736));
        assert_eq!(parse_binary_size("1.5G"), Some(1_610_612_736));
        assert_eq!(parse_binary_size("1.5gb"), Some(1_610_612_736));
        assert_eq!(parse_binary_size("0.5k"), Some(512));
        // Truncating, which is what go-units does, so the two agree on the awkward values too.
        assert_eq!(parse_binary_size("1.7"), Some(1));
        // THE INTEGER PATH IS UNCHANGED AND EXACT. A size big enough to lose precision as an `f64`
        // must not start going through the float branch: 2^53 + 1 bytes is representable as a `u64`
        // and is not as an `f64`, so this asserts the integer parse still runs first.
        assert_eq!(
            parse_binary_size("9007199254740993"),
            Some(9_007_199_254_740_993)
        );
        // WHAT A FLOAT PARSER WOULD HAVE TAKEN AND A SIZE MUST NOT. `f64::from_str` accepts every
        // one of these, and a memory cap of `inf` or `-1` is worse than a refused fraction.
        // A LEADING DOT IS A NUMBER: Go's `ParseFloat` reads ".5" and so does this, so the two
        // agree that `.5g` is half a gibibyte rather than one of them refusing it.
        assert_eq!(parse_binary_size(".5g"), Some(512 * 1024 * 1024));
        for junk in [
            "1e3", "inf", "-inf", "NaN", "-1", "-1g", "1.2.3", "1.", "1 . 5", ".",
        ] {
            assert_eq!(parse_binary_size(junk), None, "{junk} must not parse");
        }
        // A LEADING `+` IS TAKEN, AND THAT PREDATES THIS CHANGE: `u64::from_str` accepts one, so the
        // integer branch has always read `+5` as 5. Recorded rather than quietly left untested, so
        // that whoever decides to tighten it is changing something this file says out loud.
        assert_eq!(parse_binary_size("+5"), Some(5));
        assert_eq!(parse_binary_size("+5g"), Some(5 * 1024 * 1024 * 1024));
        // Zero stays rejected however it is spelled: a cap of nothing is not a cap.
        assert_eq!(parse_binary_size("0.0g"), None);
        assert_eq!(parse_binary_size("0.0000001k"), None);
    }

    #[test]
    fn box_name_accepts_sane_identifiers() {
        for ok in ["web", "my_box", "api-1", "v2.3", "_internal", "A0"] {
            assert_eq!(
                BoxName::parse(ok).unwrap().as_str(),
                ok,
                "should accept {ok}"
            );
        }
    }

    #[test]
    fn box_name_rejects_traversal_and_separators() {
        for bad in ["../etc", "a/b", "a\\b", "..", ".", "", "/etc/passwd"] {
            assert!(BoxName::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn box_name_rejects_injection_class() {
        // leading '-' (flag injection), leading '.' (dotfiles), shell metachars, whitespace,
        // control chars, NUL and non-ascii must all be rejected.
        for bad in [
            "-rf",
            "--plan",
            ".hidden",
            "web;rm",
            "$(id)",
            "a b",
            "tab\there",
            "💥",
        ] {
            assert!(BoxName::parse(bad).is_err(), "should reject {bad:?}");
        }
        assert!(BoxName::parse("nul\0byte").is_err());
    }

    #[test]
    fn box_name_enforces_length_cap() {
        assert!(BoxName::parse(&"a".repeat(BoxName::MAX_LEN)).is_ok());
        assert!(BoxName::parse(&"a".repeat(BoxName::MAX_LEN + 1)).is_err());
        // THE LENGTH A REAL COMPOSE PROJECT PRODUCES. `<project>-<service>` is what Docker Compose
        // names a container, and Sentry self-hosted's longest is 71 bytes - refused outright while
        // the limit was 64, on a name `docker compose up` accepts. The name kern derives from it
        // (`kern-box-<name>-<pid>`, plus `.scope` as a systemd unit) still fits every limit below.
        let real = "sentry-self-hosted-snuba-subscription-consumer-generic-metrics-counters";
        assert_eq!(real.len(), 71);
        assert!(BoxName::parse(real).is_ok(), "{real}");
        let derived = format!(
            "kern-box-{}-{}.scope",
            "a".repeat(BoxName::MAX_LEN),
            u32::MAX
        );
        assert!(
            derived.len() < 255,
            "the longest name kern builds must fit NAME_MAX and a systemd unit name: {}",
            derived.len()
        );
    }
}

#[cfg(test)]
mod an_exported_but_empty_flag_is_not_set {
    use super::*;

    #[test]
    fn empty_counts_as_unset_because_that_is_what_a_shell_means_by_it() {
        // The shape that silently disabled cap enforcement: `KERN_NO_SCOPE= kern box …`, and the
        // `export FOO=${FOO:-}` idiom, both leave the name present with an empty value.
        let name = "KERN_TEST_FLAG_EMPTY_IS_UNSET";
        std::env::remove_var(name);
        assert!(!env_flag(name), "absent must be off");
        std::env::set_var(name, "");
        assert!(!env_flag(name), "exported but EMPTY must be off");
        std::env::set_var(name, "1");
        assert!(env_flag(name), "a value must be on");
        std::env::set_var(name, "0");
        assert!(
            env_flag(name),
            "any non-empty value is on: this is a presence flag, not a boolean"
        );
        std::env::remove_var(name);
    }
}

/// Every spelling of a size that is accepted must mean the same number.
#[cfg(test)]
mod what_may_not_reach_a_terminal {
    use super::is_terminal_unsafe;

    /// THE `Cc` LINE WAS THE WRONG LINE, and three filters had drawn it.
    ///
    /// Measured on 2026-09-19 against a hostile registry on loopback: `kern pull` printed U+202E,
    /// U+200B, U+200E and U+200F straight from the remote body while correctly dropping ESC and
    /// carriage return. `char::is_control()` is `Cc`; the bidirectional overrides are `Cf`, so a
    /// filter written against escape sequences never saw them. U+202E does not move a cursor - it
    /// reverses the drawing order of what follows, which is enough to make a refusal read as
    /// something else.
    ///
    /// BOTH DIRECTIONS, because a predicate that answered true for everything would pass a test
    /// that only listed what must go. Ordinary text, including the non-ASCII text kern's own
    /// messages carry, must survive untouched.
    #[test]
    fn the_bidi_and_invisible_characters_go_and_ordinary_text_stays() {
        for c in [
            '\u{1b}', '\r', '\n', '\t', '\u{0}', '\u{7f}', '\u{9b}', // the Cc line, unchanged
            '\u{202E}', '\u{202D}', '\u{202A}', '\u{2066}', '\u{2069}', // overrides, isolates
            '\u{200B}', '\u{200E}', '\u{200F}', '\u{061C}', '\u{FEFF}', // invisible marks
        ] {
            assert!(is_terminal_unsafe(c), "{c:?} must never reach a terminal");
        }
        for c in ['a', ' ', '/', ':', '-', 'e', '.', '3', 'e', 'a', 'o', 'u'] {
            assert!(!is_terminal_unsafe(c), "{c:?} is ordinary text");
        }
    }
}

#[cfg(test)]
mod size_spellings {
    use super::parse_binary_size as p;

    const G: u64 = 1 << 30;

    /// The case this module was written for. `2gb` was accepted and `2GiB`, the precise spelling of
    /// exactly the same quantity, was the one form refused: one pass of `strip_suffix('b')` left
    /// `2gi`, whose last character is not a unit.
    #[test]
    fn the_iec_spelling_agrees_with_the_short_one() {
        for s in [
            "2g", "2G", "2gb", "2GB", "2gib", "2GiB", "2GIB", "2 g", "2 GiB", " 2g ",
        ] {
            assert_eq!(p(s), Some(2 * G), "{s:?}");
        }
    }

    #[test]
    fn every_unit_takes_the_iec_form() {
        assert_eq!(p("512kib"), p("512k"));
        assert_eq!(p("512mib"), p("512m"));
        assert_eq!(p("512gib"), p("512g"));
        assert_eq!(p("1tib"), p("1t"));
    }

    /// The units were always binary, so the IEC spelling must not be read as a decimal one: `1gib`
    /// is 1073741824 and not 1000000000. Asserting the value, not just the agreement, because two
    /// spellings could agree on the wrong number.
    #[test]
    fn the_units_are_binary_and_stay_binary() {
        assert_eq!(p("1kib"), Some(1024));
        assert_eq!(p("1mib"), Some(1024 * 1024));
        assert_eq!(p("1gib"), Some(G));
        assert_eq!(p("1tib"), Some(1024 * G));
    }

    /// A suffix is not a size on its own, and nothing here may make one parse.
    ///
    /// `"2.5gib"` USED TO BE IN THIS LIST AND WAS MOVED OUT ON PURPOSE. It is not a bare unit: it is
    /// a fractional size, refused as a side effect of an integer-only parse rather than by any rule
    /// this test states. It now parses, because Docker's own samples write one, and it is asserted
    /// in `parse_binary_size_takes_a_fraction_and_still_refuses_a_non_number` with its value. A
    /// negative fraction stays here, where it belongs.
    #[test]
    fn a_bare_unit_is_still_refused() {
        for s in [
            "", " ", "b", "gib", "ib", "g", "kib", "two gib", "-2gib", "-2.5gib", "gib2",
        ] {
            assert_eq!(p(s), None, "{s:?}");
        }
    }

    /// Zero is not a size any caller can use, whichever way it is spelled.
    #[test]
    fn zero_is_refused_in_every_spelling() {
        for s in ["0", "0k", "0gib", "0 GiB", "0b"] {
            assert_eq!(p(s), None, "{s:?}");
        }
    }
}
