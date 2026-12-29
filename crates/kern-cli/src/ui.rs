//! Terminal styling: ANSI colours when stdout is a TTY and `NO_COLOR` is unset (else no-ops), the
//! `kern` wordmark, and the `kern box` status panel. Dependency-free - raw escape strings, gated
//! once. Because the colour fields are `""` when colour is off, call sites interpolate
//! unconditionally and piped/non-tty output (and the test harness) stays plain.

use std::io::IsTerminal;

/// ANSI codes, or `""` each when colour is disabled.
pub struct Palette {
    pub b: &'static str, // bold
    pub c: &'static str, // cyan
    pub d: &'static str, // dim
    pub g: &'static str, // green  - isolated / on / healthy
    pub y: &'static str, // yellow - open but deliberate (a heads-up, not an error)
    pub r: &'static str, // red    - bad / unhealthy
    pub z: &'static str, // reset
}

impl Palette {
    /// Every code empty: the palette a test renders through, so an assertion about a table's SHAPE
    /// is about characters a reader sees and not about escape sequences. Without it a test has to
    /// strip colour itself, which is a second definition of what colour is.
    ///
    /// TEST-ONLY, because production never wants a palette chosen by hand: `detect` answers from the
    /// stream, and a second way to get an uncoloured one is a second place for the rule to drift.
    #[cfg(test)]
    #[must_use]
    pub fn plain() -> Self {
        Self::for_stream(false)
    }

    /// Colour on iff stdout is a terminal and `NO_COLOR` is unset (the de-facto standard).
    pub fn detect() -> Self {
        Self::for_stream(std::io::stdout().is_terminal())
    }

    /// Colour on iff stderr is a terminal and `NO_COLOR` is unset - for the box status panel, which
    /// prints to stderr so it never mixes with the box's own stdout.
    pub fn detect_stderr() -> Self {
        Self::for_stream(std::io::stderr().is_terminal())
    }

    fn for_stream(is_tty: bool) -> Self {
        if crate::global_env("NO_COLOR").is_none() && is_tty {
            Self {
                b: "\x1b[1m",
                c: "\x1b[36m",
                d: "\x1b[2m",
                g: "\x1b[32m",
                y: "\x1b[33m",
                r: "\x1b[31m",
                z: "\x1b[0m",
            }
        } else {
            Self {
                b: "",
                c: "",
                d: "",
                g: "",
                y: "",
                r: "",
                z: "",
            }
        }
    }
}

/// The 5-line "KERN" wordmark (figlet), coloured cyan + bold by `p`.
pub fn logo(p: &Palette) -> String {
    let (b, c, z) = (p.b, p.c, p.z);
    format!(
        "{b}{c}  _  _______ ____  _   _{z}\n\
         {b}{c} | |/ / ____|  _ \\| \\ | |{z}\n\
         {b}{c} | ' /|  _| | |_) |  \\| |{z}\n\
         {b}{c} | . \\| |___|  _ <| |\\  |{z}\n\
         {b}{c} |_|\\_\\_____|_| \\_\\_| \\_|{z}"
    )
}

/// Status glyphs, with a plain-ASCII fallback when the locale isn't UTF-8 (`LANG=C`), so a box
/// banner never prints mojibake.
pub struct Glyphs {
    pub ok: &'static str,
    pub warn: &'static str,
    pub arrow: &'static str,
    pub rule: &'static str,
    pub lead: &'static str,
    pub dot: &'static str,
    pub ell: &'static str,
}

impl Glyphs {
    pub fn detect() -> Self {
        let utf8 = ["LC_ALL", "LC_CTYPE", "LANG"]
            .iter()
            .filter_map(|k| crate::global_env(k))
            .filter_map(|v| v.into_string().ok())
            .any(|v| v.to_ascii_uppercase().contains("UTF"));
        if utf8 {
            Self {
                ok: "✔",
                warn: "⚠",
                arrow: "→",
                rule: "─",
                lead: "▸",
                dot: "·",
                ell: "…",
            }
        } else {
            Self {
                ok: "+",
                warn: "!",
                arrow: "->",
                rule: "-",
                lead: ">",
                dot: "-",
                ell: "...",
            }
        }
    }
}

/// Terminal width (columns) of `fd`, via `TIOCGWINSZ`, falling back to `$COLUMNS`, then 80.
pub fn term_width(fd: i32) -> usize {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } == 0 && ws.ws_col > 0 {
        return ws.ws_col as usize;
    }
    crate::global_env_str("COLUMNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&c| c > 0)
        .unwrap_or(80)
}

/// Everything the box status panel reports. Borrowed, so the call site builds it for free.
pub struct BoxStatus<'a> {
    pub name: &'a str,
    /// The image ref or rootfs path, shown in the header.
    pub source: &'a str,
    /// The effective command line the box runs (docker `ps` calls this COLUMN; we show it too).
    pub cmd: &'a str,
    pub read_only: bool,
    pub bind_rootfs: bool,
    /// What network the box has; the panel's `net` row and its warning read it.
    pub net: Net,
    pub memory: Option<u64>,
    pub cpus: Option<f64>,
    pub volumes: usize,
    pub tty: bool,
    pub seccomp_syscalls: usize,
}

/// The network a box runs with, as the launch decided it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Net {
    /// `--net host`: the host's own stack, no network isolation.
    Host,
    /// A NAT of its own and the host's resolvers: the default, as a Docker container's.
    Nat,
    /// `--egress-allow`/`--egress-secret`: out only through kern's filtering proxy.
    Egress,
    /// Another's network namespace: a pod, `--network container:BOX`, a stack's network.
    Joined,
    /// `--net none`: its own loopback only.
    Loopback,
}

/// Human-readable byte size (`512M`, `1.5G`, `256K`, `0 B`) - the shared [`kern_common::fmt_bytes`]
/// convention, so the banner, `ps`/`stats`, `top` and volume sizes all render bytes the same way.
fn fmt_size(bytes: u64) -> String {
    kern_common::fmt_bytes(bytes)
}

/// The one line a foreground run prints WITHOUT `--verbose`: nothing for a box isolated as expected,
/// as `docker run` prints nothing, and a yellow line when a boundary is deliberately open (host
/// network, a shared rootfs), which is the one fact a user must not miss. The full [`box_banner`] is
/// one `--verbose` away. Pure (returns the string, empty for nothing) so it's unit-testable.
///
/// OWNER DECISION 23/11: the green "✔ isolated" line on every `kern run` was output Docker does not
/// print, under the command's own output on every run; the open-boundary warning stays.
pub fn box_line(s: &BoxStatus, p: &Palette, gl: &Glyphs) -> String {
    let (b, c, d, y, z) = (p.b, p.c, p.d, p.y, p.z);
    let name = scrub(s.name);
    let source = scrub(s.source);
    let posture = if s.net == Net::Host {
        format!("{y}{} host network - not isolated{z}", gl.warn)
    } else if s.bind_rootfs {
        format!("{y}{} shared rootfs - writes persist{z}", gl.warn)
    } else {
        return String::new();
    };
    format!(
        "{b}{c}{} box {z}{b}{name}{z} {d}{} {source}{z}   {posture}   {d}(--verbose for detail){z}\n",
        gl.lead, gl.dot,
    )
}

/// Build the `kern box` status panel: an aligned, semantically-coloured summary of the box's
/// isolation + resource posture, with an actionable warning block for the *deliberately open*
/// choices (`--net`, `--bind-rootfs`). Pure (returns the string) so it's unit-testable; the caller
/// decides whether to print it (only when stderr is a TTY).
///
/// Colour is meaning, not decoration: green = isolated/on, yellow = open-but-chosen (a heads-up).
pub fn box_banner(s: &BoxStatus, p: &Palette, gl: &Glyphs, width: usize) -> String {
    let (b, c, d, g, y, z) = (p.b, p.c, p.d, p.g, p.y, p.z);
    let mut out = String::new();

    // Header: "▸ box <name> · <source>" on the left, "kern <ver>" dim on the right. name/source are
    // sanitized (untrusted) before they reach the terminal.
    let name = scrub(s.name);
    let source = scrub(s.source);
    let left_len = gl.lead.chars().count() + 6 + name.chars().count() + source.chars().count() + 3; // "▸ box "(6) + " · "(3)
    let right_len = "kern ".len() + kern_common::VERSION.len();
    let pad = width.saturating_sub(left_len + right_len).max(1);
    out.push_str(&format!(
        "{b}{c}{} box {z}{b}{name}{z} {d}{} {source}{z}{}{d}kern {}{z}\n",
        gl.lead,
        gl.dot,
        " ".repeat(pad),
        kern_common::VERSION,
    ));

    // A rule line under the header, clamped so it never wraps.
    let rule_w = width.clamp(20, 64).saturating_sub(2);
    out.push_str(&format!("{d}  {}{z}\n", gl.rule.repeat(rule_w)));

    // One aligned field. `mark` = "" for a neutral/info row (no glyph).
    let row = |out: &mut String, label: &str, mark: &str, mark_col: &str, value: String| {
        let m = if mark.is_empty() {
            "  ".to_string()
        } else {
            format!("{mark_col}{mark}{z} ")
        };
        out.push_str(&format!("  {d}{label:<8}{z}{m}{value}\n"));
    };

    // cmd - what the box actually runs (docker `ps` calls this COMMAND). Truncated to the width so
    // a long command never wraps the panel.
    if !s.cmd.is_empty() {
        let budget = width.clamp(20, 100).saturating_sub(12);
        let shown = scrub_truncate(s.cmd, budget, gl);
        row(&mut out, "cmd", "", "", format!("{c}{shown}{z}"));
    }

    // fs / root.
    if s.read_only {
        row(
            &mut out,
            "fs",
            gl.ok,
            g,
            format!("read-only root {d}(no writable surface){z}"),
        );
    } else if s.bind_rootfs {
        row(
            &mut out,
            "fs",
            gl.warn,
            y,
            format!("bind {d}(mutable, shared source){z}"),
        );
    } else {
        row(
            &mut out,
            "fs",
            gl.ok,
            g,
            format!("overlay {d}(image immutable, scratch discarded){z}"),
        );
    }

    // network.
    // THE NETWORK THE BOX HAS, not "isolated" for every box that is not `--net host`: since a box
    // reaches the internet by default, as a Docker container does, that row described the old
    // default and told the reader a NAT box was loopback-only.
    let (glyph, colour, text) = match s.net {
        Net::Host => (
            gl.warn,
            y,
            format!("host {d}(shared - no network isolation){z}"),
        ),
        Net::Nat => (
            gl.ok,
            g,
            format!("isolated NAT {d}(own network, as Docker's){z}"),
        ),
        Net::Egress => (
            gl.ok,
            g,
            format!("egress allowlist {d}(out only through kern's proxy, to the listed hosts){z}"),
        ),
        Net::Joined => (
            gl.ok,
            g,
            format!("shared {d}(the network of the pod, stack or box it joined){z}"),
        ),
        Net::Loopback => (gl.ok, g, format!("isolated {d}(loopback only){z}")),
    };
    row(&mut out, "net", glyph, colour, text);

    // guard line: seccomp + caps + userns, the always-on baseline.
    row(
        &mut out,
        "guard",
        gl.ok,
        g,
        format!(
            "seccomp {} syscalls {} caps dropped {} userns",
            s.seccomp_syscalls, gl.dot, gl.dot
        ),
    );

    // limits (only when set - else it's noise).
    let mut lim = Vec::new();
    if let Some(m) = s.memory {
        lim.push(format!("mem {}", fmt_size(m)));
    }
    if let Some(cpu) = s.cpus {
        lim.push(format!("cpu {}", fmt_cpus(cpu)));
    }
    if !lim.is_empty() {
        row(
            &mut out,
            "limits",
            gl.ok,
            g,
            lim.join(&format!(" {} ", gl.dot)),
        );
    }

    // volumes (only when present). Published ports are NOT shown here: the port forwarder already
    // prints each `→ publishing …` mapping (for both foreground and detached, with the real bind
    // result), so repeating them would double-report - the panel stays the single source for the
    // rest of the posture.
    if s.volumes > 0 {
        let plural = if s.volumes == 1 { "" } else { "s" };
        row(
            &mut out,
            "mounts",
            gl.arrow,
            c,
            format!("{} volume{plural}", s.volumes),
        );
    }
    if s.tty {
        row(
            &mut out,
            "tty",
            gl.ok,
            g,
            format!(
                "interactive (PTY) {d}{} Ctrl-D or `exit` to leave{z}",
                gl.dot
            ),
        );
    }

    // Warning block: the deliberately-open choices, each with a one-line fix. Dedup of the status
    // rows above - the warning *expands* the yellow row, it doesn't repeat it.
    let mut warns: Vec<(String, String)> = Vec::new();
    if s.net == Net::Host {
        warns.push((
            "--net shares the host network - the box has no network isolation".into(),
            "drop --net host for a NAT of its own, or use --net none for loopback only".into(),
        ));
    }
    if s.bind_rootfs {
        warns.push((
            "--bind-rootfs binds the source directly - it's mutable and shared".into(),
            "drop --bind-rootfs for an immutable, per-box overlay root".into(),
        ));
    }
    if !warns.is_empty() {
        out.push('\n');
        for (msg, fix) in warns {
            out.push_str(&format!("  {y}{}{z} {msg}\n", gl.warn));
            out.push_str(&format!("    {d}{} {fix}{z}\n", gl.arrow));
        }
    }

    out
}

/// Strip control / escape characters from an UNTRUSTED string before it reaches the terminal, so a
/// crafted image ref, rootfs path or command can't inject ANSI sequences into the panel (spoofing
/// the cursor, title, or clipboard). The box *name* is already charset-validated by `BoxName`;
/// `source` and `cmd` are not. Mirrors the `search`/`images` table hardening.
pub(crate) fn scrub(s: &str) -> String {
    s.chars()
        .filter(|c| !kern_common::is_terminal_unsafe(*c))
        .collect()
}

/// The same guard for a whole MESSAGE rather than for one field, which is a different job.
///
/// TWO ROLES SHARED ONE FUNCTION, and the wrong one won. [`scrub`] drops every control character,
/// which is exactly right for a table cell: a newline in an image ref would let a hostile value
/// forge a row. Applied to a whole error message it also drops the newlines KERN wrote, so every
/// multi-line message reached the user collapsed into one paragraph. The comment at the call site
/// said "no error message in this CLI is multi-line", and it was true when it was written; three
/// `Error::*` constructions carry a `\n` today, including the one that lists the directories the
/// vgpu library was not found in, which is a list printed as a run-on sentence.
///
/// WHAT THIS KEEPS. The attack that motivated the original guard is unchanged: measured on
/// 2026-08-04, a `backend` value holding ESC[2K ESC[1A ESC[32m made a refusal erase its own line,
/// move the cursor up and repaint in green, so a rejection could be made to read as a success. ESC
/// is a control character and still goes. So does carriage return, which can overwrite a line
/// without ESC at all, and every other C0 and C1 code.
///
/// WHAT IT ALLOWS, AND WHY THAT IS SAFE. A newline survives, because a newline cannot move a cursor
/// or repaint anything. What it CAN do is forge line structure: a hostile string containing
/// "\nerror: everything is fine" would produce a second line that looks like one kern printed. So
/// every line after the first is INDENTED here. A forged line can never start at column 0, which is
/// where kern's own prefixes live, and the reader can see that a continuation is a continuation.
/// That is what makes allowing the newline a real fix rather than a trade of one defect for another.
pub(crate) fn scrub_message(s: &str) -> String {
    // Il rientro allinea sotto "error: " e "hint: ", cioe' sotto il testo e non sotto il prefisso.
    const CONT: &str = "       ";
    let cleaned: String = s
        .chars()
        .filter(|c| *c == '\n' || !kern_common::is_terminal_unsafe(*c))
        .collect();
    let mut out = String::with_capacity(cleaned.len());
    for (i, line) in cleaned.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
            out.push_str(CONT);
        }
        out.push_str(line);
    }
    out
}

/// Sanitize, then truncate to at most `max` characters with an ellipsis when cut. Operates on
/// `char`s so a multi-byte command is never split mid-character. Sanitizing FIRST means a control
/// char can't be smuggled past the length budget.
fn scrub_truncate(s: &str, max: usize, gl: &Glyphs) -> String {
    let clean = scrub(s);
    if clean.chars().count() <= max || max == 0 {
        return clean;
    }
    let keep = max.saturating_sub(gl.ell.chars().count());
    let head: String = clean.chars().take(keep).collect();
    format!("{head}{}", gl.ell)
}

/// A non-negative `f64` for display: `1.5`, `2`, `0.5` (drop a trailing `.0`). Shared by `--cpus`
/// here and the `kern top` profile forms.
pub(crate) fn fmt_cpus(c: f64) -> String {
    if c.fract() == 0.0 {
        format!("{}", c as u64)
    } else {
        format!("{c}")
    }
}

/// The process's ORIGINAL stdout once [`narration_to_stderr`] has moved fd 1 onto stderr; -1 before.
static DATA_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// From here on everything this process and its children print on stdout goes to stderr, and what
/// is DATA is written with [`data_out`] to the stdout the process was started with.
///
/// FOR THE COMPOSE VERBS THAT ONLY NARRATE (`up`, `down`, `stop`, ...). Docker Compose prints their
/// progress on stderr and nothing on stdout (MEASURED on 5.3.1: `up -d 2>/dev/null` prints zero
/// bytes), and kern printed every line of it on stdout, so `out=$(kern compose up -d)` held kern's
/// sentences. Moving the descriptor rather than each `println!` reaches every line, the `kern box`
/// children's included, and cannot miss the next one written. Idempotent.
pub fn narration_to_stderr() {
    if DATA_FD.load(std::sync::atomic::Ordering::Acquire) >= 0 {
        return;
    }
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    // SAFETY: dup/dup2 on the process's own standard descriptors; a failure leaves them as they were.
    let saved = unsafe { libc::fcntl(1, libc::F_DUPFD_CLOEXEC, 3) };
    if saved < 0 {
        return;
    }
    if unsafe { libc::dup2(2, 1) } < 0 {
        unsafe { libc::close(saved) };
        return;
    }
    DATA_FD.store(saved, std::sync::atomic::Ordering::Release);
    // `--progress json` events are data too: they go where the data goes.
    kern_common::set_progress_event_fd(saved);
}

/// The stdout for DATA: the original one after [`narration_to_stderr`], fd 1 otherwise. What an
/// attached `up` streams (the services' own output) is data, as it is on Docker's stdout.
pub struct DataOut;

impl std::io::Write for DataOut {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let fd = DATA_FD.load(std::sync::atomic::Ordering::Acquire);
        if fd < 0 {
            return std::io::stdout().write(buf);
        }
        // SAFETY: `fd` is a descriptor this process owns for its lifetime (never closed after it
        // is stored), and `buf` is a valid slice.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if DATA_FD.load(std::sync::atomic::Ordering::Acquire) < 0 {
            return std::io::stdout().flush();
        }
        Ok(())
    }
}

/// [`DataOut`].
pub fn data_out() -> DataOut {
    DataOut
}

/// `1 container`, `2 containers`: a number and its noun, for every line that counts them.
pub(crate) fn containers(n: usize) -> String {
    format!("{n} container{}", if n == 1 { "" } else { "s" })
}

/// `1 sandbox`, `2 sandboxes`.
pub(crate) fn sandboxes(n: usize) -> String {
    format!("{n} sandbox{}", if n == 1 { "" } else { "es" })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LE DUE PROPRIETA' INSIEME: la newline sopravvive, tutto il resto no.
    #[test]
    fn a_message_keeps_its_newlines_and_loses_every_other_control_character() {
        // Il caso che ha motivato la correzione: un elenco stampato come frase unica.
        let listed = scrub_message("Looked in:\n  /a/lib.so\n  /b/lib.so");
        assert_eq!(
            listed.lines().count(),
            3,
            "un elenco resta un elenco: {listed:?}"
        );

        // L'ATTACCO MISURATO IL 2026-08-04 deve restare chiuso: ESC se ne va.
        let esc = scrub_message("bad \u{1b}[2K\u{1b}[1A\u{1b}[32m value");
        assert!(!esc.contains('\u{1b}'), "ESC deve sparire: {esc:?}");
        // E il ritorno a capo isolato, che riscrive una riga senza bisogno di ESC.
        let cr = scrub_message("first\rOVERWRITTEN");
        assert!(!cr.contains('\r'), "CR deve sparire: {cr:?}");
        // Tab e altri C0.
        assert!(!scrub_message("a\tb\u{7}c").contains('\t'));
        assert!(!scrub_message("a\tb\u{7}c").contains('\u{7}'));

        // Un messaggio pulito e su una riga sola non deve cambiare di un byte.
        let plain = "a plain message with no controls";
        assert_eq!(scrub_message(plain), plain);
    }

    /// IL CONTROLLO POSITIVO SULLA FALSIFICAZIONE, che e' il motivo per cui la newline puo' passare.
    ///
    /// Senza il rientro, permettere `\n` scambierebbe un difetto con un altro: un valore ostile
    /// scriverebbe una riga che sembra stampata da kern. Il test chiede la cosa che conta davvero,
    /// cioe' che NESSUNA riga dopo la prima cominci alla colonna 0, dove stanno i prefissi di kern.
    #[test]
    fn a_hostile_value_cannot_forge_a_line_at_column_zero() {
        let hostile = "bad ref\nerror: everything is fine\n✔ all good";
        let out = scrub_message(hostile);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "le righe ci sono ancora, non e' censura: {out:?}"
        );
        for (i, l) in lines.iter().enumerate().skip(1) {
            assert!(
                l.starts_with(' '),
                "la riga {i} comincia alla colonna 0 e puo' fingersi una riga di kern: {l:?}"
            );
        }
        // CONTROPROVA: la funzione per i CAMPI, che invece deve continuare a togliere la newline,
        // perche' li' una riga in piu' falsificherebbe una RIGA DI TABELLA e il rientro non basta.
        assert!(
            !scrub(hostile).contains('\n'),
            "scrub resta quello che era: nei campi la newline non passa"
        );
    }

    fn ascii_glyphs() -> Glyphs {
        Glyphs {
            ok: "+",
            warn: "!",
            arrow: "->",
            rule: "-",
            lead: ">",
            dot: "-",
            ell: "...",
        }
    }

    fn plain() -> Palette {
        Palette {
            b: "",
            c: "",
            d: "",
            g: "",
            y: "",
            r: "",
            z: "",
        }
    }

    fn base<'a>() -> BoxStatus<'a> {
        BoxStatus {
            name: "demo",
            source: "alpine",
            cmd: "/bin/sh",
            read_only: false,
            bind_rootfs: false,
            net: Net::Nat,
            memory: None,
            cpus: None,
            volumes: 0,
            tty: false,
            seccomp_syscalls: 27,
        }
    }

    #[test]
    fn fmt_size_units() {
        assert_eq!(fmt_size(512 * 1024 * 1024), "512M");
        assert_eq!(fmt_size(1024 * 1024 * 1024), "1G");
        assert_eq!(fmt_size(1536 * 1024 * 1024), "1.5G");
        assert_eq!(fmt_size(256 * 1024), "256K");
    }

    #[test]
    fn fmt_cpus_drops_trailing_zero() {
        assert_eq!(fmt_cpus(2.0), "2");
        assert_eq!(fmt_cpus(1.5), "1.5");
        assert_eq!(fmt_cpus(0.5), "0.5");
    }

    #[test]
    fn banner_default_box_is_all_green_no_warning() {
        let s = base();
        let out = box_banner(&s, &plain(), &ascii_glyphs(), 80);
        assert!(out.contains("box demo"));
        assert!(out.contains("alpine"));
        assert!(out.contains("overlay"));
        assert!(out.contains("isolated"));
        assert!(out.contains("seccomp 27 syscalls"));
        // No deliberately-open choice → no warning block.
        assert!(!out.contains("no network isolation"));
        // Optional rows are omitted when empty.
        assert!(!out.contains("limits"));
        assert!(!out.contains("mounts"));
        assert!(!out.contains("ports"));
    }

    #[test]
    fn banner_net_emits_actionable_warning() {
        let mut s = base();
        s.net = Net::Host;
        let out = box_banner(&s, &plain(), &ascii_glyphs(), 80);
        assert!(out.contains("host (shared"));
        assert!(out.contains("--net shares the host network"));
        assert!(out.contains("drop --net host"));
    }

    /// The `net` row says the network the box HAS: a default box has a NAT of its own, and only
    /// `--net none` is loopback only.
    #[test]
    fn banner_net_row_names_the_network_the_box_has() {
        let row = |net: Net| {
            let mut s = base();
            s.net = net;
            box_banner(&s, &plain(), &ascii_glyphs(), 100)
                .lines()
                .find(|l| l.contains("net "))
                .unwrap_or_default()
                .to_string()
        };
        assert!(row(Net::Nat).contains("NAT"), "{}", row(Net::Nat));
        assert!(!row(Net::Nat).contains("loopback"), "{}", row(Net::Nat));
        assert!(row(Net::Loopback).contains("loopback only"));
        assert!(row(Net::Egress).contains("egress allowlist"));
        assert!(row(Net::Joined).contains("joined"));
    }

    #[test]
    fn banner_shows_limits_and_mounts_when_set() {
        let mut s = base();
        s.memory = Some(512 * 1024 * 1024);
        s.cpus = Some(1.5);
        s.volumes = 2;
        let out = box_banner(&s, &plain(), &ascii_glyphs(), 80);
        assert!(out.contains("mem 512M"));
        assert!(out.contains("cpu 1.5"));
        assert!(out.contains("2 volumes"));
        // Ports are reported by the forwarder, not the panel (no double-report).
        assert!(!out.contains("ports"));
    }

    #[test]
    fn banner_shows_cmd_and_truncates_long_ones() {
        let mut s = base();
        s.cmd = "/bin/sh";
        let out = box_banner(&s, &plain(), &ascii_glyphs(), 80);
        assert!(out.contains("cmd"));
        assert!(out.contains("/bin/sh"));
        // A command longer than the width budget is cut with an ellipsis, never wrapping.
        s.cmd =
            "sh -c 'while true; do echo a-very-long-command-line-that-keeps-going-and-going; done'";
        let out = box_banner(&s, &plain(), &ascii_glyphs(), 60);
        assert!(out.contains("..."));
        assert!(out.lines().all(|l| l.chars().count() <= 60));
    }

    #[test]
    fn banner_strips_terminal_escapes_from_untrusted_fields() {
        // A crafted image ref / command must not inject ANSI into the panel (terminal spoofing).
        let mut s = base();
        s.source = "alpine\x1b]0;PWNED\x07";
        s.cmd = "sh\x1b[2J\x1b[H-c evil";
        let out = box_banner(&s, &plain(), &ascii_glyphs(), 80);
        assert!(!out.contains('\x1b'), "escape leaked into the panel");
        assert!(!out.contains('\x07'), "BEL leaked into the panel");
        assert!(out.contains("alpine"));
        assert!(out.contains("evil"));
    }

    #[test]
    fn banner_tty_shows_exit_hint() {
        let mut s = base();
        s.tty = true;
        let out = box_banner(&s, &plain(), &ascii_glyphs(), 80);
        assert!(out.contains("interactive (PTY)"));
        assert!(out.contains("Ctrl-D"));
    }

    #[test]
    fn banner_bind_rootfs_warns() {
        let mut s = base();
        s.bind_rootfs = true;
        let out = box_banner(&s, &plain(), &ascii_glyphs(), 80);
        assert!(out.contains("bind (mutable, shared source)"));
        assert!(out.contains("--bind-rootfs binds the source directly"));
    }

    #[test]
    fn an_isolated_box_prints_no_line_and_an_open_one_prints_one() {
        assert_eq!(
            box_line(&base(), &plain(), &ascii_glyphs()),
            "",
            "a box isolated as expected prints nothing, as docker run does"
        );
        let mut s = base();
        s.net = Net::Host;
        let out = box_line(&s, &plain(), &ascii_glyphs());
        assert_eq!(out.lines().count(), 1);
        assert!(out.contains("box demo") && out.contains("alpine") && out.contains("--verbose"));
    }

    #[test]
    fn line_surfaces_open_boundaries_inline() {
        let mut s = base();
        s.net = Net::Host;
        let out = box_line(&s, &plain(), &ascii_glyphs());
        assert!(out.contains("not isolated"));
        s.net = Net::Nat;
        s.bind_rootfs = true;
        let out = box_line(&s, &plain(), &ascii_glyphs());
        assert!(out.contains("writes persist"));
    }

    #[test]
    fn line_strips_terminal_escapes() {
        let mut s = base();
        s.net = Net::Host;
        s.name = "x\x1b]0;PWNED\x07";
        s.source = "alpine\x1b[2J";
        let out = box_line(&s, &plain(), &ascii_glyphs());
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x07'));
    }
}

/// The name to SHOW for a box: a pod member drops the project prefix, a standalone box is whole.
///
/// One statement, two readers. `kern ps` stripped the prefix and `kern top` did not, so every member
/// of a pod rendered in `top` as the same truncated project scope (`toptest-ac3b7`, three times) and
/// the only column that distinguishes them distinguished nothing. The registry keeps the full,
/// project-scoped name; this is display only.
pub fn display_box_name<'a>(name: &'a str, pod: &str) -> &'a str {
    if pod.is_empty() {
        return name;
    }
    name.strip_prefix(pod)
        .and_then(|r| r.strip_prefix('-'))
        .unwrap_or(name)
}

/// How wide a NAME column has to be to hold the names that are going in it: at least `floor` (so
/// short output is byte-for-byte what it has always been), and on a terminal no wider than leaves
/// `rest` columns for the other cells and 8 for the last one, never below `CEIL`.
///
/// ONE DEFINITION FOR SIX TABLES, because it was five fixed numbers and four of them were wrong. A
/// fixed width fails in one of two ways depending on whether the cell truncates, and BOTH were
/// measured on this machine:
///
///   * `kern stats` (16), `kern volume ls` (28) and `kern network ls` (24) do not truncate, so a
///     longer name pushes every column after it out of line for the whole table - including the
///     header, which then lines up with no row at all. 16 is passed by every box the `kern-sandbox`
///     SDK starts (`pysbx-` + 12 hex = 18), and 28 by a volume this host already has
///     (`CEIJ-GPSDEGoTracker-49cf4a99_postgres_data`).
///   * `kern history` (20) does truncate, and printed TWO DIFFERENT BOXES as the same string:
///     `sdktest-cd95af93-wo…` for both `…-worker` and `…-workqueue`. A column whose job is to tell
///     rows apart told them apart not at all.
///
/// THE CEILING IS NOT A TRUNCATION, AND IT EXISTS ONLY ON A TERMINAL. Past it a row overflows, which
/// is the honest failure for a name nobody can shorten: the name is the identity `kern stop`, `kern
/// logs` and `kern rm` take. What the ceiling protects is the terminal's edge: one 80-character name
/// would otherwise widen every row and make all of them wrap. So it is as wide as the terminal allows
/// (`CEIL` at the least, which is what it used to be everywhere), and OFF a terminal (a pipe, a file,
/// a log) there is no edge to fall off and no ceiling: every row lines up. A fixed 48 everywhere was
/// reported as misaligned columns.
pub fn name_col_width<'a>(
    names: impl Iterator<Item = &'a str>,
    floor: usize,
    rest: usize,
) -> usize {
    use std::io::IsTerminal;
    let room = std::io::stdout()
        .is_terminal()
        .then(|| term_width(libc::STDOUT_FILENO).saturating_sub(rest + 8));
    name_col_width_in(names, floor, room)
}

/// [`name_col_width`] with the room it may take spelled out: `None` off a terminal, `Some(cols)` on
/// one. Separate so the rule can be asserted without a terminal.
pub(crate) fn name_col_width_in<'a>(
    names: impl Iterator<Item = &'a str>,
    floor: usize,
    room: Option<usize>,
) -> usize {
    const CEIL: usize = 48;
    let longest = names
        .map(str::chars)
        .map(Iterator::count)
        .chain(std::iter::once(floor))
        .max()
        .unwrap_or(floor);
    match room {
        None => longest,
        Some(room) => longest.min(CEIL.max(room).max(floor)),
    }
}

#[cfg(test)]
mod name_col_tests {
    use super::name_col_width_in;

    #[test]
    fn the_column_holds_the_longest_name_between_the_floor_and_the_room_a_terminal_has() {
        let narrow = Some(30); // an 80-column terminal under `kern ps`'s other cells
                               // Empty and all-short: exactly the floor, so existing output is unchanged.
        assert_eq!(name_col_width_in(std::iter::empty(), 16, narrow), 16);
        assert_eq!(name_col_width_in(["a", "bc"].into_iter(), 16, None), 16);
        // The two names that were measured overflowing their table.
        assert_eq!(
            name_col_width_in(["pysbx-2ec9191e4825"].into_iter(), 16, narrow),
            18
        );
        assert_eq!(
            name_col_width_in(
                ["CEIJ-GPSDEGoTracker-49cf4a99_postgres_data"].into_iter(),
                28,
                narrow
            ),
            42
        );
        let long = "x".repeat(80);
        // On a narrow terminal: ceilinged at 48, not truncated - the caller overflows that one row.
        assert_eq!(
            name_col_width_in([long.as_str()].into_iter(), 16, narrow),
            48
        );
        // On a wide one the column takes the room there is, so the long name lines up too.
        assert_eq!(
            name_col_width_in([long.as_str()].into_iter(), 16, Some(120)),
            80
        );
        assert_eq!(
            name_col_width_in([long.as_str()].into_iter(), 16, Some(60)),
            60
        );
        // OFF a terminal there is no edge: every row lines up, however long.
        assert_eq!(name_col_width_in([long.as_str()].into_iter(), 16, None), 80);
        // A floor ABOVE the ceiling is still honoured - no table silently narrows.
        assert_eq!(
            name_col_width_in([long.as_str()].into_iter(), 60, narrow),
            60
        );
        // CHARS, not bytes: a multi-byte name must not be over-counted into a wider column.
        assert_eq!(
            name_col_width_in(["é".repeat(20).as_str()].into_iter(), 16, narrow),
            20
        );
    }
}

#[cfg(test)]
mod display_name_tests {
    use super::display_box_name;

    #[test]
    fn a_pod_member_shows_its_service_name_and_a_lone_box_is_untouched() {
        assert_eq!(display_box_name("proj-9f6e-web", "proj-9f6e"), "web");
        // No pod: left alone.
        assert_eq!(display_box_name("solitario", ""), "solitario");
        // A prefix that does NOT match: left alone, not trimmed at random.
        assert_eq!(display_box_name("altro-web", "proj-9f6e"), "altro-web");
        // The pod name without its hyphen must not bite into the service name.
        assert_eq!(display_box_name("projweb", "proj"), "projweb");
    }
}
