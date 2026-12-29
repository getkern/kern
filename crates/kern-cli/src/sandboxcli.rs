//! `kern sandbox run | create | exec | rm`: a sandbox from the shell, with the SDKs' posture.
//!
//! The SDKs are where a sandbox is made for an agent; these four verbs give the same box to a person
//! at a terminal, so trying kern sandbox does not start with writing a program. They are a thin layer
//! over `kern box` / `kern exec` / `kern rm`, re-run as this same binary, so every flag below is parsed
//! and enforced by the code that parses the command line's.
//!
//! THE POSTURE IS THE SDKS' DEFAULT, flag for flag (`_SANDBOX_POSTURE` and the `Sandbox` defaults in
//! `bindings/python/kern_sandbox/__init__.py`): a read-only root, no network unless `--net`, no new
//! privileges, a denied syscall kills, an OOM ends the whole box, no swap, every capability dropped,
//! 512 MiB, 256 processes, a 64 MiB `/tmp`. What the SDKs add on top (a workspace directory, the
//! bytecode cache, prewarmed boxes, rich results) is about serving many calls from a program and is
//! not here.
//!
//! The boxes are named `clisbx-…`, so `kern sandbox ls`, `history`, `stats` and `show` list them
//! beside the SDKs' and tell them apart (`history::kind_of`).

use crate::error::Error;
use std::process::{Command, Stdio};

/// The prefix of every box these verbs make.
pub(crate) const PREFIX: &str = "clisbx-";

/// The SDKs' default posture (see the module doc), before the image and the command; the memory cap
/// is added from `--memory`, [`DEFAULT_MEMORY`] unless given.
/// The SDKs' `memory_mb=512`.
const DEFAULT_MEMORY: &str = "512m";

const POSTURE: &[&str] = &[
    "--ro",
    "--network",
    "none",
    "--security-opt",
    "no-new-privileges",
    "--security-opt",
    "seccomp-deny=kill",
    "--oom-group",
    "--memory-swap-max",
    "0",
    "--cap-drop",
    "ALL",
    "--pids-limit",
    "256",
    "--tmpfs",
    "/tmp:64m",
];

/// The interpreter a snippet is given to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Python,
    Node,
    Sh,
}

impl Lang {
    pub fn parse(s: &str) -> Option<Lang> {
        match s {
            "python" | "py" => Some(Lang::Python),
            "node" | "js" => Some(Lang::Node),
            "sh" | "bash" => Some(Lang::Sh),
            _ => None,
        }
    }

    fn word(self) -> &'static str {
        match self {
            Lang::Python => "python",
            Lang::Node => "node",
            Lang::Sh => "sh",
        }
    }

    /// The SDKs' default image for this language.
    fn image(self) -> &'static str {
        match self {
            Lang::Node => "node:22-slim",
            Lang::Python | Lang::Sh => "python:3.12-slim",
        }
    }

    fn argv(self, code: &str) -> [String; 3] {
        let (bin, flag) = match self {
            Lang::Python => ("python3", "-c"),
            Lang::Node => ("node", "-e"),
            Lang::Sh => ("sh", "-c"),
        };
        [bin.to_string(), flag.to_string(), code.to_string()]
    }
}

/// One `kern sandbox` verb that makes or uses a box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verb {
    /// A one-off sandbox (`code` `-`: read from stdin when it runs): run `code`, print what it printed, exit with its code, remove the box.
    Run {
        lang: Lang,
        image: Option<String>,
        net: bool,
        memory: Option<String>,
        /// `--gpus SPEC`, handed to `kern box` as it is (the SDKs' `gpus=`).
        gpus: Option<String>,
        timeout_s: u64,
        code: String,
    },
    /// A sandbox that stays up for `exec`, until `rm`.
    Create {
        name: String,
        image: Option<String>,
        net: bool,
        memory: Option<String>,
        gpus: Option<String>,
    },
    /// Run `code` in a sandbox `create` made.
    Exec {
        name: String,
        lang: Lang,
        code: String,
    },
    /// Remove a sandbox `create` made.
    Rm { name: String },
}

const USAGE_RUN: &str =
    "sandbox run [-l python|node|sh] [--image IMG] [--net] [--memory SIZE] [--gpus SPEC] [--timeout SECONDS] <code | ->";
const USAGE_CREATE: &str =
    "sandbox create <name> [--image IMG] [--net] [--memory SIZE] [--gpus SPEC]";
const USAGE_EXEC: &str = "sandbox exec <name> [-l python|node|sh] <code | ->";
const USAGE_RM: &str = "sandbox rm <name>";

/// `-` reads the code from stdin, as `python3 -` does.
fn code_of(word: &str) -> Result<String, Error> {
    if word != "-" {
        return Ok(word.to_string());
    }
    let mut s = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
        .map_err(|e| Error::Sandbox(format!("reading the code from stdin: {e}")))?;
    Ok(s)
}

/// Parse `rest` = `[verb, args...]` (the words after `sandbox`). `None`: not one of these verbs.
pub fn parse(rest: &[&str]) -> Option<Result<Verb, Error>> {
    let verb = *rest.first()?;
    let args = rest.get(1..).unwrap_or_default();
    let usage = match verb {
        "run" => USAGE_RUN,
        "create" => USAGE_CREATE,
        "exec" => USAGE_EXEC,
        "rm" => USAGE_RM,
        _ => return None,
    };
    Some(
        parse_verb(verb, args)
            .ok_or(Error::Usage(usage))
            .and_then(|r| r),
    )
}

fn parse_verb(verb: &str, args: &[&str]) -> Option<Result<Verb, Error>> {
    let mut lang = Lang::Python;
    let mut image = None;
    let mut net = false;
    let mut memory = None;
    let mut gpus = None;
    let mut timeout_s = 30u64;
    let mut words: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = *args.get(i)?;
        match a {
            "-l" | "--language" if verb == "run" || verb == "exec" => {
                i += 1;
                lang = Lang::parse(args.get(i)?)?;
            }
            "--image" if verb == "run" || verb == "create" => {
                i += 1;
                image = Some((*args.get(i)?).to_string());
            }
            "--net" if verb == "run" || verb == "create" => net = true,
            // The size grammar is `kern box`'s: the value goes through untouched and is refused there
            // by the parser that owns it, naming the forms it takes.
            "--memory" if verb == "run" || verb == "create" => {
                i += 1;
                memory = Some((*args.get(i)?).to_string());
            }
            // THE SDKs' `gpus=`, from the shell: without it a sandbox from here could not use a GPU
            // that one from Python could (measured on WSL2 with an RTX 3060). The spec is `kern
            // box`'s and goes through untouched, refused there by the parser that owns it.
            "--gpus" if verb == "run" || verb == "create" => {
                i += 1;
                gpus = Some((*args.get(i)?).to_string());
            }
            "--timeout" if verb == "run" => {
                i += 1;
                timeout_s = args.get(i)?.parse().ok().filter(|t| *t > 0)?;
            }
            "-" => words.push(a),
            w if w.starts_with('-') => return None,
            w => words.push(w),
        }
        i += 1;
    }
    // THE NAME IS CHECKED AS ITSELF, and refused with the rule it broke. Checked only behind the
    // prefix, `.` and `..` were taken (`clisbx-.` is a valid box name) and `a b` was answered with
    // the usage line, which does not say the NAME was the problem (measured).
    if matches!(verb, "create" | "exec" | "rm") {
        if let Some(w) = words.first() {
            let full = format!("{PREFIX}{w}");
            if let Err(why) =
                kern_common::BoxName::parse(w).and_then(|_| kern_common::BoxName::parse(&full))
            {
                return Some(Err(Error::Sandbox(format!(
                    "name '{w}': {}",
                    why.replacen("box name", "a name", 1)
                ))));
            }
        }
    }
    let name = |w: &str| -> Option<String> { Some(w.to_string()) };
    Some(Ok(match (verb, words.as_slice()) {
        ("run", [code]) => Verb::Run {
            lang,
            image,
            net,
            memory,
            gpus,
            timeout_s,
            code: (*code).to_string(),
        },
        ("create", [n]) => Verb::Create {
            name: name(n)?,
            image,
            net,
            memory,
            gpus,
        },
        ("exec", [n, code]) => Verb::Exec {
            name: name(n)?,
            lang,
            code: (*code).to_string(),
        },
        ("rm", [n]) => Verb::Rm { name: name(n)? },
        _ => return None,
    }))
}

/// Twelve hex digits from the kernel's random source, for a one-off box's name.
fn random_hex() -> String {
    let mut b = [0u8; 6];
    let read = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b));
    if read.is_err() {
        // Without the random source, the pid and the clock: unique enough for a name kern refuses to
        // give twice anyway.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let v = (t ^ (u128::from(std::process::id()) << 40)) as u64;
        b.copy_from_slice(&v.to_be_bytes()[2..]);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Whether the sandbox box `full` has stopped and is still listed: its exited row in `kern ps -a`
/// (a detached box leaves one, as a container without `--rm` does), or a kept record.
fn stopped(full: &str) -> bool {
    crate::registry::list_exited()
        .iter()
        .any(|e| e.name == full)
        || crate::keepbox::dir_of(full)
            .and_then(|d| crate::keepbox::read(&d))
            .is_some()
}

/// The `kern box` argv of a sandbox, before `--` and the command.
fn box_argv(name: &str, image: &str, net: bool, memory: Option<&str>) -> Vec<String> {
    let mut argv = vec![
        "box".to_string(),
        name.to_string(),
        "--image".to_string(),
        image.to_string(),
    ];
    argv.extend(POSTURE.iter().map(|s| (*s).to_string()));
    argv.extend([
        "--memory".to_string(),
        memory.unwrap_or(DEFAULT_MEMORY).to_string(),
    ]);
    if net {
        // After the posture's `--network none`, so it replaces it, as the SDKs' `network=True` does.
        argv.push("--net".to_string());
    }
    argv
}

/// `--gpus SPEC` onto a sandbox's `kern box` argv, before the workload (`--`).
fn push_gpus(argv: &mut Vec<String>, gpus: Option<&str>) {
    if let Some(g) = gpus {
        argv.extend(["--gpus".to_string(), g.to_string()]);
    }
}

/// Run this binary with `argv`, its output captured; `(exit code, stdout, stderr)`.
fn kern_captured(argv: &[String]) -> Result<(i32, Vec<u8>, Vec<u8>), Error> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::Sandbox(format!("locating this kern binary: {e}")))?;
    let mut child = Command::new(exe)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Sandbox(format!("starting the sandbox: {e}")))?;
    // EACH STREAM READ ON ITS OWN THREAD, and waited for only so long once the command has exited.
    // A process the code left running in the sandbox (`setsid ... &`) keeps a copy of the call's
    // stdout, so reading to EOF waited for it: MEASURED, `kern sandbox exec dev '(setsid sleep 779
    // &); echo started'` never returned, where `docker exec` returns in 2 s. Same bound here.
    let reader = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        if let Some(mut p) = pipe {
            std::thread::spawn(move || {
                let mut buf = [0u8; 65536];
                while let Ok(n) = p.read(&mut buf) {
                    if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
        }
        rx
    };
    use std::io::Read;
    let out_rx = reader(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let err_rx = reader(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let status = child
        .wait()
        .map_err(|e| Error::Sandbox(format!("waiting for the sandbox: {e}")))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let drain = |rx: std::sync::mpsc::Receiver<Vec<u8>>| {
        let mut v = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match rx.recv_timeout(left) {
                Ok(chunk) => v.extend_from_slice(&chunk),
                // Disconnected: the stream ended. Timeout: something in the sandbox still holds it.
                Err(_) => break,
            }
        }
        v
    };
    let stdout = drain(out_rx);
    let stderr = drain(err_rx);
    let code = status.code().unwrap_or_else(|| {
        use std::os::unix::process::ExitStatusExt;
        128 + status.signal().unwrap_or(0)
    });
    Ok((code, stdout, stderr))
}

/// Print what the box printed, keep the call in `kern sandbox show`, and say the exit code.
fn finish(box_name: &str, lang: Lang, code_text: &str, run: (i32, Vec<u8>, Vec<u8>)) -> i32 {
    use std::io::Write;
    let (code, stdout, stderr) = run;
    let _ = std::io::stdout().write_all(&stdout);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&stderr);
    // THE SAME RECORD THE SDKS WRITE, through the same reader, so its bounds apply here as there.
    let mut frame =
        format!("v1 {} {} {}\n", code_text.len(), stdout.len(), stderr.len()).into_bytes();
    frame.extend_from_slice(code_text.as_bytes());
    frame.extend_from_slice(&stdout);
    frame.extend_from_slice(&stderr);
    if let Ok(t) = crate::transcript::read_frame(
        &mut frame.as_slice(),
        box_name,
        lang.word(),
        code,
        crate::history::now_ms(),
    ) {
        let _ = crate::transcript::record(&t);
    }
    code
}

/// The start of kern's OOM line for a box that hit ITS OWN cap (`commands/start.rs`), which `sandbox
/// run` says in its own words. The host-wide OOM line is a different sentence and is kept.
const OOM_NOTE: &[u8] =
    b"kern: the workload was killed by the kernel's OOM killer against this box's own memory cap";

/// Carry out a verb. Returns the exit code to leave with.
pub fn run(verb: &Verb) -> Result<i32, Error> {
    match verb {
        Verb::Run {
            lang,
            image,
            net,
            memory,
            gpus,
            timeout_s,
            code,
        } => {
            let code = &code_of(code)?;
            let name = format!("{PREFIX}{}", random_hex());
            let image = image.as_deref().unwrap_or(lang.image());
            let mut argv = box_argv(&name, image, *net, memory.as_deref());
            push_gpus(&mut argv, gpus.as_deref());
            argv.extend([
                "--timeout".to_string(),
                timeout_s.to_string(),
                "--".to_string(),
            ]);
            argv.extend(lang.argv(code));
            let (rc, stdout, stderr) = kern_captured(&argv)?;
            // kern's OOM note speaks of a box and of `vcpu:` profiles; this verb says it in its own
            // words below, from the history's verdict.
            let start_failed = stderr
                .split(|b| *b == b'\n')
                .any(|l| l.starts_with(b"kern: cannot start '"));
            let own_cap = stderr
                .split(|b| *b == b'\n')
                .any(|l| l.starts_with(OOM_NOTE));
            let stderr: Vec<u8> = stderr
                .split_inclusive(|b| *b == b'\n')
                .filter(|l| !l.starts_with(OOM_NOTE))
                .flatten()
                .copied()
                .collect();
            let rc = finish(&name, *lang, code, (rc, stdout, stderr));
            // THE LANGUAGE IS THE IMAGE'S TO HAVE: the hint for a missing command spoke of full paths,
            // to somebody who typed no command.
            if rc == 127 && start_failed {
                eprintln!(
                    "kern: sandbox: {image} has no {}: use an image that has it, or `-l sh`",
                    lang.argv("").first().map_or("interpreter", String::as_str)
                );
            }
            // A 137 SAYS NOTHING BY ITSELF, and for a timeout nothing else did: the box printed
            // nothing (an OOM has kern's own line already). The verdict is the one kern wrote to the
            // history for this box.
            if rc != 0 {
                let ended = crate::history::read_all()
                    .into_iter()
                    .rev()
                    .find(|e| e.name == name)
                    .map(|e| e.outcome);
                match ended {
                    Some(crate::history::Outcome::Timeout) => eprintln!(
                        "kern: sandbox: timed out after {timeout_s} s (--timeout to give it longer)"
                    ),
                    // SIGSYS IS THE SANDBOX'S OWN FILTER: its posture is `--seccomp-deny=kill`, so a
                    // blocked system call (`mount`, `unshare`, `ptrace`, `bpf`...) ends the code.
                    // MEASURED: it left with 159 and said nothing, and the history read `signal-31`.
                    Some(crate::history::Outcome::Signal(31)) => eprintln!(
                        "kern: sandbox: stopped by its seccomp filter, the code made a system call \
                         sandboxes do not allow (SIGSYS)"
                    ),
                    Some(crate::history::Outcome::Oom) if own_cap => eprintln!(
                        "kern: sandbox: out of memory, past its {} cap (--memory to give it more)",
                        memory.as_deref().unwrap_or(DEFAULT_MEMORY)
                    ),
                    _ => {}
                }
            }
            Ok(rc)
        }
        Verb::Create {
            name,
            image,
            net,
            memory,
            gpus,
        } => {
            let full = format!("{PREFIX}{name}");
            // IN THIS VERB'S WORDS, because the refusal `kern box` gives names the box
            // (`clisbx-<name>`) and points at `kern stop`, neither of which is how a sandbox is
            // spoken to.
            if crate::registry::find(&full).is_some() {
                eprintln!(
                    "kern: sandbox '{name}' is already running: `kern sandbox exec {name} <code>` \
                     runs code in it, `kern sandbox rm {name}` removes it"
                );
                return Ok(1);
            }
            let image = image.as_deref().unwrap_or(Lang::Python.image());
            let mut argv = box_argv(&full, image, *net, memory.as_deref());
            push_gpus(&mut argv, gpus.as_deref());
            argv.extend(
                ["-d", "--init", "--", "sleep", "infinity"]
                    .iter()
                    .map(|s| (*s).to_string()),
            );
            let (code, _, stderr) = kern_captured(&argv)?;
            if code != 0 {
                // THE RACE THE CHECK ABOVE CANNOT SEE: two `create`s of one name at once both pass
                // it, and the loser gets `kern box`'s refusal, which names `clisbx-<name>` (measured,
                // three in parallel: one up, two refused that way). Same words as the check.
                if String::from_utf8_lossy(&stderr).contains("is already starting or running") {
                    eprintln!(
                        "kern: sandbox '{name}' is already running: `kern sandbox exec {name} <code>` \
                         runs code in it, `kern sandbox rm {name}` removes it"
                    );
                    return Ok(1);
                }
                let _ = std::io::Write::write_all(&mut std::io::stderr(), &stderr);
                return Ok(code);
            }
            println!(
                "sandbox '{name}' is up ({image}, {}): `kern sandbox exec {name} <code>`, `kern sandbox rm {name}`",
                if *net { "the host's network, loopback included" } else { "no network" }
            );
            Ok(0)
        }
        Verb::Exec { name, lang, code } => {
            let code = &code_of(code)?;
            let full = resolve(name);
            // In this verb's words: `kern exec`'s own refusal names `clisbx-<name>`.
            if crate::registry::find(&full).is_none() {
                return Err(Error::NotRunning(if stopped(&full) {
                    format!(
                        "sandbox '{name}' is stopped: `kern sandbox create {name}` makes a fresh one, \
                         `kern sandbox rm {name}` removes it"
                    )
                } else {
                    format!("no sandbox named '{name}' (`kern sandbox ls` lists the running ones)")
                }));
            }
            let mut argv = vec!["exec".to_string(), full.clone()];
            argv.extend(lang.argv(code));
            let out = kern_captured(&argv)?;
            Ok(finish(&full, *lang, code, out))
        }
        Verb::Rm { name } => {
            let full = resolve(name);
            // `kern rm -f` succeeds on a name that is not there, so "removed" was said of nothing.
            // A STOPPED ONE IS STILL THERE: its exited row waits in `kern ps -a` until it is
            // removed. MEASURED: the check read only the running boxes, and `rm` of a stopped
            // sandbox said "no sandbox named" and left it behind.
            if crate::registry::find_ref(&full).is_none() && !stopped(&full) {
                return Err(Error::NotRunning(format!(
                    "no sandbox named '{name}' (`kern sandbox ls` lists them)"
                )));
            }
            let osb = crate::history::kind_of(&full) == "sandbox-osb";
            let (code, _, stderr) = kern_captured(&["rm".to_string(), "-f".to_string(), full])?;
            if code != 0 {
                let _ = std::io::Write::write_all(&mut std::io::stderr(), &stderr);
            } else {
                println!("sandbox '{name}' removed");
                if osb {
                    eprintln!(
                        "kern: the OpenSandbox server that made it reports it as exited until its \
                         API deletes it (the SDK's `kill()`)"
                    );
                }
            }
            Ok(code)
        }
    }
}

/// The box a name given to `kern sandbox exec`/`rm` means: this verb's own sandbox (`clisbx-<name>`)
/// first, as before; else the name exactly as `kern sandbox ls` prints it, when that is a sandbox
/// of another kind (an SDK's, a kept one, an OpenSandbox one) that is running or stopped. MEASURED:
/// `kern sandbox ls` listed `osb-...` and `kern sandbox rm osb-...` answered "no sandbox named
/// 'osb-...' (`kern sandbox ls` lists them)", the list it pointed to contradicting it. A plain box
/// is never taken: these verbs are for sandboxes.
fn resolve(name: &str) -> String {
    // `find`, the exact name: a sandbox's box is never a compose service or a pid, which is what
    // `find_ref` goes on to try over every registered box.
    let exists = |n: &str| crate::registry::find(n).is_some() || stopped(n);
    let own = format!("{PREFIX}{name}");
    if !exists(&own) && crate::history::kind_of(name) != "box" && exists(name) {
        name.to_string()
    } else {
        own
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_verbs_parse_and_a_wrong_shape_is_a_usage_error() {
        assert_eq!(
            parse(&["run", "print(1)"]).and_then(Result::ok),
            Some(Verb::Run {
                lang: Lang::Python,
                image: None,
                net: false,
                memory: None,
                gpus: None,
                timeout_s: 30,
                code: "print(1)".into()
            })
        );
        assert_eq!(
            parse(&[
                "run",
                "-l",
                "node",
                "--net",
                "--memory",
                "1g",
                "--timeout",
                "5",
                "console.log(1)"
            ])
            .and_then(Result::ok),
            Some(Verb::Run {
                lang: Lang::Node,
                image: None,
                net: true,
                memory: Some("1g".into()),
                gpus: None,
                timeout_s: 5,
                code: "console.log(1)".into()
            })
        );
        assert_eq!(
            parse(&["create", "dev", "--net"]).and_then(Result::ok),
            Some(Verb::Create {
                name: "dev".into(),
                image: None,
                net: true,
                memory: None,
                gpus: None,
            })
        );
        assert_eq!(
            parse(&["exec", "dev", "-l", "sh", "echo hi"]).and_then(Result::ok),
            Some(Verb::Exec {
                name: "dev".into(),
                lang: Lang::Sh,
                code: "echo hi".into()
            })
        );
        assert_eq!(
            parse(&["rm", "dev"]).and_then(Result::ok),
            Some(Verb::Rm { name: "dev".into() })
        );
        // Not ours: the existing verbs keep their own parser.
        assert!(parse(&["ls"]).is_none());
        // Ours, wrong shape: usage, never a guess.
        for bad in [
            &["run"][..],
            &["run", "a", "b"],
            &["run", "--bogus", "x"],
            &["run", "-l", "cobol", "x"],
            &["run", "--timeout", "0", "x"],
            &["create"],
            &["exec", "dev"],
            &["rm", "a", "b"],
            &["rm", "--net", "dev"],
        ] {
            assert!(
                matches!(parse(bad), Some(Err(Error::Usage(_)))),
                "{bad:?} must be a usage error"
            );
        }
        // `--gpus` is the SDKs' `gpus=`: carried to `kern box` untouched, on run and create.
        match parse(&["run", "--gpus", "all", "print(1)"]).and_then(Result::ok) {
            Some(Verb::Run { gpus, .. }) => assert_eq!(gpus.as_deref(), Some("all")),
            other => panic!("{other:?}"),
        }
        match parse(&["create", "g", "--gpus", "device=0"]).and_then(Result::ok) {
            Some(Verb::Create { gpus, .. }) => assert_eq!(gpus.as_deref(), Some("device=0")),
            other => panic!("{other:?}"),
        }
        let mut argv = box_argv("clisbx-g", "python:3.12-slim", false, None);
        push_gpus(&mut argv, Some("all"));
        assert_eq!(
            argv.iter().rev().take(2).collect::<Vec<_>>(),
            ["all", "--gpus"]
        );
        // A name that is not one is refused with the rule it broke, not the usage line.
        for bad in ["../x", ".", "..", "a b"] {
            let r = parse(&["create", bad]);
            assert!(
                matches!(&r, Some(Err(Error::Sandbox(m))) if m.starts_with(&format!("name '{bad}'"))),
                "{bad:?}: {r:?}"
            );
        }
    }

    /// The posture is the SDKs' default; a box from here must not be weaker than one from them.
    #[test]
    fn the_posture_carries_the_sdk_defaults() {
        let argv = box_argv("clisbx-x", "python:3.12-slim", false, None);
        for must in [
            "--ro",
            "none",
            "no-new-privileges",
            "seccomp-deny=kill",
            "--oom-group",
            "ALL",
            "512m",
            "256",
            "/tmp:64m",
        ] {
            assert!(argv.iter().any(|a| a == must), "{must} missing: {argv:?}");
        }
        assert!(!argv.iter().any(|a| a == "--net"), "network off by default");
        let on = box_argv("clisbx-x", "python:3.12-slim", true, Some("1g"));
        assert!(
            on.windows(2).any(|w| w[0] == "--memory" && w[1] == "1g"),
            "{on:?}"
        );
        assert_eq!(
            on.last().map(String::as_str),
            Some("--net"),
            "--net comes last"
        );
    }

    #[test]
    fn a_one_off_name_is_a_box_name_with_the_prefix() {
        let n = format!("{PREFIX}{}", random_hex());
        assert_eq!(n.len(), PREFIX.len() + 12);
        assert!(kern_common::BoxName::parse(&n).is_ok());
        assert_eq!(crate::history::kind_of(&n), "sandbox-cli");
    }
}
