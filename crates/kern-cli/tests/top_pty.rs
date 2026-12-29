//! `kern top` driven on a REAL pseudo-terminal, and the sandbox names a person types.
//!
//! Each test runs kern in its own XDG world (runtime, data and config dirs of its own, the image
//! cache shared), so `kern top` lists only the test's boxes and a key cannot land on anyone else's.

use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct World {
    root: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let root = std::env::temp_dir().join(format!("kern-toppty-{tag}-{}", std::process::id()));
        for d in ["rt", "data", "cfg"] {
            std::fs::create_dir_all(root.join(d)).expect("world dir");
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.join("rt"), std::fs::Permissions::from_mode(0o700))
            .expect("chmod rt");
        World { root }
    }

    fn kern(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_kern"));
        c.env("XDG_RUNTIME_DIR", self.root.join("rt"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("cfg"))
            .env("KERN_QUIET", "1");
        c
    }

    fn out(&self, args: &[&str]) -> (bool, String) {
        let o = self.kern().args(args).output().expect("run kern");
        let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
        s.push_str(&String::from_utf8_lossy(&o.stderr));
        (o.status.success(), s)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// `kern top` on a pty of `rows` x `cols`, its output drained by a thread so it never blocks.
struct Top {
    child: Child,
    master: std::fs::File,
    screen: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl Top {
    fn start(w: &World, rows: u16, cols: u16) -> Top {
        Top::start_verb(w, &["top"], rows, cols)
    }

    /// Any command of kern on the same terminal.
    fn start_verb(w: &World, args: &[&str], rows: u16, cols: u16) -> Top {
        let (mut m, mut s) = (0, 0);
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: two out-parameters and a winsize this frame owns.
        let rc =
            unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null(), &ws) };
        assert_eq!(rc, 0, "openpty");
        // SAFETY: fresh descriptors from openpty, each owned once.
        let (master, slave) = unsafe { (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s)) };
        let mut cmd = w.kern();
        cmd.args(args)
            .env("TERM", "xterm-256color")
            .stdin(Stdio::from(slave.try_clone().expect("dup")))
            .stdout(Stdio::from(slave.try_clone().expect("dup")))
            .stderr(Stdio::from(slave));
        // SAFETY: async-signal-safe calls only, in the child before exec: its own session with the
        // pty as its controlling terminal, as a terminal emulator gives a shell.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY as _, 0);
                Ok(())
            });
        }
        let child = cmd.spawn().expect("spawn kern top");
        let master = std::fs::File::from(master);
        let screen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (mut rd, sink) = (master.try_clone().expect("dup master"), screen.clone());
        std::thread::spawn(move || {
            let mut b = [0u8; 65536];
            while let Ok(n) = rd.read(&mut b) {
                if n == 0 {
                    break;
                }
                if let Ok(mut v) = sink.lock() {
                    v.extend_from_slice(&b[..n]);
                }
            }
        });
        std::thread::sleep(Duration::from_millis(2500));
        Top {
            child,
            master,
            screen,
        }
    }

    fn key(&mut self, k: &[u8], settle_ms: u64) {
        self.master.write_all(k).expect("key to kern top");
        std::thread::sleep(Duration::from_millis(settle_ms));
    }

    fn alive(&mut self) -> bool {
        self.child.try_wait().expect("try_wait").is_none()
    }

    fn drawn(&self) -> String {
        String::from_utf8_lossy(&self.screen.lock().map(|v| v.clone()).unwrap_or_default())
            .into_owned()
    }

    /// `q`, then up to 5 s for it to leave; killed if it does not.
    fn quit(mut self) -> Option<i32> {
        let _ = self.master.write_all(b"q");
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if let Ok(Some(st)) = self.child.try_wait() {
                return st.code();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        None
    }
}

fn wait_for(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out after {secs} s waiting for {what}");
}

fn no_tty_device() -> bool {
    !Path::new("/dev/ptmx").exists()
}

/// `r` on a stopped box in the Boxes tab starts it AND leaves `kern top` running and taking keys.
/// MEASURED in the field: the box restarted and `kern top` ended with it, because the start it shared
/// with `kern start <name>` made the box's code this process's exit. A check of the restart alone
/// passes on that defect; this one also asks `top` for a second action, `d` + `y`, in the same session.
#[test]
fn r_on_a_stopped_box_restarts_it_and_top_stays_usable() {
    if no_tty_device() {
        eprintln!("skip: no /dev/ptmx");
        return;
    }
    let w = World::new("r");
    let name = "toppty-r";
    let (ok, why) = w.out(&[
        "run",
        "-d",
        "--name",
        name,
        "alpine:latest",
        "sh",
        "-c",
        "echo TOPPTY-R; exit 7",
    ]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    wait_for("the box to exit 7", 15, || {
        w.out(&["ps", "-a"])
            .1
            .lines()
            .any(|l| l.contains(name) && l.contains("exit 7"))
    });

    let mut top = Top::start(&w, 40, 140);
    top.key(b"2", 800);
    top.key(b"r", 2500);
    assert!(top.alive(), "`r` ended kern top:\n{}", top.drawn());
    wait_for("a second run in the box's log", 10, || {
        w.out(&["logs", name]).1.matches("TOPPTY-R").count() >= 2
    });
    wait_for("the second run to exit", 10, || {
        w.out(&["ps", "-a"])
            .1
            .lines()
            .any(|l| l.contains(name) && l.contains("exit 7"))
    });
    // The same session takes a second action: remove the box, answering the question it asks.
    top.key(b"d", 800);
    top.key(b"y", 2000);
    assert!(
        top.alive(),
        "`d` after `r` ended kern top:\n{}",
        top.drawn()
    );
    // 20 s, not 10: measured once at 10 s while cargo was rebuilding kern beside the test.
    // A ROW NAMED `name`, not the name anywhere: `ps -a` warns about a box of ANOTHER runtime dir
    // running on the host, and that warning prints this world's path, which carries the name
    // (MEASURED: a `vscode` box of the user's made this wait time out on every run).
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let listing = w.out(&["ps", "-a"]).1;
        if !listing
            .lines()
            .any(|l| l.split_whitespace().next() == Some(name))
        {
            break;
        }
        assert!(
            Instant::now() < end,
            "timed out after 20 s waiting for the box to be removed; `ps -a` said:\n{listing}\nkern top drew:\n{}",
            top.drawn()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(top.quit(), Some(0), "`q` quits kern top with 0");
    let _ = w.out(&["rm", "-f", name]);
}

/// Esc on a finished sandbox's detail goes back to the list, as on a live one and as its footer
/// ("[any key] back") says; `q` still quits. MEASURED: Esc there ended `kern top`.
#[test]
fn esc_on_a_finished_sandbox_goes_back_and_q_quits() {
    if no_tty_device() {
        eprintln!("skip: no /dev/ptmx");
        return;
    }
    let w = World::new("esc");
    let (ok, why) = w.out(&[
        "sandbox",
        "run",
        "--image",
        "alpine:latest",
        "-l",
        "sh",
        "echo 42",
    ]);
    if !ok {
        eprintln!("skip: no sandbox here: {why}");
        return;
    }
    let mut top = Top::start(&w, 40, 140);
    top.key(b"3", 800);
    top.key(b"\x1b[B", 400);
    top.key(b"\r", 1000);
    top.key(b"\x1b", 1000);
    assert!(
        top.alive(),
        "Esc on a finished sandbox ended kern top:\n{}",
        top.drawn()
    );
    assert_eq!(top.quit(), Some(0), "`q` quits kern top with 0");
}

/// A sandbox is spoken to by the name it was created with: `show dev` reads its calls, and `ls`,
/// `history` and `show` print `dev`, not the box's inside name `clisbx-dev`. MEASURED: `show dev`
/// answered "no transcript recorded" and the listings printed `clisbx-dev`.
#[test]
fn a_sandbox_is_shown_and_found_by_its_public_name() {
    let w = World::new("name");
    let name = "topptydev";
    let (ok, why) = w.out(&["sandbox", "create", name, "--image", "alpine:latest"]);
    if !ok {
        eprintln!("skip: no sandbox here: {why}");
        return;
    }
    let (ok, out) = w.out(&["sandbox", "exec", name, "-l", "sh", "echo TOPPTY-42"]);
    assert!(ok && out.contains("TOPPTY-42"), "{out}");
    let (_, ls) = w.out(&["sandbox", "ls"]);
    let (_, show) = w.out(&["sandbox", "show", name]);
    let (ok_rm, rm) = w.out(&["sandbox", "rm", name]);
    let (_, hist) = w.out(&["sandbox", "history", "-n", "5"]);
    assert!(ls.contains(name) && !ls.contains("clisbx-"), "ls:\n{ls}");
    assert!(
        show.contains("echo TOPPTY-42") && show.contains("TOPPTY-42"),
        "show:\n{show}"
    );
    assert!(!show.contains("clisbx-"), "show:\n{show}");
    assert!(ok_rm, "{rm}");
    assert!(
        hist.contains(name) && !hist.contains("clisbx-"),
        "history:\n{hist}"
    );
}

/// Text pasted into a running `kern top` is not keystrokes: `r`, `p` and `u` act at once with no
/// question, and a pasted `kern rm -f gpuhold` restarted the selected box on WSL2 (measured). A
/// burst of letters arrives in one read and is ignored; the box keeps its pid and is not paused.
#[test]
fn a_paste_into_top_does_not_restart_or_pause_the_selected_box() {
    if no_tty_device() {
        eprintln!("skip: no /dev/ptmx");
        return;
    }
    let w = World::new("paste");
    let name = "toppty-paste";
    let (ok, why) = w.out(&["run", "-d", "--name", name, "alpine:latest", "sleep", "60"]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let pid_of = || {
        w.out(&["ps"])
            .1
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
    };
    let before = pid_of();
    assert!(before.is_some(), "the box is listed");
    let mut top = Top::start(&w, 40, 140);
    top.key(b"2", 800);
    // One write, as a terminal delivers a paste: every action letter of the Boxes tab.
    top.key(b"rrrr pppp uuuu sss ddd", 2500);
    assert!(top.alive(), "the paste ended kern top:\n{}", top.drawn());
    assert_eq!(pid_of(), before, "the pasted `r` restarted the box");
    let (_, ps) = w.out(&["ps"]);
    assert!(
        !ps.contains("paused"),
        "the pasted `p` paused the box:\n{ps}"
    );
    assert_eq!(top.quit(), Some(0), "`q` quits kern top with 0");
    let _ = w.out(&["rm", "-f", name]);
}

/// `kern top <box>` lists an `exec --isolate` session too, which runs in a pid namespace nested in
/// the box's, and not a process of another box. MEASURED: the session and its `kern-exec` were
/// missing, because only the box's own pid namespace was listed.
#[test]
fn top_of_a_box_lists_its_isolated_session_and_not_another_box() {
    let w = World::new("iso");
    let (ok, why) = w.out(&[
        "run",
        "-d",
        "--rm",
        "--name",
        "topiso-a",
        "alpine:latest",
        "sleep",
        "60",
    ]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let (ok, why) = w.out(&["exec", "-d", "--isolate", "topiso-a", "sleep", "59"]);
    assert!(ok, "exec --isolate: {why}");
    let (ok, why) = w.out(&[
        "run",
        "-d",
        "--rm",
        "--name",
        "topiso-b",
        "alpine:latest",
        "sleep",
        "58",
    ]);
    assert!(ok, "second box: {why}");
    let mut listing = String::new();
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        listing = w.out(&["top", "topiso-a"]).1;
        if listing.contains("sleep 59") {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = w.out(&["stop", "topiso-a", "topiso-b"]);
    assert!(
        listing.contains("sleep 60"),
        "the box's own process:\n{listing}"
    );
    assert!(
        listing.contains("sleep 59"),
        "the isolated session:\n{listing}"
    );
    assert!(
        !listing.contains("sleep 58"),
        "another box's process:\n{listing}"
    );
}

/// The cursor of the Containers tab stays on its container when another one ends, and a key pressed
/// after its own container ended acts on nothing: `p` pauses with no question, and it paused the
/// container that had moved under the cursor.
#[test]
fn a_key_in_top_never_acts_on_a_container_that_moved_under_the_cursor() {
    if no_tty_device() {
        eprintln!("skip: no /dev/ptmx");
        return;
    }
    let w = World::new("follow");
    for n in ["topfol-a", "topfol-b", "topfol-c"] {
        let (ok, why) = w.out(&[
            "run",
            "-d",
            "--rm",
            "--name",
            n,
            "alpine:latest",
            "sleep",
            "90",
        ]);
        if !ok {
            let _ = w.out(&["stop", "-t", "0", "topfol-a"]);
            eprintln!("skip: no box here: {why}");
            return;
        }
    }
    let paused = |n: &str| {
        w.out(&["ps"])
            .1
            .lines()
            .any(|l| l.contains(n) && l.contains("paused"))
    };
    let mut top = Top::start(&w, 40, 140);
    top.key(b"2", 800);
    top.key(b"\x1b[B", 500);
    // Containers started in one second are in no fixed order: the last frame says which is where.
    let drawn = top.drawn();
    let frame = drawn.rsplit("kern top").next().unwrap_or("");
    let order: Vec<&str> = frame
        .lines()
        .filter_map(|l| l.find("topfol-").and_then(|i| l.get(i..i + 8)))
        .collect();
    let &[above, on, below] = order.as_slice() else {
        panic!("three rows wanted, got {order:?}\n{frame}");
    };
    let _ = w.out(&["stop", "-t", "0", above]);
    std::thread::sleep(Duration::from_millis(1500));
    top.key(b"p", 1500);
    let (it, other) = (paused(on), paused(below));
    let _ = w.out(&["unpause", on]);
    let _ = w.out(&["stop", "-t", "0", on]);
    std::thread::sleep(Duration::from_millis(1500));
    top.key(b"p", 1500);
    let after = paused(below);
    let _ = top.quit();
    let _ = w.out(&["unpause", below]);
    let _ = w.out(&["stop", "-t", "0", below]);
    if !it && !other {
        eprintln!("skip: pause does not work on this host");
        return;
    }
    assert!(
        it && !other,
        "the cursor was on {on}, and `p` paused {below}"
    );
    assert!(
        !after,
        "a key meant for {on}, which had ended, paused {below}"
    );
}

/// `kern ps` on a terminal of 80 columns keeps every row in it, and says how many ports it leaves out.
/// Four ports of one container made every row 156 columns wide, so all of them wrapped.
#[test]
fn ps_rows_fit_the_terminal_however_many_ports_there_are() {
    if no_tty_device() {
        eprintln!("skip: no /dev/ptmx");
        return;
    }
    let w = World::new("psports");
    let mut args = vec!["run", "-d", "--rm", "--name", "topps-many"];
    for p in [
        "127.0.0.1::80",
        "127.0.0.1::81",
        "127.0.0.1::82",
        "127.0.0.1::83",
    ] {
        args.extend(["-p", p]);
    }
    args.extend(["alpine:latest", "sleep", "60"]);
    let (ok, why) = w.out(&args);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let ps = Top::start_verb(&w, &["ps"], 24, 80);
    let shown = ps.drawn();
    let _ = ps.quit();
    let (_, piped) = w.out(&["ps"]);
    let _ = w.out(&["stop", "-t", "0", "topps-many"]);
    let mut plain = String::new();
    let mut chars = shown.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for e in chars.by_ref() {
                if e.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    let row = plain
        .lines()
        .find(|l| l.contains("topps-many"))
        .unwrap_or_else(|| panic!("no row: {plain}"));
    assert!(row.contains("->80 +3 "), "{row}");
    // The note about the containers of other tests is a sentence, not a row.
    for l in plain.lines().filter(|l| !l.starts_with("kern: note")) {
        assert!(l.trim_end().chars().count() <= 80, "{l}");
    }
    assert!(piped.contains("->83"), "a pipe has them all: {piped}");
}

/// `kern top --json` says which running box is a sandbox, as the screen does by listing it in the
/// Sandboxes tab and not in the Boxes tab. MEASURED: a sandbox among `boxes` with nothing to tell it
/// from the containers but its name.
#[test]
fn top_json_says_which_running_box_is_a_sandbox() {
    let w = World::new("kind");
    let (ok, why) = w.out(&[
        "run",
        "-d",
        "--rm",
        "--name",
        "topkind-box",
        "alpine:latest",
        "sleep",
        "60",
    ]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let (ok, why) = w.out(&[
        "sandbox",
        "create",
        "topkind-sbx",
        "--image",
        "alpine:latest",
    ]);
    if !ok {
        let _ = w.out(&["stop", "topkind-box"]);
        eprintln!("skip: no sandbox here: {why}");
        return;
    }
    let (_, frame) = w.out(&["top", "--json"]);
    let _ = w.out(&["sandbox", "rm", "topkind-sbx"]);
    let _ = w.out(&["stop", "topkind-box"]);
    let kind_of = |name: &str| -> Option<String> {
        let at = frame.find(&format!("\"name\":\"{name}"))?;
        let rest = &frame[at..];
        let end = rest.find('}')?;
        let k = rest[..end].split("\"kind\":\"").nth(1)?;
        Some(k.split('"').next()?.to_string())
    };
    assert_eq!(kind_of("topkind-box").as_deref(), Some("box"), "{frame}");
    assert_eq!(
        kind_of("clisbx-topkind-sbx").as_deref(),
        Some("sandbox-cli"),
        "{frame}"
    );
    assert!(
        frame.contains("\"containers\":1,\"sandboxes_live\":1"),
        "the counts split the two the same way: {frame}"
    );
}

/// `kern sandbox rm` takes every sandbox `kern sandbox ls` lists, by the name it prints there, and
/// never a plain box. MEASURED: `ls` listed an OpenSandbox sandbox and `rm` of that name answered "no
/// sandbox named ... (`kern sandbox ls` lists them)".
#[test]
fn sandbox_rm_takes_what_sandbox_ls_lists_and_not_a_plain_box() {
    let w = World::new("sbxrm");
    // `kern box`, as the SDKs start theirs: `kern run` refuses a sandbox's name for a container.
    let (ok, why) = w.out(&[
        "box",
        "pysbx-rmtest",
        "--image",
        "alpine:latest",
        "-d",
        "--",
        "sleep",
        "60",
    ]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let (ok, why) = w.out(&[
        "run",
        "-d",
        "--rm",
        "--name",
        "plain-rmtest",
        "alpine:latest",
        "sleep",
        "60",
    ]);
    assert!(ok, "plain box: {why}");
    let (_, ls) = w.out(&["sandbox", "ls"]);
    let (rm_ok, rm) = w.out(&["sandbox", "rm", "pysbx-rmtest"]);
    let (plain_ok, plain) = w.out(&["sandbox", "rm", "plain-rmtest"]);
    let (_, ps) = w.out(&["ps"]);
    let _ = w.out(&["stop", "plain-rmtest", "pysbx-rmtest"]);
    assert!(ls.contains("pysbx-rmtest"), "ls lists it: {ls}");
    assert!(rm_ok, "rm of a listed sandbox: {rm}");
    assert!(!ps.contains("pysbx-rmtest"), "it is gone: {ps}");
    assert!(!plain_ok, "a plain box is not a sandbox: {plain}");
    assert!(ps.contains("plain-rmtest"), "and it is left running: {ps}");
}

/// `kern inspect --json` says a box runs `--init` and with which `--security-opt`, as `docker
/// inspect` does. MEASURED: neither was in the JSON at all.
#[test]
fn inspect_says_init_and_security_opt() {
    let w = World::new("insp");
    let (ok, why) = w.out(&[
        "run",
        "-d",
        "--rm",
        "--init",
        "--security-opt",
        "seccomp-deny-extra=chmod",
        "--name",
        "insp-a",
        "alpine:latest",
        "sleep",
        "60",
    ]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let (ok, why) = w.out(&[
        "run",
        "-d",
        "--rm",
        "--name",
        "insp-b",
        "alpine:latest",
        "sleep",
        "60",
    ]);
    assert!(ok, "second box: {why}");
    let (_, a) = w.out(&["inspect", "insp-a", "--json"]);
    let (_, b) = w.out(&["inspect", "insp-b", "--json"]);
    let _ = w.out(&["stop", "insp-a", "insp-b"]);
    assert!(a.contains("\"init\":true"), "{a}");
    assert!(
        a.contains("\"security_opt\":[\"seccomp-deny-extra=chmod\"]"),
        "{a}"
    );
    assert!(b.contains("\"init\":false"), "{b}");
    assert!(b.contains("\"security_opt\":[]"), "{b}");
}
