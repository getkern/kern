//! The network pool of a fresh runtime directory fills to its target, with one holder per slot,
//! and the slots it made serve boxes. Two slots are built AT ONCE (`netpool::build_together`):
//! this checks the result of that, not its timing, which `scripts/ab-measure.py` measures.
// An integration test links none of the crate, so its `global_env` is out of reach; `PATH` is only read.
#![allow(clippy::disallowed_methods)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

struct World {
    root: PathBuf,
    /// Searched before the caller's own `PATH`.
    bin: Option<PathBuf>,
    /// Seconds a ready slot is kept unused, instead of kern's own 10 minutes.
    unused_s: Option<u32>,
}

impl World {
    fn new(name: &str) -> World {
        let root = std::env::temp_dir().join(format!("kern-netpool-{name}-{}", std::process::id()));
        for d in ["rt", "cfg/kern"] {
            std::fs::create_dir_all(root.join(d)).expect("world dir");
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.join("rt"), std::fs::Permissions::from_mode(0o700))
            .expect("chmod rt");
        std::fs::write(root.join("cfg/kern/kern.toml"), "[kern]\nnet_pool = 2\n")
            .expect("kern.toml");
        World {
            root,
            bin: None,
            unused_s: None,
        }
    }

    fn out(&self, args: &[&str]) -> (bool, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_kern"));
        if let Some(s) = self.unused_s {
            c.env("KERN_POD_UNUSED_S", s.to_string());
        }
        let o = c
            .args(args)
            .env("XDG_RUNTIME_DIR", self.root.join("rt"))
            .env("XDG_CONFIG_HOME", self.root.join("cfg"))
            .env("KERN_QUIET", "1")
            .env("PATH", self.path())
            .output()
            .expect("run kern");
        let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
        s.push_str(&String::from_utf8_lossy(&o.stderr));
        (o.status.success(), s)
    }

    fn path(&self) -> std::ffi::OsString {
        let own = std::env::var_os("PATH").unwrap_or_default();
        let dirs = self.bin.iter().cloned().chain(std::env::split_paths(&own));
        std::env::join_paths(dirs).expect("PATH")
    }

    fn pool(&self) -> PathBuf {
        self.root.join("rt/kern/netpool")
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // The holders end on their own once their directory is gone; end them now.
        for h in holders(&self.pool()) {
            // SAFETY: a pid read from this world's own slot records, signalled once.
            unsafe { libc::kill(h, libc::SIGKILL) };
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The holder pid of every READY slot (`<slot>/holder` is `pid:starttime`).
fn holders(pool: &Path) -> Vec<i32> {
    let Ok(rd) = std::fs::read_dir(pool) else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| e.path().join("ready").exists())
        .filter_map(|e| std::fs::read_to_string(e.path().join("holder")).ok())
        .filter_map(|h| h.split(':').next()?.trim().parse::<i32>().ok())
        .collect()
}

#[test]
fn a_fresh_pool_fills_to_two_slots_that_serve_boxes() {
    let w = World::new("fill");
    let (ok, why) = w.out(&["run", "--rm", "alpine:latest", "true"]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let (_, info) = w.out(&["info"]);
    if !info.contains("ready networks") || info.contains("ready networks    off") {
        eprintln!("skip: no network pool on this host: {info}");
        return;
    }
    let ready = two_ready(&w);
    assert_eq!(ready.len(), 2, "two ready slots within 10 s: {ready:?}");
    assert_ne!(ready[0], ready[1], "one holder per slot: {ready:?}");
    for h in &ready {
        assert!(
            Path::new(&format!("/proc/{h}")).exists(),
            "holder {h} is alive"
        );
    }
    for _ in 0..2 {
        let (ok, why) = w.out(&["run", "--rm", "alpine:latest", "true"]);
        assert!(ok, "a box on a pool slot: {why}");
    }
}

/// The ready holders, once there are two or 10 s have gone by.
fn two_ready(w: &World) -> Vec<i32> {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let ready = holders(&w.pool());
        if ready.len() >= 2 || Instant::now() >= end {
            return ready;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Networks nobody takes are ended, processes and directories, and the next box has the pool filled
/// again. One a box is using is not: it stays for as long as the box, with its network. A box taking
/// from the pool starts the count over for those that wait.
#[test]
fn networks_nobody_takes_are_ended_and_one_in_use_is_kept() {
    let mut w = World::new("unused");
    w.unused_s = Some(3);
    let (ok, why) = w.out(&["run", "--rm", "alpine:latest", "true"]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let (_, info) = w.out(&["info"]);
    if !info.contains("ready networks") || info.contains("ready networks    off") {
        eprintln!("skip: no network pool on this host: {info}");
        return;
    }
    assert_eq!(two_ready(&w).len(), 2);
    let name = format!("in-use-{}", std::process::id());
    let (ok, why) = w.out(&[
        "run",
        "-d",
        "--rm",
        "--name",
        &name,
        "alpine:latest",
        "sleep",
        "60",
    ]);
    assert!(ok, "{why}");
    let waiting = two_ready(&w);
    assert_eq!(waiting.len(), 2);
    // Boxes for longer than the time an unused network has: the pool is there all along.
    for _ in 0..5 {
        std::thread::sleep(Duration::from_secs(1));
        let (ok, why) = w.out(&["run", "--rm", "alpine:latest", "true"]);
        assert!(ok, "{why}");
        assert_eq!(two_ready(&w).len(), 2, "a pool in use stays full");
    }
    let last = two_ready(&w);
    let gone = |pid: &i32| !Path::new(&format!("/proc/{pid}/ns/net")).exists();
    let end = Instant::now() + Duration::from_secs(20);
    while !(holders(&w.pool()).is_empty() && last.iter().all(gone)) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let left = holders(&w.pool());
    let alive: Vec<_> = last.iter().filter(|p| !gone(p)).collect();
    let slots = std::fs::read_dir(w.pool())
        .expect("pool")
        .flatten()
        .filter(|e| e.path().is_dir())
        .count();
    let (net, dev) = w.out(&["exec", &name, "cat", "/proc/net/dev"]);
    let (again, why) = w.out(&["run", "--rm", "alpine:latest", "true"]);
    let refilled = two_ready(&w).len();
    let _ = w.out(&["rm", "-f", &name]);
    assert!(
        left.is_empty() && alive.is_empty(),
        "still there after 20 s: slots of {left:?}, processes {alive:?}"
    );
    assert_eq!(slots, 1, "only the slot of the box in use is left");
    assert!(
        net && dev.contains("eth0:"),
        "the box in use lost its network: {dev}"
    );
    assert!(again, "{why}");
    assert_eq!(refilled, 2, "the next box has the pool filled again");
}

/// After an update the pool still holds networks an older kern prepared, whose `pasta` takes the
/// user's whole pipe budget: the next box does not get one, they are ended and made again. The one a
/// running box has is left alone.
#[test]
fn networks_an_older_kern_prepared_are_made_again_and_one_in_use_is_kept() {
    let w = World::new("older");
    let (ok, why) = w.out(&["run", "--rm", "alpine:latest", "true"]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let (_, info) = w.out(&["info"]);
    if !info.contains("ready networks") || info.contains("ready networks    off") {
        eprintln!("skip: no network pool on this host: {info}");
        return;
    }
    assert_eq!(two_ready(&w).len(), 2);
    let kept_box = format!("kept-{}", std::process::id());
    let (ok, why) = w.out(&[
        "run",
        "-d",
        "--rm",
        "--name",
        &kept_box,
        "alpine:latest",
        "sleep",
        "60",
    ]);
    assert!(ok, "{why}");
    let old = two_ready(&w);
    assert_eq!(old.len(), 2);
    // What an older kern leaves: the same slots, without the mark this one makes.
    let mut in_use = Vec::new();
    for slot in std::fs::read_dir(w.pool()).expect("pool").flatten() {
        let _ = std::fs::remove_file(slot.path().join("no-pipes"));
        if slot.path().join("claimed").exists() {
            let holder = std::fs::read_to_string(slot.path().join("holder")).expect("holder");
            in_use.push(holder.split(':').next().expect("pid").to_string());
        }
    }
    assert_eq!(in_use.len(), 1, "the detached box has a slot");
    let alive = |pid: &str| {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|s| !s.rsplit(')').next().unwrap_or("").starts_with(" Z"))
    };
    let (ok, why) = w.out(&["run", "--rm", "alpine:latest", "true"]);
    assert!(ok, "{why}");
    let end = Instant::now() + Duration::from_secs(10);
    let renewed = loop {
        let ready = holders(&w.pool());
        let renewed = ready.len() == 2 && old.iter().all(|h| !ready.contains(h));
        if renewed || Instant::now() >= end {
            break renewed;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let left: Vec<_> = old.iter().filter(|h| alive(&h.to_string())).collect();
    let kept = alive(&in_use[0]);
    let (_, ps) = w.out(&["ps"]);
    let _ = w.out(&["rm", "-f", &kept_box]);
    assert!(
        renewed,
        "the pool still offers what the older kern prepared"
    );
    assert!(left.is_empty(), "older holders still alive: {left:?}");
    assert!(
        kept && ps.contains(&kept_box),
        "the running box lost its network: {ps}"
    );
}

/// A pasta that does not start under kern's filter is started once more without it: the box has its
/// network, and the reason is on record beside it.
#[test]
fn a_pasta_that_refuses_the_filter_is_started_without_it() {
    use std::os::unix::fs::PermissionsExt;
    let own = std::env::var_os("PATH").unwrap_or_default();
    let real = std::env::split_paths(&own)
        .map(|d| d.join("pasta"))
        .find(|p| p.is_file());
    let Some(real) = real else {
        eprintln!("skip: no pasta here");
        return;
    };
    let filters = |status: &str| {
        let line = status
            .lines()
            .find_map(|l| l.strip_prefix("Seccomp_filters:"));
        line.and_then(|n| n.trim().parse::<u32>().ok())
    };
    let Some(here) = filters(&std::fs::read_to_string("/proc/self/status").expect("status")) else {
        eprintln!("skip: a kernel that does not count filters");
        return;
    };
    let mut w = World::new("refuses");
    let bin = w.root.join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let calls = w.root.join("calls");
    let stub = format!(
        "#!/bin/sh\nn=$(sed -n 's/^Seccomp_filters:[^0-9]*//p' /proc/self/status)\necho $n >> '{}'\n\
         if [ \"$n\" -gt {here} ]; then echo 'no pipes, no start' >&2; exit 1; fi\nexec '{}' \"$@\"\n",
        calls.display(),
        real.display()
    );
    std::fs::write(bin.join("pasta"), stub).expect("stub");
    std::fs::set_permissions(bin.join("pasta"), std::fs::Permissions::from_mode(0o755))
        .expect("chmod");
    w.bin = Some(bin);
    let (ok, out) = w.out(&["run", "--rm", "alpine:latest", "cat", "/proc/net/dev"]);
    if !ok {
        eprintln!("skip: no box here: {out}");
        return;
    }
    assert!(out.contains("eth0:"), "the box has no network: {out}");
    // Every start was refused once and repeated once. Counted when the pool is full: the box's own
    // pasta and the pool's start side by side.
    let pool = two_ready(&w);
    let started = std::fs::read_to_string(&calls).expect("the stub was started");
    let with = |n: u32| started.lines().filter(|l| *l == n.to_string()).count();
    assert_eq!(with(here + 1), with(here), "{started}");
    assert_eq!(with(here), 1 + pool.len(), "{started}");
    if pool.is_empty() {
        eprintln!("skip: no network pool on this host");
        return;
    }
    let slots = std::fs::read_dir(w.pool()).expect("pool").flatten();
    let notes: Vec<String> = slots
        .filter_map(|s| std::fs::read_to_string(s.path().join("pasta-filter")).ok())
        .collect();
    assert!(
        !notes.is_empty()
            && notes
                .iter()
                .all(|n| n == "not applied: no pipes, no start\n"),
        "{notes:?}"
    );
}

/// BBR and pasta get on badly: a transfer out of a box stood still for up to half a minute. Where the
/// host has BBR, a box with a network has CUBIC and a send buffer of 1 MiB at most; where it has not, the
/// box keeps the host's settings. On a network made in place and on one from the pool, and a `--sysctl`
/// of the user's wins on both.
#[test]
fn a_box_with_a_network_does_not_inherit_bbr_and_the_user_decides() {
    const WMEM: &str = "/proc/sys/net/ipv4/tcp_wmem";
    const CONTROL: &str = "/proc/sys/net/ipv4/tcp_congestion_control";
    let host = |knob| std::fs::read_to_string(knob).unwrap_or_default();
    let max = |s: &str| {
        s.split_whitespace()
            .nth(2)
            .and_then(|n| n.parse::<u64>().ok())
    };
    let Some(host_max) = max(&host(WMEM)) else {
        eprintln!("skip: no {WMEM} here");
        return;
    };
    let host_control = host(CONTROL).trim().to_string();
    let (control, limit) = if host_control.starts_with("bbr") {
        ("cubic", host_max.min(1 << 20))
    } else {
        eprintln!("this host has {host_control}: only that a box keeps it is checked");
        (host_control.as_str(), host_max)
    };
    let w = World::new("tcp");
    let toml = w.root.join("cfg/kern/kern.toml");
    let wmem = "net.ipv4.tcp_wmem=4096 16384 3000000";
    let reno = "net.ipv4.tcp_congestion_control=reno";
    for pool in [0, 2] {
        std::fs::write(&toml, format!("[kern]\nnet_pool = {pool}\n")).expect("kern.toml");
        if pool > 0 {
            let _ = w.out(&["run", "--rm", "alpine:latest", "true"]);
        }
        let run = |more: &[&str]| {
            if pool > 0 {
                two_ready(&w);
            }
            let mut args = vec!["run", "--rm"];
            args.extend(more);
            args.extend(["alpine:latest", "cat", WMEM, CONTROL, "/proc/net/dev"]);
            w.out(&args)
        };
        let (ok, out) = run(&[]);
        if !ok || !out.contains("eth0:") {
            eprintln!("skip: no box with a network here: {out}");
            return;
        }
        let of = |out: &str| (max(out), out.lines().nth(1).unwrap_or("").to_string());
        assert_eq!(
            of(&out),
            (Some(limit), control.into()),
            "pool {pool}: {out}"
        );
        let (_, out) = run(&["--sysctl", wmem]);
        assert_eq!(
            of(&out),
            (Some(3_000_000), control.into()),
            "pool {pool}: {out}"
        );
        let (_, out) = run(&["--sysctl", reno]);
        assert_eq!(of(&out), (Some(limit), "reno".into()), "pool {pool}: {out}");
    }
}
