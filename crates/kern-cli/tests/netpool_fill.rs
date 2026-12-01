//! The network pool of a fresh runtime directory fills to its target, with one holder per slot,
//! and the slots it made serve boxes. Two slots are built AT ONCE (`netpool::build_together`):
//! this checks the result of that, not its timing, which `scripts/ab-measure.py` measures.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

struct World {
    root: PathBuf,
}

impl World {
    fn new() -> World {
        let root = std::env::temp_dir().join(format!("kern-netpool-fill-{}", std::process::id()));
        for d in ["rt", "cfg/kern"] {
            std::fs::create_dir_all(root.join(d)).expect("world dir");
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.join("rt"), std::fs::Permissions::from_mode(0o700))
            .expect("chmod rt");
        std::fs::write(root.join("cfg/kern/kern.toml"), "[kern]\nnet_pool = 2\n")
            .expect("kern.toml");
        World { root }
    }

    fn out(&self, args: &[&str]) -> (bool, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_kern"))
            .args(args)
            .env("XDG_RUNTIME_DIR", self.root.join("rt"))
            .env("XDG_CONFIG_HOME", self.root.join("cfg"))
            .env("KERN_QUIET", "1")
            .output()
            .expect("run kern");
        let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
        s.push_str(&String::from_utf8_lossy(&o.stderr));
        (o.status.success(), s)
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
    let w = World::new();
    let (ok, why) = w.out(&["run", "--rm", "alpine:latest", "true"]);
    if !ok {
        eprintln!("skip: no box here: {why}");
        return;
    }
    let (_, info) = w.out(&["info"]);
    if !info.contains("kept ready") {
        eprintln!("skip: no network pool on this host: {info}");
        return;
    }
    let end = Instant::now() + Duration::from_secs(10);
    let mut ready = Vec::new();
    while Instant::now() < end {
        ready = holders(&w.pool());
        if ready.len() >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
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
