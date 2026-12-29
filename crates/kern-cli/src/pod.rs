//! `kern pod` - a **pod** is a set of boxes that share ONE loopback network, so services reach each
//! other by name on `127.0.0.1` (like a Kubernetes pod). A hidden **holder** process (`kern
//! __pod-holder`, [`kern_isolation::run_pod_holder`]) owns the pod's user+net namespace; each
//! `kern box --pod <name>` box `setns`es into it. A shared `/etc/hosts` (bind-mounted into every pod
//! box) maps each member name → `127.0.0.1`, updated as members join. Pod members are co-trusted
//! (they share the user+net ns); the pod is the network trust unit.
//!
//! **Outbound** is OPTIONAL: if `pasta` (passt) is installed, `create` attaches it to the pod net ns
//! for rootless NAT'd internet access + DNS (unless `--no-outbound`); without pasta the pod is
//! loopback-only (inter-service only; publish to the host with `-p` on a box). kern itself needs no
//! extra dependency to run - pasta only unlocks pod egress.

use crate::error::Error;
use std::io::{BufRead, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;

/// `<XDG_RUNTIME_DIR|/run/user/uid>/kern/pods`.
pub(crate) fn pods_root() -> PathBuf {
    // THE SAME RESOLUTION EVERY OTHER RUNTIME CHILD USES, and this was the one place that had its
    // own. `runtime_subdir` walks `$XDG_RUNTIME_DIR` -> `/run/user/<uid>` -> `/tmp/kern-<uid>`,
    // taking the first it can create; this function stopped at the second and joined a path under
    // it without ever asking whether it existed.
    //
    // MEASURED on Alpine 3.21 with OpenRC, where there is no systemd and no elogind, so
    // `/run/user/<uid>` is never created: `kern box` worked (the registry falls back to
    // `/tmp/kern-<uid>`) and EVERY pod failed with `pod dir: No such file or directory`, a bare
    // errno naming an internal directory the reader has never heard of. Both compose wirings that
    // use a pod were dead on that distribution and `--no-pod` was the only one that worked, which
    // is a strange shape to debug from the outside: the relay is the SLOW wiring.
    //
    // Infallible by contract (callers join names onto it), so a resolution failure falls through
    // to the same last candidate `runtime_subdir` would have tried, rather than to a path under a
    // directory that is not there.
    if let Ok(p) = crate::registry::runtime_subdir_public("pods") {
        return p;
    }
    crate::registry::assert_registry_child("pods"); // classification chokepoint (see registry.rs)
    PathBuf::from(format!("/tmp/kern-{}/pods", unsafe { libc::getuid() }))
}

/// A pod's private directory (`…/pods/<name>`): holds the `holder` pid file and the shared `hosts`.
fn pod_dir(name: &str) -> PathBuf {
    pods_root().join(name)
}

/// Path of a pod's shared `/etc/hosts` (bind-mounted into every member box).
pub fn hosts_path(name: &str) -> PathBuf {
    pod_dir(name).join("hosts")
}

/// Path of a pod's `/etc/resolv.conf` - present only when the pod has OUTBOUND (a `pasta` NAT was
/// set up); bind-mounted into member boxes so DNS works. `None`/absent → loopback-only pod.
pub fn resolv_path(name: &str) -> PathBuf {
    pod_dir(name).join("resolv.conf")
}

/// A pid out of one of a pod dir's small state files (`holder`, `pasta.pid`).
///
/// `None` unless the file holds a POSITIVE integer, and that guard belongs here rather than at each
/// call site because every caller eventually reaches `kill`: `kill(0, ...)` signals the caller's own
/// process group and `kill(-1, ...)` signals every process it may signal, so a degenerate value in
/// one of these files must never leave this function. It used to be re-checked at four call sites
/// and explained in four comments, which is four chances to add a fifth reader and forget.
fn read_pid_file(path: &std::path::Path) -> Option<i32> {
    let raw = std::fs::read_to_string(path).ok()?;
    // `pid` or `pid:starttime`; the identity half is read by [`recorded_holder_starttime`].
    let pid: i32 = raw.trim().split(':').next()?.parse().ok()?;
    if pid <= 0 {
        return None; // 0 is the caller's own process group, -1 is everything it may signal
    }
    if pid == 1 {
        // Nonsense in a pod's pidfile. Rootless it would only earn an EPERM, but a value that
        // cannot be right should not leave the reader on the strength of a permission check.
        return None;
    }
    if pid == std::process::id() as i32 {
        // A clobbered pidfile naming kern ITSELF, which would make teardown SIGKILL the process
        // doing the teardown. Reachable by exactly the same corruption the battery already tests
        // with a stranger's pid, and it was the one value that case did not cover.
        return None;
    }
    Some(pid)
}

/// Is this pod's `pasta` still the live process we recorded?
///
/// Verified by `comm` rather than by liveness alone: passt re-execs into an ISA variant
/// (`pasta.avx2`, never the bare name) and a recorded pid can be reused once it dies. Same guard
/// `teardown` applies below, for the same reason.
fn pasta_alive(name: &str) -> bool {
    read_pid_file(&pod_dir(name).join("pasta.pid")).is_some_and(pid_is_pasta)
}

/// The network sentence for an EXISTING pod, for a caller reporting on one it did not just create
/// (a `compose up` that REUSED a pod has no `create` line above its summary).
///
/// A BOOL WAS THE WRONG SHAPE AND IT SHIPPED. The first version of this returned "does it have
/// outbound", and the caller printed "NO outbound (install `passt`/`pasta`)" for every false. So a
/// user on Fedora whose pasta was INSTALLED and refused to start read, two lines under kern's own
/// correct "pasta IS installed but did not start", an instruction to install it. Reported as #6
/// within hours of the release that introduced it. The comment above the caller even said `pod
/// create` distinguishes five states; the code beneath it collapsed them to two.
///
/// So this returns the sentence, not a flag: the wording lives in one place, and a caller cannot
/// map a state onto the wrong message because it never sees the states. "pasta is on PATH" and
/// "pasta is running for THIS pod" are asked separately, because the difference between them is
/// exactly what the bad message got wrong.
///
/// The three facts are read here and decided in [`network_sentence`], which is pure and therefore
/// testable: the previous version reached the filesystem inside every arm, so no test could reach
/// the arms at all, and the wrong-arm defect below shipped unexercised.
///
/// `which_pasta` walks PATH, and is only consulted for the case where nothing else has answered, so
/// it is evaluated lazily rather than on every summary line.
pub fn network_summary(name: &str) -> String {
    let alive = pasta_alive(name);
    let resolv = resolv_path(name).is_file();
    let installed = !alive && !resolv && which_pasta().is_some();
    network_sentence(alive, resolv, installed).into()
}

/// `installed` is consulted ONLY when `!alive && !resolv`; every other arm is decided before it is
/// read, which is why the caller may pass `false` for it without looking.
///
/// KNOWN RESIDUAL, ON RECORD RATHER THAN FIXED. The `(true, true)` arm says "outbound to the
/// internet" from a live pasta plus a written `resolv.conf`, which is a proxy for reachability and
/// not a measurement of it: a `resolv.conf` naming a nameserver that cannot be reached produces
/// that sentence with DNS broken. It is the same proxy shape the other arms were fixed to avoid.
///
/// It stays for two reasons. The precise version would make a status line perform a DNS
/// resolution, with its own timeout and its own failure modes, on a path whose whole job is to
/// print what is already known. And the sentence is approximately true where it is wrong: outbound
/// IS up, which is what the reader is asking. The failure needs a resolver that kern itself wrote
/// into the pod to be unreachable, which is rarer than the cost of getting it exactly right: the
/// string is keyed on by `says_outbound` in `scripts/certify-issue6.sh` and `states_outbound` in
/// `scripts/acceptance-matrix.sh`, so narrowing the wording moves three copies to close it.
fn network_sentence(alive: bool, resolv: bool, installed: bool) -> &'static str {
    match (alive, resolv) {
        (true, true) => "services reach each other by name + outbound to the internet (pasta)",
        (true, false) => {
            "outbound is up but DNS is not - the pod can reach an IP and cannot resolve a name"
        }
        // pasta WROTE this resolv.conf, so it started for this pod and has since exited: crashed,
        // OOM-killed, or caught a teardown that raced. The arm below must not absorb this case. It
        // says "the `pod create` line says why it refused", and nothing refused: create succeeded
        // and printed no reason, so that sentence sends the reader to look for an explanation that
        // was never printed. Same defect class as #6's visible symptom, one arm over, in the
        // function written to fix it.
        //
        // No new marker is needed to tell the two apart, because `setup_outbound` only reaches the
        // `resolv.conf` write after every failure path has already returned: the file existing IS
        // the record that pasta once came up.
        //
        // TWO THINGS STOP IT SURVIVING AN EARLIER POD OF THE SAME NAME, and this used to cite only
        // the first. `teardown` removes the directory, and removes the state files one by one if
        // that fails. And `create`, reclaiming a dead leftover dir, calls `remove_dir_all` and then
        // `DirBuilder::create`, which returns `AlreadyExists` and fails the whole create if the
        // removal did not take. So a stale directory cannot be silently reused even when teardown's
        // cleanup failed: the second gate refuses rather than inheriting it.
        (false, true) => {
            "outbound is DOWN - pasta started for this pod and has since exited (create reported \
             no problem, so look for a crash, an OOM kill, or a racing teardown)"
        }
        (false, false) if installed => {
            "loopback-only - services reach each other; pasta is installed but is not running for \
             this pod (the `pod create` line says why it refused)"
        }
        (false, false) => {
            "loopback-only - services reach each other; NO outbound (install `passt`/`pasta` for \
             egress)"
        }
    }
}

/// The inode of `/proc/<pid>/ns/<kind>` - a namespace's stable identity. Used to detect PID reuse:
/// a recorded holder PID is only trusted if its net ns inode still matches the one from create time.
pub(crate) fn ns_inode(pid: i32, kind: &str) -> Option<u64> {
    std::fs::metadata(format!("/proc/{pid}/ns/{kind}"))
        .ok()
        .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
}

/// The holder PID for pod `name` if the pod exists, its holder is still alive, AND its net ns is the
/// SAME one recorded at create (guards against the PID being reused by an unrelated process after the
/// holder died - otherwise a box could `setns` into a stranger's namespace). Else `None`.
pub fn holder_pid(name: &str) -> Option<i32> {
    let dir = pod_dir(name);
    let pid = read_pid_file(&dir.join("holder"))?;
    if !kern_isolation::signal::alive(pid) {
        return None; // holder gone
    }
    // Verify the net ns identity matches what we recorded - reject a reused PID.
    let want: u64 = std::fs::read_to_string(dir.join("netns"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    if ns_inode(pid, "net") == Some(want) {
        Some(pid)
    } else {
        None
    }
}

/// Whether pod `name` exists and its holder does not: the process that owns the pod's namespaces,
/// and with them its bridge, its published ports and the way its members reach each other, has
/// exited, and the members still running are cut off.
///
/// MEASURED 2026-11-14, a web stack whose holder was killed: the published port answered nothing,
/// `kern ps` listed every service `healthy`, and `compose up` answered "4 service(s) already up to
/// date" with exit 0, because a running member read as an up-to-date one.
pub fn holder_lost(name: &str) -> bool {
    pod_dir(name).join("holder").exists() && holder_pid(name).is_none()
}

/// The argv token that makes a process kern's own pod holder. One definition: `create` spawns the
/// holder with it and [`holder_to_reap`] recognises it, so the two cannot drift.
const HOLDER_ARGV: &str = "__pod-holder";

/// Marker file: this pod's pasta was started WITH the netns watch, i.e. the first attempt in
/// [`setup_outbound`] succeeded and no retry was needed. Empty, because its existence is the fact.
///
/// WRITTEN FOR THE HEALTHY CASE, AND THE POLARITY IS THE POINT. It records the pasta that exits by
/// itself when the namespace goes; every other pasta needs `teardown` to confirm its exit before
/// the pidfile naming it is deleted. So ABSENCE means escalate, by construction.
///
/// The first version recorded the opposite, `pasta.nowatch` on the retry, and absence then meant
/// "do not escalate". That write is best-effort, because it must not fail a pod whose NAT is up,
/// so a failed write produced exactly the leak the marker exists to prevent: a pasta with no
/// watch, no escalation, and a pidfile about to be deleted. The costs are not symmetric. An
/// unnecessary escalation costs a poll loop that exits on its first check; a missing one costs a
/// userspace NAT that nothing can name for the rest of the session.
const PASTA_WATCHED: &str = "pasta.watched";

/// The boot this pod dir belongs to, as `/proc/sys/kernel/random/boot_id`.
///
/// BOTH HALVES OF `pid:starttime` ARE BOOT-RELATIVE, and that is the flaw this closes. The pid space
/// resets at boot and the start-time is ticks since boot, so a marker written before a reboot names
/// a process that cannot exist while describing it in numbers a NEW process can coincidentally
/// match: start-time granularity is `USER_HZ`, typically 100 Hz, so any two processes started in the
/// same centisecond share a value. A recorded pair therefore cannot tell "this is my process" from
/// "this is a stranger who inherited both numbers across a reboot", and the consequence of guessing
/// wrong is a SIGKILL to an arbitrary process.
///
/// REACHABLE, NOT THEORETICAL. `pods_root` is `$XDG_RUNTIME_DIR/kern/pods`, falling back to
/// `/run/user/<uid>`, which systemd hosts clear at boot. But `XDG_RUNTIME_DIR` is the user's to set,
/// and a value pointing anywhere persistent makes the whole pod store outlive a reboot.
///
/// ONE FILE SERVES BOTH MARKERS, rather than a third field in each, because `holder` and `pasta.id`
/// share a format and would need the same change twice. A mismatch means every pid in this dir
/// belongs to a boot that is over: nothing recorded here survived, so the safe action and the
/// correct action are the same one, which is to reap nothing and treat the pod as gone.
const POD_BOOT: &str = "boot";

/// What [`record_pod_boot`] writes when `boot_id` cannot be read: a positive fact about the host
/// rather than an absence to be interpreted.
///
/// WHY IT CANNOT COLLIDE, WRITTEN DOWN RATHER THAN LEFT TO BE RE-DERIVED. This is a sentinel living
/// in the same namespace as the real values, which is the shape that has bitten this project three
/// times: `0` reaching `kill` as the caller's own process group, `0` meaning unlimited where a real
/// cap was meant, and `st = 0` after a failed `waitpid` reading as "exited cleanly". Each was safe
/// until it was not. Here it is safe for a STRUCTURAL reason and not a lucky one: a `boot_id` is a
/// UUID, whose alphabet is hex digits and `-`, and this string contains neither a hex-only body nor
/// the shape. No boot id can ever equal it, so the two namespaces do not actually overlap.
const POD_BOOT_UNAVAILABLE: &str = "unavailable";

/// kern's OWN identity record for the pod's pasta: `pid:starttime`, the same format and the same
/// primitive as the holder marker.
///
/// It is a second file rather than a richer `pasta.pid` because `pasta.pid` is not kern's to shape:
/// pasta writes it itself, under `-P`, and its format is pasta's. Recording identity beside it keeps
/// the two halves of the pod's state symmetric - `holder` carries `pid:starttime`, `pasta.id` now
/// does too - and [`read_pid_file`] already parses that format for both.
const PASTA_ID: &str = "pasta.id";

/// How long to wait for pasta to write the pidfile it was given under `-P`, and how the wait grows.
///
/// pasta daemonizes: the parent kern waited on has exited by the time the spawn returns, and the
/// pidfile is written by the child that survives it. The two are not ordered, so the read is polled
/// rather than assumed. Failing to record identity is not fatal - it falls back to the `comm` check
/// that was the only guard before - so this is bounded and biased towards the fast case.
///
/// THE BACKOFF IS NOT COSMETIC, IT WAS MEASURED. A flat 2 ms first sleep cost `pod create` 1.6 ms
/// of its 15.9 (12 alternated pairs against the shipped binary), because the file is usually there
/// within a few hundred microseconds and the flat wait paid a full step to find out. Starting at
/// 250 us and doubling to a 4 ms ceiling keeps the common case near the true latency and still
/// reaches the same total budget for a pasta that is genuinely slow.
const PASTA_PID_POLL_FIRST: std::time::Duration = std::time::Duration::from_micros(250);
const PASTA_PID_POLL_CEIL: std::time::Duration = std::time::Duration::from_millis(4);
const PASTA_PID_POLL_BUDGET: std::time::Duration = std::time::Duration::from_millis(50);

/// How long [`stop_pasta`] waits for a no-watch pasta to leave before SIGKILL. pasta was measured
/// leaving about 30 ms after SIGTERM, so this is eight times its observed exit.
const PASTA_STOP_BUDGET_MS: u64 = 250;

/// Does this raw `/proc/<pid>/cmdline` belong to a kern pod holder?
///
/// POSITION, NOT PRESENCE, and the first version of this got it wrong. A cmdline is NUL-separated
/// argv, so matching "any argument equals the marker" already rejects `--flag=__pod-holder` and
/// `__pod-holder-ish`. It does NOT reject `kern box x -- echo __pod-holder`, where the marker is a
/// whole argument belonging to the WORKLOAD, and the test written to assert that case is what caught
/// it. Since the answer decides a `SIGKILL`, presence anywhere is too weak.
///
/// `create` spawns the holder as `<kern> __pod-holder`, so the marker is argv[1] and nowhere else,
/// and argv[0] must name a `kern`. Both are required: argv[1] alone would accept
/// `grep __pod-holder /proc/1/cmdline`, and argv[0] alone accepts every other kern subcommand.
/// argv[0]'s file name rather than its full path, so a holder started by a kern that has since been
/// reinstalled elsewhere is still recognised as one.
///
/// "NAMES A KERN" IS NOT THE SAME AS "IS LITERALLY CALLED kern", and comparing only against the
/// literal was a guess about how this binary is installed. `create` spawns the holder with
/// `std::env::current_exe()`, so argv[0] is whatever the installed file is actually called, and a
/// distribution or a user is free to call it something else. MEASURED: with the binary copied to
/// `getkern`, a holder whose netns inode could not be read was never identified and survived
/// `pod rm` for the life of the session, which is the same leak this function was added to close.
///
/// So both names are accepted: the literal, which also covers a holder started by a kern that has
/// since been reinstalled under a different name, and our own file name, which covers every name
/// the binary is actually shipped under.
fn cmdline_is_holder(cmdline: &[u8]) -> bool {
    let mut argv = cmdline.split(|c| *c == 0);
    let Some(arg0) = argv.next() else {
        return false;
    };
    let base = match arg0.iter().rposition(|c| *c == b'/') {
        Some(i) => &arg0[i + 1..],
        None => arg0,
    };
    let names_a_kern = base == b"kern" || Some(base) == self_exe_file_name().as_deref();
    names_a_kern && argv.next() == Some(HOLDER_ARGV.as_bytes())
}

/// This binary's own file name, for [`cmdline_is_holder`]. `None` if `current_exe` cannot be read,
/// in which case only the literal name is accepted: fewer processes recognised is the safe
/// direction, because the answer decides a `SIGKILL`.
fn self_exe_file_name() -> Option<Vec<u8>> {
    let exe = std::env::current_exe().ok()?;
    let name = exe.file_name()?;
    Some(std::os::unix::ffi::OsStrExt::as_bytes(name).to_vec())
}

/// Does this pid's argv carry kern's holder marker? IO wrapper over [`cmdline_is_holder`]; an
/// unreadable `/proc/<pid>/cmdline` (the process died, or it is another user's) answers no, because
/// "cannot read it" is not "it is ours".
/// DEPRECATED, AND ITS POPULATION IS SHRINKING TO ZERO. Since the `pid:starttime` holder marker
/// landed this is reached only from the `None` arm of [`holder_to_reap`], i.e. for a bare-pid marker
/// written by an older kern into a runtime dir that has survived the upgrade. Any pod created by a
/// current binary records the start-time and never takes this branch.
///
/// REMOVAL CONDITION, stated so this is not a back-compat path with no expiry: it can be deleted
/// once a bare marker can no longer be produced by a supported version, which is one release after
/// the marker became unconditional. The value it reads is argv, which the process it examines
/// controls, so what is being retired is a forgeable check - the reason to give it a date rather
/// than leave it to be noticed.
fn is_holder_argv(pid: i32) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| cmdline_is_holder(&b))
        .unwrap_or(false)
}

/// Is `pid` recorded as the holder of some OTHER live pod? Used to refuse killing a sibling pod's
/// holder that happens to have recycled the number.
fn claimed_by_another_pod(pid: i32, except: &str) -> bool {
    let Ok(rd) = std::fs::read_dir(pods_root()) else {
        return false;
    };
    rd.flatten().any(|e| {
        let n = e.file_name();
        let other = n.to_string_lossy();
        other != except && read_pid_file(&e.path().join("holder")) == Some(pid)
    })
}

/// The holder to KILL, which is a different question from the one [`holder_pid`] answers.
///
/// `holder_pid` asks "may a box `setns` into this?", where any doubt must be a no, and that is right
/// for its callers. Its `None` therefore covers five situations and only two of them mean there is
/// nothing to kill:
///
///   the `holder` file is unreadable   -> a live holder may exist, and is about to become unnameable
///   the pid is <= 0                   -> nothing to kill
///   `kill(pid, 0)` fails              -> the process is already gone
///   the `netns` file is unreadable    -> cannot tell whose it is
///   the recorded netns inode differs  -> provably a stranger, and must NOT be killed
///
/// `teardown` used that `None` and then removed the directory anyway, so "cannot tell" became a
/// holder running for the life of the session with the only record of it deleted. MEASURED, not
/// imagined: one integration run left SEVEN behind, and two of them survived `kern pod rm` because
/// their directory was already gone and nothing could name them again.
///
/// So this identifies the PROCESS rather than trusting the inode alone. The netns inode stays the
/// fast path; the recorded start-time answers when it could not.
///
/// THE START-TIME IS THE IDENTITY, and argv is not. argv is forgeable: any process of this user can
/// make its own `/proc/self/cmdline` read `kern\0__pod-holder\0`, and the only other guard was a
/// scan of pod dirs, which by construction cannot see a pod whose dir has already been removed. The
/// start-time comes from the kernel, cannot be rewritten by the process, and differs for whatever
/// inherits the pid, so it answers the question the three previous name checks kept approximating.
///
/// A marker with no start-time has nothing to verify it against, so it falls back to argv rather
/// than leaking the holder outright.
///
/// WHERE ONE CAN COME FROM, checked by opening every writer rather than assumed: `create` is the
/// only production writer and it always writes `pid:starttime`, so this version cannot produce
/// one. A bare marker therefore means an older kern within this session, a hand edit, or a WRITE
/// THAT WAS TRUNCATED, which a later pass pointed out and which "an older kern" did not
/// cover. The last of those is the uncomfortable one: a torn write reaches the forgeable argv path
/// without anybody upgrading anything. It stays anyway, because the alternative is refusing to
/// reap and leaking the holder for certain, and the forgery still requires the attacker to hold
/// the pid that the truncated file names.
fn holder_to_reap(name: &str) -> Option<i32> {
    if let Some(pid) = holder_pid(name) {
        return Some(pid); // identity confirmed by the recorded netns inode
    }
    let dir = pod_dir(name);
    // The boot check comes before the pid is even read: after a reboot the number in this file
    // addresses a process that cannot be ours, and both remaining branches would compare
    // boot-relative values against a live stranger. See [`POD_BOOT`].
    if !pod_boot_is_current(&dir) {
        return None;
    }
    let pid = read_pid_file(&dir.join("holder"))?;
    if !kern_isolation::signal::alive(pid) {
        return None;
    }
    match recorded_holder_starttime(&dir) {
        Some(want) => (crate::registry::proc_starttime(pid) == want).then_some(pid),
        // Back-compat only: a bare-pid marker predating this format.
        None => (is_holder_argv(pid) && !claimed_by_another_pod(pid, name)).then_some(pid),
    }
}

/// This boot's identity, or `None` when it cannot be read.
///
/// `boot_id` rather than `btime` from `/proc/stat`: it is a UUID regenerated per boot, so it cannot
/// collide across boots the way a wall-clock second can on a host whose clock steps backwards.
fn current_boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// What this pod dir's boot record permits. FOUR STATES, ONE MEANING EACH.
///
/// ONLY ONE OF THEM NEEDS A CURRENT READ, and that is the strongest property of this shape: the
/// answers live on disk. A host whose `boot_id` becomes unreadable between create and teardown
/// therefore degrades to a refusal rather than to a wrong verdict.
enum PodBoot {
    /// Written during the boot that is running now, OR no record at all. Absence is permissive and
    /// permanently so: a dir with no [`POD_BOOT`] predates this record, and refusing to reap it
    /// would leak a holder and a pasta that really are ours for the life of the session, which is
    /// the exact harm the marker exists to prevent, inflicted by the marker.
    Attributable,
    /// A different boot id, or a real one that cannot be compared because `boot_id` is unreadable
    /// NOW. Either way this pid belongs to a boot that is over, or to one we cannot prove is this
    /// one. A torn write lands here by construction.
    NotThisBoot,
    /// [`POD_BOOT_UNAVAILABLE`]: the host could not read `boot_id` when the pod was created, so
    /// nothing in this dir can be attributed to a boot AT ALL.
    ///
    /// THIS USED TO BE PERMISSIVE, AND THAT WAS THE DEFECT. The reasoning was that a host which
    /// cannot evaluate the guard should not lose the ability to tear pods down. But it makes the
    /// state in which kern knows the LEAST the only one that authorises a kill on `pid:starttime`
    /// alone - and both of those fields are boot-relative, which is the entire reason this record
    /// exists. Measured by a later pass on WSL2, varying only this file against a live
    /// stranger whose `pid:starttime` matched: every unknown state was conservative except the one
    /// string kern writes itself, and there the stranger was killed in three runs out of three.
    ///
    /// It is the same shape as the enforcement warning that read the supervisor's cgroup: a guard
    /// defaulting to "everything is fine" from a read that never succeeded.
    ///
    /// THE TRADE, TAKEN DELIBERATELY. Refusing here leaks a pasta on every teardown on such a host.
    /// That leak is visible and recoverable and its pid can be printed; killing a stranger's process
    /// is silent and final. `boot_id` has existed since 2.6.19, so this branch is rare, and paying a
    /// rare visible leak to remove a rare silent kill is the trade this project has taken every
    /// other time it has been offered.
    Unattributable,
}

/// Read this pod dir's boot record. See [`PodBoot`] for what each answer means.
fn pod_boot(dir: &std::path::Path) -> PodBoot {
    let Ok(recorded) = std::fs::read_to_string(dir.join(POD_BOOT)) else {
        return PodBoot::Attributable; // no record: a pod from before this existed
    };
    let recorded = recorded.trim();
    if recorded == POD_BOOT_UNAVAILABLE {
        return PodBoot::Unattributable;
    }
    match current_boot_id() {
        None => PodBoot::NotThisBoot, // a real boot id was recorded and cannot be compared against
        Some(now) if recorded == now => PodBoot::Attributable,
        Some(_) => PodBoot::NotThisBoot,
    }
}

/// May this pod dir's recorded pids be signalled at all? The predicate the decision paths use.
fn pod_boot_is_current(dir: &std::path::Path) -> bool {
    matches!(pod_boot(dir), PodBoot::Attributable)
}

/// Record the boot this pod dir belongs to. Written once at create, atomically, for the same reason
/// the holder marker is: a torn value must read as a mismatch and never as a match.
///
/// CALLED FIRST, AHEAD OF EVERY FALLIBLE STEP IN `create`, and that ordering claim lives HERE rather
/// than at the call site on purpose. It was written at the call site once; when the call moved, the
/// comment stayed with the LOCATION and not with the CALL, and went on describing an ordering sixty
/// lines from the one it named. A claim about when a function runs belongs to the function, which
/// travels with it.
///
/// What the ordering buys: between the `mkdir` that claims the pod dir and this call there must be
/// nothing that can return early, because every such path exits with the DIRECTORY ALREADY CREATED
/// and no record in it - the one state [`pod_boot_is_current`] cannot distinguish from a legacy dir.
/// Two `?` returns used to sit in that gap.
///
/// FAIL-FAST, UNLIKE EVERY OTHER MARKER WRITE HERE, and the ordering above is why. Writing this before the holder marker is what guarantees a dir can never hold a pid without
/// the boot that pid belongs to - but a `let _ =` write that ERRORS and lets creation proceed
/// produces exactly the unqualified marker the ordering exists to prevent, and
/// [`pod_boot_is_current`] then trusts it as legacy. A failure to write is therefore a failure to
/// create the pod.
///
/// An unreadable `boot_id` WRITES [`POD_BOOT_UNAVAILABLE`] rather than nothing, and that sentinel is
/// what keeps "absent" meaning one thing.
///
/// Leaving the file out was the first cut, and it merged two states that need opposite answers: a
/// dir from a kern that predates this record, and a dir from a current kern on a host that cannot
/// read `boot_id`. Both read as absent, so any rule for one is wrong for the other - which is why
/// the question of what to do with an absent record could be argued both ways indefinitely. With the
/// sentinel, absent means NOTHING WROTE HERE, and the host that genuinely cannot evaluate the guard
/// says so on disk instead of being inferred from a gap.
///
/// Failing `pod create` on such a host is not the alternative: that trades a defect nobody has hit
/// for a product that does not run, and failing `pod rm` later is the same trade arriving worse,
/// with the pods already created and now unreapable.
fn record_pod_boot(dir: &std::path::Path) -> Result<(), Error> {
    let id = current_boot_id().unwrap_or_else(|| POD_BOOT_UNAVAILABLE.to_string());
    let tmp = dir.join("boot.new");
    std::fs::write(&tmp, id).map_err(|e| Error::Sandbox(format!("pod boot record: {e}")))?;
    // Same directory, so the rename is the atomic replace it looks like.
    std::fs::rename(&tmp, dir.join(POD_BOOT)).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Error::Sandbox(format!("pod boot record: {e}"))
    })
}

/// The WHOLE `pasta.id` record as `(pid, starttime)`, or `None` when there is none: a pod created
/// before this record existed, or one whose write did not land.
///
/// BOTH HALVES, not just the start-time. The pid this record names and the pid teardown acts on come
/// from DIFFERENT FILES - `pasta.id` is kern's, `pasta.pid` is pasta's - so reading only the
/// start-time compares a number from one file against a process identified by the other, and the two
/// can disagree. The holder marker does not have this shape: its pid and its start-time are the two
/// halves of one file, so `read_pid_file` already refuses a record with an empty pid.
///
/// Found by a test asserting that no partial write parses: `":1082818"` read as a valid start-time
/// while naming no process at all.
/// WHY THE RECORD CARRIES A PID AT ALL, since `pasta.pid` already names one: it is what re-couples
/// two files into one identity. An identity assembled from two sources where only one is validated
/// is the defect this shape had - kern's start-time paired with pasta's pid, and nothing asserting
/// the two describe the same process. Dropping the pid here as redundant would restore it.
fn recorded_pasta_identity(dir: &std::path::Path) -> Option<(i32, u64)> {
    let raw = std::fs::read_to_string(dir.join(PASTA_ID)).ok()?;
    let (pid, started) = raw.trim().split_once(':')?;
    let pid: i32 = pid.parse().ok()?;
    if pid <= 0 {
        return None;
    }
    Some((pid, started.parse().ok()?))
}

/// Does ANOTHER pod's `pasta.pid` name this pid? The pasta-side twin of [`claimed_by_another_pod`],
/// and it closes the case that made it necessary here.
///
/// Every pasta on the host has `comm == "pasta"`, so the family check cannot tell one pod's NAT from
/// another's. If pod A's recorded pid has been recycled onto pod B's pasta, A's teardown would find
/// a live process whose `comm` says pasta, SIGTERM it, and - with no [`PASTA_WATCHED`] marker -
/// escalate to SIGKILL on B's working NAT. The holder side has been guarded against exactly this
/// since the marker landed; this side had nothing.
fn claimed_by_another_pasta(pid: i32, except: &str) -> bool {
    let Ok(rd) = std::fs::read_dir(pods_root()) else {
        return false;
    };
    rd.flatten().any(|e| {
        let n = e.file_name();
        let other = n.to_string_lossy();
        other != except && read_pid_file(&e.path().join("pasta.pid")) == Some(pid)
    })
}

/// Record `pid:starttime` for the pasta just started for this pod. Best-effort throughout: every
/// failure leaves the record absent, which is the state [`pasta_to_signal`] already handles.
fn record_pasta_identity(dir: &std::path::Path) {
    let pidfile = dir.join("pasta.pid");
    let mut waited = std::time::Duration::ZERO;
    let mut step = PASTA_PID_POLL_FIRST;
    loop {
        if let Some(pid) = read_pid_file(&pidfile) {
            let started = crate::registry::proc_starttime(pid);
            // A zero start-time means `/proc/<pid>/stat` could not be read or parsed, and writing
            // `pid:0` would be worse than writing nothing: teardown would compare against a value
            // no live process can have and decline to signal a pasta that is really ours.
            if started != 0 {
                // ATOMIC, for the reason the holder marker is: a torn `471621:` parses as absent
                // and silently drops the pod to the weaker fallback, which is indistinguishable
                // from an old-format record. `.new` + rename in the same directory removes the
                // ambiguity, so a bare record provably means an older kern and nothing else.
                let tmp = dir.join("pasta.id.new");
                if std::fs::write(&tmp, format!("{pid}:{started}")).is_ok()
                    && std::fs::rename(&tmp, dir.join(PASTA_ID)).is_err()
                {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
            return;
        }
        if waited >= PASTA_PID_POLL_BUDGET {
            return; // no record; `pasta_to_signal` falls back, which is the prior behaviour
        }
        std::thread::sleep(step);
        waited += step;
        step = (step * 2).min(PASTA_PID_POLL_CEIL);
    }
}

/// The pasta this pod may signal, or `None` when the recorded pid is not the process kern started.
///
/// Mirrors [`holder_to_reap`] deliberately, including the shape of the fallback: identity by
/// start-time when it was recorded, and the weaker pair of checks only for a pod that predates the
/// record. The weaker branch is the one the recycled-pid case lives in, so it carries the
/// cross-pod claim check rather than the family check alone.
fn pasta_to_signal(name: &str, dir: &std::path::Path, pid: i32) -> Option<i32> {
    if pid <= 0 {
        return None;
    }
    if !pod_boot_is_current(dir) {
        return None; // every pid recorded here belongs to a boot that is over
    }
    match recorded_pasta_identity(dir) {
        // The record must name THIS pid and that pid must still carry the recorded start-time. A
        // record naming a different pid is not evidence about this one, so it decides nothing and
        // must not silently authorise: it refuses.
        Some((want_pid, want_start)) => {
            (want_pid == pid && crate::registry::proc_starttime(pid) == want_start).then_some(pid)
        }
        // NO RECORD: a pod dir from before `pasta.id` existed, which is this branch's whole
        // population. Three checks, and all three are needed: `comm` says "a pasta", the argv says
        // "ours", the scan says "not another pod's". A missing holder file leaves nothing to tie the
        // process to this pod, so it declines rather than falling back to the two weaker halves.
        None => (pid_is_pasta(pid)
            && read_pid_file(&dir.join("holder")).is_some_and(|h| pasta_argv_names_pod(pid, h))
            && !claimed_by_another_pasta(pid, name))
        .then_some(pid),
    }
}

/// The process state out of a `/proc/<pid>/stat` body, or `None` if it does not parse.
///
/// The state is the first field AFTER the last `)`, never the third whitespace-separated token:
/// `comm` is parenthesised and may itself contain spaces and parentheses, so splitting from the left
/// misparses any process whose name has one. Split out as a pure function so that case is testable
/// without a process that has such a name.
fn stat_state(stat: &str) -> Option<&str> {
    stat.rsplit_once(')')?.1.split_whitespace().next()
}

/// Is this pid a zombie - exited, not yet reaped?
///
/// `comm` outlives the process it named until the parent reaps it, unlike `cmdline`, which empties.
/// So a pasta that has already died still passes the family check, takes a SIGTERM nothing receives,
/// and then - because `kill(pid, 0)` succeeds on a zombie - runs the full escalation budget before a
/// SIGKILL that also does nothing. The outcome was always correct; the cost was 250 ms of polling
/// spent on a process that had already gone.
fn proc_is_zombie(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| stat_state(&s).map(|st| st == "Z"))
        .unwrap_or(false)
}

/// The start-time half of the `pid:starttime` holder marker, or `None` for a bare-pid marker.
fn recorded_holder_starttime(dir: &std::path::Path) -> Option<u64> {
    let raw = std::fs::read_to_string(dir.join("holder")).ok()?;
    raw.trim().split_once(':')?.1.parse().ok()
}

/// Is a concurrent `pod create` still mid-startup for this dir? True iff the `starting` marker names
/// a live PID **whose kernel start-time still matches** - so a stale marker whose pid was reused by an
/// unrelated process reads as dead, not as a live starter. Used only to make two racing
/// `pod create <same>` safe: the mkdir loser must not reclaim the dir while the winner's holder is
/// still coming up (its `holder` pid isn't written yet).
fn starter_alive(dir: &std::path::Path) -> bool {
    let Ok(marker) = std::fs::read_to_string(dir.join("starting")) else {
        return false;
    };
    let marker = marker.trim();
    // `pid:starttime` (new) or a bare `pid` (older marker) - parse whichever is present.
    let (pid_s, want_start) = marker.split_once(':').unwrap_or((marker, ""));
    let Ok(pid) = pid_s.parse::<i32>() else {
        return false;
    };
    // `kill(0, 0)` and `kill(-1, 0)` both SUCCEED, so a marker holding 0 or -1 would read as a live
    // process; with a bare-pid marker the back-compat arm below then answers `true` outright.
    if pid <= 0 {
        return false;
    }
    if !kern_isolation::signal::alive(pid) {
        return false; // no such live process
    }
    match want_start.parse::<u64>() {
        Ok(s) => crate::registry::proc_starttime(pid) == s, // reject a reused pid
        Err(_) => true, // bare-pid marker: liveness only (back-compat)
    }
}

/// `kern pod create <name> [--no-outbound] [--no-uid-range]` - spawn the pod's namespace holder + seed its
/// hosts, and (unless `--no-outbound`, and if pasta is installed) attach pasta for internet egress.
/// Publish a service with `-p` on its member box. `uid_range` maps a subordinate uid RANGE into the
/// pod's shared user namespace (via the holder) instead of the single-uid self-map - needed when the
/// pod hosts OCI images that drop privilege in their entrypoint (postgres/redis/…). `kern compose`
/// The host route this bridge network would sit on top of, if any, as `<iface> <cidr>`.
///
/// READ FROM `/proc/net/route`, WHICH IS THE KERNEL'S ANSWER and needs no `ip` binary: BusyBox hosts
/// and minimal images have no iproute2, and a check that only works where a tool is installed is a
/// check that goes quiet exactly on the hosts that need it most. Fields are hex, little-endian, and
/// the default route (mask 0) is skipped: it overlaps everything by definition and saying so about
/// every bridge would be noise.
///
/// Overlap, not containment: two networks collide when either contains the other's base, so the
/// comparison is made under the WIDER of the two masks.
fn host_route_overlapping(cidr: &str) -> Option<String> {
    let (net, prefix) = cidr.split_once('/')?;
    let want: std::net::Ipv4Addr = net.trim().parse().ok()?;
    let want_prefix: u32 = prefix.trim().parse().ok()?;
    let want_bits = u32::from_be_bytes(want.octets());
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    route_overlapping(&text, want_bits, want_prefix)
}

/// The overlap decision, PURE, so a test can ask it about a host it does not have. The impure half
/// above only reads the file: every rule that can be wrong lives here.
fn route_overlapping(text: &str, want_bits: u32, want_prefix: u32) -> Option<String> {
    for line in text.lines().skip(1) {
        let mut f = line.split_whitespace();
        let iface = f.next()?;
        let dest = u32::from_str_radix(f.next()?, 16).ok()?.swap_bytes();
        let _gw = f.next();
        for _ in 0..4 {
            f.next()?;
        }
        let mask = u32::from_str_radix(f.next()?, 16).ok()?.swap_bytes();
        if mask == 0 {
            continue; // the default route overlaps everything; it is not what this is about
        }
        let want_mask = u32::MAX.checked_shl(32 - want_prefix).unwrap_or(0);
        let common = mask & want_mask; // the wider of the two
        if dest & common == want_bits & common {
            let len = mask.count_ones();
            return Some(format!("{iface} {}/{len}", std::net::Ipv4Addr::from(dest)));
        }
    }
    None
}

/// Does kern's own narration go to stderr instead of stdout?
///
/// `compose run` is the one verb whose STDOUT belongs to the workload, so everything kern says
/// during it belongs on the other stream. Set once by that verb before anything narrates; every
/// other path leaves it false and prints exactly where it always did.
static NARRATE_STDERR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Send kern's own narration to stderr for the rest of this process.
pub fn narrate_to_stderr_from_now_on() {
    NARRATE_STDERR.store(true, std::sync::atomic::Ordering::Release);
}

/// Whether narration currently goes to stderr.
///
/// THE ENVIRONMENT IS PART OF THE ANSWER, because the narration that mattered was printed by a CHILD:
/// `compose run` spawns `kern box --pod <p>`, and it is that process which creates the pod and
/// announces it. A flag set in the parent cannot reach it; `KERN_NARRATE_STDERR=1` can, and it
/// travels exactly as far as the command that sets it.
#[must_use]
pub fn narrate_to_stderr() -> bool {
    NARRATE_STDERR.load(std::sync::atomic::Ordering::Acquire)
        || crate::global_env("KERN_NARRATE_STDERR").is_some()
}

/// Marker file: this pod was created by `kern pod create`, in as many words, rather than derived
/// from a compose stack. Empty, because its existence is the fact, in the shape `pasta.watched`
/// already uses.
///
/// WHAT IT DECIDES is one asymmetry and nothing else. `stop` tears a pod down once its last member
/// stops, which is right for a stack (it mirrors `compose down`) and wrong for a pod the operator
/// named into existence and can name out of it with `pod rm`. Measured before this existed: a pod
/// whose last member EXITED ON ITS OWN survived, and the same pod whose last member was stopped did
/// not, so the same end state (no members) had two outcomes depending on how it was reached.
///
/// It does not make a pod immortal. `kern pod rm` removes it, `kern stop <pod-name>` names it
/// directly and removes it, and `stop --all` sweeps it. Only being EMPTIED as a side effect is now
/// survivable, and only for a pod that was asked for explicitly.
const EXPLICIT_MARKER: &str = "explicit";

/// True when this pod was created by `kern pod create` rather than derived from a stack.
///
/// An unreadable or absent marker answers FALSE, which is the pre-existing behaviour: a pod from an
/// older kern, or one whose marker could not be written, is torn down on empty exactly as before.
/// The failure direction is deliberate - a pod that outlives its members forever because a write
/// failed is a leak, and the holder is a process.
pub fn is_explicit(name: &str) -> bool {
    pod_dir(name).join(EXPLICIT_MARKER).exists()
}

/// Who asked for this pod, which is the one thing [`EXPLICIT_MARKER`] records.
///
/// A TYPE RATHER THAN A `bool` because the parameter would sit next to `want_outbound` in the same
/// signature, and two adjacent booleans are swappable without the compiler noticing. Here each call
/// site has to name which one it means.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PodOrigin {
    /// The operator typed `kern pod create`. Survives being emptied; `pod rm` removes it.
    Named,
    /// Derived from a compose stack. Torn down when its last member stops, as it always has been.
    Derived,
}

/// `uid_range`: compose passes `ImageDefault` when the stack has image boxes and `Requested` when a
/// service asked in as many words; a pod of root-only services stays single-uid (faster, more
/// isolated).
pub fn create_with_range(
    name: &str,
    want_outbound: bool,
    uid_range: kern_isolation::UidRange,
    // The bridges, one per network: empty for a pod that shares one namespace.
    bridges: &[&str],
    origin: PodOrigin,
) -> Result<(), Error> {
    validate_name(name)?;
    for cidr in bridges {
        if let Some(route) = host_route_overlapping(cidr) {
            // NOT A REFUSAL. The caller named this network, and someone who knows their topology may
            // mean it; refusing would take a decision that is theirs. But the silence was the defect:
            // MEASURED with `--bridge 192.168.1.0/24` on a host whose LAN is that network, the bridge
            // took 192.168.1.1 (the host's own default gateway), the box ended up with two routes for
            // the same network, and from inside it NEITHER the LAN (192.168.1.104) nor the internet
            // (8.8.8.8) was reachable. Everything succeeded and the result was a box with no network,
            // which is the same shape as the loopback bridge refused above.
            eprintln!(
                "kern: warning: pod: the bridge network {cidr} overlaps a route this host already \
                 has ({route}). Members will get addresses from it and reach neither that network \
                 nor, if it carries the default route, the internet: their own bridge answers for \
                 it first. Pick a range nothing else uses (10.89.0.0/24 is kern's own default)."
            );
        }
    }
    let dir = pod_dir(name);
    let _ = std::fs::create_dir_all(pods_root()); // ensure the parent exists (recursive)

    // ATOMICALLY claim the pod by a NON-recursive 0700 mkdir: two concurrent `pod create <same>`
    // can't both proceed (the loser gets AlreadyExists). Private (0700): another local user must not
    // read/alter a pod's hosts or holder pid. A leftover dead pod dir (holder gone) is reclaimed.
    if let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            // A live holder means a real, running pod. A live `starting` marker means a CONCURRENT
            // `pod create` is mid-startup (it won the mkdir but hasn't written its holder pid yet).
            // In BOTH cases refuse: never stomp an in-progress claim, or we'd orphan the winner's
            // holder. Only a genuinely dead leftover (no holder AND no live starter) is reclaimed.
            //
            // The winner writes its `starting` marker microseconds after winning the mkdir - but on a
            // slow host that gap widens to milliseconds, so a naive single check here can race in and
            // see neither holder nor starter *before* the winner marks itself. Poll briefly (bounded)
            // before concluding the dir is dead: a live winner appears within a few ms; a genuinely
            // dead leftover (creator crashed pre-marker) stays empty and is reclaimed after the wait.
            let claimed = || holder_pid(name).is_some() || starter_alive(&dir);
            let mut alive = claimed();
            for _ in 0..20 {
                if alive {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                alive = claimed();
            }
            if alive {
                return Err(Error::Sandbox(format!("pod '{name}' already exists")));
            }
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| Error::Sandbox(format!("pod dir: {e}")))?;
        } else {
            return Err(Error::Sandbox(format!("pod dir: {e}")));
        }
    }

    // AFTER the directory is settled, and that ordering is the whole of it. The `AlreadyExists` arm
    // above `remove_dir_all`s a stale pod dir and recreates it, so a marker written before this
    // point is deleted by the very path that makes the directory usable. Written here it survives
    // both arms: the fresh-create one, and the one that reclaimed a dead pod's directory.
    //
    // It also lands BEFORE the holder is spawned, which is what matters for the decision it feeds: a
    // pod whose last member stopped before the marker existed would be torn down as if it were a
    // stack. A write that FAILS is ignored on purpose. `is_explicit` then answers false and the pod
    // keeps the teardown it had before this existed, which leaks nothing; the opposite failure
    // direction, a pod outliving its members because a write failed, leaks a holder process.
    if origin == PodOrigin::Named {
        let _ = std::fs::write(dir.join(EXPLICIT_MARKER), b"");
    }
    // First after the claim, and nothing fallible may be inserted above it: see `record_pod_boot`,
    // which owns that argument so it cannot be separated from the call again.
    record_pod_boot(&dir)?;
    // Mark this claim as in-progress with OUR `pid:starttime`, BEFORE the (slow) holder startup, so a
    // concurrent loser above sees a live starter and backs off instead of reclaiming a half-built pod.
    // The start-time pins the pid's identity (as the registry does for supervisors) so a stale marker
    // whose pid was later reused by an unrelated process can't wedge `pod create` shut.
    let me = unsafe { libc::getpid() };
    let _ = std::fs::write(
        dir.join("starting"),
        format!("{me}:{}", crate::registry::proc_starttime(me)),
    );
    // Seed the shared /etc/hosts. Every member box bind-mounts this; members are appended on join.
    // BYTE-IDENTICAL to `LOCALHOST_SEED` in the isolation crate, including `localhost` being on the
    // IPv4 line only: the two files are the same fact, and a pod member and a standalone box must
    // not disagree about what `localhost` resolves to. See that constant for the measurement.
    std::fs::write(
        hosts_path(name),
        "127.0.0.1\tlocalhost\n::1\tip6-localhost ip6-loopback\n",
    )
    .map_err(|e| Error::Sandbox(format!("pod hosts: {e}")))?;

    // Spawn the holder: a detached `kern __pod-holder` that unshares + holds the pod user+net ns and
    // prints `pod-ready` once its namespaces are set up. We read that line, then record its PID.
    let self_exe = std::env::current_exe()
        .map_err(|e| Error::Sandbox(format!("cannot locate the kern binary: {e}")))?;
    let mut cmd = std::process::Command::new(self_exe);
    cmd.arg("__pod-holder")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .process_group(0); // its own session/group so it survives this command exiting
                           // WHERE THE POD LIVES, so the holder can stop holding when the pod stops existing. Without it a
                           // holder that outlives its own directory - a deleted runtime dir, a `/run/user/<uid>` cleaned on
                           // logout, a test harness removing its temporary tree - keeps a user and net namespace alive that
                           // nothing can name, address or remove, for the life of the session. MEASURED: 140 such holders
                           // and 116 `pasta` beside them, the oldest 5.8 hours old. See `hold_until_the_pod_is_gone`, which
                           // treats a missing variable as "hold forever" so an older holder keeps its old behaviour.
                           // THE HOLDER HAS NO USE FOR A SECRET AND THE LONGEST LIFE OF ANYTHING HERE. A secret declared
                           // with a compose `environment:` source, or `--secret-env`, reaches kern in this process's
                           // environment, and a child inherits the whole of it: MEASURED with a two-service stack, the
                           // value was in `/proc/<holder>/environ` and stayed there for the pod's entire life, while the
                           // box supervisors that actually deliver it keep it only as long as they run.
                           //
                           // Nothing is broken by this - the promise `--secret-env` makes is about ARGV, and it holds:
                           // measured `argv=0` on every kern process, nothing in `inspect --json`, nothing in the state
                           // files, and the file inside the box mode 0400. `/proc/<pid>/environ` is readable only by the
                           // same uid, which is the box owner. But the holder is the one process that has no reason to
                           // carry it at all, and the window is the widest, so it is scrubbed rather than justified.
    for (k, _) in crate::global_env_all()
        .into_iter()
        .filter(|(k, _)| k.to_string_lossy().starts_with(crate::secret::ENV_PREFIX))
    {
        cmd.env_remove(k);
    }
    cmd.env("KERN_POD_DIR", pod_dir(name));
    if uid_range.is_on() {
        // Tell the holder to map a subordinate uid range (so member OCI images can drop privilege),
        // and WHY, so it only reports an unavailable range the caller actually asked for.
        cmd.env("KERN_POD_UID_RANGE", uid_range.as_env());
    }
    // A BRIDGE POD, where each member keeps its own network namespace and loopback. Passed by
    // environment for the reason the uid range is: the holder is a forked process and this is the
    // channel that already exists for telling it what kind of pod it is holding.
    if !bridges.is_empty() {
        cmd.env("KERN_POD_BRIDGE", bridges.join(","));
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Sandbox(format!("pod holder: {e}")))?;
    let pid = child.id() as i32;
    // Wait for the holder's `pod-ready` line, but BOUNDED: a holder that wedges during namespace setup
    // (a host/kernel quirk) must NOT hang `pod create` - and with it the whole `compose up` - forever.
    // A reader thread does the blocking `read_line`; if no answer arrives within the timeout we treat
    // the holder as failed, kill it, and error, instead of an unbounded wait on a child's readiness.
    let ready = child.stdout.take().is_some_and(|mut out| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            std::io::BufReader::new(&mut out).read_line(&mut line).ok();
            let _ = tx.send(line.trim() == "pod-ready"); // receiver may be gone on timeout - ignore
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or(false)
    });
    if !ready {
        // DO NOT GUESS A CAUSE THE HOLDER ALREADY NAMED. This said "unprivileged user namespaces may
        // be unavailable" whatever went wrong, and the holder's stderr is INHERITED, so its own
        // diagnosis is already on the reader's terminal one line above. MEASURED on a host where user
        // namespaces work perfectly: `pod create --bridge 127.0.0.0/8` printed the holder's exact
        // refusal and then this sentence, which sent the reader to look at a kernel setting that had
        // nothing to do with it.
        //
        // The two cases are distinguishable and mean different things: a holder that EXITED decided
        // something and said why, while one still running after the timeout is wedged and said
        // nothing, which is the only case where a host-capability guess is worth making.
        let exited = child.try_wait().ok().flatten().is_some();
        let _ = child.kill();
        let _ = std::fs::remove_dir_all(&dir); // also drops the `starting` marker
        return Err(Error::Sandbox(
            if exited {
                // THE PHRASE "user namespaces" STAYS IN THIS SENTENCE ON PURPOSE, and not as a
                // guess: it is the cause in the overwhelming majority of cases, it is hedged, and it
                // comes AFTER the pointer to the holder's own line, which is the authority. It also
                // keeps 68 test guards working: they key on that substring to tell "this host
                // cannot" from "kern is wrong", and a message improvement that silently turned five
                // of them from skips into failures is exactly how the previous round went red.
                // Rewriting all 68 onto `host_cannot_build_a_box` is the durable fix and is a worse
                // risk than this sentence two days before a release.
                "the pod holder exited before the pod was ready - the reason is its own line above \
                 (most often unprivileged user namespaces, or the rootless uid map they need)"
            } else {
                "the pod holder never signalled ready and is still running after 10s: namespace \
                 setup is wedged on this host (unprivileged user namespaces may be unavailable). \
                 `kern doctor` reports what this host allows"
            }
            .into(),
        ));
    }
    // Record the holder PID + its net ns inode (identity, to reject a later PID reuse). Write the
    // inode FIRST so a concurrent lookup never sees a holder pid without its verifier.
    if let Some(ino) = ns_inode(pid, "net") {
        let _ = std::fs::write(dir.join("netns"), ino.to_string());
    }
    // `pid:starttime`, the same marker shape `starting` already uses. The start-time is what makes
    // this an IDENTITY rather than a number: it is assigned by the kernel, cannot be rewritten by
    // the process, and differs for whatever inherits the pid later. Three versions of a name-based
    // check preceded it (`comm`, then argv presence, then argv position plus our own file name),
    // and each fixed one hole and kept the class, which is the signal that the name was the wrong
    // key. Measured against the last of them: after a package-style `mv` over the binary,
    // `/proc/self/exe` reads `... (deleted)`, so `current_exe`'s file name stops matching during
    // exactly the upgrade window in which teardown matters.
    // WRITTEN ATOMICALLY, and not for the reason it usually is. A torn write of twenty bytes on a
    // tmpfs is not a likely failure; what matters is that a PARTIAL write produces a bare `pid`
    // with no start-time, which is indistinguishable from the marker an older kern wrote, and
    // `holder_to_reap` sends that form down the argv path it otherwise never takes. The comment
    // there says "back-compat only", and until this rename that claim was false: the forgeable
    // path was reachable with nobody upgrading anything. One `rename` makes the sentence true.
    let holder_marker = format!("{pid}:{}", crate::registry::proc_starttime(pid));
    let holder_tmp = dir.join("holder.new");
    std::fs::write(&holder_tmp, holder_marker)
        .map_err(|e| Error::Sandbox(format!("pod holder pid: {e}")))?;
    // Same directory, so the rename is within one filesystem and is the atomic replace it looks
    // like. A failure here leaves `holder.new` behind, which no reader looks for and `teardown`
    // removes with the directory.
    std::fs::rename(&holder_tmp, dir.join("holder"))
        .map_err(|e| Error::Sandbox(format!("pod holder pid: {e}")))?;
    let _ = std::fs::remove_file(dir.join("starting")); // claim complete: holder pid is now recorded
                                                        // The holder is detached (own process group, reparented to init on our exit) and runs until
                                                        // `kern pod rm`. `forget` just drops our `Child` handle without any wait/kill (std never reaps or
                                                        // signals on drop) - the stdout pipe was already `.take()`n, so nothing leaks.
    std::mem::forget(child);
    // OUTBOUND (default, opt-out with `--no-outbound`): if `pasta` (passt) is installed, attach it to
    // the pod net ns for NAT'd internet egress + DNS. Best-effort: absent/failed → loopback-only.
    // `None` means "not attempted" (`--no-outbound`), and each `Some` is a real outcome. The
    // alternative was a dummy `Outbound` value standing in for "not consulted", which is a lie the
    // type would then carry to every reader of the match below.
    //
    // A COMPOSE STACK ON BRIDGES GETS NO NAT ON ITS HOLDER, because nothing is in the holder's
    // namespace: every service is on a bridge with its own NAT and its own resolvers, and so is a
    // box that joins the stack later (`stack_network_join`). The holder's pasta was spawned and
    // waited for before any service could start, about 13 ms on a desktop (pasta alone, medians of
    // 8), for a route no process used. An operator's `pod create --bridge` keeps it: its members may
    // share the holder's namespace.
    let members_carry_their_own = origin == PodOrigin::Derived && !bridges.is_empty();
    let outbound = (want_outbound && !members_carry_their_own).then(|| setup_outbound(name, pid));
    // WHICH STREAM THIS NARRATION GOES TO IS THE CALLER'S BUSINESS, and `compose run` is why: that
    // verb's stdout belongs to the WORKLOAD. A caller doing
    // `state=$(docker compose run --rm -T svc sh -c 'printf skipped')` got these three lines ahead of
    // the word it was testing, and Sentry's `install.sh` then reported "Could not determine whether
    // the SeaweedFS encryption key migration is needed" - a question kern had answered and talked over.
    macro_rules! say {
        ($($a:tt)*) => {
            if narrate_to_stderr() { eprintln!($($a)*) } else { println!($($a)*) }
        };
    }
    say!("created pod '{name}'");
    // How to add a box BY HAND is advice for `kern pod create`; a stack's pod is filled by its file.
    if origin != PodOrigin::Derived {
        say!(
            "  add boxes: kern box <name> --pod {name} -d -- …  (publish a service with -p on its box)"
        );
    }
    // One line per CAUSE. This was one line for five different states, and the one it printed told
    // a user with pasta installed to install pasta.
    match outbound {
        None if want_outbound && members_carry_their_own => {
            say!("  network: a bridge per network; each service gets its own NAT (pasta)")
        }
        None => {
            say!("  network: loopback-only (--no-outbound) - services reach each other; no egress")
        }
        Some(Outbound::Up) => {
            say!("  network: services reach each other by name + outbound to the internet (pasta)")
        }
        Some(Outbound::NotInstalled) => say!(
            "  network: loopback-only - services reach each other; NO outbound (install `passt`/`pasta` for egress)"
        ),
        Some(Outbound::Failed(why)) => say!(
            "  network: loopback-only - services reach each other; pasta IS installed but did not \
             start: {why}"
        ),
        Some(Outbound::NoDns) => println!(
            "  network: outbound is up but DNS is not - the pod can reach an IP and cannot resolve \
             a name (kern could not write the pod's resolv.conf)"
        ),
    }
    Ok(())
}

/// Attach `pasta` (passt) to the pod's net ns for NAT'd outbound + DNS, and seed the pod's
/// `resolv.conf`. Returns `true` only when outbound AND DNS are actually up (so `create`'s message
/// is honest). Best-effort: no pasta / any failure → `false` (the pod stays loopback-only). pasta
/// backgrounds itself and exits automatically when the net ns is freed (at `pod rm`).
/// pasta's automatic port mapping, OFF in all four directions.
///
/// pasta defaults every one of these to `auto`, which is not merely redundant with kern's own
/// publishing - it breaks it:
///
///  * `-t auto` (host → ns) re-scans host-bound ports on a timer and binds the matching port INSIDE
///    the pod net ns. kern's forwarder binds the HOST side of every `-p`, so ~1-2 s after a box
///    starts pasta claims that port in the ns and the service trying to listen there gets EADDRINUSE.
///    Measured on the shipped binary: a service binding within ~1 s won the race, one binding at >=2 s
///    always lost - i.e. every real app (node, django, postgres) failed to serve its own published
///    port while `compose up` still reported success. A silent partial failure, at runtime.
///  * `-T auto` (ns → host) would publish in-pod ports on the host with no `-p` at all, contradicting
///    kern's EXPLICIT-PUBLISH model: a port reaches the host because a `-p` said so, never because
///    a service happened to bind it. Off by construction rather than by timing. (The bind ADDRESS a
///    `-p` gets is Docker's `0.0.0.0` now; what has not changed is that something has to say `-p`.)
///
/// Publishing stays entirely kern's job ([`crate::ports`] → `fork_forwarders`: bind the host port,
/// `setns` into the box per connection). pasta is left doing exactly what it is here for: NAT'd
/// egress + DNS.
const PASTA_NO_PORT_MAP: [&str; 8] = ["-t", "none", "-u", "none", "-T", "none", "-U", "none"];

/// The name pasta's tap gets INSIDE the namespace, DECLARED by kern in both cases rather than left to
/// pasta, which names it after the HOST's interface and so gives a name that varies by machine.
///
/// Two values because the namespace differs, not because the platform does:
///
/// - alone in a namespace (a pod's shared netns, a single box) `eth0` is free, and it is the name a
///   workload expects to find. Declaring it makes it the same on every host, where before it was
///   `eth0` on WSL2 and a cloud VM, `wlp4s0` on the laptop this was developed on, `enp5s0` elsewhere.
///   So this is not a rename, it is the end of a lottery: anything in a box that looked for `eth0` by
///   name already failed on every host whose NIC is called something else.
/// - on the pod BRIDGE the veth is already `eth0` (renamed for the workload in `kern-isolation`), so
///   the tap needs a name of its own or pasta dies with `TUNSETIFF failed: Invalid argument` and the
///   box comes up with peers and no internet. MEASURED on WSL2, and reproduced on ordinary Linux by
///   forcing this constant to `eth0`.
///
/// Which one is chosen belongs to the CALLER, because only the caller knows which namespace it is
/// attaching to. A later pass caught the first version of this fix using the bridge name
/// everywhere, which renamed the interface on two paths that never had the collision.
/// Where the outcome of the TCP rules for pasta is written, in pasta's state directory.
const PASTA_TCP_RULES: &str = "tcp-rules";

/// Whether this pasta runs under the filter that leaves it no spare pipes: `ok`, or `not applied:` and
/// what pasta said. For a person looking at one box, like [`PASTA_TCP_RULES`].
const PASTA_FILTER: &str = "pasta-filter";
const PASTA_IF_ALONE: &str = "eth0";
const PASTA_IF_ON_BRIDGE: &str = "kern0";

/// The /24s pasta may put a box on, in order of preference. The first is slirp's own convention
/// (`10.0.2.15`, gateway `10.0.2.2`), so a reader who has met rootless networking recognises it.
const PASTA_GUEST_NETS: [[u8; 3]; 4] = [[10, 0, 2], [10, 177, 2], [172, 31, 254], [192, 168, 254]];

/// The box's OWN network on pasta's tap: the first of [`PASTA_GUEST_NETS`] that no route in any of
/// `tables` (`/proc/net/route` text: the host's, and the namespace's own, which holds a bridge
/// member's subnets) overlaps. A /24 the host already routes would hide that slice of the host's
/// network from the box, and on a host that is itself a slirp guest (`10.0.2.15`) it would make the
/// box's address the host's.
///
/// When every candidate overlaps, the first is used anyway: the box then misses one slice of the
/// host's network, which is a reachability cost; going back to the host's address would be the
/// loopback exposure [`pasta_args`] exists to close.
fn pasta_guest_net(tables: &[String]) -> [u8; 3] {
    PASTA_GUEST_NETS
        .iter()
        .copied()
        .find(|n| {
            let bits = u32::from_be_bytes([n[0], n[1], n[2], 0]);
            tables
                .iter()
                .all(|t| route_overlapping(t, bits, 24).is_none())
        })
        .unwrap_or(PASTA_GUEST_NETS[0])
}

/// The exact argv passed to `pasta` for a pod, as a pure function of the pod dir + holder PID, so the
/// invariants above are unit-testable without spawning anything. `--config-net` copies the host's
/// addresses/routes into the ns tap and NATs outbound; pasta then daemonizes (the spawned process
/// exits once setup is done). `-q` quiets it, `-P` records its PID for teardown.
///
/// `watch_netns == false` adds `--no-netns-quit`, which is the SECOND attempt and never the first.
/// STRACED, not assumed: with the watch on, pasta opens the netns file, the userns file, AND the
/// DIRECTORY that holds them, in that order, immediately before it touches `/dev/net/tun`:
///
///   openat("/proc/<holder>/ns/user", O_RDONLY) = 6
///   openat("/proc/<holder>/ns/net",  O_RDONLY) = 6
///   openat("/proc/<holder>/ns",      O_RDONLY) = 16   <- only for the quit watch
///   openat("/dev/net/tun",           O_RDWR)   = 18
///
/// With `--no-netns-quit` the third line is gone and the fourth takes its place at the same point in
/// the sequence. That open is what a Fedora 43 host under Lima refused with `netns dir open:
/// Permission denied, exiting`, leaving the pod loopback-only (#6).
///
/// "AND NOTHING ELSE" WAS WRONG, and it said so here until a later pass asked for the trace
/// that was never taken: the first pass filtered on `openat`, so it could only ever have found an
/// open. Diffing the FULL syscall set of both runs, the flag removes four things, not one:
///
///   openat("/proc/<holder>/ns", …)    the directory the watch would monitor
///   fstatfs                            whether that filesystem can be watched at all
///   timerfd_create + timerfd_settime   the polling fallback when it cannot
///
/// All four are the watch and nothing but the watch, so the claim the retry rests on still holds.
/// The claim that was made is not the claim that was measured, which is the difference this note
/// exists to record. (No `inotify_*` in either run on this host: passt took the timer fallback.)
///
/// WHAT THE FLAG COSTS. pasta no longer exits by itself when the netns disappears, so `teardown`
/// becomes the only thing that reaps it. That is why the pasta kill there is no longer conditional
/// on the holder still being alive: with the watch off, a holder that dies outside teardown would
/// otherwise leave pasta running forever.
fn pasta_args(
    dir: &std::path::Path,
    holder: i32,
    watch_netns: bool,
    ns_ifname: &str,
) -> Vec<std::ffi::OsString> {
    // Both route tables, read once per pasta: the host's, and the namespace's (a bridge member has its
    // bridge subnets there already). One that cannot be read constrains nothing.
    let tables: Vec<String> = [
        "/proc/net/route".to_string(),
        format!("/proc/{holder}/net/route"),
    ]
    .iter()
    .filter_map(|p| std::fs::read_to_string(p).ok())
    .collect();
    pasta_args_for(
        dir,
        holder,
        watch_netns,
        ns_ifname,
        unsafe { libc::geteuid() } == 0,
        pasta_guest_net(&tables),
    )
}

/// [`pasta_args`] with "kern runs as root" as a parameter, so both answers are testable.
fn pasta_args_for(
    dir: &std::path::Path,
    holder: i32,
    watch_netns: bool,
    ns_ifname: &str,
    as_root: bool,
    guest: [u8; 3],
) -> Vec<std::ffi::OsString> {
    let mut a: Vec<std::ffi::OsString> = Vec::with_capacity(24);
    a.push("--config-net".into());
    a.push("-q".into());
    a.push("-P".into());
    a.push(dir.join("pasta.pid").into());
    a.extend(PASTA_NO_PORT_MAP.iter().map(Into::into));
    if !watch_netns {
        a.push("--no-netns-quit".into());
    }
    // THE NAME OF PASTA'S TAP, CHOSEN BY US RATHER THAN BY THE HOST. `--config-net` alone makes pasta
    // name the interface it creates in the namespace after the HOST's template interface, so the name
    // varies with the machine: `wlp4s0` on a laptop, `eth0` on WSL2 and on most cloud VMs. In bridge
    // wiring a box already has an `eth0` (the veth, renamed for the workload's benefit in
    // `kern-isolation`), so on exactly the hosts whose NIC is called `eth0` the two collide and pasta
    // dies with `TUNSETIFF failed: Invalid argument`: the box comes up, reaches its peers, and has no
    // internet. MEASURED on WSL2 by a later pass, against the same file working on 0.9.32
    // (shared namespace, no veth, no collision) - a REGRESSION of the bridge default on that platform.
    a.push("-I".into());
    a.push(ns_ifname.into());
    // ⛔ THE BOX GETS ITS OWN ADDRESS AND GATEWAY, AND THE GATEWAY IS NOT THE HOST'S LOOPBACK.
    // `--config-net` alone copies the host's address and gateway into the box, and pasta answers for
    // that gateway by mapping it to the host's `127.0.0.1`. So every box in a pod reached every
    // service the host keeps on loopback only: MEASURED on this desktop, a canary bound to
    // `127.0.0.1` answered a box connecting to `192.168.1.1`. Those are exactly the services a host
    // keeps there because they must not be reachable: `kubectl port-forward`, a kind API server, a
    // docker TCP socket, a dev database. Docker refuses the same connection.
    //
    // `--no-map-gw` ends the mapping, and needs the address with it: with the host's address copied,
    // the host's LAN address is the box's own, so the host stays unreachable even where it listens on
    // every interface, and on a host whose resolver is its gateway (a home router, WSL2) DNS dies.
    // On its own /24 the box reaches the host at the host's address, the resolver at its real
    // address, and the host's loopback not at all, which is Docker's answer.
    //
    // This also retires `--dns-forward`: it existed because the copied resolver address WAS the
    // gateway pasta impersonated (measured on a Raspberry Pi 5), and that gateway is now `.2` of a
    // network the host's resolver is never on.
    let [n0, n1, n2] = guest;
    a.push("-a".into());
    a.push(format!("{n0}.{n1}.{n2}.15").into());
    a.push("-n".into());
    a.push("24".into());
    a.push("-g".into());
    a.push(format!("{n0}.{n1}.{n2}.2").into());
    a.push("--no-map-gw".into());
    // ⛔ STARTED BY ROOT, PASTA TURNS ITSELF INTO `nobody` FIRST, and `nobody` cannot open the
    // namespaces of a holder root owns. MEASURED in the field on a WSL2 Ubuntu guest, where one works
    // as root: every box came up with "no outbound", pasta saying "Don't run as root. Changing to
    // nobody... Couldn't open user namespace /proc/<pid>/ns/user: Permission denied", so a service
    // that downloads its model on first start (immich's machine learning, Hugging Face's TEI) could
    // not. `--runas` is pasta's own option for exactly this start; pasta still confines itself after
    // setup (no capabilities, a detached filesystem, its seccomp filter). A non-root caller is
    // untouched: pasta runs as that caller, as before.
    if as_root {
        a.push("--runas".into());
        a.push("0".into());
    }
    a.push("--userns".into());
    a.push(format!("/proc/{holder}/ns/user").into());
    a.push("--netns".into());
    a.push(format!("/proc/{holder}/ns/net").into());
    a
}

/// Does this pasta stderr name the netns-directory open, the one thing `--no-netns-quit` removes?
///
/// NARROW ON PURPOSE. Retrying on any failure would hide the real ones behind a second attempt that
/// changes an unrelated variable; this matches pasta's own string for the single operation the flag
/// elides, so a pod that fails for any other reason still fails once, loudly, with its own message.
///
/// THE OTHER PERMISSION STRINGS WERE READ OUT OF THE BINARY, raising whether these
/// should retry too:
///
///   Couldn't open network namespace %s: %s
///   Couldn't open user namespace %s: %s
///   setns() failed entering netns: %s
///
/// They should not, and the trace says why rather than the argument: `/proc/<holder>/ns/net` and
/// `/proc/<holder>/ns/user` are opened in BOTH runs, with the watch and without it, and `setns` is
/// not part of the watch at all. A host that refuses those refuses them identically on the retry, so
/// widening the match would spend a second attempt that cannot succeed and would bury the real
/// reason under a second copy of itself. The narrowness is the measurement, not caution.
fn is_netns_dir_denial(stderr: &str) -> bool {
    stderr.contains("netns dir open")
}

/// pasta's stderr as ONE reportable sentence.
///
/// Scrubbed like every other borrowed string kern prints: pasta is a local binary and not the threat
/// model that `crate::ui::scrub` was written for, but the filter is free and the alternative is one
/// unscrubbed path that the next reader has to reason about.
///
/// EVERY line, not the first. pasta's message is the whole diagnosis and taking one line of it is
/// wrong whenever the first line is not the error. Measured on WSL2, where pasta prints five lines
/// and the first is informational:
///
///   Started as root, will change to nobody.        <- what kern used to report
///   No interfaces with usable IPv6 routes
///   Couldn't pick external interface: disabling IPv6
///   Could not open /proc/self/uid_map: Permission denied   <- the actual cause
///   Couldn't configure user mappings
///
/// A reader given only the first line is told something true and useless, and would go looking at
/// privilege dropping instead of uid maps. Joined with "; " and capped, so a pasta that decides to
/// be verbose cannot flood the line either.
fn pasta_reason(stderr: &[u8]) -> String {
    let joined = String::from_utf8_lossy(stderr)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("; ");
    crate::ui::scrub(if joined.is_empty() {
        "no output"
    } else {
        &joined
    })
    .chars()
    .take(300)
    .collect::<String>()
}

/// What to do when SELinux is why pasta could not enter a namespace, or `None` when it is not.
///
/// MEASURED in an openSUSE Leap 16 VM (SELinux enforcing, passt-selinux 2025-04): pasta is refused
/// every namespace of an `unconfined_t` process ("Couldn't open user namespace /proc/<pid>/ns/user:
/// Permission denied"), with `/proc` paths and with bind mounts alike, so on that host no stack and no
/// one-off ever reached the internet. Making `pasta_t` permissive did not change it, and running pasta
/// in the caller's own domain did not either: the refusal follows the domain of the process whose
/// namespace is opened. Rootless podman works there because its processes run as
/// `container_runtime_t`, and kern relabelled to that type's entry point got its NAT
/// (`SVC-NET=ok`). A relabel of a binary is the administrator's decision, so kern says it and does not
/// do it. Said only where all three hold: enforcing, kern unconfined, and pasta's own refusal.
fn selinux_pasta_hint(why: &str, enforcing: bool, label: &str) -> Option<String> {
    if !selinux_blocks_pasta(why, enforcing, label) {
        return None;
    }
    let me = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "kern".to_string());
    Some(format!(
        "SELinux refuses pasta the namespaces of an unconfined process here; labelled as a container \
         runtime, as podman is, kern gets through: `chcon -t container_runtime_exec_t {me}` (the type \
         comes with container-selinux, which podman installs; the installer applies it where needed)"
    ))
}

/// THE ONE DEFINITION of "SELinux is why pasta was refused", for the failure message, the probe that
/// `kern doctor` and the installer read, and nothing else: pasta's own namespace-open refusal, on an
/// enforcing host, with kern in the unconfined domain (relabelled, it is `container_runtime_t`).
fn selinux_blocks_pasta(why: &str, enforcing: bool, label: &str) -> bool {
    let refused = (why.contains("Couldn't open user namespace")
        || why.contains("Couldn't open network namespace"))
        && why.contains("Permission denied");
    refused && enforcing && label.contains(":unconfined_t:")
}

/// This process's SELinux facts: whether the host enforces, and kern's own label (empty without
/// SELinux).
fn selinux_state() -> (bool, String) {
    (
        std::fs::read_to_string("/sys/fs/selinux/enforce").is_ok_and(|e| e.trim() == "1"),
        std::fs::read_to_string("/proc/self/attr/current")
            .map(|l| l.trim_end_matches(['\0', '\n']).to_string())
            .unwrap_or_default(),
    )
}

/// What [`pasta_probe`] found.
#[derive(Debug)]
pub enum PastaProbe {
    /// pasta attached its NAT to a box-shaped namespace.
    Up,
    /// No `pasta` on `PATH`.
    NotInstalled,
    /// SELinux refused it (see [`selinux_blocks_pasta`]), with pasta's words.
    SelinuxRefused(String),
    /// Anything else, with the reason.
    Failed(String),
}

/// Attach pasta, through the SAME path a stack service takes (`setup_outbound_in`), to a throwaway
/// process holding its own user and network namespace, and say what happened. The process and its
/// pasta are gone when this returns, and so is the stack directory the NAT's state was kept in.
///
/// EXERCISED, NOT INSPECTED, because the refusal it exists for cannot be read off the host: on
/// openSUSE Leap 16 the policy refuses pasta every namespace of an unconfined process and logs no AVC
/// (a `dontaudit`), while Fedora 45, also enforcing, lets the same call through. Only the attempt
/// tells them apart.
pub fn pasta_probe() -> PastaProbe {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    if which_pasta().is_none() {
        return PastaProbe::NotInstalled;
    }
    let stack = match crate::relayhold::stack_dir(&format!("pasta-probe-{}", std::process::id())) {
        Ok(d) => d,
        Err(e) => return PastaProbe::Failed(format!("no directory for the probe's NAT: {e}")),
    };
    let pipe = || -> Option<(OwnedFd, OwnedFd)> {
        let mut fds = [-1i32; 2];
        // SAFETY: `fds` is a two-element array, which is what `pipe2` writes.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return None;
        }
        // SAFETY: both descriptors were just returned by `pipe2` and are owned by nothing else.
        Some(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    };
    let (Some((ready_r, ready_w)), Some((hold_r, hold_w))) = (pipe(), pipe()) else {
        return PastaProbe::Failed(format!("no pipe ({})", std::io::Error::last_os_error()));
    };
    // SAFETY: the child below makes only async-signal-safe system calls and `_exit`s, so it is
    // sound whatever threads this process has.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return PastaProbe::Failed(format!("fork: {}", std::io::Error::last_os_error()));
    }
    if child == 0 {
        // CHILD: its own user and network namespace, a byte when they exist, then wait for EOF.
        // The parent's ends are closed FIRST: a child holding its own copy of the hold pipe's write
        // end never reads EOF on it (MEASURED: the first version waited ten minutes).
        // SAFETY: plain system calls on descriptors this process owns, and `_exit`.
        unsafe {
            libc::close(ready_r.as_raw_fd());
            libc::close(hold_w.as_raw_fd());
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) != 0 {
                libc::_exit(1);
            }
            let one = [1u8];
            libc::write(ready_w.as_raw_fd(), one.as_ptr().cast(), 1);
            let mut b = [0u8; 1];
            while libc::read(hold_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) < 0
                && *libc::__errno_location() == libc::EINTR
            {}
            libc::_exit(0);
        }
    }
    drop(ready_w);
    drop(hold_r);
    let mut b = [0u8; 1];
    let ready = loop {
        // SAFETY: a valid descriptor and a one-byte buffer.
        let n = unsafe { libc::read(ready_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break n == 1;
    };
    let outcome = if ready {
        // The map is written from OUTSIDE, as the owner: uid 0 inside is the caller, the shape every
        // rootless box has.
        let (uid, gid) = (unsafe { libc::geteuid() }, unsafe { libc::getegid() });
        let mapped = std::fs::write(format!("/proc/{child}/setgroups"), "deny")
            .and_then(|()| std::fs::write(format!("/proc/{child}/uid_map"), format!("0 {uid} 1")))
            .and_then(|()| std::fs::write(format!("/proc/{child}/gid_map"), format!("0 {gid} 1")));
        match mapped {
            Err(e) => Outbound::Failed(format!("the probe's namespace could not be mapped: {e}")),
            Ok(()) => {
                let dir = stack.join("outbound").join("probe");
                match std::fs::create_dir_all(&dir) {
                    Ok(()) => setup_outbound_in(
                        &dir,
                        child,
                        PASTA_IF_ALONE,
                        kern_isolation::nft::TcpChosen::default(),
                    ),
                    Err(e) => Outbound::Failed(format!("could not create {}: {e}", dir.display())),
                }
            }
        }
    } else {
        Outbound::Failed("this host refused the probe a user and network namespace".to_string())
    };
    // The namespace goes first, so a watching pasta leaves by itself; the stop is the backstop. The
    // kill makes the reap unconditional: the child has nothing left to do but wait.
    drop(hold_w);
    // SAFETY: `child` is this process's own unreaped child, so the pid cannot have been recycled.
    unsafe { libc::kill(child, libc::SIGKILL) };
    crate::eintr::reap(child);
    stop_stack_outbound_nats(&stack);
    let _ = std::fs::remove_dir_all(&stack);
    match outcome {
        Outbound::Up | Outbound::NoDns => PastaProbe::Up,
        Outbound::NotInstalled => PastaProbe::NotInstalled,
        Outbound::Failed(why) => {
            let (enforcing, label) = selinux_state();
            if selinux_blocks_pasta(&why, enforcing, &label) {
                // pasta's words alone: the failure path appended the hint, and the readers of this
                // probe (`kern doctor`, the installer) say the remedy themselves.
                let words = selinux_pasta_hint(&why, enforcing, &label)
                    .and_then(|h| why.strip_suffix(&format!(". {h}")).map(str::to_string))
                    .unwrap_or(why);
                PastaProbe::SelinuxRefused(words)
            } else {
                PastaProbe::Failed(why)
            }
        }
    }
}

/// `kern __pasta-probe`, for the installer: exit 0 attached, 2 no pasta, 3 refused by SELinux, 4
/// anything else, the reason on stderr for the last two.
pub fn pasta_probe_verb() -> i32 {
    match pasta_probe() {
        PastaProbe::Up => 0,
        PastaProbe::NotInstalled => 2,
        PastaProbe::SelinuxRefused(why) => {
            eprintln!("{why}");
            3
        }
        PastaProbe::Failed(why) => {
            eprintln!("{why}");
            4
        }
    }
}

/// Why a pod did or did not get outbound. One `bool` used to cover all of these, and `create`
/// printed the same "install `passt`/`pasta` for egress" line for every one of them - including to
/// someone who had `pasta` installed and whose real problem was that it refused to start. Measured
/// on WSL2 with `/usr/bin/pasta` present: the pod came up loopback-only and was told to install the
/// thing it already had, while pasta's own explanation went to `/dev/null`.
enum Outbound {
    /// NAT and DNS are both up.
    Up,
    /// No `pasta` on PATH: the one case the old message actually described.
    NotInstalled,
    /// `pasta` is installed and did not start. Carries its first line of stderr when it produced
    /// one, because that line is the only thing here that says WHY.
    Failed(String),
    /// The NAT attached but the pod's `resolv.conf` could not be written: addresses work, names do
    /// not. Reporting this as "no outbound" was wrong in the other direction.
    NoDns,
}

/// How long pasta gets to return before it is treated as wedged.
///
/// pasta daemonises and normally returns in about 30 ms, so ten seconds is not a deadline it can
/// miss by being slow. It matches the bound `create` already puts on the holder handshake, so both
/// spawns in this file now fail the same way rather than one of them not failing at all.
const PASTA_SPAWN_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// `Command::output`, but it gives up.
///
/// WHAT THIS IS AND IS NOT, because the first version of this comment claimed more than had been
/// measured. `output()` waits for the pipes to reach EOF and then reaps, so it can be held open by
/// a daemonising child that inherits the write end rather than by a child that fails to exit.
/// Measured on a live pod: real pasta closes every descriptor and calls `setsid`, so the recorded
/// pasta has an EMPTY `/proc/<pid>/fd` and its own session. The pipe therefore reaches EOF and the
/// normal path returns in about 30 ms. A hang through the inherited pipe was NOT observed here.
///
/// What was observed is that the wait is unbounded, so anything that does wedge, before daemonising
/// or during it, hangs `kern pod create` with nothing printed and no way out but Ctrl-C, and
/// through `compose up` that is a whole stack. The SHIPPED v0.9.2 hangs the same way, so the SELinux
/// retry did not introduce it; the retry doubles the number of chances to meet it. This bound is
/// insurance against that class, not a fix for a failure seen in the field.
///
/// A CONSEQUENCE WORTH KNOWING: because pasta calls `setsid`, a timeout can no longer reach a pasta
/// that has already daemonised, and it should not try to. If the direct child wedges AFTER the
/// daemon is up, the NAT is working and this reports failure. Nothing kills the working daemon,
/// which is the safe half of that trade, and `pasta_alive` still reads the truth from the pidfile.
///
/// The wait happens on a thread so the pipes are drained concurrently, which is what `output()`
/// does and what keeps a chatty child from deadlocking against a full pipe buffer.
///
/// PRECONDITION: A TIMEOUT LEAKS A THREAD, a `Child` and two pipe fds, for the life of the
/// PROCESS. The thread stays blocked in `wait_with_output` until the `SIGKILL` lands, and if the
/// signal never lands it stays blocked forever.
///
/// "Bounded because `pod create` is short-lived" was the first version of this line and it was
/// wrong, which a later pass caught by reading the callers rather than this function.
/// `compose up` reaches here through `create_with_range` at `commands/compose.rs` and then keeps
/// going: it starts every box and waits on the health gates. So the bound is THIS KERN
/// INVOCATION, and the longest one is a compose bring-up, not a `pod create` that returns as soon
/// as pasta is attached.
///
/// What does bound it, and is worth stating because it was not: AT MOST ONE PER INVOCATION. A
/// timeout returns `Err`, and `setup_outbound`'s retry fires only on `Ok` carrying the netns-dir
/// refusal, so a timed-out attempt is never followed by a second one. Each `pod create` creates
/// one pod, so a single leaked thread is the ceiling however long the process then runs.
///
/// Do not call this from a daemon without fixing that first.
fn output_within(
    cmd: &mut std::process::Command,
    limit: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    // Its own process group, which is no longer about the kill: that was the reason when this
    // signalled `-pid`, and it does not any more. It stays because it detaches the child from
    // kern's group, so a Ctrl-C on kern's terminal does not also interrupt a pasta that is coming
    // up. `create` gives the holder its own group for the same reason.
    let child = cmd.process_group(0).spawn()?;
    let pid = child.id() as i32;
    // A pidfd PINS the process: while it is open the kernel will not recycle the number. That
    // closes the interleaving where the thread's `wait_with_output` completes, the pid is freed and
    // handed to an unrelated process, and `recv_timeout` expires microseconds later and signals it.
    // Nothing serialises those two, so the window is real rather than theoretical. `-1` on kernels
    // older than 5.3, where the fallback below accepts that window rather than doing nothing.
    let pin = crate::pidfd::PidFd::open(pid);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let outcome = rx.recv_timeout(limit);
    let result = match outcome {
        Ok(result) => result,
        Err(_) => {
            // THE PROCESS, AND ONLY THE PROCESS. An earlier version also sent `kill(-pid,
            // SIGKILL)` to sweep up anything the child had started.
            //
            // THE MEASURED REASON IT IS GONE: pasta calls `setsid`, so it has left the child's
            // process group before there is anything to sweep. Checked on a live pod against two
            // passt generations, `0^20250919` on Fedora 43 and `0.0~git20230309` on Debian 12,
            // both reporting `pgrp == session == pid` with `ppid` 1. The only thing the group
            // kill ever caught was a grandchild of a test stub that is a shell script, which is a
            // shape pasta does not have. The artefact was the justification.
            //
            // THERE IS ALSO A SAFETY ARGUMENT, AND IT IS NOT SETTLED, so it is not the reason.
            // It runs: a pidfd pins a `struct pid`, so the NUMBER cannot be reused, but a process
            // GROUP is a different object, and once the group empties its number is free for a
            // new leader while the pidfd still pins the old process. A later pass then
            // pointed out that the second half may be false BECAUSE the first is true: if the
            // pidfd holds the number out of the allocator, nothing can take it as a pid, and so
            // nothing can become a leader with that pgid. Neither of us has read the allocator.
            //
            // The removal survives either answer, which is why it stands on the measurement
            // instead. Note the consequence: with the group signal gone, the surviving kill goes
            // through the pidfd and targets the fd rather than the number, so whether a pidfd
            // pins the number is no longer load-bearing here either.
            unsafe {
                if let Some(p) = &pin {
                    // Exact, and immune to reuse: the fd names the process, not the number.
                    p.send_signal(libc::SIGKILL);
                } else {
                    // No pidfd (kernel < 5.3): the number is unpinned and could in principle
                    // have been reused. That is the ordinary risk of signalling by pid, which is
                    // far smaller than the group signal this replaced.
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "pasta did not return within {}s and was killed",
                    limit.as_secs()
                ),
            ))
        }
    };
    drop(pin);
    result
}

fn setup_outbound(name: &str, holder: i32) -> Outbound {
    // A pod's SHARED namespace has no veth in it: `eth0` is free and is what a workload expects.
    setup_outbound_in(
        &pod_dir(name),
        holder,
        PASTA_IF_ALONE,
        kern_isolation::nft::TcpChosen::default(),
    )
}

/// Starts pasta under the filter that leaves it no spare pipes (`start(true)`), and ONCE more without
/// (`start(false)`) when it ends with an error: what the filter saves is never worth a container with
/// no network. With it, why the filter was given up, when pasta started only without. A start that
/// timed out is not repeated.
fn filtered_or_not(
    start: impl Fn(bool) -> std::io::Result<std::process::Output>,
) -> (std::io::Result<std::process::Output>, Option<String>) {
    let why = match start(true) {
        Ok(o) if !o.status.success() => pasta_reason(&o.stderr),
        Err(e) if e.kind() != std::io::ErrorKind::TimedOut => e.to_string(),
        done => return (done, None),
    };
    let again = start(false);
    let helped = again.as_ref().is_ok_and(|o| o.status.success());
    (again, helped.then_some(why))
}

/// Attach a rootless NAT to the namespaces of `target_pid`, keeping its state in `dir`.
///
/// PARAMETERISED ON (DIRECTORY, PID) RATHER THAN ON A POD NAME, because the same mechanism now has
/// two users: a pod's holder, and a single box held at its pre-exec gate. The pod wrapper above is
/// the only thing that knows about pod directories, so nothing about this function has to.
///
/// EXTRACTED, NOT REWRITTEN. Everything here was already load-bearing for pods: the captured stderr
/// (pasta's message is the whole diagnosis), the ONE narrow retry for the netns-directory denial,
/// the `PASTA_WATCHED` marker that records the case teardown need NOT chase, and the `pid:starttime`
/// identity that keeps teardown from signalling a recycled pid. A second implementation for boxes
/// would be a second set of those decisions to keep in step.
///
/// `chosen`: the TCP settings the user gave the box (`--sysctl`), which a box waiting at its gate has
/// already set and this must not undo. A pod's or a pool's network is made before any box sets one.
///
/// `target_pid` must be a process whose `/proc/<pid>/ns/{user,net}` the caller keeps alive for the
/// duration of this call. For a box that is the gate: PID 1 is blocked on a read with its namespaces
/// fully built, so the pid cannot be recycled and the namespaces cannot vanish underneath pasta.
fn setup_outbound_in(
    dir: &std::path::Path,
    holder: i32,
    ns_ifname: &str,
    chosen: kern_isolation::nft::TcpChosen,
) -> Outbound {
    let Some(pasta) = which_pasta() else {
        return Outbound::NotInstalled;
    };
    let dir = dir.to_path_buf();
    // stderr is CAPTURED, not discarded: when pasta refuses, its message is the whole diagnosis.
    let run = |watch_netns: bool, no_pipes: bool| {
        let mut cmd = std::process::Command::new(&pasta);
        cmd.args(pasta_args(&dir, holder, watch_netns, ns_ifname))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        if no_pipes {
            kern_isolation::no_spare_pipes(&mut cmd);
        }
        output_within(&mut cmd, PASTA_SPAWN_LIMIT)
    };
    let spawn = |watch_netns: bool| {
        let (started, refused) = filtered_or_not(|no_pipes| run(watch_netns, no_pipes));
        let note = refused.map_or("ok\n".to_string(), |why| format!("not applied: {why}\n"));
        let _ = std::fs::write(dir.join(PASTA_FILTER), note);
        started
    };
    // The TCP rules for pasta (below) are written by a child that works while pasta starts.
    let rules = kern_isolation::nft::start_install(holder, ns_ifname, chosen);
    match spawn(true) {
        // The first attempt kept its netns watch, so this pasta exits by itself when the namespace
        // goes and `teardown` need not wait for it. Best-effort: if the write fails, teardown
        // escalates, which is slower and never wrong. That asymmetry is why the marker records the
        // HEALTHY case rather than the dangerous one.
        Ok(o) if o.status.success() => {
            let _ = std::fs::write(dir.join(PASTA_WATCHED), b"");
            record_pasta_identity(&dir);
        }
        Ok(o) if is_netns_dir_denial(&String::from_utf8_lossy(&o.stderr)) => {
            // ONE narrower retry, and only for this refusal. pasta opens the netns's DIRECTORY
            // solely to watch it and quit when it disappears; `--no-netns-quit` drops that open and
            // nothing else (straced, see `pasta_args`). A host whose policy refuses that open still
            // permits the netns and userns FILES, so the NAT itself is reachable without the watch.
            //
            // Attempted rather than assumed to be the whole story: if the second attempt also fails,
            // BOTH reasons are reported. Reporting only the second would hide the first, and the
            // first is the one that names the operation a policy refused.
            let first = pasta_reason(&o.stderr);
            match spawn(false) {
                // Nothing is recorded here ON PURPOSE. A retried pasta has no watch, never exits
                // on its own, and is exactly the case `teardown` must confirm; the absence of
                // [`PASTA_WATCHED`] is what tells it so, and a marker that has to be written for
                // the dangerous case can fail to be written. See the constant.
                Ok(o2) if o2.status.success() => {
                    // Identity IS recorded here, unlike [`PASTA_WATCHED`]. The two answer different
                    // questions: the watch marker says whether this pasta will leave on its own, and
                    // its absence must stay the dangerous-case default; the identity record says
                    // WHICH process teardown may signal, and a retried pasta is the one that most
                    // needs it, because it is the one teardown escalates to SIGKILL.
                    record_pasta_identity(&dir);
                }
                Ok(o2) => {
                    return Outbound::Failed(format!(
                        "{first}; retried without the netns watch and it also failed: {}",
                        pasta_reason(&o2.stderr)
                    ));
                }
                Err(e) => {
                    return Outbound::Failed(format!(
                        "{first}; the retry without the netns watch could not be spawned: {e}"
                    ));
                }
            }
        }
        Ok(o) => {
            let why = pasta_reason(&o.stderr);
            let (enforcing, label) = selinux_state();
            let hint = selinux_pasta_hint(&why, enforcing, &label);
            return Outbound::Failed(match hint {
                Some(h) => format!("{why}. {h}"),
                None => why,
            });
        }
        Err(e) => return Outbound::Failed(e.to_string()),
    }
    // THE TWO TCP RULES the pasta of Ubuntu 24.04 needs, a closed port refused instead of hung and
    // one lost SYN costing one second instead of two (see `kern_isolation::nft`, which has the
    // measurements). Best effort: without nftables in the kernel the box keeps pasta's behaviour.
    // The outcome is left in `tcp-rules` beside pasta's state, for a person looking at one box; no
    // command reads it (`kern info`'s `pasta tcp` row asks the host with a probe of its own).
    let rules = match rules.map(kern_isolation::nft::Install::wait) {
        Ok(Ok(())) => "ok\n".to_string(),
        Ok(Err(e)) | Err(e) => format!("{e}\n"),
    };
    let _ = std::fs::write(dir.join(PASTA_TCP_RULES), rules);
    // Seed the pod resolv.conf with the host's real (non-loopback) nameservers - reachable through
    // the NAT, so split-horizon/LAN DNS keeps working. Only if the host has NONE that are usable from
    // the ns (e.g. systemd-resolved's 127.0.0.53 stub) do we fall back to a public resolver.
    let mut resolv = String::new();
    for ns in host_nameservers() {
        resolv.push_str(&format!("nameserver {ns}\n"));
    }
    let search = host_search_domains();
    if !search.is_empty() {
        resolv.push_str(&format!("search {}\n", search.join(" ")));
    }
    // DNS is only "up" if we actually wrote the resolv.conf the box will bind - else don't claim it.
    // Distinguished from "no outbound at all": the NAT is attached either way, so a box can reach an
    // IP but not resolve a name, and saying "no outbound" would send the reader after the wrong
    // thing entirely.
    // WRITTEN NEXT TO THE OTHER STATE, not at a path derived from a pod name: `resolv_path(name)` is
    // `pod_dir(name)/resolv.conf`, so the same file for a box lives in the box's own directory. The
    // caller binds it wherever it belongs.
    if std::fs::write(dir.join("resolv.conf"), resolv).is_ok() {
        Outbound::Up
    } else {
        Outbound::NoDns
    }
}

/// The nameservers a NAT'd namespace should use, derived from the host.
///
/// The host's REAL (non-loopback) nameservers, which are reachable through the NAT, so split-horizon
/// and LAN DNS keep working. A host that resolves through systemd-resolved's stub (`127.0.0.53`)
/// lists its real upstreams in [`RESOLVED_UPSTREAMS`], and those are used next, which is where
/// Docker looks too. MEASURED on this desktop: the stub's upstream `192.168.1.1` answered 20 of 20
/// AAAA queries, while the public fallback `1.1.1.1` this used to jump to answered 8 of 20 from the
/// same host; a network that blocks outside DNS, or a VPN whose names only its resolver knows, gets
/// no names at all from a public resolver.
///
/// Only a host with neither gets a public resolver rather than an empty file: an empty
/// `resolv.conf` makes glibc try `127.0.0.1`, which is the box's own loopback and answers nothing.
///
/// SHARED BY THE POD AND THE PER-BOX PATH, because a stack must not resolve names differently
/// depending on which wiring it was started with. The pod writes these into a file it binds; a
/// `--no-pod` box receives the same list as `--dns` arguments and writes its own.
///
/// Never empty: the caller can rely on getting at least one resolver.
#[must_use]
pub fn host_nameservers() -> Vec<String> {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let mut out = nameservers_in(&read("/etc/resolv.conf"));
    if out.is_empty() {
        out = nameservers_in(&read(RESOLVED_UPSTREAMS));
    }
    if out.is_empty() {
        out.push("1.1.1.1".to_string()); // no usable resolver anywhere -> public fallback
    }
    out
}

/// The host's search domains for a NAT'd namespace, as Docker copies them into a container: from
/// `/etc/resolv.conf`, else from systemd-resolved's upstream file. Empty when the host has none.
/// MEASURED before: Docker's container had the host's `search homenet.telecomitalia.it` and kern's
/// box had no `search` line, so a short LAN name (`nas`, `printer`) resolved in one and not the other.
pub fn host_search_domains() -> Vec<String> {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let mut out = search_domains_in(&read("/etc/resolv.conf"));
    if out.is_empty() {
        out = search_domains_in(&read(RESOLVED_UPSTREAMS));
    }
    out
}

/// The domains of the `search` (or the older `domain`) lines of a `resolv.conf` text, each once, in
/// order, the last line winning as the resolver reads it. Only names a resolver accepts: letters,
/// digits, `-`, `_` and `.`, at most 253 bytes; `.` alone (the root, "no search") is dropped. PURE.
fn search_domains_in(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in text.lines() {
        let mut f = l.split_whitespace();
        if !matches!(f.next(), Some("search" | "domain")) {
            continue;
        }
        out.clear();
        for d in f.take_while(|t| !t.starts_with('#') && !t.starts_with(';')) {
            let ok = d.len() <= 253
                && d != "."
                && d.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            if ok && !out.iter().any(|o| o == d) {
                out.push(d.to_string());
            }
        }
    }
    out
}

/// systemd-resolved's list of the upstream servers behind its `127.0.0.53` stub.
const RESOLVED_UPSTREAMS: &str = "/run/systemd/resolve/resolv.conf";

/// The `nameserver` addresses in a `resolv.conf` text a namespace can use: literal addresses, not on
/// the loopback, each once. PURE, so a test can hand it any host's file.
fn nameservers_in(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in text.lines() {
        let Some(ns) = l.strip_prefix("nameserver ") else {
            continue;
        };
        // A resolv.conf value is a single token; take it and drop any trailing comment.
        let ns = ns.split_whitespace().next().unwrap_or("");
        // A LITERAL, because it travels into a `--dns` argument and then into a file glibc parses:
        // a value carrying whitespace, or a scoped `fe80::1%eth0`, would be dropped silently by the
        // resolver, which is the failure mode this whole path exists to avoid.
        let Ok(ip) = ns.parse::<std::net::IpAddr>() else {
            continue;
        };
        if !ip.is_loopback() && !out.iter().any(|o| o == ns) {
            out.push(ns.to_string());
        }
    }
    out
}

/// The pasta a box's NAT directory records, if that process is still the one recorded: its start
/// time matches the identity kern wrote, or (an older record without one) it is a pasta at all. ONE
/// ANSWER for `down` and for a box taking the directory over, so the two cannot disagree about which
/// process a record names.
fn live_recorded_pasta(dir: &std::path::Path) -> Option<i32> {
    match recorded_pasta_identity(dir) {
        Some((pid, started)) => {
            // Recycled, or long gone: the record is not evidence about a live process.
            (crate::registry::proc_starttime(pid) == started).then_some(pid)
        }
        None => read_pid_file(&dir.join("pasta.pid")).filter(|p| pid_is_pasta(*p)),
    }
}

/// Stop the pasta a box's NAT directory records, before a new one takes the directory over.
///
/// A RESTARTED BOX REUSES ITS DIRECTORY, and the new pasta writes its pid over the old one's, after
/// which nothing records the old process: `down` stops what `pasta.pid` names and nothing else. The
/// old pasta normally quits with its namespace, but not when the namespace watch could not be set up
/// (it runs with `--no-netns-quit` then). MEASURED on WSL2 with 0.51.3: four pasta processes alive
/// 50 minutes after `down -v`, re-parented to /init, from `compose stop`+`start` of a Kafka broker
/// and `compose restart` of Kibana and Logstash.
fn stop_recorded_pasta(dir: &std::path::Path) {
    if let Some(pid) = live_recorded_pasta(dir) {
        // SAFETY: a pid this directory records and whose identity was just checked.
        unsafe { kern_isolation::signal::deliver(-1, pid, libc::SIGTERM) };
        reap_signalled_pastas(&[pid]);
    }
}

/// Give pastas that were sent SIGTERM [`PASTA_STOP_BUDGET_MS`] to go, then SIGKILL what is left.
/// ONE WAIT for `down` and for a box taking its NAT directory over.
fn reap_signalled_pastas(signalled: &[i32]) {
    let gone = |pid: &i32| !kern_isolation::signal::alive(*pid) || proc_is_zombie(*pid);
    let (mut waited, mut step) = (0u64, 1u64);
    while waited < PASTA_STOP_BUDGET_MS && !signalled.iter().all(gone) {
        std::thread::sleep(std::time::Duration::from_millis(step));
        waited += step;
        step = (step * 2).min(8);
    }
    for pid in signalled {
        // SAFETY: probing and signalling pids this function was handed, each still alive.
        if kern_isolation::signal::alive(*pid) {
            unsafe { kern_isolation::signal::deliver(-1, *pid, libc::SIGKILL) };
        }
    }
}

/// Stop every per-box NAT recorded under a stack's `outbound/` tree. Returns how many were signalled.
///
/// THE TEARDOWN USED TO DELETE THE EVIDENCE INSTEAD OF ACTING ON IT. `kill_holder` removed
/// `outbound/` with `remove_dir_all`, and that subtree is where every box's `pasta.pid` and
/// `pasta.id` live: the processes were never signalled, and the files that identified them were
/// destroyed in the same call, so nothing could ever find them again.
///
/// IT DID NOT SHOW because a NAT that kept its netns watch exits by itself when the box's namespace
/// goes, so a healthy stack looked clean. The population it lost was the OTHER one: a host that
/// refuses the netns-directory open makes pasta fall back to `--no-netns-quit`, and that process has
/// no watch and waits to be signalled by exactly the pid file teardown had just deleted. MEASURED on
/// this machine: 27 such processes, every one from a box whose service runs as a non-root user - the
/// case where that open is refused - some of them hours old.
///
/// IDENTITY IS CHECKED BEFORE ANY SIGNAL, and the check is the start time and not just the pid,
/// because a pid recorded minutes ago may belong to something else now. Two levels, strongest first:
///
///   * `pasta.id` holds `pid:starttime`, written by kern; the process must still carry that exact
///     start time. A pid that was recycled fails this and is left alone.
///   * with no record - a stack from a kern that predates `pasta.id` - the pid file is read and the
///     process must at least be A pasta by its `comm`. Weaker, and it is the same fallback
///     `pasta_to_signal` already applies for the same population.
///
/// `pod_boot_is_current` is NOT consulted here, and that is deliberate rather than an omission: it
/// reads a marker `pod create` writes into a POD's directory, and these directories are created by
/// `attach_box_outbound`, which writes no such marker. Asking would refuse every box NAT there is.
/// The start-time check is what makes a stale record safe, and it does not need the boot to say so.
pub fn stop_stack_outbound_nats(stack_dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(stack_dir.join("outbound")) else {
        return 0; // a pod stack, or a directory already gone: nothing recorded, nothing to stop
    };
    let mut signalled: Vec<i32> = Vec::new();
    for e in entries.filter_map(Result::ok) {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(pid) = live_recorded_pasta(&dir) else {
            continue;
        };
        // SAFETY: `pid` is positive (`read_pid_file` and `recorded_pasta_identity` both refuse
        // anything else), so this signals one process and never a group or everything.
        unsafe { kern_isolation::signal::deliver(-1, pid, libc::SIGTERM) };
        signalled.push(pid);
    }
    if !signalled.is_empty() {
        // The same budget `stop_pasta` uses (pasta was measured leaving about 30 ms after SIGTERM),
        // POLLED with its backoff and NOT SLEPT whole: the flat sleep made every `down` of a stack
        // with outbound NATs cost the full quarter second. MEASURED on this project's desktop:
        // `compose down -t 0` of three services took 258 ms, 250 of them this sleep.
        // Steps capped at 8 ms: pasta leaves ~20 ms after SIGTERM (MEASURED here), and doubling to
        // 32 ms overshot it by up to 30 ms, which `down` paid on every other run.
        reap_signalled_pastas(&signalled);
    }
    signalled.len()
}

/// Does this `-P` argument name a pidfile in kern's own layout?
///
/// THE SHAPE AND NOT THE ROOT, and the difference is what makes the sweep useful. Matching against
/// THIS process's runtime directory only recognises debris left under the same `XDG_RUNTIME_DIR`,
/// and the debris that actually accumulates comes from runs under a different one: a test harness
/// with its own temporary tree, a user whose runtime directory was recreated, a stack started from a
/// different session. MEASURED: 18 orphans stayed behind a root-anchored check that a shape check
/// reaps.
///
/// THE SHAPE IS NARROW. Both forms end in `pasta.pid` and sit under a `kern/` directory, in one of
/// the two subtrees kern writes NAT state into. It is combined with two other conditions at the call
/// site - the binary is `pasta`, and the namespace it watches is GONE - and a pasta whose namespace
/// is gone is doing nothing for anybody, so a false positive would have to be a `pasta` someone else
/// runs, from a path shaped exactly like kern's, already pointing at a dead namespace.
fn pidfile_path_is_kerns(path: &str) -> bool {
    if !path.ends_with("/pasta.pid") {
        return false;
    }
    // `<…>/kern/pods/<pod>/pasta.pid` or `<…>/kern/relays/<stack>/outbound/<svc>/pasta.pid`.
    path.contains("/kern/pods/") || (path.contains("/kern/relays/") && path.contains("/outbound/"))
}

/// Terminate every kern NAT whose namespace is gone, and report how many. Called by `kern gc`.
///
/// WHAT LEAKS, AND WHY THE WATCH IS NOT ENOUGH. A NAT is a `pasta` attached to one box's or one
/// pod's namespaces. The first attempt keeps pasta's own netns watch, so it exits when the namespace
/// goes; a host that refuses the netns-DIRECTORY open falls back to `--no-netns-quit`, and that one
/// has no watch at all and exists until teardown signals it through its pid file. If teardown never
/// runs - the stack was killed, the bring-up failed after the NAT was attached, the runtime
/// directory was deleted - nothing ever signals it.
///
/// MEASURED on this machine before this existed: 27 such processes, every one of them from a box
/// whose service runs as a non-root user, which is exactly the case where the directory open is
/// refused (see `PR_SET_DUMPABLE` in kern-isolation). They had been running for hours.
///
/// TWO CONDITIONS, BOTH REQUIRED, because this signals processes by scanning `/proc` and the cost of
/// being wrong is killing something that is not ours:
///
///   1. THE PROCESS IS OURS. Its `-P` pidfile argument must point inside kern's own runtime
///      directory. A `pasta` a user runs for their own reasons names a path somewhere else and is
///      never touched.
///   2. ITS NAMESPACE IS GONE. Only the `--netns /proc/<pid>/ns/net` form is read, and only when
///      `/proc/<pid>` no longer exists. Any other spelling of the argument, or a pid that is still
///      there, leaves the process alone.
///
/// A pid that is alive but RECYCLED cannot be distinguished here and does not need to be: the test
/// is that the pid is GONE, and a recycled pid is present, so the answer is "leave it".
pub fn sweep_orphan_nats() -> usize {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return 0;
    };
    let me = std::process::id() as i32;
    let mut victims: Vec<i32> = Vec::new();
    for e in entries.filter_map(Result::ok) {
        let Some(name) = e.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        if pid == me {
            continue;
        }
        let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let argv: Vec<&[u8]> = raw.split(|c| *c == 0).filter(|a| !a.is_empty()).collect();
        let Some(arg0) = argv.first() else { continue };
        // The BINARY must be pasta, read from argv[0]'s file name: a command that merely mentions
        // pasta in a later argument is not one.
        let base = match arg0.iter().rposition(|c| *c == b'/') {
            Some(i) => &arg0[i + 1..],
            None => &arg0[..],
        };
        if base != b"pasta" && base != b"passt" {
            continue;
        }
        // CONDITION 1: ours.
        let mut ours = false;
        let mut watched: Option<i32> = None;
        for (i, a) in argv.iter().enumerate() {
            if *a == b"-P" || *a == b"--pid" {
                if let Some(path) = argv.get(i + 1).and_then(|p| std::str::from_utf8(p).ok()) {
                    ours = pidfile_path_is_kerns(path);
                }
            }
            // CONDITION 2: the namespace it watches, in the one form this reads.
            if *a == b"--netns" {
                if let Some(ns) = argv.get(i + 1).and_then(|p| std::str::from_utf8(p).ok()) {
                    watched = ns
                        .strip_prefix("/proc/")
                        .and_then(|r| r.split('/').next())
                        .and_then(|p| p.parse::<i32>().ok());
                }
            }
        }
        let (true, Some(target)) = (ours, watched) else {
            continue;
        };
        if std::path::Path::new(&format!("/proc/{target}")).exists() {
            continue; // the namespace's process is still there
        }
        victims.push(pid);
    }
    // SIGTERM, then SIGKILL only what is still there after the same budget `stop_pasta` uses.
    // pasta was measured leaving about 30 ms after SIGTERM; this is eight times that.
    for pid in &victims {
        // SAFETY: `pid` was parsed from a `/proc` entry and is positive, so this signals exactly one
        // process and never a group (`kill(0, …)`) or everything (`kill(-1, …)`).
        unsafe { kern_isolation::signal::deliver(-1, *pid, libc::SIGTERM) };
    }
    if !victims.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(PASTA_STOP_BUDGET_MS));
        for pid in &victims {
            // SAFETY: same argument as above; `kill(pid, 0)` only asks whether it is still there.
            if kern_isolation::signal::alive(*pid) {
                unsafe { kern_isolation::signal::deliver(-1, *pid, libc::SIGKILL) };
            }
        }
    }
    victims.len()
}

/// Attach a rootless NAT to a BOX's namespaces, so a `--no-pod` service reaches the internet.
///
/// THE CALLER MUST HOLD THE BOX AT ITS PRE-EXEC GATE. pasta is attached by opening
/// `/proc/<pid>/ns/{user,net}`, so the pid must be alive and un-recycled for the duration, and the
/// workload must not yet have run or it would observe a namespace that has no route one instant and
/// a route the next. The gate gives exactly that: PID 1 blocked on a read with every namespace built.
///
/// Returns `Ok(())` when the NAT is up, and the reason otherwise. `pasta` missing is a reason like
/// any other here rather than a silent skip: a `--no-pod` stack that expected egress and has none
/// fails in the workload, far from the cause.
pub fn attach_box_outbound(
    dir: &std::path::Path,
    pid1: i32,
    chosen: kern_isolation::nft::TcpChosen,
) -> Result<(), String> {
    if std::fs::create_dir_all(dir).is_err() {
        return Err(format!("could not create {}", dir.display()));
    }
    // The previous attempt's pasta, if it is still alive, goes first: see [`stop_recorded_pasta`].
    stop_recorded_pasta(dir);
    // This box is a BRIDGE member: its veth is already `eth0`, so the tap takes the other name.
    match setup_outbound_in(dir, pid1, PASTA_IF_ON_BRIDGE, chosen) {
        // `NoDns` is success HERE, unlike for a pod: the box writes its own `/etc/resolv.conf` from
        // the `--dns` arguments it was given at launch, so the file this function could not write is
        // one nothing reads. Reporting it as a failure would refuse egress that is working.
        Outbound::Up | Outbound::NoDns => Ok(()),
        Outbound::NotInstalled => Err("pasta (passt) is not installed".to_string()),
        Outbound::Failed(why) => Err(why),
    }
}

/// Attach a NAT to a box ALONE in its network namespace (a `kern run` with no network flag, as Docker's
/// default bridge gives one): pasta's tap is `eth0`, the name a workload expects, since nothing else
/// in that namespace has it. `dir` holds pasta's state; [`release_own_outbound`] removes it.
pub fn attach_own_outbound(
    dir: &std::path::Path,
    pid1: i32,
    chosen: kern_isolation::nft::TcpChosen,
) -> Result<(), String> {
    if std::fs::create_dir_all(dir).is_err() {
        return Err(format!("could not create {}", dir.display()));
    }
    stop_recorded_pasta(dir);
    match setup_outbound_in(dir, pid1, PASTA_IF_ALONE, chosen) {
        // The box writes its own `/etc/resolv.conf` from the `--dns` it was given, as on a bridge.
        Outbound::Up | Outbound::NoDns => Ok(()),
        Outbound::NotInstalled => Err("pasta (passt) is not installed".to_string()),
        Outbound::Failed(why) => Err(why),
    }
}

/// The box with its own NAT has ended: its pasta (which normally quits with the namespace) and its
/// state directory go.
pub fn release_own_outbound(dir: &std::path::Path) {
    // A pasta that watches the namespace (`pasta.watched`, the healthy case) quits with it, so the
    // box's end owes it nothing: stopping it waited for that exit on the box's critical path, 13 ms
    // of every `kern run` (measured with strace). Only one that could not watch is signalled.
    if !dir.join(PASTA_WATCHED).exists() {
        stop_recorded_pasta(dir);
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// [`sweep_own_outbound`] on this runtime's own-NAT directory, for the verbs that end boxes.
///
/// A SUPERVISOR ENDED BY A SIGNAL runs no destructor, and the sweep ran only when a later box built
/// its NAT in place, which the network pool makes rare. A pasta that could not watch the namespace
/// (`--no-netns-quit`: a box with `--user`, on a host refusing that watch) does not quit on its own,
/// so each `kern stop` of such a box left one running. MEASURED: one pasta per stop, alive after the
/// box and its runtime directory were gone.
pub fn sweep_own_outbound_now() {
    if let Ok(d) = crate::registry::runtime_subdir_public("outbound") {
        sweep_own_outbound(&d);
    }
}

/// Remove the own-NAT directories (`box-<name>-<supervisor pid>`) whose supervisor is gone: one that
/// was ended by a signal (`kern rm -f` of a detached box) runs no destructor to remove its own. Its
/// pasta quit with the namespace; [`release_own_outbound`] stops one that did not.
pub fn sweep_own_outbound(root: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(n) = name.to_str() else { continue };
        let Some(pid) = n
            .strip_prefix("box-")
            .and_then(|r| r.rsplit_once('-'))
            .and_then(|(_, p)| p.parse::<i32>().ok())
        else {
            continue;
        };
        if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
            release_own_outbound(&e.path());
        }
    }
}

/// Locate the `pasta` binary (part of passt), or `None` if it isn't installed.
pub(crate) fn which_pasta() -> Option<PathBuf> {
    crate::global_env("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|d| d.join("pasta"))
            .find(|p| p.is_file())
    })
}

/// Append a member to a pod's shared `/etc/hosts` (name → `127.0.0.1`) if not already present, so
/// every member box can resolve it. Idempotent.
///
/// THE MEMBER'S NAME RESOLVES TO THE POD'S ADDRESS ([`kern_isolation::BOX_ADDR`]), NOT TO LOOPBACK,
/// for the reason a container's name is its address under Docker: a published port reaches that
/// address, and a service that binds its own hostname must be the one it reaches. Peers reach a
/// member by name on every port it serves on its interfaces; what a member keeps on `127.0.0.1` is
/// reached through `localhost` by the other members of the SAME namespace, which is what sharing one
/// namespace means, and not by name.
pub fn add_member(name: &str, member: &str) -> Result<(), Error> {
    let hp = hosts_path(name);
    let body = std::fs::read_to_string(&hp).unwrap_or_default();
    let addr = kern_isolation::BOX_ADDR.to_string();
    let line = format!("{addr}\t{member}\n");
    if body.lines().any(|l| {
        let mut it = l.split_whitespace();
        it.next() == Some(addr.as_str()) && it.next() == Some(member)
    }) {
        return Ok(());
    }
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&hp)
        .map_err(|e| Error::Sandbox(format!("pod hosts: {e}")))?;
    f.write_all(line.as_bytes())
        .map_err(|e| Error::Sandbox(format!("pod hosts: {e}")))?;
    Ok(())
}

/// `kern pod ls` - list pods (name, member count, alive/dead holder).
/// The names of the pods whose holder is ALIVE, sorted: what a refusal can offer as alternatives.
///
/// Reads [`rows`] rather than the directory, so it cannot disagree with `kern pod ls` about what is
/// running - which is the whole reason that scan was split out in the first place.
pub fn live_names() -> Vec<String> {
    rows()
        .into_iter()
        .filter(|(_, _, alive)| *alive)
        .map(|(name, _, _)| name)
        .collect()
}

/// The pods on disk, sorted, as (name, member count, holder alive).
///
/// Split out of [`list`] so the human table and `--json` read the SAME scan. Two scanners is how
/// `kern validate` and `kern config list` once gave two verdicts about one file, and a pod that
/// shows `up` in the table and `"alive": false` in JSON would be the same defect with a worse
/// blast radius, because only one of the two is what a script acts on.
fn rows() -> Vec<(String, usize, bool)> {
    let root = pods_root();
    // MEMBERS COME FROM THE REGISTRY, NOT FROM THE SHARED `hosts` FILE. Counting hosts lines beyond
    // the two localhost seeds was right until aliases existed: `kern box --pod` adds ONE entry (the
    // box name, `add_member` in `start.rs`) while a compose service adds TWO (the qualified
    // `<pod>-<service>` and the bare alias, `add_member` in `compose.rs`), so this and `--json` both
    // reported exactly DOUBLE for every compose stack. MEASURED on the shipped v0.9.1 binary: 1, 2
    // and 3 services read 2, 4 and 6 here while `kern ps` read 1, 2 and 3.
    //
    // The comment on this function says the human table and `--json` were unified so they cannot
    // disagree. They could not, and both were wrong: a THIRD view (`kern ps`, which filters
    // `registry::list()` on `pod`) had the right answer and was never reconciled with them. Unifying
    // two readers is not the same as reading the right thing, so this now reads what `ps` reads.
    //
    // Scanned ONCE, outside the loop: `list()` walks the registry dir, and doing it per-pod would
    // make `pod ls` O(pods x boxes) for a number both views already have.
    let live = crate::registry::list();
    let mut rows: Vec<(String, usize, bool)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            if !e.path().is_dir() {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            let alive = holder_pid(&name).is_some();
            let members = live.iter().filter(|i| i.pod == name).count();
            rows.push((name, members, alive));
        }
    }
    rows.sort();
    rows
}

/// `kern pod ls --json`: one array, one line, empty when there are no pods.
///
/// `[]` and not the human "no pods - create one with ..." line: a script that has to special-case a
/// sentence to learn there is nothing there is parsing prose. The name is escaped because it is a
/// directory name on disk.
pub fn list_json() -> Result<(), Error> {
    let out = kern_common::json_array(&rows(), |(name, members, alive)| {
        format!(
            "{{\"name\":{},\"boxes\":{},\"alive\":{}}}",
            kern_common::json_str(name),
            members,
            alive,
        )
    });
    println!("{out}");
    Ok(())
}

pub fn list() -> Result<(), Error> {
    let rows = rows();
    if rows.is_empty() {
        println!("no pods - create one with `kern pod create <name>`");
        return Ok(());
    }
    let p = crate::ui::Palette::detect();
    // SCRUBBED BEFORE IT IS MEASURED, for the reason `network ls` states at length and for the same
    // cause: `rows()` walks the pods root and yields every directory name verbatim, so what it
    // returns is what is on disk and not what `pod create` accepted. FOUND BY ENUMERATING the list
    // verbs against a planted hostile name rather than by inspecting the one that was already known
    // broken: this table printed `ev^[[2Jil^[]0;PWNED^G` with the ESC and BEL intact.
    //
    // The width is measured for the same reason the other five are: a compose project pod is
    // `<project>-<hash8>`, which passes 24 as soon as the project name does.
    let shown: Vec<String> = rows.iter().map(|(n, _, _)| crate::ui::scrub(n)).collect();
    let nw = crate::ui::name_col_width(shown.iter().map(String::as_str), 24, 16);
    println!(
        "{d}{:<nw$} {:>7}  STATUS{z}",
        "POD",
        "BOXES",
        d = p.d,
        z = p.z
    );
    for ((_, members, alive), label) in rows.iter().zip(&shown) {
        let status = if *alive { "up" } else { "dead" };
        println!(
            "{}{}{:<nw$}{} {:>7}  {status}",
            p.b, p.c, label, p.z, members
        );
    }
    Ok(())
}

/// Does this `/proc/<pid>/comm` belong to the `pasta`/`passt` family? passt re-execs into an
/// ISA-optimized variant, so `comm` is `pasta.avx2` (or `passt.avx512`, …) - never the bare `pasta`.
/// Matching by family prefix is what keeps the teardown's PID-reuse check from silently leaking the
/// NAT daemon (the bug where `comm == "pasta"` never matched → pasta survived every `pod rm`).
///
/// THE FAMILY IS `<base>` OR `<base>.<variant>`, not "anything starting with pasta". A bare
/// `starts_with` also accepts `pastafarian`, which a later pass pointed out, and the
/// teardown now signals a recorded pid unconditionally rather than only while the holder lives, so
/// the guard carries more weight than it did. The variant is always introduced by a `.`, so
/// requiring that separator costs one comparison and removes the whole class of unrelated names
/// that merely share a prefix.
/// THE TWO NAMES ACCEPT EACH OTHER, AND THAT IS DELIBERATE. `pasta` and `passt` are the same
/// binary under two names (pasta is passt in its namespace mode), so a process whose `comm` reads
/// `passt` satisfies a check written for `pasta` and the reverse. It reads like a bug to anyone
/// sweeping this file, which is why it is stated here rather than left to be re-derived.
fn is_pasta_comm(comm: &str) -> bool {
    ["pasta", "passt"]
        .iter()
        .any(|base| comm == *base || comm.strip_prefix(base).is_some_and(|r| r.starts_with('.')))
}

/// Does this pasta's argv name THIS pod's netns? The fallback's only tie between a process and the
/// pod that started it that a coincidence cannot satisfy.
///
/// `comm` says "a pasta", never "OUR pasta": every pasta on the host answers to it, and podman uses
/// pasta too, so the stranger is not hypothetical. `claimed_by_another_pasta` covers other kern pods
/// and nothing else. What is left is argv, which for a pasta kern spawned contains
/// `--netns /proc/<holder>/ns/net`, built by [`pasta_args`] from THIS pod's holder pid.
///
/// FORGEABLE IN PRINCIPLE, AND THAT IS ACCEPTED HERE. A process can set its own argv, so this would
/// not stop an adversary. It is not aimed at one: the case is a coincidence, a recycled pid landing
/// on something that happens to be called pasta, and a coincidence does not also arrange to carry
/// our holder's pid in its arguments. The strong path (`pasta.id`) is what answers an adversary, and
/// this branch exists only for pod dirs written before that record did.
///
/// Measured before it existed, with `ns_last_pid` under `unshare -Ur -p --fork`
/// (`scripts/pid-recycle-pasta.py`): a stranger renamed to `pasta` that inherited the recorded pid
/// was signalled by a teardown that never started it.
fn pasta_argv_names_pod(pid: i32, holder: i32) -> bool {
    let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let want = format!("/proc/{holder}/ns/net");
    // NUL-separated, and compared as a WHOLE argument rather than as a substring: a match inside a
    // longer string would accept `/proc/999/ns/net.bak` for holder 999.
    raw.split(|b| *b == 0).any(|arg| arg == want.as_bytes())
}

/// Is this pid, right now, a pasta? Identity by `comm`, read at the moment it is asked rather than
/// cached, because a pid outlives the process that held it.
fn pid_is_pasta(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| is_pasta_comm(c.trim()))
        .unwrap_or(false)
}

/// Stop the pod's pasta.
///
/// The `pid > 0` check is belt and braces: [`read_pid_file`] is what actually guarantees it, and
/// this repeats it because the argument is an `i32` and the next caller may not come from a file.
/// `kill(0, ...)` signals the caller's own process group and `kill(-1, ...)` signals every process
/// it may signal, so a degenerate value must never reach `kill`, not even to probe.
///
/// ESCALATION IS PER-POD, AND THE ARGUMENT FOR DECLINING IT EVERYWHERE HAS EXPIRED. It was
/// declined on the grounds that a lost SIGTERM is harmless because pasta notices the namespace
/// vanish and leaves on its own. That is true of a pasta with the netns watch, and FALSE of one
/// started with `--no-netns-quit` by the SELinux retry in `setup_outbound`: it has no watch, it
/// never self-exits, this signal is the only thing that will ever stop it, and `teardown` deletes
/// the pidfile straight after, so a missed signal leaves a userspace NAT running for a namespace
/// that is gone, unnameable for the rest of the session.
///
/// Certifying the retry on five Enforcing distributions made that the NORMAL path there, not an
/// edge, so the two now have different leak semantics and teardown must not treat them alike.
///
/// The cost was measured and is why it is not unconditional: waiting for the exit and following
/// with SIGKILL takes `pod rm` from 1.8 ms to 33 ms (five runs each, same binary), because pasta
/// takes about 30 ms to leave after SIGTERM. So `create` records [`PASTA_WATCHED`] when the
/// first attempt keeps its watch, and every pod without that record pays. A pod whose pasta watches its namespace is unchanged at
/// 1.8 ms, and the 31 ms lands exactly where the leak it prevents is possible.
///
/// The `pid > 0` check is belt and braces: [`read_pid_file`] is what actually guarantees it, and
/// this repeats it because the argument is an `i32` and the next caller may not come from a file.
fn stop_pasta(name: &str, dir: &std::path::Path, pid: i32, escalate: bool) {
    if pasta_to_signal(name, dir, pid).is_none() {
        return;
    }
    // CAPTURED ONCE, NOT RE-READ. The re-verification before the SIGKILL guards against the pid
    // being recycled during the budget, but re-reading `pasta.id` would also pick up a record
    // REWRITTEN during it: `pod create <same name>` inside those 250 ms replaces the file, and a
    // re-read would then authorise the kill against the NEW pod's pasta. Comparing against the
    // value captured before the SIGTERM keeps the question "is this still the process I decided to
    // signal", which is the only question the escalation may ask.
    let captured = recorded_pasta_identity(dir);
    // SAFETY: a positive pid (`read_pid_file` refuses anything else).
    unsafe { kern_isolation::signal::deliver(-1, pid, libc::SIGTERM) };
    if !escalate {
        return;
    }
    // Backs off from 1 ms so a pasta that leaves promptly costs about that, rather than a full
    // poll interval. 250 ms total: pasta was measured leaving in about 30 ms after SIGTERM, so
    // this is eight times its observed exit and not a deadline it can miss by being slow.
    let (mut waited, mut step) = (0u64, 1u64);
    while waited < PASTA_STOP_BUDGET_MS {
        if !kern_isolation::signal::alive(pid) {
            return; // gone
        }
        // `kill(pid, 0)` SUCCEEDS on a zombie, so the probe above cannot end this loop for a pasta
        // that has exited and not been reaped: without this the budget runs to the end, 250 ms
        // spent waiting for a process that already left. Checked after the signal probe, not
        // before, because the common case is a live pasta and that path must not pay a second read.
        if proc_is_zombie(pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(step));
        waited += step;
        step = (step * 2).min(32);
    }
    // Still there after the budget. RE-VERIFY IDENTITY before escalating: a quarter of a second is
    // long enough for the pid to have been recycled by something unrelated, and SIGKILL to a
    // stranger is not recoverable.
    let still_ours = match captured {
        // Identity was recorded: the pid must be the one named and must still carry the start-time
        // captured above.
        Some((want_pid, want_start)) => {
            want_pid == pid && crate::registry::proc_starttime(pid) == want_start
        }
        // No record: the same weaker pair the decision used, re-asked. `claimed_by_another_pasta`
        // is re-run rather than captured because another pod can only have ACQUIRED a claim during
        // the budget, and a claim that appeared is a reason to stop, never a reason to proceed.
        None => {
            pod_boot_is_current(dir)
                && pid_is_pasta(pid)
                && read_pid_file(&dir.join("holder")).is_some_and(|h| pasta_argv_names_pod(pid, h))
                && !claimed_by_another_pasta(pid, name)
        }
    };
    if still_ours {
        // SAFETY: a positive pid whose identity was just checked again.
        unsafe { kern_isolation::signal::deliver(-1, pid, libc::SIGKILL) };
    }
}

/// Tear a pod down: kill its pasta NAT daemon (verified by PID + `comm` family prefix), then its holder, then wipe
/// its state dir. Returns `(existed, member_count)`. Silent - callers do the messaging so `pod rm`
/// and `compose down` can each say the right thing. Member boxes keep their own (already-joined)
/// namespaces until they exit; only the holder is freed.
pub fn teardown(name: &str) -> (bool, usize) {
    // Validate BEFORE building the path: `pod_dir` is `pods/<name>`, and an unvalidated `name` like
    // `../../x` would make `remove_dir_all` escape the pod store and wipe an unrelated directory. Only
    // `create` validated before; `pod rm` / `compose down` reach here with raw input, so guard here
    // too (all callers). An invalid name simply matches no pod.
    if validate_name(name).is_err() {
        return (false, 0);
    }
    let dir = pod_dir(name);
    if !dir.is_dir() {
        return (false, 0);
    }
    // Members from the REGISTRY, and BEFORE anything is killed. Same defect and same fix as `rows()`
    // above: a compose member writes TWO `hosts` lines (qualified name + alias) and a `kern box
    // --pod` member writes one, so the old shared-hosts count doubled for a compose stack and was
    // right for a hand-made pod. Read first because `list()` prunes dead entries as it scans: taking
    // it after the holder dies would race the members that exit with it and report a low number for
    // the same teardown that a caller is about to print.
    let members = crate::registry::list()
        .iter()
        .filter(|i| i.pod == name)
        .count();
    // Kill pasta FIRST, while the holder still owns the net ns - so its recorded PID is unambiguously
    // pasta (killing the holder frees the ns → pasta auto-exits → PID-reuse window). Verify via comm
    // (pasta runs in the HOST net ns, so the holder's ns-inode guard can't cover it).
    //
    // UNCONDITIONAL, and it was not. This used to run only `if holder.is_some()`, on the assumption
    // that a dead holder means pasta already noticed the netns vanish and left. That assumption is
    // no longer safe: a pod whose pasta was started with `--no-netns-quit` (the retry in
    // `setup_outbound`, for hosts that refuse the netns-dir open) does NOT watch the namespace and
    // does not exit on its own, so gating on a live holder would leak it for the life of the
    // session. The `comm` check below is what makes killing safe when the holder is already gone: it
    // is the guard against the recycled PID that the old gate was standing in for.
    // `holder_to_reap`, not `holder_pid`: the second says whether a box may join this namespace, and
    // its `None` also covers "could not tell", which is exactly the case that used to leak a live
    // holder one line before the directory naming it was deleted.
    let holder = holder_to_reap(name);
    if let Some(pp) = read_pid_file(&dir.join("pasta.pid")) {
        // THE LEAK IS SAID OUT LOUD, because the branch is otherwise invisible from either side: the
        // pasta keeps running and nothing explains why. A pod created on a host that could not read
        // `boot_id` cannot have its pids attributed across a possible reboot, so kern declines to
        // signal them and names what it left behind instead of leaving it to be discovered.
        if matches!(pod_boot(&dir), PodBoot::Unattributable) && kern_isolation::signal::alive(pp) {
            eprintln!(
                "kern: note: pod '{name}' recorded no boot id when it was created, so its pasta \
                 (pid {pp}) cannot be attributed across a possible reboot and was left running. \
                 Stop it with `kill {pp}` once you have confirmed it is this pod's."
            );
        }
        // A pasta with no watch will never leave on its own, so its exit is confirmed before the
        // pidfile that names it is deleted. Every other pod pays nothing for this.
        // ESCALATE UNLESS THE POD IS RECORDED AS WATCHED. Absence covers both "the retry was
        // used" and "the marker write failed", and both need the confirmation, so the default
        // falls on the safe side rather than the fast one.
        stop_pasta(name, &dir, pp, !dir.join(PASTA_WATCHED).exists());
    }
    if let Some(pid) = holder {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    // THE RESULT IS NOT DISCARDED, because another statement depends on it. `network_sentence`
    // reads "no live pasta AND a resolv.conf" as "pasta started and has since exited", and the
    // argument that the file cannot be left over from an earlier pod of the same name is exactly
    // this removal succeeding. If it fails (EBUSY on something still mounted, a permissions
    // problem, a file another process holds), the directory survives with its `resolv.conf`, and a
    // pod re-created under the same name reports a crash that never happened.
    //
    // The individual files are removed as a fallback so the state that drives the message is gone
    // even when the directory itself cannot be. Whatever remains is left for `create` to find.
    //
    // `pasta.pid` IS REMOVED LAST, and the order is load-bearing rather than tidy. If the signal
    // above did not take, that file is the only thing that can still name the process; deleting it
    // first would make the pasta unreachable for good, while leaving it means the next `pod rm`
    // can try again. Free, and it costs nothing when the removal succeeds, which is the normal
    // case and does not reach this branch at all.
    //
    // THE ORDER IS NOW COUPLED TO A POLICY, AND THE COUPLING IS THE FRAGILE PART. Naming the pasta
    // is no longer enough on its own: [`pasta_to_signal`] also reads [`POD_BOOT`] and [`PASTA_ID`],
    // both of which appear in this list ABOVE `pasta.pid` and can therefore be gone while it
    // remains. The retry still works only because BOTH degrade permissively when absent - `POD_BOOT`
    // missing reads as a legacy dir, `PASTA_ID` missing falls back to the `comm` check plus the
    // cross-pod scan. If either is ever made to REFUSE on absence, this ordering stops delivering
    // what it promises and a pasta becomes unreachable exactly in the case the ordering exists for.
    // Stated here rather than left to be re-derived, because the change that would break it happens
    // in another function and would look correct there.
    if std::fs::remove_dir_all(&dir).is_err() {
        for stale in [
            "resolv.conf",
            "holder",
            "netns",
            "hosts",
            PASTA_WATCHED,
            PASTA_ID,
            POD_BOOT,
            "pasta.pid",
        ] {
            let _ = std::fs::remove_file(dir.join(stale));
        }
    }
    (true, members)
}

/// `kern pod rm <name>` - tear the pod down; still-running member boxes keep going until they exit.
pub fn remove(names: &[String]) -> Result<(), Error> {
    if names.is_empty() {
        return Err(Error::Usage("pod rm <name>..."));
    }
    let mut missing = Vec::new();
    for name in names {
        let (existed, members) = teardown(name);
        if !existed {
            missing.push(name.clone());
            continue;
        }
        println!("removed pod '{name}'");
        if members > 0 {
            println!(
                "  (still running, `kern stop` ends them: {})",
                crate::ui::containers(members)
            );
        }
    }
    // A `pod rm <name>` that removed NOTHING (every name was missing) must exit non-zero, so a script
    // can tell the removal failed - parity with `config rm` / `volume rm` on an unknown name.
    if missing.len() == names.len() {
        return Err(Error::NotRunning(format!(
            "no pod named '{}': `kern pod ls` lists them",
            missing.join("', '")
        )));
    }
    for name in &missing {
        eprintln!("kern: no pod named '{name}'");
    }
    Ok(())
}

/// `kern __pod-holder` (hidden): become the pod's namespace holder - never returns.
pub fn run_holder() -> ! {
    kern_isolation::run_pod_holder()
}

/// [`validate_name`] for a caller OUTSIDE this module: the join path, which reaches `pod_dir` with a
/// name taken straight from `--pod`/`--network`.
///
/// Public because the check belongs at every entrance and not only at the one that creates the
/// directory. One rule, one function: a second spelling of "which names are pods" is how the create
/// path and the join path would come to disagree about what a pod is called.
pub fn validate_join_name(name: &str) -> Result<(), Error> {
    validate_name(name)
}

/// Pod names share the box-name charset (used as a directory + hostnames): `[A-Za-z0-9_.-]`, ≤64,
/// no traversal. Rejects anything that could escape `pods/` or corrupt `/etc/hosts`.
fn validate_name(name: &str) -> Result<(), Error> {
    // The shared [`kern_common::valid_resource_name`] rule (one definition for volumes/secrets/pods/
    // profiles): also rejects a leading `-` and any `..` substring, which the old local rule missed.
    if kern_common::valid_resource_name(name) {
        Ok(())
    } else {
        Err(Error::Sandbox(format!(
            "invalid pod name '{name}' (use letters, digits, '_', '-', '.'; no leading '-'/'.' or '..'; max {})",
            kern_common::RESOURCE_NAME_MAX
        )))
    }
}

/// One network of a compose stack on a bridge, as the stack's `up` recorded it for a box that
/// joins later (`kern box --network <project>_<network>`): which of the pod's bridges carries it,
/// its prefix, and every name on it with the address it answers on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeNetwork {
    pub network: String,
    pub bridge: u8,
    pub prefix: u8,
    pub hosts: Vec<(std::net::Ipv4Addr, String)>,
    /// The file marks this network `internal: true`: a box joining it later gets no NAT, as its
    /// services got none. Recorded as a fourth word on the header line, `internal`.
    pub internal: bool,
}

/// The directory of a pod's recorded networks.
fn networks_dir(pod: &str) -> PathBuf {
    pod_dir(pod).join("networks")
}

/// A network name that can be a file name: the compose charset, no leading `.`.
fn network_file_name_ok(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('.')
        && n.len() <= 128
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Record the networks of a stack on a bridge, replacing what an earlier `up` recorded. A network
/// whose name cannot be a file name is not recorded, which only means a later box cannot name it.
pub fn write_bridge_networks(pod: &str, nets: &[BridgeNetwork]) -> std::io::Result<()> {
    let dir = networks_dir(pod);
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    for n in nets.iter().filter(|n| network_file_name_ok(&n.network)) {
        write_network_file(&dir, n)?;
    }
    Ok(())
}

/// Record ONE network of `pod`, replacing that network's record and no other: how kern's Docker API
/// keeps a compose project's networks as their containers are created one by one. A pod that does
/// not exist, or a network name that cannot be a file name, is refused.
pub fn write_bridge_network(pod: &str, net: &BridgeNetwork) -> std::io::Result<()> {
    if validate_join_name(pod).is_err() || holder_pid(pod).is_none() {
        return Err(std::io::Error::other(format!("no running pod named {pod}")));
    }
    if !network_file_name_ok(&net.network) {
        return Err(std::io::Error::other(format!(
            "{:?} cannot name a network record",
            net.network
        )));
    }
    let dir = networks_dir(pod);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    write_network_file(&dir, net)
}

/// One network's record file, written whole and renamed into place.
fn write_network_file(dir: &std::path::Path, n: &BridgeNetwork) -> std::io::Result<()> {
    let mut text = format!(
        "bridge {} {}{}\n",
        n.bridge,
        n.prefix,
        if n.internal { " internal" } else { "" }
    );
    for (ip, name) in &n.hosts {
        text.push_str(&format!("{ip} {name}\n"));
    }
    let tmp = dir.join(format!(".{}.tmp", n.network));
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, dir.join(&n.network))
}

/// The networks [`write_bridge_networks`] recorded for `pod`, sorted by name; empty for a pod whose
/// stack is not on a bridge. A file that does not read is skipped.
pub fn bridge_networks(pod: &str) -> Vec<BridgeNetwork> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(networks_dir(pod)) else {
        return out;
    };
    for e in rd.flatten() {
        let network = e.file_name().to_string_lossy().into_owned();
        if !network_file_name_ok(&network) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(e.path()) else {
            continue;
        };
        let mut lines = text.lines();
        let Some(head) = lines.next() else {
            continue;
        };
        let mut w = head.split_whitespace();
        let (Some("bridge"), Some(b), Some(p)) = (w.next(), w.next(), w.next()) else {
            continue;
        };
        let (Ok(bridge), Ok(prefix)) = (b.parse::<u8>(), p.parse::<u8>()) else {
            continue;
        };
        // A fourth word other than `internal` is not a record this wrote: skipped, as an unreadable
        // file is, rather than read as a network with egress.
        let internal = match (w.next(), w.next()) {
            (None, _) => false,
            (Some("internal"), None) => true,
            _ => continue,
        };
        let hosts = lines
            .filter_map(|l| {
                let (ip, name) = l.split_once(' ')?;
                Some((ip.parse().ok()?, name.to_string()))
            })
            .collect();
        out.push(BridgeNetwork {
            network,
            bridge,
            prefix,
            hosts,
            internal,
        });
    }
    out.sort_by(|a, b| a.network.cmp(&b.network));
    out
}

/// Reserve `ip` on bridge `bridge` of `pod` for this process: a lease file created exclusively,
/// so two boxes joining at once cannot take one address. A lease whose process is gone is taken
/// over; one this process already holds (the scope re-exec runs the same pid) is kept.
pub fn lease_bridge_addr(pod: &str, bridge: u8, ip: std::net::Ipv4Addr) -> bool {
    let dir = pod_dir(pod).join("leases");
    if std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .is_err()
    {
        return false;
    }
    // ⛔ UNDER ONE LOCK, the create, the read of a holder and its takeover. Without it a joiner
    // could read a lease another had created and not yet written, take the empty file for a stale
    // one and both kept the address; or two joiners took over one stale lease, the second deleting
    // the first's fresh one. The kernel drops the lock with the process.
    use std::os::fd::AsRawFd;
    let Ok(lock) = std::fs::File::create(dir.join(".lock")) else {
        return false;
    };
    while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
    let path = dir.join(format!("{bridge}-{ip}"));
    let me = std::process::id();
    let holder = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| t.trim().parse::<i32>().ok());
    match holder {
        Some(pid) if pid as u32 == me => true,
        Some(pid) if pid > 0 && kern_isolation::signal::alive(pid) => false,
        // Absent, unreadable, or its process gone: written whole, then put in place.
        _ => {
            let tmp = dir.join(format!(".{bridge}-{ip}.{me}"));
            std::fs::write(&tmp, me.to_string()).is_ok() && std::fs::rename(&tmp, &path).is_ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The SELinux hint appears for pasta's namespace refusal on an enforcing host with kern
    /// unconfined, and for nothing else: a permissive host, a kern already relabelled, a host with
    /// no label, or another pasta failure each get pasta's own words alone.
    #[test]
    fn the_selinux_hint_names_the_relabel_only_for_that_refusal() {
        let refusal = "Couldn't open user namespace /proc/2543/ns/user: Permission denied";
        let me = "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023";
        assert!(selinux_pasta_hint(refusal, true, me)
            .is_some_and(|h| h.contains("chcon -t container_runtime_exec_t")));
        let net = "Couldn't open network namespace /x: Permission denied";
        assert!(selinux_pasta_hint(net, true, me).is_some());
        assert!(
            selinux_pasta_hint(refusal, false, me).is_none(),
            "permissive"
        );
        let relabelled = "unconfined_u:unconfined_r:container_runtime_t:s0";
        assert!(selinux_pasta_hint(refusal, true, relabelled).is_none());
        assert!(selinux_pasta_hint(refusal, true, "").is_none(), "no label");
        let other = "TUNSETIFF failed: Invalid argument";
        assert!(selinux_pasta_hint(other, true, me).is_none());
        let gone = "Couldn't open user namespace /proc/1/ns/user: No such file or directory";
        assert!(selinux_pasta_hint(gone, true, me).is_none());
    }

    /// PODS RESOLVE THEIR DIRECTORY THE WAY EVERY OTHER RUNTIME CHILD DOES, and the regression this
    /// pins is a SECOND resolution existing at all.
    ///
    /// `pods_root` used to build its own path: `$XDG_RUNTIME_DIR` or `/run/user/<uid>`, joined
    /// without asking whether either was there. `runtime_subdir` walks a third candidate,
    /// `/tmp/kern-<uid>`, and takes the first it can create. On a host with no systemd and no
    /// elogind there IS no `/run/user/<uid>`: MEASURED on Alpine 3.21 with OpenRC, `kern box`
    /// worked and every pod died with `pod dir: No such file or directory`, so the two compose
    /// wirings that use a pod were dead there while `--no-pod` ran.
    ///
    /// Asserting the two agree, rather than asserting a particular path, is deliberate: the point
    /// is that there is ONE resolution, so a later change to the candidate list cannot leave pods
    /// behind again.
    /// A BRIDGE ON TOP OF A ROUTE THE HOST ALREADY HAS KILLS THE BOX'S NETWORK, IN SILENCE.
    ///
    /// MEASURED with `--bridge 192.168.1.0/24` on a host whose LAN is that network: the bridge took
    /// 192.168.1.1, which is the host's own default gateway, the box ended up with two routes for
    /// the same network, and from inside it reached NEITHER the LAN (a host at .104, pingable from
    /// the host) NOR the internet. Everything succeeded and produced a box with no network, which is
    /// the same shape as the loopback bridge this file already refuses.
    ///
    /// A WARNING AND NOT A REFUSAL: the caller named the network and may mean it. What was wrong was
    /// saying nothing.
    #[test]
    fn a_bridge_that_overlaps_a_host_route_is_named() {
        // `/proc/net/route` as the kernel writes it: hex, little-endian, tab-separated. The default
        // route (mask 0) is in here on purpose: it overlaps everything and must be ignored, or every
        // bridge on every host would warn and the warning would mean nothing.
        let routes = concat!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
            "wlp4s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n",
            "wlp4s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n",
            "enp5s0\t0064A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
        );
        let net = |a: u32, b: u32, c: u32, d: u32| (a << 24) | (b << 16) | (c << 8) | d;

        // The wifi LAN, exactly: named, with the interface, so the reader knows which route it is.
        let hit = route_overlapping(routes, net(192, 168, 1, 0), 24)
            .expect("192.168.1.0/24 overlaps the wifi route");
        assert!(
            hit.contains("wlp4s0") && hit.contains("192.168.1.0/24"),
            "{hit}"
        );
        // The wired LAN, a different interface.
        assert!(route_overlapping(routes, net(192, 168, 100, 0), 24).is_some());
        // A /26 INSIDE the LAN: containment either way is an overlap, and the comparison has to be
        // made under the wider mask or this case reads as disjoint.
        assert!(route_overlapping(routes, net(192, 168, 1, 64), 26).is_some());
        // And a /16 that CONTAINS the LAN, which is the same rule from the other side.
        assert!(route_overlapping(routes, net(192, 168, 0, 0), 16).is_some());

        // CONTROL, and without it every assertion above would hold for a function that always
        // answers yes: kern's own default must be silent on this host, and so must a neighbour one
        // octet away from the wired LAN.
        assert!(route_overlapping(routes, net(10, 89, 0, 0), 24).is_none());
        assert!(route_overlapping(routes, net(192, 168, 101, 0), 24).is_none());
        // The default route is present in the fixture and must not be what matches.
        assert!(route_overlapping(routes, net(172, 30, 0, 0), 16).is_none());
    }

    #[test]
    fn pod_names_reject_traversal_and_bad_chars() {
        for ok in ["web", "my-app", "db_1", "v1.2"] {
            assert!(validate_name(ok).is_ok(), "{ok} should be valid");
        }
        for bad in [
            "",
            "../evil",
            "a/b",
            ".hidden",
            "has space",
            &"x".repeat(kern_common::RESOURCE_NAME_MAX + 1),
        ] {
            assert!(validate_name(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn a_pod_dir_from_a_previous_boot_reaps_nothing() {
        let _g = crate::env_guard();
        // The test that test said needs no reboot: write a boot id that cannot be this boot's
        // and assert that BOTH markers refuse, including the fallback, which is the branch a stale
        // dir would otherwise reach with a live stranger's pid in it.
        let root = pods_root();
        if std::fs::create_dir_all(&root).is_err() {
            eprintln!("skip: no writable pods root");
            return;
        }
        let name = format!("boot-{}", std::process::id());
        let dir = root.join(&name);
        let _ = std::fs::remove_dir_all(&dir);
        if std::fs::create_dir_all(&dir).is_err() {
            eprintln!("skip: cannot build the fixture");
            return;
        }
        let Ok(mut child) = std::process::Command::new("sleep")
            .arg("30")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            eprintln!("skip: cannot spawn a helper process");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let pid = child.id() as i32;
        let started = crate::registry::proc_starttime(pid);

        // A record that would otherwise MATCH: same pid, correct start-time. Only the boot differs.
        let _ = std::fs::write(dir.join(PASTA_ID), format!("{pid}:{started}"));
        let _ = std::fs::write(dir.join("holder"), format!("{pid}:{started}"));

        // Absence of the boot record keeps the previous behaviour: identity alone decides, and here
        // it matches, so the pid IS signalled. This is the control - without it the assertion below
        // could pass because the fixture never resolved, rather than because the boot refused it.
        assert_eq!(
            pasta_to_signal(&name, &dir, pid),
            Some(pid),
            "control: with no boot record, a matching start-time is signalled"
        );

        let _ = std::fs::write(dir.join(POD_BOOT), "00000000-0000-0000-0000-000000000000");
        assert!(
            !pod_boot_is_current(&dir),
            "a boot id of all zeros is not this boot"
        );
        assert_eq!(
            pasta_to_signal(&name, &dir, pid),
            None,
            "a pid recorded in a previous boot is never signalled, matching start-time or not"
        );
        assert_eq!(
            holder_to_reap(&name),
            None,
            "the same guard covers the holder marker, which shares the format"
        );

        // And the current boot restores it, so the guard is the boot id and not the file's presence.
        if let Some(now) = current_boot_id() {
            let _ = std::fs::write(dir.join(POD_BOOT), now);
            assert!(pod_boot_is_current(&dir));
            assert_eq!(pasta_to_signal(&name, &dir, pid), Some(pid));
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_boot_record_that_cannot_be_evaluated_refuses_rather_than_defaults() {
        let _g = crate::env_guard();
        // The third state, and the one that used to be folded into "absent". A dir that HAS a boot
        // record was written by a kern that could read `boot_id`; if the read fails now, the only
        // signal that a reboot happened is gone, and the primary path would go on comparing
        // start-times that are themselves boot-relative.
        //
        // The unreadable case is reached by pointing the reader at a path that cannot be read,
        // which is what a masked `/proc/sys` produces, rather than by unmounting procfs under a
        // running test.
        let root = pods_root();
        if std::fs::create_dir_all(&root).is_err() {
            eprintln!("skip: no writable pods root");
            return;
        }
        let name = format!("bootstate-{}", std::process::id());
        let dir = root.join(&name);
        let _ = std::fs::remove_dir_all(&dir);
        if std::fs::create_dir_all(&dir).is_err() {
            eprintln!("skip: cannot build the fixture");
            return;
        }

        // 1. Absent: permissive, and it must stay so or every legacy pod leaks.
        assert!(
            pod_boot_is_current(&dir),
            "a dir with no boot record predates the record and is reaped as before"
        );

        // 2. Present and equal to this boot: reaped.
        let Some(now) = current_boot_id() else {
            eprintln!("skip: boot_id unreadable on this host, which is the case under test");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let _ = std::fs::write(dir.join(POD_BOOT), &now);
        assert!(pod_boot_is_current(&dir), "this boot's record is current");

        // 3. Present and different: refused.
        let _ = std::fs::write(dir.join(POD_BOOT), "00000000-0000-0000-0000-000000000000");
        assert!(
            !pod_boot_is_current(&dir),
            "a record from another boot must never be reaped"
        );

        // 4. Present and empty, the torn write: reads as different, refused.
        let _ = std::fs::write(dir.join(POD_BOOT), "");
        assert!(
            !pod_boot_is_current(&dir),
            "a torn boot record lands on the safe side"
        );

        // 5. The sentinel: a host that could not read `boot_id` at create time said so, and that
        // is a positive fact rather than a gap. Permissive, and it must NOT depend on whether the
        // read succeeds now - the whole point is that the answer is on disk.
        // 5. THE SENTINEL REFUSES. It says the host could not read `boot_id` when the pod was
        // created, so nothing here can be attributed to a boot at all - which makes it the state
        // where kern knows the LEAST. Trusting it authorised a kill on `pid:starttime` alone, and
        // both of those are boot-relative, which is the entire reason this record exists.
        let _ = std::fs::write(dir.join(POD_BOOT), POD_BOOT_UNAVAILABLE);
        assert!(
            !pod_boot_is_current(&dir),
            "the state in which kern knows the least must not be the one that authorises a kill"
        );
        assert!(
            matches!(pod_boot(&dir), PodBoot::Unattributable),
            "and it is its own state, not folded into 'a different boot': teardown prints the pid \
             it left running only for this one"
        );
        // And it is distinguishable from every real boot id, which is what makes it safe to key on.
        assert_ne!(
            POD_BOOT_UNAVAILABLE,
            now.as_str(),
            "the sentinel must never collide with a boot id"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_torn_pasta_record_falls_back_and_never_matches() {
        let _g = crate::env_guard();
        let root = pods_root();
        if std::fs::create_dir_all(&root).is_err() {
            eprintln!("skip: no writable pods root");
            return;
        }
        let name = format!("torn-{}", std::process::id());
        let dir = root.join(&name);
        let _ = std::fs::remove_dir_all(&dir);
        if std::fs::create_dir_all(&dir).is_err() {
            eprintln!("skip: cannot build the fixture");
            return;
        }
        // Every shape a partial or legacy write can leave. None may parse as a start-time, because
        // a value that parsed would be compared against a live process and could match.
        for raw in [
            "471621:",
            "471621",
            "",
            "471621:notanumber",
            ":1082818",
            "\n",
        ] {
            let _ = std::fs::write(dir.join(PASTA_ID), raw);
            assert_eq!(
                recorded_pasta_identity(&dir),
                None,
                "{raw:?} must read as no record, not as a start-time"
            );
        }
        // A whole record still parses, so the assertions above are not passing vacuously.
        let _ = std::fs::write(dir.join(PASTA_ID), "471621:1082818");
        assert_eq!(recorded_pasta_identity(&dir), Some((471_621, 1_082_818)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stat_state_survives_a_comm_with_spaces_and_parentheses() {
        // The state is the token after the LAST `)`. A left-to-right split takes field 3, which is
        // the state only when `comm` contains no whitespace: the two lines below are exactly the
        // shapes that break it, and both are legal process names.
        let plain = "42 (pasta) S 1 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 0 0";
        assert_eq!(stat_state(plain), Some("S"));
        let nasty = "42 (pas ta (x)) Z 1 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 0 0";
        assert_eq!(
            stat_state(nasty),
            Some("Z"),
            "a comm with a space and a nested paren must not shift the field"
        );
        assert_eq!(stat_state("no parenthesis here"), None);
    }

    #[test]
    fn a_pasta_pid_claimed_by_another_pod_is_not_signalled() {
        let _g = crate::env_guard();
        // The defect this closes: two pods, both with a pasta, both `comm == "pasta"`. If A's
        // recorded pid has been recycled onto B's pasta, the family check alone says yes and A's
        // teardown kills B's NAT.
        let root = pods_root();
        if std::fs::create_dir_all(&root).is_err() {
            eprintln!("skip: no writable pods root");
            return;
        }
        let a = format!("claim-a-{}", std::process::id());
        let b = format!("claim-b-{}", std::process::id());
        let (da, db) = (root.join(&a), root.join(&b));
        let _ = std::fs::remove_dir_all(&da);
        let _ = std::fs::remove_dir_all(&db);
        if std::fs::create_dir_all(&da).is_err() || std::fs::create_dir_all(&db).is_err() {
            eprintln!("skip: cannot build the fixture");
            return;
        }
        // A live pid that is NOT this process: `read_pid_file` refuses kern's own pid outright, so
        // the fixture has to be a real third party or the claim check never sees it. Found by this
        // test failing on the first attempt, which used `std::process::id()`.
        let Ok(mut child) = std::process::Command::new("sleep")
            .arg("30")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            eprintln!("skip: cannot spawn a helper process");
            let _ = std::fs::remove_dir_all(&da);
            let _ = std::fs::remove_dir_all(&db);
            return;
        };
        let other = child.id() as i32;
        let _ = std::fs::write(db.join("pasta.pid"), format!("{other}\n"));

        assert!(
            claimed_by_another_pasta(other, &a),
            "pod B's pasta.pid names this pid, so pod A must not claim it"
        );
        assert!(
            !claimed_by_another_pasta(other, &b),
            "a pod does not claim a pid against itself"
        );
        // And the decision built on it declines. This helper's `comm` is `sleep`, so the family
        // check would refuse it too; the assertion that carries the meaning is the pair above.
        assert_eq!(
            pasta_to_signal(&a, &da, other),
            None,
            "a pid another pod claims is never signalled"
        );
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&da);
        let _ = std::fs::remove_dir_all(&db);
    }

    #[test]
    fn a_recorded_pasta_start_time_rejects_a_recycled_pid() {
        let _g = crate::env_guard();
        let root = pods_root();
        if std::fs::create_dir_all(&root).is_err() {
            eprintln!("skip: no writable pods root");
            return;
        }
        let name = format!("ident-{}", std::process::id());
        let dir = root.join(&name);
        let _ = std::fs::remove_dir_all(&dir);
        if std::fs::create_dir_all(&dir).is_err() {
            eprintln!("skip: cannot build the fixture");
            return;
        }
        let me = std::process::id() as i32;
        let real = crate::registry::proc_starttime(me);

        // The recorded start-time matches: the pid IS the recorded process, and identity decides
        // without ever consulting `comm` - which for this test process does not say pasta.
        let _ = std::fs::write(dir.join(PASTA_ID), format!("{me}:{real}"));
        assert_eq!(recorded_pasta_identity(&dir), Some((me, real)));
        assert_eq!(
            pasta_to_signal(&name, &dir, me),
            Some(me),
            "identity confirmed by start-time is sufficient on its own"
        );

        // The same pid with a different start-time is a DIFFERENT process wearing a reused number.
        let _ = std::fs::write(dir.join(PASTA_ID), format!("{me}:{}", real.wrapping_add(1)));
        assert_eq!(
            pasta_to_signal(&name, &dir, me),
            None,
            "a start-time that does not match must never be signalled"
        );

        // A bare record with no start-time falls back, and the fallback refuses this pid because
        // its `comm` is not in the pasta family.
        let _ = std::fs::write(dir.join(PASTA_ID), format!("{me}"));
        assert_eq!(recorded_pasta_identity(&dir), None);
        assert_eq!(pasta_to_signal(&name, &dir, me), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pid_file_refuses_every_value_that_must_not_reach_kill() {
        let dir = std::env::temp_dir().join(format!("kern-pidfile-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("p");
        let read = |v: &str| {
            std::fs::write(&f, v).expect("write the pid file");
            read_pid_file(&f)
        };

        // `kill(0, ..)` signals the caller's own process group, `kill(-1, ..)` everything it may
        // signal. Neither may ever leave this function.
        for bad in [
            "0",
            "-1",
            "-999",
            "not-a-pid",
            "",
            "  ",
            "9999999999999999999999",
        ] {
            assert_eq!(read(bad), None, "{bad:?} must not be read as a pid");
        }
        // pid 1 is nonsense in a pod's pidfile, and must not be excused by the EPERM it would earn.
        assert_eq!(read("1"), None, "pid 1 must not be read as a pid");
        // KERN ITSELF. A clobbered pidfile naming the process doing the teardown would make it
        // SIGKILL itself, and this was the one value the pid-file battery did not cover.
        let me = std::process::id();
        assert_eq!(read(&me.to_string()), None, "our own pid must be refused");
        assert_eq!(
            read(&format!("{me}:12345")),
            None,
            "our own pid is refused in the pid:starttime form too"
        );

        // The forms that ARE pids, including the marker with its start-time half.
        assert_eq!(read("4242"), Some(4242));
        assert_eq!(read("4242:99887766"), Some(4242));
        assert_eq!(read(" 4242:99887766 \n"), Some(4242));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_holder_marker_carries_a_start_time_that_a_reused_pid_cannot_match() {
        let dir = std::env::temp_dir().join(format!("kern-holder-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        // No start-time: an older kern's marker, and there is nothing to verify against.
        std::fs::write(dir.join("holder"), "4242").expect("write");
        assert_eq!(recorded_holder_starttime(&dir), None);

        // With one, it is read back exactly. This is the value `holder_to_reap` compares against
        // `proc_starttime`, and it is the whole identity: the kernel assigns it, the process
        // cannot rewrite it, and whatever inherits the pid later has a different one. argv could
        // do none of those three, which is why three versions of a name check kept leaking.
        std::fs::write(dir.join("holder"), "4242:99887766").expect("write");
        assert_eq!(recorded_holder_starttime(&dir), Some(99887766));

        // Our own live pid with a WRONG start-time is a reused pid, not our holder.
        let me = std::process::id() as i32;
        let real = crate::registry::proc_starttime(me);
        assert_ne!(real, 0, "this test needs a readable /proc/self/stat");
        std::fs::write(dir.join("holder"), format!("{me}:{}", real.wrapping_add(1)))
            .expect("write");
        assert_ne!(
            recorded_holder_starttime(&dir),
            Some(crate::registry::proc_starttime(me)),
            "a mismatched start-time must not read as the same process"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn output_within_returns_a_fast_command_and_gives_up_on_a_wedged_one() {
        // The fast path must be untouched: the output still comes back, stderr included.
        let mut ok = std::process::Command::new("/bin/sh");
        ok.arg("-c")
            .arg("echo out; echo err >&2")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let got = output_within(&mut ok, std::time::Duration::from_secs(10))
            .expect("a command that exits immediately must return its output");
        assert!(got.status.success());
        assert_eq!(String::from_utf8_lossy(&got.stdout).trim(), "out");
        assert_eq!(String::from_utf8_lossy(&got.stderr).trim(), "err");

        // The wedged path: `Command::output` would wait forever here, which is what hung
        // `kern pod create`. Measured, not asserted from the clock alone: it must come back as a
        // timeout AND it must come back quickly.
        let start = std::time::Instant::now();
        let mut wedged = std::process::Command::new("/bin/sh");
        wedged
            .arg("-c")
            .arg("sleep 60")
            .process_group(0)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let err = output_within(&mut wedged, std::time::Duration::from_millis(300))
            .expect_err("a command that never returns must not be waited on forever");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "it gave up, but only after {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn network_sentence_does_not_blame_a_refusal_that_never_happened() {
        // THE ARM THAT WAS MISSING, found by a later pass reading the four arms rather
        // than running anything. `resolv.conf` is written only after pasta has already started, so
        // "pasta is not alive AND its resolv.conf exists" means it came up and later died: crashed,
        // OOM-killed, or caught by a racing teardown. It used to fall into the "installed but not
        // running" arm, which tells the reader `pod create` explains why it refused. Nothing
        // refused, create succeeded, and no such line was ever printed, so the message sent the
        // reader after an explanation that does not exist. Same shape as #6's symptom, one arm
        // over, in the function written to fix #6.
        let died = network_sentence(false, true, true);
        assert!(
            !died.contains("refused"),
            "a pasta that started and died was never refused: {died}"
        );
        assert!(
            !died.contains("install"),
            "it is installed, and #6 was exactly this wrong remedy: {died}"
        );
        assert!(died.contains("has since exited"), "{died}");
        // `installed` must not change that verdict: the resolv.conf already settled it.
        assert_eq!(died, network_sentence(false, true, false));

        // The refusal arm keeps its sentence, and only for the state that produced it.
        let refused = network_sentence(false, false, true);
        assert!(refused.contains("says why it refused"), "{refused}");
        assert!(!refused.contains("install `passt`"), "{refused}");

        // Genuinely absent pasta is the only arm that may say "install".
        let absent = network_sentence(false, false, false);
        assert!(absent.contains("install `passt`"), "{absent}");

        // The two healthy arms are distinct, and only the fully-healthy one claims the internet.
        let up = network_sentence(true, true, false);
        let nodns = network_sentence(true, false, false);
        assert!(up.contains("outbound to the internet"), "{up}");
        assert!(nodns.contains("cannot resolve"), "{nodns}");
        assert_ne!(up, nodns);

        // All five reachable states say five different things: the collapse into two is what
        // shipped as #6, so distinctness is the property under test, not the wording.
        let all = [died, refused, absent, up, nodns];
        for (i, a) in all.iter().enumerate() {
            for b in all.iter().skip(i + 1) {
                assert_ne!(a, b, "two states share a sentence");
            }
        }
    }

    #[test]
    fn pasta_comm_matches_isa_variants_not_strangers() {
        // Regression: the teardown once compared `comm == "pasta"` and never matched the real
        // `pasta.avx2`, so the NAT daemon leaked on every `pod rm` / `compose down`.
        for ok in [
            "pasta",
            "passt",
            "pasta.avx2",
            "passt.avx512",
            "pasta.avx2\n".trim(),
        ] {
            assert!(is_pasta_comm(ok), "{ok} should match the pasta family");
        }
        // A shared PREFIX is not membership of the family, and the teardown now signals a recorded
        // pid whether or not the holder is still alive, so a name that merely starts with `pasta`
        // must not be enough. `pastafarian` was named by a later pass; the rest are the same
        // shape. The variant separator is always `.`, so anything else after the base is a stranger.
        for no in [
            "bash",
            "sleep",
            "kern",
            "past",
            "asta",
            "",
            "pas",
            "pastafarian",
            "passthrough",
            "pasta_helper",
            "pasta-avx2",
            "pastad",
        ] {
            assert!(!is_pasta_comm(no), "{no} must NOT match");
        }
    }

    #[test]
    fn pasta_argv_disables_automatic_port_mapping() {
        // REGRESSION GUARD for a runtime silent partial failure: pasta defaults `-t/-u/-T/-U` to
        // `auto`, and `-t auto` periodically binds host-bound ports INSIDE the pod net ns. Since kern's
        // own forwarder binds the host side of every `-p`, pasta would steal the published port from
        // the service ~1-2 s after start (measured: bind at >=2 s always got EADDRINUSE) while
        // `compose up` still reported success. All four MUST stay explicitly `none`.
        // BOTH modes, because the retry path in `setup_outbound` builds this argv too and a guard
        // that covers only the first attempt stops covering the run that a Fedora host actually gets.
        for watch_netns in [true, false] {
            let argv = pasta_args(
                std::path::Path::new("/run/user/1000/kern/pods/demo"),
                4242,
                watch_netns,
                PASTA_IF_ALONE,
            );
            let flat: Vec<String> = argv
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            for dir_flag in ["-t", "-u", "-T", "-U"] {
                let at = flat.iter().position(|a| a == dir_flag);
                let Some(at) = at else {
                    panic!("pasta argv must pin {dir_flag} explicitly, got {flat:?}");
                };
                assert_eq!(
                    flat.get(at + 1).map(String::as_str),
                    Some("none"),
                    "{dir_flag} must be 'none' (pasta's default is 'auto', which steals published \
                     ports); watch_netns={watch_netns}"
                );
            }
            // The rest of the contract the teardown and egress depend on.
            assert!(flat.contains(&"--config-net".to_string()), "NAT'd egress");
            let pidfile = flat
                .iter()
                .position(|a| a == "-P")
                .and_then(|i| flat.get(i + 1));
            assert_eq!(
                pidfile.map(String::as_str),
                Some("/run/user/1000/kern/pods/demo/pasta.pid"),
                "teardown reads this exact path to kill pasta"
            );
            let ns = flat
                .iter()
                .position(|a| a == "--netns")
                .and_then(|i| flat.get(i + 1));
            assert_eq!(ns.map(String::as_str), Some("/proc/4242/ns/net"));
            let us = flat
                .iter()
                .position(|a| a == "--userns")
                .and_then(|i| flat.get(i + 1));
            assert_eq!(us.map(String::as_str), Some("/proc/4242/ns/user"));
        }
    }

    /// The holder is identified by argv POSITION, because the answer decides a `SIGKILL`.
    ///
    /// `teardown` reaps a live holder whose netns inode could not be checked, which is the case that
    /// leaked one process per pod; this is what says the process is kern's own. The first version
    /// asked only whether ANY argument equalled the marker, and this test is what showed that
    /// `kern box x -- echo __pod-holder` satisfies it: a whole argument, belonging to the workload.
    #[test]
    fn holder_is_identified_by_argv_position_not_by_presence() {
        let cmd = |args: &[&str]| {
            let mut v = Vec::new();
            for a in args {
                v.extend_from_slice(a.as_bytes());
                v.push(0);
            }
            v
        };
        // The real thing, however kern was installed.
        assert!(cmdline_is_holder(&cmd(&[
            "/usr/local/bin/kern",
            "__pod-holder"
        ])));
        assert!(cmdline_is_holder(&cmd(&["kern", "__pod-holder"])));
        assert!(cmdline_is_holder(&cmd(&[
            "./target/debug/kern",
            "__pod-holder"
        ])));
        // A holder carries nothing after the marker today; a future flag must not unmake it one.
        assert!(cmdline_is_holder(&cmd(&["kern", "__pod-holder", "--x"])));

        for argv in [
            // THE ONE THAT BROKE THE FIRST VERSION: the marker is the WORKLOAD's own argument.
            vec!["kern", "box", "x", "--", "echo", "__pod-holder"],
            // argv[1] is right and the program is not kern.
            vec!["grep", "__pod-holder", "/proc/1/cmdline"],
            vec!["/usr/bin/pkill", "__pod-holder"],
            // kern, and any other subcommand.
            vec!["kern", "box", "app"],
            vec!["kern", "ps"],
            vec!["kern"],
            // Substrings, which the token split already rejected and must keep rejecting.
            vec!["kern", "--flag=__pod-holder"],
            vec!["kern", "__pod-holder-ish"],
            vec!["kern", "x__pod-holder"],
            // A binary whose name merely ends with or extends kern.
            vec!["/usr/bin/mykern", "__pod-holder"],
            vec!["kernel", "__pod-holder"],
        ] {
            assert!(
                !cmdline_is_holder(&cmd(&argv)),
                "{argv:?} must not read as the pod holder"
            );
        }
        // Degenerate inputs: empty, only separators, and a buffer with no separator at all.
        assert!(!cmdline_is_holder(b""));
        assert!(!cmdline_is_holder(b"\0\0\0"));
        assert!(!cmdline_is_holder(b"__pod-holder"));
        assert!(!cmdline_is_holder(b"kern"));

        // OUR OWN FILE NAME COUNTS, whatever it happens to be, and under `cargo test` that is the
        // test binary rather than `kern` - which is exactly the point. `create` spawns the holder
        // with `current_exe()`, so argv[0] is the installed file's name, and comparing only against
        // the literal was a guess about how kern is installed. Measured with the binary copied to
        // `getkern`: the holder survived `pod rm` whenever its netns inode could not be read.
        if let Some(me) = self_exe_file_name() {
            let mut argv = me.clone();
            argv.push(0);
            argv.extend_from_slice(HOLDER_ARGV.as_bytes());
            assert!(
                cmdline_is_holder(&argv),
                "a holder started by THIS binary must be recognised as one"
            );
            // The marker is still required: the name alone must not be enough.
            assert!(!cmdline_is_holder(&me));
        }
    }

    /// `--no-netns-quit` appears on the RETRY and never on the first attempt, and the retry is
    /// entered only for the one refusal it removes.
    ///
    /// The flag has a cost (pasta stops reaping itself when the namespace goes), so a build that
    /// passed it unconditionally would leak a pasta on every host, not only the ones that need it.
    /// The two directions are asserted separately because "present when needed" and "absent
    /// otherwise" are two claims, and the defect that motivated all of this was one condition
    /// standing in for two.
    /// The name of pasta's tap is DECLARED by kern in both namespaces, and differs from the veth's.
    ///
    /// MEASURED, and this test exists because the failure was invisible on the machine that wrote the
    /// feature. `--config-net` alone lets pasta name the namespace interface after the HOST's template
    /// interface: `wlp4s0` on the laptop this was developed on, `eth0` on WSL2 and on most cloud VMs.
    /// A bridge member already HAS an `eth0` (the veth, renamed for the workload), so on those hosts
    /// pasta died with `TUNSETIFF failed: Invalid argument` and every service in a multi-service stack
    /// came up with peers and no internet, while the same file on v0.9.32 (one shared namespace, no
    /// veth) had outbound. A later pass measured it on WSL2; forcing the bridge constant to
    /// "eth0" reproduced it on ordinary Linux, word for word.
    ///
    /// The assertions are on the RELATIONSHIPS, never on the strings. Pinning "kern0" would pass just
    /// as well with both names set to the same value, which is the defect; and pinning only the bridge
    /// case would let the OTHER namespace go back to whatever the host's NIC is called, which is the
    /// lottery this replaced.
    /// A host on systemd-resolved's stub gives the box the stub's REAL upstreams, not a public
    /// resolver: the stub file has nothing a namespace can use, the upstream file does.
    /// The host's search domains are the box's, as Docker's container gets them; the last line
    /// wins, a comment ends it, the root and a name no resolver accepts are dropped.
    #[test]
    fn the_hosts_search_domains_are_read_as_the_resolver_reads_them() {
        let stub =
            "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch homenet.telecomitalia.it\n";
        assert_eq!(
            search_domains_in(stub),
            vec!["homenet.telecomitalia.it".to_string()]
        );
        assert_eq!(
            search_domains_in("domain old.lan\nsearch a.lan b.lan a.lan # x\n"),
            vec!["a.lan".to_string(), "b.lan".to_string()]
        );
        assert!(search_domains_in("search .\n").is_empty());
        assert_eq!(
            search_domains_in("search ok.lan bad$name x\n"),
            vec!["ok.lan".to_string(), "x".to_string()]
        );
        assert!(search_domains_in("nameserver 1.1.1.1\n").is_empty());
    }

    #[test]
    fn a_stub_hosts_upstreams_are_the_boxs_resolvers() {
        let stub = "# This is /run/systemd/resolve/stub-resolv.conf\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan\n";
        assert!(nameservers_in(stub).is_empty());
        let upstream = "# This is /run/systemd/resolve/resolv.conf\nnameserver 192.168.1.1\nnameserver fe80::1%wlp4s0\nnameserver 2001:4860:4860::8888\nnameserver 192.168.1.1\nsearch lan\n";
        // Scoped link-local dropped (glibc would drop it silently), duplicates once, order kept.
        assert_eq!(
            nameservers_in(upstream),
            vec![
                "192.168.1.1".to_string(),
                "2001:4860:4860::8888".to_string()
            ]
        );
        // Loopback in either family is the box's own, never the host's.
        assert!(nameservers_in("nameserver ::1\nnameserver 127.0.0.1\n").is_empty());
        assert_eq!(
            nameservers_in("nameserver 172.25.160.1 # wsl\n"),
            vec!["172.25.160.1".to_string()]
        );
    }

    /// ⛔ A box in a pod must not reach the host's loopback through pasta's gateway.
    ///
    /// MEASURED on this desktop before the fix: a canary bound to `127.0.0.1` on the host answered a
    /// box connecting to the gateway `192.168.1.1`, because `--config-net` copied the host's gateway
    /// and pasta mapped it to the host's loopback. The argv must turn the mapping off AND give the
    /// box its own network, since `--no-map-gw` on the copied address leaves the host unreachable and
    /// a gateway resolver dead (measured too).
    #[test]
    fn pasta_never_maps_the_gateway_to_the_hosts_loopback() {
        let dir = std::path::Path::new("/run/user/1000/kern/pods/demo");
        for as_root in [false, true] {
            let a: Vec<String> =
                pasta_args_for(dir, 4242, true, PASTA_IF_ALONE, as_root, [10, 0, 2])
                    .iter()
                    .map(|x| x.to_string_lossy().into_owned())
                    .collect();
            assert!(a.iter().any(|x| x == "--no-map-gw"), "{a:?}");
            let val = |flag: &str| {
                let i = a.iter().position(|x| x == flag)?;
                a.get(i + 1).cloned()
            };
            assert_eq!(val("-a").as_deref(), Some("10.0.2.15"), "{a:?}");
            assert_eq!(val("-n").as_deref(), Some("24"), "{a:?}");
            assert_eq!(val("-g").as_deref(), Some("10.0.2.2"), "{a:?}");
            // The forward existed for a gateway that was the host's resolver; that gateway is gone.
            assert!(!a.iter().any(|x| x == "--dns-forward"), "{a:?}");
        }
    }

    /// The box's network is one no route of the host's OR of the namespace's own overlaps. A host
    /// that is itself a slirp guest routes `10.0.2.0/24`, and a bridge member may sit on a compose
    /// subnet; either would hide that slice of the network from the box.
    #[test]
    fn the_boxs_network_avoids_every_route_it_would_shadow() {
        let head =
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n";
        // 192.168.1.0/24 plus a default route, which overlaps everything and must not count.
        let desktop = format!(
            "{head}wlp4s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
             wlp4s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"
        );
        assert_eq!(pasta_guest_net(std::slice::from_ref(&desktop)), [10, 0, 2]);
        assert_eq!(pasta_guest_net(&[]), [10, 0, 2]);
        // A VirtualBox guest: 10.0.2.0/24 is the host's own LAN.
        let slirp = format!("{head}eth0\t0002000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n");
        assert_eq!(pasta_guest_net(std::slice::from_ref(&slirp)), [10, 177, 2]);
        // ... and the namespace's own table holds a bridge on 10.0.0.0/8: both 10.x candidates go.
        let bridge = format!("{head}eth0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n");
        assert_eq!(pasta_guest_net(&[slirp, bridge]), [172, 31, 254]);
        // Every candidate taken: the first, never the host's address back.
        let all = format!(
            "{head}eth0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n\
             eth1\t00000080\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n"
        );
        assert_eq!(pasta_guest_net(&[all]), [10, 0, 2]);
    }

    /// ⛔ STARTED BY ROOT, pasta must be told to stay root or it becomes `nobody` and cannot enter
    /// the holder's namespaces (measured in the field: every box on a WSL2 guest run as root had no
    /// outbound). A non-root caller's argv is unchanged.
    #[test]
    fn pasta_stays_root_only_when_kern_runs_as_root() {
        let dir = std::path::Path::new("/tmp/kern-pasta-runas");
        let has_runas = |as_root: bool| {
            let a = pasta_args_for(dir, 4242, true, PASTA_IF_ALONE, as_root, [10, 0, 2]);
            a.windows(2).any(|w| w[0] == "--runas" && w[1] == "0")
        };
        assert!(has_runas(true));
        assert!(!has_runas(false));
        // And before the namespaces it must open, which are the last arguments.
        let a = pasta_args_for(dir, 4242, true, PASTA_IF_ALONE, true, [10, 0, 2]);
        let runas = a.iter().position(|x| x == "--runas").expect("runas");
        let userns = a.iter().position(|x| x == "--userns").expect("userns");
        assert!(runas < userns);
    }

    #[test]
    fn pastas_tap_is_named_by_kern_and_never_like_the_bridge_veth() {
        let dir = std::path::Path::new("/run/user/1000/kern/pods/demo");
        let named = |ns_ifname: &str| {
            let argv = pasta_args(dir, 4242, true, ns_ifname);
            let i = argv
                .iter()
                .position(|a| a == "-I")
                .expect("kern must NAME the interface, or pasta copies the host NIC's name");
            argv.get(i + 1)
                .expect("-I with no name")
                .to_string_lossy()
                .into_owned()
        };
        // Both call sites declare a name, and the name they declare is the one that travels.
        assert_eq!(named(PASTA_IF_ALONE), PASTA_IF_ALONE);
        assert_eq!(named(PASTA_IF_ON_BRIDGE), PASTA_IF_ON_BRIDGE);
        // On the bridge it cannot be the veth's name. That collision is TUNSETIFF EINVAL, and a whole
        // platform with no outbound.
        assert_ne!(PASTA_IF_ON_BRIDGE, "eth0");
        assert_ne!(PASTA_IF_ON_BRIDGE, PASTA_IF_ALONE);
        // Alone in a namespace it SHOULD be the ordinary name: nothing is holding it, and a workload
        // that looks for `eth0` finds it on every host instead of on some of them.
        assert_eq!(PASTA_IF_ALONE, "eth0");
        for n in [PASTA_IF_ALONE, PASTA_IF_ON_BRIDGE] {
            assert!(
                !n.is_empty() && n.len() < 16,
                "a name the kernel will take: {n:?}"
            );
        }
    }

    #[test]
    fn no_netns_quit_is_the_retry_only_and_matches_only_its_own_refusal() {
        let dir = std::path::Path::new("/run/user/1000/kern/pods/demo");
        let has = |watch: bool| {
            pasta_args(dir, 4242, watch, PASTA_IF_ALONE)
                .iter()
                .any(|a| a == "--no-netns-quit")
        };
        assert!(
            !has(true),
            "the first attempt must keep pasta's netns watch"
        );
        assert!(has(false), "the retry must drop it, or the refusal recurs");

        // pasta's own string for the open that the flag elides, as reported in #6.
        assert!(is_netns_dir_denial(
            "netns dir open: Permission denied, exiting"
        ));
        // Every other failure must fail once, with its own message, and never be retried behind a
        // second attempt that changed an unrelated variable. These are real pasta stderr lines.
        for other in [
            "Couldn't open user namespace /proc/1/ns/user: Permission denied",
            "Could not open /proc/self/uid_map: Permission denied",
            "TUNSETIFF failed: Device or resource busy",
            "No routable interface for IPv6: IPv6 is disabled",
            "",
        ] {
            assert!(
                !is_netns_dir_denial(other),
                "{other:?} must not trigger the netns-watch retry"
            );
        }
    }

    #[test]
    fn starter_alive_false_for_dead_or_absent() {
        // A cleaned-up temp dir with no `starting` marker → not alive.
        let dir = std::env::temp_dir().join(format!("kern-pod-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        assert!(!starter_alive(&dir), "no marker → not alive");
        // A marker naming an impossible pid → not alive (kill(pid,0) fails).
        std::fs::write(dir.join("starting"), "2147483646").unwrap();
        assert!(!starter_alive(&dir), "dead/absent pid → not alive");
        // Our own live pid, bare (back-compat marker) → alive.
        let me = std::process::id();
        std::fs::write(dir.join("starting"), me.to_string()).unwrap();
        assert!(starter_alive(&dir), "our live bare pid → alive");
        // `pid:starttime` with the CORRECT start-time → alive (the winner's real marker).
        let st = crate::registry::proc_starttime(me as i32);
        std::fs::write(dir.join("starting"), format!("{me}:{st}")).unwrap();
        assert!(
            starter_alive(&dir),
            "live pid + matching start-time → alive"
        );
        // Same live pid but a WRONG start-time → treated as a reused pid → not a live starter.
        std::fs::write(dir.join("starting"), format!("{me}:{}", st.wrapping_add(1))).unwrap();
        assert!(
            !starter_alive(&dir),
            "start-time mismatch → reused pid → not alive"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod nat_sweep_tests {
    use super::pidfile_path_is_kerns;

    /// THE SWEEP'S OWNERSHIP TEST, WHICH DECIDES WHETHER A PROCESS GETS A SIGNAL.
    ///
    /// `sweep_orphan_nats` scans `/proc` and terminates what it finds, so the cost of a false
    /// positive is signalling something that is not kern's. This predicate is one of the three
    /// conditions that guard it (the others: the binary is `pasta`, and the namespace it watches no
    /// longer exists), and it is the only one that can be got wrong by being too generous.
    ///
    /// THE NEGATIVES ARE THE POINT. A path that merely mentions kern, a pidfile of another program
    /// under a kern directory, and a kern-shaped path that is not a NAT must all be refused.
    #[test]
    fn only_a_kern_nat_pidfile_is_recognised_as_ours() {
        for good in [
            "/run/user/1000/kern/pods/proj-abc123/pasta.pid",
            "/tmp/harness/kern/pods/tmp-1/pasta.pid",
            "/run/user/1000/kern/relays/proj-abc123/outbound/web/pasta.pid",
            "/var/tmp/x/kern/relays/s/outbound/db/pasta.pid",
        ] {
            assert!(pidfile_path_is_kerns(good), "{good} is one of ours");
        }
        for bad in [
            // Not a NAT pidfile at all.
            "/run/user/1000/kern/pods/proj/holder",
            "/run/user/1000/kern/pods/proj/pasta.id",
            // A pasta someone else runs, wherever it keeps its pidfile.
            "/run/user/1000/pasta.pid",
            "/home/alex/pasta.pid",
            "/tmp/pasta.pid",
            // Under a kern directory but not in a subtree kern puts NAT state in: the shape has to
            // match, not merely the word.
            "/run/user/1000/kern/scratch/box/pasta.pid",
            "/run/user/1000/kern/logs/pasta.pid",
            // A relays path with no `outbound/`: that tree holds the relay plan, not a NAT.
            "/run/user/1000/kern/relays/proj/pasta.pid",
            // The word appears, the shape does not.
            "/home/alex/my-kern-notes/pasta.pid",
            "",
        ] {
            assert!(!pidfile_path_is_kerns(bad), "{bad} must NOT be signalled");
        }
    }
}
