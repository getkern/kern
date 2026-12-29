//! Keeping a box alive, and taking it down: the parts that outlive one verb.
//!
//! A SUPPORT module. `start` arms the timeout and the health checker, `inspect` stops and freezes,
//! `system` reaps what is left, `compose` reads a health state to decide a dependency, and all of
//! them need the same primitives, so they live here and the parent re-exports them.
//!
//! Contents: the detached fork and its stop path, the foreground timeout watchdog, the graceful kill
//! (TERM, grace, KILL) with its zombie-aware exit reading, the health checker and its config, the
//! freeze guard that thaws on a fatal signal, and the reaper that keeps a supervisor from collecting
//! zombies.

use super::*;

/// Fork a health-checker for a detached box: every `interval` s it runs the probe (a shell string
/// through `/bin/sh -c`, or an argv exec'd directly - whichever form the check was written in)
/// inside the box and records `healthy`/`unhealthy` in the registry health sidecar
/// (shown by `kern ps`). It re-reads the box's PID 1 each round, so it follows `--restart`s.
/// Returns the checker's pid.
pub(crate) fn spawn_health_checker(name: String, pid: i32, hc: OwnedHealth) -> Option<i32> {
    // `Option`, not a bare pid, for the reason `fork_detached` spells out: this returned -1 on a
    // failed fork and the teardown passed it to `kill`.
    let child = unsafe { libc::fork() };
    if child > 0 {
        return Some(child);
    }
    if child < 0 {
        return None;
    }
    // CHILD: die with the launcher. Without this a SIGKILL'd parent (which skips every teardown,
    // including `stop_health_checker`) left this loop probing a box that no longer exists, forever -
    // measured: one orphan per SIGKILL, and the box itself does not leak because it already carries
    // the same link. The box's PDEATHSIG is set for exactly this reason; the checker had no such
    // guard because it only ever ran under a supervisor that stopped it explicitly.
    //
    // The prctl has a well-known race: if the parent dies between the `fork` and here, the signal has
    // already been delivered to nobody. Re-reading `getppid` after arming closes it - a changed
    // parent means we were reparented, so there is nothing left to probe for.
    //
    // Safe on BOTH launch paths: `box_run`'s only scope re-exec happens before either fork site, so
    // this process's parent keeps its pid for as long as the box lives.
    let launcher = unsafe { libc::getppid() };
    arm_pdeathsig();
    if unsafe { libc::getppid() } != launcher {
        unsafe { libc::_exit(0) };
    }
    // Shed inherited fds (the detached box's readiness pipe would otherwise hang `box -d`), then
    // quiet stdio so probe output doesn't land in the box log.
    kern_isolation::shed_inherited_fds(-1);
    detach_stdio(None, crate::commands::boxlog::LogCap::default());
    // PIN THE LAUNCHER'S PID, read here while it is provably still our parent. `pid` is this
    // checker's only handle on its box: every round resolves the box through it, and a pid is a
    // number the kernel may hand to someone else once its owner is gone. See `pid_is_still`.
    let launcher_start = registry::proc_starttime(pid);
    registry::set_health(&name, pid, "starting");
    // THE FORM THE CHECK WAS WRITTEN IN DECIDES THIS, not a fixed `/bin/sh -c`. It used to be the
    // latter: every probe, whatever its form, was wrapped in a shell. An image with no shell
    // (PostgREST, distroless, `FROM scratch`) failed every probe with `execvp: No such file or
    // directory` and was reported unhealthy while it answered perfectly - and the exec form is
    // exactly what such an image writes, which is how the wrapper broke the case it was needed for.
    let probe = hc.probe.argv();
    let mut elapsed_ms = 0u64; // milliseconds since the checker started
    let mut fails = 0u32; // consecutive failures
    let mut acted = false; // acted on the *current* unhealthy episode (reset when healthy again)
    let mut first = true;
    // The name we ourselves last wrote a status under, so the terminal state below never has to
    // ask the pid (which, at the moment we need it, has stopped being ours).
    let mut last_name = name.clone();
    loop {
        // The FIRST probe runs after a short fixed delay, NOT after a full `interval`: a dependent box
        // gated on `service_healthy` should start as soon as the dependency is actually ready, not wait
        // a whole interval for the first check. A service that boots in 50 ms was being held ~1 s just
        // because `interval: 1s` slept before the first probe - a needless bottleneck in a `depends_on:
        // condition: service_healthy` stack. Subsequent probes use the real interval.
        if first {
            unsafe { libc::usleep(100_000) }; // 100 ms - let the process exec before the first probe
            first = false;
        } else {
            // INSIDE THE START PERIOD, THE START INTERVAL GOVERNS. Docker 25+ splits the two: a
            // database that declares `Interval 300s, StartPeriod 300s, StartInterval 5s` is probed
            // every 5 s while it boots and every 300 s afterwards. Reading only `Interval` made the
            // FIRST probe land 300 s in, so a database ready in ten seconds reported `starting` for
            // five minutes and every `depends_on: condition: service_healthy` waited with it.
            // `0` is "the image said nothing", which keeps the previous behaviour exactly.
            // IN MILLISECONDS: `interval: 500ms` probed every 30 s when this slept whole seconds
            // (MEASURED, a service healthy at 1.5 s gated its dependent for 30.4 s; Docker 2.4 s).
            let wait_ms =
                if hc.start_interval_ms > 0 && elapsed_ms < hc.start_period.saturating_mul(1000) {
                    hc.start_interval_ms
                } else {
                    hc.interval_ms
                };
            std::thread::sleep(std::time::Duration::from_millis(wait_ms));
            elapsed_ms = elapsed_ms.saturating_add(wait_ms);
        }
        // The box may have been `kern rename`d since we started: resolve its CURRENT name by pid so we
        // follow the rename instead of writing health under (and looking up) the stale original name.
        // `name_for_pid` is a readdir + filename match (no per-entry file reads), far cheaper than a
        // `list()`. Then `find(cur)` opens ONLY this box's entry - a full `list()` per interval per
        // checker would be O(N²) steady-state across N checkers.
        // OUR LAUNCHER, OR NOBODY. Asked before the pid is used for anything: once it is gone there
        // is no box to check, and a recycled pid would make every lookup below answer about someone
        // else's box - including `set_health`, which would then be writing a health status onto a
        // stranger. Exiting is the whole of the correct behaviour here, and it does not depend on
        // PDEATHSIG having been prompt.
        //
        // IT SAYS SO ON THE WAY OUT, because this is the one guard in the checker whose failure is
        // QUIET. A false match keeps probing a stranger and is loud in its own way; a false mismatch
        // stops checking a LIVE box, and `healthy` means "healthy as of the last check" with nothing
        // in the record saying when that was. A frozen status is indistinguishable from a box that
        // keeps answering the same way, so the exit writes a terminal state rather than leaving the
        // reader to infer one from a timestamp nobody displays.
        //
        // Under `last_name`, never a name resolved from the pid: we have just proved that pid is no
        // longer ours, so anything it resolves to belongs to someone else, and the record we may
        // write is the one we ourselves last wrote.
        if !registry::pid_is_still(pid, launcher_start) {
            // AN UPDATE, NEVER A RESURRECTION. `kern stop` clears the health sidecar from a DIFFERENT
            // process, so a checker that wakes after that clear would otherwise recreate a record for
            // a box that is gone, and nothing sweeps the health directory. Writing only over a record
            // that is still there keeps the terminal state to the case it is for: a checker that
            // outlived its launcher while the record still exists.
            note_checker_gave_up(&last_name, pid);
            unsafe { libc::_exit(0) };
        }
        let cur = registry::name_for_pid(pid).unwrap_or_else(|| name.clone());
        last_name = cur.clone();
        let entry = registry::find(&cur);
        // Through `live_pid1`, never the raw field: this runs on a TIMER, so it is the one consumer
        // that re-reads the recorded pid over and over while the box may be dying underneath it. A pid
        // recycled between two rounds would otherwise send the probe into a stranger's namespaces.
        // Unresolvable reads as "no init yet" - the box is `starting`, which is what the window means.
        let pid1 = entry.as_ref().and_then(registry::Instance::live_pid1);
        let status = if let Some(pid1) = pid1 {
            // Probe under the box's RECORDED seccomp mode, read from the same entry as `pid1`, so the
            // probe's filter matches PID 1 by construction - not by the assumption that the checker's
            // environment still equals the box's creation environment.
            let mode = entry.as_ref().map(|b| b.seccomp_mode).unwrap_or_default();
            // Re-read every round, from the SAME name the pid resolved to: a box that was recreated
            // under this name has a different environment, and a cached one would probe the new box
            // with the old box's `PATH`.
            let box_env = registry::box_env(&cur, pid);
            // The box's own workdir, from the SAME entry as `pid1` and re-read every round, so a
            // box recreated under this name is probed where IT runs rather than where its
            // predecessor did. Empty means the box named none, which is `/` and needs no request.
            let wd = entry
                .as_ref()
                .map(|b| b.workdir.as_str())
                .filter(|w| !w.is_empty());
            // The workload's own uid/gid and groups, re-read every round from the SAME entry as
            // `pid1`, so a box recreated under this name is probed as ITSELF.
            let who = entry.as_ref().and_then(|b| b.run_as);
            let sgids: Vec<u32> = entry
                .as_ref()
                .map(|b| b.extra_gids.clone())
                .unwrap_or_default();
            // The box's write allowlist, from the SAME entry and re-read every round for the same
            // reason: a box recreated under this name confines its writes to ITS paths, not its
            // predecessor's. Stored comma-joined; empty means the box passed no `--landlock-rw`.
            let ll: Vec<String> = entry
                .as_ref()
                .map(|b| {
                    b.landlock_rw
                        .split(',')
                        .filter(|p| !p.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            // The box's verdict for a denied syscall, as its filter: the probe is killed where the
            // workload would be, and refused with EPERM where it would be.
            kern_isolation::set_seccomp_deny_kills(registry::box_seccomp_kills(&cur, pid));
            kern_isolation::set_seccomp_nested_userns(registry::box_seccomp_userns(&cur, pid));
            // And its extra denials. Set once per process: the probe loop runs in one sidecar
            // for one box, so the second round finds the same list already in place.
            let extra = registry::box_seccomp_extra(&cur, pid);
            if !extra.is_empty() && kern_isolation::seccomp_extra_deny_names().is_empty() {
                let _ = kern_isolation::set_seccomp_extra_deny(&extra);
            }
            let ok = run_probe(
                pid1,
                &probe,
                &ProbeAs {
                    env: &box_env,
                    timeout: hc.timeout,
                    seccomp_mode: mode,
                    workdir: wd,
                    run_as: who,
                    extra_gids: &sgids,
                    keep_groups: entry.as_ref().is_some_and(|b| b.keep_groups),
                    landlock_rw: &ll,
                },
            );
            if ok {
                fails = 0;
                acted = false;
                "healthy"
            } else {
                fails = fails.saturating_add(1);
                // During the start-period grace, a failure keeps the box "starting" (Docker
                // semantics - a slow-booting service isn't flapped to unhealthy). After it, a box is
                // "unhealthy" only once `retries` checks have failed in a row; until then hold
                // "starting" so a single blip doesn't trip an orchestrator.
                if elapsed_ms <= hc.start_period.saturating_mul(1000) || fails < hc.retries {
                    "starting"
                } else {
                    "unhealthy"
                }
            }
        } else {
            "starting"
        };
        registry::set_health(&cur, pid, status);
        // `--health-action`: when the box first turns unhealthy, act once (not every interval).
        if status == "unhealthy" && !acted {
            acted = true;
            match hc.action {
                HealthAction::None => {}
                // Restart: kill box PID 1 so the supervisor's on-failure policy re-runs it. Two
                // separate guards, because they answer different questions. `live_pid1` (above) says
                // the NUMBER is still the process we registered - a pidfd cannot say that, since it
                // faithfully pins whoever holds the pid at the moment of the open, stranger included.
                // The pidfd then closes the remaining TOCTOU between that instant and the signal.
                // Falls back to `kill` on kernels < 5.3.
                HealthAction::Restart => {
                    if let Some(pid1) = pid1 {
                        let pin = crate::pidfd::PidFd::open(pid1);
                        unsafe {
                            signal_box(crate::pidfd::PidFd::raw_of(&pin), pid1, libc::SIGKILL)
                        };
                    }
                }
                // Stop: tear the whole box down (a detached stopper that has escaped this checker's
                // process group, so the group-kill can't cut its own cleanup short), then exit - the
                // box is going away, so there's nothing left to check.
                HealthAction::Stop => {
                    spawn_detached_stop(name.clone());
                    unsafe { libc::_exit(0) };
                }
            }
        }
    }
}

/// Fork a child that has left the caller's process group (`setsid`), with inherited fds shed and
/// stdio detached - the common prologue of the detached stop/timeout helpers. Returns the child pid
/// to the parent and `None` to the child (which then runs its body and `_exit`s). Escaping the group
/// matters because these children call `stop()`, which group-kills the box; an in-group caller would
/// otherwise be cut down mid-cleanup.
pub(crate) enum Forked {
    /// The parent, holding the child's pid. Always `> 0`.
    Parent(i32),
    /// The child: run the body and `_exit`.
    Child,
    /// `fork` failed. Nothing was created, so there is nothing to run and nothing to signal.
    Failed,
}

pub(crate) fn fork_detached() -> Forked {
    // THREE STATES, NOT TWO, AND THE THIRD IS THE WHOLE POINT. This returned `Option<i32>` with
    // `child != 0` deciding, so a FAILED fork (-1) came back as `Some(-1)` and the caller handed that
    // to `libc::kill`. `kill(-1, sig)` signals EVERY process the caller may signal, which for a normal
    // user is their entire session, and the trigger is precisely the moment a fork fails: `EAGAIN`
    // under `RLIMIT_NPROC` or memory pressure, i.e. a host already running many boxes.
    //
    // `Option` could not express it: `None` already means "you are the child, run the body", so
    // reporting failure that way would have made the PARENT run the watchdog and never return.
    let child = unsafe { libc::fork() };
    if child > 0 {
        return Forked::Parent(child);
    }
    if child < 0 {
        return Forked::Failed;
    }
    unsafe { libc::setsid() };
    kern_isolation::shed_inherited_fds(-1);
    detach_stdio(None, crate::commands::boxlog::LogCap::default());
    Forked::Child
}

/// Signal a helper this module forked, and never anything else.
///
/// A guard on the pid, not on the caller's discipline: `kill(0, sig)` hits the caller's whole process
/// group and `kill(-1, sig)` hits every process the user owns, so a pid that is not strictly positive
/// is never a pid to signal. Returns whether the signal was delivered.
pub(crate) fn signal_helper(pid: i32, sig: libc::c_int) -> bool {
    if pid <= 0 {
        return false;
    }
    unsafe { libc::kill(pid, sig) == 0 }
}

pub(crate) fn spawn_detached_stop(name: String) {
    match fork_detached() {
        // The parent is done, and a failed fork means the stop simply does not happen here: this is a
        // best-effort helper, and the alternative (running the body in the caller) would block it.
        Forked::Parent(_) | Forked::Failed => return,
        Forked::Child => {}
    }
    let _ = stop(std::slice::from_ref(&name), false);
    unsafe { libc::_exit(0) };
}

/// Fork a watchdog for a **foreground** `--timeout N`, returning `(watchdog_pid, write_fd)`. The
/// watchdog is created in the caller's (host) pid namespace - it MUST be forked before the box's pid
/// namespace is made (see `fork_into_cgroup`), so it is an *ancestor* of the box and can therefore signal the box's
/// ns-init (a same-namespace member cannot). It blocks reading the box's PID 1 from the returned
/// pipe (written by `on_started`); once it has it, it waits for that box to EXIT with `secs` as a
/// cap, and only if the cap is reached does it SIGTERM and - after a 2 s grace - SIGKILL the box's
/// PID 1, tearing down the whole namespace. If the pipe closes before a pid arrives (the box never
/// started and the caller cancels), the read returns 0 and the watchdog just exits.
///
/// Waiting for the exit rather than sleeping the deadline out is what stops this process outliving
/// the box it guards: see `wait_for_box_exit`.
/// Returns `None` if the pipe/fork failed (the box simply runs without a timeout).
pub(crate) fn spawn_foreground_timeout(secs: u64) -> Option<(i32, i32)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    let (rd, wr) = (fds[0], fds[1]);
    let child = unsafe { libc::fork() };
    if child < 0 {
        unsafe {
            libc::close(rd);
            libc::close(wr);
        }
        return None;
    }
    if child > 0 {
        // Parent keeps the write end. Mark it close-on-exec so the box's exec'd command doesn't
        // inherit a live host pipe fd (the parent's own `on_started` write is unaffected - CLOEXEC
        // only fires on exec).
        unsafe {
            libc::close(rd);
            libc::fcntl(wr, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        return Some((child, wr));
    }
    // CHILD (host-ns watchdog): escape our parent's group/session, drop the write end, quiet stdio.
    unsafe {
        libc::setsid();
        libc::close(wr);
    }
    kern_isolation::shed_inherited_fds(rd);
    detach_stdio(None, crate::commands::boxlog::LogCap::default());
    let mut buf = [0u8; 4];
    let mut got = 0usize;
    while got < buf.len() {
        let n = unsafe { libc::read(rd, buf[got..].as_mut_ptr().cast(), buf.len() - got) };
        if n <= 0 {
            unsafe { libc::_exit(0) }; // pipe closed before a pid arrived - box already gone
        }
        got += n as usize;
    }
    let pid1 = i32::from_ne_bytes(buf);
    // Pin the target with a pidfd taken NOW, while the box is still alive: a pidfd refers to that
    // exact process for its whole life, so the delayed signals below can never land on a reused pid
    // (if the box exits during the sleep, the signal just fails with ESRCH). Fall back to plain
    // `kill(pid1)` only on a kernel too old for pidfd (< 5.3) - the target boards are 5.15+.
    let pin = crate::pidfd::PidFd::open(pid1);
    let pidfd = crate::pidfd::PidFd::raw_of(&pin);
    unsafe {
        // WAIT FOR THE BOX TO EXIT, with `secs` as a CAP - do not sleep `secs` out. A pidfd becomes
        // readable the instant the process it pins terminates, so the common case (the box finishes
        // early) wakes us at once and we exit with nothing to enforce.
        //
        // This used to be a bare `sleep(secs)`, and `cancel_foreground_timeout` was the only thing
        // that stopped it: the supervisor closes our pipe, SIGKILLs us and reaps us when the box
        // exits normally. That covers a normal exit and NOTHING else. `kern stop` kills the
        // supervisor, so the supervisor never runs its own cleanup, and this watchdog was left
        // sleeping out the remainder of the deadline: 884 KB and a pid, for 24 h with the SDK's
        // 86405 s default. Measured: `kern box difftest --timeout 300` then `kern stop difftest`
        // reported success and left this process behind for the remaining 298 seconds, and running
        // the two SDK teardown tests repeatedly accumulated 14 of them.
        //
        // Waiting on the pidfd fixes every one of those paths at once, because it keys on the fact
        // that actually matters (the box is gone) instead of on the supervisor's cooperation.
        //
        // Note it deliberately does NOT key on our pipe reaching EOF. The supervisor dying is not
        // the same event as the box dying: SIGKILL the supervisor and the box's pid 1 is orphaned
        // but keeps running, and enforcing the deadline on exactly that box is this watchdog's
        // reason to exist. The pidfd stays readable-on-exit whoever dies first, so the safety net
        // is kept while the leak goes away.
        if wait_for_box_exit(pidfd, secs.saturating_mul(1000)) {
            libc::_exit(0); // the box is already gone: nothing to signal, nothing to leave behind
        }
        signal_box(pidfd, pid1, libc::SIGTERM);
        // Same again for the grace period: a box that dies on the SIGTERM must not hold us here for
        // the full 2 s, and one that ignores it gets exactly the 2 s it used to get. One whose init
        // cannot hear it gets none (see `init_hears_no_alloc`), as `kern stop` gives it none.
        if init_hears_no_alloc(pid1, libc::SIGTERM) {
            wait_for_box_exit(pidfd, 2000);
        }
        signal_box(pidfd, pid1, libc::SIGKILL);
        libc::_exit(0);
    }
}

/// CLOCK_MONOTONIC in milliseconds, or `None` if the clock cannot be read.
///
/// SAFETY: async-signal-safe (`clock_gettime` is on the POSIX list), so it is callable from the
/// post-fork watchdog child, which must not touch the allocator or any libc lock.
pub(crate) unsafe fn monotonic_ms() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) != 0 {
        return None;
    }
    Some((ts.tv_sec as u64).saturating_mul(1000) + (ts.tv_nsec as u64) / 1_000_000)
}

/// Block until the process pinned by `pidfd` exits, or until `ms` milliseconds have passed.
/// Returns true **only** when it was observed to exit.
///
/// Every failure mode degrades to "sleep the deadline out and report no exit", which is precisely
/// the behaviour this replaces, so the caller's SIGTERM/SIGKILL can never fire EARLY on a live box:
///
///   * no pidfd at all (kernel < 5.3, or `pidfd_open` refused) -> sleep, exactly as before;
///   * the clock cannot be read -> sleep, rather than loop on an unbounded deadline;
///   * `POLLERR`/`POLLNVAL` (an fd we cannot wait on) -> sleep out what is left of the deadline;
///   * `EINTR` -> retry, bounded by the absolute deadline, so a signal cannot shorten it.
///
/// SAFETY: async-signal-safe - `poll`, `clock_gettime` and `sleep` only, no allocation.
pub(crate) unsafe fn wait_for_box_exit(pidfd: i32, ms: u64) -> bool {
    // `sleep` takes whole seconds: round UP, so a sub-second deadline is never truncated to zero.
    let sleep_out = |left: u64| {
        if left > 0 {
            libc::sleep(left.div_ceil(1000) as libc::c_uint);
        }
    };
    if pidfd < 0 {
        sleep_out(ms);
        return false;
    }
    let Some(start) = monotonic_ms() else {
        sleep_out(ms);
        return false;
    };
    let deadline = start.saturating_add(ms);
    let mut pfd = libc::pollfd {
        fd: pidfd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let Some(now) = monotonic_ms() else {
            sleep_out(ms);
            return false;
        };
        if now >= deadline {
            return false;
        }
        let left = deadline - now;
        // poll(2) takes an `int` of milliseconds. A deadline past ~24.8 days would overflow it, so
        // it is waited out in chunks rather than clamped to -1, which would mean "forever" and would
        // silently disarm the timeout.
        let chunk = if left > i32::MAX as u64 {
            i32::MAX
        } else {
            left as i32
        };
        pfd.revents = 0;
        let r = libc::poll(&mut pfd, 1, chunk);
        if r > 0 {
            if pfd.revents & libc::POLLIN != 0 {
                return true; // the pidfd fired: the box has terminated
            }
            // An fd we cannot wait on. Serve out the rest of the deadline the old way instead of
            // returning false immediately, which would SIGTERM a box that still has time left.
            let rest = monotonic_ms().map_or(0, |n| deadline.saturating_sub(n));
            sleep_out(rest);
            return false;
        }
        // r == 0: this chunk expired, the loop re-checks the deadline.
        // r < 0: EINTR or another error; the deadline check at the top bounds the retry.
    }
}

/// Send `sig` to the box's BOX PID 1: via its `pidfd` when we have one (reuse-proof), else plain
/// `kill`.
///
/// THE FALLBACK REFUSES A NON-POSITIVE PID, and that is not defensive padding. A box is registered
/// with `pid1: 0` and re-registered once its init exists, so between those two writes the recorded
/// value is 0 - and `kill(0, sig)` does not mean "nobody", it means the CALLER'S ENTIRE PROCESS
/// GROUP. A `kern stop` landing in that window would have signalled the stopper's own shell, and
/// with `SIGKILL` at the teardown site there is no second chance. `init_catches_signal` returns
/// `true` for `pid1 <= 0`, so the graceful arm is taken rather than skipped, which is what makes the
/// window reachable rather than theoretical.
///
/// Whether it was delivered, a refusal by the computer's own policy included: see
/// [`kern_isolation::signal`].
///
/// SAFETY: async-signal-safe - an integer comparison and raw syscalls, called from the post-fork
/// watchdog child.
pub(crate) unsafe fn signal_box(pidfd: i32, pid1: i32, sig: i32) -> bool {
    kern_isolation::signal::deliver(pidfd, pid1, sig)
}

/// Tear a box down for `kern stop`: SIGKILL its **PID-namespace init** (`pid1`) directly, then sweep
/// the supervisor's process group. Returns whether the box was **confirmed** gone.
///
/// The kernel destroys the *entire* pid namespace the instant its PID 1 dies, so no workload - not
/// even a `while True: pass` that ignores SIGTERM - can survive, and `setsid` can't dodge it (it moves
/// the session/process group, not the pid namespace). Signalling `pid1` is also what makes this reach
/// a **foreground** box: its init is not in the caller's process group, so the historical `kill(-pid)`
/// alone missed it (there's no group whose id is a non-leader supervisor's pid → a harmless ESRCH).
/// We keep the group sweep too: for a **detached** box (supervisor `setsid`-ed, pgid == pid) it reaps
/// the supervisor and any stray helpers exactly as before, and it's the only reachable target for an
/// old registry entry that never recorded `pid1`.
///
/// The pidfd is taken while the box is still alive, so both the signal and the exit-confirmation are
/// reuse-proof: a `pidfd` polls readable precisely when its process terminates (even before it's
/// reaped), which side-steps the zombie window a bare `kill(pid, 0)` probe would trip on.
/// Docker's shutdown contract: send `stop_signal` first, give the workload
/// `grace_ms` to exit on its own, then SIGKILL whatever is left.
///
/// MILLISECONDS, not seconds. What reaches here is the time LEFT until a deadline shared by the
/// whole stack, and rounding that down to a whole second threw away up to 999 ms of a grace the
/// caller asked for: MEASURED, `--stop-timeout 3` gave a 2.5 s flush only 2019 ms and SIGKILLed it
/// (Docker's `stop -t 3` let the same workload finish in 2799 ms and exit 5).
///
/// This is not politeness. A hard SIGKILL means redis loses everything since its last save and
/// postgres does crash recovery on the NEXT start, on every single `stop`. The graceful phase is what
/// lets a stateful service flush and close. `grace_ms == 0` keeps the old behaviour (straight to
/// SIGKILL) for callers that want the box gone now.
///
/// The wait is a bounded poll on the pidfd, so a workload that exits immediately costs one syscall,
/// not the whole grace. A workload that IGNORES the signal costs exactly `grace_ms` and then dies:
/// the kernel tears down the pid namespace with its PID 1, so nothing survives the SIGKILL.
/// Can `sig` actually terminate this box's init, or would the grace period be a guaranteed wait for
/// nothing?
///
/// A PID-namespace init is special: the kernel DISCARDS any signal it has no handler for, so the
/// default "terminate" action does not apply to it. A box whose command is an ordinary program that
/// installs no handler (`sleep`, and most binaries) therefore cannot be stopped by SIGTERM at all,
/// and the graceful phase becomes a full wait for an event that can never happen.
///
/// MEASURED: `kern stop` on a `sleep` box took 9013 ms, against 2 ms before the graceful phase
/// existed, because it always waited the whole 10 s and only then sent SIGKILL. A box whose init
/// DOES trap the signal (a shell with `trap`, or any real service) is unaffected and still gets its
/// full grace.
///
/// `SigCgt` in `/proc/<pid>/status` is the caught-signal mask, one bit per signal, signal `n` at bit
/// `n-1`. Unreadable, unparsable, or absent means we do NOT know: assume it IS caught, so an unknown
/// stays on the patient path rather than being killed early. Guessing wrong in that direction costs
/// a wait; guessing wrong the other way would cut a real shutdown short.
pub(crate) fn init_catches_signal(pid1: i32, sig: i32) -> bool {
    signal_in_mask(pid1, sig, "SigCgt:")
}

/// Does this box's init IGNORE `sig` (`SIG_IGN`), as opposed to catching it or leaving it default?
///
/// THE THIRD DISPOSITION, AND IT IS NOT THE SAME AS THE SECOND. A PID-namespace init with the
/// DEFAULT disposition never learns the signal happened: the kernel discards it, so the grace is a
/// wait for an event that cannot occur, which is why [`init_catches_signal`] exists and why
/// `kern stop` on a `sleep` box takes 2 ms instead of 9 s. An init that IGNORES it has been told, by
/// its own author, to keep running: `trap '' TERM` around a checkpoint is exactly the shape a
/// `stop_grace_period` is written for, and the process may well exit on its own inside that window.
///
/// MEASURED before this existed: a box whose PID 1 runs `trap '' TERM; while :; do sleep 1; done`
/// with `stop_grace_period: 2s` was torn down in 5 ms. Docker waits the two seconds and only then
/// sends SIGKILL. The two cases had been collapsed because neither init can exit BECAUSE of the
/// signal; the difference is that one of them was asked and the other never heard.
///
/// Same source and same fail-safe as the caught mask: unreadable or unparsable means "we do not
/// know", and not knowing keeps the box on the patient path.
pub(crate) fn init_ignores_signal(pid1: i32, sig: i32) -> bool {
    signal_in_mask(pid1, sig, "SigIgn:")
}

/// Whether `sig` reaches this box's init: it catches it, ignores it, or holds it BLOCKED to read it itself
/// (`sigwait`, a signalfd: `tini` does), which the kernel keeps for it even with the default action.
///
/// ASKED BEFORE THE SIGNAL GOES OUT. A program often gives its handler up as the first act of closing, so
/// that a second signal ends it at once, and asked afterwards it looks like one that never listened.
/// MEASURED: both kinds were killed 7 to 21 ms after the signal, in the middle of a 2 s shutdown that
/// Docker waits for.
pub(crate) fn init_hears_signal(pid1: i32, sig: i32) -> bool {
    init_catches_signal(pid1, sig)
        || init_ignores_signal(pid1, sig)
        || blocked_in_a_thread(pid1, sig)
}

/// Does any thread of `pid1` hold `sig` blocked. The handlers are the whole process's, this mask is each
/// thread's own. Unreadable answers `true`, as [`signal_in_mask`] does.
fn blocked_in_a_thread(pid1: i32, sig: i32) -> bool {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid1}/task")) else {
        return true;
    };
    tasks.flatten().any(|t| {
        t.file_name()
            .to_str()
            .and_then(|n| n.parse().ok())
            .is_none_or(|tid| signal_in_mask(tid, sig, "SigBlk:"))
    })
}

/// One bit out of one `/proc/<pid>/status` signal mask (`SigCgt:`, `SigIgn:`, ...), signal `n` at
/// bit `n - 1`. Unreadable, unparsable or absent answers `true`: the callers use it to decide
/// whether to be PATIENT, and an unknown must not shorten a real shutdown.
fn signal_in_mask(pid1: i32, sig: i32, field: &str) -> bool {
    if pid1 <= 0 || !(1..=64).contains(&sig) {
        return true;
    }
    let Ok(status) = std::fs::read(format!("/proc/{pid1}/status")) else {
        return true;
    };
    let Some(mask) = mask_in_status(&status, field.as_bytes()) else {
        return true;
    };
    mask & (1u64 << (sig - 1)) != 0
}

/// The hex mask of the `field` line (`SigCgt:`, `SigIgn:`) of a `/proc/<pid>/status`. ONE reading
/// of the file's lines, for [`signal_in_mask`] and the allocation-free [`init_hears_no_alloc`].
fn mask_in_status(status: &[u8], field: &[u8]) -> Option<u64> {
    let line = status
        .split(|b| *b == b'\n')
        .find(|l| l.starts_with(field))?;
    let mut mask: u64 = 0;
    let mut digits = 0;
    for b in line[field.len()..]
        .iter()
        .filter(|b| !b.is_ascii_whitespace())
    {
        let d = (*b as char).to_digit(16)?;
        mask = mask.checked_mul(16)?.checked_add(u64::from(d))?;
        digits += 1;
    }
    (digits > 0).then_some(mask)
}

/// Whether `sig` can reach the box's init (as [`init_hears_signal`] says it), read from
/// `/proc/<pid1>/status` with NO allocation: for the post-fork timeout watchdog, which must not
/// touch the allocator. `true` when it cannot be read, which keeps the grace.
///
/// An init with the default disposition never hears it: the kernel discards it for a PID-namespace
/// init, so waiting for it to act is a guaranteed delay. MEASURED: `kern box --timeout N -- sleep
/// 30` ended after N + 2 s, the watchdog's 2 s grace spent on an init that could not hear the
/// SIGTERM, while one that catches it ended at N s.
unsafe fn init_hears_no_alloc(pid1: i32, sig: i32) -> bool {
    if pid1 <= 0 || !(1..=64).contains(&sig) {
        return true;
    }
    // "/proc/<pid>/status\0" on the stack.
    let mut path = [0u8; 32];
    path[..6].copy_from_slice(b"/proc/");
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (pid1.unsigned_abs(), 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 || len == digits.len() {
            break;
        }
    }
    let mut at = 6;
    for d in digits[..len].iter().rev() {
        path[at] = *d;
        at += 1;
    }
    path[at..at + 8].copy_from_slice(b"/status\0");
    let fd = libc::open(path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return true;
    }
    let mut buf = [0u8; 8192];
    let mut got = 0usize;
    while got < buf.len() {
        let r = libc::read(fd, buf[got..].as_mut_ptr().cast(), buf.len() - got);
        if r < 0 && *libc::__errno_location() == libc::EINTR {
            continue;
        }
        if r <= 0 {
            break;
        }
        got += r as usize;
    }
    libc::close(fd);
    let status = &buf[..got];
    match (
        mask_in_status(status, b"SigCgt:"),
        mask_in_status(status, b"SigIgn:"),
        mask_in_status(status, b"SigBlk:"),
    ) {
        (Some(caught), Some(ignored), Some(blocked)) => {
            (caught | ignored | blocked) & (1u64 << (sig - 1)) != 0
        }
        _ => true,
    }
}

/// The `/proc/<pid>/stat` line, or `None` if the process is gone (or was never a pid).
pub(crate) fn proc_stat(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()
}

/// A pid's single-letter run state (`R`, `S`, `T`, `Z`, ...), or `None` if it is gone.
pub(crate) fn proc_state(pid: i32) -> Option<char> {
    let stat = proc_stat(pid)?;
    registry::stat_field(&stat, 3)?.chars().next()
}

/// Wait, at most `budget`, until the box `name` (supervisor `pid`) runs its WORKLOAD, and return its
/// record as it is then: a recorded init whose `comm` is not kern's own. `None` when the box is gone.
///
/// A COMPOSE STOP REACHES A BOX THAT HAS STARTED, as Docker's does, whose init is the workload from
/// the first instant. A box stopped while kern is still setting it up has no init in the record the
/// caller read, so the init would get no signal, its reaper no hold, and the graceful wait no pidfd.
/// The record is refreshed here once the workload runs.
pub(crate) fn wait_for_workload(
    name: &str,
    pid: i32,
    budget: std::time::Duration,
) -> Option<registry::Instance> {
    let own = std::fs::read_to_string("/proc/self/comm").unwrap_or_default();
    let until = std::time::Instant::now() + budget;
    loop {
        let inst = registry::find(name).filter(|i| i.pid == pid)?;
        let running = inst.live_pid1().is_some_and(|p1| {
            std::fs::read_to_string(format!("/proc/{p1}/comm")).is_ok_and(|c| c != own)
        });
        // A RUN THAT HAS ENDED IS NOT WAITED ON: its init is gone, or the supervisor recorded its
        // code before a restart backoff. Waiting for "the workload" then waits for the NEXT run,
        // which is the restart the stop is there to prevent (MEASURED: an `on-failure:3` service
        // stopped in its backoff ran twice).
        let between_runs = (inst.pid1_recorded > 0 && inst.live_pid1().is_none())
            || registry::box_exit(inst.pid, inst.starttime).is_some();
        if running || between_runs || std::time::Instant::now() >= until {
            return Some(inst);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// How long `stop` waits for a box's supervisor once the workload has exited. The supervisor's own
/// teardown after its init exits is milliseconds; the bound only keeps a wedged one from holding
/// `stop` for ever.
const SUPERVISOR_TAIL_MS: u64 = 2000;

/// Wait, bounded, until the supervisor `(pid, starttime)` has finished: gone, or a zombie, which
/// has run its last line and only waits to be reaped.
///
/// ⛔ A STOP IS DONE WHEN THE SUPERVISOR IS, NOT WHEN THE WORKLOAD IS. A workload that exits on its
/// stop signal ends the graceful phase, and its supervisor, which was not killed, then writes the
/// box's exit record as its last act. Returning before that let the caller clean up first: MEASURED,
/// after `compose down` of an sshd service the stopped box's record was still in `kern ps -a` with
/// the stack gone, written at 13:39:09.728 by a `down` that had returned by 09.729 (one run in three
/// on the desktop).
pub(crate) fn wait_supervisor_done(pid: i32, starttime: u64) {
    let until = std::time::Instant::now() + std::time::Duration::from_millis(SUPERVISOR_TAIL_MS);
    while registry::is_alive(pid, starttime)
        && proc_state(pid) != Some('Z')
        && std::time::Instant::now() < until
    {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// A pid's parent, or `None` when it cannot be read (already reaped, or a process we may not look
/// at).
pub(crate) fn parent_of(pid: i32) -> Option<i32> {
    let stat = proc_stat(pid)?;
    registry::stat_field(&stat, 4)?.parse().ok()
}

/// The exit status of a **zombie we are not the parent of**, decoded the way `waitpid(2)` reports it.
///
/// `stop` needs the box init's real exit code and cannot `wait4` for it: that init's parent is the
/// supervisor, not us. Field 52 of `/proc/<pid>/stat` (`exit_code`, since Linux 3.5) carries exactly
/// the status `waitpid` would return, and it is populated for the whole zombie window - between the
/// init's death and the supervisor reaping it.
///
/// The window is NARROW and it is a real race: the init's parent is woken by the same event our
/// pidfd poll waits on, and reading this unguarded was right in 15 runs out of 20. `ReaperHold` is
/// what makes the window ours; this function only reads what is there.
///
/// Anything unexpected - not a zombie yet, unreadable, a status that is neither an exit nor a
/// signal - returns `None`, so the caller falls back instead of recording a guess.
pub(crate) fn zombie_exit_code(pid: i32) -> Option<i32> {
    let stat = proc_stat(pid)?;
    if registry::stat_field(&stat, 3) != Some("Z") {
        return None;
    }
    let status: i32 = registry::stat_field(&stat, 52)?.parse().ok()?;
    if libc::WIFEXITED(status) {
        Some(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Some(128 + libc::WTERMSIG(status))
    } else {
        None
    }
}

/// Hold the box init's REAPER still, so the init's exit status survives long enough to be read.
///
/// MEASURED: without this, `kern stop` on a workload that traps the signal and exits 7 recorded the
/// real code in 15 runs out of 20 and fell back to 137 in the other 5. The init's parent is woken by
/// the very event our pidfd poll waits on, and when it reaps first the status is gone from /proc
/// before we can read it. A 75%-correct exit code is a worse contract than a consistently wrong one,
/// so the race is removed rather than won: SIGSTOP cannot be caught, and a stopped parent cannot
/// `wait4`.
///
/// TAKE IT BEFORE SIGNALLING. `stop` signals the box's process GROUP, which the runner is in, and a
/// dead runner is not a reaper we can hold - the init reparents to the user's systemd, which reaps
/// it at once. Held first, the runner takes that signal as PENDING (SIGSTOP wins) and dies from it
/// the moment we let go, so the end state is the same as if it had never been held.
///
/// The init itself is never stopped - it is a different process - so its shutdown handler runs
/// normally and the grace means what it says.
///
/// ONLY the box's RUNNER is ever held - the intermediate the supervisor forks, which no shell has a
/// job for. Two other things can be an init's parent and neither may be touched. The user's systemd
/// manager inherits an orphaned init, and trusting `PPid` blindly would SIGSTOP the process manager
/// of the whole session. A FOREGROUND box's parent is the user's own `kern box` process: stopping it
/// would print `Stopped` in their terminal for the length of the grace, and a `stop` interrupted mid
/// hold would leave that box frozen and looking alive - a worse outcome than the exit code this
/// buys, and a foreground box reports its code directly to its caller anyway. Both cases fall back
/// to the unguarded read.
///
/// The release is a `Drop`, which a SIGKILL of `kern stop` itself skips, so the caller takes this
/// hold only for a box whose dedicated cgroup makes that survivable - see the call site. VERIFIED in
/// both directions: with a cgroup, `kern stop` killed mid-grace leaves the box ORPHANED in `kern ps`
/// and the next `kern stop` reaps it whole ("reaped via cgroup.kill", no stopped process and no
/// stray left); with no cgroup and no hold, the runner dies with the group and the init reparents
/// and reaps itself, which is the behaviour that existed before this type and is left intact.
pub(crate) struct ReaperHold(pub(crate) Option<i32>, Option<usize>);

/// The signals that end a `kern stop` the user or its caller can send: Ctrl-C, a `kill`, a closed
/// terminal, a closed pipe (the caller went away), and an abort (a panic under `panic = "abort"`).
const RELEASE_ON: [libc::c_int; 6] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGPIPE,
    libc::SIGABRT,
];

/// The reapers this process holds stopped right now, one per slot (0: free). `kern stop a b c`
/// holds one per box at once; past the table a box is stopped without a hold, as before holds.
static HELD: [std::sync::atomic::AtomicI32; 64] =
    [const { std::sync::atomic::AtomicI32::new(0) }; 64];
/// How many holds are live: the handlers go in with the first and come out with the last.
static HOLDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// The dispositions `RELEASE_ON` had before the first hold, put back after the last.
static SAVED: std::sync::Mutex<Option<[libc::sigaction; 6]>> = std::sync::Mutex::new(None);

/// A signal that ends this process while it holds reapers: let every one of them go first, then die
/// of the signal as if no handler had been installed.
///
/// THE HOLD WAS LEFT IN PLACE BY ANY OF THEM. The release is a `Drop`, which a process killed by a
/// signal never runs: MEASURED, Ctrl-C on a `kern stop` waiting out its grace left the box's runner
/// stopped (`T`) for good, its init a zombie and its supervisor waiting, and so did a `kern rm -f`
/// whose caller had gone away (SIGPIPE). Only SIGKILL is left, which no handler can see.
extern "C" fn release_held_reapers_and_die(sig: libc::c_int) {
    for slot in &HELD {
        let pid = slot.swap(0, std::sync::atomic::Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: kill is async-signal-safe; nothing is allocated here.
            unsafe { libc::kill(pid, libc::SIGCONT) };
        }
    }
    // SAFETY: signal and raise are async-signal-safe.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Take a hold slot for `reaper`, installing the handlers when it is the first hold. `None` when no
/// slot is free or the handlers cannot be installed: the box is then stopped without a hold.
fn hold_slot(reaper: i32) -> Option<usize> {
    let i = HELD.iter().position(|s| {
        s.compare_exchange(
            0,
            reaper,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_ok()
    })?;
    if HOLDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
        let mut saved = SAVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: zeroed `sigaction` values are valid out-parameters; the new action has a handler
        // of the right type, an empty mask and no flags.
        let ok = unsafe {
            let mut new: libc::sigaction = std::mem::zeroed();
            new.sa_sigaction = release_held_reapers_and_die as extern "C" fn(libc::c_int) as usize;
            libc::sigemptyset(&mut new.sa_mask);
            let mut old: [libc::sigaction; 6] = std::mem::zeroed();
            let mut all = true;
            for (k, sig) in RELEASE_ON.iter().enumerate() {
                if libc::sigaction(*sig, &new, &mut old[k]) != 0 {
                    for (j, s) in RELEASE_ON.iter().enumerate().take(k) {
                        libc::sigaction(*s, &old[j], std::ptr::null_mut());
                    }
                    all = false;
                    break;
                }
            }
            if all {
                *saved = Some(old);
            }
            all
        };
        if !ok {
            HOLDS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            HELD[i].store(0, std::sync::atomic::Ordering::SeqCst);
            return None;
        }
    }
    Some(i)
}

/// Give a slot back; the last one out puts the old dispositions back.
fn release_slot(i: usize) {
    HELD[i].store(0, std::sync::atomic::Ordering::SeqCst);
    if HOLDS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 {
        let mut saved = SAVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(old) = saved.take() {
            for (k, sig) in RELEASE_ON.iter().enumerate() {
                // SAFETY: restoring an action read by sigaction for the same signal.
                unsafe { libc::sigaction(*sig, &old[k], std::ptr::null_mut()) };
            }
        }
    }
}

impl ReaperHold {
    /// Nothing held.
    pub(crate) fn none() -> Self {
        Self(None, None)
    }

    /// Hold this box's reaper, or hold nothing when it is not ours to hold.
    ///
    /// Returning before the target is ACTUALLY stopped would lose the race it exists to remove:
    /// `kill` only queues the signal, and the group SIGTERM that follows is number 15 against
    /// SIGSTOP's 19 - the kernel delivers the lower-numbered one first, so a reaper still running
    /// with both pending dies instead of stopping. MEASURED at 25 correct out of 30 without this
    /// wait, and 30 out of 30 with it. The wait is a few tens of microseconds (the target is blocked
    /// in `wait4`, so it stops as soon as it is scheduled) and bounded, because a hold that never
    /// lands must not turn a stop into a hang.
    pub(crate) fn new(supervisor: i32, pid1: i32) -> Self {
        let Some(reaper) = parent_of(pid1) else {
            return Self(None, None);
        };
        if reaper <= 1 || parent_of(reaper) != Some(supervisor) {
            return Self(None, None);
        }
        // The handlers BEFORE the stop: a signal arriving between the two must find them in place.
        let Some(slot) = hold_slot(reaper) else {
            return Self(None, None);
        };
        // SAFETY: a signal to the box's reaper, checked above to be this supervisor's child.
        if unsafe { libc::kill(reaper, libc::SIGSTOP) } != 0 {
            release_slot(slot);
            return Self(None, None);
        }
        let held = Self(Some(reaper), Some(slot));
        for _ in 0..200 {
            match proc_state(reaper) {
                Some('T') => break,
                // Gone while we waited: nothing to hold, and nothing to release.
                None => {
                    let mut h = held;
                    h.0 = None; // no SIGCONT for a pid that is gone (and may be reused)
                    drop(h); // gives the slot back
                    return Self(None, None);
                }
                _ => {
                    unsafe { libc::usleep(50) };
                }
            }
        }
        // Re-check the relationship now that the target cannot run: between reading `PPid` and the
        // signal landing, that pid could have died and been reused by an unrelated process of this
        // user, and the check above would have cleared a process we then stopped. It is a narrow
        // window and the damage would be small (a stop-and-continue), but it is closed for free -
        // a reused pid is no longer the init's parent, and dropping `held` here resumes it at once.
        if parent_of(pid1) != Some(reaper) {
            drop(held); // resumes it at once and gives the slot back
            return Self(None, None);
        }
        held
    }
}

impl Drop for ReaperHold {
    /// Let it go, on every path. It resumes into whatever arrived while it was stopped - `stop`
    /// signals the box's process group, which it is in - so it finishes exactly as it would have
    /// without the hold. A reaper left stopped would never tear its cgroup, forwarders and scratch
    /// dir down, so this is a `Drop` and not a call at the end of the happy path.
    fn drop(&mut self) {
        // The handler no longer has anything to release, then the reaper goes, then the old
        // dispositions come back (SIGPIPE ignored, as Rust's runtime sets it).
        if let Some(pid) = self.0 {
            // SAFETY: a signal to a pid this process stopped.
            unsafe { libc::kill(pid, libc::SIGCONT) };
        }
        if let Some(slot) = self.1.take() {
            release_slot(slot);
        }
    }
}

/// How long a teardown waits for a SIGKILLed init to be gone, then how long after a second SIGKILL,
/// before it reports the box unconfirmed: Docker's two waits on Linux (`daemon/kill.go`: 10 s after
/// the SIGKILL, then a direct kill and 2 s more). Both end the moment the box exits, so an ordinary
/// stop pays neither. 5 s was not enough on a saturated WSL2 host: 6 of 28 stops under a 20-box load
/// gave up at 6.0 s and the pid was gone 10 ms later (reported).
const KILL_CONFIRM_MS: i32 = 10_000;
const KILL_RECONFIRM_MS: i32 = 2_000;

/// What a teardown did, and the box's real exit code when it could be observed.
///
/// `stop` is the box's LAST owner: its group signal kills the supervisor, which therefore never
/// reaches the `set_box_exit` it writes on a normal exit. Whatever this carries is the only exit code
/// the box will ever have. A flat `bool` here is what made every clean `kern stop` record `exit 137`:
/// the constant was written when the teardown was ALWAYS a SIGKILL, and it did not follow the
/// graceful phase in.
///
/// The distinction is deliberately NOT "which branch ran" but "what did we read". A box can reach
/// any branch already dead - `stop` signals the group before it gets here - so branch identity is a
/// bad witness, while the unreaped status is the fact itself: it reads 137 exactly when the init
/// really was SIGKILLed, and 7 when the workload trapped the signal and exited 7.
pub(crate) enum Teardown {
    /// The box is gone. `Some(code)` is the init's real status, read from its unreaped zombie;
    /// `None` means we tore it down without ever observing one.
    Gone(Option<i32>),
    /// The signal went out, the box was not confirmed gone in time.
    Unconfirmed,
}

impl Teardown {
    /// Whether the box is confirmed gone.
    pub(crate) fn confirmed(&self) -> bool {
        matches!(self, Teardown::Gone(_))
    }

    /// The code to record for `kern wait` / `kern ps -a`. A teardown whose status we could not read
    /// falls back to 137, the historical value, rather than inventing a `0` nobody measured.
    pub(crate) fn exit_code(&self) -> i32 {
        match self {
            Teardown::Gone(Some(code)) => *code,
            _ => 137,
        }
    }
}

/// How long `stop` may still wait on THIS box: its own `--stop-timeout`, minus the time already
/// spent since the signal went out, in MILLISECONDS.
///
/// Every box is signalled in phase 1, so a box's grace runs from THERE, not from the moment the
/// teardown loop reaches it. That is what keeps a stack converging - an N-service stop costs
/// max(grace), never the sum - and it is also why the remainder must be measured per box rather than
/// against one deadline shared by the stack: a shared `max(grace)` hands every member the LONGEST
/// grace configured anywhere in the file. MEASURED on a two-service stack, one asking 4 s and one
/// asking 1 s, both hanging in their handler: the 1 s service was killed at 5154 ms. Its own
/// `stop_grace_period` is an upper bound, and it was exceeded five times over. With this it is
/// killed as soon as its own second is spent, and the stack still finishes in max(grace).
///
/// Milliseconds, not seconds: rounding the remainder down to a whole second silently spent up to
/// 999 ms of a grace the caller asked for (`--stop-timeout 3` gave a 2.5 s flush only 2019 ms and
/// SIGKILLed it mid-write, where Docker's `stop -t 3` let it finish in 2799 ms and exit 5).
///
/// A box configured with no grace at all gets zero, which is the straight-to-SIGKILL path.
///
/// The bound this gives is one-sided, and deliberately so: a member is never SIGKILLed BEFORE its own
/// grace, and can be killed later than it if a longer-grace member is torn down first, because the
/// loop is sequential. Killing it exactly on its own second regardless of order would need concurrent
/// waits; the stack total is max(grace) either way, and erring late costs a wait where erring early
/// would cut a real shutdown short.
pub(crate) fn remaining_grace_ms(own_grace_secs: u64, since_signal: std::time::Duration) -> u64 {
    let own = own_grace_secs.saturating_mul(1000);
    let spent = u64::try_from(since_signal.as_millis()).unwrap_or(u64::MAX);
    own.saturating_sub(spent)
}

/// Has the box's stop signal ALREADY been delivered when [`kill_box_graceful`] is called?
///
/// AN ENUM AND NOT A `bool`, because the two states are not "on and off": they are two different
/// callers with two different obligations, and the parameter is read at the one site that decides
/// whether a workload's shutdown handler runs once or twice.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum GraceSignal {
    /// The caller has not signalled: send it here.
    Send,
    /// The caller already signalled this box (`stop`'s phase 1) - wait, do not send again.
    AlreadySent,
}

/// `pre` says whether the graceful signal has already gone out; see [`GraceSignal`].
///
/// SENDING IT TWICE MADE A WORKLOAD SHUT DOWN TWICE. `stop` signals every box in phase 1 so a stack
/// tears down in parallel, and this function then sent the same signal again. A shell trap is
/// re-entered on the second delivery, so a handler that takes 2 s took 4 s: MEASURED at 4006, 4007
/// and 4007 ms across three runs, against 2006 ms once the second send was removed, with the box's
/// own log showing the trap entered TWICE. It is not only latency: a shutdown handler that flushes,
/// deregisters or writes a final record ran twice for every `kern stop`.
/// What a stop does with an init that cannot receive its stop signal (default disposition: the kernel
/// discards it for a PID-namespace init, so the signal is never heard).
///
/// AN ENUM AND NOT A `bool`, for the reason [`GraceSignal`] is one: two callers with two obligations.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DeafInit {
    /// Kill it at once. One-off sandboxes only: what they hold is thrown away, and their teardown is on a
    /// deadline (the Node SDK gives `kern stop` 5 s).
    Kill,
    /// Wait out the grace anyway, returning as soon as it exits, as Docker does. The workload keeps
    /// running for the grace and can finish what it was doing: MEASURED against Docker, a compose
    /// file whose `ml-trainer` (Python as PID 1, no SIGTERM handler) was still importing torch when
    /// `--abort-on-container-exit` stopped the stack printed its result under Docker and nothing
    /// under kern, which killed it on the spot. `up --abort-on-container-exit` uses this, and a stop
    /// given its seconds (`-t`).
    WaitGrace,
    /// At once if it is alone and asleep ([`init_is_idle`]), else as [`DeafInit::WaitGrace`]: `kern stop`
    /// and every other `kern compose` teardown. MEASURED before: `compose down` of one `httpd` took 10,020 ms,
    /// all of it waiting for a program that could not hear. The first start of a Postgres is a script that
    /// cannot hear either, with `initdb` under it, and that one keeps its time.
    KillIdle,
}

/// Whether the box's init is its only process, and asleep: then a stop it cannot hear waits for nothing.
/// In doubt `false`: ten seconds lost are better than data lost.
///
/// NOT ALONE is a script with `initdb` or a migration under it, or a `kern exec` at work. MEASURED: such a
/// child, writing for 5 s, was cut after 16 ms by the `kern stop` of 0.63.8; Docker lets it finish.
/// Nor is one that sleeps and may wake inside the grace, `grace_secs`: see [`sleep_may_end_within`].
pub(crate) fn init_is_idle(pid1: i32, grace_secs: u64) -> bool {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid1}/task")) else {
        return false;
    };
    let mut seen = false;
    for t in tasks {
        let Ok(t) = t.map(|t| t.path()) else {
            return false;
        };
        let asleep = std::fs::read_to_string(t.join("stat")).is_ok_and(|s| {
            registry::stat_field(&s, 3) == Some("S") && !sleep_may_end_within(&t, &s, grace_secs)
        });
        let childless =
            std::fs::read_to_string(t.join("children")).is_ok_and(|c| c.trim().is_empty());
        if !asleep || !childless {
            return false;
        }
        seen = true;
    }
    seen && !pid_ns_has_others(pid1)
}

/// Is this thread in a timed sleep that may end within `secs`: it then goes on with its work, as
/// `sleep(2); write the result` does. `sleep 9999` cannot: less time than that has passed since the thread
/// began. A thread that waits for something else, as a server does for a connection, is not sleeping here.
/// `true` when the kernel does not say, and for a sleep given as an hour of the clock.
fn sleep_may_end_within(thread: &std::path::Path, stat: &str, secs: u64) -> bool {
    let Ok(call) = std::fs::read_to_string(thread.join("syscall")) else {
        return true;
    };
    let mut words = call.split_whitespace();
    let Some(nr) = words.next().and_then(|n| n.parse::<libc::c_long>().ok()) else {
        return true;
    };
    let args: Vec<u64> = words
        .map_while(|w| u64::from_str_radix(w.trim_start_matches("0x"), 16).ok())
        .collect();
    let at = match nr {
        libc::SYS_nanosleep => args.first(),
        libc::SYS_clock_nanosleep if args.get(1) == Some(&0) => args.get(2),
        libc::SYS_clock_nanosleep | libc::SYS_restart_syscall => return true,
        _ => return false,
    };
    let mut first = [0u8; 8];
    let read = at.is_some_and(|&at| {
        std::fs::File::open(thread.join("mem"))
            .and_then(|m| std::os::unix::fs::FileExt::read_exact_at(&m, &mut first, at))
            .is_ok()
    });
    let age = registry::stat_field(stat, 22)
        .and_then(|t| t.parse().ok())
        .and_then(crate::history::ran_ms_since_ticks);
    match (read, u64::try_from(i64::from_ne_bytes(first)), age) {
        (true, Ok(asked), Some(age)) => asked <= secs.saturating_add(age / 1000 + 1),
        _ => true,
    }
}

/// Is a process other than `pid1` in its pid namespace: a `kern exec` has its parent outside, so it is
/// nobody's child in there. One this user cannot look at is not one of its boxes.
fn pid_ns_has_others(pid1: i32) -> bool {
    let (Some(ns), Ok(all)) = (
        crate::pod::ns_inode(pid1, "pid"),
        std::fs::read_dir("/proc"),
    ) else {
        return true;
    };
    all.flatten().any(|e| {
        e.file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
            .is_some_and(|p| p != pid1 && crate::pod::ns_inode(p, "pid") == Some(ns))
    })
}

pub(crate) fn kill_box_graceful(
    pid: i32,
    pid1: i32,
    stop_signal: i32,
    grace_ms: u64,
    pre: GraceSignal,
    deaf: DeafInit,
) -> Teardown {
    // The init may ALREADY be gone: `stop` signals the supervisor's process group before it reaches
    // here, and a box init that sits in that group takes that signal too, so it can be an unreaped
    // zombie on arrival. Read its status now, while /proc still has it. Without this the graceful
    // phase is skipped for a reason that looks right and is not: a zombie's `SigCgt` is cleared, so
    // `init_catches_signal` reports "cannot catch it" for a workload that caught it and exited 7.
    let already = zombie_exit_code(pid1);
    let pidfd = if pid1 > 0 {
        let pin = crate::pidfd::PidFd::open(pid1);
        let fd = crate::pidfd::PidFd::raw_of(&pin);
        // Skip the graceful phase entirely when the init provably cannot receive the signal: see
        // `init_catches_signal`. This is the difference between `kern stop` returning in 2 ms and in
        // 9 s for the most ordinary box there is. Already dead is the same case: nothing to wait for.
        // CAUGHT OR IGNORED BOTH GET THE GRACE; ONLY THE DEFAULT DISPOSITION SKIPS IT. See
        // `init_ignores_signal`: an init that ignores the signal was asked to stop and declined,
        // which is what a `stop_grace_period` is for, and it may still exit on its own inside the
        // window. An init with the default disposition never hears the signal at all, because the
        // kernel discards it for a PID-namespace init, so waiting on it is a guaranteed delay.
        let graceful = grace_ms > 0
            && already.is_none()
            && (deaf == DeafInit::WaitGrace || init_hears_signal(pid1, stop_signal));
        if graceful {
            // Graceful phase: the configured signal to the box init, and to the supervisor's group so
            // a foreground box's helpers hear it too. SKIPPED ENTIRELY when the caller has already
            // sent it - re-sending re-enters the workload's handler, which is both slower and wrong.
            if pre == GraceSignal::Send {
                unsafe { signal_box(fd, pid1, stop_signal) };
                if pid > 1 {
                    unsafe { libc::kill(-pid, stop_signal) };
                }
            }
            if let Some(p) = &pin {
                // Exited within the grace: nothing left to kill, and we say so without the SIGKILL.
                if p.wait_exit(grace_ms.min(i32::MAX as u64) as i32) {
                    // Read the status HERE, first thing, while the reaper is still held: once it is
                    // released and reaps, the box's real exit code is gone for good.
                    return Teardown::Gone(zombie_exit_code(pid1));
                }
            }
        }
        unsafe { kern_isolation::signal::end_box(fd, pid1) };
        pin
    } else {
        // No pidfd: the group is the only handle. The same rule applies - a caller that already
        // signalled must not make the workload handle it a second time - but the wait still has to
        // happen, because without a pidfd there is nothing to poll.
        if grace_ms > 0 && pid > 1 {
            if pre == GraceSignal::Send {
                unsafe { libc::kill(-pid, stop_signal) };
            }
            std::thread::sleep(std::time::Duration::from_millis(grace_ms.min(60_000)));
        }
        None
    };
    // Never let a corrupt/degenerate `pid <= 1` turn the group sweep into `kill(-1)` (SIGKILL every
    // process the user owns) or `kill(0)` (our own group): it's only meaningful for a real supervisor.
    if pid > 1 {
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    if let Some(p) = &pidfd {
        // Wait (bounded) for the init to actually exit - POLLIN fires on termination, so the bound
        // costs nothing on the ordinary path and is only reached by a process stuck in the kernel.
        // DOCKER'S WAITS, NOT ONE SECOND: a SIGKILL cannot be refused, only delayed by an exit that
        // takes long (a writer at full speed into a large log, on a slow host). Reported on WSL2:
        // with 1 s, `kern stop -t 1` on `sh -c yes` with a 300m log said "did not exit in time" 3 of
        // 3, and with 5 s 6 of 28 under load; each time the box was gone a moment later. Not
        // reproduced on this desktop (3 of 3 confirmed in about 1050 ms). See `KILL_CONFIRM_MS`.
        let mut ready = p.wait_exit(KILL_CONFIRM_MS);
        if !ready {
            // The second kill, as Docker's: to the init and to the group again, then a short wait.
            unsafe { signal_box(p.raw(), pid1, libc::SIGKILL) };
            if pid > 1 {
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
            // AND BY ITS CGROUP, where it has one of its own: the one kill no policy is asked about.
            if let Some(cg) = kern_isolation::box_cgroup_dir(pid1) {
                kern_isolation::kill_cgroup(&cg);
            }
            ready = p.wait_exit(KILL_RECONFIRM_MS);
        }
        if ready {
            // Read it again now that it is definitely dead: our SIGKILL leaves a status of 137, and
            // an init that had already exited on its own leaves the code it chose. `already` wins -
            // it was read before we signalled, so it cannot be our own SIGKILL overwriting a real
            // exit code (a zombie's status is fixed, but the pre-signal read needs no reasoning).
            Teardown::Gone(already.or_else(|| zombie_exit_code(pid1)))
        } else {
            Teardown::Unconfirmed
        }
    } else {
        // No pidfd (pid1 unrecorded, or a kernel < 5.3): best-effort probe on the recorded pids. The
        // signal still went out via `signal_box`/the group sweep; we just can't confirm as precisely.
        let probe = if pid1 > 0 { pid1 } else { pid };
        for _ in 0..(KILL_CONFIRM_MS + KILL_RECONFIRM_MS) / 10 {
            if !kern_isolation::signal::alive(probe) {
                return Teardown::Gone(already); // ESRCH - the target is gone
            }
            unsafe { libc::usleep(10_000) };
        }
        Teardown::Unconfirmed
    }
}

/// Hand the box's PID 1 to a foreground `--timeout` watchdog over its pipe (from `on_started`, in the
/// host-ns parent). No-op when no timeout is armed.
pub(crate) fn feed_timeout_pid(wd: Option<(i32, i32)>, pid1: i32) {
    if let Some((_, wfd)) = wd {
        let p = pid1.to_ne_bytes();
        unsafe { libc::write(wfd, p.as_ptr().cast(), p.len()) };
    }
}

/// Cancel a foreground `--timeout` watchdog once the box has exited: close our pipe end (so a
/// still-blocked watchdog reads EOF and gives up), then SIGKILL and reap it. Reaping before we return
/// means the watchdog's pid can't be reused, and closing/killing a still-sleeping one stops it before
/// it can signal. No-op when no timeout is armed.
/// Stop a health checker and drop the status it published.
///
/// SIGTERM rather than SIGKILL: the checker is a plain loop with no state to flush, but a terminated
/// child still has to be reaped or the launcher leaves a zombie, and `--restart` boxes start and
/// stop often enough for that to accumulate. `clear_health` then removes the sidecar so `kern ps`
/// does not report the health of a box that is gone.
///
/// ONE FUNCTION FOR BOTH LAUNCH PATHS. The detached path had this inline and the foreground path had
/// no checker at all; giving the foreground path its own copy of the teardown is how the two drift.
/// `key_pid` is the pid the registry entry is keyed by (the supervisor's when detached, the
/// launcher's in the foreground), which is what `set_health` wrote under.
/// Record that a checker stopped checking, over a record that still exists.
///
/// AN UPDATE, NEVER A RESURRECTION, and that is the whole of the logic worth asserting. `kern stop`
/// clears the health sidecar from a DIFFERENT process and nothing sweeps that directory, so a checker
/// that wakes after the clear would otherwise recreate a record for a box that is gone and leave it
/// there forever. Writing only over a record that is still present keeps the terminal state to the
/// case it exists for.
///
/// Split out of the loop because the loop cannot be reached from a test: the branch that calls this
/// needs a recycled pid, and forcing one means running the counter to `pid_max`. The condition and
/// the text can be asserted without that.
pub(crate) fn note_checker_gave_up(name: &str, pid: i32) {
    if registry::health_of(name, pid).is_empty() {
        return;
    }
    registry::set_health(name, pid, "stopped checking: launcher pid changed");
}

pub(crate) fn stop_health_checker(checker: Option<i32>, name: &str, key_pid: i32) {
    let Some(hp) = checker else {
        return;
    };
    if !signal_helper(hp, libc::SIGTERM) {
        return;
    }
    crate::eintr::reap(hp);
    registry::clear_health(name, key_pid);
}

pub(crate) fn cancel_foreground_timeout(wd: Option<(i32, i32)>) {
    if let Some((wd_pid, wfd)) = wd {
        unsafe { libc::close(wfd) };
        if signal_helper(wd_pid, libc::SIGKILL) {
            crate::eintr::reap(wd_pid);
        }
    }
}

/// Fork a watchdog for a **detached** `--timeout N`: after N seconds it stops the box by name (the
/// same teardown as `kern stop`, so the registry/scratch are cleaned up and a `--restart` policy
/// can't resurrect it). It first checks the box is still the same instance (name + supervisor pid),
/// so a box that already exited on its own isn't "stopped" a second time. Returns its pid so the
/// supervisor can cancel it once the box exits normally.
pub(crate) fn spawn_timeout_stop(name: String, sup_pid: i32, secs: u64) -> Option<i32> {
    match fork_detached() {
        Forked::Parent(child) => return Some(child),
        // No watchdog was created, so the caller has nothing to cancel and nothing to signal.
        Forked::Failed => return None,
        Forked::Child => {}
    }
    // Wait for the SUPERVISOR to exit, with `secs` as a cap, rather than sleeping `secs` out.
    //
    // This is the detached twin of the foreground watchdog above, and it kept the bare `sleep` that
    // one shed: `kern box x -d --timeout N` followed by `kern stop x` left this process asleep for
    // the remainder of N, reparented to init, 884 KB and a pid per stopped box. Measured on this
    // tree before the change: `--timeout 20`, stop after one second, and the process was still
    // there at t=15 s and gone at t=20, exactly the deadline. `strace` showed it going straight
    // from `setsid` to `clock_nanosleep(25s)`, with no `pidfd_open` anywhere.
    //
    // Keying on the supervisor loses nothing here, unlike in the foreground watchdog, and the guard
    // below is why: this one only ever acts `if registry::pair_alive(&name, sup_pid)`, so a dead
    // supervisor already meant "do nothing". Waiting on its exit reaches that same decision without
    // holding a process for the deadline. The pidfd also pins that exact supervisor, so a pid
    // recycled during the wait cannot make the pair-probe match a different box.
    //
    // The pidfd is opened AFTER `fork_detached`, never before: that helper runs `close_range(3, ..)`
    // in the child, which would close an fd taken by the parent.
    //
    // THE DEADLINE CAN MOVE WHILE THE BOX RUNS (`kern update --timeout`, the SDK's `set_timeout`).
    // It is kept in the box's deadline sidecar with this process's pid and start-time; the updater
    // rewrites it and sends SIGUSR1. SIGUSR1 stays BLOCKED except inside `ppoll`, which unblocks it
    // atomically for the wait, so a wake sent between reading the file and starting to wait is not
    // lost: it is delivered the moment the wait begins. Nothing here wakes on a period.
    let me = unsafe { libc::getpid() };
    let mut original: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        let mut usr1: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut usr1);
        libc::sigaddset(&mut usr1, libc::SIGUSR1);
        libc::sigprocmask(libc::SIG_BLOCK, &usr1, &mut original);
    }
    let mut wait_mask = original;
    unsafe {
        libc::sigdelset(&mut wait_mask, libc::SIGUSR1);
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_deadline_moved as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
    }
    let mut owned = registry::Deadline {
        at_unix_ms: registry::unix_ms().saturating_add(secs.saturating_mul(1000)),
        watchdog: me,
        watchdog_start: registry::proc_starttime(me),
    };
    let _ = registry::set_box_deadline(&name, sup_pid, owned);
    let mut pin = crate::pidfd::PidFd::open(sup_pid);
    let expired = loop {
        // The file is the deadline; this process's own copy covers a file that cannot be read. A
        // file naming ANOTHER watchdog means this one was replaced: it leaves, the other enforces.
        match registry::box_deadline(&name, sup_pid) {
            Some(d) if d.watchdog == me => owned = d,
            Some(_) => break false,
            None => {}
        }
        if owned.at_unix_ms == 0 {
            break false; // disarmed: `--timeout 0`
        }
        let now = registry::unix_ms();
        if now >= owned.at_unix_ms {
            break true;
        }
        let fd = crate::pidfd::PidFd::raw_of(&pin);
        match unsafe { wait_exit_or_wake(fd, owned.at_unix_ms - now, &wait_mask) } {
            Waited::Exited => break false, // nothing left to stop
            Waited::Unwaitable => {
                // An fd that cannot be waited on: wait on the clock and the wake alone.
                pin = None;
            }
            Waited::Expired | Waited::Woken => {}
        }
    };
    drop(pin);
    // The mask back as it was, so nothing `stop` starts inherits a blocked SIGUSR1.
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, &original, std::ptr::null_mut()) };
    // Exact (name,pid)-PAIR probe: a by-name `find` would test the pid against whichever same-name
    // entry readdir yields first - a duplicate entry (fail-open unclaimed start / pre-claim kern)
    // could shadow the tracked box and the timeout would silently never fire.
    if expired && registry::pair_alive(&name, sup_pid) {
        let _ = stop(std::slice::from_ref(&name), false);
    }
    if registry::box_deadline(&name, sup_pid).is_some_and(|d| d.watchdog == me) {
        registry::clear_box_deadline(&name, sup_pid);
    }
    unsafe { libc::_exit(0) };
}

/// SIGUSR1 in a deadline watchdog: nothing to do in the handler, the interrupted wait re-reads.
extern "C" fn on_deadline_moved(_sig: libc::c_int) {}

/// How a watchdog's wait ended.
enum Waited {
    /// The supervisor exited: the box is gone.
    Exited,
    /// The time asked for passed.
    Expired,
    /// SIGUSR1: the deadline may have moved.
    Woken,
    /// The pidfd reported something other than readable: it cannot be waited on.
    Unwaitable,
}

/// Wait up to `ms` for the supervisor behind `pidfd` (none when negative) to exit, with `mask` in
/// force during the wait (SIGUSR1 unblocked) and blocked again after it.
unsafe fn wait_exit_or_wake(pidfd: i32, ms: u64, mask: &libc::sigset_t) -> Waited {
    let ts = libc::timespec {
        // `i64`, not `libc::time_t`, which `libc` deprecates on musl (its width changed in musl
        // 1.2): 64 bits on every target kern ships, and one where it is not would not build rather
        // than truncate, the rule `kern_isolation`'s `TimeSecs` follows.
        tv_sec: i64::try_from(ms / 1000).unwrap_or(i64::MAX),
        tv_nsec: ((ms % 1000) * 1_000_000) as libc::c_long,
    };
    let mut pfd = libc::pollfd {
        fd: pidfd,
        events: libc::POLLIN,
        revents: 0,
    };
    let (fds, n) = if pidfd >= 0 {
        (&mut pfd as *mut libc::pollfd, 1)
    } else {
        (std::ptr::null_mut(), 0)
    };
    let r = libc::ppoll(fds, n, &ts, mask);
    if r > 0 {
        return if pfd.revents & libc::POLLIN != 0 {
            Waited::Exited
        } else {
            Waited::Unwaitable
        };
    }
    if r == 0 {
        return Waited::Expired;
    }
    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
        Waited::Woken
    } else {
        // Not a wait at all (EINVAL, ENOMEM): a second's pause keeps a persistent error from
        // spinning, and the loop re-reads the deadline after it.
        libc::sleep(1);
        Waited::Expired
    }
}

/// Run one health probe inside the box and report whether it succeeded (exit 0). Forks a child that
/// `exec_in_box`es the probe (so the checker itself stays on the host); `timeout` > 0 is enforced
/// inside `exec_in_box`, which SIGKILLs the whole in-box probe group on expiry (→ non-zero) so a hung
/// check neither stalls the checker nor leaks a live process into the box each interval.
/// `env` is the environment kern gave the box, recorded at start (`registry::box_env`).
///
/// PASSED IN, NOT INHERITED FROM `/proc`. `exec_in_box` inherits the box's environment by reading
/// `/proc/<pid1>/environ`, and that read fails for every image whose workload runs as a non-root
/// user. MEASURED on `rabbitmq:3.12-management-alpine`: the probe ran with a bare `PATH`,
/// `rabbitmq-diagnostics` was not on it, and the image's own `HEALTHCHECK` reported the service
/// UNHEALTHY while its management API answered 200. A health check that cannot find the binary it
/// was told to run reports on kern's environment, not on the service.
/// Everything about the BOX that a probe has to reproduce, read from its registry entry.
///
/// A struct and not seven parameters because the list is one idea: "run this the way the workload
/// runs". Each field arrived from a defect where the probe differed from the workload on exactly
/// that axis, and the grouping is what keeps the next one from being added as an eighth argument
/// nobody passes at the second call site.
pub(crate) struct ProbeAs<'a> {
    /// The environment kern gave the box, recorded at start (`registry::box_env`).
    pub env: &'a [(String, String)],
    /// `--health-timeout`, 0 for none.
    pub timeout: u64,
    /// The box's RECORDED seccomp filter, so the probe runs under PID 1's posture.
    pub seccomp_mode: kern_isolation::SeccompFilter,
    /// The box's `--workdir`, or `None` for a box that named none.
    ///
    /// THE PROBE RUNS WHERE THE WORKLOAD RUNS, which is what Docker does: a check is written by the
    /// same author, in the same file, as the command beside it. This was `None`, so every probe ran
    /// in `/` while the workload ran in its workdir, and a relative path in a check could never be
    /// found. MEASURED with a discriminator: a box with `-w /etc` and
    /// `--health-cmd 'test -f hostname'` reported UNHEALTHY, the same box with the absolute path
    /// reported HEALTHY, and a probe running `pwd` printed `/`. It cost a whole stack: Elastic's own
    /// compose file checks `[ -f config/certs/es01/es01.crt ]`, relative to
    /// `/usr/share/elasticsearch`, so `setup` stayed unhealthy with the file present and every
    /// service behind `condition: service_healthy` refused to start.
    pub workdir: Option<&'a str>,
    /// The uid/gid the WORKLOAD runs as, and the groups it was given. See `exec_in_box`: a probe
    /// with more access than the service it watches reports healthy for a service that cannot run.
    pub run_as: Option<(u32, u32)>,
    pub extra_gids: &'a [u32],
    /// The box keeps its supplementary groups (a GPU grant that needs one): a `nvidia-smi` check
    /// must reach the nodes the workload reaches. See `kern_isolation::SandboxSpec::keep_groups`.
    pub keep_groups: bool,
    /// The box's `--landlock-rw` write allowlist, re-applied to the probe: see the call below.
    pub landlock_rw: &'a [String],
}

pub(crate) fn run_probe(pid1: i32, probe: &[String], b: &ProbeAs<'_>) -> bool {
    let (env, timeout, seccomp_mode) = (b.env, b.timeout, b.seccomp_mode);
    let (workdir, run_as, extra_gids) = (b.workdir, b.run_as, b.extra_gids);
    let landlock_rw = b.landlock_rw;
    let to = (timeout > 0).then_some(timeout);
    let probe_pid = unsafe { libc::fork() };
    if probe_pid == 0 {
        // A health probe never warns about the scope-path cap gap (it runs every interval). It keeps
        // the dangerous BASELINE drop (`CapSpec::default()`), unchanged from before this parameter
        // existed: a probe is not `kern exec`, and matching it to a box's `--cap-drop ALL` could break
        // a check that needs a baseline cap. Reapplying the box's own spec to the probe is a separate,
        // separately-validated follow-up; this increment fixes the `kern exec` contract only.
        //
        // The seccomp mode is the box's RECORDED mode (read from its registry entry by the caller), so
        // the probe installs the SAME filter as PID 1 by construction - not by assuming the checker's
        // environment still equals the box's creation environment.
        let code = exec_in_box(
            pid1,
            probe,
            env,
            workdir,
            None,
            None,
            to,
            false,
            &kern_isolation::CapSpec::default(),
            seccomp_mode,
            // kern's own probe: the stricter side, whatever the box chose.
            true,
            // A health probe is kern's OWN command (the `--health-cmd`), run to decide liveness, not
            // the workload proper: keep it at the baseline (no box AppArmor), consistent with its
            // baseline caps above, so a confining profile can't wedge the very check kern uses to
            // decide health. Caveat, stated plainly: the probe target is a binary in the box's
            // workload-writable rootfs, so a workload that overwrites it gets one AppArmor-unconfined
            // (still seccomp- and namespace-confined) run per interval. A deliberate, documented
            // tradeoff, the same one taken for the probe's baseline caps; applying the profile here is
            // the separately-tracked follow-up.
            None,
            // A PROBE THAT REFUSES REPORTS A HEALTHY BOX AS UNHEALTHY, and that is what `Refuse`
            // would do here. The placement fails for a cause the box has no part in: cgroup v2
            // delegation containment forbids the migration from a caller sitting outside the tree
            // kern's cgroups live in, measured on WSL2 with `systemd=true`. Refusing there marks
            // EVERY box with a `--health-cmd` permanently unhealthy, for a host property, with
            // nothing in the health output naming the cause. That is a broken feature reported as a
            // broken box, which is strictly worse than what the refusal protects against.
            //
            // WHAT IT COSTS, stated rather than glossed: on such a host the probe runs outside the
            // box's `--memory`/`--pids-limit`. The probe command is kern's own, from the registry, so
            // a workload cannot choose it, but the BINARY it names lives in the workload-writable
            // rootfs. This is the identical tradeoff already taken and documented four lines above
            // for the probe's baseline caps and its unconfined AppArmor, and it applies on the same
            // narrow set of hosts.
            //
            // AND IT PROCEEDS SILENTLY, because the only stream it could speak on goes nowhere.
            //
            // The first version of this used `ProceedWithWarning` on the first probe and quiet after,
            // on the reasoning that a line every interval trains the reader to skip it. MEASURED
            // before shipping that reasoning: a marker written to fd 2 from inside the probe's child
            // appears in a foreground `kern exec` (the positive control) and does NOT appear in
            // `kern logs`, nor in the box's log file, which stays 0 bytes. The detached supervisor's
            // stdout and stderr are the same pipe and nothing reads it, so a warning there is written
            // into a hole. A notice nobody can read is the silent-success shape this codebase
            // refuses, and keeping it would have been worse than not having it: it would have looked
            // like the condition was reported.
            //
            // The condition IS reported, in the one place an operator looks when a host behaves like
            // this: `kern doctor`'s scope-toll row names it, alongside the `kern exec` consequence
            // that has the same cause. See `check_scope_toll`.
            kern_isolation::Unplaceable::ProceedQuietly,
            // A health probe has no terminal, so there is no handover: `-it` never applies to it.
            None,
            // AS THE WORKLOAD, not as box root: see the parameter's doc on `exec_in_box`. A probe
            // with more access than the service it watches reports healthy for a service that
            // cannot run.
            run_as,
            extra_gids,
            b.keep_groups,
            // THE BOX'S WRITE ALLOWLIST APPLIES TO THE PROBE TOO, which is the opposite of the choice
            // made for its capabilities and its AppArmor profile two paragraphs up, and for a reason
            // the other two do not have: the box's own scratch set (`/dev`, `/tmp`, `/run`, `/proc`)
            // is granted by the same code, so a check that writes anywhere a check normally writes is
            // unaffected, while the binary it names lives in the workload-writable rootfs. Leaving it
            // ungranted would hand a workload that overwrote that binary one unconfined-write run per
            // interval, in a box whose entire point was that its writes are confined. The empty list
            // is every box that did not pass `--landlock-rw`, where this is a no-op.
            landlock_rw,
        )
        .unwrap_or(1);
        unsafe { libc::_exit(code) };
    }
    if probe_pid <= 0 {
        return false;
    }
    let mut st = 0i32;
    if crate::eintr::waitpid(probe_pid, &mut st, 0) <= 0 {
        return false;
    }
    libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0
}

/// The on-failure restart contract for one box: whether to retry at all, and how many times.
/// Grouped so the supervisor keeps a readable signature as the contract grows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Restart {
    /// `--restart` (on-failure). `false` = run once, never retry.
    pub(crate) on_failure: bool,
    /// Docker `always`/`unless-stopped` on a POD MEMBER: restart on ANY exit (including 0), uncapped,
    /// via THIS in-process supervisor (it dies with the stack). A STANDALONE always/unless-stopped box
    /// takes the systemd path instead; a pod member cannot, as it needs the pod holder's namespace.
    pub(crate) always: bool,
    /// `--restart-max` / compose `on-failure:N`. 0 = kern's built-in cap. Not applied when `always`.
    pub(crate) max: u32,
}

/// What to do when a box's health check turns it "unhealthy" (`--health-action`).
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum HealthAction {
    /// Record the status only (Docker's default) - an orchestrator decides what to do.
    None,
    /// Kill the box so the supervisor restarts it (implies the on-failure restart policy).
    Restart,
    /// Stop the box entirely (no restart).
    Stop,
}

/// Parse `--health-action <restart|stop|none>` (default `none`).
pub(crate) fn parse_health_action(s: Option<&str>) -> Result<HealthAction, Error> {
    match s {
        None | Some("none") => Ok(HealthAction::None),
        Some("restart") => Ok(HealthAction::Restart),
        Some("stop") => Ok(HealthAction::Stop),
        Some(o) => Err(Error::Sandbox(format!(
            "invalid --health-action '{o}' (expected restart, stop or none)"
        ))),
    }
}

/// The health-check policy for a box (`--health-*`).
///
/// `probe` carries the FORM as well as the command (`kern_oci::HealthTest`): `--health-cmd` is
/// Docker's `CMD-SHELL`, `--health-cmd-argv` its `CMD`, and an image's own `HEALTHCHECK` is
/// whichever of the two the image wrote. Flattening the two into a shell string is what made a
/// shell-less image permanently unhealthy; see `HealthTest`.
pub(crate) struct HealthConfig {
    pub(crate) probe: Option<kern_oci::HealthTest>,
    /// MILLISECONDS between probes. The cadence is the one time a compose file writes under a second.
    pub(crate) interval_ms: u64,
    pub(crate) retries: u32,
    pub(crate) start_period: u64,
    /// Probe cadence INSIDE the start period, MILLISECONDS (0 = none declared: use the interval).
    pub(crate) start_interval_ms: u64,
    pub(crate) timeout: u64,
    pub(crate) action: HealthAction,
}

impl HealthConfig {
    /// The same policy, owned, for a checker that outlives `box_run`'s borrowed args - or `None`
    /// when there is no check to run, which is the one question every caller asks first.
    ///
    /// ONE CONVERSION FOR BOTH LAUNCH PATHS. Each used to build `OwnedHealth` field by field at its
    /// own call site, from different sources, which is how a flag comes to mean one thing detached
    /// and another in the foreground.
    pub(crate) fn into_owned(self) -> Option<OwnedHealth> {
        let probe = self.probe?;
        Some(OwnedHealth {
            probe,
            interval_ms: self.interval_ms,
            retries: self.retries,
            start_period: self.start_period,
            start_interval_ms: self.start_interval_ms,
            timeout: self.timeout,
            action: self.action,
        })
    }
}

/// Owned health policy handed to the forked checker (it outlives `box_run`'s borrowed args).
pub(crate) struct OwnedHealth {
    pub(crate) probe: kern_oci::HealthTest,
    pub(crate) interval_ms: u64,
    pub(crate) retries: u32,
    pub(crate) start_period: u64,
    pub(crate) start_interval_ms: u64,
    pub(crate) timeout: u64,
    pub(crate) action: HealthAction,
}

/// Arm `PR_SET_PDEATHSIG(SIGKILL)`: SIGKILL this process when its parent dies - the die-with-parent
/// link for a foreground box. Survives a non-setuid `execve`.
pub(crate) fn arm_pdeathsig() {
    unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        );
    }
}

/// `waitpid` a child to completion, retrying on `EINTR`; returns the raw status (0 on a wait error, so
/// a caller reading it as "exited 0" degrades safe).
pub(crate) fn reap(child: libc::pid_t) -> libc::c_int {
    let mut status: libc::c_int = 0;
    loop {
        let w = unsafe { libc::waitpid(child, &mut status, 0) };
        if w < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
    status
}

/// The write-end fd of the freeze file, published for the signal handler while a commit holds a box
/// frozen. `-1` when no commit is freezing. A signal that would kill the commit process (and so skip the
/// `FreezeGuard::drop` thaw) is caught, the box is thawed via this fd with an async-signal-safe raw
/// `write`, and the signal is re-raised with its default disposition.
pub(crate) static FREEZE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Async-signal-safe: thaw the frozen box (raw `write` of "0") then re-raise `sig` so the process still
/// dies as the signal intends. Installed with `SA_RESETHAND`, so the disposition is already reset to
/// `SIG_DFL` on entry and the re-raise takes the default action. Only `write` and `raise` are used here,
/// both on POSIX's async-signal-safe list (`signal()` is NOT guaranteed to be, so it is avoided).
pub(crate) extern "C" fn thaw_on_fatal_signal(sig: i32) {
    let fd = FREEZE_FD.load(std::sync::atomic::Ordering::SeqCst);
    if fd >= 0 {
        unsafe { libc::write(fd, b"0".as_ptr() as *const libc::c_void, 1) };
    }
    unsafe { libc::raise(sig) };
}

/// RAII cgroup-freezer guard: freezes a box's cgroup on construction and thaws it on drop. Used by
/// `commit` to stop the workload for the duration of the rootfs snapshot (a frozen cgroup runs no task,
/// so no file can be swapped mid-copy). `thaw_path` is `Some` ONLY when this guard is the one that
/// transitioned the cgroup 0 -> 1; if the box has no dedicated cgroup, the write fails, or the box was
/// ALREADY frozen (the user ran `kern pause`), it is `None` and drop leaves the freeze state untouched,
/// so committing a paused box never silently un-pauses it.
///
/// Drop alone is NOT a sufficient safety net: SIGINT (Ctrl-C), SIGTERM, `process::exit`, and
/// `panic = "abort"` all skip destructors, which would leave the box frozen forever. So while WE hold the
/// freeze, SIGINT/SIGTERM/SIGHUP are trapped by [`thaw_on_fatal_signal`] (which thaws and re-raises), and
/// `kern stop`/`kern unpause` thaw a box they find frozen, giving a recovery path even for SIGKILL/OOM
/// that no handler can catch. The freeze is never a state you can only leave if a destructor ran.
pub(crate) struct FreezeGuard {
    pub(crate) thaw_path: Option<std::path::PathBuf>,
    pub(crate) freeze_fd: i32,
    pub(crate) old_handlers: Vec<(i32, libc::sigaction)>,
}

impl FreezeGuard {
    const TRAP: [i32; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

    pub(crate) fn freeze(box_pid: i32) -> FreezeGuard {
        let none = || FreezeGuard {
            thaw_path: None,
            freeze_fd: -1,
            old_handlers: Vec::new(),
        };
        let Some(cg) = registry::box_cgroup(box_pid) else {
            return none();
        };
        let freeze = cg.join("cgroup.freeze");
        // Preserve a pre-existing freeze: if the box is already paused, snapshot under it and do NOT thaw
        // on drop (that would un-pause a box the user deliberately paused). NOTE: `cgroup.freeze` has no
        // compare-and-swap, so a `kern pause` racing in the window between this read and our write below
        // could be undone by our drop-thaw. The window is tiny (a pause landing during an active commit)
        // and the consequence is a resumed box, not a security boundary crossing; a lossless fix isn't
        // possible with a plain cgroup file, so this is a documented known window rather than a guarantee.
        let already_frozen = std::fs::read_to_string(&freeze)
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        if already_frozen {
            return none();
        }
        if std::fs::write(&freeze, "1").is_err() {
            return none();
        }
        // The freeze is asynchronous; wait (bounded) until the cgroup reports `frozen 1` so the snapshot
        // starts only once every task is actually stopped. If it never settles within the budget, warn
        // and proceed rather than block commit forever, so the operator knows the TOCTOU protection did
        // not fully engage for this snapshot.
        let events = cg.join("cgroup.events");
        let mut settled = false;
        for _ in 0..200 {
            match std::fs::read_to_string(&events) {
                Ok(s) if s.lines().any(|l| l.trim() == "frozen 1") => {
                    settled = true;
                    break;
                }
                _ => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        if !settled {
            eprintln!(
                "kern: warning: box did not report 'frozen' within 1s; the commit snapshot proceeds \
                 WITHOUT the freeze, so a concurrent write could race it"
            );
        }
        // Arm the signal-safe thaw: publish an fd to the freeze file and trap the interactive/kill signals
        // that would otherwise skip Drop and strand the box frozen.
        let mut freeze_fd = -1;
        let mut old_handlers = Vec::new();
        let cpath = std::ffi::CString::new(freeze.as_os_str().as_encoded_bytes()).ok();
        if let Some(cp) = cpath {
            freeze_fd = unsafe { libc::open(cp.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
            if freeze_fd >= 0 {
                FREEZE_FD.store(freeze_fd, std::sync::atomic::Ordering::SeqCst);
                for &sig in &Self::TRAP {
                    unsafe {
                        let mut new: libc::sigaction = std::mem::zeroed();
                        new.sa_sigaction = thaw_on_fatal_signal as extern "C" fn(libc::c_int)
                            as libc::sighandler_t;
                        libc::sigemptyset(&mut new.sa_mask);
                        // SA_RESETHAND: the kernel resets the handler to SIG_DFL before invoking it, so the
                        // handler's re-raise dies by default action without any (non-async-signal-safe)
                        // signal() call. Restore-via-sigaction on Drop covers the normal path.
                        new.sa_flags = libc::SA_RESETHAND;
                        let mut old: libc::sigaction = std::mem::zeroed();
                        if libc::sigaction(sig, &new, &mut old) == 0 {
                            old_handlers.push((sig, old));
                        }
                    }
                }
            }
        }
        FreezeGuard {
            thaw_path: Some(freeze),
            freeze_fd,
            old_handlers,
        }
    }
}

impl Drop for FreezeGuard {
    fn drop(&mut self) {
        // Restore the original signal handlers and stop publishing the fd BEFORE the normal thaw.
        for (sig, old) in &self.old_handlers {
            unsafe { libc::sigaction(*sig, old, std::ptr::null_mut()) };
        }
        if self.freeze_fd >= 0 {
            FREEZE_FD.store(-1, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(p) = &self.thaw_path {
            let _ = std::fs::write(p, "0");
        }
        if self.freeze_fd >= 0 {
            unsafe { libc::close(self.freeze_fd) };
        }
    }
}

/// A running box's current health status by NAME (`healthy`/`unhealthy`/`starting`/empty). The
/// sidecar is keyed `name-pid`, so resolve the pid via the registry first; a box that has already
/// left the registry reads as empty (which the caller treats as "not yet healthy").
pub(crate) fn current_health(name: &str) -> String {
    registry::find(name)
        .map(|i| registry::health_of(name, i.pid))
        .unwrap_or_default()
}

#[cfg(test)]
mod signal_mask_tests {
    use super::{init_hears_no_alloc, init_hears_signal, mask_in_status};

    /// The `SigCgt:`/`SigIgn:` masks, read once for both readers; and the allocation-free reader
    /// answers as the ordinary one does, signal by signal, on a live process.
    #[test]
    fn the_signal_masks_read_alike_with_and_without_allocation() {
        let status = b"Name:\tsh\nSigIgn:\t0000000000000004\nSigCgt:\t0000000000004002\n";
        assert_eq!(mask_in_status(status, b"SigIgn:"), Some(4));
        assert_eq!(mask_in_status(status, b"SigCgt:"), Some(0x4002));
        assert_eq!(mask_in_status(status, b"SigBlk:"), None);
        assert_eq!(mask_in_status(b"SigCgt:\tzz\n", b"SigCgt:"), None);
        // A program at rest that catches TERM, ignores USR1 and holds USR2 blocked. Not this process: every
        // thread it starts blocks all signals for an instant.
        let mut sh = std::process::Command::new("sh");
        sh.args(["-c", "trap '' USR1; trap : TERM; echo ready; read x"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        // SAFETY: only async-signal-safe calls, on a set of this closure's own.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut sh, || {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGUSR2);
                libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
                Ok(())
            });
        }
        let mut child = sh.spawn().expect("sh");
        let mut ready = [0u8; 6];
        let out = child.stdout.as_mut().expect("its output");
        std::io::Read::read_exact(out, &mut ready).expect("ready");
        let pid = child.id() as i32;
        for sig in 1..=64 {
            // SAFETY: reads a /proc file through libc into a stack buffer.
            let bare = unsafe { init_hears_no_alloc(pid, sig) };
            assert_eq!(bare, init_hears_signal(pid, sig), "signal {sig}");
        }
        for (sig, heard) in [
            (libc::SIGTERM, true),
            (libc::SIGUSR1, true),
            (libc::SIGUSR2, true),
            (libc::SIGQUIT, false),
        ] {
            assert_eq!(init_hears_signal(pid, sig), heard, "signal {sig}");
        }
        drop(child.stdin.take());
        let _ = child.wait();
        // Unreadable: the grace is kept.
        assert!(unsafe { init_hears_no_alloc(i32::MAX, 15) });
    }
}
