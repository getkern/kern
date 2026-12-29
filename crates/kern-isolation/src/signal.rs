//! A signal for a process of a box, delivered also where the computer's own policy refuses it.
//!
//! AppArmor attaches a profile by the PATH a program is run from, and does so inside a box too: a
//! computer whose `mysql-server` package installed `/etc/apparmor.d/usr.sbin.mysqld` confines the
//! `/usr/sbin/mysqld` of every box. Such a profile takes signals from `peer=unconfined` alone, and
//! kern run from an editor's terminal, or under a profile of its own, has another label. MEASURED
//! with `mysql:8.4`: `pidfd_send_signal` and `kill` answered `EACCES` to `SIGTERM` and to `SIGKILL`,
//! `kern stop` gave up after 12 s, and the `kern start` after it ran a second server on the files
//! the first still held.

use libc::{c_int, c_long};

/// What the child of [`deliver`] says of the signal it sent: its exit code.
const SENT: c_int = 0;

/// Send `sig` to the process `pidfd` pins, or to `pid` where there is no pidfd (a negative one).
/// Whether it was delivered.
///
/// ESRCH ON THE PIDFD IS FINAL: the process is gone and its number may be someone else's by now.
/// Any other refusal leaves the target the process it was, so the plain `kill` is tried, and after
/// `EACCES`, which is a policy's answer and never that of the owner check, [`as_unconfined`].
///
/// A `pid` that is not positive is never signalled: `kill(0)` is the caller's own group and
/// `kill(-1)` every process of the user.
///
/// # Safety
/// Async-signal-safe: raw system calls and nothing else, for signal handlers and children of a
/// `fork`. `pidfd` is a pidfd or negative.
pub unsafe fn deliver(pidfd: c_int, pid: c_int, sig: c_int) -> bool {
    if pidfd >= 0 {
        if libc::syscall(libc::SYS_pidfd_send_signal, pidfd, sig, 0, 0) == 0 {
            return true;
        }
        if *libc::__errno_location() == libc::ESRCH {
            return false;
        }
    }
    if pid > 0 {
        if libc::kill(pid, sig) == 0 {
            return true;
        }
    } else if pidfd < 0 {
        return false;
    }
    *libc::__errno_location() == libc::EACCES && as_unconfined(pidfd, pid, sig)
}

/// Whether there is a process `pid` that this user may signal, or that the computer's policy keeps
/// from it: signal 0 asks and delivers nothing. `false` for another user's (`EPERM`) and for a `pid`
/// that is not positive, of which `kill` would answer for a whole group.
///
/// A POLICY REFUSES THE QUESTION TOO. MEASURED on Ubuntu 24.04, with a profile that has not the
/// `signal (receive) set=("exists")` of AppArmor's own `abstractions/base`: `EACCES`, which was read
/// as "gone", so `kern stop` said "stopped" of a program that went on running.
pub fn alive(pid: c_int) -> bool {
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 to one process; integers only, and the thread's own `errno`.
    unsafe { libc::kill(pid, 0) == 0 || *libc::__errno_location() == libc::EACCES }
}

/// Send `sig` from a child that has taken the label `unconfined`, the one a profile's
/// `signal (receive) peer=unconfined` names. AppArmor lets a process with no confinement of its own
/// take it; one that is confined, or a computer that forbids the change, is refused, and so is the
/// signal. The caller keeps its own label.
///
/// # Safety
/// As [`deliver`].
unsafe fn as_unconfined(pidfd: c_int, pid: c_int, sig: c_int) -> bool {
    // THE CHILD MAY BE BORN IN THE BOX'S PID NAMESPACE: a kern in the foreground has made it for its
    // children, and there `pid` is no process, or another one. A pidfd names the same process from
    // anywhere. MEASURED on Ubuntu 24.04: ESRCH, and Ctrl-C never reached the program.
    let opened = if pidfd < 0 {
        c_int::try_from(libc::syscall(libc::SYS_pidfd_open, pid, 0)).unwrap_or(-1)
    } else {
        -1
    };
    let pidfd = pidfd.max(opened);
    // From inside, the kernel takes a SIGKILL or a SIGSTOP for the namespace's init and drops it.
    let inside = !children_are_born_here();
    let sent = !(inside && (pidfd < 0 || matches!(sig, libc::SIGKILL | libc::SIGSTOP)))
        && send_from_child(pidfd, pid, sig);
    if opened >= 0 {
        libc::close(opened);
    }
    sent
}

/// Whether a child of this process is in its own PID namespace: `false` also when it cannot be asked.
///
/// # Safety
/// Async-signal-safe.
unsafe fn children_are_born_here() -> bool {
    let inode = |of: &core::ffi::CStr| {
        // SAFETY: a NUL-terminated path and a structure this frame owns, read only when filled.
        unsafe {
            let mut st: libc::stat = core::mem::zeroed();
            (libc::stat(of.as_ptr(), &mut st) == 0).then_some(st.st_ino)
        }
    };
    let own = inode(c"/proc/self/ns/pid");
    own.is_some() && own == inode(c"/proc/self/ns/pid_for_children")
}

/// End a box by its init `pid`: `SIGKILL` as [`deliver`] sends it, and where no signal is taken, by
/// the box's cgroup, of which no policy is asked.
///
/// # Safety
/// As [`deliver`].
pub unsafe fn end_box(pidfd: c_int, pid: c_int) -> bool {
    deliver(pidfd, pid, libc::SIGKILL) || (alive(pid) && kill_leaf_of(pid))
}

/// Write `cgroup.kill` in the cgroup of `pid`, ONLY when that is a leaf kern made for one box and this
/// process is not in it: any other holds processes that are nobody's to end (a terminal's scope).
///
/// # Safety
/// Async-signal-safe: buffers of this frame and raw system calls.
unsafe fn kill_leaf_of(pid: c_int) -> bool {
    const ROOT: &[u8] = b"/sys/fs/cgroup";
    const KILL: &[u8] = b"/cgroup.kill\0";
    let (mut theirs, mut ours) = ([0u8; 1024], [0u8; 1024]);
    let mut name = [0u8; 32];
    let Some(theirs) = proc_cgroup(pid_path(pid, &mut name), &mut theirs) else {
        return false;
    };
    let Some(ours) = proc_cgroup(c"/proc/self/cgroup".to_bytes_with_nul(), &mut ours) else {
        return false;
    };
    if !is_a_box_leaf_without(theirs, ours) {
        return false;
    }
    let mut path = [0u8; ROOT.len() + 1024 + KILL.len()];
    let mut at = 0;
    for part in [ROOT, theirs, KILL] {
        let Some(to) = path.get_mut(at..at + part.len()) else {
            return false;
        };
        to.copy_from_slice(part);
        at += part.len();
    }
    let fd = libc::open(path.as_ptr().cast(), libc::O_WRONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return false;
    }
    let wrote = libc::write(fd, c"1".as_ptr().cast(), 1) == 1;
    libc::close(fd);
    wrote
}

/// Whether the cgroup `theirs` is one box's leaf, and `ours` is neither it nor below it.
fn is_a_box_leaf_without(theirs: &[u8], ours: &[u8]) -> bool {
    let leaf = theirs.rsplit(|b| *b == b'/').next().unwrap_or(&[]);
    let inside = ours
        .strip_prefix(theirs)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"));
    leaf.starts_with(crate::cgroup::BOX_LEAF_PREFIX.as_bytes())
        && !inside
        && !theirs.contains(&0)
        && !theirs.windows(3).any(|w| w == b"/..")
}

/// `/proc/<pid>/cgroup` and its NUL, written in `buf` with no allocation. `pid` is positive.
fn pid_path(pid: c_int, buf: &mut [u8; 32]) -> &[u8] {
    const HEAD: &[u8] = b"/proc/";
    const TAIL: &[u8] = b"/cgroup\0";
    let mut at = buf.len() - TAIL.len();
    buf[at..].copy_from_slice(TAIL);
    let mut n = pid.unsigned_abs();
    loop {
        at -= 1;
        buf[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    at -= HEAD.len();
    buf[at..at + HEAD.len()].copy_from_slice(HEAD);
    &buf[at..]
}

/// The cgroup v2 path in the `/proc/.../cgroup` file `path` (NUL-terminated), read in `buf`. `None`
/// when there is none, or when it fills the buffer and may be cut.
///
/// # Safety
/// Async-signal-safe.
unsafe fn proc_cgroup<'a>(path: &[u8], buf: &'a mut [u8; 1024]) -> Option<&'a [u8]> {
    debug_assert_eq!(path.last(), Some(&0));
    let fd = libc::open(path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return None;
    }
    let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
    libc::close(fd);
    let n = usize::try_from(n).ok().filter(|n| *n < buf.len())?;
    buf.get(..n)?
        .split(|b| *b == b'\n')
        .find_map(|l| l.strip_prefix(b"0::"))
}

/// The child of [`as_unconfined`]: the label, the signal, and what became of it.
///
/// # Safety
/// As [`deliver`].
unsafe fn send_from_child(pidfd: c_int, pid: c_int, sig: c_int) -> bool {
    // A RAW `clone` AND NOT `fork`: libc's runs handlers that are not async-signal-safe. No exit
    // signal, so a handler or a `waitpid` for another child never sees this one, and `CLONE_VFORK`,
    // so the caller goes on when the signal has been sent.
    // SAFETY: no new stack and no shared memory: the child runs on its own copy of this one.
    let child = libc::syscall(libc::SYS_clone, c_long::from(libc::CLONE_VFORK), 0, 0, 0, 0);
    if child == 0 {
        for name in [
            c"/proc/self/attr/apparmor/current",
            c"/proc/self/attr/current",
        ] {
            let fd = libc::open(name.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                continue;
            }
            const ASK: &[u8] = b"changeprofile unconfined";
            if libc::write(fd, ASK.as_ptr().cast(), ASK.len()) == ASK.len() as isize {
                break;
            }
        }
        let sent = if pidfd >= 0 {
            libc::syscall(libc::SYS_pidfd_send_signal, pidfd, sig, 0, 0) == 0
        } else {
            libc::kill(pid, sig) == 0
        };
        libc::_exit(if sent { SENT } else { SENT + 1 });
    }
    let Ok(child) = c_int::try_from(child) else {
        return false;
    };
    if child < 0 {
        return false;
    }
    let mut status = 0;
    loop {
        // `__WALL`: a child with no exit signal is not one a plain wait sees.
        let r = libc::waitpid(child, &mut status, libc::__WALL);
        if r == child {
            return libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == SENT;
        }
        if r >= 0 || *libc::__errno_location() != libc::EINTR {
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The path of a pid's cgroup file is written right at both ends of the numbers there are.
    #[test]
    fn a_pid_is_spelled_without_allocating() {
        for (pid, want) in [
            (1, &b"/proc/1/cgroup\0"[..]),
            (4_194_304, b"/proc/4194304/cgroup\0"),
            (c_int::MAX, b"/proc/2147483647/cgroup\0"),
        ] {
            assert_eq!(pid_path(pid, &mut [0; 32]), want);
        }
    }

    /// Only a box's own leaf is ended whole, and never the one the caller is in.
    #[test]
    fn only_a_box_leaf_of_others_is_ended_whole() {
        let leaf: &[u8] = b"/kern.slice/kern-box-web-12";
        assert!(is_a_box_leaf_without(leaf, b"/user.slice"));
        assert!(is_a_box_leaf_without(leaf, b"/kern.slice/kern-box-web-123"));
        for (theirs, ours) in [
            (leaf, leaf),
            (leaf, b"/kern.slice/kern-box-web-12/sup"),
            (b"/user.slice/app-terminal.scope", b"/other"),
            (b"/", b"/other"),
            (b"", b"/other"),
            (b"/kern-box-a/../b/kern-box-c", b"/other"),
        ] {
            assert!(!is_a_box_leaf_without(theirs, ours));
        }
        // SAFETY: this test's own process, which is in no box's leaf and is not to be ended.
        assert!(!unsafe { kill_leaf_of(c_int::try_from(std::process::id()).expect("a pid")) });
    }

    /// One that runs is alive, one that was reaped is not, and neither is a number that is no process's.
    #[test]
    fn alive_is_of_one_process() {
        let Ok(mut target) = std::process::Command::new("sleep").arg("30").spawn() else {
            eprintln!("skip: no `sleep` here");
            return;
        };
        let pid = c_int::try_from(target.id()).expect("a pid");
        assert!(alive(pid));
        target.kill().expect("kill");
        target.wait().expect("wait");
        assert!(!alive(pid) && !alive(0) && !alive(-1));
    }

    /// The child sends the signal and says so, and leaves nothing to reap; one it could not send
    /// is said not to have been.
    #[test]
    fn a_child_of_its_own_delivers_and_is_gone() {
        let Ok(mut target) = std::process::Command::new("sleep").arg("30").spawn() else {
            eprintln!("skip: no `sleep` here");
            return;
        };
        let pid = c_int::try_from(target.id()).expect("a pid");
        // SAFETY: a child of this test, which nothing else reaps.
        assert!(unsafe { as_unconfined(-1, pid, libc::SIGKILL) });
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(target.wait().expect("wait").signal(), Some(libc::SIGKILL));
        // SAFETY: as above; the pid is reaped, and signal 0 reaches nobody whoever has it now.
        assert!(!unsafe { deliver(-1, 0, libc::SIGKILL) });
        assert!(!unsafe { deliver(-1, -1, libc::SIGKILL) });
        // SAFETY: signal 65 does not exist, so nothing is sent.
        assert!(!unsafe { as_unconfined(-1, 1, 65) });
    }
}
