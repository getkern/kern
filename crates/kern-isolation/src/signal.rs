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
    if pid <= 0 {
        return false;
    }
    if libc::kill(pid, sig) == 0 {
        return true;
    }
    *libc::__errno_location() == libc::EACCES && as_unconfined(pidfd, pid, sig)
}

/// Send `sig` from a child that has taken the label `unconfined`, the one a profile's
/// `signal (receive) peer=unconfined` names. AppArmor lets a process with no confinement of its own
/// take it; one that is confined, or a computer that forbids the change, is refused, and so is the
/// signal. The caller keeps its own label.
///
/// # Safety
/// As [`deliver`].
unsafe fn as_unconfined(pidfd: c_int, pid: c_int, sig: c_int) -> bool {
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
