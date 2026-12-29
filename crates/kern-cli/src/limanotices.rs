//! `kern __lima-notices COMMAND [ARG...]`: Lima's guest agent, which tells the VM's watchers what changed on the Mac, run so
//! that telling them changes nothing.
//!
//! # Why
//!
//! A file changed on the Mac raises no inotify event in the VM, so Lima's agent makes one (`mountInotify`): it is sent the
//! file's date, as it was, and writes it to the file. A date set on the Mac meanwhile is put back. MEASURED (28/12, Lima
//! 2.x, macOS 27), a file written and its date set right after: 33 dates lost of 2512, with no box running; 0 of 2544 here.
//!
//! # How
//!
//! The one call that does it, `utimensat`, is stopped by a seccomp filter and handed to this process (user notification),
//! which gives the file the owner it has, in its place, and answers that all went well. The kernel says `IN_ATTRIB` of it,
//! as of the date, and nothing of the file is changed: not its dates, its mode, its bytes.
//!
//! What is not a file of the Mac's goes on as it was asked, and so does everything where the kernel has no such filter.
//! Installed by `install.sh` as a systemd generator, which puts this before the command Lima's own unit has.

use crate::osbfs::raw_statx;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;

/// `struct seccomp_data`, `struct seccomp_notif` and `struct seccomp_notif_resp` (`linux/seccomp.h`).
#[repr(C)]
#[derive(Clone, Copy)]
struct Call {
    nr: i32,
    arch: u32,
    ip: u64,
    args: [u64; 6],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Asked {
    id: u64,
    pid: u32,
    flags: u32,
    call: Call,
}
#[repr(C)]
struct Answer {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}
const RECV: u32 = 0xc050_2100;
const SEND: u32 = 0xc018_2101;
const ID_VALID: u32 = 0x4008_2102;
/// The call goes on as it was made.
const CONTINUE: u32 = 1;

#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc000_00b7;

/// The filesystems a folder of the Mac's is in the VM: virtiofs and sshfs, both FUSE's.
const FUSE: u64 = 0x6573_5546;
/// `<linux/stat.h>`'s: the filesystem asks who has the file.
const AT_STATX_FORCE_SYNC: libc::c_int = 0x2000;

/// Run `args`; returns only when it could not be started, with the status to exit with.
pub fn run(args: &[String]) -> i32 {
    let Some((command, rest)) = args.split_first() else {
        eprintln!("kern: usage: kern __lima-notices <command> [arg...]");
        return 2;
    };
    // WITHOUT IT THE COMMAND RUNS ALL THE SAME: the VM's ports are forwarded by the same program.
    if let Err(e) = listen() {
        eprintln!("kern: Lima's notices of changed files are left as they are: {e}");
    }
    let e = std::process::Command::new(command).args(rest).exec();
    eprintln!("kern: {command}: {e}");
    127
}

/// Put the filter on this process, and start the one that answers for it.
fn listen() -> io::Result<()> {
    let op = |code, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let unless = |k, jf| libc::sock_filter {
        code: 0x15,
        jt: 0,
        jf,
        k,
    };
    let call = u32::try_from(libc::SYS_utimensat).map_err(io::Error::other)?;
    let mut filter = [
        op(0x20, 4),
        unless(ARCH, 3),
        op(0x20, 0),
        unless(call, 1),
        op(0x06, libc::SECCOMP_RET_USER_NOTIF),
        op(0x06, libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog {
        len: u16::try_from(filter.len()).map_err(io::Error::other)?,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `getpid` and `pidfd_open` take integers; a descriptor returned is owned by nothing else.
    let command = unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0);
        owned(fd)?
    };
    // SAFETY: a program of this frame's, of the length it says; a descriptor returned is owned by nothing else.
    let calls = unsafe {
        let fd = libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &raw const program,
        );
        owned(fd)?
    };
    // THE COMMAND KEEPS THIS PROCESS'S NUMBER, which systemd knows; who answers is its child.
    // SAFETY: this process has one thread.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            answer_all(&calls, &command);
            std::process::exit(0)
        }
        _ => Ok(()),
    }
}

/// # Safety
///
/// `fd` is an error, or a descriptor just made and owned by nothing else.
unsafe fn owned(fd: libc::c_long) -> io::Result<OwnedFd> {
    match i32::try_from(fd) {
        Ok(fd) if fd >= 0 => Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Answer what is asked on `calls` until the process `command` has ended.
fn answer_all(calls: &OwnedFd, command: &OwnedFd) {
    loop {
        let mut two = [calls, command].map(|fd| libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: two `pollfd` of this frame's.
        let n = unsafe { libc::poll(two.as_mut_ptr(), 2, -1) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if n <= 0 || two[1].revents != 0 {
            return;
        }
        // SAFETY: zero is a value of each field, and the kernel asks for it.
        let mut asked: Asked = unsafe { core::mem::zeroed() };
        // SAFETY: the structure this call fills, of the size its number says.
        if unsafe { libc::ioctl(calls.as_raw_fd(), RECV as _, &raw mut asked) } != 0 {
            match io::Error::last_os_error().raw_os_error() {
                // WHO ASKED is gone, or a signal came: the next.
                Some(libc::ENOENT | libc::EINTR) => continue,
                _ => return,
            }
        }
        let told = path_of(calls, &asked).is_some_and(|p| tell(&p));
        let answer = Answer {
            id: asked.id,
            val: 0,
            error: 0,
            flags: if told { 0 } else { CONTINUE },
        };
        // SAFETY: as above. It fails when who asked is gone, which is nobody's loss.
        unsafe { libc::ioctl(calls.as_raw_fd(), SEND as _, &raw const answer) };
    }
}

/// The absolute path `asked` names, read from the memory of who asked while it is known to wait.
fn path_of(calls: &OwnedFd, asked: &Asked) -> Option<std::ffi::CString> {
    let [_, at, ..] = asked.call.args;
    let memory = std::fs::File::open(format!("/proc/{}/mem", asked.pid)).ok()?;
    let mut path = vec![0u8; 4096];
    let got = memory.read_at(&mut path, at).ok()?;
    path.truncate(got);
    let end = path.iter().position(|b| *b == 0)?;
    path.truncate(end);
    // STILL ITS MEMORY: a number may be another process's by now.
    // SAFETY: the id this call reads.
    let same = unsafe { libc::ioctl(calls.as_raw_fd(), ID_VALID as _, &raw const asked.id) } == 0;
    if !same || path.first() != Some(&b'/') {
        return None;
    }
    std::ffi::CString::new(path).ok()
}

/// Say that `path` changed, changing nothing of it. `false` when it is not of a folder of the Mac's, or could not be.
///
/// # One file, held from the look to the call
///
/// This runs as root, and a container writes in these folders: with the name read twice, a folder swapped for a link in
/// between gave a file of the VM's own the owner of a file of the Mac's.
fn tell(path: &std::ffi::CStr) -> bool {
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: a checked string; a descriptor returned is owned by nothing else.
    let Ok(file) = (unsafe { owned(libc::open(path.as_ptr(), flags).into()) }) else {
        return false;
    };
    let fd = file.as_raw_fd();
    // `f_type` is an i64 under glibc and a u64 under musl: the cast is needed on one of the two.
    #[allow(clippy::unnecessary_cast)]
    // SAFETY: a descriptor held here and a structure of this frame's that the call fills; zero is a value of it.
    let ours = unsafe {
        let mut on: libc::statfs = core::mem::zeroed();
        libc::fstatfs(fd, &raw mut on) == 0 && on.f_type as u64 == FUSE
    };
    // ASKED OF THE MAC, not of what the kernel remembers: the mode may be new.
    let how = libc::AT_EMPTY_PATH | AT_STATX_FORCE_SYNC;
    let Some(is) = ours.then(|| raw_statx(fd, c"", how).ok()).flatten() else {
        return false;
    };
    // AN OWNER GIVEN TAKES `setuid` AWAY: of such a file nothing is said.
    if is.mode & 0o6000 != 0 && is.mode & libc::S_IFMT == libc::S_IFREG {
        return true;
    }
    let (same, this) = (libc::gid_t::MAX, c"".as_ptr());
    // SAFETY: a descriptor held here and an empty string.
    unsafe { libc::fchownat(fd, this, is.uid, same, libc::AT_EMPTY_PATH) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn what_is_not_of_the_macs_is_left_to_the_call_as_it_was_made() {
        let top = std::env::temp_dir().join(format!("kern-lima-notices-{}", std::process::id()));
        std::fs::create_dir(&top).expect("a folder");
        let (file, link) = (top.join("file"), top.join("link"));
        std::fs::write(&file, "x").expect("a file");
        std::os::unix::fs::symlink("/proc/self/mem", &link).expect("a link");
        for p in [&file, &link, &top, &top.join("none")] {
            let name = std::ffi::CString::new(p.as_os_str().as_bytes()).expect("a name");
            assert!(!tell(&name), "{}", p.display());
        }
        std::fs::remove_file(&link).expect("the link");
        std::fs::remove_file(&file).expect("the file");
        std::fs::remove_dir(&top).expect("the folder");
    }
}
