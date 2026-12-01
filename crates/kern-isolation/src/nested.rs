//! A second isolation layer for one `kern exec`: a command run in its own mount and pid namespace
//! (and, asked, its own network namespace) NESTED in a running box's, with a private `/tmp`, a
//! workspace that is the box's own (`rw`), read-only (`ro`) or a copy-on-write layer over it
//! (`overlay`), and binds of box paths. This is what OpenSandbox's isolated sessions build with
//! bubblewrap inside a container; `kern compat opensandbox` builds it with this.
//!
//! WHERE IT RUNS. In the exec child, after it has joined the box's user, mount and pid namespaces
//! and BEFORE the box's seccomp filter, capabilities and identity are applied: at that point the
//! process holds the box root's capabilities in the box's user namespace, which is what creating a
//! namespace and mounting in it needs, and what it does is then confined by everything the box
//! itself is confined by. Nothing here can reach the host: every path resolves in the box's mount
//! namespace, and the new namespaces are children of the box's.
//!
//! NOTHING IS ALLOCATED IN THE CHILD. The plan is a list of prepared system calls (`CString`s built
//! by the caller before the fork); the child runs them in order and fails closed on the first that
//! fails. A plan that is not set leaves `kern exec` exactly as it was.

use std::ffi::CString;
use std::sync::OnceLock;

/// One prepared step.
pub enum Step {
    /// `mkdir(path, mode)`; an existing directory is not an error.
    Mkdir(CString, u32),
    /// `path` must already be a directory (nothing is created).
    RequireDir(CString),
    /// Make the mount at `path` read-only: a bind of it onto itself, then a remount that keeps the
    /// flags the kernel locked on the original (`nosuid`, `nodev`, `noexec`, read from `statvfs`) and
    /// adds `rdonly`. Dropping a locked flag would be refused (EPERM).
    ReadOnly(CString),
    /// `mount(source, target, fstype, flags, data)`.
    Mount {
        source: Option<CString>,
        target: CString,
        fstype: Option<CString>,
        flags: libc::c_ulong,
        data: Option<CString>,
    },
}

/// The nested isolation of one exec.
pub struct Plan {
    pub steps: Vec<Step>,
    /// A network namespace of its own (loopback only, brought up), instead of the box's.
    pub new_net: bool,
}

static PLAN: OnceLock<Plan> = OnceLock::new();

/// `ST_RELATIME` from `<sys/statvfs.h>` (the kernel's `MNT_RELATIME` as `statvfs` reports it, 4096):
/// the libc crate defines it for glibc and not for musl.
const ST_RELATIME: libc::c_ulong = 4096;

/// Ask the next `exec_in_box` of this process to nest the command in `plan`. Once per process (a
/// `kern exec` runs one command); a second call is refused.
pub fn set_exec_isolation(plan: Plan) -> Result<(), &'static str> {
    PLAN.set(plan)
        .map_err(|_| "an isolation plan is already set for this exec")
}

static ENV_UNSET: OnceLock<Vec<String>> = OnceLock::new();

/// Names the next `exec_in_box` of this process removes from the command's environment, wherever
/// they come from (the box's PID 1, its record, the caller's `-e`). Once per process.
pub fn set_exec_env_unset(names: Vec<String>) -> Result<(), &'static str> {
    ENV_UNSET
        .set(names)
        .map_err(|_| "an environment unset list is already set for this exec")
}

/// The names set by [`set_exec_env_unset`], empty when none were.
pub(crate) fn exec_env_unset() -> &'static [String] {
    ENV_UNSET.get().map_or(&[], Vec::as_slice)
}

fn fail(msg: &'static [u8]) -> ! {
    // SAFETY: write(2) and _exit with a static buffer.
    unsafe {
        libc::write(2, msg.as_ptr().cast(), msg.len());
        libc::_exit(126);
    }
}

/// Bring `lo` up in the current (new) network namespace.
fn loopback_up() -> bool {
    // SAFETY: a datagram socket for the ioctl, closed before returning; `ifr` lives on the stack.
    unsafe {
        let s = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if s < 0 {
            return false;
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;
        let ok = libc::ioctl(s, libc::SIOCGIFFLAGS as _, &mut ifr) == 0 && {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            libc::ioctl(s, libc::SIOCSIFFLAGS as _, &ifr) == 0
        };
        libc::close(s);
        ok
    }
}

/// In the exec child: build the nested namespaces and run the plan, then fork so the command is
/// PID 1 of its own pid namespace. Returns in the process that goes on to exec the command; the
/// process in between waits for it and exits with its status. Does nothing without a plan.
pub(crate) fn enter_if_asked() {
    let Some(plan) = PLAN.get() else {
        return;
    };
    let mut flags = libc::CLONE_NEWNS | libc::CLONE_NEWPID;
    if plan.new_net {
        flags |= libc::CLONE_NEWNET;
    }
    // SAFETY: unshare with namespace flags; this process holds the box root's capabilities in the
    // box's user namespace, which owns the new namespaces.
    if unsafe { libc::unshare(flags) } != 0 {
        fail(b"kern: exec: cannot create the nested namespaces for an isolated session\n");
    }
    // SAFETY: a propagation change on the new mount namespace's root, NUL-terminated literal.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        fail(b"kern: exec: cannot make the nested mount namespace private\n");
    }
    for step in &plan.steps {
        match step {
            Step::Mkdir(path, mode) => {
                // SAFETY: a prepared NUL-terminated path.
                if unsafe { libc::mkdir(path.as_ptr(), *mode) } != 0
                    // SAFETY: errno read right after the failing call.
                    && unsafe { *libc::__errno_location() } != libc::EEXIST
                {
                    fail(b"kern: exec: cannot create a mount point of the isolated session\n");
                }
            }
            Step::RequireDir(path) => {
                // SAFETY: a prepared NUL-terminated path; `st` is a valid out-pointer.
                let is_dir = unsafe {
                    let mut st: libc::stat = std::mem::zeroed();
                    libc::stat(path.as_ptr(), &mut st) == 0
                        && st.st_mode & libc::S_IFMT == libc::S_IFDIR
                };
                if !is_dir {
                    fail(b"kern: exec: the isolated session's workspace is not a directory of the box (a read-only or overlay workspace must exist)\n");
                }
            }
            Step::ReadOnly(path) => {
                // SAFETY: prepared NUL-terminated path; `st` is a valid out-pointer.
                let ok = unsafe {
                    let mut st: libc::statvfs = std::mem::zeroed();
                    libc::mount(
                        path.as_ptr(),
                        path.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REC,
                        std::ptr::null(),
                    ) == 0
                        && libc::statvfs(path.as_ptr(), &mut st) == 0
                        && {
                            let mut keep: libc::c_ulong = 0;
                            for (st_flag, ms_flag) in [
                                (libc::ST_NOSUID, libc::MS_NOSUID),
                                (libc::ST_NODEV, libc::MS_NODEV),
                                (libc::ST_NOEXEC, libc::MS_NOEXEC),
                                (libc::ST_NOATIME, libc::MS_NOATIME),
                                (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
                                (ST_RELATIME, libc::MS_RELATIME),
                            ] {
                                if st.f_flag & st_flag != 0 {
                                    keep |= ms_flag;
                                }
                            }
                            libc::mount(
                                std::ptr::null(),
                                path.as_ptr(),
                                std::ptr::null(),
                                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | keep,
                                std::ptr::null(),
                            ) == 0
                        }
                };
                if !ok {
                    fail(b"kern: exec: cannot make a path of the isolated session read-only\n");
                }
            }
            Step::Mount {
                source,
                target,
                fstype,
                flags,
                data,
            } => {
                let p = |c: &Option<CString>| c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
                // SAFETY: prepared NUL-terminated strings or null, as mount(2) takes them.
                if unsafe {
                    libc::mount(
                        p(source),
                        target.as_ptr(),
                        p(fstype),
                        *flags,
                        p(data).cast(),
                    )
                } != 0
                {
                    fail(b"kern: exec: a mount of the isolated session failed\n");
                }
            }
        }
    }
    if plan.new_net && !loopback_up() {
        fail(b"kern: exec: cannot bring up loopback in the isolated session\n");
    }
    // The command is PID 1 of the new pid namespace: fork, and wait here.
    // SAFETY: fork; the child returns into the exec path, the parent only waits and exits.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        fail(b"kern: exec: cannot fork into the isolated session\n");
    }
    if pid == 0 {
        // SAFETY: plain prctl and mount calls with literals.
        unsafe {
            libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0,
                0,
                0,
            );
            // A /proc of the new pid namespace, so the session lists its own processes. The kernel
            // refuses it where the box's /proc is partly covered; the box's view then stays.
            let _ = libc::mount(
                c"proc".as_ptr(),
                c"/proc".as_ptr(),
                c"proc".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                std::ptr::null(),
            );
        }
        return;
    }
    // This waiter stays in the box's pid namespace without exec'ing: its argument and environment
    // blocks are `kern exec`'s, the caller's host environment. A process of the box could read them
    // from `/proc/<pid>/environ`; they are overwritten before waiting.
    crate::real::scrub_own_cmdline_and_environ(b"kern-exec\0");
    let mut status = 0;
    loop {
        // SAFETY: waits for the child forked above.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid || (r < 0 && unsafe { *libc::__errno_location() } != libc::EINTR) {
            break;
        }
    }
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    };
    // SAFETY: _exit with the child's status.
    unsafe { libc::_exit(code) }
}
