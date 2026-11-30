//! A command that arrives outside this user's systemd tree, run inside it.
//!
//! WHY THIS EXISTS. On a Mac, kern runs in a Lima VM and every command reaches it over ssh, in a
//! login session's scope (`session-N.scope`), outside the user manager's tree. A box's cgroup is
//! inside that tree, and a process can only be moved across a boundary whose common ancestor it may
//! write, so `kern exec` first asks the user manager for a scope of its own. MEASURED in the Mac
//! mini's VM: that request cost 16-20 ms of a `kern exec` that takes 3-5 ms without it, once the VM
//! had been idle for 0.2 s, which is every command typed by hand.
//!
//! A process already inside the tree pays nothing. `kern __launcher` is that process: a user service
//! in the VM, installed by `install.sh`. A kern started outside the tree with no terminal hands its
//! command over: its stdin, stdout and stderr (the descriptors themselves, over `SCM_RIGHTS`, so the
//! command reads and writes the ssh channel directly), its arguments, environment and directory. The
//! launcher starts the same binary inside the tree and hands back the exit status; the signals the
//! caller receives are passed on, and a caller that dies takes the command with it, as it would have
//! by being the command.
//!
//! A TERMINAL STAYS WHERE IT IS. The ssh session owns it as its controlling terminal, and no other
//! process can take it, so a command with a terminal on any of its three descriptors (`-it`) keeps
//! the scope path. So does any failure before the command was handed over: kern then runs here as it
//! always has.

use std::ffi::{CString, OsString};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::error::Error;

/// The protocol's first byte. A launcher that reads another closes the connection, and the caller
/// reports it rather than running nothing in silence.
const VERSION: u8 = 1;
/// Set in the command the launcher starts, and removed by it at once: the recursion guard.
const GUARD: &str = "KERN_LAUNCHED";
/// How long a command whose caller vanished has to end on SIGTERM before SIGKILL.
const GRACE_MS: i32 = 2000;
/// The largest request read: arguments and environment of a real command are a few KiB.
const MAX_PAYLOAD: usize = 4 << 20;
/// The signals a caller passes on. Others (SIGKILL, SIGSTOP) cannot be caught to be passed.
const FORWARDED: [i32; 6] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

/// The variables that name a descriptor a caller handed kern beyond 0-2.
const INHERITED_FDS: [&str; 5] = [
    "KERN_ALIVE_FD",
    "KERN_GATE_FD",
    "KERN_ROUTER_READY_FD",
    "KERN_SCOPE_READY_FD",
    "KERN_STARTED_FD",
];

/// `$XDG_RUNTIME_DIR/kern/launch.sock`: in kern's runtime root, which no box may mount.
fn socket_path() -> Option<PathBuf> {
    crate::xdg_var("XDG_RUNTIME_DIR").map(|x| x.join("kern").join("launch.sock"))
}

// ---------------------------------------------------------------------------------------------
// The caller.

/// Hand this invocation to the launcher when one serves and the command would otherwise pay for a
/// scope. `Some(code)` is the command's exit code; `None` means run here, as always.
///
/// THE ORDER IS THE COST. On a host with no launcher, which is every host but the Mac's VM, this is
/// one environment read and one failed `stat`.
pub(crate) fn handoff() -> Option<u8> {
    if crate::global_env(GUARD).is_some() {
        // The command the launcher started: it runs here, and nothing it starts inherits the mark.
        crate::unset_global_env(GUARD);
        return None;
    }
    // KERN'S OWN HELPERS STAY WHERE THEY WERE STARTED. A `__` verb is one kern spawns itself, and the
    // spawner uses ITS pid: `__pod-holder` is recorded as the pod, and boxes and pasta enter
    // `/proc/<that pid>/ns/*`. Handed over, the pod's namespaces were made by the launcher's child
    // and the recorded pid was this process, still in the host's: every member failed with
    // `setns(pod user) failed: Invalid argument` (measured: `kern compose up` typed on the Mac,
    // whose progress display leaves the holder no terminal, so it qualified for the handoff).
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a.to_string_lossy().starts_with("__"))
    {
        return None;
    }
    let path = socket_path()?;
    let meta = std::fs::symlink_metadata(&path).ok()?;
    {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return None;
        }
    }
    if kern_common::env_flag("KERN_SCOPE") {
        return None;
    }
    // A CALLER THAT HANDS KERN MORE THAN ITS THREE DESCRIPTORS (the SDK's started and alive pipes,
    // a gate, a readiness pipe) is run here: only 0-2 travel, and the launched kern would find
    // nothing open at the number it was given.
    if INHERITED_FDS.iter().any(|v| crate::global_env(v).is_some()) {
        return None;
    }
    // SAFETY: `isatty` reads the descriptor's type and nothing else.
    if (0..3).any(|fd| unsafe { libc::isatty(fd) } == 1) {
        return None;
    }
    if kern_isolation::inside_user_manager_tree() {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let cwd = std::env::current_dir().ok()?;
    let args: Vec<OsString> = std::env::args_os().collect();
    let env: Vec<OsString> = crate::global_env_all()
        .into_iter()
        .map(|(k, v)| {
            let mut kv = k;
            kv.push("=");
            kv.push(v);
            kv
        })
        .collect();
    let request = encode(&exe, &cwd, &args, &env)?;
    let sock = UnixStream::connect(&path).ok()?;
    // The signals are taken over BEFORE the hand-over: a signalfd that cannot be made leaves them
    // unblocked and kern runs here, instead of a caller that could then be stopped by SIGKILL only.
    let signals = Signals::block()?;
    // Nothing has started until the whole request is in: a launcher that reads less runs nothing.
    if send_with_fds(&sock, &request, &[0, 1, 2]).is_err() {
        signals.release();
        return None;
    }
    Some(wait_for_status(&sock, &signals))
}

/// The forwarded signals, blocked and read from a signalfd while the command runs elsewhere.
struct Signals {
    set: libc::sigset_t,
    fd: RawFd,
}

impl Signals {
    /// Block [`FORWARDED`] and open a signalfd on them; `None`, with nothing changed, if either fails.
    fn block() -> Option<Self> {
        // SAFETY: the set is built in place and read by the calls that take it; a failure puts the
        // mask back as it was.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for s in FORWARDED {
                libc::sigaddset(&mut set, s);
            }
            if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
                return None;
            }
            let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC);
            if fd < 0 {
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
                return None;
            }
            Some(Self { set, fd })
        }
    }

    /// Give the signals back: the signalfd closed, the mask as before.
    fn release(self) {
        // SAFETY: the descriptor and the set this owns.
        unsafe {
            libc::close(self.fd);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &self.set, std::ptr::null_mut());
        }
    }
}

/// The request: version, length, then NUL-terminated fields: the binary, the directory, the
/// argument count, the arguments, and the environment as `K=V` entries. `None` past the size cap.
fn encode(exe: &Path, cwd: &Path, args: &[OsString], env: &[OsString]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    let mut field = |b: &[u8]| {
        body.extend_from_slice(b);
        body.push(0);
    };
    field(exe.as_os_str().as_bytes());
    field(cwd.as_os_str().as_bytes());
    field(args.len().to_string().as_bytes());
    for a in args {
        field(a.as_bytes());
    }
    for e in env {
        field(e.as_bytes());
    }
    if body.len() > MAX_PAYLOAD {
        return None;
    }
    let len = u32::try_from(body.len()).ok()?;
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(VERSION);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&body);
    Some(out)
}

/// What [`encode`] wrote, read back: binary, directory, arguments, environment. PURE.
type Request = (OsString, OsString, Vec<OsString>, Vec<OsString>);

fn decode(body: &[u8]) -> Option<Request> {
    // Every field ends with a NUL, so the body does; the last one is dropped before the split, or
    // the empty piece after it would read as one more (empty) argument and a request cut short
    // could pass for a whole one.
    let body = body.strip_suffix(&[0])?;
    let mut fields = body.split(|b| *b == 0);
    let mut next = || fields.next().map(|f| OsString::from_vec(f.to_vec()));
    let exe = next()?;
    let cwd = next()?;
    let argc: usize = next()?.to_str()?.parse().ok()?;
    let mut args = Vec::with_capacity(argc.min(4096));
    for _ in 0..argc {
        args.push(next()?);
    }
    let env: Vec<OsString> = std::iter::from_fn(next).collect();
    if exe.is_empty() || cwd.is_empty() || args.is_empty() {
        return None;
    }
    Some((exe, cwd, args, env))
}

/// Wait for the command's status, passing on the signals this process receives meanwhile.
///
/// The status is two bytes: `[0, code]` for an exit, `[1, signal]` for a death by signal, which is
/// raised here so the caller's caller (ssh) sees the same death.
fn wait_for_status(sock: &UnixStream, signals: &Signals) -> u8 {
    // The forwarded signals are BLOCKED and read from a signalfd, so passing one on is an ordinary
    // write in this loop and not code in a handler.
    let sfd = signals.fd;
    let mut status = [0u8; 2];
    let mut have = 0usize;
    loop {
        let mut pfds = [
            libc::pollfd {
                fd: sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: sfd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        if crate::eintr::poll(&mut pfds, -1) < 0 {
            break;
        }
        if pfds[1].revents & libc::POLLIN != 0 {
            // SAFETY: a zeroed `signalfd_siginfo` read whole from the signalfd this owns.
            let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of::<libc::signalfd_siginfo>();
            let n =
                unsafe { libc::read(sfd, (&mut info as *mut libc::signalfd_siginfo).cast(), size) };
            if usize::try_from(n).ok() == Some(size) {
                if let Ok(sig) = u8::try_from(info.ssi_signo) {
                    let _ = (&*sock).write_all(&[sig]);
                }
            }
        }
        if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match (&*sock).read(&mut status[have..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    have += n;
                    if have == status.len() {
                        break;
                    }
                }
            }
        }
    }
    if have < status.len() {
        eprintln!("kern: the launcher in this VM ended before the command did");
        return 125;
    }
    match status {
        [0, code] => code,
        [1, sig] => {
            let sig = i32::from(sig);
            // SAFETY: the default disposition, unblocked, then the same signal to this process.
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, sig);
                libc::signal(sig, libc::SIG_DFL);
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
                libc::raise(sig);
            }
            // Reached only for a signal whose default is not to end the process.
            128u8.saturating_add(u8::try_from(sig).unwrap_or(0))
        }
        _ => 125,
    }
}

/// `buf` on `sock`, with `fds` attached to its first bytes.
fn send_with_fds(sock: &UnixStream, buf: &[u8], fds: &[RawFd]) -> std::io::Result<()> {
    let fd_bytes = std::mem::size_of_val(fds);
    let fd_len = u32::try_from(fd_bytes).map_err(std::io::Error::other)?;
    // SAFETY: CMSG_SPACE is arithmetic on its argument.
    let space = unsafe { libc::CMSG_SPACE(fd_len) } as usize;
    // u64 words: a control buffer must be aligned for `cmsghdr`, which a byte vector is not.
    let mut cbuf = vec![0u64; space.div_ceil(8)];
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: a zeroed msghdr is the empty message; every pointer set below outlives the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: the header sits in `cbuf`, which is `space` bytes, room for one header and `fds`.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(std::io::Error::other("no room for the descriptors"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fd_len) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(cmsg), fd_bytes);
    }
    let sent = loop {
        // SAFETY: `msg` and everything it points at are alive for the call.
        let r = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if r < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break r;
    };
    let sent = usize::try_from(sent).map_err(|_| std::io::Error::last_os_error())?;
    (&*sock).write_all(buf.get(sent..).unwrap_or_default())
}

/// One request from `c`: its body and the descriptors that came with it. `None` for anything short
/// of a whole, well-formed request with exactly three descriptors.
fn recv_request(c: &UnixStream) -> Option<(Vec<u8>, Vec<OwnedFd>)> {
    let mut first = vec![0u8; 64 * 1024];
    // SAFETY: CMSG_SPACE is arithmetic on its argument.
    let space = unsafe { libc::CMSG_SPACE(16 * 4) } as usize;
    let mut cbuf = vec![0u64; space.div_ceil(8)];
    let mut iov = libc::iovec {
        iov_base: first.as_mut_ptr().cast(),
        iov_len: first.len(),
    };
    // SAFETY: as in `send_with_fds`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    let n = loop {
        // SAFETY: `msg` points at `first` and `cbuf`, both alive for the call.
        let r = unsafe { libc::recvmsg(c.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break r;
    };
    // The descriptors are owned at once, so every early return below closes them.
    let mut fds: Vec<OwnedFd> = Vec::new();
    // SAFETY: the headers the kernel wrote into `cbuf`, walked with the CMSG macros.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg);
                let header = libc::CMSG_LEN(0) as usize;
                let count = ((*cmsg).cmsg_len as usize).saturating_sub(header) / 4;
                for i in 0..count {
                    let fd = std::ptr::read_unaligned(data.add(i * 4).cast::<RawFd>());
                    if fd >= 0 {
                        fds.push(OwnedFd::from_raw_fd(fd));
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    let n = usize::try_from(n).ok().filter(|n| *n > 0)?;
    if msg.msg_flags & libc::MSG_CTRUNC != 0 || fds.len() != 3 {
        return None;
    }
    let mut buf = first.get(..n)?.to_vec();
    let more = |want: usize, buf: &mut Vec<u8>| -> Option<()> {
        while buf.len() < want {
            let mut chunk = vec![0u8; (want - buf.len()).min(64 * 1024)];
            match (&*c).read(&mut chunk) {
                Ok(0) | Err(_) => return None,
                Ok(k) => buf.extend_from_slice(chunk.get(..k)?),
            }
        }
        Some(())
    };
    more(5, &mut buf)?;
    if buf.first() != Some(&VERSION) {
        return None;
    }
    let len_bytes: [u8; 4] = buf.get(1..5)?.try_into().ok()?;
    let len = usize::try_from(u32::from_le_bytes(len_bytes)).ok()?;
    if len > MAX_PAYLOAD {
        return None;
    }
    more(5 + len, &mut buf)?;
    Some((buf.get(5..5 + len)?.to_vec(), fds))
}

// ---------------------------------------------------------------------------------------------
// The launcher.

/// `kern __launcher`: serve [`socket_path`] until killed, one process per request.
pub(crate) fn serve() -> Result<(), Error> {
    let path =
        socket_path().ok_or_else(|| Error::Cli("__launcher: XDG_RUNTIME_DIR is not set".into()))?;
    let dir = path
        .parent()
        .ok_or_else(|| Error::Cli("__launcher: the socket has no directory".into()))?;
    crate::registry::private_own_dir(dir)
        .map_err(|e| Error::Cli(format!("__launcher: {}: {e}", dir.display())))?;
    // A socket a previous launcher left is removed only when nothing answers on it.
    if std::fs::symlink_metadata(&path).is_ok() {
        if UnixStream::connect(&path).is_ok() {
            return Err(Error::Cli(format!(
                "__launcher: another launcher already serves {}",
                path.display()
            )));
        }
        std::fs::remove_file(&path)
            .map_err(|e| Error::Cli(format!("__launcher: {}: {e}", path.display())))?;
    }
    // 0600 from the bind on, not after: there is no moment another user could connect.
    // SAFETY: umask has no preconditions; the old mask is put back right after the bind.
    let old = unsafe { libc::umask(0o077) };
    let listener = UnixListener::bind(&path);
    unsafe { libc::umask(old) };
    let listener =
        listener.map_err(|e| Error::Cli(format!("__launcher: {}: {e}", path.display())))?;
    // The per-request processes are reaped by the kernel: nothing here waits for them.
    // SAFETY: a disposition for SIGCHLD in a single-threaded process.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        // SAFETY: fork in a single-threaded process; the child only runs `serve_one` and `_exit`s.
        match unsafe { libc::fork() } {
            0 => {
                drop(listener);
                let code = serve_one(&conn);
                // SAFETY: ends the per-request process without running the parent's exit path.
                unsafe { libc::_exit(code) }
            }
            pid if pid < 0 => eprintln!(
                "kern: __launcher: fork: {}",
                std::io::Error::last_os_error()
            ),
            _ => {}
        }
    }
    Ok(())
}

/// One request, in its own process: read it, start the command, pass on signals, send the status.
fn serve_one(conn: &UnixStream) -> i32 {
    // This process waits for its command, so its SIGCHLD is the default again.
    // SAFETY: a disposition in a single-threaded process.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    if peer_uid(conn) != Some(unsafe { libc::getuid() }) {
        return 1;
    }
    let _ = conn.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let Some((body, received)) = recv_request(conn) else {
        return 1;
    };
    // ABOVE 2 BEFORE THE FORK. A received descriptor lands on the lowest free number, which is one of
    // 0-2 when this process has one closed; then a `dup2` onto 0 could overwrite the stdout it was
    // about to place, and one already at its own number would keep the CLOEXEC it arrived with.
    // Moved to 10 and up, none is any of 0-2, and `dup2` in the child clears CLOEXEC on the copy.
    let mut fds: Vec<OwnedFd> = Vec::with_capacity(3);
    for f in &received {
        // SAFETY: F_DUPFD_CLOEXEC on a descriptor this process owns returns a new one or -1.
        let hi = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
        if hi < 0 {
            return 1;
        }
        // SAFETY: a descriptor the kernel just returned, owned by nothing else.
        fds.push(unsafe { OwnedFd::from_raw_fd(hi) });
    }
    drop(received);
    let _ = conn.set_read_timeout(None);
    let Some((exe, cwd, args, mut env)) = decode(&body) else {
        return 1;
    };
    env.push(OsString::from(format!("{GUARD}=1")));
    // EVERYTHING THE CHILD NEEDS IS BUILT HERE, before the fork: after it, the child only calls
    // what is safe there (dup2, chdir, execve, write, _exit) and allocates nothing.
    let cstr = |o: &OsString| CString::new(o.as_bytes()).ok();
    let (Some(exe_c), Some(cwd_c)) = (cstr(&exe), cstr(&cwd)) else {
        return 1;
    };
    let Some(argv_c): Option<Vec<CString>> = args.iter().map(cstr).collect() else {
        return 1;
    };
    let Some(envp_c): Option<Vec<CString>> = env.iter().map(cstr).collect() else {
        return 1;
    };
    let mut argv: Vec<*const libc::c_char> = argv_c.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut envp: Vec<*const libc::c_char> = envp_c.iter().map(|c| c.as_ptr()).collect();
    envp.push(std::ptr::null());
    let [in_fd, out_fd, err_fd] = [0, 1, 2].map(|i| fds.get(i).map_or(-1, AsRawFd::as_raw_fd));
    const NO_DIR: &[u8] = b"kern: the launcher could not enter the command's directory\n";
    const NO_EXEC: &[u8] = b"kern: the launcher could not start kern\n";
    // SAFETY: fork in a single-threaded process; the child below calls only async-signal-safe
    // functions on data built before the fork.
    let child = unsafe { libc::fork() };
    if child == 0 {
        unsafe {
            libc::dup2(in_fd, 0);
            libc::dup2(out_fd, 1);
            libc::dup2(err_fd, 2);
            if libc::chdir(cwd_c.as_ptr()) != 0 {
                libc::write(2, NO_DIR.as_ptr().cast(), NO_DIR.len());
                libc::_exit(125);
            }
            libc::execve(exe_c.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::write(2, NO_EXEC.as_ptr().cast(), NO_EXEC.len());
            libc::_exit(125);
        }
    }
    // This process keeps no copy of the caller's descriptors: the pipes end when the command does.
    drop(fds);
    if child < 0 {
        let _ = (&*conn).write_all(&[0, 125]);
        return 1;
    }
    let pidfd = crate::pidfd::PidFd::open(child);
    let mut caller = conn.as_raw_fd();
    if let Some(p) = &pidfd {
        loop {
            let mut pfds = [
                libc::pollfd {
                    fd: caller,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: p.raw(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            if crate::eintr::poll(&mut pfds, -1) < 0 || pfds[1].revents & libc::POLLIN != 0 {
                break;
            }
            if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut b = [0u8; 1];
                match (&*conn).read(&mut b) {
                    Ok(1) if FORWARDED.contains(&i32::from(b[0])) => {
                        p.send_signal(i32::from(b[0]));
                    }
                    Ok(1) => {}
                    // THE CALLER IS GONE before its command: the command goes too, as it would
                    // have with the caller (which was the command). SIGTERM first, so a kern that
                    // set up a network or a registry entry takes them down; SIGKILL if it is still
                    // there after the grace.
                    _ => {
                        p.send_signal(libc::SIGTERM);
                        if !p.wait_exit(GRACE_MS) {
                            p.send_signal(libc::SIGKILL);
                        }
                        caller = -1;
                    }
                }
            }
        }
    }
    let mut status = 0;
    loop {
        // SAFETY: waits for the child this process forked.
        let r = unsafe { libc::waitpid(child, &mut status, 0) };
        if r < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
    let out: [u8; 2] = if libc::WIFEXITED(status) {
        [0, u8::try_from(libc::WEXITSTATUS(status)).unwrap_or(125)]
    } else if libc::WIFSIGNALED(status) {
        [1, u8::try_from(libc::WTERMSIG(status)).unwrap_or(9)]
    } else {
        [0, 125]
    };
    let _ = (&*conn).write_all(&out);
    0
}

/// The uid of the process on the other end of `c`.
pub(crate) fn peer_uid(c: &UnixStream) -> Option<libc::uid_t> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED writes one `ucred` into the struct this owns.
    let r = unsafe {
        libc::getsockopt(
            c.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    (r == 0).then_some(cred.uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request reads back as it was written, empty arguments and `=` in values included.
    #[test]
    fn a_request_reads_back_as_written() {
        let args: Vec<OsString> = ["kern", "exec", "web", "sh", "-c", "", "a=b c"]
            .iter()
            .map(OsString::from)
            .collect();
        let env: Vec<OsString> = ["A=1", "B=x=y", "EMPTY="]
            .iter()
            .map(OsString::from)
            .collect();
        let req = encode(
            Path::new("/usr/local/bin/kern"),
            Path::new("/work dir"),
            &args,
            &env,
        )
        .expect("encodes");
        assert_eq!(req[0], VERSION);
        let (exe, cwd, a, e) = decode(&req[5..]).expect("decodes");
        assert_eq!(exe, "/usr/local/bin/kern");
        assert_eq!(cwd, "/work dir");
        assert_eq!(a, args);
        assert_eq!(e, env);
    }

    /// A body cut short, or with a count larger than the arguments it carries, is no request.
    #[test]
    fn a_short_request_is_refused() {
        assert!(decode(b"").is_none());
        assert!(decode(b"/k\0/w\0").is_none());
        assert!(decode(b"/k\x00/w\x003\x00kern\x00exec\x00").is_none());
        assert!(decode(b"/k\x00/w\x00x\x00kern\x00").is_none());
        assert!(
            decode(b"/k\x00/w\x001\x00kern").is_none(),
            "no final NUL: cut short"
        );
    }

    /// The descriptors travel with the request, and a request without exactly three is refused.
    #[test]
    fn three_descriptors_travel_with_the_request() {
        let (a, b) = UnixStream::pair().expect("pair");
        let args = vec![OsString::from("kern"), OsString::from("ps")];
        let req = encode(Path::new("/k"), Path::new("/"), &args, &[]).expect("encodes");
        let (r, w) = UnixStream::pair().expect("pair");
        send_with_fds(&a, &req, &[w.as_raw_fd(), w.as_raw_fd(), w.as_raw_fd()]).expect("sent");
        let (body, fds) = recv_request(&b).expect("received");
        assert_eq!(decode(&body).map(|d| d.2), Some(args));
        assert_eq!(fds.len(), 3);
        // The received descriptor is the same socket: what is written on it arrives at `r`.
        let mut out = std::fs::File::from(fds.into_iter().next().expect("one"));
        out.write_all(b"x").expect("write");
        let mut got = [0u8; 1];
        (&r).read_exact(&mut got).expect("read");
        assert_eq!(&got, b"x");

        let (a, b) = UnixStream::pair().expect("pair");
        send_with_fds(&a, &req, &[w.as_raw_fd()]).expect("sent");
        assert!(recv_request(&b).is_none(), "one descriptor is no request");
    }
}
