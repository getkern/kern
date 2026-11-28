//! `kern attach` INTO a detached box: its stdin, and its terminal when it has one, as `docker
//! attach` enters a container started with `-dit` (or `-di`), and Ctrl-P Ctrl-Q leaves it running.
//!
//! HOW, in three pieces, none of them a daemon:
//!
//! - THE SUPERVISOR of a detached box started with `-i` or `-t` makes a pipe whose read end becomes
//!   its fd 0, and forks a BROKER that holds the write end and listens on a unix socket,
//!   `$XDG_RUNTIME_DIR/kern/attach/<name>-<pid>.sock` (the directory is the user's own, 0700). What
//!   any client writes to the socket goes into the pipe. The broker dies with the supervisor.
//! - THE RUNNER of each attempt gives the box a pseudo-terminal when it was asked for one, and the
//!   pump it already has (fd 0 into the terminal, the terminal into fd 1) does the rest: fd 1 is the
//!   box's log, so `kern logs` reads a terminal box as `docker logs` does. The window size comes
//!   from a file beside the socket (`KERN_TTY_SIZE_FILE`), read on every SIGWINCH.
//! - THE CLIENT (`kern attach`) connects, puts the terminal in raw mode, forwards its keystrokes,
//!   writes its window size and signals the runner, and follows the log from its end for what the
//!   box prints. Ctrl-P Ctrl-Q detaches; the box's exit ends the attach with the box's code.

use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::Error;
use crate::registry;

/// The socket a box's broker listens on, `None` when there is no runtime directory.
pub(crate) fn socket_path(name: &str, pid: i32) -> Option<PathBuf> {
    registry::runtime_subdir("attach")
        .ok()
        .map(|d| d.join(format!("{name}-{pid}.sock")))
}

/// The window size of a terminal box (`COLSxROWS`), beside its socket. It exists only for a box
/// with a terminal, which is how `attach` tells the two kinds apart.
pub(crate) fn size_path(name: &str, pid: i32) -> Option<PathBuf> {
    registry::runtime_subdir("attach")
        .ok()
        .map(|d| d.join(format!("{name}-{pid}.size")))
}

/// Write `COLSxROWS` to `path` whole, by rename, as the size reader expects (see `crate::pty`).
fn write_size(path: &Path, cols: u16, rows: u16) {
    let tmp = path.with_extension("size.tmp");
    if std::fs::write(&tmp, format!("{cols}x{rows}")).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// SUPERVISOR SIDE: start the broker of a detached box asked for `-i`/`-t`, and return the read end
/// of its pipe, which the caller makes its fd 0. `None` when it cannot (no runtime directory, a name
/// too long for a socket path, a refused fork): the box then starts as before, with no stdin.
pub(crate) fn start_broker(name: &str, pid: i32, tty: bool) -> Option<RawFd> {
    use std::os::unix::net::UnixListener;
    let sock = socket_path(name, pid)?;
    let _ = std::fs::remove_file(&sock);
    // 0600 FROM THE BIND, not after it: there is no moment the socket is open to another user.
    // SAFETY: umask has no preconditions; the previous mask is put back right after the bind.
    let old = unsafe { libc::umask(0o077) };
    let bound = UnixListener::bind(&sock);
    unsafe { libc::umask(old) };
    let listener = bound.ok()?;
    if tty {
        if let Some(sp) = size_path(name, pid) {
            write_size(&sp, 80, 24);
        }
    }
    let mut fds = [-1i32; 2];
    // SAFETY: `pipe2` writes two descriptors into the array it is given.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        let _ = std::fs::remove_file(&sock);
        return None;
    }
    let (rd, wr) = (fds[0], fds[1]);
    // SAFETY: the supervisor is single-threaded here; the child runs only the loop below and exits
    // with `_exit`, never returning into the parent's code.
    let child = unsafe { libc::fork() };
    if child < 0 {
        // SAFETY: both ends were opened just above and are closed once.
        unsafe {
            libc::close(rd);
            libc::close(wr);
        }
        let _ = std::fs::remove_file(&sock);
        return None;
    }
    if child == 0 {
        let size = if tty { size_path(name, pid) } else { None };
        broker(listener, wr, rd, pid, &sock, size.as_deref());
    }
    drop(listener);
    // SAFETY: the broker holds its own copy of the write end.
    unsafe { libc::close(wr) };
    Some(rd)
}

/// The broker's whole life: every byte a client sends goes into `wr`. It keeps NO other descriptor
/// of the supervisor's, because the launcher reads the readiness and notice pipes to their EOF and a
/// copy held here would keep `kern run -d` from returning; its stdio is `/dev/null`.
fn broker(
    listener: std::os::unix::net::UnixListener,
    wr: RawFd,
    rd: RawFd,
    supervisor: i32,
    sock: &Path,
    size: Option<&Path>,
) -> ! {
    use std::io::Read;
    // THE FILES GO WITH THE SUPERVISOR, however it ends: a `kern rm -f` takes it down before it
    // reaches its own cleanup (MEASURED: the socket stayed), so the broker, which outlives it by at
    // most one poll, removes them. Its parent changing is the supervisor gone.
    let leave = || -> ! {
        let _ = std::fs::remove_file(sock);
        if let Some(p) = size {
            let _ = std::fs::remove_file(p);
        }
        // SAFETY: leaving the process.
        unsafe { libc::_exit(0) }
    };
    // SAFETY: plain syscalls on this process's own state; `_exit` on every way out.
    unsafe {
        if libc::getppid() != supervisor {
            leave();
        }
        libc::close(rd);
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null >= 0 {
            libc::dup2(null, 0);
            libc::dup2(null, 1);
            libc::dup2(null, 2);
            if null > 2 {
                libc::close(null);
            }
        }
    }
    let keep = [0, 1, 2, wr, listener.as_raw_fd()];
    if let Ok(rd_dir) = std::fs::read_dir("/proc/self/fd") {
        let open: Vec<RawFd> = rd_dir
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect();
        for fd in open.into_iter().filter(|fd| !keep.contains(fd)) {
            // SAFETY: closing a descriptor this process holds and will not use.
            unsafe { libc::close(fd) };
        }
    }
    let mut clients: Vec<std::os::unix::net::UnixStream> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let mut pfds: Vec<libc::pollfd> = std::iter::once(listener.as_raw_fd())
            .chain(clients.iter().map(AsRawFd::as_raw_fd))
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: `pfds` is a live vector of exactly the length passed.
        let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 500) };
        // SAFETY: getppid has no preconditions.
        if unsafe { libc::getppid() } != supervisor {
            leave();
        }
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // SAFETY: leaving the process.
            unsafe { libc::_exit(1) };
        }
        let mut gone: Vec<usize> = Vec::new();
        for (i, c) in clients.iter_mut().enumerate() {
            let Some(p) = pfds.get(i + 1) else { continue };
            if p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
                continue;
            }
            match c.read(&mut buf) {
                Ok(0) | Err(_) => gone.push(i),
                Ok(k) => write_all(wr, buf.get(..k).unwrap_or_default()),
            }
        }
        for i in gone.into_iter().rev() {
            clients.remove(i);
        }
        if pfds.first().is_some_and(|p| p.revents & libc::POLLIN != 0) {
            if let Ok((c, _)) = listener.accept() {
                // ONLY THIS USER enters the box's terminal: the socket's directory is 0700 and the
                // socket 0600, and the peer's own credentials are asked as well, so a copy of the
                // path with looser modes (or a mount of the directory elsewhere) admits nobody else.
                // SAFETY: getuid has no preconditions.
                let me = unsafe { libc::getuid() };
                if clients.len() < 16 && crate::launch::peer_uid(&c) == Some(me) {
                    clients.push(c);
                }
            }
        }
    }
}

fn write_all(fd: RawFd, mut data: &[u8]) {
    while !data.is_empty() {
        // SAFETY: `data` is a live slice of the length passed.
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n <= 0 {
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        data = data.get(n as usize..).unwrap_or_default();
    }
}

static WINCHED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_winch(_sig: libc::c_int) {
    WINCHED.store(true, Ordering::Relaxed);
}

/// The process that pumps the box's terminal: the parent of its PID 1 (the attempt's runner).
fn pump_of(pid1: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid1}/stat")).ok()?;
    let rest = stat.get(stat.rfind(')')? + 2..)?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// This terminal's size onto the box's: the file the pump reads, and a SIGWINCH to the pump.
fn send_size(size: &Path, pid1: Option<i32>) {
    // SAFETY: a zeroed winsize filled by the ioctl, on this process's stdin.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(0, libc::TIOCGWINSZ, &mut ws) } != 0 || ws.ws_col == 0 {
        return;
    }
    write_size(size, ws.ws_col, ws.ws_row);
    if let Some(pump) = pid1.and_then(pump_of) {
        // SAFETY: a signal to a process of this user, which may have gone.
        unsafe { libc::kill(pump, libc::SIGWINCH) };
    }
}

/// CLIENT SIDE: `kern attach` into a box whose broker listens at `sock`. Never returns on success:
/// it exits with the box's code when the box ends, and 1 on Ctrl-P Ctrl-Q, as `docker attach`.
pub(crate) fn enter(inst: &registry::Instance, sock: &Path, log: &Path) -> Result<(), Error> {
    use std::io::{Read, Seek, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(sock).map_err(|e| {
        Error::Sandbox(format!(
            "attach to '{}': its stdin is not reachable: {e}",
            inst.name
        ))
    })?;
    let size = size_path(&inst.name, inst.pid).filter(|p| p.is_file());
    let terminal = size.is_some();
    let pid1 = inst.live_pid1();
    // SAFETY: isatty has no preconditions.
    let raw = (terminal && unsafe { libc::isatty(0) } == 1)
        .then(|| crate::pty::make_raw(0).ok())
        .flatten();
    if let Some(sp) = &size {
        send_size(sp, pid1);
        // SAFETY: a handler that only stores to an atomic.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_winch as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGWINCH, &sa, std::ptr::null_mut());
        }
    }
    let restore = move || {
        if let Some(prev) = &raw {
            crate::pty::restore(0, prev);
        }
    };
    // KEYSTROKES IN, on a thread of their own; the box's output comes back through its log below.
    let size_t = size.clone();
    let restore_t = restore;
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut prev_p = false;
        loop {
            let mut pfd = libc::pollfd {
                fd: 0,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one pollfd, count 1.
            let n = unsafe { libc::poll(&mut pfd, 1, 250) };
            if WINCHED.swap(false, Ordering::Relaxed) {
                if let Some(sp) = &size_t {
                    send_size(sp, pid1);
                }
            }
            if n <= 0 {
                continue;
            }
            let k = match std::io::stdin().lock().read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(k) => k,
            };
            let chunk = buf.get(..k).unwrap_or_default();
            // Ctrl-P Ctrl-Q, Docker's detach keys, possibly split across two reads.
            let mut cut = None;
            for (i, b) in chunk.iter().enumerate() {
                if prev_p && *b == 0x11 {
                    cut = Some(i);
                    break;
                }
                prev_p = *b == 0x10;
            }
            if let Some(i) = cut {
                let before = chunk.get(..i.saturating_sub(1)).unwrap_or_default();
                let _ = stream.write_all(before);
                restore_t();
                // Docker's words and code for it (MEASURED, Docker 29.1.3: "read escape sequence",
                // exit 1); the box goes on.
                eprintln!("\r\nread escape sequence");
                std::process::exit(1);
            }
            if stream.write_all(chunk).is_err() {
                return;
            }
        }
    });
    let mut f =
        std::fs::File::open(log).map_err(|e| Error::Sandbox(format!("opening log: {e}")))?;
    let _ = f.seek(std::io::SeekFrom::End(0));
    let followed = crate::commands::boxlog::follow_log(
        f,
        log,
        &inst.name,
        inst.pid,
        None,
        &mut crate::ui::data_out(),
    );
    let _ = std::io::stdout().flush();
    restore();
    followed?;
    // THE BOX'S CODE, as `docker attach` exits with the container's: its exit record, which the
    // supervisor writes as it leaves; a moment's wait covers the write.
    for _ in 0..20 {
        if let Some(e) = registry::list_exited()
            .into_iter()
            .find(|e| e.name == inst.name)
        {
            std::process::exit(e.code);
        }
        if let Some(code) = registry::removed_exit_by_name(&inst.name) {
            std::process::exit(code);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Ok(())
}

/// The attach files of a box that has ended, removed by its supervisor.
pub(crate) fn forget(name: &str, pid: i32) {
    for p in [socket_path(name, pid), size_path(name, pid)]
        .into_iter()
        .flatten()
    {
        let _ = std::fs::remove_file(p);
    }
}
