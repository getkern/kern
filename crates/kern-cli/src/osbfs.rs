//! `kern __osb-fs <box> <op>`: the file operations of `kern compat opensandbox`, done from OUTSIDE
//! the box, so a sandbox needs no daemon of its own and an image with no shell gets them too.
//!
//! The OpenSandbox protocol has a program inside every sandbox (`execd`) that answers file requests
//! with the container's own view. kern has no program in the box; this verb joins the box's USER
//! namespace (as `kern cp` does, so the box's own ids and the box root's rights over its files apply)
//! and reaches the box's files through `/proc/<pid1>/root` with every path resolved by
//! `openat2(RESOLVE_IN_ROOT)`. A symlink the box planted, absolute or `..`, therefore lands inside
//! the box: the class behind CVE-2019-14271, closed the way `kern cp` closes it.
//!
//! The semantics are execd's, read in its source (`components/execd/pkg/web/controller`): a missing
//! file is `404 FILE_NOT_FOUND`, deleting a missing file succeeds, an upload is written to a staging
//! name and renamed over the target, a move refuses an existing destination, a search matches the
//! pattern against the file NAME, a listing of depth 0 is empty and refuses to start at a symlink.
//!
//! PROTOCOL with the server. The request is one JSON line on stdin. The answer is one JSON line on
//! stdout and exit 0, or one JSON line `{"status":..,"code":..,"message":..}` and exit 3. Two
//! operations carry bytes after their JSON line: `write` reads the file's bytes after the request
//! line, and `read` writes them after its answer line.
//!
//! Run as a separate process on purpose: joining a user namespace needs a single-threaded process,
//! and the server that calls this is not one.

use crate::openat2::{box_root_fd, openat2_in_root};
use kern_common::json::{self, Value};
use kern_common::json_str;
use std::collections::HashMap;
use std::ffi::CString;
use std::io::{BufRead, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// What a failed operation answers: the HTTP status, execd's error code, a message.
struct Fail {
    status: u16,
    code: &'static str,
    message: String,
}

impl Fail {
    fn not_found(path: &str, why: &str) -> Self {
        Fail {
            status: 404,
            code: "FILE_NOT_FOUND",
            message: format!("file not found. {why}: {path}"),
        }
    }
    fn bad(message: String) -> Self {
        Fail {
            status: 400,
            code: "INVALID_REQUEST",
            message,
        }
    }
    fn runtime(message: String) -> Self {
        Fail {
            status: 500,
            code: "RUNTIME_ERROR",
            message,
        }
    }
    fn io(path: &str, e: &std::io::Error) -> Self {
        match e.raw_os_error() {
            Some(libc::ENOENT) | Some(libc::ENOTDIR) => {
                Fail::not_found(path, "no such file or directory")
            }
            _ => Fail::runtime(format!("error accessing file {path}: {e}")),
        }
    }
}

type R<T> = Result<T, Fail>;

/// `kern __osb-connect <pid1> <supervisor> <port>`: open a TCP connection to `127.0.0.1:<port>`
/// inside the box whose init is `pid1`, and hand the connected socket to the parent over standard
/// input (an AF_UNIX socketpair, `SCM_RIGHTS`). A fresh process, single-threaded, so joining the
/// box's namespaces is plain: the server that asks for it has many threads and cannot.
pub fn connect_main(args: &[String]) -> i32 {
    let num = |i: usize| args.get(i).and_then(|a| a.parse::<i64>().ok());
    let (Some(pid1), Some(sup), Some(port)) = (num(0), num(1), num(2)) else {
        eprintln!("usage: __osb-connect <pid1> <supervisor> <port>");
        return 3;
    };
    let (Ok(pid1), Ok(sup), Ok(port)) =
        (i32::try_from(pid1), i32::try_from(sup), u16::try_from(port))
    else {
        eprintln!("__osb-connect: a number out of range");
        return 3;
    };
    let fd = match kern_isolation::connect_in_box(pid1, sup, port) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let raw = fd.as_raw_fd();
    let mut data = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // A buffer aligned for `cmsghdr`.
    let mut cbuf = [0u64; 8];
    // SAFETY: a zeroed msghdr pointed at buffers that live for the call; the control message is
    // built inside `cbuf`, which is large and aligned enough for one descriptor.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() {
            return 3;
        }
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&raw as *const i32).cast::<u8>(),
            libc::CMSG_DATA(c),
            std::mem::size_of::<i32>(),
        );
        if libc::sendmsg(0, &msg, 0) < 0 {
            eprintln!("__osb-connect: {}", std::io::Error::last_os_error());
            return 3;
        }
    }
    0
}

/// `kern __osb-fs <box> <op>`: the exit code.
pub fn main(args: &[String]) -> i32 {
    let out = std::io::stdout();
    let mut out = out.lock();
    let (Some(name), Some(op)) = (args.first(), args.get(1)) else {
        let _ = writeln!(
            out,
            "{{\"status\":400,\"code\":\"INVALID_REQUEST\",\"message\":\"usage: __osb-fs <box> <op>\"}}"
        );
        return 3;
    };
    // execd runs with the container's default umask (022): a directory made with 0777 is 0755,
    // an upload made with 0644 stays 0644. This process inherits the user's (002 on Ubuntu).
    // SAFETY: umask has no preconditions.
    unsafe { libc::umask(0o022) };
    match run(name, op, &mut out) {
        Ok(()) => 0,
        Err(f) => {
            let _ = writeln!(
                out,
                "{{\"status\":{},\"code\":{},\"message\":{}}}",
                f.status,
                json_str(f.code),
                json_str(&f.message)
            );
            let _ = out.flush();
            3
        }
    }
}

/// The box's root, reached from inside its user namespace.
struct BoxFs {
    root: OwnedFd,
    pid1: i32,
    passwd: Option<HashMap<u32, String>>,
    group: Option<HashMap<u32, String>>,
}

fn open_box(name: &str) -> R<BoxFs> {
    let Some(inst) = crate::registry::find_ref(name) else {
        return Err(Fail {
            status: 404,
            code: "SANDBOX_NOT_RUNNING",
            message: format!("no box named '{name}' is running"),
        });
    };
    let Some(pid1) = inst
        .live_pid1()
        .or_else(|| crate::registry::box_init_under(inst.pid))
    else {
        return Err(Fail {
            status: 404,
            code: "SANDBOX_NOT_RUNNING",
            message: format!("box '{name}' has no running init"),
        });
    };
    join_userns(pid1);
    let root = box_root_fd(pid1).map_err(|e| Fail::runtime(format!("box root: {e}")))?;
    Ok(BoxFs {
        root,
        pid1,
        passwd: None,
        group: None,
    })
}

/// Join the box's user namespace, so its root's rights over its own files apply and `stat` answers
/// in its ids. A process that cannot (the box shares this namespace) works as this user, as `kern cp`
/// does.
fn join_userns(pid1: i32) {
    let Ok(path) = CString::new(format!("/proc/{pid1}/ns/user")) else {
        return;
    };
    // SAFETY: `path` is NUL-terminated and lives for the call.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return;
    }
    // SAFETY: `fd` was just returned by `open` and is closed right after.
    unsafe {
        let _ = libc::setns(fd, libc::CLONE_NEWUSER);
        libc::close(fd);
    }
}

fn run(name: &str, op: &str, out: &mut impl Write) -> R<()> {
    let mut stdin = std::io::stdin().lock();
    let mut line = String::new();
    stdin
        .read_line(&mut line)
        .map_err(|e| Fail::bad(format!("request line: {e}")))?;
    let req = json::parse(line.trim()).map_err(|e| Fail::bad(format!("request JSON: {e}")))?;
    let mut fs = open_box(name)?;
    // `/v1/filesystem/<uid>/<gid>`: the operation runs as that account of the box, so the box's
    // own permissions decide it (the process is inside the box's user namespace, where root may
    // become any of its ids).
    if let (Some(u), Some(g)) = (
        req.get("uid")
            .and_then(Value::as_i64)
            .and_then(|x| u32::try_from(x).ok()),
        req.get("gid")
            .and_then(Value::as_i64)
            .and_then(|x| u32::try_from(x).ok()),
    ) {
        // SAFETY: plain credential calls; each result is checked.
        let ok = unsafe {
            libc::setgroups(0, std::ptr::null()) == 0
                && libc::setresgid(g, g, g) == 0
                && libc::setresuid(u, u, u) == 0
        };
        if !ok {
            return Err(Fail::runtime(format!(
                "cannot act as uid {u} gid {g} in the box: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    // `root_pid`: the files as one process of the box sees them (an isolated session's shell, whose
    // mount namespace has the session's /tmp, overlay and binds). Only a process in the box's own
    // user namespace is accepted.
    if let Some(rp) = req
        .get("root_pid")
        .and_then(Value::as_i64)
        .and_then(|x| i32::try_from(x).ok())
    {
        use std::os::unix::fs::MetadataExt;
        let ns = |pid: i32| {
            std::fs::metadata(format!("/proc/{pid}/ns/user"))
                .ok()
                .map(|m| (m.dev(), m.ino()))
        };
        if rp <= 0 || ns(rp).is_none() || ns(rp) != ns(fs.pid1) {
            return Err(Fail::bad(format!("process {rp} is not one of this box's")));
        }
        fs.root = box_root_fd(rp).map_err(|e| Fail::runtime(format!("session root: {e}")))?;
        fs.passwd = None;
        fs.group = None;
    }
    match op {
        "kill" => op_kill(&fs, &req, out),
        "findpid" => op_findpid(&fs, &req, out),
        "diff" => op_diff(&mut fs, &req, out),
        "commit" => op_commit(&fs, &req, out),
        "info" => op_info(&mut fs, &req, out),
        "rm" => op_rm(&fs, &req, out, false),
        "rmdir" => op_rm(&fs, &req, out, true),
        "chmod" => op_chmod(&mut fs, &req, out),
        "mv" => op_mv(&fs, &req, out),
        "search" => op_search(&mut fs, &req, out),
        "replace" => op_replace(&fs, &req, out),
        "mkdir" => op_mkdir(&mut fs, &req, out),
        "ls" => op_ls(&mut fs, &req, out),
        "write" => op_write(&mut fs, &req, &mut stdin, out),
        "read" => op_read(&fs, &req, out),
        "which" => op_which(&fs, &req, out),
        _ => Err(Fail::bad(format!("unknown operation {op}"))),
    }
}

// ---------------------------------------------------------------------------------------------
// Paths.

/// execd's `ExpandAbsPath`: `~` is the home of root, a relative path is relative to `/` (execd's
/// working directory in an image without one), and the result is cleaned lexically (`a/../b` is
/// `b`), as `filepath.Abs` cleans it. Never empty.
fn expand(path: &str) -> R<String> {
    if path.is_empty() {
        return Err(Fail::bad("path is empty".into()));
    }
    let p = if path == "~" {
        "/root".to_string()
    } else if let Some(rest) = path.strip_prefix("~/") {
        format!("/root/{rest}")
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

/// `/a/b/c` -> (`/a/b`, `c`); `/` -> (`/`, ``).
fn split(abs: &str) -> (&str, &str) {
    match abs.rfind('/') {
        Some(0) => ("/", &abs[1..]),
        Some(i) => (&abs[..i], &abs[i + 1..]),
        None => ("/", abs),
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn cstr(s: &str) -> R<CString> {
    CString::new(s).map_err(|_| Fail::bad(format!("a path with a NUL byte: {s:?}")))
}

fn owned(fd: RawFd) -> OwnedFd {
    // SAFETY: every caller passes a descriptor it just received from the kernel and owns.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

impl BoxFs {
    /// `path` (absolute, cleaned) opened under the box root with `flags`, symlinks resolved inside
    /// the box.
    fn open(&self, path: &str, flags: i32, mode: u32) -> std::io::Result<OwnedFd> {
        // The root itself: `openat2` refuses an empty path, and `.` under RESOLVE_IN_ROOT is it.
        let path = if path.trim_start_matches('/').is_empty() {
            "."
        } else {
            path
        };
        openat2_in_root(self.root.as_raw_fd(), path, flags, mode).map(owned)
    }

    /// The directory that holds `abs`, as an `O_PATH` descriptor, and the last name.
    fn parent<'p>(&self, abs: &'p str) -> R<(OwnedFd, &'p str)> {
        let (dir, name) = split(abs);
        let fd = self
            .open(dir, libc::O_PATH | libc::O_DIRECTORY, 0)
            .map_err(|e| Fail::io(abs, &e))?;
        Ok((fd, name))
    }

    /// The account names of the box, read once from its own `/etc/passwd` and `/etc/group`.
    fn names(&mut self, group: bool) -> &HashMap<u32, String> {
        let slot = if group {
            &mut self.group
        } else {
            &mut self.passwd
        };
        if slot.is_none() {
            let path = if group { "/etc/group" } else { "/etc/passwd" };
            let text = crate::openat2::read_regular_in_root(
                std::os::fd::AsFd::as_fd(&self.root),
                path,
                4 << 20,
            )
            .ok()
            .flatten()
            .unwrap_or_default();
            let mut m = HashMap::new();
            for l in text.lines() {
                let f: Vec<&str> = l.split(':').collect();
                if f.len() >= 3 {
                    if let Ok(id) = f[2].parse::<u32>() {
                        m.entry(id).or_insert_with(|| f[0].to_string());
                    }
                }
            }
            *slot = Some(m);
        }
        match slot {
            Some(m) => m,
            None => unreachable_empty(),
        }
    }

    fn id_of(&mut self, name: &str, group: bool) -> R<u32> {
        if let Some((id, _)) = self.names(group).iter().find(|(_, n)| n.as_str() == name) {
            return Ok(*id);
        }
        name.parse::<u32>().map_err(|_| {
            Fail::runtime(format!(
                "failed to lookup {} {name}: unknown {}",
                if group { "group" } else { "user" },
                if group { "group" } else { "user" }
            ))
        })
    }
}

/// An empty map with a `'static` life, for the branch the type system needs and the logic never
/// takes (the slot was filled just above).
fn unreachable_empty() -> &'static HashMap<u32, String> {
    static EMPTY: std::sync::OnceLock<HashMap<u32, String>> = std::sync::OnceLock::new();
    EMPTY.get_or_init(HashMap::new)
}

// ---------------------------------------------------------------------------------------------
// Stat and FileInfo.

pub(crate) struct St {
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    gid: u32,
    size: u64,
    mtime: (i64, u32),
    btime: Option<(i64, u32)>,
}

/// One `statx_timestamp` of `<linux/stat.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
struct StatxTs {
    tv_sec: i64,
    tv_nsec: u32,
    reserved: i32,
}

/// `struct statx` of `<linux/stat.h>` (256 bytes), declared here because the libc crate has it
/// for glibc and not for musl, and the shipped binary is musl. The syscall is the same on both.
#[repr(C)]
struct Statx {
    stx_mask: u32,
    stx_blksize: u32,
    stx_attributes: u64,
    stx_nlink: u32,
    stx_uid: u32,
    stx_gid: u32,
    stx_mode: u16,
    spare0: u16,
    stx_ino: u64,
    stx_size: u64,
    stx_blocks: u64,
    stx_attributes_mask: u64,
    stx_atime: StatxTs,
    stx_btime: StatxTs,
    stx_ctime: StatxTs,
    stx_mtime: StatxTs,
    stx_rdev_major: u32,
    stx_rdev_minor: u32,
    stx_dev_major: u32,
    stx_dev_minor: u32,
    spare: [u64; 14],
}

const _: () = assert!(std::mem::size_of::<Statx>() == 256);

/// `STATX_BASIC_STATS` and `STATX_BTIME` of `<linux/stat.h>`.
const STATX_BASIC_STATS: u32 = 0x7ff;
const STATX_BTIME: u32 = 0x800;

/// `statx` of `name` in `dir`, not following a final symlink (execd uses `Lstat`).
fn statx_at(dir: RawFd, name: &str, follow: bool) -> std::io::Result<St> {
    let c = CString::new(if name.is_empty() { "." } else { name })
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    raw_statx(dir, &c, if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW })
}

/// The `statx(2)` system call itself, for both C libraries.
pub(crate) fn raw_statx(
    dir: RawFd,
    path: &std::ffi::CStr,
    flags: libc::c_int,
) -> std::io::Result<St> {
    // SAFETY: all-zero bytes are a valid `Statx` (plain integers) for the kernel to overwrite.
    let mut sx: Statx = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated, `sx` is a valid out-pointer to 256 bytes laid out as the
    // kernel's `struct statx`, `dir` is an open descriptor (or AT_FDCWD).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_statx,
            dir,
            path.as_ptr(),
            flags,
            STATX_BASIC_STATS | STATX_BTIME,
            std::ptr::addr_of_mut!(sx),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(St {
        mode: u32::from(sx.stx_mode),
        uid: sx.stx_uid,
        gid: sx.stx_gid,
        size: sx.stx_size,
        mtime: (sx.stx_mtime.tv_sec, sx.stx_mtime.tv_nsec),
        btime: (sx.stx_mask & STATX_BTIME != 0)
            .then_some((sx.stx_btime.tv_sec, sx.stx_btime.tv_nsec)),
    })
}

/// RFC 3339 with nanoseconds, UTC, as Go's `time.Time` marshals.
fn rfc3339_nanos((s, ns): (i64, u32)) -> String {
    let base = kern_common::rfc3339(u64::try_from(s).unwrap_or(0));
    if ns == 0 {
        return base;
    }
    let frac = format!("{ns:09}");
    let frac = frac.trim_end_matches('0');
    match base.strip_suffix('Z') {
        Some(b) => format!("{b}.{frac}Z"),
        None => base,
    }
}

fn kind(mode: u32) -> &'static str {
    match mode & libc::S_IFMT {
        libc::S_IFLNK => "symlink",
        libc::S_IFDIR => "directory",
        libc::S_IFREG => "file",
        _ => "other",
    }
}

/// The permission bits as execd writes them: the octal digits read as a decimal number (`0o755` is
/// `755`).
fn mode_digits(mode: u32) -> u32 {
    format!("{:o}", mode & 0o777).parse().unwrap_or(0)
}

/// execd's `ParseUint(Itoa(mode), 8, 32)`: the decimal digits of `mode` read as octal. `0` means
/// "leave the mode alone"; a digit 8 or 9 is refused.
fn mode_from_digits(mode: i64) -> R<Option<u32>> {
    if mode == 0 {
        return Ok(None);
    }
    let s = mode.to_string();
    u32::from_str_radix(&s, 8).map(Some).map_err(|_| {
        Fail::bad(format!(
            "strconv.ParseUint: parsing \"{s}\": invalid syntax"
        ))
    })
}

impl BoxFs {
    fn file_info(&mut self, abs: &str, st: &St) -> String {
        let uid = st.uid;
        let gid = st.gid;
        let owner = self
            .names(false)
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| uid.to_string());
        let group = self
            .names(true)
            .get(&gid)
            .cloned()
            .unwrap_or_else(|| gid.to_string());
        format!(
            "{{\"path\":{},\"type\":\"{}\",\"size\":{},\"modified_at\":{},\"created_at\":{},\"owner\":{},\"group\":{},\"mode\":{}}}",
            json_str(abs),
            kind(st.mode),
            st.size,
            json_str(&rfc3339_nanos(st.mtime)),
            json_str(&rfc3339_nanos(st.btime.unwrap_or(st.mtime))),
            json_str(&owner),
            json_str(&group),
            mode_digits(st.mode)
        )
    }

    fn lstat(&self, abs: &str) -> R<St> {
        let (dir, name) = self.parent(abs)?;
        statx_at(dir.as_raw_fd(), name, false).map_err(|e| Fail::io(abs, &e))
    }

    /// `stat` that follows a final symlink, inside the box.
    fn stat(&self, abs: &str) -> R<St> {
        let fd = self
            .open(abs, libc::O_PATH, 0)
            .map_err(|e| Fail::io(abs, &e))?;
        statx_at(fd.as_raw_fd(), "", true)
            .or_else(|_| fstat_empty(fd.as_raw_fd()))
            .map_err(|e| Fail::io(abs, &e))
    }
}

/// `statx(fd, "", AT_EMPTY_PATH)`: the inode an `O_PATH` descriptor holds.
fn fstat_empty(fd: RawFd) -> std::io::Result<St> {
    raw_statx(fd, c"", libc::AT_EMPTY_PATH)
}

// ---------------------------------------------------------------------------------------------
// Request fields.

fn strs(req: &Value, key: &str) -> Vec<String> {
    req.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn s<'v>(v: &'v Value, key: &str) -> &'v str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// A staging name of an upload in progress (`.osb-upload-<16 hex>`), hidden from listings and
/// searches as execd hides its own.
fn is_staging(name: &str) -> bool {
    name.strip_prefix(".osb-upload-")
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

// ---------------------------------------------------------------------------------------------
// Operations.

/// `GET /files/info?path=..`: one FileInfo per path, `404` for the first one missing.
fn op_info(fs: &mut BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let mut body = String::from("{");
    for (i, p) in strs(req, "paths").iter().enumerate() {
        let abs = expand(p)?;
        let st = fs.lstat(&abs)?;
        if i > 0 {
            body.push(',');
        }
        body.push_str(&json_str(p));
        body.push(':');
        body.push_str(&fs.file_info(&abs, &st));
    }
    body.push('}');
    writeln!(out, "{body}").map_err(|e| Fail::runtime(e.to_string()))
}

/// `DELETE /files` (a directory refused, a missing path is no error) and `DELETE /directories`
/// (recursive, `os.RemoveAll`).
fn op_rm(fs: &BoxFs, req: &Value, out: &mut impl Write, dirs: bool) -> R<()> {
    for p in strs(req, "paths") {
        let abs = expand(&p)?;
        if abs == "/" {
            return Err(Fail::bad("refusing to remove the root directory".into()));
        }
        let (dir, name) = match fs.parent(&abs) {
            Ok(x) => x,
            Err(f) if f.status == 404 => continue,
            Err(f) => return Err(f),
        };
        let st = match statx_at(dir.as_raw_fd(), name, false) {
            Ok(st) => st,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(e) => return Err(Fail::io(&abs, &e)),
        };
        if st.mode & libc::S_IFMT == libc::S_IFDIR {
            if !dirs {
                return Err(Fail::runtime(format!("path is a directory: {p}")));
            }
            remove_tree(dir.as_raw_fd(), name).map_err(|e| Fail::io(&abs, &e))?;
        } else {
            let c = cstr(name)?;
            // SAFETY: `dir` is open, `c` NUL-terminated.
            if unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(Fail::io(&abs, &e));
                }
            }
        }
    }
    writeln!(out, "null").map_err(|e| Fail::runtime(e.to_string()))
}

/// Remove the directory `name` in `parent` and everything below it, never following a link: each
/// level is opened `O_NOFOLLOW` relative to the one above.
fn remove_tree(parent: RawFd, name: &str) -> std::io::Result<()> {
    let c = CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `parent` is open, `c` NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dir = owned(fd);
    for (child, is_dir) in read_dir_fd(dir.as_raw_fd())? {
        if is_dir {
            remove_tree(dir.as_raw_fd(), &child)?;
        } else {
            let cc = CString::new(child.as_str())
                .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
            // SAFETY: `dir` is open, `cc` NUL-terminated.
            if unsafe { libc::unlinkat(dir.as_raw_fd(), cc.as_ptr(), 0) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(e);
                }
            }
        }
    }
    drop(dir);
    // SAFETY: `parent` is open, `c` NUL-terminated.
    if unsafe { libc::unlinkat(parent, c.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOENT) {
            return Err(e);
        }
    }
    Ok(())
}

/// The entries of an open directory, `.` and `..` left out, with whether each is a directory (by
/// `lstat`, so a link to a directory is not one).
fn read_dir_fd(fd: RawFd) -> std::io::Result<Vec<(String, bool)>> {
    // `fdopendir` takes the descriptor, so it gets its own copy.
    // SAFETY: `fd` is an open directory descriptor.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `dup` is a fresh descriptor that `fdopendir` now owns.
    let dp = unsafe { libc::fdopendir(dup) };
    if dp.is_null() {
        let e = std::io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so `dup` is still ours to close.
        unsafe { libc::close(dup) };
        return Err(e);
    }
    let mut out = Vec::new();
    loop {
        // SAFETY: `dp` is a valid DIR stream until `closedir` below.
        let ent = unsafe { libc::readdir(dp) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated array inside the entry `readdir` returned.
        let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        if name == "." || name == ".." {
            continue;
        }
        // SAFETY: as above.
        let dtype = unsafe { (*ent).d_type };
        let is_dir = match dtype {
            libc::DT_DIR => true,
            libc::DT_UNKNOWN => statx_at(fd, &name, false)
                .map(|st| st.mode & libc::S_IFMT == libc::S_IFDIR)
                .unwrap_or(false),
            _ => false,
        };
        out.push((name, is_dir));
    }
    // SAFETY: `dp` came from `fdopendir` and is closed once.
    unsafe { libc::closedir(dp) };
    out.sort();
    Ok(out)
}

/// chmod (the digits read as octal, `0` leaves the mode) then chown by name, on the inode the path
/// names inside the box (a final symlink followed inside the box, as `os.Chmod` follows it).
fn apply_perm(fs: &mut BoxFs, abs: &str, perm: &Value) -> R<()> {
    let fd = fs
        .open(abs, libc::O_PATH, 0)
        .map_err(|e| Fail::io(abs, &e))?;
    let proc = cstr(&format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    if let Some(m) = mode_from_digits(perm.get("mode").and_then(Value::as_i64).unwrap_or(0))? {
        // SAFETY: `proc` names an open descriptor of this process, NUL-terminated.
        if unsafe { libc::chmod(proc.as_ptr(), m) } != 0 {
            return Err(Fail::io(abs, &std::io::Error::last_os_error()));
        }
    }
    let (owner, group) = (s(perm, "owner"), s(perm, "group"));
    if owner.is_empty() && group.is_empty() {
        return Ok(());
    }
    let uid = if owner.is_empty() {
        u32::MAX
    } else {
        fs.id_of(owner, false)?
    };
    let gid = if group.is_empty() {
        u32::MAX
    } else {
        fs.id_of(group, true)?
    };
    // SAFETY: as above; `u32::MAX` is `-1`, "leave this id alone".
    if unsafe { libc::chown(proc.as_ptr(), uid, gid) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(Fail::runtime(format!(
            "failed to set owner/group for {abs}: {e}"
        )));
    }
    Ok(())
}

/// `POST /files/permissions`: `{path: {mode, owner, group}}`.
fn op_chmod(fs: &mut BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let Some(items) = req.get("perms").and_then(Value::as_object) else {
        return Err(Fail::bad("perms is not an object".into()));
    };
    for (p, perm) in items {
        let abs = expand(p)?;
        apply_perm(fs, &abs, perm)?;
    }
    writeln!(out, "null").map_err(|e| Fail::runtime(e.to_string()))
}

/// `mkdir -p` of `abs` inside the box, each missing level made with `mode`. Returns the first level
/// made (execd sets ownership from there down), `None` when it all existed.
fn mkdir_all(fs: &BoxFs, abs: &str, mode: u32) -> R<Option<String>> {
    let mut first: Option<String> = None;
    let mut cur = String::new();
    for comp in abs.split('/').filter(|c| !c.is_empty()) {
        let parent = if cur.is_empty() {
            "/".to_string()
        } else {
            cur.clone()
        };
        cur = join(&parent, comp);
        match fs.open(&cur, libc::O_PATH | libc::O_DIRECTORY, 0) {
            Ok(_) => continue,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(Fail::io(&cur, &e)),
        }
        let pfd = fs
            .open(&parent, libc::O_PATH | libc::O_DIRECTORY, 0)
            .map_err(|e| Fail::io(&parent, &e))?;
        let c = cstr(comp)?;
        // SAFETY: `pfd` is open, `c` NUL-terminated.
        if unsafe { libc::mkdirat(pfd.as_raw_fd(), c.as_ptr(), mode) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                return Err(Fail::runtime(format!("mkdir {cur}: {e}")));
            }
        } else if first.is_none() {
            first = Some(cur.clone());
        }
    }
    Ok(first)
}

/// Ownership from the first level made down to `abs`, as `MkdirAllWithOwnership` sets it.
fn own_from(fs: &mut BoxFs, first: &str, abs: &str, owner: &str, group: &str) -> R<()> {
    if owner.is_empty() && group.is_empty() {
        return Ok(());
    }
    let perm = Value::Obj(vec![
        ("mode".into(), Value::Num("0".into())),
        ("owner".into(), Value::Str(owner.into())),
        ("group".into(), Value::Str(group.into())),
    ]);
    let mut cur = first.to_string();
    apply_perm(fs, &cur, &perm)?;
    let rest = abs.strip_prefix(first).unwrap_or("");
    for comp in rest.split('/').filter(|c| !c.is_empty()) {
        cur = join(&cur, comp);
        apply_perm(fs, &cur, &perm)?;
    }
    Ok(())
}

/// `POST /directories`: `{path: {mode, owner, group}}`, `mkdir -p` then the permission.
fn op_mkdir(fs: &mut BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let Some(items) = req.get("perms").and_then(Value::as_object) else {
        return Err(Fail::bad("perms is not an object".into()));
    };
    for (p, perm) in items {
        let abs = expand(p)?;
        let first = mkdir_all(fs, &abs, 0o777)?;
        if let Some(first) = first {
            own_from(fs, &first, &abs, s(perm, "owner"), s(perm, "group"))?;
        }
        apply_perm(fs, &abs, perm)?;
    }
    writeln!(out, "null").map_err(|e| Fail::runtime(e.to_string()))
}

/// `POST /files/mv`: `[{src, dest}]`; the destination's directory is made, an existing destination
/// is refused.
fn op_mv(fs: &BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let items = req
        .get("items")
        .and_then(Value::as_array)
        .unwrap_or_default();
    for it in items {
        let (src, dest) = (s(it, "src"), s(it, "dest"));
        let (sabs, dabs) = (expand(src)?, expand(dest)?);
        if fs.stat(&sabs).is_err() && fs.lstat(&sabs).is_err() {
            return Err(Fail::not_found(src, "source path not found"));
        }
        let (ddir, _) = split(&dabs);
        mkdir_all(fs, ddir, 0o755)?;
        if fs.lstat(&dabs).is_ok() {
            return Err(Fail::runtime(format!(
                "destination path already exists: {dest}"
            )));
        }
        let (sp, sn) = fs.parent(&sabs)?;
        let (dp, dn) = fs.parent(&dabs)?;
        let (sc, dc) = (cstr(sn)?, cstr(dn)?);
        // SAFETY: both directories are open, both names NUL-terminated. RENAME_NOREPLACE closes the
        // window between the existence check above and the rename.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                sp.as_raw_fd(),
                sc.as_ptr(),
                dp.as_raw_fd(),
                dc.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            return Err(Fail::runtime(format!("failed to rename file: {e}")));
        }
    }
    writeln!(out, "null").map_err(|e| Fail::runtime(e.to_string()))
}

/// A glob as execd's `doublestar.PathMatch` reads it against a file NAME: `*` and `**` any run of
/// characters, `?` one, `[...]` a class (`!` or `^` negates, `a-z` ranges), `{a,b}` alternatives,
/// `\` escapes. `None` for a pattern that does not parse.
fn glob_match(pattern: &str, name: &str) -> Option<bool> {
    // Alternatives first: `{a,b}c` is `ac` or `bc`.
    if let Some(open) = find_unescaped(pattern, '{') {
        let close = find_unescaped(&pattern[open..], '}')? + open;
        let (pre, body, post) = (
            &pattern[..open],
            &pattern[open + 1..close],
            &pattern[close + 1..],
        );
        let mut any = false;
        for alt in split_alts(body) {
            if glob_match(&format!("{pre}{alt}{post}"), name)? {
                any = true;
            }
        }
        return Some(any);
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    glob_chars(&p, &n)
}

fn find_unescaped(s: &str, c: char) -> Option<usize> {
    let mut esc = false;
    for (i, ch) in s.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if ch == '\\' {
            esc = true;
        } else if ch == c {
            return Some(i);
        }
    }
    None
}

fn split_alts(body: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut depth = 0;
    for ch in body.chars() {
        match ch {
            '{' => {
                depth += 1;
                if let Some(l) = out.last_mut() {
                    l.push(ch);
                }
            }
            '}' => {
                depth -= 1;
                if let Some(l) = out.last_mut() {
                    l.push(ch);
                }
            }
            ',' if depth == 0 => out.push(String::new()),
            _ => {
                if let Some(l) = out.last_mut() {
                    l.push(ch);
                }
            }
        }
    }
    out
}

fn glob_chars(p: &[char], n: &[char]) -> Option<bool> {
    // Iterative matcher with one backtrack point for `*` (linear in practice).
    let (mut pi, mut ni) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    while pi < p.len() && p[pi] == '*' {
                        pi += 1;
                    }
                    star = Some((pi, ni));
                    continue;
                }
                '?' => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                '[' => {
                    let (matched, next) = class(p, pi, n[ni])?;
                    if matched {
                        pi = next;
                        ni += 1;
                        continue;
                    }
                }
                '\\' if pi + 1 < p.len() => {
                    if p[pi + 1] == n[ni] {
                        pi += 2;
                        ni += 1;
                        continue;
                    }
                }
                c if c == n[ni] => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                _ => {}
            }
        }
        match star {
            Some((sp, sn)) => {
                pi = sp;
                ni = sn + 1;
                star = Some((sp, sn + 1));
            }
            None => return Some(false),
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    Some(pi == p.len())
}

/// A `[...]` class at `p[at]`: whether `c` is in it and the index after the `]`.
fn class(p: &[char], at: usize, c: char) -> Option<(bool, usize)> {
    let mut i = at + 1;
    let neg = matches!(p.get(i), Some('!') | Some('^'));
    if neg {
        i += 1;
    }
    let mut hit = false;
    let mut first = true;
    loop {
        let ch = *p.get(i)?;
        if ch == ']' && !first {
            break;
        }
        first = false;
        let lo = if ch == '\\' {
            i += 1;
            *p.get(i)?
        } else {
            ch
        };
        if p.get(i + 1) == Some(&'-') && p.get(i + 2).is_some_and(|x| *x != ']') {
            let hi = *p.get(i + 2)?;
            if lo <= c && c <= hi {
                hit = true;
            }
            i += 3;
        } else {
            if lo == c {
                hit = true;
            }
            i += 1;
        }
    }
    Some((hit != neg, i + 1))
}

/// `GET /files/search?path=..&pattern=..`: every non-directory below `path` whose NAME matches.
fn op_search(fs: &mut BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let path = s(req, "path");
    let pattern = match s(req, "pattern") {
        "" => "**",
        p => p,
    };
    if glob_match(pattern, "probe").is_none() {
        return Err(Fail::bad(format!("invalid pattern {pattern}")));
    }
    let abs = expand(path)?;
    fs.stat(&abs)?;
    let mut found = Vec::new();
    let root = fs.open(&abs, libc::O_RDONLY | libc::O_DIRECTORY, 0).ok();
    match root {
        Some(dirfd) => walk_search(fs, dirfd.as_raw_fd(), &abs, pattern, &mut found, 0)?,
        None => {
            // A file: WalkDir visits the file itself.
            let st = fs.lstat(&abs)?;
            let (_, name) = split(&abs);
            if st.mode & libc::S_IFMT != libc::S_IFDIR
                && !is_staging(name)
                && glob_match(pattern, name) == Some(true)
            {
                found.push(fs.file_info(&abs, &st));
            }
        }
    }
    writeln!(out, "[{}]", found.join(",")).map_err(|e| Fail::runtime(e.to_string()))
}

fn walk_search(
    fs: &mut BoxFs,
    dir: RawFd,
    dir_path: &str,
    pattern: &str,
    found: &mut Vec<String>,
    depth: usize,
) -> R<()> {
    if depth > 4096 {
        return Ok(());
    }
    let entries = read_dir_fd(dir).map_err(|e| Fail::io(dir_path, &e))?;
    for (name, is_dir) in entries {
        let full = join(dir_path, &name);
        if is_dir {
            let Ok(c) = CString::new(name.as_str()) else {
                continue;
            };
            // SAFETY: `dir` is open, `c` NUL-terminated.
            let fd = unsafe {
                libc::openat(
                    dir,
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                let sub = owned(fd);
                walk_search(fs, sub.as_raw_fd(), &full, pattern, found, depth + 1)?;
            }
            continue;
        }
        if is_staging(&name) || glob_match(pattern, &name) != Some(true) {
            continue;
        }
        let Ok(st) = statx_at(dir, &name, false) else {
            continue;
        };
        if st.mode & libc::S_IFMT == libc::S_IFDIR {
            continue;
        }
        found.push(fs.file_info(&full, &st));
    }
    Ok(())
}

/// `GET /directories/list?path=..&depth=..`.
fn op_ls(fs: &mut BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let abs = expand(s(req, "path"))?;
    let depth = req.get("depth").and_then(Value::as_i64).unwrap_or(1);
    let st = fs.lstat(&abs)?;
    if st.mode & libc::S_IFMT == libc::S_IFLNK {
        return Err(Fail::bad(format!(
            "path is a symbolic link, refusing to traverse: {abs}"
        )));
    }
    if st.mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(Fail::bad(format!("path is not a directory: {abs}")));
    }
    let mut entries = Vec::new();
    if depth > 0 {
        let fd = fs
            .open(
                &abs,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                0,
            )
            .map_err(|e| Fail::io(&abs, &e))?;
        walk_ls(fs, fd.as_raw_fd(), &abs, 0, depth, &mut entries)?;
    }
    writeln!(out, "[{}]", entries.join(",")).map_err(|e| Fail::runtime(e.to_string()))
}

fn walk_ls(
    fs: &mut BoxFs,
    dir: RawFd,
    dir_path: &str,
    cur: i64,
    max: i64,
    entries: &mut Vec<String>,
) -> R<()> {
    let list = read_dir_fd(dir).map_err(|e| Fail::io(dir_path, &e))?;
    for (name, is_dir) in list {
        if is_staging(&name) {
            continue;
        }
        let full = join(dir_path, &name);
        let Ok(st) = statx_at(dir, &name, false) else {
            continue;
        };
        entries.push(fs.file_info(&full, &st));
        if is_dir && cur + 1 < max {
            let Ok(c) = CString::new(name.as_str()) else {
                continue;
            };
            // SAFETY: `dir` is open, `c` NUL-terminated.
            let fd = unsafe {
                libc::openat(
                    dir,
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                let sub = owned(fd);
                walk_ls(fs, sub.as_raw_fd(), &full, cur + 1, max, entries)?;
            }
        }
    }
    Ok(())
}

/// A regular file inside the box, opened for `access`, a final symlink followed inside the box.
fn open_regular(fs: &BoxFs, abs: &str, access: i32) -> R<std::fs::File> {
    match crate::openat2::open_regular_in_root(std::os::fd::AsFd::as_fd(&fs.root), abs, access) {
        Ok(Some(f)) => Ok(f),
        Ok(None) => Err(Fail {
            status: 404,
            code: "FILE_NOT_FOUND",
            message: format!("file not found. open {abs}: no such file or directory"),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            Err(Fail::bad(format!("not a regular file: {abs}")))
        }
        Err(e) => Err(Fail::io(abs, &e)),
    }
}

/// Every non-overlapping occurrence of `old` in `hay`, left to right, replaced by `new`, as
/// `str::replace` does; and how many there were. `old` is never empty (the caller refuses it).
fn replace_bytes(hay: &[u8], old: &[u8], new: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(hay.len());
    let mut count = 0usize;
    let mut i = 0usize;
    while i < hay.len() {
        if !old.is_empty() && hay.get(i..i + old.len()) == Some(old) {
            out.extend_from_slice(new);
            i += old.len();
            count += 1;
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    (out, count)
}

/// Write `content` over the open file from offset 0 and cut it to that length, keeping the inode.
///
/// THE SPACE IS RESERVED FIRST. Truncating and then writing lost the file when the write failed
/// partway (a full disk, a quota): OpenSandbox's own execd has the defect (their issue #2889).
/// `posix_fallocate` of the new length fails with the file untouched when the space is not there;
/// after it the write cannot run out of blocks. A filesystem without fallocate (EOPNOTSUPP) goes
/// on as before.
fn rewrite_in_place(f: &mut std::fs::File, content: &[u8]) -> std::io::Result<()> {
    use std::io::Seek;
    let len = libc::off_t::try_from(content.len())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    if len > 0 {
        // SAFETY: an open regular file and a non-negative range.
        let rc = unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, len) };
        if rc != 0 && rc != libc::EOPNOTSUPP && rc != libc::ENOSYS {
            return Err(std::io::Error::from_raw_os_error(rc));
        }
    }
    f.seek(std::io::SeekFrom::Start(0))?;
    f.write_all(content)?;
    f.set_len(content.len() as u64)
}

/// `POST /files/replace`: `{path: {old, new}}`, every occurrence replaced in place (the inode and
/// its mode kept), the count returned per path.
fn op_replace(fs: &BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let Some(items) = req.get("items").and_then(Value::as_object) else {
        return Err(Fail::bad("items is not an object".into()));
    };
    let mut res = Vec::new();
    for (p, it) in items {
        let abs = expand(p)?;
        if is_staging(split(&abs).1) {
            return Err(Fail::not_found(&abs, "staging file"));
        }
        let old = s(it, "old");
        if old.is_empty() {
            return Err(Fail::bad("old content must not be empty".into()));
        }
        let new = s(it, "new");
        let mut f = open_regular(fs, &abs, libc::O_RDWR)?;
        let mut content = Vec::new();
        f.read_to_end(&mut content)
            .map_err(|e| Fail::io(&abs, &e))?;
        // On BYTES: a file that is not UTF-8 keeps every byte the match does not touch (a lossy
        // decode replaced each invalid sequence with U+FFFD and wrote that back).
        let (replaced, count) = replace_bytes(&content, old.as_bytes(), new.as_bytes());
        if count > 0 {
            rewrite_in_place(&mut f, &replaced).map_err(|e| Fail::io(&abs, &e))?;
        }
        res.push(format!("{}:{{\"replacedCount\":{count}}}", json_str(p)));
    }
    writeln!(out, "{{{}}}", res.join(",")).map_err(|e| Fail::runtime(e.to_string()))
}

/// 16 random hex digits, for a staging name.
fn rand_hex16() -> String {
    let mut b = [0u8; 8];
    // SAFETY: `b` is a valid buffer of its length.
    let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
    if n != 8 {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        b = (t ^ u64::from(std::process::id())).to_le_bytes();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `POST /files/upload`, one file: the request line is the FileMetadata, the file's bytes follow
/// on stdin. Parents are made (with the owner and group asked for), the bytes go to a staging name
/// beside the target and are renamed over it; an existing target keeps its mode; then the
/// permission asked for is applied.
fn op_write(fs: &mut BoxFs, req: &Value, data: &mut impl Read, out: &mut impl Write) -> R<()> {
    let path = s(req, "path");
    if path.is_empty() {
        return Err(Fail {
            status: 400,
            code: "INVALID_FILE_METADATA",
            message: "metadata path is empty".into(),
        });
    }
    let abs = expand(path)?;
    let (dir, name) = split(&abs);
    if name.is_empty() {
        return Err(Fail::bad(format!("not a file path: {path}")));
    }
    if is_staging(name) {
        return Err(Fail::bad(format!("reserved name: {path}")));
    }
    let (owner, group) = (s(req, "owner").to_string(), s(req, "group").to_string());
    if let Some(first) = mkdir_all(fs, dir, 0o777)? {
        own_from(fs, &first, dir, &owner, &group)?;
    }
    let (pfd, _) = fs.parent(&abs)?;
    let existing = statx_at(pfd.as_raw_fd(), name, false).ok();
    let written = match &existing {
        // A link: execd writes through it, so the file it names (inside the box) gets the bytes.
        Some(st) if st.mode & libc::S_IFMT == libc::S_IFLNK => {
            let mut f = open_regular(fs, &abs, libc::O_WRONLY)?;
            f.set_len(0).map_err(|e| Fail::io(&abs, &e))?;
            std::io::copy(data, &mut f).map_err(|e| Fail::io(&abs, &e))?
        }
        Some(st) if st.mode & libc::S_IFMT == libc::S_IFDIR => {
            return Err(Fail::bad(format!("path is a directory: {path}")));
        }
        _ => {
            let tmp = format!(".osb-upload-{}", rand_hex16());
            let tc = cstr(&tmp)?;
            let create_mode = existing.as_ref().map_or(0o644, |st| st.mode & 0o7777);
            // SAFETY: `pfd` is open, `tc` NUL-terminated.
            let fd = unsafe {
                libc::openat(
                    pfd.as_raw_fd(),
                    tc.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    create_mode,
                )
            };
            if fd < 0 {
                return Err(Fail::io(&abs, &std::io::Error::last_os_error()));
            }
            // SAFETY: `fd` was just returned by `openat` and nothing else holds it.
            let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
            let n = match std::io::copy(data, &mut f) {
                Ok(n) => n,
                Err(e) => {
                    // SAFETY: as above; the staging file is ours.
                    unsafe { libc::unlinkat(pfd.as_raw_fd(), tc.as_ptr(), 0) };
                    return Err(Fail::io(&abs, &e));
                }
            };
            // The umask applied at create; an existing file's own mode is what it keeps.
            if existing.is_some() {
                // SAFETY: `f` is an open regular file.
                unsafe { libc::fchmod(f.as_raw_fd(), create_mode) };
            }
            drop(f);
            let nc = cstr(name)?;
            // SAFETY: both names are in the open directory `pfd`, NUL-terminated.
            if unsafe { libc::renameat(pfd.as_raw_fd(), tc.as_ptr(), pfd.as_raw_fd(), nc.as_ptr()) }
                != 0
            {
                let e = std::io::Error::last_os_error();
                // SAFETY: as above.
                unsafe { libc::unlinkat(pfd.as_raw_fd(), tc.as_ptr(), 0) };
                return Err(Fail::io(&abs, &e));
            }
            n
        }
    };
    apply_perm(fs, &abs, req)?;
    writeln!(out, "{{\"written\":{written}}}").map_err(|e| Fail::runtime(e.to_string()))
}

/// `GET /files/download`: the answer line is `{"size","modified"}` of the whole file, the bytes of
/// `[offset, offset+limit)` follow (the whole file when neither is given).
fn op_read(fs: &BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let abs = expand(s(req, "path"))?;
    let mut f = open_regular(fs, &abs, libc::O_RDONLY)?;
    let mut st = fstat_empty(f.as_raw_fd()).map_err(|e| Fail::io(&abs, &e))?;
    // A file that reports no size may still have content: procfs and sysfs files are generated when
    // read and report 0. Trusting the 0 answered them with an empty 200, the defect OpenSandbox's
    // execd has (their issue #3231). Read whole into an anonymous memory file (16 MiB at most) and
    // serve that, so lines, ranges and offsets work on the real length.
    if st.size == 0 {
        if let Some((m, n)) = materialize(&mut f).map_err(|e| Fail::io(&abs, &e))? {
            f = m;
            st.size = n;
        }
    }
    let offset = req
        .get("offset")
        .and_then(Value::as_i64)
        .and_then(|x| u64::try_from(x).ok())
        .unwrap_or(0);
    let limit = req
        .get("limit")
        .and_then(Value::as_i64)
        .and_then(|x| u64::try_from(x).ok());
    let size = st.size;
    // Lines: execd's `serveLineRange` (lines numbered from 1, each without its line ending, joined
    // by `\n`, `limit` of -1 for all of them).
    if let Some(first) = req.get("line_offset").and_then(Value::as_i64) {
        let limit = req.get("line_limit").and_then(Value::as_i64).unwrap_or(-1);
        writeln!(
            out,
            "{{\"size\":{size},\"lines\":true,\"modified\":{}}}",
            st.mtime.0
        )
        .map_err(|e| Fail::runtime(e.to_string()))?;
        let mut r = std::io::BufReader::with_capacity(64 * 1024, f);
        let (mut n, mut written) = (0i64, 0i64);
        loop {
            let mut line = Vec::new();
            let got = r
                .read_until(b'\n', &mut line)
                .map_err(|e| Fail::io(&abs, &e))?;
            if got == 0 {
                break;
            }
            while matches!(line.last(), Some(b'\n' | b'\r')) {
                line.pop();
            }
            n += 1;
            if n >= first {
                if written > 0 {
                    out.write_all(b"\n")
                        .map_err(|e| Fail::runtime(e.to_string()))?;
                }
                out.write_all(&line)
                    .map_err(|e| Fail::runtime(e.to_string()))?;
                written += 1;
                if limit >= 0 && written >= limit {
                    break;
                }
            }
        }
        return out.flush().map_err(|e| Fail::runtime(e.to_string()));
    }
    // A `Range` header (RFC 9110 14.1.2) is read here, where the size is known: one process per
    // download. `partial` says the answer is a 206.
    let (start, len, partial) = match req.get("range").and_then(Value::as_str) {
        Some(r) => match byte_range(r, size) {
            Some(Some((a, n))) => (a, n, true),
            Some(None) => {
                writeln!(out, "{{\"size\":{size},\"unsatisfiable\":true}}")
                    .map_err(|e| Fail::runtime(e.to_string()))?;
                return out.flush().map_err(|e| Fail::runtime(e.to_string()));
            }
            None => return Err(Fail::bad(format!("invalid Range header {r}"))),
        },
        None => {
            let start = offset.min(size);
            let len = match limit {
                Some(l) => l.min(size - start),
                None => size - start,
            };
            (start, len, false)
        }
    };
    writeln!(
        out,
        "{{\"size\":{size},\"start\":{start},\"length\":{len},\"partial\":{partial},\"modified\":{}}}",
        st.mtime.0
    )
    .map_err(|e| Fail::runtime(e.to_string()))?;
    out.flush().map_err(|e| Fail::runtime(e.to_string()))?;
    use std::io::Seek;
    f.seek(std::io::SeekFrom::Start(start))
        .map_err(|e| Fail::io(&abs, &e))?;
    let mut take = f.take(len);
    std::io::copy(&mut take, out).map_err(|e| Fail::io(&abs, &e))?;
    out.flush().map_err(|e| Fail::runtime(e.to_string()))
}

/// The most a zero-size file is read into memory for a download.
const MATERIALIZE_MAX: u64 = 16 << 20;

/// The content of a file that reports size 0, in a memory file positioned at 0, and its length:
/// `None` when it really is empty. Refused past `MATERIALIZE_MAX`.
fn materialize(f: &mut std::fs::File) -> std::io::Result<Option<(std::fs::File, u64)>> {
    use std::io::Seek;
    let mut buf = Vec::new();
    (&mut *f).take(MATERIALIZE_MAX + 1).read_to_end(&mut buf)?;
    if buf.is_empty() {
        return Ok(None);
    }
    if buf.len() as u64 > MATERIALIZE_MAX {
        return Err(std::io::Error::other(
            "a generated file larger than 16 MiB cannot be downloaded",
        ));
    }
    // SAFETY: a NUL-terminated literal name and plain flags; the descriptor is owned right after.
    let fd = unsafe { libc::memfd_create(c"osb-download".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by memfd_create and nothing else holds it.
    let mut m = unsafe { std::fs::File::from_raw_fd(fd) };
    m.write_all(&buf)?;
    m.seek(std::io::SeekFrom::Start(0))?;
    Ok(Some((m, buf.len() as u64)))
}

/// Signal every process of the box whose environment carries `KERN_OSB_RUN=<marker>`: a command
/// `kern compat opensandbox` started and everything it started. Found through `/proc`, kept to the
/// box's own pid namespace; this process is inside the box's user namespace, where it may read their
/// environments and signal them.
fn op_kill(fs: &BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let marker = s(req, "marker");
    if marker.len() < 8
        || !marker
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(Fail::bad(
            "a marker is 8 or more letters, digits or dashes".into(),
        ));
    }
    let sig = req
        .get("signal")
        .and_then(Value::as_i64)
        .and_then(|x| i32::try_from(x).ok())
        .unwrap_or(libc::SIGKILL);
    let want = format!("KERN_OSB_RUN={marker}");
    // The box's USER namespace: an isolated session's processes are in a pid namespace nested in
    // the box's, and still in its user namespace.
    let ns_of = |pid: i32| -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(format!("/proc/{pid}/ns/user")).ok()?;
        Some((m.dev(), m.ino()))
    };
    let Some(box_ns) = ns_of(fs.pid1) else {
        return Err(Fail::runtime("the box's pid namespace is gone".into()));
    };
    let mut killed = 0u32;
    // Twice: a process that forked between the scan and the kill is found on the second pass.
    for _ in 0..2 {
        let Ok(rd) = std::fs::read_dir("/proc") else {
            break;
        };
        for e in rd.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|x| x.parse::<i32>().ok()) else {
                continue;
            };
            if ns_of(pid) != Some(box_ns) {
                continue;
            }
            let Ok(env) = std::fs::read(format!("/proc/{pid}/environ")) else {
                continue;
            };
            if env.split(|b| *b == 0).any(|kv| kv == want.as_bytes()) {
                // SAFETY: kill with a pid read from /proc and a signal number.
                if unsafe { kern_isolation::signal::deliver(-1, pid, sig) } {
                    killed += 1;
                }
            }
        }
    }
    writeln!(out, "{{\"killed\":{killed}}}").map_err(|e| Fail::runtime(e.to_string()))
}

/// `bytes=a-b`, `bytes=a-`, `bytes=-n` against a file of `size` bytes: `Some(Some((start, len)))`,
/// `Some(None)` for a range the file cannot satisfy, `None` for a header that is not a byte range.
fn byte_range(h: &str, size: u64) -> Option<Option<(u64, u64)>> {
    let spec = h.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return Some(None);
    }
    let (a, b) = spec.split_once('-')?;
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        if n == 0 || size == 0 {
            return Some(None);
        }
        let n = n.min(size);
        return Some(Some((size - n, n)));
    }
    let start: u64 = a.parse().ok()?;
    if start >= size {
        return Some(None);
    }
    let end = if b.is_empty() {
        size - 1
    } else {
        b.parse::<u64>().ok()?.min(size - 1)
    };
    if end < start {
        return Some(None);
    }
    Some(Some((start, end - start + 1)))
}

/// The oldest process of the box that carries `KERN_OSB_RUN=<marker>` and whose parent does not:
/// the first process a command started (an isolated session's shell). `null` when there is none.
fn op_findpid(fs: &BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    use std::os::unix::fs::MetadataExt;
    let marker = s(req, "marker");
    if marker.len() < 8 {
        return Err(Fail::bad("a marker is 8 or more characters".into()));
    }
    let want = format!("KERN_OSB_RUN={marker}");
    let ns = |pid: i32| {
        std::fs::metadata(format!("/proc/{pid}/ns/user"))
            .ok()
            .map(|m| (m.dev(), m.ino()))
    };
    let box_ns = ns(fs.pid1);
    let has = |pid: i32| {
        std::fs::read(format!("/proc/{pid}/environ"))
            .map(|e| e.split(|b| *b == 0).any(|kv| kv == want.as_bytes()))
            .unwrap_or(false)
    };
    let parent = |pid: i32| -> i32 {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|t| {
                let after = t.get(t.rfind(')')? + 2..)?.to_string();
                after.split_whitespace().nth(1)?.parse().ok()
            })
            .unwrap_or(0)
    };
    let mut found: Option<i32> = None;
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|x| x.parse::<i32>().ok()) else {
                continue;
            };
            if ns(pid) != box_ns || !has(pid) || has(parent(pid)) {
                continue;
            }
            if found.is_none_or(|f| pid < f) {
                found = Some(pid);
            }
        }
    }
    match found {
        Some(p) => writeln!(out, "{p}"),
        None => writeln!(out, "null"),
    }
    .map_err(|e| Fail::runtime(e.to_string()))
}

/// Whether an entry of an overlay's upper layer is a whiteout (a 0:0 character device): a file the
/// session deleted from the layer below.
fn is_whiteout(st: &St) -> bool {
    st.mode & libc::S_IFMT == libc::S_IFCHR && st.size == 0
}

/// Every entry below `dir` (relative paths, depth first), with its stat.
fn walk_upper(
    dir: RawFd,
    rel: &str,
    out: &mut Vec<(String, St)>,
    depth: usize,
) -> std::io::Result<()> {
    if depth > 256 {
        return Ok(());
    }
    for (name, is_dir) in read_dir_fd(dir)? {
        let path = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let Ok(st) = statx_at(dir, &name, false) else {
            continue;
        };
        out.push((path.clone(), st));
        if is_dir {
            let Ok(c) = CString::new(name.as_str()) else {
                continue;
            };
            // SAFETY: `dir` is open, `c` NUL-terminated.
            let fd = unsafe {
                libc::openat(
                    dir,
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                let sub = owned(fd);
                walk_upper(sub.as_raw_fd(), &path, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

/// `GET /v1/isolated/session/<id>/diff`: what the session changed in its overlay workspace, read from
/// the overlay's upper layer (in the session's own view, `root_pid`): added or modified files and
/// directories, and deletions (whiteouts).
fn op_diff(fs: &mut BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let upper = expand(s(req, "upper"))?;
    let ws = expand(s(req, "path"))?;
    let fd = fs
        .open(
            &upper,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
        .map_err(|e| Fail::io(&upper, &e))?;
    let mut entries = Vec::new();
    walk_upper(fd.as_raw_fd(), "", &mut entries, 0).map_err(|e| Fail::io(&upper, &e))?;
    let items: Vec<String> = entries
        .iter()
        .map(|(rel, st)| {
            let kind = if is_whiteout(st) {
                "deleted"
            } else if st.mode & libc::S_IFMT == libc::S_IFDIR {
                "directory"
            } else {
                "modified"
            };
            format!(
                "{{\"path\":{},\"change\":\"{kind}\",\"size\":{}}}",
                json_str(&join(&ws, rel)),
                if kind == "modified" { st.size } else { 0 }
            )
        })
        .collect();
    writeln!(
        out,
        "{{\"path\":{},\"changes\":[{}]}}",
        json_str(&ws),
        items.join(",")
    )
    .map_err(|e| Fail::runtime(e.to_string()))
}

/// `POST /v1/isolated/session/<id>/commit`: the session's overlay changes written into the box's own
/// workspace (this process's root is the BOX's; the upper layer is read through `/proc/<session>/root`):
/// files copied, directories made, whiteouts deleted. Links are recreated as links, never followed.
fn op_commit(fs: &BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    let ws = expand(s(req, "path"))?;
    let upper = expand(s(req, "upper"))?;
    let session_pid = req
        .get("session_pid")
        .and_then(Value::as_i64)
        .and_then(|x| i32::try_from(x).ok())
        .unwrap_or(0);
    {
        use std::os::unix::fs::MetadataExt;
        let ns = |pid: i32| {
            std::fs::metadata(format!("/proc/{pid}/ns/user"))
                .ok()
                .map(|m| (m.dev(), m.ino()))
        };
        if session_pid <= 0 || ns(session_pid).is_none() || ns(session_pid) != ns(fs.pid1) {
            return Err(Fail::bad(
                "the session's process is not one of this box's".into(),
            ));
        }
    }
    let sroot =
        box_root_fd(session_pid).map_err(|e| Fail::runtime(format!("session root: {e}")))?;
    let ufd = openat2_in_root(
        sroot.as_raw_fd(),
        &upper,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
    )
    .map(owned)
    .map_err(|e| Fail::io(&upper, &e))?;
    let mut entries = Vec::new();
    walk_upper(ufd.as_raw_fd(), "", &mut entries, 0).map_err(|e| Fail::io(&upper, &e))?;
    let (mut written, mut deleted) = (0u64, 0u64);
    for (rel, st) in &entries {
        let target = join(&ws, rel);
        let (pfd, name) = match fs.parent(&target) {
            Ok(x) => x,
            Err(_) => {
                mkdir_all(fs, split(&target).0, 0o755)?;
                fs.parent(&target)?
            }
        };
        let nc = cstr(name)?;
        if is_whiteout(st) {
            if let Ok(tst) = statx_at(pfd.as_raw_fd(), name, false) {
                if tst.mode & libc::S_IFMT == libc::S_IFDIR {
                    remove_tree(pfd.as_raw_fd(), name).map_err(|e| Fail::io(&target, &e))?;
                } else {
                    // SAFETY: `pfd` open, `nc` NUL-terminated.
                    unsafe { libc::unlinkat(pfd.as_raw_fd(), nc.as_ptr(), 0) };
                }
                deleted += 1;
            }
            continue;
        }
        match st.mode & libc::S_IFMT {
            libc::S_IFDIR => {
                // SAFETY: `pfd` open, `nc` NUL-terminated.
                unsafe { libc::mkdirat(pfd.as_raw_fd(), nc.as_ptr(), st.mode & 0o7777) };
            }
            libc::S_IFREG => {
                let src_path = join(&upper, rel);
                let src = openat2_in_root(
                    sroot.as_raw_fd(),
                    &src_path,
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                    0,
                )
                .map_err(|e| Fail::io(&src_path, &e))?;
                // SAFETY: `src` was just opened and is owned by the File.
                let mut sf = unsafe { std::fs::File::from_raw_fd(src) };
                let tmp = format!(".osb-upload-{}", rand_hex16());
                let tc = cstr(&tmp)?;
                // SAFETY: `pfd` open, `tc` NUL-terminated.
                let dfd = unsafe {
                    libc::openat(
                        pfd.as_raw_fd(),
                        tc.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        st.mode & 0o7777,
                    )
                };
                if dfd < 0 {
                    return Err(Fail::io(&target, &std::io::Error::last_os_error()));
                }
                // SAFETY: `dfd` was just returned by openat.
                let mut df = unsafe { std::fs::File::from_raw_fd(dfd) };
                std::io::copy(&mut sf, &mut df).map_err(|e| Fail::io(&target, &e))?;
                drop(df);
                // SAFETY: both names in the open directory `pfd`.
                if unsafe {
                    libc::renameat(pfd.as_raw_fd(), tc.as_ptr(), pfd.as_raw_fd(), nc.as_ptr())
                } != 0
                {
                    let e = std::io::Error::last_os_error();
                    // SAFETY: as above.
                    unsafe { libc::unlinkat(pfd.as_raw_fd(), tc.as_ptr(), 0) };
                    return Err(Fail::io(&target, &e));
                }
                written += 1;
            }
            libc::S_IFLNK => {
                let src_path = join(&upper, rel);
                let (sdir, sname) = split(&src_path);
                let sdfd =
                    openat2_in_root(sroot.as_raw_fd(), sdir, libc::O_PATH | libc::O_DIRECTORY, 0)
                        .map(owned)
                        .map_err(|e| Fail::io(&src_path, &e))?;
                let snc = cstr(sname)?;
                let mut buf = vec![0u8; libc::PATH_MAX as usize];
                // SAFETY: `sdfd` open, `snc` NUL-terminated, `buf` a valid buffer of its length.
                let n = unsafe {
                    libc::readlinkat(
                        sdfd.as_raw_fd(),
                        snc.as_ptr(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if n > 0 {
                    buf.truncate(n as usize);
                    if let Ok(tc) = CString::new(buf) {
                        // SAFETY: as above.
                        unsafe {
                            libc::unlinkat(pfd.as_raw_fd(), nc.as_ptr(), 0);
                            libc::symlinkat(tc.as_ptr(), pfd.as_raw_fd(), nc.as_ptr());
                        }
                        written += 1;
                    }
                }
            }
            _ => {}
        }
    }
    writeln!(out, "{{\"written\":{written},\"deleted\":{deleted}}}")
        .map_err(|e| Fail::runtime(e.to_string()))
}

/// The first of `paths` that is an executable regular file in the box, or `null`.
fn op_which(fs: &BoxFs, req: &Value, out: &mut impl Write) -> R<()> {
    for p in strs(req, "paths") {
        let Ok(abs) = expand(&p) else {
            continue;
        };
        if let Ok(st) = fs.stat(&abs) {
            if st.mode & libc::S_IFMT == libc::S_IFREG && st.mode & 0o111 != 0 {
                return writeln!(out, "{}", json_str(&abs))
                    .map_err(|e| Fail::runtime(e.to_string()));
            }
        }
    }
    writeln!(out, "null").map_err(|e| Fail::runtime(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_cleans_like_filepath_abs() {
        assert_eq!(expand("/tmp/../etc/x").ok().as_deref(), Some("/etc/x"));
        assert_eq!(expand("a/b").ok().as_deref(), Some("/a/b"));
        assert_eq!(expand("~/x").ok().as_deref(), Some("/root/x"));
        assert_eq!(expand("/../../").ok().as_deref(), Some("/"));
        assert!(expand("").is_err());
    }

    #[test]
    fn mode_digits_round_trip_as_execd_reads_them() {
        assert_eq!(mode_digits(0o755), 755);
        assert_eq!(mode_digits(0o100644), 644);
        assert_eq!(mode_from_digits(755).ok().flatten(), Some(0o755));
        assert_eq!(mode_from_digits(0).ok().flatten(), None);
        assert!(mode_from_digits(789).is_err(), "a digit 8 or 9 is refused");
    }

    #[test]
    fn glob_matches_a_name_as_doublestar_does() {
        assert_eq!(glob_match("**", "a.py"), Some(true));
        assert_eq!(glob_match("*.py", "a.py"), Some(true));
        assert_eq!(glob_match("*.py", "a.pyc"), Some(false));
        assert_eq!(glob_match("a?c", "abc"), Some(true));
        assert_eq!(glob_match("[a-c]x", "bx"), Some(true));
        assert_eq!(glob_match("[!a-c]x", "bx"), Some(false));
        assert_eq!(glob_match("*.{py,txt}", "n.txt"), Some(true));
        assert_eq!(glob_match("*.{py,txt}", "n.md"), Some(false));
        assert_eq!(
            glob_match("[", "x"),
            None,
            "an unclosed class does not parse"
        );
    }

    #[test]
    fn ranges_read_as_rfc_9110_writes_them() {
        assert_eq!(byte_range("bytes=0-4", 10), Some(Some((0, 5))));
        assert_eq!(byte_range("bytes=5-", 10), Some(Some((5, 5))));
        assert_eq!(byte_range("bytes=-3", 10), Some(Some((7, 3))));
        assert_eq!(byte_range("bytes=10-", 10), Some(None));
        assert_eq!(byte_range("bytes=4-2", 10), Some(None));
        assert_eq!(byte_range("items=0-1", 10), None);
    }

    #[test]
    fn replace_works_on_bytes_and_counts_like_str_replace() {
        assert_eq!(
            replace_bytes(b"aXaXa", b"a", b"bb"),
            (b"bbXbbXbb".to_vec(), 3)
        );
        assert_eq!(replace_bytes(b"aaa", b"aa", b"b"), (b"ba".to_vec(), 1));
        // A byte that is not UTF-8 survives untouched.
        assert_eq!(
            replace_bytes(b"\xff old \xfe", b"old", b"new"),
            (b"\xff new \xfe".to_vec(), 1)
        );
        assert_eq!(replace_bytes(b"none", b"zz", b"y"), (b"none".to_vec(), 0));
    }

    #[test]
    fn rewrite_in_place_keeps_the_inode_and_cuts_to_length() {
        use std::os::unix::fs::MetadataExt;
        let p = std::env::temp_dir().join(format!("kern-osb-replace-{}", std::process::id()));
        std::fs::write(&p, b"0123456789").unwrap();
        let ino = std::fs::metadata(&p).unwrap().ino();
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&p)
            .unwrap();
        rewrite_in_place(&mut f, b"abc").unwrap();
        drop(f);
        assert_eq!(std::fs::read(&p).unwrap(), b"abc");
        assert_eq!(std::fs::metadata(&p).unwrap().ino(), ino);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn staging_names_are_exactly_the_uploads() {
        assert!(is_staging(".osb-upload-0123456789abcdef"));
        assert!(!is_staging(".osb-upload-xyz"));
        assert!(!is_staging("file"));
    }
}
