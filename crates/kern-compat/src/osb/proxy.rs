//! A sandbox's own ports (`/sandboxes/<id>/proxy/<port>/...`): the request forwarded to
//! `127.0.0.1:<port>` inside the box's network namespace, the answer copied back, a WebSocket (or
//! any `Upgrade`) carried both ways until either side closes.
//!
//! OpenSandbox does this with its `execd` inside the container; here the connection is opened from
//! the host into the box's namespace (`kern_isolation::connect_in_box`), so the sandbox's server
//! needs no published port and nothing listens on the host for it but this server.

use super::http::{self, Body, Req};
use super::lifecycle::lookup;
use super::store::Sbx;
use super::{Done, Server};
use std::io::{BufRead, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

/// A TCP connection to `127.0.0.1:port` inside the sandbox's box.
pub(crate) fn connect(srv: &Server, s: &Sbx, port: u16) -> std::io::Result<TcpStream> {
    let (pid1, sup) = box_pids(srv, s).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the sandbox's box is not running",
        )
    })?;
    connect_via_helper(srv, pid1, sup, port)
}

/// `kern __osb-connect` does the joining in a fresh single-threaded process and hands the socket
/// back over a socketpair given as its stdin; this server has threads, and joining a user namespace
/// is for a process with one.
fn connect_via_helper(srv: &Server, pid1: i32, sup: i32, port: u16) -> std::io::Result<TcpStream> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut pair = [0i32; 2];
    // SAFETY: `pair` is a valid two-element array for the kernel to fill.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both ends were just made and are owned once each.
    let (mine, theirs) = unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };
    let child = std::process::Command::new(&srv.cfg.kern)
        .args([
            "__osb-connect",
            &pid1.to_string(),
            &sup.to_string(),
            &port.to_string(),
        ])
        .stdin(std::process::Stdio::from(theirs))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let mut data = [0u8; 1];
    let mut cbuf = [0u64; 8];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: a zeroed msghdr pointed at buffers that outlive the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
    // SAFETY: `mine` is open; `msg` points at valid buffers.
    let n = unsafe { libc::recvmsg(mine.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    let out = child.wait_with_output();
    if n > 0 {
        // SAFETY: `msg` was filled by recvmsg; the header pointer is checked before use.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            if !c.is_null()
                && (*c).cmsg_level == libc::SOL_SOCKET
                && (*c).cmsg_type == libc::SCM_RIGHTS
            {
                let mut fd: i32 = -1;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(c),
                    (&mut fd as *mut i32).cast::<u8>(),
                    4,
                );
                if fd >= 0 {
                    return Ok(TcpStream::from(OwnedFd::from_raw_fd(fd)));
                }
            }
        }
    }
    let why = out
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
        .filter(|w| !w.is_empty())
        .unwrap_or_else(|| "the connecting process gave no socket".into());
    Err(std::io::Error::other(why))
}

/// The host pids of the box's init and of its supervisor, from `kern inspect` (3 ms measured).
pub(crate) fn box_pids(srv: &Server, s: &Sbx) -> Option<(i32, i32)> {
    let (code, out, _) = super::kern(srv, &["inspect", "--json", &s.boxname]);
    if code != 0 {
        return None;
    }
    let v = kern_common::json::parse(out.trim()).ok()?;
    let b = match &v {
        kern_common::json::Value::Arr(a) => a.first()?.clone(),
        other => other.clone(),
    };
    let pid = |k: &str| {
        b.get(k)
            .and_then(kern_common::json::Value::as_i64)
            .and_then(|p| i32::try_from(p).ok())
            .filter(|p| *p > 0)
    };
    Some((pid("pid1")?, pid("pid")?))
}

/// Headers that belong to one hop and are not forwarded (RFC 9110 7.6.1), and the two secrets of
/// this server, which never reach the sandbox.
fn hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "x-execd-access-token"
            | "open-sandbox-api-key"
            | "content-length"
    )
}

pub(crate) fn forward(
    srv: &Arc<Server>,
    req: &Req,
    body: &mut Body<'_>,
    w: &mut TcpStream,
    id: &str,
    port: u16,
    rest: &[&str],
) -> Done {
    let Some(s) = lookup(srv, id) else {
        return Done::Resp(http::err(
            404,
            "KERN::SANDBOX_NOT_FOUND",
            &format!("Sandbox {id} not found"),
        ));
    };
    let token_ok = req
        .header("x-execd-access-token")
        .is_some_and(|t| super::same_secret(t, &s.token))
        || req
            .header("open-sandbox-api-key")
            .is_some_and(|k| super::same_secret(k, &srv.cfg.api_key));
    if !token_ok {
        return Done::Resp(http::err(
            401,
            "UNAUTHORIZED",
            "missing or invalid X-EXECD-ACCESS-TOKEN for this sandbox",
        ));
    }
    let mut up = match connect(srv, &s, port) {
        Ok(c) => c,
        Err(e) => {
            return Done::Resp(http::err(
                502,
                "KERN::SANDBOX_PORT_UNREACHABLE",
                &format!("cannot reach port {port} in sandbox {id}: {e}"),
            ))
        }
    };
    let _ = up.set_nodelay(true);
    // The path inside the sandbox, the query as sent.
    let mut path = String::from("/");
    path.push_str(
        &rest
            .iter()
            .map(|seg| {
                seg.bytes()
                    .map(|b| {
                        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
                            (b as char).to_string()
                        } else {
                            format!("%{b:02X}")
                        }
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("/"),
    );
    if req.path.ends_with('/') && !path.ends_with('/') {
        path.push('/');
    }
    let query: Vec<String> = req
        .query
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect();
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    let upgrade = req.header("upgrade").is_some();
    let mut head = format!("{} {} HTTP/1.1\r\n", req.method, path);
    for (k, v) in &req.headers {
        if hop_header(k) || k == "host" {
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("host: 127.0.0.1:{port}\r\n"));
    if upgrade {
        head.push_str("connection: Upgrade\r\n");
    } else {
        head.push_str("connection: close\r\n");
    }
    let chunked = req.framing == http::Framing::Chunked;
    match req.framing {
        http::Framing::Length(n) => head.push_str(&format!("content-length: {n}\r\n")),
        http::Framing::Chunked => head.push_str("transfer-encoding: chunked\r\n"),
        http::Framing::None => {}
    }
    head.push_str("\r\n");
    if up.write_all(head.as_bytes()).is_err() {
        return Done::Resp(http::err(
            502,
            "KERN::SANDBOX_PORT_UNREACHABLE",
            "the sandbox closed the connection",
        ));
    }
    // The body, re-framed as it came.
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match body.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return Done::Streamed(false),
        };
        let ok = if chunked {
            up.write_all(format!("{n:x}\r\n").as_bytes())
                .and_then(|()| up.write_all(&buf[..n]))
                .and_then(|()| up.write_all(b"\r\n"))
        } else {
            up.write_all(&buf[..n])
        };
        if ok.is_err() {
            return Done::Streamed(false);
        }
    }
    if chunked && up.write_all(b"0\r\n\r\n").is_err() {
        return Done::Streamed(false);
    }
    if upgrade {
        // Whatever the client sent after its head belongs to the upgraded stream.
        let pending = body.inner().buffer().to_vec();
        let consumed = pending.len();
        body.inner().consume(consumed);
        if !pending.is_empty() && up.write_all(&pending).is_err() {
            return Done::Streamed(false);
        }
        pump_both(w, &up);
        return Done::Streamed(false);
    }
    // The answer, copied as it comes until the sandbox closes (it was asked to).
    let _ = std::io::copy(&mut up, w);
    let _ = w.flush();
    Done::Streamed(false)
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Copy both ways until either side ends.
fn pump_both(client: &mut TcpStream, up: &TcpStream) {
    let (Ok(mut c2), Ok(mut u2)) = (client.try_clone(), up.try_clone()) else {
        return;
    };
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut u2, &mut c2);
        let _ = c2.shutdown(std::net::Shutdown::Write);
    });
    let mut u3 = match up.try_clone() {
        Ok(u) => u,
        Err(_) => return,
    };
    let _ = std::io::copy(client, &mut u3);
    let _ = u3.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}
