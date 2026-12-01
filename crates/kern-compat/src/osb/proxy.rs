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
    // A BROWSER cannot send a header. It opens the address once with `?access_token=<token>` and
    // is answered with a redirect to the same address without it and a cookie scoped to this
    // sandbox's port, which it then sends on every request of the page. The cookie never reaches
    // the program in the sandbox (`strip_cookie` below), and the address still needs the token:
    // the sandbox id alone, which other users of this machine can read off a process list, opens
    // nothing.
    if let Some(t) = req.param(ACCESS_PARAM) {
        if !super::same_secret(t, &s.token) {
            return Done::Resp(http::err(
                401,
                "UNAUTHORIZED",
                "invalid access_token for this sandbox",
            ));
        }
        let scope = req.path.find("/proxy/").map_or_else(
            || format!("/sandboxes/{id}/proxy/{port}"),
            |i| format!("{}/proxy/{port}", &req.path[..i]),
        );
        let rest_q: Vec<String> = req
            .query
            .iter()
            .filter(|(k, _)| k != ACCESS_PARAM)
            .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
            .collect();
        let mut location = req.path.clone();
        if !rest_q.is_empty() {
            location.push('?');
            location.push_str(&rest_q.join("&"));
        }
        let mut r = http::Resp::empty(302);
        r.headers.push(("Location".into(), location));
        r.headers.push((
            "Set-Cookie".into(),
            format!(
                "{COOKIE}={}; Path={scope}; HttpOnly; SameSite=Strict",
                s.token
            ),
        ));
        r.headers.push(("Cache-Control".into(), "no-store".into()));
        return Done::Resp(r);
    }
    let cookie_ok = req
        .header("cookie")
        .and_then(|c| {
            c.split(';')
                .map(str::trim)
                .find_map(|kv| kv.strip_prefix(COOKIE).and_then(|r| r.strip_prefix('=')))
        })
        .is_some_and(|t| super::same_secret(t, &s.token));
    let token_ok = cookie_ok
        || req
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
    if s.paused {
        return Done::Resp(http::err(
            503,
            "SANDBOX_PAUSED",
            &format!("sandbox {id} is paused; resume it to reach port {port}"),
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
        if k == "cookie" {
            if let Some(rest) = strip_cookie(v) {
                head.push_str(&format!("{k}: {rest}\r\n"));
            }
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    // THE CLIENT'S OWN HOST, as a reverse proxy passes it. Web applications compare a WebSocket's
    // `Origin` with the `Host` they are given and refuse a mismatch: MEASURED, VS Code (code-server)
    // in a browser answered its workbench WebSocket with 403 while the proxy rewrote `Host` to
    // `127.0.0.1:<port>`, and the page showed "WebSocket close with status code 1006".
    let host = req
        .header("host")
        .map_or_else(|| format!("127.0.0.1:{port}"), str::to_string);
    head.push_str(&format!("host: {host}\r\n"));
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

/// The query parameter a browser hands the token in, once.
const ACCESS_PARAM: &str = "access_token";
/// The cookie it is kept in afterwards, scoped to one sandbox port.
const COOKIE: &str = "kern_osb_token";

/// A `Cookie` header without kern's own cookie; `None` when nothing else is left.
fn strip_cookie(v: &str) -> Option<String> {
    let rest: Vec<&str> = v
        .split(';')
        .map(str::trim)
        .filter(|kv| !kv.is_empty() && !kv.starts_with(&format!("{COOKIE}=")))
        .collect();
    (!rest.is_empty()).then(|| rest.join("; "))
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

/// One direct listener: the host port it took, and the flag that ends it.
struct Direct {
    port: u16,
    stop: Arc<std::sync::atomic::AtomicBool>,
}

/// The direct listeners, by (sandbox id, sandbox port).
static DIRECT: std::sync::Mutex<Option<std::collections::HashMap<(String, u16), Direct>>> =
    std::sync::Mutex::new(None);

fn direct_map(
) -> std::sync::MutexGuard<'static, Option<std::collections::HashMap<(String, u16), Direct>>> {
    DIRECT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `host:port` on this machine that reaches `port` in the sandbox with no header: what OpenSandbox's
/// Docker backend gives for its published port 8080 when the client does not ask for the server
/// proxy (`use_server_proxy=false`, the SDK's default). Programs written for it call that address
/// with a plain HTTP client, MEASURED: their `aio-sandbox` example polls `/v1/shell/sessions` with
/// `requests` and no header, and never became ready behind the token-checking proxy.
///
/// A listener on the server's own address and a free port, made at the first request and kept for
/// the sandbox's life; every connection is opened into the box as the proxy route opens it
/// (`connect`), and counts as access (renew-on-access, wake-on-access).
pub(crate) fn direct_endpoint(srv: &Arc<Server>, s: &Sbx, port: u16) -> std::io::Result<String> {
    let host = srv
        .authority
        .rsplit_once(':')
        .map_or("127.0.0.1", |(h, _)| h)
        .to_string();
    let key = (s.id.clone(), port);
    if let Some(d) = direct_map().as_ref().and_then(|m| m.get(&key)) {
        return Ok(format!("{host}:{}", d.port));
    }
    let bind_ip: std::net::IpAddr = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let listener = std::net::TcpListener::bind((bind_ip, 0))?;
    let local = listener.local_addr()?.port();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let mut g = direct_map();
        let m = g.get_or_insert_with(std::collections::HashMap::new);
        // Another request for the same port made one meanwhile: keep that one.
        if let Some(d) = m.get(&key) {
            return Ok(format!("{host}:{}", d.port));
        }
        m.insert(
            key.clone(),
            Direct {
                port: local,
                stop: Arc::clone(&stop),
            },
        );
    }
    let srv2 = Arc::clone(srv);
    let id = s.id.clone();
    std::thread::Builder::new()
        .name("osb-direct".into())
        .spawn(move || direct_accept(&srv2, &listener, &id, port, &stop))?;
    Ok(format!("{host}:{local}"))
}

fn direct_accept(
    srv: &Arc<Server>,
    listener: &std::net::TcpListener,
    id: &str,
    port: u16,
    stop: &std::sync::atomic::AtomicBool,
) {
    use std::sync::atomic::Ordering;
    for conn in listener.incoming() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Ok(mut client) = conn else { continue };
        // THIS USER'S OWN PROGRAMS ONLY (and root's). The address carries no token, as OpenSandbox's
        // published port does not; on a machine shared with other users, a port on loopback is
        // reachable by all of them, so the connecting socket's owner is read from the kernel
        // (`/proc/net/tcp`) and anyone else's connection is closed unanswered. A socket that cannot
        // be found there is refused too.
        // SAFETY: geteuid takes nothing and cannot fail.
        let me = unsafe { libc::geteuid() };
        let allowed = match (client.peer_addr(), client.local_addr()) {
            (Ok(peer), Ok(local)) => peer_uid(peer, local).is_some_and(|u| u == me || u == 0),
            _ => false,
        };
        if !allowed {
            let _ = client.shutdown(std::net::Shutdown::Both);
            continue;
        }
        let Some(s) = lookup(srv, id) else {
            break; // the sandbox is gone: so is its address
        };
        super::lifehooks::touch(srv, id);
        let srv2 = Arc::clone(srv);
        let _ = std::thread::Builder::new()
            .name("osb-direct-conn".into())
            .spawn(move || {
                if let Ok(up) = connect(&srv2, &s, port) {
                    let _ = up.set_nodelay(true);
                    let _ = client.set_nodelay(true);
                    pump_both(&mut client, &up);
                }
            });
    }
    direct_map()
        .as_mut()
        .map(|m| m.remove(&(id.to_string(), port)));
}

/// `/proc/net/tcp`'s spelling of an address: the IPv4 address as the 32-bit word in host order,
/// then the port, both in upper-case hex (`0100007F:1F90` is 127.0.0.1:8080 on little endian).
fn proc_tcp_addr(a: std::net::SocketAddr) -> Option<String> {
    match a {
        std::net::SocketAddr::V4(v4) => Some(format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(v4.ip().octets()),
            v4.port()
        )),
        std::net::SocketAddr::V6(v6) => {
            let o = v6.ip().octets();
            let mut s = String::with_capacity(37);
            for w in o.chunks_exact(4) {
                let b = [w[0], w[1], w[2], w[3]];
                s.push_str(&format!("{:08X}", u32::from_ne_bytes(b)));
            }
            Some(format!("{s}:{:04X}", v6.port()))
        }
    }
}

/// The uid owning the client end of an accepted loopback connection: the socket whose local
/// address is our `peer` and whose remote address is our `local`.
fn peer_uid(peer: std::net::SocketAddr, local: std::net::SocketAddr) -> Option<u32> {
    let (want_l, want_r) = (proc_tcp_addr(peer)?, proc_tcp_addr(local)?);
    let file = if peer.is_ipv4() {
        "/proc/net/tcp"
    } else {
        "/proc/net/tcp6"
    };
    let text = std::fs::read_to_string(file).ok()?;
    text.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.get(1) == Some(&want_l.as_str()) && f.get(2) == Some(&want_r.as_str()))
            .then(|| f.get(7).and_then(|u| u.parse::<u32>().ok()))
            .flatten()
    })
}

/// End every direct listener of a sandbox (it is being deleted).
pub(crate) fn close_direct(id: &str) {
    use std::sync::atomic::Ordering;
    let ports: Vec<(u16, Arc<std::sync::atomic::AtomicBool>)> = direct_map()
        .as_mut()
        .map(|m| {
            let keys: Vec<(String, u16)> = m.keys().filter(|(i, _)| i == id).cloned().collect();
            keys.iter()
                .filter_map(|k| m.remove(k))
                .map(|d| (d.port, d.stop))
                .collect()
        })
        .unwrap_or_default();
    for (p, stop) in ports {
        stop.store(true, Ordering::Release);
        // Wake the blocking accept so it sees the flag.
        let _ = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], p)),
            std::time::Duration::from_millis(200),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::strip_cookie;

    #[test]
    fn a_loopback_connection_is_owned_by_this_user() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (srv_side, _) = l.accept().unwrap();
        let uid = super::peer_uid(
            srv_side.peer_addr().unwrap(),
            srv_side.local_addr().unwrap(),
        );
        assert_eq!(uid, Some(unsafe { libc::geteuid() }));
        assert_eq!(
            super::proc_tcp_addr("127.0.0.1:8080".parse().unwrap()).as_deref(),
            Some(if cfg!(target_endian = "little") {
                "0100007F:1F90"
            } else {
                "7F000001:1F90"
            })
        );
        drop(c);
    }

    #[test]
    fn kerns_cookie_never_reaches_the_sandbox() {
        assert_eq!(strip_cookie("kern_osb_token=abc"), None);
        assert_eq!(
            strip_cookie("a=1; kern_osb_token=abc; b=2").as_deref(),
            Some("a=1; b=2")
        );
        assert_eq!(strip_cookie("a=1").as_deref(), Some("a=1"));
        // A cookie whose name only starts the same is not kern's.
        assert_eq!(
            strip_cookie("kern_osb_token_x=1").as_deref(),
            Some("kern_osb_token_x=1")
        );
    }
}
