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
    kern_isolation::connect_in_box_via_helper(&srv.cfg.kern, pid1, sup, port)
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
    // ON LOOPBACK, whatever the server's own address: a direct listener lets in only this user's
    // processes, and on another of the host's addresses every box of the user reaches it through
    // its NAT as the user (see `loopback_peer_uid`). A remote client was refused there anyway.
    let host = srv
        .authority
        .rsplit_once(':')
        .map(|(h, _)| h)
        .filter(|h| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(kern_isolation::is_loopback_ip)
        })
        .unwrap_or("127.0.0.1")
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
            (Ok(peer), Ok(local)) => {
                kern_isolation::loopback_peer_uid(peer, local).is_some_and(|u| u == me || u == 0)
            }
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
