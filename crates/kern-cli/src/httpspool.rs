//! HTTPS with kept connections, for Kern Browser's calls to the voice and model services.
//!
//! WHY. MEASURED 18/12 (OpenRouter, from this computer): every call through a new `curl` paid a
//! new TCP connection and TLS handshake, 60 to 90 ms, before the server even saw the request; a
//! voice turn makes two or more such calls (hearing, then a reading per sentence). Here a
//! connection is kept open after its answer and used again by the next call to the same host;
//! one is also opened ahead (`warm`) when the person starts talking.
//!
//! The certificates are the system's own bundle (`SSL_CERT_FILE` first, as curl reads it); with no
//! bundle, or when a host cannot be reached, the caller falls back to curl as before. HTTP/1.1
//! only: `Content-Length` and `chunked` bodies, and bodies to the end of the connection.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// A connection kept after its answer.
struct Idle {
    host: String,
    port: u16,
    conn: BufReader<Tls>,
    since: Instant,
}

static POOL: Mutex<Vec<Idle>> = Mutex::new(Vec::new());
static CONFIG: OnceLock<Option<Arc<rustls::ClientConfig>>> = OnceLock::new();

/// How long a kept connection is used again; a server that closed it sooner is seen at once (the
/// request is sent again on a new connection, see `post`).
const KEEP_FOR: Duration = Duration::from_secs(90);
/// At most this many kept connections in all.
const KEEP_AT_MOST: usize = 8;
/// A whole answer larger than this is refused (a voice reading is a few MB of base64).
const BODY_AT_MOST: usize = 64 << 20;
const CONNECT_WITHIN: Duration = Duration::from_secs(10);
/// A wait for the next bytes (a large model can think for minutes before it answers; curl had 300 s).
const READ_WITHIN: Duration = Duration::from_secs(300);

/// Why a call did not happen here.
#[derive(Debug)]
pub enum Fail {
    /// Not tried, or nothing was sent: the caller may use curl instead.
    NotHere(String),
    /// Sent, and it failed: not to be sent again.
    Failed(String),
}

fn lock_pool() -> std::sync::MutexGuard<'static, Vec<Idle>> {
    match POOL.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

/// The client configuration: the system's certificate authorities, HTTP/1.1. `None` with no bundle.
fn config() -> Option<Arc<rustls::ClientConfig>> {
    CONFIG
        .get_or_init(|| {
            use rustls::pki_types::pem::PemObject;
            use rustls::pki_types::CertificateDer;
            let mut files: Vec<String> = Vec::new();
            if let Some(f) = crate::global_env("SSL_CERT_FILE").and_then(|f| f.into_string().ok()) {
                files.push(f);
            }
            files.extend(
                [
                    "/etc/ssl/certs/ca-certificates.crt",
                    "/etc/pki/tls/certs/ca-bundle.crt",
                    "/etc/ssl/ca-bundle.pem",
                    "/etc/ssl/cert.pem",
                ]
                .iter()
                .map(|s| (*s).to_string()),
            );
            let mut roots = rustls::RootCertStore::empty();
            for f in &files {
                if let Ok(certs) = CertificateDer::pem_file_iter(f) {
                    for c in certs.flatten() {
                        let _ = roots.add(c);
                    }
                }
                if !roots.is_empty() {
                    break;
                }
            }
            if roots.is_empty() {
                return None;
            }
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .ok()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Some(Arc::new(cfg))
        })
        .clone()
}

/// `https://host[:port]/path` as `(host, port, path)`.
fn split_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (rest.get(..i)?, rest.get(i..)?),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.ends_with(']') => (h, p.parse::<u16>().ok()?),
        _ => (authority, 443),
    };
    let ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    ok.then(|| (host.to_ascii_lowercase(), port, path.to_string()))
}

/// A new connection, its TLS handshake done.
fn connect(host: &str, port: u16) -> Result<BufReader<Tls>, String> {
    use std::net::ToSocketAddrs;
    let cfg = config().ok_or("no certificate authorities on this system")?;
    let addrs: Vec<std::net::SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("{host}: {e}"))?
        .collect();
    let mut last = format!("{host}: no address");
    let mut sock = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, CONNECT_WITHIN) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last = format!("{host}: {e}"),
        }
    }
    let mut sock = sock.ok_or(last)?;
    let _ = sock.set_nodelay(true);
    sock.set_read_timeout(Some(READ_WITHIN))
        .and_then(|()| sock.set_write_timeout(Some(READ_WITHIN)))
        .map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("{host}: {e}"))?;
    let mut conn = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)
            .map_err(|e| format!("{host}: TLS: {e}"))?;
    }
    Ok(BufReader::new(rustls::StreamOwned::new(conn, sock)))
}

/// A kept connection to `host:port`, the most recent, if one is fresh enough.
fn take(host: &str, port: u16) -> Option<BufReader<Tls>> {
    let mut pool = lock_pool();
    pool.retain(|i| i.since.elapsed() < KEEP_FOR);
    let at = pool
        .iter()
        .rposition(|i| i.host == host && i.port == port)?;
    Some(pool.swap_remove(at).conn)
}

fn give_back(host: &str, port: u16, conn: BufReader<Tls>) {
    let mut pool = lock_pool();
    pool.retain(|i| i.since.elapsed() < KEEP_FOR);
    if pool.len() >= KEEP_AT_MOST {
        pool.remove(0);
    }
    pool.push(Idle {
        host: host.to_string(),
        port,
        conn,
        since: Instant::now(),
    });
}

/// Open a connection to `url`'s host ahead of a call (when there is no kept one), in the background.
pub fn warm(url: &str) {
    let Some((host, port, _)) = split_url(url) else {
        return;
    };
    {
        let pool = lock_pool();
        if pool
            .iter()
            .any(|i| i.host == host && i.port == port && i.since.elapsed() < KEEP_FOR)
        {
            return;
        }
    }
    std::thread::spawn(move || {
        if let Ok(c) = connect(&host, port) {
            give_back(&host, port, c);
        }
    });
}

/// The answer's head: status, and how its body ends.
struct Head {
    status: u16,
    length: Option<usize>,
    chunked: bool,
    close: bool,
}

/// One line of the answer's head, without its CRLF; `None` at the end of the connection.
fn read_line(r: &mut BufReader<Tls>) -> std::io::Result<Option<String>> {
    let mut line = Vec::new();
    let n = r.by_ref().take(16 * 1024).read_until(b'\n', &mut line)?;
    if n == 0 {
        return Ok(None);
    }
    while line.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        line.pop();
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

fn read_head(r: &mut BufReader<Tls>) -> std::io::Result<Option<Head>> {
    let Some(status_line) = read_line(r)? else {
        return Ok(None);
    };
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| std::io::Error::other(format!("not an HTTP answer: {status_line}")))?;
    let mut head = Head {
        status,
        length: None,
        chunked: false,
        close: status_line.starts_with("HTTP/1.0"),
    };
    for _ in 0..200 {
        let Some(line) = read_line(r)? else {
            return Err(std::io::Error::other("the answer ended in its head"));
        };
        if line.is_empty() {
            return Ok(Some(head));
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase());
        match k.as_str() {
            "content-length" => head.length = v.parse().ok(),
            "transfer-encoding" => head.chunked = v.contains("chunked"),
            "connection" => head.close |= v.contains("close"),
            _ => {}
        }
    }
    Err(std::io::Error::other(
        "an answer head of more than 200 lines",
    ))
}

/// Read the body, handing each decoded piece to `piece` (`false`: stop). `Ok(true)` when it was
/// read to its end (the connection may be kept).
fn read_body(
    r: &mut BufReader<Tls>,
    head: &Head,
    piece: &mut dyn FnMut(&[u8]) -> bool,
) -> std::io::Result<bool> {
    let mut buf = vec![0u8; 16 * 1024];
    if head.chunked {
        loop {
            let size_line = read_line(r)?
                .ok_or_else(|| std::io::Error::other("the answer ended in a chunk size"))?;
            let hex = size_line.split(';').next().unwrap_or_default().trim();
            let mut left = usize::from_str_radix(hex, 16)
                .map_err(|_| std::io::Error::other(format!("a chunk size of {hex:?}")))?;
            if left == 0 {
                // Trailers, up to the empty line.
                while let Some(l) = read_line(r)? {
                    if l.is_empty() {
                        break;
                    }
                }
                return Ok(true);
            }
            while left > 0 {
                let want = left.min(buf.len());
                let slice = buf
                    .get_mut(..want)
                    .ok_or_else(|| std::io::Error::other("buffer"))?;
                let n = r.read(slice)?;
                if n == 0 {
                    return Err(std::io::Error::other("the answer ended in a chunk"));
                }
                left -= n;
                if !piece(buf.get(..n).unwrap_or_default()) {
                    return Ok(false);
                }
            }
            let mut crlf = [0u8; 2];
            r.read_exact(&mut crlf)?;
        }
    }
    if let Some(mut left) = head.length {
        while left > 0 {
            let want = left.min(buf.len());
            let slice = buf
                .get_mut(..want)
                .ok_or_else(|| std::io::Error::other("buffer"))?;
            let n = r.read(slice)?;
            if n == 0 {
                return Err(std::io::Error::other("the answer ended early"));
            }
            left -= n;
            if !piece(buf.get(..n).unwrap_or_default()) {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    // No length: to the end of the connection, which is then not kept.
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => return Ok(false),
            Ok(n) => n,
            // A server closing TLS without its close_notify ends the body all the same.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
        };
        if !piece(buf.get(..n).unwrap_or_default()) {
            return Ok(false);
        }
    }
}

/// What to do with the answer's body.
pub enum Sink<'a> {
    /// Keep it whole, returned as a string.
    Whole,
    /// Hand each line to the function as it arrives (`false`: stop reading). Only for a 200
    /// answer; another status comes back whole, as an error.
    Lines(&'a mut dyn FnMut(&str) -> bool),
}

/// POST `body` to `url` on a kept or new connection: `(status, body)` (the body empty when it went
/// to `Sink::Lines`). A kept connection the server had closed is replaced and the request sent
/// again, only when nothing came back on it.
pub fn post(
    url: &str,
    headers: &[String],
    kind: &str,
    body: &[u8],
    mut sink: Sink<'_>,
) -> Result<(u16, String), Fail> {
    let (host, port, path) =
        split_url(url).ok_or_else(|| Fail::NotHere(format!("not an https address: {url}")))?;
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: kern\r\nAccept: */*\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
        body.len()
    );
    for h in headers {
        // One header a line; a line break inside one would start another.
        if h.contains(['\r', '\n']) {
            return Err(Fail::NotHere("a header with a line break".into()));
        }
        request.push_str(h);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    let mut kept = take(&host, port);
    for attempt in 0..2 {
        let reused = kept.is_some();
        let mut conn = match kept.take() {
            Some(c) => c,
            None => connect(&host, port).map_err(Fail::NotHere)?,
        };
        let sent = conn
            .get_mut()
            .write_all(request.as_bytes())
            .and_then(|()| conn.get_mut().write_all(body))
            .and_then(|()| conn.get_mut().flush());
        let head = match sent.and_then(|()| read_head(&mut conn)) {
            Ok(Some(h)) => h,
            // Closed by the server while kept: once more on a new connection.
            Ok(None) | Err(_) if reused && attempt == 0 => continue,
            Ok(None) => return Err(Fail::Failed(format!("{host} closed the connection"))),
            Err(e) => return Err(Fail::Failed(format!("{host}: {e}"))),
        };
        let mut whole: Vec<u8> = Vec::new();
        let mut too_big = false;
        let mut partial: Vec<u8> = Vec::new();
        let complete = match (&mut sink, head.status) {
            (Sink::Lines(f), 200) => {
                let done = {
                    let mut on = |bytes: &[u8]| -> bool {
                        partial.extend_from_slice(bytes);
                        while let Some(at) = partial.iter().position(|b| *b == b'\n') {
                            let line: Vec<u8> = partial.drain(..=at).collect();
                            let text = String::from_utf8_lossy(&line);
                            if !f(text.trim_end_matches(['\n', '\r'])) {
                                return false;
                            }
                        }
                        if partial.len() > BODY_AT_MOST {
                            too_big = true;
                            return false;
                        }
                        true
                    };
                    read_body(&mut conn, &head, &mut on)
                };
                if matches!(done, Ok(true)) && !partial.is_empty() {
                    let text = String::from_utf8_lossy(&partial).into_owned();
                    let _ = f(text.trim_end_matches('\r'));
                }
                done
            }
            _ => {
                let mut on = |bytes: &[u8]| -> bool {
                    whole.extend_from_slice(bytes);
                    if whole.len() > BODY_AT_MOST {
                        too_big = true;
                        return false;
                    }
                    true
                };
                read_body(&mut conn, &head, &mut on)
            }
        };
        if too_big {
            return Err(Fail::Failed(format!(
                "{host}: an answer of more than {BODY_AT_MOST} bytes"
            )));
        }
        match complete {
            Ok(true) if !head.close => give_back(&host, port, conn),
            Ok(_) => {}
            Err(e) => return Err(Fail::Failed(format!("{host}: {e}"))),
        }
        return Ok((head.status, String::from_utf8_lossy(&whole).into_owned()));
    }
    Err(Fail::Failed(format!("{host} closed the connection twice")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_https_address_is_split_and_anything_else_refused() {
        assert_eq!(
            split_url("https://openrouter.ai/api/v1/chat/completions"),
            Some((
                "openrouter.ai".into(),
                443,
                "/api/v1/chat/completions".into()
            ))
        );
        assert_eq!(
            split_url("https://Example.com:8443"),
            Some(("example.com".into(), 8443, "/".into()))
        );
        assert_eq!(split_url("http://openrouter.ai/x"), None);
        assert_eq!(split_url("https://user@host/x"), None);
        assert_eq!(split_url("https:///x"), None);
    }
}

#[cfg(test)]
mod measure {
    use super::*;

    /// MEASURED BY HAND (network): `cargo test -p getkern --bin kern httpspool::measure -- --ignored --nocapture`.
    /// A request the server refuses at once (400), so the time is the connection's: curl each
    /// time, against a kept connection.
    #[test]
    #[ignore = "network"]
    fn kept_connection_vs_curl() {
        let _g = crate::env_guard();
        let url = "https://openrouter.ai/api/v1/chat/completions";
        let mut curl = Vec::new();
        let mut kept = Vec::new();
        for _ in 0..10 {
            let t0 = Instant::now();
            let _ = std::process::Command::new("curl")
                .args([
                    "-s",
                    "-o",
                    "/dev/null",
                    "-H",
                    "Content-Type: application/json",
                    "--data-binary",
                    "{}",
                    url,
                ])
                .status();
            curl.push(t0.elapsed().as_millis());
            let t0 = Instant::now();
            let r = post(url, &[], "application/json", b"{}", Sink::Whole);
            kept.push(t0.elapsed().as_millis());
            assert!(matches!(r, Ok((400 | 401, _))), "{r:?}");
        }
        curl.sort_unstable();
        kept.sort_unstable();
        println!(
            "curl each time: median {} ms {curl:?}",
            curl.get(5).copied().unwrap_or(0)
        );
        println!(
            "kept connection: median {} ms {kept:?} (the first opens it)",
            kept.get(5).copied().unwrap_or(0)
        );
    }
}
