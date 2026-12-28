//! A tunnel to a site the box may reach by its name: what goes in must be for an allowed name too.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;

use kern_common::httphead::{framing, http_head_names_one_host, parse_http_host};

use super::tls::{tls_sni_state, NO_NAME, UNRECOGNIZED_NAME};
use super::{
    another_host, forward, origin_form, pump_streams, read_head, refusal, refuse, EgressPolicy,
    HeadRead, TryCloneStream, BAD_REQUEST, HEAD_READ_SECS,
};

/// The most of a client's first bytes that is kept to read a name from: one whole TLS record.
const FIRST_RECORD: usize = 5 + (16 << 10);

/// Carry a tunnel to `host` whose first bytes are for a name `policy` allows on `port`:
///
/// * **TLS**: the handshake must name an allowed site (SNI). Another name, or none, is answered with an
///   alert and nothing of it is sent on.
/// * **HTTP, on port 80**: checked as a request outside a tunnel is, one request per connection.
/// * Anything else is refused: a protocol like that is allowed by address.
///
/// # What it cannot see
///
/// A client that asks for the allowed name and then sends another `Host:` inside the session, or one
/// that encrypts the name it wants (ECH) behind an allowed one: both are inside TLS.
pub(super) fn tunnel(
    mut client: UnixStream,
    mut site: TcpStream,
    (host, port): (&str, u16),
    policy: &EgressPolicy,
) {
    // The first byte may be long in coming (a connection opened ahead of its use); the rest may not.
    client.set_read_idle_timeout();
    let mut first = vec![0u8; 1];
    if !matches!(client.read(&mut first), Ok(1)) {
        return;
    }
    let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(HEAD_READ_SECS)));
    let at = site.peer_addr().ok().map(|a| a.ip());
    if first == [0x16] {
        let (alert, why) = match hello_name(&mut client, &mut first) {
            Some(name) if policy.name_permitted(&name, port) => {
                if site.write_all(&first).is_ok() {
                    pump_streams(client, site);
                }
                return;
            }
            Some(name) => (UNRECOGNIZED_NAME, refusal::of_a_host(policy, &name, port)),
            None => (
                NO_NAME,
                refusal::of_a_tunnel(host, at, "its TLS names no site"),
            ),
        };
        refusal::say(&why);
        let _ = client.write_all(&alert);
        return;
    }
    // ON 443 ONLY TLS; on 80 a request may be in the clear. A method begins with a letter, and what is not a
    // request line by its first line's end is another protocol: the site gets none of it.
    let read = if port == 80 && first.first().is_some_and(u8::is_ascii_alphabetic) {
        read_head(&mut client, &mut first, not_http)
    } else {
        HeadRead::Stopped
    };
    match read {
        HeadRead::Whole => match checked(&first, port, policy) {
            Ok(()) => forward(client, site, &first),
            Err(None) => {
                let _ = client.write_all(BAD_REQUEST);
            }
            Err(Some(why)) => refuse(&mut client, &why),
        },
        HeadRead::Stopped => refuse(
            &mut client,
            &refusal::of_a_tunnel(host, at, "what it was sent is not TLS"),
        ),
        HeadRead::TooLong => {
            let _ = client.write_all(BAD_REQUEST);
        }
        HeadRead::Gone => {}
    }
}

/// Whether `head`, still being read, cannot be a request's: a byte no request line has, or a whole first line that
/// is not one. PURE.
fn not_http(head: &[u8]) -> bool {
    let line = head.split(|b| *b == b'\n').next().unwrap_or_default();
    let ended = line.len() < head.len();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.iter().any(|b| !(b' '..=b'~').contains(b)) && !line.contains(&b' ') {
        return true;
    }
    // A METHOD IS LETTERS (`SSH-2.0-` is not one), up to the first space.
    let method = line.split(|b| *b == b' ').next().unwrap_or_default();
    method.len() > 32
        || !method.iter().all(u8::is_ascii_alphabetic)
        || (ended && !line.windows(6).any(|w| w == b" HTTP/"))
}

/// Read a TLS client's first record onto `first`: the name it asks for, `None` when it names nobody.
fn hello_name(client: &mut UnixStream, first: &mut Vec<u8>) -> Option<String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(HEAD_READ_SECS);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(named) = tls_sni_state(first) {
            return named;
        }
        if first.len() >= FIRST_RECORD || std::time::Instant::now() >= deadline {
            return None;
        }
        match client.read(&mut chunk) {
            Ok(n) if n > 0 => first.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            _ => return None,
        }
    }
}

/// Whether a request head in a tunnel is for one allowed host: `Err` with why it is refused, or with `None` when it
/// is not a request that can be read one way. PURE.
fn checked(head: &[u8], port: u16, policy: &EgressPolicy) -> Result<(), Option<String>> {
    framing(head).map_err(|_| None)?;
    let text = String::from_utf8_lossy(head);
    let line = text.lines().next().unwrap_or("");
    let headers = text.get(line.len()..).unwrap_or("");
    let host = parse_http_host(line, headers).ok_or(None)?;
    if !policy.name_permitted(&host, port) {
        return Err(Some(refusal::of_a_host(policy, &host, port)));
    }
    if !http_head_names_one_host(&host, headers) {
        return Err(Some(another_host(policy, &host, headers, port)));
    }
    // THE TARGET SAYS A PATH, once in the form the site is sent: a server may route on any other one
    // (`CONNECT other:443`, `HTTPS://other/`) in place of the `Host` checked above.
    let sent = origin_form(head);
    match sent.split(|b| *b == b' ').nth(1) {
        Some([b'/', ..] | b"*") => Ok(()),
        _ => Err(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Shutdown;

    /// A ClientHello of one record that asks for `name`, or for nobody.
    fn hello(name: Option<&str>) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(name) = name {
            let n = u16::try_from(name.len()).expect("a short name");
            ext.extend_from_slice(&[0, 0]);
            for len in [n + 5, n + 3] {
                ext.extend_from_slice(&len.to_be_bytes());
            }
            ext.push(0);
            ext.extend_from_slice(&n.to_be_bytes());
            ext.extend_from_slice(name.as_bytes());
        }
        // version, random, no session id, one cipher suite, one compression method
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&u16::try_from(ext.len()).expect("short").to_be_bytes());
        body.extend_from_slice(&ext);
        let len = u16::try_from(body.len()).expect("short");
        let mut out = vec![0x16, 3, 1];
        out.extend_from_slice(&(len + 4).to_be_bytes());
        out.extend_from_slice(&[1, 0]);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// What the site got and what the client got, of a client that sends `pieces` and ends. The site
    /// reads until the client's end, or for a moment, then sends `answer`.
    fn carried(port: u16, pieces: &[&[u8]], answer: &'static [u8]) -> (Vec<u8>, Vec<u8>) {
        let door = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
        let site = TcpStream::connect(door.local_addr().expect("its address")).expect("the site");
        let (mut far, _) = door.accept().expect("the site's end");
        let (mut box_end, proxy_end) = UnixStream::pair().expect("a pair");
        let t = std::thread::spawn(move || {
            let policy = EgressPolicy::parse(&["ok.example".to_string()], &[]).expect("a policy");
            tunnel(proxy_end, site, ("ok.example", port), &policy);
        });
        let answers = std::thread::spawn(move || {
            let mut got = Vec::new();
            let _ = far.set_read_timeout(Some(std::time::Duration::from_millis(300)));
            let _ = far.read_to_end(&mut got);
            let _ = far.write_all(answer);
            let _ = far.shutdown(Shutdown::Write);
            let _ = far.read_to_end(&mut got);
            got
        });
        for piece in pieces {
            let _ = box_end.write_all(piece);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = box_end.shutdown(Shutdown::Write);
        let mut back = Vec::new();
        let _ = box_end.read_to_end(&mut back);
        t.join().expect("the tunnel");
        (answers.join().expect("the site"), back)
    }

    #[test]
    fn a_handshake_for_another_name_or_for_none_never_reaches_the_site() {
        let cases = [
            (Some("other.example"), UNRECOGNIZED_NAME),
            (Some("notok.example"), UNRECOGNIZED_NAME),
            (Some("ok.example.evil"), UNRECOGNIZED_NAME),
            (None, NO_NAME),
        ];
        for (name, alert) in cases {
            let h = hello(name);
            // Whole, and in pieces of which one is a single byte.
            for pieces in [vec![&h[..]], vec![&h[..1], &h[1..20], &h[20..]]] {
                let (site, back) = carried(443, &pieces, b"");
                assert!(site.is_empty(), "{name:?}: {} bytes went out", site.len());
                assert_eq!(back, alert, "{name:?}");
            }
        }
    }

    #[test]
    fn an_allowed_name_is_carried_whole_and_what_is_not_tls_is_not() {
        for name in ["ok.example", "a.OK.example", "my_files.ok.example"] {
            let h = hello(Some(name));
            let (site, back) = carried(443, &[&h[..9], &h[9..], b"and the rest"], b"answer");
            assert_eq!(site, [&h[..], b"and the rest"].concat(), "{name}");
            assert_eq!(back, b"answer", "{name}");
        }
        // ANOTHER PROTOCOL, on either port: none of it goes out, and the answer says how to allow it.
        for said in [
            &b"SSH-2.0-x\r\n"[..],
            b"\x00\x01raw bytes",
            b"\x05\x01\x00",
            b"EHLO x\r\n",
            b"*1\r\n$4\r\nPING\r\n",
            b"\x15\x03\x01\x00\x02\x02\x28",
        ] {
            for port in [80, 443] {
                let (site, back) = carried(port, &[said], b"");
                assert!(site.is_empty(), "{said:?} on {port} went out");
                let back = String::from_utf8_lossy(&back);
                assert!(
                    back.starts_with("HTTP/1.1 403 ")
                        && back.contains("ok.example was refused: what it was sent is not TLS")
                        && back.contains("--egress-allow 127.0.0.1"),
                    "{said:?} on {port}: {back}"
                );
            }
        }
        // A REQUEST IN THE CLEAR on the port of TLS is one of them.
        let (site, _) = carried(443, &[b"GET / HTTP/1.1\r\nHost: ok.example\r\n\r\n"], b"");
        assert!(site.is_empty());
    }

    #[test]
    fn a_request_in_a_tunnel_is_checked_as_one_outside() {
        let other = "other.example was refused. To allow it: --egress-allow other.example";
        for (head, answer) in [
            ("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n", other),
            (
                "GET http://other.example/ HTTP/1.1\r\nHost: ok.example\r\n\r\n",
                other,
            ),
            (
                "GET / HTTP/1.1\r\nHost: ok.example\r\nHost: other.example\r\n\r\n",
                other,
            ),
            (
                "GET / HTTP/1.1\r\nHost: ok.example\r\nHost: ok.example\r\n\r\n",
                "names its host twice",
            ),
            (
                "GET HTTPS://other.example/ HTTP/1.1\r\nHost: ok.example\r\n\r\n",
                "",
            ),
            (
                "CONNECT other.example:443 HTTP/1.1\r\nHost: ok.example\r\n\r\n",
                "",
            ),
            ("GET / HTTP/1.1\nHost: ok.example\n\n", ""),
            ("GET / HTTP/1.1\r\n\r\n", ""),
            ("PRI * HTTP/2.0\r\n\r\n", ""),
        ] {
            let (site, back) = carried(80, &[head.as_bytes()], b"");
            assert!(site.is_empty(), "{head:?} went out");
            let back = String::from_utf8_lossy(&back);
            let status = if answer.is_empty() {
                "HTTP/1.1 400 "
            } else {
                "HTTP/1.1 403 "
            };
            assert!(
                back.starts_with(status) && back.contains(answer),
                "{head:?}: {back}"
            );
        }
        let (site, back) = carried(
            80,
            &[b"POST /a HTTP/1.1\r\nHost: ok.example:80\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nhi"],
            b"HTTP/1.1 200 OK\r\n\r\nyes",
        );
        assert_eq!(
            String::from_utf8_lossy(&site),
            "POST /a HTTP/1.1\r\nHost: ok.example:80\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
        );
        assert_eq!(back, b"HTTP/1.1 200 OK\r\n\r\nyes");
    }

    /// A request that says it becomes a WebSocket, with a second one for another host behind it.
    #[test]
    fn what_follows_an_upgrade_waits_for_the_sites_yes() {
        let ws = "GET /s HTTP/1.1\r\nHost: ok.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let behind = b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n";
        let no = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno";
        let (site, back) = carried(80, &[ws.as_bytes(), behind], no);
        assert_eq!(String::from_utf8_lossy(&site), ws);
        assert_eq!(back, no);
        let yes = b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n\r\nframes";
        let (site, back) = carried(80, &[ws.as_bytes(), b"a frame"], yes);
        assert_eq!(site, [ws.as_bytes(), b"a frame"].concat());
        assert_eq!(back, yes);
        // ANY OTHER UPGRADE is not passed on, so the site cannot take it up.
        for other in ["h2c", "h2c\r\nUpgrade: websocket", "websocket, h2c"] {
            let asked = ws.replace("websocket", other);
            let (site, _) = carried(80, &[asked.as_bytes()], no);
            assert_eq!(
                String::from_utf8_lossy(&site),
                "GET /s HTTP/1.1\r\nHost: ok.example\r\nConnection: close\r\n\r\n",
                "{other:?}"
            );
        }
    }
}
