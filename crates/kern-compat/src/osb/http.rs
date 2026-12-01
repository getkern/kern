//! HTTP/1.1 over TCP for `kern compat opensandbox`: one request head read strictly, its body
//! streamed by its framing, and the three answer shapes the protocol uses (a fixed body, a chunked
//! event stream, a byte range of a file).
//!
//! The Docker server in this crate reads from a Unix socket and holds a body in memory under 4 MiB.
//! This one serves a TCP port and carries file uploads as large as the files, so a body is never read
//! whole: a handler gets a [`Body`] that yields the bytes as they arrive and is drained, or the
//! connection closed, before the next request is read.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

/// The longest request head read.
pub(crate) const MAX_HEAD: usize = 64 * 1024;
/// The largest body read into memory (a JSON request). An upload is streamed, never held.
pub(crate) const MAX_JSON: usize = 16 * 1024 * 1024;

/// How a request body is framed on the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    None,
    Length(u64),
    Chunked,
}

/// One request head.
pub(crate) struct Req {
    pub(crate) method: String,
    /// The path, still percent-encoded: segments are decoded one at a time by the router, so an
    /// encoded `/` inside an id cannot split it.
    pub(crate) path: String,
    pub(crate) query: Vec<(String, String)>,
    /// Header names lower-cased, values trimmed, in the order sent.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) framing: Framing,
    /// The client asked to close after this answer, or spoke HTTP/1.0 without keep-alive.
    pub(crate) close: bool,
}

impl Req {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Every value of a repeated query parameter (`?path=a&path=b`).
    pub(crate) fn params<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.query
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// What reading one request head ended in.
pub(crate) enum Head {
    Req(Req),
    /// The client closed between requests.
    Closed,
    /// A malformed head: answered 400, then the connection ends.
    Bad(&'static str),
}

/// `%XX` decoded (and `+` as a space when `plus` is set); an invalid escape is kept as written, and
/// bytes that are not UTF-8 are replaced rather than refused, as a path the client meant can still be
/// named in the error.
pub(crate) fn decode(s: &str, plus: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            // Both hex digits exist: indices i+1 and i+2 are inside the string.
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' if plus => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Read one request head: the lines up to the blank one (strictly framed, as the Docker server and
/// kern's egress proxy read them), then the framing of the body that follows. The body is left on
/// the connection.
pub(crate) fn read_head(r: &mut BufReader<TcpStream>) -> Head {
    let mut head = Vec::with_capacity(1024);
    loop {
        let mut line = Vec::new();
        let room = (MAX_HEAD.saturating_sub(head.len()) as u64).saturating_add(1);
        match r.by_ref().take(room).read_until(b'\n', &mut line) {
            Ok(0) => {
                return if head.is_empty() {
                    Head::Closed
                } else {
                    Head::Bad("the head ends before its blank line")
                }
            }
            Ok(_) => {}
            Err(_) => return Head::Closed,
        }
        // Blank lines before a request line are allowed by RFC 9112 and some clients send one after
        // a body; they are skipped, not counted as a head.
        if head.is_empty() && (line == b"\r\n" || line == b"\n") {
            continue;
        }
        head.extend_from_slice(&line);
        if head.len() > MAX_HEAD {
            return Head::Bad("the head is longer than 64 KiB");
        }
        if kern_common::httphead::head_end(&head).is_some() {
            break;
        }
    }
    if kern_common::httphead::framing(&head).is_err() {
        return Head::Bad("the head is not framed the one way HTTP/1.1 allows");
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Head::Bad("the request line is not METHOD TARGET VERSION");
    };
    let mut headers = Vec::new();
    let mut length: Option<u64> = None;
    let mut chunked = false;
    let mut close = version == "HTTP/1.0";
    for l in lines {
        let Some((n, v)) = l.split_once(':') else {
            continue;
        };
        let n = n.trim().to_ascii_lowercase();
        let v = v.trim().to_string();
        match n.as_str() {
            "content-length" => match v.parse::<u64>() {
                Ok(x) => length = Some(x),
                Err(_) => return Head::Bad("a Content-Length that is not a number"),
            },
            "transfer-encoding" => {
                chunked = v
                    .rsplit(',')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("chunked"))
            }
            "connection" => {
                for t in v.split(',') {
                    let t = t.trim();
                    if t.eq_ignore_ascii_case("close") {
                        close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        close = false;
                    }
                }
            }
            _ => {}
        }
        headers.push((n, v));
    }
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    let query = raw_query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (decode(k, true), decode(v, true))
        })
        .collect();
    let framing = if chunked {
        Framing::Chunked
    } else {
        match length {
            Some(0) | None => Framing::None,
            Some(n) => Framing::Length(n),
        }
    };
    Head::Req(Req {
        method: method.to_string(),
        path: raw_path.to_string(),
        query,
        headers,
        framing,
        close,
    })
}

/// A request body, read as it arrives. `done` says the whole body was consumed, which is what lets
/// the connection carry another request; a handler that stops early leaves the connection to close.
pub(crate) struct Body<'a> {
    r: &'a mut BufReader<TcpStream>,
    framing: Framing,
    /// Bytes left in the current chunk (chunked) or in the body (length).
    left: u64,
    done: bool,
    failed: bool,
}

impl<'a> Body<'a> {
    pub(crate) fn new(r: &'a mut BufReader<TcpStream>, framing: Framing) -> Self {
        let (left, done) = match framing {
            Framing::None => (0, true),
            Framing::Length(n) => (n, n == 0),
            Framing::Chunked => (0, false),
        };
        Body {
            r,
            framing,
            left,
            done,
            failed: false,
        }
    }

    /// The connection under the body, for a handler that takes it over (a WebSocket upgrade).
    pub(crate) fn inner(&mut self) -> &mut BufReader<TcpStream> {
        self.r
    }

    pub(crate) fn complete(&self) -> bool {
        self.done && !self.failed
    }

    /// The whole body as bytes, refused past `max`.
    pub(crate) fn read_all(&mut self, max: usize) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = self
                .read(&mut buf)
                .map_err(|_| "the body ends before its length")?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max {
                return Err("the body is larger than this endpoint takes");
            }
            out.extend_from_slice(&buf[..n]);
        }
        if self.failed {
            return Err("the body is not framed as its head says");
        }
        Ok(out)
    }

    /// Read and throw away what is left, so the connection can carry the next request. `false`
    /// when the body did not end as framed (the connection must then close).
    pub(crate) fn drain(&mut self) -> bool {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match self.read(&mut buf) {
                Ok(0) => return self.complete(),
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    }

    fn next_chunk(&mut self) -> std::io::Result<()> {
        let mut line = String::new();
        self.r.by_ref().take(1024).read_line(&mut line)?;
        let size_hex = line.trim().split(';').next().unwrap_or_default().trim();
        let Ok(size) = u64::from_str_radix(size_hex, 16) else {
            self.failed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "a chunk size line that does not parse",
            ));
        };
        if size == 0 {
            // Trailers, up to the blank line.
            loop {
                let mut t = String::new();
                let n = self.r.by_ref().take(8192).read_line(&mut t)?;
                if n == 0 || t == "\r\n" || t == "\n" {
                    break;
                }
            }
            self.done = true;
        } else {
            self.left = size;
        }
        Ok(())
    }
}

impl Read for Body<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done || self.failed || buf.is_empty() {
            return Ok(0);
        }
        if self.framing == Framing::Chunked && self.left == 0 {
            self.next_chunk()?;
            if self.done {
                return Ok(0);
            }
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.r.read(&mut buf[..want])?;
        if n == 0 {
            self.failed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the body ends before its length",
            ));
        }
        self.left -= n as u64;
        if self.left == 0 {
            match self.framing {
                Framing::Length(_) => self.done = true,
                Framing::Chunked => {
                    let mut crlf = [0u8; 2];
                    if self.r.read_exact(&mut crlf).is_err() || &crlf != b"\r\n" {
                        self.failed = true;
                    }
                }
                Framing::None => self.done = true,
            }
        }
        Ok(n)
    }
}

/// The reason phrase of a status this server sends.
pub(crate) fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        416 => "Range Not Satisfiable",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// One whole answer, held in memory.
pub(crate) struct Resp {
    pub(crate) status: u16,
    pub(crate) ctype: &'static str,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Resp {
    pub(crate) fn json(status: u16, body: String) -> Self {
        Resp {
            status,
            ctype: "application/json",
            headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    pub(crate) fn empty(status: u16) -> Self {
        Resp {
            status,
            ctype: "",
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub(crate) fn text(status: u16, body: Vec<u8>) -> Self {
        Resp {
            status,
            ctype: "text/plain; charset=utf-8",
            headers: Vec::new(),
            body,
        }
    }

    pub(crate) fn with_header(mut self, k: &str, v: String) -> Self {
        self.headers.push((k.to_string(), v));
        self
    }
}

/// Write one whole answer. `false` when the client is gone.
pub(crate) fn write_resp(w: &mut TcpStream, r: &Resp, head_only: bool, close: bool) -> bool {
    let mut head = String::with_capacity(256);
    head.push_str(&format!("HTTP/1.1 {} {}\r\n", r.status, reason(r.status)));
    if !r.ctype.is_empty() {
        head.push_str(&format!("Content-Type: {}\r\n", r.ctype));
    }
    for (k, v) in &r.headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    if r.status != 204 {
        head.push_str(&format!("Content-Length: {}\r\n", r.body.len()));
    }
    if close {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    // One write for the head and the body: one segment for a small answer, not two.
    let mut out = head.into_bytes();
    if !head_only && r.status != 204 {
        out.extend_from_slice(&r.body);
    }
    if w.write_all(&out).is_err() {
        return false;
    }
    w.flush().is_ok()
}

/// A chunked answer written as it is produced: the event stream of a command, a file download.
/// Every [`Chunked::send`] is flushed, so an event reaches the client when it happens.
pub(crate) struct Chunked<'a> {
    w: &'a mut TcpStream,
    pub(crate) gone: bool,
}

impl<'a> Chunked<'a> {
    /// Write the head of a chunked answer.
    pub(crate) fn start(
        w: &'a mut TcpStream,
        status: u16,
        ctype: &str,
        extra: &[(&str, String)],
    ) -> Self {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\n",
            status,
            reason(status),
            ctype
        );
        for (k, v) in extra {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let gone = w.write_all(head.as_bytes()).is_err() || w.flush().is_err();
        Chunked { w, gone }
    }

    /// One chunk. Empty data writes nothing (an empty chunk would end the answer).
    pub(crate) fn send(&mut self, data: &[u8]) -> bool {
        if self.gone {
            return false;
        }
        if data.is_empty() {
            return true;
        }
        let ok = self
            .w
            .write_all(format!("{:x}\r\n", data.len()).as_bytes())
            .and_then(|()| self.w.write_all(data))
            .and_then(|()| self.w.write_all(b"\r\n"))
            .and_then(|()| self.w.flush());
        if ok.is_err() {
            self.gone = true;
        }
        !self.gone
    }

    /// The last chunk.
    pub(crate) fn finish(mut self) -> bool {
        if self.gone {
            return false;
        }
        let ok = self.w.write_all(b"0\r\n\r\n").and_then(|()| self.w.flush());
        if ok.is_err() {
            self.gone = true;
        }
        !self.gone
    }
}

/// `{"code": ..., "message": ...}`, the error shape of both APIs.
pub(crate) fn err(status: u16, code: &str, message: &str) -> Resp {
    Resp::json(
        status,
        format!(
            "{{\"code\":{},\"message\":{}}}",
            kern_common::json_str(code),
            kern_common::json_str(message)
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_keeps_an_invalid_escape_and_decodes_plus_only_in_a_query() {
        assert_eq!(decode("%2Ftmp%2Fa", false), "/tmp/a");
        assert_eq!(decode("a+b", true), "a b");
        assert_eq!(decode("a+b", false), "a+b");
        assert_eq!(decode("%zz", false), "%zz");
        assert_eq!(decode("%4", false), "%4");
        assert_eq!(decode("%41", false), "A");
    }
}
