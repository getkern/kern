//! The name a TLS client asks for in the clear, and what a refused client is told.

/// A TLS alert, fatal, `unrecognized_name`: the client asked for a name that is not allowed.
pub(super) const UNRECOGNIZED_NAME: [u8; 7] = [0x15, 3, 3, 0, 2, 2, 112];

/// A TLS alert, fatal, `missing_extension`: the client named no server, so nothing can be checked.
pub(super) const NO_NAME: [u8; 7] = [0x15, 3, 3, 0, 2, 2, 109];

/// The SNI host name of a TLS ClientHello at the start of `buf`: `None` while it is not complete yet,
/// `Some(None)` once it is (or is not one at all) and names no server. Bounded by the lengths it reads, so a
/// hostile client cannot make it read past `buf`. A client sends no SNI for an
/// IP address (RFC 6066), and waiting for one there held the connection to the client's timeout
/// (MEASURED: 10 s for `169.254.169.254`, where a name off the list was refused in 7 ms).
pub(super) fn tls_sni_state(buf: &[u8]) -> Option<Option<String>> {
    let (Some(&first), Some(&a), Some(&b)) = (buf.first(), buf.get(3), buf.get(4)) else {
        return (buf.first().is_some_and(|f| *f != 0x16)).then_some(None);
    };
    if first != 0x16 {
        return Some(None);
    }
    let rec_len = usize::from(u16::from_be_bytes([a, b]));
    if buf.len() < 5 + rec_len {
        return None;
    }
    Some(sni_of_record(buf, rec_len))
}

fn sni_of_record(buf: &[u8], rec_len: usize) -> Option<String> {
    let hs = buf.get(5..5 + rec_len)?;
    if *hs.first()? != 0x01 {
        return None;
    }
    // handshake header (4), version (2), random (32), session id
    let mut i = 4 + 2 + 32;
    let sid = usize::from(*hs.get(i)?);
    i += 1 + sid;
    let cs = usize::from(u16::from_be_bytes([*hs.get(i)?, *hs.get(i + 1)?]));
    i += 2 + cs;
    let cm = usize::from(*hs.get(i)?);
    i += 1 + cm;
    let ext_len = usize::from(u16::from_be_bytes([*hs.get(i)?, *hs.get(i + 1)?]));
    i += 2;
    let end = i.checked_add(ext_len)?.min(hs.len());
    while i + 4 <= end {
        let kind = u16::from_be_bytes([*hs.get(i)?, *hs.get(i + 1)?]);
        let len = usize::from(u16::from_be_bytes([*hs.get(i + 2)?, *hs.get(i + 3)?]));
        let body = hs.get(i + 4..i + 4 + len)?;
        if kind == 0 {
            // server_name_list: length (2), then entries of type (1), length (2), name
            let mut j = 2;
            while j + 3 <= body.len() {
                let t = *body.get(j)?;
                let n = usize::from(u16::from_be_bytes([*body.get(j + 1)?, *body.get(j + 2)?]));
                let name = body.get(j + 3..j + 3 + n)?;
                if t == 0 {
                    let s = std::str::from_utf8(name).ok()?;
                    return valid_host(s).then(|| s.to_ascii_lowercase());
                }
                j += 3 + n;
            }
            return None;
        }
        i += 4 + len;
    }
    None
}

/// A host name as a CONNECT may carry it: letters, digits, `-`, `.` and `_` (DNS has names with one), no
/// more than DNS allows.
pub(super) fn valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}
