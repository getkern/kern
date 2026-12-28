//! What a refused request is told, and what the one who started the box reads: the name that was refused, and
//! the line that allows it.

use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use super::{never_reachable, normalized_host, port_allowed, tls::valid_host, EgressPolicy};

/// How many different refusals one box's filter writes on its standard error. The names are the box's to choose, so
/// their number is not.
const MOST: usize = 64;

/// The refusals already said, by their hash, shared with the process of each connection.
static SAID: AtomicPtr<AtomicU64> = AtomicPtr::new(std::ptr::null_mut());

/// Make the table the processes of this one's connections share. Without it every refusal is said.
pub(super) fn share() {
    // SAFETY: a new anonymous mapping, never unmapped; zeroed memory is `MOST + 1` valid `AtomicU64`s.
    let at = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            (MOST + 1) * std::mem::size_of::<AtomicU64>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if at != libc::MAP_FAILED {
        SAID.store(at.cast(), Ordering::Release);
    }
}

/// Write `line` on standard error, once however often it is said.
pub(super) fn say(line: &str) {
    let at = SAID.load(Ordering::Acquire);
    if at.is_null() {
        eprintln!("kern: egress: {line}");
        return;
    }
    // SAFETY: `share` mapped `MOST + 1` of them at `at`, for as long as this process lives.
    let table = unsafe { std::slice::from_raw_parts(at, MOST + 1) };
    match first_time(table, line) {
        Some(true) => eprintln!("kern: egress: {line}"),
        Some(false) => {}
        None => {
            if table
                .last()
                .is_some_and(|l| l.swap(1, Ordering::AcqRel) == 0)
            {
                eprintln!(
                    "kern: egress: more names were refused; only the first {MOST} are listed"
                );
            }
        }
    }
}

/// Whether `line` is new to `table` (its last place is not one of them), `None` when there is no room to tell.
fn first_time(table: &[AtomicU64], line: &str) -> Option<bool> {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    line.hash(&mut h);
    let id = h.finish().max(1);
    for place in table.get(..MOST)? {
        match place.compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(true),
            Err(there) if there == id => return Some(false),
            Err(_) => {}
        }
    }
    None
}

/// `host` as it may be printed: a name, or an address. Anything else a client sent is not repeated.
pub(super) fn shown(host: &str) -> String {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::IpAddr>().is_ok() || valid_host(host) {
        host.to_ascii_lowercase()
    } else {
        "a name that is not one".to_string()
    }
}

/// Why `host` on `port` is refused under `policy`, and the line that allows it when one does. PURE.
pub(super) fn of_a_host(policy: &EgressPolicy, host: &str, port: u16) -> String {
    let name = shown(host);
    if !port_allowed(port) {
        return format!("{name} was refused on port {port}: only ports 80 and 443 are carried");
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return of_an_address(policy, &name, ip, port);
    }
    if policy.denies_name(host, port) {
        return format!(
            "{name} was refused: --egress-deny covers it. To allow it, take that entry out"
        );
    }
    if normalized_host(host).is_none() || !valid_host(host) {
        return format!("{name} was refused");
    }
    format!("{name} was refused. To allow it: --egress-allow {name}")
}

/// The same for the address `ip`, which `what` is or resolves to. PURE.
pub(super) fn of_an_address(
    policy: &EgressPolicy,
    what: &str,
    ip: std::net::IpAddr,
    port: u16,
) -> String {
    let named = ip.to_string();
    let what = if what.trim_start_matches('[').trim_end_matches(']') == named {
        named.clone()
    } else {
        format!("{what} ({named})")
    };
    if never_reachable(ip) {
        return format!(
            "{what} was refused: a loopback, link-local or cloud metadata address, which no rule opens"
        );
    }
    if policy.denies_address(ip, port) {
        return format!(
            "{what} was refused: --egress-deny covers it. To allow it, take that entry out"
        );
    }
    format!("{what} was refused. To allow it: --egress-allow {named}")
}

/// Of a tunnel to `host`, at `ip`, that carries `what` in place of TLS for an allowed name. PURE.
pub(super) fn of_a_tunnel(host: &str, ip: Option<std::net::IpAddr>, what: &str) -> String {
    let host = shown(host);
    let by = ip.map_or("ADDRESS".to_string(), |ip| ip.to_string());
    format!(
        "{host} was refused: {what}, so the site it is for cannot be checked. To allow it by address: \
         --egress-allow {by}, and connect to {by}"
    )
}

/// The answer to a refused HTTP request: 403, with `line` as its body. PURE.
pub(super) fn answer(line: &str) -> Vec<u8> {
    let body = format!("kern: egress: {line}\n");
    format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(allow: &[&str], deny: &[&str]) -> EgressPolicy {
        let v = |l: &[&str]| l.iter().map(ToString::to_string).collect::<Vec<_>>();
        EgressPolicy::parse(&v(allow), &v(deny)).expect("a policy")
    }

    #[test]
    fn a_refusal_names_what_was_refused_and_the_line_that_allows_it() {
        let p = policy(
            &["ok.example", "10.0.0.0/8"],
            &["bad.example", "10.9.0.0/16"],
        );
        for (host, port, said) in [
            ("Other.example", 443, "other.example was refused. To allow it: --egress-allow other.example"),
            ("a.bad.example", 443, "a.bad.example was refused: --egress-deny covers it. To allow it, take that entry out"),
            ("192.168.1.9", 80, "192.168.1.9 was refused. To allow it: --egress-allow 192.168.1.9"),
            ("10.9.1.1", 80, "10.9.1.1 was refused: --egress-deny covers it. To allow it, take that entry out"),
            ("ok.example", 22, "ok.example was refused on port 22: only ports 80 and 443 are carried"),
            ("100.100.100.200", 80, "100.100.100.200 was refused: a loopback, link-local or cloud metadata address, which no rule opens"),
        ] {
            assert_eq!(of_a_host(&p, host, port), said, "{host}");
        }
        // WHAT A CLIENT SENT IS NOT REPEATED when it is no name: it is written on a terminal.
        let odd = of_a_host(&p, "x\u{1b}[2J.example", 443);
        assert!(!odd.contains('\u{1b}') && odd.contains("not one"), "{odd}");
    }

    #[test]
    fn a_refusal_is_said_once_and_their_number_is_bounded() {
        let table: Vec<AtomicU64> = (0..=MOST).map(|_| AtomicU64::new(0)).collect();
        assert_eq!(first_time(&table, "a"), Some(true));
        assert_eq!(first_time(&table, "a"), Some(false));
        for n in 1..MOST {
            assert_eq!(first_time(&table, &format!("b{n}")), Some(true));
        }
        assert_eq!(first_time(&table, "one too many"), None);
        assert_eq!(first_time(&table, "a"), Some(false));
    }
}
