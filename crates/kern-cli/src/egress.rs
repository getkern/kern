//! `--egress-allow`: a domain allowlist for a box's outbound network.
//!
//! Enforcement model (see `docs/SANDBOX.md` for the full threat model): the box runs in an ISOLATED
//! network namespace (no route to the internet, a real kernel boundary), and the ONLY egress is a
//! kern-controlled HTTP proxy. Two helper processes kern owns:
//!
//!  * a **pump** joined to the box's net namespace, listening on `127.0.0.1:<port>` inside the box,
//!    relaying each connection to a host-side UNIX socket (UNIX sockets aren't namespaced, so they
//!    bridge the box netns to the host without handing the box a network route);
//!  * a **filtering proxy** in the host net namespace, on that UNIX socket, that parses each request
//!    and dials out ONLY to an allowlisted host.
//!
//! `HTTP_PROXY`/`HTTPS_PROXY` are pointed at the pump. Because the box has no other route, a workload
//! that ignores the proxy env and opens a raw socket gets `ENETUNREACH`: the proxy is the only door.
//!
//! This module's SECURITY CORE is pure and unit-tested: `host_allowed` (exact domain or subdomain, no
//! substring tricks) and the request parsers. The socket plumbing is a thin byte pump around them.

mod named;
mod refusal;
mod secret;
mod tls;
pub use secret::{SecretRule, SecretSpec, USAGE as SECRET_USAGE};

use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd; // for File::from_raw_fd (the pid-delivery pipe)
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt; // for Command::pre_exec

// ONE READER OF A REQUEST HEAD, shared with the local router (`localrouter.rs`): where a head ends,
// how it is framed, which line is `Host`, what host a request line names. See `kern_common::httphead`.
#[cfg(test)]
use kern_common::httphead::has_bare_lf;
pub(crate) use kern_common::httphead::{
    head_end, host_of_authority, http_head_names_one_host, normalized_host, parse_http_host,
};
use tls::{tls_sni_state, valid_host, NO_NAME, UNRECOGNIZED_NAME};

/// Is `host` covered by the allowlist? A match is an EXACT equal to an entry, or a subdomain of one
/// (`host` ends with `.<entry>`). Case-insensitive; a trailing dot is ignored. This is the whole
/// security decision, so it is deliberately strict:
///  * `pypi.org` matches `pypi.org` and `files.pypi.org`, NOT `evilpypi.org` or `pypi.org.evil.com`.
///  * an IP literal never matches a domain entry (no entry contains a bare IP unless you list it).
pub fn host_allowed(host: &str, allow: &[String]) -> bool {
    let Some(h) = normalized_host(host) else {
        return false;
    };
    allow.iter().any(|entry| {
        let e = entry
            .trim()
            .trim_end_matches('.')
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if e.is_empty() {
            return false;
        }
        // exact, or a subdomain: h == e  OR  h ends with ".e" (the boundary dot prevents `evilpypi.org`
        // from matching `pypi.org`).
        h == e
            || h.len() > e.len() + 1
                && h.ends_with(&e)
                && h.as_bytes()[h.len() - e.len() - 1] == b'.'
    })
}

/// Is `entry` a syntactically valid allowlist domain? Strict LDH (letters/digits/hyphen, dot-separated
/// labels), so a comma / space / control char (which would corrupt the CSV argv the proxy re-parses)
/// is refused. Leading/trailing dots are tolerated (normalized away like `host_allowed` does); each label
/// is 1..=63 chars and may not start or end with a hyphen; the whole name is <= 253 chars. An all-numeric
/// entry (an IP-literal) passes syntactically but is harmless: `host_allowed` never matches a domain host
/// against it and a CONNECT to an IP-literal is refused anyway.
pub(crate) fn valid_allow_entry(entry: &str) -> bool {
    let e = entry.trim().trim_matches('.');
    if e.is_empty() || e.len() > 253 {
        return false;
    }
    e.split('.').all(|label| {
        let b = label.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    })
}

/// An address range in an egress rule: `203.0.113.0/24`, `2001:db8::/32`, or one address (`/32`,
/// `/128`). An IPv4-mapped IPv6 address is the IPv4 address it maps, so one rule covers both spellings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: std::net::IpAddr,
    prefix: u8,
}

/// `::ffff:a.b.c.d` is `a.b.c.d`: one host, one spelling for every comparison below.
fn canonical_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        v4 => v4,
    }
}

impl IpNet {
    /// `addr`, `addr/prefix`, or a bracketed IPv6 address. `None` for anything else, including a
    /// prefix longer than the address.
    pub fn parse(s: &str) -> Option<Self> {
        let (a, p) = match s.trim().split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s.trim(), None),
        };
        let a = a.trim().trim_start_matches('[').trim_end_matches(']');
        let addr = canonical_ip(a.parse::<std::net::IpAddr>().ok()?);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.trim().parse::<u8>().ok().filter(|n| *n <= max)?,
            None => max,
        };
        Some(Self {
            addr: Self::masked(addr, prefix),
            prefix,
        })
    }

    fn masked(addr: std::net::IpAddr, prefix: u8) -> std::net::IpAddr {
        match addr {
            std::net::IpAddr::V4(a) => {
                let bits = u32::from(a);
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                std::net::IpAddr::V4((bits & mask).into())
            }
            std::net::IpAddr::V6(a) => {
                let bits = u128::from(a);
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                std::net::IpAddr::V6((bits & mask).into())
            }
        }
    }

    /// Is `ip` inside this range? An IPv4 range never contains an IPv6 address and the reverse,
    /// after the mapped form is folded.
    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        let ip = canonical_ip(ip);
        match (self.addr, ip) {
            (std::net::IpAddr::V4(_), std::net::IpAddr::V4(_))
            | (std::net::IpAddr::V6(_), std::net::IpAddr::V6(_)) => {
                Self::masked(ip, self.prefix) == self.addr
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// The IPv4 address an IPv6 one stands for: mapped (`::ffff:a.b.c.d`), compatible (`::a.b.c.d`), or what a
/// NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) or 6to4 (`2002::/16`) gateway sends it to.
fn embedded_ipv4(a: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = a.segments();
    let of = |hi: u16, lo: u16| {
        let ([a, b], [c, d]) = (hi.to_be_bytes(), lo.to_be_bytes());
        Some(std::net::Ipv4Addr::new(a, b, c, d))
    };
    match s {
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] | [0x64, 0xff9b, 1, _, _, _, hi, lo] => of(hi, lo),
        [0x2002, hi, lo, ..] => of(hi, lo),
        _ => a.to_ipv4(),
    }
}

/// The addresses where a cloud hands a machine its configuration and credentials, beyond the link-local ones
/// (`169.254.0.0/16` and `fe80::/10`: AWS, Google Cloud, Azure, Oracle, DigitalOcean, Hetzner, Tencent,
/// OpenStack). Several are in private ranges, which a written range opens, and one is public: they are refused
/// by address, after the name is resolved, whatever name led there.
fn cloud_metadata(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(a) => matches!(
            a.octets(),
            [168, 63, 129, 16]        // Azure (WireServer)
                | [100, 100, 100, 200] // Alibaba Cloud
                | [100, 96, 0, 96]     // Volcano Engine
                | [192, 0, 0, 192] // Oracle Cloud Classic
        ),
        std::net::IpAddr::V6(a) => matches!(
            a.segments(),
            [0xfd00, 0x0ec2, ..]                               // AWS (metadata, EKS Pod Identity)
                | [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254]      // Google Cloud
                | [0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe] // Oracle Cloud
                | [0xfd00, 0x0100, 0, 0, 0, 0, 0x0100, 0x0200] // Alibaba Cloud
                | [0xfd00, 0x0042, 0, 0, 0, 0, 0, 0x0042]      // Scaleway
                | [0xfd00, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 1] // Akamai (Linode)
        ),
    }
}

/// Addresses no rule opens: loopback, link-local, [`cloud_metadata`],
/// multicast, broadcast, unspecified and `0.0.0.0/8`, in either spelling. They are the host's own and
/// the network's plumbing, never a destination a workload is sent to.
fn never_reachable(ip: std::net::IpAddr) -> bool {
    let ip = canonical_ip(ip);
    if cloud_metadata(ip) {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(a) => {
            a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_unspecified()
                || a.octets()[0] == 0
        }
        std::net::IpAddr::V6(a) => {
            if let Some(v4) = embedded_ipv4(a) {
                return never_reachable(std::net::IpAddr::V4(v4));
            }
            a.is_loopback()
                || a.is_multicast()
                || a.is_unspecified()
                || (a.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// What a box with `--egress-allow` / `--egress-deny` may reach, decided in ONE place for the name
/// in a request and for every address that name resolves to.
///
/// * A NAME is allowed when no deny domain covers it and an allow domain does (or the allowlist is
///   `*`). Matching is [`host_allowed`]'s: exact or a subdomain.
/// * An ADDRESS (a literal in the request, or one the allowed name resolves to) is never one of
///   [`never_reachable`]'s, and never inside a deny range. An allow range opens it, a private range
///   included: that is what writing `10.1.2.0/24` asks for. Otherwise a resolved address must be
///   public, and a LITERAL public address needs `*`.
/// * Deny wins over allow, everywhere.
///
/// With domains alone this is exactly the filter before ranges existed: the name must be listed and
/// every address it resolves to public.
///
/// A PORT SCOPE narrows an address entry to some TCP ports (`1.1.1.1@443`, `10.0.0.0/8@80|443`), or
/// is a rule of its own for every destination (`*@443` in the allow list: any public address on
/// those ports; `*@25` in the deny list: no destination on that port). It never widens: the proxy
/// carries TCP 80 and 443 and nothing else ([`port_allowed`]), so a scope only takes ports away. A
/// domain with a port scope is refused, as OpenSandbox refuses it: a name resolves to addresses that
/// other names share.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    any_public: bool,
    allow_domains: Vec<String>,
    allow_nets: Vec<IpNet>,
    deny_domains: Vec<String>,
    deny_nets: Vec<IpNet>,
    /// Address entries with a port scope: `(range, ports)`.
    allow_scoped: Vec<(IpNet, Vec<u16>)>,
    deny_scoped: Vec<(IpNet, Vec<u16>)>,
    /// `*@ports`: any public address on these ports (allow), no destination on these (deny).
    allow_ports: Vec<u16>,
    deny_ports: Vec<u16>,
}

/// `443|80` as ports, each 1..=65535, at least one.
fn parse_ports(s: &str) -> Option<Vec<u16>> {
    let mut v = Vec::new();
    for p in s.split('|') {
        let n: u16 = p.trim().parse().ok().filter(|n| *n > 0)?;
        if !v.contains(&n) {
            v.push(n);
        }
    }
    (!v.is_empty()).then_some(v)
}

fn ports_str(p: &[u16]) -> String {
    p.iter().map(u16::to_string).collect::<Vec<_>>().join("|")
}

impl EgressPolicy {
    /// Read the allow and deny lists, refusing an entry that is none of: a domain, an address, a
    /// range, `*` (allow only).
    pub fn parse(allow: &[String], deny: &[String]) -> Result<Self, String> {
        let mut p = Self::default();
        for (list, is_allow) in [(allow, true), (deny, false)] {
            let flag = if is_allow {
                "--egress-allow"
            } else {
                "--egress-deny"
            };
            for raw in list {
                let e = raw.trim();
                if e.is_empty() {
                    continue;
                }
                if let Some((target, ports)) = e.rsplit_once('@') {
                    let Some(ports) = parse_ports(ports) else {
                        return Err(format!(
                            "egress: {raw:?} in {flag}: the ports after @ must be numbers 1-65535, separated by |"
                        ));
                    };
                    if target == "*" {
                        if is_allow {
                            p.allow_ports.extend(ports);
                        } else {
                            p.deny_ports.extend(ports);
                        }
                    } else if let Some(net) = IpNet::parse(target) {
                        if is_allow {
                            p.allow_scoped.push((net, ports));
                        } else {
                            p.deny_scoped.push((net, ports));
                        }
                    } else {
                        return Err(format!(
                            "egress: {raw:?} in {flag}: a port scope needs an address, a range or *, not a domain"
                        ));
                    }
                    continue;
                }
                if e == "*" {
                    if !is_allow {
                        return Err(
                            "egress: --egress-deny '*' denies everything: run the box without a network instead"
                                .to_string(),
                        );
                    }
                    p.any_public = true;
                } else if let Some(net) = IpNet::parse(e) {
                    if is_allow {
                        p.allow_nets.push(net);
                    } else {
                        p.deny_nets.push(net);
                    }
                } else if valid_allow_entry(e) {
                    let d = e.trim_matches('.').to_ascii_lowercase();
                    if is_allow {
                        p.allow_domains.push(d);
                    } else {
                        p.deny_domains.push(d);
                    }
                } else if let Some(d) = e.strip_prefix("*.").filter(|d| valid_allow_entry(d)) {
                    return Err(format!(
                        "egress: {raw:?} in {flag}: a domain covers its subdomains, so write {flag} {d}"
                    ));
                } else {
                    return Err(format!(
                        "egress: {raw:?} in {flag} is not a domain, an address, a range (CIDR){}",
                        if is_allow { " or *" } else { "" }
                    ));
                }
            }
        }
        Ok(p)
    }

    /// The canonical lists, comma-separated, as the proxy re-exec takes them.
    pub fn to_csv(&self) -> (String, String) {
        let mut allow: Vec<String> = Vec::new();
        if self.any_public {
            allow.push("*".to_string());
        }
        allow.extend(self.allow_domains.iter().cloned());
        allow.extend(self.allow_nets.iter().map(ToString::to_string));
        allow.extend(
            self.allow_scoped
                .iter()
                .map(|(n, p)| format!("{n}@{}", ports_str(p))),
        );
        if !self.allow_ports.is_empty() {
            allow.push(format!("*@{}", ports_str(&self.allow_ports)));
        }
        let mut deny: Vec<String> = self.deny_domains.clone();
        deny.extend(self.deny_nets.iter().map(ToString::to_string));
        deny.extend(
            self.deny_scoped
                .iter()
                .map(|(n, p)| format!("{n}@{}", ports_str(p))),
        );
        if !self.deny_ports.is_empty() {
            deny.push(format!("*@{}", ports_str(&self.deny_ports)));
        }
        (allow.join(","), deny.join(","))
    }

    /// Whether every name is open on `port` (`*`, or `*@PORT`) and none is denied: then a tunnel has no
    /// name to be checked against.
    #[must_use]
    pub fn every_name(&self, port: u16) -> bool {
        self.deny_domains.is_empty() && (self.any_public || self.allow_ports.contains(&port))
    }

    /// May a request name `host` (a domain, or an address literal) on TCP `port`?
    pub fn name_permitted(&self, host: &str, port: u16) -> bool {
        let Some(h) = normalized_host(host) else {
            return false;
        };
        if self.deny_ports.contains(&port) {
            return false;
        }
        let bare = h.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            return self.address_permitted(ip, true, port);
        }
        if host_allowed(&h, &self.deny_domains) {
            return false;
        }
        self.any_public || self.allow_ports.contains(&port) || host_allowed(&h, &self.allow_domains)
    }

    /// Whether the deny list covers the name `host`, or `port` everywhere.
    fn denies_name(&self, host: &str, port: u16) -> bool {
        self.deny_ports.contains(&port) || host_allowed(host, &self.deny_domains)
    }

    /// Whether the deny list covers the address `ip` on `port`.
    fn denies_address(&self, ip: std::net::IpAddr, port: u16) -> bool {
        self.deny_ports.contains(&port)
            || self.deny_nets.iter().any(|n| n.contains(ip))
            || self
                .deny_scoped
                .iter()
                .any(|(n, p)| n.contains(ip) && p.contains(&port))
    }

    /// May the proxy connect to `ip` on TCP `port`? `literal`: the request named the address itself,
    /// so a public address is not covered by an allowed name and needs `*` (or `*@port`).
    pub fn address_permitted(&self, ip: std::net::IpAddr, literal: bool, port: u16) -> bool {
        let ip = canonical_ip(ip);
        if never_reachable(ip) || self.denies_address(ip, port) {
            return false;
        }
        if self.allow_nets.iter().any(|n| n.contains(ip))
            || self
                .allow_scoped
                .iter()
                .any(|(n, p)| n.contains(ip) && p.contains(&port))
        {
            return true;
        }
        ip_is_public(ip) && (!literal || self.any_public || self.allow_ports.contains(&port))
    }
}

/// Parse the host of a `CONNECT host:port …` request line (the HTTPS proxy verb). Returns the bare host
/// (no port). `None` if the line is not a well-formed CONNECT. IPv6 literals arrive bracketed
/// (`[::1]:443`); the brackets are stripped so a bare `[::1]` never accidentally matches a domain entry.
pub fn parse_connect_host(line: &str) -> Option<String> {
    let line = line.trim_end_matches(['\r', '\n']);
    let mut it = line.split_whitespace();
    if !it.next()?.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let target = it.next()?; // host:port
    host_of_authority(target)
}

/// Ports the proxy will tunnel to. A domain allowlist is about reaching a web host, not arbitrary
/// services co-located on it (`:22`, `:6379`, …), so restrict to HTTPS/HTTP. A future `host:port`
/// allowlist syntax could widen this.
fn port_allowed(port: u16) -> bool {
    port == 443 || port == 80
}

/// Resolve `host:port` and connect, but ONLY if EVERY resolved address is a routable public unicast IP.
/// If ANY record is loopback / link-local / metadata / private / multicast / unspecified, the whole name
/// is refused: a name on the allowlist that also resolves to `127.0.0.1` or `169.254.169.254` is
/// compromised or hostile, and we do not negotiate with the record set (an operator who orders the
/// records `[public, private]`, or flips them on re-resolution, gets nothing rather than the private
/// one). Closes the SSRF where an allowlisted NAME points at a host-local service.
fn connect_vetted(
    host: &str,
    port: u16,
    policy: &EgressPolicy,
) -> std::io::Result<std::net::TcpStream> {
    // Every resolved address is public; connect to the first that accepts.
    let mut last = std::io::Error::other("no address connected");
    for addr in vetted_addrs(host, port, policy)? {
        match std::net::TcpStream::connect(addr) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The addresses `host:port` resolves to, ONLY if every one of them is open under `policy` (see
/// [`connect_vetted`], which dials them; `--egress-secret` pins curl to the first).
fn vetted_addrs(
    host: &str,
    port: u16,
    policy: &EgressPolicy,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    let literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok();
    let addrs: Vec<std::net::SocketAddr> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{host} did not resolve"),
        ));
    }
    if let Some(bad) = addrs
        .iter()
        .find(|a| !policy.address_permitted(a.ip(), literal, port))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            refusal::of_an_address(policy, &refusal::shown(host), bad.ip(), port),
        ));
    }
    Ok(addrs)
}

/// Is `ip` a routable public unicast address? Rejects loopback, link-local (incl. IPv4 `169.254/16`, the
/// cloud metadata range, and IPv6 `fe80::/10`), private (RFC1918 / ULA `fc00::/7`), multicast, and
/// unspecified. An IPv4-mapped / IPv4-compatible IPv6 address (`::ffff:127.0.0.1`) is canonicalized to its
/// V4 form and checked as V4, so a host-local V4 can't be smuggled past the V6 checks. Conservative: an
/// unknown range is treated as public, but every host-local range is refused.
pub fn ip_is_public(ip: std::net::IpAddr) -> bool {
    fn v4_public(a: std::net::Ipv4Addr) -> bool {
        let o = a.octets();
        // `is_private()` misses ranges that are still NOT routable-public and are reachable inside cloud /
        // carrier networks, so add them explicitly: CGNAT 100.64.0.0/10 (RFC 6598 - the one that bites in
        // practice), IETF protocol assignments 192.0.0.0/24, and benchmarking 198.18.0.0/15.
        let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
        let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0;
        let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
        let is_reserved_e = o[0] >= 240; // 240.0.0.0/4 class E, not routable
        !(a.is_loopback()
            || a.is_private()
            || a.is_link_local()
            || a.is_multicast()
            || a.is_broadcast()
            || a.is_unspecified()
            || o[0] == 0
            || is_cgnat
            || is_ietf_proto
            || is_benchmark
            || is_reserved_e
            || cloud_metadata(std::net::IpAddr::V4(a)))
    }
    match ip {
        std::net::IpAddr::V4(a) => v4_public(a),
        std::net::IpAddr::V6(a) => {
            // Every spelling of a V4 host is checked as V4 (`embedded_ipv4`).
            if let Some(v4) = embedded_ipv4(a) {
                return v4_public(v4);
            }
            let hi = a.segments()[0];
            !(a.is_loopback()
                || a.is_multicast()
                || a.is_unspecified()
                || (hi & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (hi & 0xffc0) == 0xfe80) // link-local fe80::/10
        }
    }
}

// -- the running filter (socket plumbing) --------------------------------------------------------

/// A live egress filter: the filtering-proxy child (a clean re-exec), the box-netns pump pid, and the
/// box-side proxy port advertised in `HTTP_PROXY`. Dropping it kills both helpers and removes the socket.
pub struct EgressFilter {
    proxy: std::process::Child,
    pump: std::process::Child,
    sock_path: std::path::PathBuf,
}

impl Drop for EgressFilter {
    fn drop(&mut self) {
        for c in [&mut self.proxy, &mut self.pump] {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_file(&self.sock_path);
        // The lists and secrets a live change wrote beside the socket go with it.
        for what in ["rules", "secrets"] {
            let _ = std::fs::remove_file(live_path(&self.sock_path, what));
        }
    }
}

/// Both helpers, spawned in the HOST pid namespace but not yet told the box init pid. box_run holds this
/// between spawning the helpers (before `run_in_sandbox_with`) and the `on_started` callback; calling
/// [`EgressPending::deliver`] with the box init pid writes it down the pipe to the pump and yields the
/// live [`EgressFilter`] guard.
pub struct EgressPending {
    proxy: std::process::Child,
    pump: std::process::Child,
    sock_path: std::path::PathBuf,
    pid_writer: std::fs::File,
    /// Read end of the pump's readiness pipe: one byte once it is listening inside the box, EOF if it
    /// died before getting there. See the comment where the pipe is created.
    ready_reader: std::fs::File,
}

impl EgressPending {
    /// Send the box init pid to the waiting pump (which then joins the box netns) and return the guard.
    /// Dropping `pid_writer` closes the pipe; the pump has already read its 4 bytes, so EOF is moot.
    pub fn deliver(mut self, box_pid1: i32) -> Result<EgressFilter, String> {
        let _ = self.pid_writer.write_all(&box_pid1.to_le_bytes());
        let _ = self.pid_writer.flush();
        // WAIT FOR THE PUMP TO BE LISTENING before letting the workload run.
        //
        // Without this the box started with `http_proxy` set and nothing behind it, so a caller who
        // asked for `--egress-allow` got a box with NO egress and a `Connection refused` that named
        // neither the cause nor the flag. Reported from outside on a host where the in-box bind failed
        // with EADDRNOTAVAIL.
        //
        // One byte means listening. EOF means the pump exited first, and it printed why before doing
        // so. A short read of anything else is treated as failure for the same reason: the only thing
        // that authorises the box to proceed is a positive confirmation.
        let mut ack = [0u8; 1];
        match self.ready_reader.read(&mut ack) {
            Ok(1) => {}
            Ok(_) => {
                return Err(
                    "--egress-allow: the in-box proxy port never came up, so the box would have had \
                     no outbound access at all (not even to the allowed domains). Refusing to start it."
                        .to_string(),
                )
            }
            Err(e) => {
                return Err(format!(
                    "--egress-allow: cannot confirm the in-box proxy port is up ({e}), so the box \
                     would have had no outbound access at all. Refusing to start it."
                ))
            }
        }
        // Partial move: `pid_writer` stays behind and drops here, closing the pipe. EgressPending has no
        // Drop, so moving the other three fields out is allowed.
        Ok(EgressFilter {
            proxy: self.proxy,
            pump: self.pump,
            sock_path: self.sock_path,
        })
    }
}

/// A `pre_exec` hook for both egress helpers (runs in the forked child, BEFORE `execve`). Two jobs, both
/// async-signal-safe:
///  1. Close every inherited fd >= 3. box_run (a foreground, multi-threaded process) forks the helper
///     with ALL its fds, including the box's OUTPUT CAPTURE PIPE. If a helper keeps that write-end open
///     in its accept loop, the box's supervisor blocks reading the pipe (never sees EOF) and box_run's
///     `waitpid` on the supervisor hangs until `--timeout`. `execve` closes O_CLOEXEC fds, but shedding
///     here is belt-and-suspenders that also drops any non-CLOEXEC copy. The helper opens everything it
///     needs (netns handle, listener, unix socket) fresh after exec.
///  2. Arm `PR_SET_PDEATHSIG(SIGKILL)` so a hard-killed box_run (SIGKILL/OOM, which skips Drop) takes
///     the helper down with it instead of orphaning.
fn helper_pre_exec() -> std::io::Result<()> {
    kern_isolation::shed_inherited_fds(-1);
    // New session + process group: the helper must NOT sit in box_run's process group, or box_run's
    // foreground supervision (which reaps / signals its own group when the box exits) would block on the
    // never-exiting helper. This is what a runtime-managed `-p` forwarder gets for free; the egress
    // helpers, spawned outside the runtime, need it explicitly. PDEATHSIG (armed AFTER setsid, since
    // setsid doesn't change the parent) still ties the helper's life to box_run.
    unsafe {
        libc::setsid();
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        );
    }
    Ok(())
}

/// Spawn the filtering proxy: call this in the HOST network namespace, BEFORE the box's netns is
/// entered/created, so the proxy has a route to a DNS server (the box's own netns is isolated and would
/// give `getaddrinfo` `EAI_AGAIN`). It is a CLEAN RE-EXEC of kern (`__egress-proxy`), not a raw fork of
/// this (multi-threaded) process, so glibc's resolver starts fresh. Returns the proxy child and the
/// UNIX socket path it binds. Pair with [`attach_pump`] once the box's init pid is known.
pub fn spawn_proxy(
    allow: &[String],
    deny: &[String],
    secrets: &[SecretRule],
) -> Result<(std::process::Child, std::path::PathBuf), String> {
    // Validate every entry BEFORE flattening to the CSV argv: a domain containing a comma / space /
    // control char would otherwise split silently in the re-exec, producing phantom or truncated
    // entries. Reject the whole invocation (fail-closed) rather than filter a malformed list into a
    // surprising one. The argv carries the CANONICAL lists the policy read back.
    let (allow_csv, deny_csv) = EgressPolicy::parse(allow, deny)?.to_csv();
    let uid = unsafe { libc::getuid() };
    let sock_path = crate::xdg_var("XDG_RUNTIME_DIR")
        .unwrap_or_else(|| std::path::PathBuf::from(format!("/run/user/{uid}")))
        .join(format!("kern-egress-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);
    let exe = std::env::current_exe().map_err(|e| format!("egress: self exe: {e}"))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("__egress-proxy")
        .arg(&sock_path)
        .arg(allow_csv)
        .arg(deny_csv)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null());
    // THE SECRETS RIDE A PIPE, NEVER AN ARGV: written in full before the spawn (they fit a pipe:
    // a rule is at most a domain, a header name and 8 KiB twice), the write end closed, the read
    // end's number on the proxy's argv. Its close-on-exec flag is cleared in the child alone.
    let secrets_fd = if secrets.is_empty() {
        None
    } else {
        let bytes = secret::encode(secrets);
        if bytes.len() > 60 * 1024 {
            return Err("egress: the --egress-secret rules are larger than 60 KiB".to_string());
        }
        let mut fds = [0i32; 2];
        // SAFETY: pipe2 into a local array of two descriptors.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(format!("egress: pipe: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: the write end just created, owned here alone; dropping the File closes it.
        let mut w = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        if let Err(e) = w.write_all(&bytes) {
            // SAFETY: the read end created above.
            unsafe { libc::close(fds[0]) };
            return Err(format!("egress: handing the secrets over: {e}"));
        }
        drop(w);
        cmd.arg(fds[0].to_string());
        Some(fds[0])
    };
    match secrets_fd {
        None => unsafe { cmd.pre_exec(helper_pre_exec) },
        Some(fd) => unsafe {
            cmd.pre_exec(move || {
                kern_isolation::shed_inherited_fds_keeping(&[fd]);
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::setsid();
                libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as libc::c_ulong,
                    0,
                    0,
                    0,
                );
                Ok(())
            })
        },
    };
    let spawned = cmd.spawn();
    if let Some(fd) = secrets_fd {
        // SAFETY: the launcher's copy of the read end; the proxy holds its own.
        unsafe { libc::close(fd) };
    }
    let proxy = spawned.map_err(|e| format!("egress: spawn proxy: {e}"))?;
    // Wait briefly for the proxy to bind, so the box's first request doesn't race it. Poll at 1 ms (not
    // 10 ms) granularity: the proxy usually binds in 1-3 ms, and a coarse 10 ms sleep added ~10 ms of dead
    // time to EVERY egress box start (a real bottleneck when a fleet spins many). Same ~2 s total ceiling.
    for _ in 0..2000 {
        if sock_path.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    Ok((proxy, sock_path))
}

/// Spawn BOTH egress helpers, to be called from box_run in the HOST pid namespace **before**
/// `run_in_sandbox_with` (i.e. before box_run makes the box's pid namespace). This placement is
/// load-bearing, not cosmetic: where box_run unshares CLONE_NEWPID before the fork (`fork_into_cgroup`'s
/// fallback), its `pid_for_children` is the BOX pid
/// namespace, so a helper forked from the `on_started` callback lands INSIDE the box pidns. On box exit
/// that helper is SIGKILL'd but lingers as a zombie box_run never reaps (box_run `wait4`s the box init
/// specifically), and the box init's own exit blocks in `zap_pid_ns_processes` waiting for that zombie to
/// be freed. The result is a three-way deadlock: the box "runs, filters correctly, then never exits."
/// Spawning here keeps both helpers in the HOST pidns, so they are ordinary box_run children the guard's
/// `Drop` reaps cleanly.
///
/// The proxy needs nothing but the allowlist. The pump needs the box init pid, which does not exist yet;
/// it is delivered later over an inherited pipe (see [`EgressPending::deliver`]). The pump is a clean
/// re-exec, so a CLOEXEC pipe fd would not survive its `execve`; the read end is therefore left
/// non-CLOEXEC and box_run closes its own copy right after the spawn so the box (forked later) can never
/// inherit it.
pub fn spawn(
    allow: &[String],
    deny: &[String],
    secrets: &[SecretRule],
    box_port: u16,
) -> Result<EgressPending, String> {
    let (proxy, sock_path) = spawn_proxy(allow, deny, secrets)?;

    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), 0) } != 0 {
        return Err(format!("egress: pipe: {}", std::io::Error::last_os_error()));
    }
    let (rfd, wfd) = (fds[0], fds[1]);
    // box_run's write end must not be inherited by the box itself.
    unsafe { libc::fcntl(wfd, libc::F_SETFD, libc::FD_CLOEXEC) };

    // THE READINESS PIPE, and it exists because the pump's failure used to be invisible.
    //
    // The pump joins the box netns and listens on `127.0.0.1:<port>` INSIDE it. That bind can fail: a
    // later pass hit `os error 99` (EADDRNOTAVAIL) on a host where the box's loopback was not
    // usable, and the pump then printed one line and `_exit(1)`. Nobody read that exit. The box started
    // anyway with `http_proxy` pointing at a port nothing listens on, so every request the caller made,
    // including to the domains they had explicitly allowed, failed with `Connection refused`. The
    // allowlist looked configured and no egress was possible at all.
    //
    // The pump now reports: one byte after a SUCCESSFUL bind, nothing on failure, where its exit closes
    // this pipe and the reader sees EOF. `deliver` waits for that byte. Fail-closed either way; what
    // changes is that the caller is told which of the two happened.
    let mut ready = [0i32; 2];
    if unsafe { libc::pipe2(ready.as_mut_ptr(), 0) } != 0 {
        unsafe {
            libc::close(rfd);
            libc::close(wfd);
        }
        return Err(format!(
            "egress: ready pipe: {}",
            std::io::Error::last_os_error()
        ));
    }
    let (ready_r, ready_w) = (ready[0], ready[1]);
    unsafe { libc::fcntl(ready_r, libc::F_SETFD, libc::FD_CLOEXEC) };

    let exe = std::env::current_exe().map_err(|e| format!("egress: self exe: {e}"))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("__egress-pump")
        .arg(rfd.to_string())
        .arg(box_port.to_string())
        .arg(&sock_path)
        .arg(ready_w.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null());
    // IT TALKS TO THE BOX, and reads no variable: it is given none.
    cmd.env_clear();
    // Custom pre_exec: like `helper_pre_exec` but KEEP the pid-pipe read end (shed everything else).
    unsafe {
        cmd.pre_exec(move || {
            // KEEP both: the pid pipe it reads, and the readiness pipe it answers on. Shedding the
            // second would make the reader wait on a pipe with no writer left.
            kern_isolation::shed_inherited_fds_keeping(&[rfd, ready_w]);
            libc::setsid();
            libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0,
                0,
                0,
            );
            Ok(())
        });
    }
    let pump = match cmd.spawn() {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(rfd);
                libc::close(wfd);
            }
            return Err(format!("egress: spawn pump: {e}"));
        }
    };
    // box_run drops its read end so the box (forked later, in run_in_sandbox_with) can't inherit it.
    // The readiness WRITE end goes with it: only the pump may hold that, or the EOF which signals its
    // failure would never arrive, because this process would still be holding the pipe open.
    unsafe {
        libc::close(rfd);
        libc::close(ready_w);
    }
    let pid_writer = unsafe { std::fs::File::from_raw_fd(wfd) };
    let ready_reader = unsafe { std::fs::File::from_raw_fd(ready_r) };
    Ok(EgressPending {
        proxy,
        pump,
        sock_path,
        pid_writer,
        ready_reader,
    })
}

/// Entry point for the re-exec'd box-netns pump (`kern __egress-pump <read_fd> <box_port> <sock>`). The
/// box init pid arrives (4 bytes, little-endian) over the inherited `read_fd` pipe from box_run; only
/// then does the pump join the box netns. Fresh process, so no inherited box capture pipes. Never returns.
pub fn pump_reexec(read_fd: i32, box_port: u16, sock_path: &str, ready_fd: i32) -> ! {
    drop_signals();
    let mut buf = [0u8; 4];
    let mut got = 0usize;
    while got < buf.len() {
        let n = unsafe {
            libc::read(
                read_fd,
                buf[got..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - got,
            )
        };
        if n <= 0 {
            // EOF: the box never started, and box_run says why. A line from here came before that
            // reason and read as a second failure (measured on Ubuntu 24.04, a box refused its uid
            // map). Only a failed read is the pump's own news.
            if n < 0 {
                eprintln!(
                    "kern: egress pump: reading the box's pid: {}",
                    std::io::Error::last_os_error()
                );
            }
            unsafe { libc::_exit(1) };
        }
        got += n as usize;
    }
    unsafe { libc::close(read_fd) };
    let box_pid1 = i32::from_le_bytes(buf);
    pump_main(
        box_pid1,
        box_port,
        std::path::Path::new(sock_path),
        ready_fd,
    );
}

/// Entry point for the re-exec'd filtering proxy (`kern __egress-proxy <sock_path> <allow-csv>`). Binds
/// the UNIX socket and runs the proxy loop with a fresh libc (so `getaddrinfo` works). Never returns.
pub fn proxy_reexec(
    sock_path: &str,
    allow_csv: &str,
    deny_csv: &str,
    secrets_fd: Option<i32>,
) -> ! {
    drop_signals();
    // FAIL CLOSED ON THE SECRETS TOO: a pipe that does not decode is not served as "no rules",
    // which would send the box's requests without the keys it was promised and say nothing.
    let secrets = match secrets_fd {
        None => Vec::new(),
        Some(fd) => {
            // SAFETY: the descriptor the launcher handed over, read once and closed by the File.
            let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
            let mut bytes = Vec::new();
            let read = f.read_to_end(&mut bytes);
            match read.ok().and_then(|_| secret::decode(&bytes)) {
                Some(r) => r,
                None => {
                    eprintln!("kern: egress proxy: the --egress-secret rules did not arrive whole");
                    unsafe { libc::_exit(1) };
                }
            }
        }
    };
    if !secrets.is_empty() {
        // Not dumpable: no core file and no same-user ptrace or /proc/<pid>/mem of a process that
        // holds keys. The box cannot name this process (another pid namespace); this closes it to
        // the rest of the machine's same-user processes too.
        // SAFETY: prctl with integer arguments.
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = match UnixListener::bind(sock_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("kern: egress proxy: cannot bind {sock_path}: {e}");
            unsafe { libc::_exit(1) };
        }
    };
    // Owner-only (0600): the socket already lives in $XDG_RUNTIME_DIR (0700, per-user), so this is
    // belt-and-suspenders against another same-user process opening the proxy. Connect permission on a
    // UNIX socket is governed by the socket file's mode.
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600));
    }
    let list = |csv: &str| -> Vec<String> {
        csv.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    };
    // FAIL CLOSED: lists the launcher validated cannot fail here, and a list that does is not
    // filtered into something looser - the proxy refuses to start and the box has no way out.
    let policy = match EgressPolicy::parse(&list(allow_csv), &list(deny_csv)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("kern: egress proxy: {e}");
            let _ = std::fs::remove_file(sock_path);
            unsafe { libc::_exit(1) };
        }
    };
    proxy_main(listener, policy, secrets, std::path::Path::new(sock_path));
}

fn drop_signals() {
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
}

/// The most connections one door serves at once. Each is a process of the HOST user, outside the
/// box's `pids.max`, so a box opening connections without end was a way to fill the host's process
/// table; past this a new connection is closed. A real client (npm, pip, a browser engine) keeps a
/// few dozen open.
const MAX_CONNECTIONS: usize = 512;

/// Fork for one connection unless `MAX_CONNECTIONS` are being served: `Some(0)` in the child,
/// `Some(pid)` in the parent, `None` when refused or the fork failed. The finished ones are reaped
/// first, so the count is of live connections; the caller's SIGCHLD must not be ignored.
fn fork_capped(live: &mut usize) -> Option<libc::pid_t> {
    loop {
        // SAFETY: reaps any finished child of this process, without blocking.
        let r = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
        if r <= 0 {
            break;
        }
        *live = live.saturating_sub(1);
    }
    if *live >= MAX_CONNECTIONS {
        return None;
    }
    // SAFETY: fork in a single-threaded accept loop; the child serves one connection and `_exit`s.
    let c = unsafe { libc::fork() };
    if c > 0 {
        *live += 1;
    }
    (c >= 0).then_some(c)
}

/// The caller's own SIGCHLD back to the default, so [`fork_capped`] can count by reaping.
fn count_children() {
    // SAFETY: a disposition in a single-threaded process.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
}

/// The filtering proxy: accept a UNIX connection (relayed from the box by the pump), read the request
/// head, decide via `host_allowed`, and either dial the target and pump bytes, or refuse.
fn proxy_main(
    listener: UnixListener,
    policy: EgressPolicy,
    secrets: Vec<SecretRule>,
    sock_path: &std::path::Path,
) -> ! {
    count_children();
    refusal::share();
    let mut live = 0usize;
    let mut policy = policy;
    let mut secrets = secrets;
    let mut seen = LiveRules::default();
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        // The lists may have been changed while the box runs (`kern __egress-set`): read them again
        // when their file did, before this connection is decided. A connection already served keeps
        // what it was decided under.
        seen.reload(sock_path, &mut policy, &mut secrets);
        // one child per connection (cheap; keeps a slow/hostile client from blocking others), and
        // at most `MAX_CONNECTIONS` of them
        let c = fork_capped(&mut live);
        if c == Some(0) {
            drop_signals();
            handle_client(stream, &policy, &secrets);
            unsafe { libc::_exit(0) };
        }
    }
    unsafe { libc::_exit(0) }
}

/// The two files beside a proxy's socket that change its lists while the box runs:
/// `<sock>.rules` (the allow list, then the deny list, one comma-separated line each) and
/// `<sock>.secrets` (the `--egress-secret` rules, encoded as the launch pipe carries them). Both are
/// written whole by a rename, `0600`, in this user's runtime directory, by `kern __egress-set`.
#[derive(Default)]
struct LiveRules {
    rules: Option<(i64, i64, u64)>,
    secrets: Option<(i64, i64, u64)>,
}

fn stamp(p: &std::path::Path) -> Option<(i64, i64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(p).ok()?;
    (m.is_file() && m.uid() == unsafe { libc::getuid() } && m.mode() & 0o077 == 0)
        .then(|| (m.mtime(), m.mtime_nsec(), m.ino()))
}

impl LiveRules {
    fn reload(
        &mut self,
        sock: &std::path::Path,
        policy: &mut EgressPolicy,
        secrets: &mut Vec<SecretRule>,
    ) {
        let rules_path = live_path(sock, "rules");
        let now = stamp(&rules_path);
        if now.is_some() && now != self.rules {
            self.rules = now;
            if let Ok(text) = std::fs::read_to_string(&rules_path) {
                let mut lines = text.lines();
                let list = |l: Option<&str>| -> Vec<String> {
                    l.unwrap_or("")
                        .split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                        .collect()
                };
                let (allow, deny) = (list(lines.next()), list(lines.next()));
                // A file that does not parse changes nothing: the lists in force stay in force.
                if let Ok(p) = EgressPolicy::parse(&allow, &deny) {
                    *policy = p;
                }
            }
        }
        let sec_path = live_path(sock, "secrets");
        let now = stamp(&sec_path);
        if now.is_some() && now != self.secrets {
            self.secrets = now;
            if let Some(r) = std::fs::read(&sec_path)
                .ok()
                .and_then(|b| secret::decode(&b))
            {
                if !r.is_empty() {
                    // A process that holds keys is not dumpable, as at launch.
                    // SAFETY: prctl with integer arguments.
                    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
                }
                *secrets = r;
            }
        }
    }
}

/// `<sock>.rules` / `<sock>.secrets`.
pub(crate) fn live_path(sock: &std::path::Path, what: &str) -> std::path::PathBuf {
    let mut s = sock.as_os_str().to_owned();
    s.push(".");
    s.push(what);
    std::path::PathBuf::from(s)
}

/// `kern __egress-set <box>`: the box's egress lists and secrets replaced while it runs. Reads one
/// JSON object on stdin, `{"allow":[..],"deny":[..],"secrets":[{"host","header","value","secret"}]}`
/// (`secrets` absent: the secrets are left as they are), checks the lists with the parser
/// `--egress-allow` uses, and writes them beside the box's proxy socket, where the proxy reads them
/// before its next connection. Exit 0 and `{"ok":true}`, or exit 3 and `{"message":..}`.
pub fn set_live_verb(args: &[String]) -> i32 {
    let say = |code: i32, msg: &str| -> i32 {
        if code == 0 {
            println!("{{\"ok\":true}}");
        } else {
            println!("{{\"message\":{}}}", kern_common::json_str(msg));
        }
        code
    };
    let Some(name) = args.first() else {
        return say(3, "usage: __egress-set <box>");
    };
    let mut input = String::new();
    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).is_err() {
        return say(3, "cannot read the request");
    }
    let Ok(v) = kern_common::json::parse(input.trim()) else {
        return say(3, "the request is not JSON");
    };
    let strs = |k: &str| -> Vec<String> {
        v.get(k)
            .and_then(kern_common::json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(kern_common::json::Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    };
    let (allow, deny) = (strs("allow"), strs("deny"));
    let policy = match EgressPolicy::parse(&allow, &deny) {
        Ok(p) => p,
        Err(e) => return say(3, &e),
    };
    let Some(inst) = crate::registry::find_ref(name) else {
        return say(3, &format!("no box named '{name}' is running"));
    };
    let Some(sock) = proxy_socket_of(inst.pid) else {
        return say(
            3,
            &format!("box '{name}' has no egress proxy: it was started without --egress-allow/--egress-deny"),
        );
    };
    let (a, d) = policy.to_csv();
    if let Err(e) = write_private(&live_path(&sock, "rules"), format!("{a}\n{d}\n").as_bytes()) {
        return say(3, &format!("writing the rules: {e}"));
    }
    if let Some(arr) = v
        .get("secrets")
        .and_then(kern_common::json::Value::as_array)
    {
        let mut rules = Vec::new();
        for r in arr {
            let f = |k: &str| {
                r.get(k)
                    .and_then(kern_common::json::Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            match secret::rule_from_parts(&f("host"), &f("header"), &f("value"), &f("secret")) {
                Ok(rule) => rules.push(rule),
                Err(e) => return say(3, &e),
            }
        }
        if let Err(e) = write_private(&live_path(&sock, "secrets"), &secret::encode(&rules)) {
            return say(3, &format!("writing the secrets: {e}"));
        }
    }
    say(0, "")
}

/// Write `bytes` to `path` whole (a rename), `0600`.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = live_path(path, &format!("tmp{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let r = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = r.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// The socket of the egress proxy a box's supervisor `sup` started: the `__egress-proxy` process
/// whose ancestors include `sup`, read from `/proc`.
fn proxy_socket_of(sup: i32) -> Option<std::path::PathBuf> {
    let parent_of = |pid: i32| -> Option<i32> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after = stat.get(stat.rfind(')')? + 2..)?;
        after.split_whitespace().nth(1)?.parse().ok()
    };
    let me = unsafe { libc::getuid() };
    for e in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        {
            use std::os::unix::fs::MetadataExt;
            if e.metadata().map(|m| m.uid()).ok() != Some(me) {
                continue;
            }
        }
        let Ok(cmd) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let argv: Vec<&[u8]> = cmd.split(|b| *b == 0).collect();
        if argv.get(1).copied() != Some(b"__egress-proxy".as_slice()) {
            continue;
        }
        let mut p = pid;
        for _ in 0..8 {
            match parent_of(p) {
                Some(pp) if pp == sup => {
                    let sock = argv.get(2)?;
                    return Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(sock)));
                }
                Some(pp) if pp > 1 => p = pp,
                _ => break,
            }
        }
    }
    None
}

const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\n\r\n";

/// How reading a head ended.
#[derive(Debug, PartialEq, Eq)]
enum HeadRead {
    /// The blank line arrived: the head is whole and nothing after it was read.
    Whole,
    /// The caller's `stop` recognised what is not a head.
    Stopped,
    /// 16 KiB and no blank line.
    TooLong,
    /// The peer closed, went silent, or took longer than [`HEAD_READ_SECS`].
    Gone,
}

/// Refuse a request: `line` is its answer, and is said once to who started the box.
fn refuse(client: &mut impl Write, line: &str) {
    refusal::say(line);
    let _ = client.write_all(&refusal::answer(line));
}

/// The answer when `host` could not be connected to: refused for an address it has, or not reached.
fn not_dialled(client: &mut impl Write, host: &str, port: u16, e: &std::io::Error) {
    if e.kind() == std::io::ErrorKind::PermissionDenied && e.raw_os_error().is_none() {
        refuse(client, &e.to_string());
        return;
    }
    refusal::say(&format!(
        "{}:{port} was not reached: {e}",
        refusal::shown(host)
    ));
    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
}

/// Why a request for `host` whose headers name another one is refused. PURE.
fn another_host(policy: &EgressPolicy, host: &str, headers: &str, port: u16) -> String {
    let other = headers
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
        .filter_map(|(_, v)| host_of_authority(v.trim()))
        .find(|h| normalized_host(h) != normalized_host(host));
    match other {
        Some(o) if !policy.name_permitted(&o, port) => refusal::of_a_host(policy, &o, port),
        Some(o) => format!(
            "{} was refused: the request was made to {}. Ask for it by its own name",
            refusal::shown(&o),
            refusal::shown(host)
        ),
        None => format!(
            "{} was refused: the request names its host twice",
            refusal::shown(host)
        ),
    }
}

/// Read a head from `from` onto what `head` already holds, a byte at a time so that nothing after it is
/// taken. Bounded on BOTH size and time, so a peer that dribbles or goes silent cannot hold this
/// per-connection process: the caller sets the read timeout, the wall-clock deadline is here.
fn read_head(from: &mut impl Read, head: &mut Vec<u8>, stop: impl Fn(&[u8]) -> bool) -> HeadRead {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(HEAD_READ_SECS);
    let mut byte = [0u8; 1];
    while head.len() < 16 * 1024 {
        if std::time::Instant::now() >= deadline {
            return HeadRead::Gone;
        }
        match from.read(&mut byte) {
            Ok(n) if n > 0 => head.push(byte[0]),
            _ => return HeadRead::Gone,
        }
        // `head_end` also ends a head on a bare `\n\n`, so its refusal is answered at once instead of
        // after the deadline. ONLY THE TAIL IS ASKED: the longest terminator (`\n\r\n`) is three bytes,
        // so this is `head_end`'s answer without rescanning up to 16 KiB per byte, a cost a box could
        // set at will.
        if head_end(head.get(head.len().saturating_sub(3)..).unwrap_or_default()).is_some() {
            return HeadRead::Whole;
        }
        if stop(head) {
            return HeadRead::Stopped;
        }
    }
    HeadRead::TooLong
}

/// Send a checked request on to `site` and carry its answer back.
///
/// A WebSocket's bytes follow only once the site has answered 101: until then this is still HTTP, and
/// whatever a client pipelined behind the head would be a second request nobody checked.
fn forward(mut client: UnixStream, mut site: std::net::TcpStream, head: &[u8]) {
    if site
        .write_all(&with_connection_close(&origin_form(head)))
        .is_err()
    {
        return;
    }
    if is_websocket(&String::from_utf8_lossy(head)) && !switched(&mut site, &mut client) {
        return;
    }
    pump_streams(client, site);
}

/// Pass the site's answer to an upgrade on to the client: true once it is a 101. Any other answer is
/// passed on whole, and the connection is over.
fn switched(site: &mut std::net::TcpStream, client: &mut UnixStream) -> bool {
    let _ = site.set_read_timeout(Some(std::time::Duration::from_secs(HEAD_READ_SECS)));
    loop {
        let mut answer = Vec::with_capacity(512);
        if read_head(site, &mut answer, |_| false) != HeadRead::Whole
            || client.write_all(&answer).is_err()
        {
            return false;
        }
        match answer.get(9..12) {
            Some(b"101") => return true,
            // An interim answer: the real one follows.
            Some([b'1', ..]) => {}
            _ => {
                let _ = std::io::copy(site, client);
                return false;
            }
        }
    }
}

/// Whether a head asks to become a WebSocket: a `GET` without a body, `Upgrade: websocket`, no
/// other `Upgrade`, and a `Connection` that names it. PURE.
fn is_websocket(head: &str) -> bool {
    let (mut upgrades, mut others) = (0usize, 0usize);
    let (mut connection, mut body) = (false, false);
    for (k, v) in head.lines().skip(1).filter_map(|l| l.split_once(':')) {
        let v = v.trim().to_ascii_lowercase();
        match k.trim().to_ascii_lowercase().as_str() {
            "upgrade" if v == "websocket" => upgrades += 1,
            "upgrade" => others += 1,
            "connection" => connection |= v.split(',').any(|t| t.trim() == "upgrade"),
            "content-length" | "transfer-encoding" => body = true,
            _ => {}
        }
    }
    head.starts_with("GET ") && upgrades > 0 && others == 0 && connection && !body
}

fn handle_client(mut client: UnixStream, policy: &EgressPolicy, secrets: &[SecretRule]) {
    let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(HEAD_READ_SECS)));
    let mut head = Vec::with_capacity(1024);
    match read_head(&mut client, &mut head, |_| false) {
        HeadRead::Whole => {}
        HeadRead::TooLong => {
            let _ = client.write_all(BAD_REQUEST);
            return;
        }
        HeadRead::Stopped | HeadRead::Gone => return,
    }
    // Reject a BARE LF (a '\n' not preceded by '\r'). We terminate the head on strict CRLF, but `.lines()`
    // below AND the upstream we forward the raw head to may treat a lone '\n' as a line end. That
    // read-vs-parse-vs-upstream disagreement is HTTP request smuggling: a request whose FIRST line ends in
    // a bare LF can carry a second `Host:` (or a second request) that we parse as one header block and vet
    // as the allowed host, while the upstream splits on the LF and honours the smuggled `Host: evil.com`.
    // Only strict CRLF framing is accepted; real clients (pip/curl/wget) always send it.
    // AND EVERY OTHER SHAPE A SERVER COULD SPLIT DIFFERENTLY: a bare CR, a control byte, a folded or
    // nameless header line, two lengths, a length with a chunked body (`kern_common::httphead::framing`).
    if kern_common::httphead::framing(&head).is_err() {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or("");

    if request_line
        .split_whitespace()
        .next()
        .map(|m| m.eq_ignore_ascii_case("CONNECT"))
        == Some(true)
    {
        // HTTPS tunnel: CONNECT host:port
        let Some(host) = parse_connect_host(request_line) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return;
        };
        let port = connect_port(request_line).unwrap_or(443);
        if !policy.name_permitted(&host, port) || !port_allowed(port) {
            refuse(&mut client, &refusal::of_a_host(policy, &host, port));
            return;
        }
        // A host with a key kern adds is reached through the proxy's own request, never a tunnel.
        if secret::rule_for(secrets, &host).is_some() {
            secret::refuse_connect(&mut client);
            return;
        }
        let upstream = match connect_vetted(&host, port, policy) {
            Ok(u) => u,
            Err(e) => {
                not_dialled(&mut client, &host, port, &e);
                return;
            }
        };
        let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
        // A SITE BY ITS NAME: what goes in must be for a name the list covers too.
        if host.parse::<std::net::IpAddr>().is_err() && !policy.every_name(port) {
            named::tunnel(client, upstream, (&host, port), policy);
            return;
        }
        pump_streams(client, upstream);
    } else {
        // Plain HTTP: forward the whole head we read, then splice.
        let headers = &text[request_line.len()..];
        let Some(host) = parse_http_host(request_line, headers) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return;
        };
        // Vet the port the SAME way as CONNECT (symmetry): parse it from the absolute-URI authority
        // (default 80), enforce `port_allowed`, and dial exactly that. Previously the port was hardcoded
        // to 80, so `http://allowed.com:22/` silently dialed 80; now the vetted port equals the dialed
        // port and a non-80/443 target is refused, not silently redirected.
        let port = http_target_port(request_line);
        if !policy.name_permitted(&host, port) || !port_allowed(port) {
            refuse(&mut client, &refusal::of_a_host(policy, &host, port));
            return;
        }
        // THE HEAD HAS TO NAME ONE HOST, and it is checked AFTER the allowlist so a refusal cannot be
        // used to probe what is on the list. Without this the proxy dialled the vetted request-target
        // and forwarded a `Host:` naming somewhere else, which on a shared front is served as that
        // somewhere else: domain fronting over port 80, measured from outside.
        if !http_head_names_one_host(&host, headers) {
            refuse(&mut client, &another_host(policy, &host, headers, port));
            return;
        }
        if let Some(rule) = secret::rule_for(secrets, &host) {
            secret::serve(
                client,
                request_line,
                headers,
                &host,
                port,
                Some(rule),
                policy,
            );
            return;
        }
        // AN ABSOLUTE https:// TARGET, as busybox wget sends one through a proxy instead of a CONNECT.
        // Dialled as plain HTTP it reached port 80 and the server refused the request; the proxy makes
        // the HTTPS request itself, through the same vetted and pinned leg a secret uses, and answers
        // the box in plain HTTP, as a forwarding proxy does for that form.
        if request_line
            .split_whitespace()
            .nth(1)
            .is_some_and(|t| t.len() > 8 && t[..8].eq_ignore_ascii_case("https://"))
        {
            secret::serve(client, request_line, headers, &host, port, None, policy);
            return;
        }
        let upstream = match connect_vetted(&host, port, policy) {
            Ok(u) => u,
            Err(e) => {
                not_dialled(&mut client, &host, port, &e);
                return;
            }
        };
        // ONE CHECKED REQUEST PER CONNECTION: the upstream is asked to close after its answer, so a
        // second request pipelined behind this head (with a `Host:` the checks above never saw) is
        // not served on it. Without this the proxy pumped whatever followed the first head.
        forward(client, upstream, &head);
    }
}

/// `head`, a request head a client sent a proxy, with its request-target in origin form: `GET
/// http://host:port/path?q HTTP/1.1` becomes `GET /path?q HTTP/1.1`, an empty path `/`. Every byte
/// after the request line is kept as it came. A head whose target is already a path, or whose request
/// line cannot be read as three fields, is returned unchanged.
fn origin_form(head: &[u8]) -> Vec<u8> {
    let Some(eol) = head.iter().position(|&b| b == b'\n') else {
        return head.to_vec();
    };
    let line_end = if eol > 0 && head.get(eol - 1) == Some(&b'\r') {
        eol - 1
    } else {
        eol
    };
    let Some(line) = head
        .get(..line_end)
        .and_then(|l| std::str::from_utf8(l).ok())
    else {
        return head.to_vec();
    };
    let mut fields = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return head.to_vec();
    };
    let lower = target.to_ascii_lowercase();
    let Some(after_scheme) = lower
        .strip_prefix("http://")
        .map(|rest| target.get(target.len() - rest.len()..).unwrap_or(""))
    else {
        return head.to_vec();
    };
    // THE PATH BEGINS AT THE FIRST `/` OR `?` after the authority (userinfo and a port included in
    // the authority); a fragment is never sent.
    let path_at = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let rest = after_scheme.get(path_at..).unwrap_or("");
    let rest = rest.split('#').next().unwrap_or("");
    let path = if rest.is_empty() {
        "/".to_string()
    } else if rest.starts_with('?') {
        format!("/{rest}")
    } else {
        rest.to_string()
    };
    let mut out = Vec::with_capacity(head.len());
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(path.as_bytes());
    out.push(b' ');
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(head.get(line_end..).unwrap_or(&[]));
    out
}

/// `head` (a request head, ending in its blank line) with its `Connection`, `Proxy-Connection` and
/// `Keep-Alive` headers replaced by `Connection: close`. A WebSocket upgrade is left as it
/// is: after its 101 the stream is no longer HTTP. Any other `Upgrade` (`h2c`) is dropped, as a proxy may
/// (RFC 9110 7.8): the client goes on in HTTP/1.1, one checked request at a time. PURE.
pub(crate) fn with_connection_close(head: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let body = text.trim_end_matches(['\r', '\n']);
    let mut lines = body.split("\r\n");
    let Some(first) = lines.next() else {
        return head.to_vec();
    };
    let name = |l: &str| {
        l.split_once(':')
            .map(|(k, _)| k.trim().to_ascii_lowercase())
    };
    let rest: Vec<&str> = lines.collect();
    if is_websocket(&text) {
        return head.to_vec();
    }
    let mut out = String::with_capacity(head.len() + 20);
    out.push_str(first);
    out.push_str("\r\n");
    for l in rest {
        if matches!(
            name(l).as_deref(),
            Some("connection" | "proxy-connection" | "keep-alive" | "upgrade" | "http2-settings")
        ) {
            continue;
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out.into_bytes()
}

/// The port from a `CONNECT host:port` line (default 443 handled by the caller).
fn connect_port(request_line: &str) -> Option<u16> {
    let target = request_line.split_whitespace().nth(1)?;
    let after = if target.starts_with('[') {
        target.split(']').nth(1)?.strip_prefix(':')?
    } else {
        target.rsplit_once(':')?.1
    };
    after.trim().parse().ok()
}

/// The port a plain-HTTP proxied request targets: the `:port` of the absolute-URI authority
/// (`GET http://host:port/…`), userinfo/IPv6 aware, defaulting to 80 (origin-form, or no explicit port).
fn http_target_port(request_line: &str) -> u16 {
    request_line
        .split_whitespace()
        .nth(1)
        .and_then(|t| {
            t.strip_prefix("http://")
                .or_else(|| t.strip_prefix("https://"))
        })
        .map(|rest| rest.split('/').next().unwrap_or(rest))
        .and_then(|authority| {
            let a = authority
                .rsplit_once('@')
                .map(|(_, h)| h)
                .unwrap_or(authority); // strip userinfo
            if let Some(rest) = a.strip_prefix('[') {
                rest.rsplit_once("]:")
                    .and_then(|(_, p)| p.trim().parse().ok()) // [v6]:port
            } else {
                a.rsplit_once(':').and_then(|(_, p)| p.trim().parse().ok()) // host:port
            }
        })
        .unwrap_or(80)
}

/// What the pump's failed `bind` met, said with the failure: `lo`'s flag and address as this
/// namespace has them, whether the box's PID 1 is still there, and whether this is still its
/// network namespace. It is what found the route window above: the address present and the bind
/// refused, where a flag seen before its address had been looked for and never met (8000 tries
/// on 6.8 and 7.0).
fn where_the_bind_failed(box_pid1: i32) -> String {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: a socket, two ioctls on a request this frame owns and names `lo`, and its close.
    let (up, addressed) = unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        let mut ifr: libc::ifreq = std::mem::zeroed();
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;
        let up = sock >= 0
            && libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) == 0
            && ifr.ifr_ifru.ifru_flags & libc::IFF_UP as i16 != 0;
        let addressed = sock >= 0 && libc::ioctl(sock, libc::SIOCGIFADDR as _, &mut ifr) == 0;
        if sock >= 0 {
            libc::close(sock);
        }
        (up, addressed)
    };
    let ino = |p: &str| std::fs::metadata(p).map(|m| m.ino()).ok();
    let theirs = ino(&format!("/proc/{box_pid1}/ns/net"));
    let ours = ino("/proc/self/ns/net");
    format!(
        "lo {}, 127.0.0.1 {}, the box's PID 1 {}, {}",
        if up { "up" } else { "down" },
        if addressed { "present" } else { "absent" },
        if theirs.is_some() { "alive" } else { "gone" },
        match (theirs, ours) {
            (Some(t), Some(o)) if t == o => "in its network namespace".to_string(),
            (Some(_), Some(_)) => "in another network namespace".to_string(),
            _ => "namespace not comparable".to_string(),
        }
    )
}

/// The box-netns pump: join the box's user+net ns, listen on `127.0.0.1:box_port` inside the box, and
/// relay every accepted connection to the host-side UNIX socket where the proxy listens.
fn pump_main(box_pid1: i32, box_port: u16, sock_path: &std::path::Path, ready_fd: i32) -> ! {
    if !enter_box_ns(box_pid1) {
        eprintln!(
            "kern: egress pump: cannot join box netns: {}",
            std::io::Error::last_os_error()
        );
        unsafe { libc::_exit(1) };
    }
    // RAISE `lo` BEFORE BINDING, and refuse to serve if it cannot be raised.
    //
    // A fresh net ns has `lo` present, DOWN, and with no address. The box's init does raise it, but we
    // cannot wait for that: the pump is handed the box's pid the moment `clone` returns, while the init
    // is still mounting and pivoting its root and has not reached its own `bring_loopback_up` yet. The
    // two race. Raising the flag ourselves removes the dependency rather than narrowing the window; the
    // call is idempotent, we hold CAP_NET_ADMIN over this ns (we joined its owning user ns, or we are
    // already privileged over it), and it reports success for a loopback the init had already raised.
    //
    // The `_exit` below is the part that matters, and it is here because WHAT a down `lo` does is not
    // the same everywhere. Five hosts, one C probe, a fresh net ns on each:
    //
    //   6.12.8+  x86?  uid 0     bind=-1 EADDRNOTAVAIL   listen=-1     connect=-1 ENETUNREACH
    //   6.16.7   arm64 uid 1000  bind=-1 EADDRNOTAVAIL   listen=-1     connect=-1 ENETUNREACH
    //   5.15.148 arm64 uid 1000  bind=-1 EADDRNOTAVAIL   listen=-1     connect=-1 ENETUNREACH
    //   6.8.0    x86_64 uid 0    bind= 0 ok              listen= 0 ok  connect=-1 ENETUNREACH
    //   7.0.0    x86_64 uid 1000 bind= 0 ok              listen= 0 ok  connect=-1 ENETUNREACH
    //
    // TWO OF SIX REFUSE THE BIND, and the reason is the kernel's ROUTING configuration, not anything
    // about the version or the machine. `CONFIG_IP_MULTIPLE_TABLES` (policy routing) matches the
    // outcome on all six, probed by whether `ip rule list` works at all:
    //
    //   7.0.0     x86_64  policy routing YES -> accepts    6.6.51   arm64  YES -> accepts
    //   6.8.0     x86_64  policy routing YES -> accepts    5.15.148 arm64  NO  -> REFUSES
    //   6.18 WSL2 x86_64  policy routing YES -> accepts    6.16.7   arm64  NO  -> REFUSES
    //
    // (a seventh, the 6.12.8+ host of a later pass, refuses; its config was not readable)
    //
    // Three earlier guesses died on the way here, and they are worth listing because each looked
    // sufficient at the time. Not the kernel VERSION: ordered 5.15, 6.6, 6.8, 6.12, 6.16, 7.0 the
    // outcome goes refuse, accept, accept, refuse, refuse, accept, which is not monotonic in
    // anything. Not the ARCHITECTURE: the Pi 5 is aarch64 and accepts, next to two aarch64 boards
    // that refuse. Not PRIVILEGE: both outcomes occur at uid 0 and at uid 1000. Not
    // `ip_nonlocal_bind`, which reads 0 on every host, inside the namespace with `/proc` remounted
    // so the value is that namespace's own.
    //
    // The mechanism is consistent with where `inet_addr_type` resolves. On an accepting host a fresh
    // net ns binds ANY address, `10.0.0.1` included, with an empty `/proc/net/route`; on a refusing
    // one the same file carries its header and only `0.0.0.0` binds. That reads as the rules engine
    // and the single-table path disagreeing about an address in a namespace with nothing in it. It is
    // a correlation over five hosts with a candidate mechanism, NOT a proven cause, and it is written
    // that way on purpose.
    //
    // What never varies is `connect`, and that is what this guard is built on. A later pass
    // reported the first row and it could not be reproduced on the machine that wrote the fix, which
    // is the second column. Reproduced later on an Orin Nano, byte for byte, with the SHIPPED binary:
    //
    //   kern 0.9.0  kern: egress pump: cannot bind 127.0.0.1:3128 in box: Address not available (99)
    //               wget: can't connect to remote host (127.0.0.1): Connection refused
    //   this tree   wget: server returned error: HTTP/1.1 403 Forbidden      <- the proxy answering
    //
    // Same host, same command. The accepting rows are the worse ones, because bind AND listen succeed
    // there, so the pump takes a port, writes its readiness byte, and the launcher starts the workload
    // against a proxy no packet can reach: a false green in the very signal added to catch this.
    //
    // So: read `IFF_UP` on the interface the connections arrive over, before and independently of the
    // bind, and die if it is not up. That is one check, correct on all five rows and on the host none
    // of us has measured, because it does not depend on which syscall this kernel chooses to fail.
    // Readiness means reachable, not bound.
    if !kern_isolation::bring_loopback_up() {
        eprintln!(
            "kern: egress pump: the box's loopback is down and could not be raised, so nothing in \
             the box could reach 127.0.0.1:{box_port}"
        );
        unsafe { libc::_exit(1) };
    }
    // `lo` IS UP AND ITS PORT CAN STILL BE REFUSED FOR A MOMENT. The box raises it too. MEASURED on
    // Ubuntu 24.04 (6.8.0-147, nested): one egress box in 2000 had its bind refused with
    // EADDRNOTAVAIL while, read right after, `lo` was up, 127.0.0.1 present, PID 1 alive and in this
    // namespace. Which half of the box's raise the bind met was not shown (127.0.0.1's local route,
    // which `bind` reads and the raise adds after the address, is the likely one; the flag seen before
    // the address was looked for and never met). So EADDRNOTAVAIL is waited out, bounded, and every
    // other refusal is final at once.
    // The box's workload cannot meet the same window: it is held at its gate until this bind is done.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut pause = std::time::Duration::from_micros(50);
    let bound = loop {
        match std::net::TcpListener::bind(("127.0.0.1", box_port)) {
            Err(e)
                if e.raw_os_error() == Some(libc::EADDRNOTAVAIL)
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(pause);
                pause = (pause * 2).min(std::time::Duration::from_millis(10));
            }
            other => break other,
        }
    };
    let listener = match bound {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "kern: egress pump: cannot bind 127.0.0.1:{box_port} in box: {e} ({})",
                where_the_bind_failed(box_pid1)
            );
            unsafe { libc::_exit(1) };
        }
    };
    // AND THE TRANSPARENT DOOR, before the workload runs: a client that ignores `HTTPS_PROXY` reaches
    // the same proxy (see `transparent_egress`). Best effort: the proxy door above stands either way.
    // `KERN_EGRESS_TRANSPARENT=0`: the proxy door alone, for A/B measuring and for telling the two
    // doors apart when one misbehaves.
    if crate::global_env("KERN_EGRESS_TRANSPARENT").is_none_or(|v| v != "0") {
        transparent_egress(sock_path);
    }
    // LISTENING. Tell the launcher, which is holding the box's workload until it hears this: without
    // the byte it refuses the box rather than running it with a dead proxy behind `http_proxy`. Every
    // failure path above exits instead, and the exit closes this pipe, which the launcher reads as EOF.
    if ready_fd >= 0 {
        let b = [1u8];
        loop {
            let n = unsafe { libc::write(ready_fd, b.as_ptr().cast(), 1) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        unsafe { libc::close(ready_fd) };
    }
    count_children();
    let mut live = 0usize;
    for conn in listener.incoming() {
        let Ok(client) = conn else { continue };
        let sp = sock_path.to_path_buf();
        let c = fork_capped(&mut live);
        if c == Some(0) {
            drop_signals();
            // The unix socket lives in the HOST filesystem, which this process still sees (we joined
            // only user+net, not the mount ns), so this connect bridges the box netns to the host proxy.
            if let Ok(up) = UnixStream::connect(&sp) {
                pump_streams(client, up);
            }
            unsafe { libc::_exit(0) };
        }
    }
    unsafe { libc::_exit(0) }
}

// ---- TRANSPARENT EGRESS ----------------------------------------------------------------------
//
// MEASURED BEFORE (26/11, kern 0.57 of the branch): with `--egress-allow example.com`, Node 22 and
// 24 `fetch` and `https.get` failed with EAI_AGAIN: they ignore `HTTPS_PROXY` and the box has no DNS,
// while busybox `wget` and Python's `urllib` went through the proxy. Node and Java are what agents
// are written in, so the door has to work without the variables:
//
// - every name the box looks up resolves to `EGRESS_ADDR` (a DNS answer of this pump's own, on
//   127.0.0.1:53; the box's `resolv.conf` names it), so the POLICY stays the proxy's alone: a name
//   off the allowlist gets an address and then a refused connection, as through the proxy door;
// - `EGRESS_ADDR` is a local address of the box's `lo`, and a `nat` rule of the box's own sends its
//   TCP 80 and 443 to two listeners of this pump on ephemeral ports of 127.0.0.1 (no port a workload
//   could want is taken);
// - those listeners read the name the client is after (the TLS SNI, the HTTP `Host`) and ask the
//   proxy for it with a `CONNECT`, then relay the bytes as they are: TLS stays end to end, with the
//   site's own certificate, and the proxy's checks (allowlist, public addresses only) all apply.

/// The SNI host name of a TLS ClientHello at the start of `buf`, `None` when the record is not one
/// or not complete yet. Bounded by the lengths it reads, so a hostile client cannot make it read
/// past `buf`.
#[cfg(test)]
pub(crate) fn tls_sni(buf: &[u8]) -> Option<String> {
    tls_sni_state(buf).flatten()
}

/// The `Host` of an HTTP request whose headers are complete in `buf` (its port dropped), `None`
/// before `\r\n\r\n` or without one.
pub(crate) fn http_host(buf: &[u8]) -> Option<String> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(buf.get(..end)?).ok()?;
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if !k.trim().eq_ignore_ascii_case("host") {
            return None;
        }
        let v = v.trim();
        let host = v.rsplit_once(':').map_or(v, |(h, p)| {
            if p.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                v
            }
        });
        valid_host(host).then(|| host.to_ascii_lowercase())
    })
}

/// The answer to one DNS query: every `A` question is `EGRESS_ADDR` (TTL 5), anything else an
/// empty NOERROR, so a client tries IPv4 and the proxy decides. `None` for what is not a query.
pub(crate) fn dns_answer(q: &[u8]) -> Option<Vec<u8>> {
    if q.len() < 12 || q.get(2)? & 0x80 != 0 {
        return None;
    }
    if u16::from_be_bytes([*q.get(4)?, *q.get(5)?]) != 1 {
        return None;
    }
    // The question: labels to a zero, then type and class.
    let mut i = 12;
    loop {
        let l = usize::from(*q.get(i)?);
        if l == 0 {
            i += 1;
            break;
        }
        if l > 63 {
            return None;
        }
        i += 1 + l;
    }
    let qtype = u16::from_be_bytes([*q.get(i)?, *q.get(i + 1)?]);
    let question = q.get(12..i + 4)?;
    let a = qtype == 1;
    let mut r = Vec::with_capacity(question.len() + 32);
    r.extend_from_slice(q.get(..2)?);
    // QR, the RD it asked, RA; NOERROR.
    r.extend_from_slice(&[0x81 | (q.get(2)? & 0x01), 0x80]);
    r.extend_from_slice(&[0, 1, 0, u8::from(a), 0, 0, 0, 0]);
    r.extend_from_slice(question);
    if a {
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4]);
        r.extend_from_slice(&kern_isolation::nft::EGRESS_ADDR);
    }
    Some(r)
}

/// Fork a child of the pump that runs `serve` and dies with the pump.
fn serve_child(serve: impl FnOnce()) {
    // SAFETY: the pump is single-threaded here; the child serves and `_exit`s.
    let c = unsafe { libc::fork() };
    if c == 0 {
        // SAFETY: plain calls on this process; `_exit` on the way out.
        unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
        drop_signals();
        serve();
        unsafe { libc::_exit(0) };
    }
}

/// The request `buf` starts with, its request line in absolute form (`GET http://host/path`) for the
/// proxy, the bytes after its head unchanged. `None` for a target that is neither origin-form (`/`)
/// nor already absolute `http://`. PURE.
pub(crate) fn absolute_form(buf: &[u8], host: &str) -> Option<Vec<u8>> {
    let line_end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(buf.get(..line_end)?).ok()?;
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || method.is_empty() || !version.starts_with("HTTP/") {
        return None;
    }
    let target = if target.starts_with('/') {
        format!("http://{host}{target}")
    } else if target.len() > 7 && target[..7].eq_ignore_ascii_case("http://") {
        target.to_string()
    } else {
        return None;
    };
    let mut out = format!("{method} {target} {version}").into_bytes();
    out.extend_from_slice(buf.get(line_end..)?);
    Some(out)
}

/// One redirected connection: the name from its first bytes, a `CONNECT` for it, then the relay.
fn transparent_relay(mut client: std::net::TcpStream, sock_path: &std::path::Path, port: u16) {
    let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    // A WALL-CLOCK DEADLINE for the first bytes, as the proxy door has: the per-read timeout alone let
    // a client send one byte every nine seconds and hold this process for hours.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let host = loop {
        // 443: once the ClientHello is whole, its SNI or nothing (`Some(None)` ends at once).
        let got = if port == 443 {
            tls_sni_state(&buf)
        } else {
            http_host(&buf).map(Some)
        };
        if let Some(done) = got {
            break done;
        }
        if buf.len() > 16 * 1024 || std::time::Instant::now() >= deadline {
            break None;
        }
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or_default()),
        }
    };
    let Some(host) = host else {
        if port == 443 && buf.first() == Some(&0x16) {
            let _ = client.write_all(&NO_NAME);
        }
        refusal::say(&format!(
            "a connection on port {port} was refused: it names no site. To allow it by address: \
             --egress-allow ADDRESS, and connect to that address"
        ));
        return;
    };
    let _ = client.set_read_timeout(None);
    let Ok(mut up) = UnixStream::connect(sock_path) else {
        return;
    };
    // PORT 80 IS A PROXY REQUEST, NOT A TUNNEL: the head goes to the proxy in absolute form, so it
    // takes the plain-HTTP path with every check that path makes (one framing, one host, the
    // allow-list, a key added for a host with a secret). A `CONNECT host:80` tunnel skipped them all:
    // `GET http://other/ HTTP/1.1` with `Host: allowed` reached a shared front as `other`.
    if port == 80 {
        let Some(request) = absolute_form(&buf, &host) else {
            return;
        };
        if up.write_all(&request).is_ok() {
            pump_streams(client, up);
        }
        return;
    }
    if up
        .write_all(
            format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes(),
        )
        .is_err()
    {
        return;
    }
    // The proxy's answer, to its blank line; anything but a 200 ends the connection.
    let mut head: Vec<u8> = Vec::new();
    let mut one = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
        match up.read(&mut one) {
            Ok(1) => head.push(one[0]),
            _ => return,
        }
    }
    if !head.starts_with(b"HTTP/1.1 200") && !head.starts_with(b"HTTP/1.0 200") {
        if head.starts_with(b"HTTP/1.1 403") {
            let _ = client.write_all(&UNRECOGNIZED_NAME);
        }
        return;
    }
    if up.write_all(&buf).is_err() {
        return;
    }
    pump_streams(client, up);
}

/// Set up the transparent door in the box's network namespace this pump is in. Each step that
/// fails leaves the box with the proxy door only, and says so once.
fn transparent_egress(sock_path: &std::path::Path) {
    let note = |what: &str| {
        eprintln!(
            "kern: note: egress: a client that ignores HTTPS_PROXY gets no route in this box ({what}); \
             one that reads it goes through the proxy as before"
        );
    };
    let addr = std::net::Ipv4Addr::from(kern_isolation::nft::EGRESS_ADDR);
    if !kern_isolation::iface_set_ipv4("lo:egress", addr, std::net::Ipv4Addr::BROADCAST)
        || !kern_isolation::iface_up("lo:egress")
    {
        note("its address could not be set on lo");
        return;
    }
    let (Ok(l80), Ok(l443)) = (
        std::net::TcpListener::bind(("127.0.0.1", 0)),
        std::net::TcpListener::bind(("127.0.0.1", 0)),
    ) else {
        note("its listeners could not bind");
        return;
    };
    let (Ok(a80), Ok(a443)) = (l80.local_addr(), l443.local_addr()) else {
        return;
    };
    if let Err(e) = kern_isolation::nft::install_egress_redirect_here(a80.port(), a443.port()) {
        note(&format!("nftables: {e}"));
        return;
    }
    match std::net::UdpSocket::bind(("127.0.0.1", 53)) {
        Ok(dns) => serve_child(move || {
            let mut q = [0u8; 512];
            loop {
                let Ok((n, from)) = dns.recv_from(&mut q) else {
                    continue;
                };
                if let Some(r) = q.get(..n).and_then(dns_answer) {
                    let _ = dns.send_to(&r, from);
                }
            }
        }),
        Err(e) => note(&format!("its name server could not bind 127.0.0.1:53: {e}")),
    }
    for (listener, port) in [(l80, 80u16), (l443, 443u16)] {
        let sp = sock_path.to_path_buf();
        serve_child(move || {
            count_children();
            let mut live = 0usize;
            for conn in listener.incoming() {
                let Ok(client) = conn else { continue };
                // One process per connection, as the proxy door's loop has, and as capped.
                if fork_capped(&mut live) == Some(0) {
                    drop_signals();
                    transparent_relay(client, &sp, port);
                    unsafe { libc::_exit(0) };
                }
                // The parent's copy of the accepted socket goes with `client` here.
            }
        });
    }
}

/// Join the box's NETWORK namespace (and, when needed, its USER namespace first), but NEVER its PID
/// namespace. The pump binds a high port (`127.0.0.1:3128`, no capability) and connects to a host UNIX
/// socket (unix sockets aren't net-namespaced, and the pump stays in the host MOUNT ns so the socket path
/// is still reachable).
///
/// `setns(CLONE_NEWNET)` requires CAP_SYS_ADMIN over the user ns that OWNS the target net ns. In a
/// ROOTLESS box_run that capability does not exist in the host user ns, so the direct join is denied
/// (`EPERM`); we must first enter the box's USER ns, where box-root holds CAP_SYS_ADMIN over its own net
/// ns. `setns(CLONE_NEWUSER)` needs a SINGLE-THREADED caller (`EINVAL` otherwise) which is exactly why
/// the pump is a fresh re-exec and does this before spawning any relay threads. Entering the user ns does
/// NOT put the pump in the box PID ns, so it cannot become the zombie that would deadlock pidns teardown.
/// The fast direct path is kept for the privileged case (real root / `--privileged`).
fn enter_box_ns(box_pid1: i32) -> bool {
    // THE BOX MAY BE IN ITS CREDENTIAL WINDOW: a change of credentials clears its `dumpable` flag,
    // and until the box sets it again (just before it waits on its gate) the kernel refuses its
    // `/proc/<pid>/ns/*` to everyone, its owner included. The box now waits at that gate for this
    // pump, so the pump comes while it is being built, and waits out the window as `HeldNat`'s
    // helper does: on `EACCES` only, bounded. Any other refusal is final at once.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let open_ns = |kind: &str| -> i32 {
        let p = format!("/proc/{box_pid1}/ns/{kind}\0");
        let mut pause = std::time::Duration::from_micros(200);
        loop {
            // SAFETY: a NUL-terminated path this frame owns.
            let fd = unsafe {
                libc::open(
                    p.as_ptr() as *const libc::c_char,
                    libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            if fd >= 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EACCES)
                || std::time::Instant::now() >= deadline
            {
                return fd;
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(std::time::Duration::from_millis(20));
        }
    };
    unsafe {
        let net = open_ns("net");
        if net < 0 {
            return false;
        }
        // Fast path: already privileged over the box net ns.
        if libc::setns(net, libc::CLONE_NEWNET) == 0 {
            libc::close(net);
            return true;
        }
        // Rootless: enter the box USER ns first (single-threaded re-exec, so CLONE_NEWUSER is allowed),
        // then the net ns with the pre-opened fd. Never the PID ns.
        let user = open_ns("user");
        if user < 0 {
            libc::close(net);
            return false;
        }
        let ok = libc::setns(user, libc::CLONE_NEWUSER) == 0
            && libc::setns(net, libc::CLONE_NEWNET) == 0;
        libc::close(user);
        libc::close(net);
        ok
    }
}

/// Splice two streams bidirectionally until both close. Two threads, one per direction; each half-closes
/// its write side on EOF so the peer learns the direction ended.
fn pump_streams<A, B>(a: A, b: B)
where
    A: Read + Write + TryCloneStream + Send + 'static,
    B: Read + Write + TryCloneStream + Send + 'static,
{
    let (Ok(mut a_r), Ok(mut a_w)) = (a.try_clone_stream(), a.try_clone_stream()) else {
        return;
    };
    let (Ok(mut b_r), Ok(mut b_w)) = (b.try_clone_stream(), b.try_clone_stream()) else {
        return;
    };
    // Idle read timeout on both directions: an allowlisted host (or the proxy) that accepts a connection
    // and then never sends and never closes would otherwise pin this relay's two fds + thread until the
    // OS TCP timeout (~2h). Under a hostile / stalling upstream that is a slow resource leak. A generous
    // idle window tears a stalled relay down without touching a legitimately active transfer (steady data
    // resets the per-read timer; only a silence longer than the window trips it).
    a_r.set_read_idle_timeout();
    b_r.set_read_idle_timeout();
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a_r, &mut b_w);
        b_w.shutdown_write();
    });
    let _ = std::io::copy(&mut b_r, &mut a_w);
    a_w.shutdown_write();
    let _ = t.join();
}

/// A stream we can clone (for the two-direction pump) and half-close.
/// Idle read timeout for a relayed connection (see `pump_streams`): long enough never to disturb an
/// active `pip`/`npm`/`curl` transfer, short enough to reap a stalled relay well before the OS TCP timeout.
const RELAY_IDLE_SECS: u64 = 300;

/// Deadline for reading a request head in the proxy (see `handle_client`): a well-formed head arrives in
/// well under a second, so this only ever fires on a stalled / slowloris client, bounding its per-child cost.
const HEAD_READ_SECS: u64 = 30;

pub trait TryCloneStream: Sized {
    fn try_clone_stream(&self) -> std::io::Result<Self>;
    fn shutdown_write(&self);
    fn set_read_idle_timeout(&self);
}
impl TryCloneStream for std::net::TcpStream {
    fn try_clone_stream(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
    fn set_read_idle_timeout(&self) {
        let _ = self.set_read_timeout(Some(std::time::Duration::from_secs(RELAY_IDLE_SECS)));
    }
}
impl TryCloneStream for UnixStream {
    fn try_clone_stream(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
    fn set_read_idle_timeout(&self) {
        let _ = self.set_read_timeout(Some(std::time::Duration::from_secs(RELAY_IDLE_SECS)));
    }
}

#[cfg(test)]
mod policy_tests {
    use super::{EgressPolicy, IpNet};

    fn p(allow: &[&str], deny: &[&str]) -> EgressPolicy {
        let v = |l: &[&str]| l.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        match EgressPolicy::parse(&v(allow), &v(deny)) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        }
    }

    fn ip(s: &str) -> std::net::IpAddr {
        match s.parse() {
            Ok(a) => a,
            Err(e) => panic!("{s}: {e}"),
        }
    }

    #[test]
    fn a_range_contains_what_its_prefix_says_in_both_spellings() {
        let Some(n) = IpNet::parse("10.1.2.0/24") else {
            panic!("parse")
        };
        assert!(n.contains(ip("10.1.2.200")));
        assert!(n.contains(ip("::ffff:10.1.2.7")));
        assert!(!n.contains(ip("10.1.3.1")));
        assert_eq!(
            IpNet::parse("10.1.2.9/24")
                .map(|n| n.to_string())
                .as_deref(),
            Some("10.1.2.0/24")
        );
        assert_eq!(
            IpNet::parse("2001:db8::1")
                .map(|n| n.to_string())
                .as_deref(),
            Some("2001:db8::1/128")
        );
        assert!(IpNet::parse("[2001:db8::]/32").is_some_and(|n| n.contains(ip("2001:db8:ffff::1"))));
        for bad in ["10.0.0.0/33", "::/129", "pypi.org", "10.0.0.0/x", ""] {
            assert!(IpNet::parse(bad).is_none(), "{bad}");
        }
        assert!(IpNet::parse("0.0.0.0/0").is_some_and(|n| n.contains(ip("8.8.8.8"))));
    }

    #[test]
    fn domains_alone_behave_as_the_allowlist_always_did() {
        let pol = p(&["pypi.org"], &[]);
        assert!(pol.name_permitted("files.pypi.org", 443));
        assert!(!pol.name_permitted("evilpypi.org", 443));
        assert!(
            !pol.name_permitted("93.184.216.34", 443),
            "a literal needs a range or *"
        );
        assert!(pol.address_permitted(ip("151.101.0.223"), false, 443));
        assert!(
            !pol.address_permitted(ip("10.0.0.1"), false, 443),
            "a name resolving private stays refused"
        );
    }

    #[test]
    fn deny_wins_over_allow_for_names_and_addresses() {
        let pol = p(&["*"], &["example.com", "203.0.113.0/24"]);
        assert!(pol.name_permitted("github.com", 443));
        assert!(!pol.name_permitted("example.com", 443));
        assert!(!pol.name_permitted("www.example.com", 443));
        assert!(
            pol.name_permitted("8.8.8.8", 443),
            "* opens a public literal"
        );
        assert!(!pol.name_permitted("203.0.113.5", 443));
        assert!(
            !pol.address_permitted(ip("203.0.113.5"), false, 443),
            "a name resolving into a denied range"
        );
        let both = p(&["203.0.113.0/24"], &["203.0.113.5"]);
        assert!(both.name_permitted("203.0.113.6", 443));
        assert!(!both.name_permitted("203.0.113.5", 443));
    }

    #[test]
    fn a_written_range_opens_a_private_network_and_nothing_opens_the_host() {
        let pol = p(&["10.1.2.0/24", "registry.internal"], &[]);
        assert!(pol.name_permitted("10.1.2.3", 443));
        assert!(
            pol.address_permitted(ip("10.1.2.3"), false, 443),
            "an allowed name may resolve into it"
        );
        assert!(!pol.name_permitted("10.1.3.3", 443));
        let all = p(&["*", "0.0.0.0/0", "::/0"], &[]);
        for never in [
            "127.0.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "0.1.2.3",
        ] {
            assert!(!all.name_permitted(never, 443), "{never}");
            assert!(!all.address_permitted(ip(never), false, 443), "{never}");
        }
    }

    /// NO RULE OPENS A CLOUD'S METADATA: not `*`, not a range written over it, not its own address, not a name
    /// that resolves to it (`literal` false), in any spelling.
    #[test]
    fn no_rule_opens_a_clouds_metadata() {
        let every = p(
            &[
                "*",
                "0.0.0.0/0",
                "::/0",
                "100.64.0.0/10",
                "fc00::/7",
                "100.100.100.200",
                "fd00:ec2::254",
            ],
            &[],
        );
        for a in [
            "169.254.169.254",
            "169.254.170.2",
            "169.254.0.23",
            "169.254.42.42",
            "168.63.129.16",
            "100.100.100.200",
            "100.96.0.96",
            "192.0.0.192",
            "fe80::a9fe:a9fe",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "fd00:100::100:200",
            "fd00:42::42",
            "fd00:a9fe:a9fe::1",
            "::ffff:100.100.100.200",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::6464:64c8",
            "2002:a9fe:a9fe::1",
        ] {
            for literal in [true, false] {
                assert!(
                    !every.address_permitted(ip(a), literal, 80),
                    "{a} {literal}"
                );
            }
        }
        // AND ITS NEIGHBOURS STAY OPEN to a range that is written.
        for a in [
            "100.100.100.201",
            "fd20:ce::255",
            "fd00:42::43",
            "168.63.129.17",
        ] {
            assert!(every.address_permitted(ip(a), false, 80), "{a}");
        }
    }

    #[test]
    fn a_list_that_is_not_one_is_refused_and_a_valid_one_round_trips() {
        let v = |l: &[&str]| l.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(EgressPolicy::parse(&v(&["a b.com"]), &[]).is_err());
        assert!(EgressPolicy::parse(&[], &v(&["*"])).is_err());
        assert!(EgressPolicy::parse(&v(&["x,y"]), &[]).is_err());
        let pol = p(&["*", "PyPI.org.", "10.0.0.9"], &["bad.io", "10.9.0.0/16"]);
        let (a, d) = pol.to_csv();
        assert_eq!(a, "*,pypi.org,10.0.0.9/32");
        assert_eq!(d, "bad.io,10.9.0.0/16");
        let split = |c: &str| c.split(',').map(String::from).collect::<Vec<_>>();
        assert_eq!(EgressPolicy::parse(&split(&a), &split(&d)).ok(), Some(pol));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// Every shape a head can take about WHICH host it is for, enumerated rather than walked: the
    /// control is one comparison, and a comparison is exactly what a later edit flips.
    #[test]
    fn a_plain_http_head_must_name_exactly_one_host() {
        // THE DEFECT, measured from outside against 0.31.0: the request-target is on the allowlist, the
        // `Host:` names somewhere else, and a shared front serves that somewhere else.
        assert!(!http_head_names_one_host(
            "pypi.org",
            "\r\nHost: www.python.org\r\nAccept: */*\r\n\r\n"
        ));
        // Agreement, in every spelling of the same host.
        assert!(http_head_names_one_host(
            "pypi.org",
            "\r\nHost: pypi.org\r\n\r\n"
        ));
        assert!(http_head_names_one_host(
            "pypi.org",
            "\r\nHost: PyPI.ORG\r\n\r\n"
        )); // case
        assert!(http_head_names_one_host(
            "pypi.org",
            "\r\nHost: pypi.org.\r\n\r\n"
        )); // trailing dot
        assert!(http_head_names_one_host(
            "pypi.org",
            "\r\nHost: pypi.org:80\r\n\r\n"
        )); // port
        assert!(http_head_names_one_host(
            "pypi.org",
            "\r\nhost: pypi.org\r\n\r\n"
        )); // header case
        assert!(http_head_names_one_host(
            "pypi.org",
            "\r\nHost:   pypi.org  \r\n\r\n"
        )); // padding
            // NO `Host:` AT ALL is consistent: HTTP/1.0 without one is legal, the target was vetted, and
            // there is nothing that could disagree with it.
        assert!(http_head_names_one_host(
            "pypi.org",
            "\r\nAccept: */*\r\n\r\n"
        ));
        assert!(http_head_names_one_host("pypi.org", ""));
        // TWO `Host:` LINES are refused whatever they say, including when they agree: RFC 9112 makes
        // such a message invalid, and the reason is that we vet one and an upstream may honour another.
        assert!(!http_head_names_one_host(
            "pypi.org",
            "\r\nHost: pypi.org\r\nHost: pypi.org\r\n\r\n"
        ));
        assert!(!http_head_names_one_host(
            "pypi.org",
            "\r\nHost: pypi.org\r\nHost: evil.com\r\n\r\n"
        ));
        assert!(!http_head_names_one_host(
            "pypi.org",
            "\r\nHost: evil.com\r\nHost: pypi.org\r\n\r\n"
        ));
        // The userinfo trick `host_of_authority` already strips, asked HERE too, because this is the
        // comparison that decides and it must see the same host the RFC does.
        assert!(!http_head_names_one_host(
            "pypi.org",
            "\r\nHost: pypi.org@evil.com\r\n\r\n"
        ));
        // A `Host:` that does not parse to a host at all (empty authority) is not agreement.
        assert!(!http_head_names_one_host(
            "pypi.org",
            "\r\nHost:   \r\n\r\n"
        ));
    }

    /// WHAT IS NOT THE `Host:` HEADER, asserted through the function that decides rather than through
    /// the scan it uses: a name that merely CONTAINS "host" and a line with no colon are not fields, so
    /// a head carrying only those has nothing that could disagree with the vetted target.
    #[test]
    fn a_header_that_is_not_the_host_field_does_not_count_as_one() {
        assert!(http_head_names_one_host(
            "pypi.org",
            "\r\nX-Forwarded-Host: evil.com\r\n\r\n"
        ));
        assert!(http_head_names_one_host("pypi.org", "\r\nHost\r\n\r\n"));
        // And the one that IS the header still decides, next to them.
        assert!(!http_head_names_one_host(
            "pypi.org",
            "\r\nX-Forwarded-Host: pypi.org\r\nHost: evil.com\r\n\r\n"
        ));
    }

    #[test]
    fn host_allowed_exact_and_subdomain_only() {
        let a = allow(&["pypi.org", "files.pythonhosted.org"]);
        assert!(host_allowed("pypi.org", &a)); // exact
        assert!(host_allowed("files.pypi.org", &a)); // subdomain
        assert!(host_allowed("a.b.pypi.org", &a)); // deep subdomain
        assert!(host_allowed("PyPI.ORG", &a)); // case-insensitive
        assert!(host_allowed("pypi.org.", &a)); // trailing dot
        assert!(host_allowed("files.pythonhosted.org", &a));
    }

    #[test]
    fn host_allowed_rejects_lookalikes_and_suffix_tricks() {
        let a = allow(&["pypi.org"]);
        assert!(!host_allowed("evilpypi.org", &a)); // no boundary dot
        assert!(!host_allowed("pypi.org.evil.com", &a)); // suffix attack
        assert!(!host_allowed("notpypi.org", &a));
        assert!(!host_allowed("pypi.org.evil", &a));
        assert!(!host_allowed("xpypi.org", &a));
        assert!(!host_allowed("", &a));
        assert!(!host_allowed("1.2.3.4", &a)); // an IP literal never matches a domain
        assert!(!host_allowed("org", &a)); // parent of the entry is NOT allowed
    }

    #[test]
    fn empty_or_dotted_allowlist_entries_never_match() {
        assert!(!host_allowed("pypi.org", &allow(&[""])));
        assert!(!host_allowed("pypi.org", &allow(&["."])));
        assert!(!host_allowed("anything.com", &allow(&[])));
    }

    #[test]
    fn parse_connect_host_and_port() {
        assert_eq!(
            parse_connect_host("CONNECT pypi.org:443 HTTP/1.1"),
            Some("pypi.org".into())
        );
        assert_eq!(connect_port("CONNECT pypi.org:443 HTTP/1.1"), Some(443));
        assert_eq!(
            parse_connect_host("CONNECT evil.com:8080 HTTP/1.1"),
            Some("evil.com".into())
        );
        assert_eq!(connect_port("CONNECT evil.com:8080 HTTP/1.1"), Some(8080));
        // IPv6 literal is bracket-stripped so it can't masquerade as a domain.
        assert_eq!(
            parse_connect_host("CONNECT [2606:4700::1]:443 HTTP/1.1"),
            Some("2606:4700::1".into())
        );
        assert_eq!(parse_connect_host("GET / HTTP/1.1"), None);
        assert_eq!(parse_connect_host("CONNECT"), None);
    }

    #[test]
    fn ssrf_guard_rejects_host_local_ips() {
        use std::net::IpAddr;
        let bad = [
            "127.0.0.1",
            "127.5.5.5",
            "169.254.169.254", // cloud metadata
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1", // multicast
            "::1",
            "fe80::1",                // link-local
            "fc00::1",                // ULA
            "fd12::34",               // ULA
            "::ffff:127.0.0.1",       // IPv4-mapped loopback (must not smuggle past V6 checks)
            "::ffff:169.254.169.254", // IPv4-mapped cloud metadata
            "::ffff:10.0.0.1",        // IPv4-mapped RFC-1918
            "100.64.0.1",             // CGNAT (RFC 6598)
            "100.127.255.255",        // CGNAT upper edge
            "192.0.0.1",              // IETF protocol assignments
            "198.18.0.1",             // benchmarking
            "198.19.255.255",         // benchmarking upper edge
            "240.0.0.1",              // class E reserved (240.0.0.0/4)
            "255.255.255.254",        // class E upper (broadcast itself caught by is_broadcast)
            "168.63.129.16",
            "::ffff:168.63.129.16",
            "64:ff9b::a9fe:a9fe", // cloud metadata through a NAT64
            "64:ff9b:1::a00:1",   // RFC-1918 through a local one
            "2002:7f00:1::",      // loopback through 6to4
        ];
        for s in bad {
            assert!(
                !ip_is_public(s.parse::<IpAddr>().unwrap()),
                "{s} must be refused"
            );
        }
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.215.14",
            "2606:4700:4700::1111",
            "64:ff9b::101:101", // a public host through a NAT64
            "100.63.255.255",   // just below CGNAT - public
            "100.128.0.1",      // just above CGNAT - public
        ] {
            assert!(
                ip_is_public(s.parse::<IpAddr>().unwrap()),
                "{s} must be allowed"
            );
        }
    }

    #[test]
    fn only_http_https_ports_tunnel() {
        assert!(port_allowed(443));
        assert!(port_allowed(80));
        for p in [22u16, 25, 6379, 3306, 8080, 0, 1] {
            assert!(!port_allowed(p), "port {p} must be refused");
        }
    }
    /// A BARE LF IN THE REQUEST HEAD IS REFUSED, AND STRICT CRLF IS NOT.
    ///
    /// This is the smuggling defence, and until now nothing reached it: the check sat inline in a
    /// function that takes a socket. A mutation sweep flipped its comparison and all 920 tests
    /// stayed green - the inverted form accepts the smuggled request and rejects the well-formed
    /// one, which is the worst possible pair of answers.
    ///
    /// Both directions are asserted, because a predicate that always says "bare LF" would also stop
    /// smuggling, by stopping everything.
    #[test]
    fn a_bare_lf_is_refused_and_strict_crlf_is_not() {
        // WELL-FORMED: every LF preceded by CR. Must NOT be flagged.
        assert!(!has_bare_lf(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"));
        assert!(!has_bare_lf(b""));
        assert!(!has_bare_lf(b"no newline at all"));
        assert!(!has_bare_lf(b"\r\n"));

        // THE ATTACK: a first line ending in a lone LF, carrying a second Host the upstream would
        // split on and honour.
        assert!(has_bare_lf(
            b"GET / HTTP/1.1\nHost: allowed.example\r\nHost: evil.example\r\n\r\n"
        ));
        // A bare LF anywhere else in the head is equally a split point upstream.
        assert!(has_bare_lf(b"GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n"));
        // A LEADING LF: index 0 has no predecessor to be a CR, and the `i == 0` arm is exactly the
        // place an off-by-one would hide.
        assert!(has_bare_lf(b"\nGET / HTTP/1.1\r\n"));
        // A lone CR is not an LF and is not this check's business.
        assert!(!has_bare_lf(b"GET / HTTP/1.1\rHost: a\r\n"));
        // CR LF LF: the second LF is preceded by an LF, not a CR.
        assert!(has_bare_lf(b"a\r\n\nb"));
    }

    #[test]
    fn parse_http_host_absolute_uri_then_header() {
        assert_eq!(
            parse_http_host("GET http://pypi.org/simple/ HTTP/1.1", ""),
            Some("pypi.org".into())
        );
        assert_eq!(
            parse_http_host("GET http://pypi.org:8080/x HTTP/1.1", ""),
            Some("pypi.org".into())
        );
        // origin-form request → fall back to the Host header
        assert_eq!(
            parse_http_host("GET /simple/ HTTP/1.1", "Host: files.pypi.org\r\n"),
            Some("files.pypi.org".into())
        );
        assert_eq!(parse_http_host("GET /x HTTP/1.1", "X-Foo: bar\r\n"), None);
    }

    #[test]
    fn decision_uses_request_target_not_a_spoofable_host_header() {
        // The allowlist decision must key on the ACTUAL connection target, never a `Host:` header a
        // client can set freely.
        // HTTPS: the CONNECT authority is the target; a `Host: evil.com` header is irrelevant because
        // `parse_connect_host` reads only the request LINE.
        assert_eq!(
            parse_connect_host("CONNECT allowed.com:443 HTTP/1.1"),
            Some("allowed.com".into())
        );
        // Plain HTTP: absolute-form request-target wins over the Host header, so a proxied
        // `GET http://evil.com/` with `Host: allowed.com` is vetted as evil.com (and refused), not
        // laundered through the header.
        assert_eq!(
            parse_http_host("GET http://evil.com/ HTTP/1.1", "Host: allowed.com\r\n"),
            Some("evil.com".into())
        );
        // The dual: an absolute-form to an allowed host isn't fooled by a Host header naming another.
        assert_eq!(
            parse_http_host("GET http://allowed.com/ HTTP/1.1", "Host: evil.com\r\n"),
            Some("allowed.com".into())
        );
    }

    #[test]
    fn a_port_scope_only_takes_ports_away() {
        let ip = |s: &str| {
            s.parse::<std::net::IpAddr>()
                .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]))
        };
        let pol = EgressPolicy::parse(&["1.1.1.1@443".into(), "pypi.org".into()], &["*@25".into()])
            .unwrap_or_default();
        assert!(
            pol.name_permitted("1.1.1.1", 443),
            "the scoped port is open"
        );
        assert!(
            !pol.name_permitted("1.1.1.1", 80),
            "another port of the same address is not"
        );
        assert!(pol.name_permitted("pypi.org", 443));
        assert!(!pol.address_permitted(ip("8.8.8.8"), true, 25));
        assert_eq!(
            pol.to_csv(),
            ("pypi.org,1.1.1.1/32@443".to_string(), "*@25".to_string()),
            "the lists read back as they are written"
        );
        assert!(
            EgressPolicy::parse(&["example.com@443".into()], &[]).is_err(),
            "a domain takes no port scope"
        );
        assert!(EgressPolicy::parse(&["1.1.1.1@0".into()], &[]).is_err());
        let ports_only = EgressPolicy::parse(&["*@443".into()], &[]).unwrap_or_default();
        assert!(ports_only.name_permitted("example.com", 443));
        assert!(!ports_only.name_permitted("example.com", 80));
    }

    #[test]
    fn valid_allow_entry_is_strict_ldh() {
        for ok in [
            "pypi.org",
            "files.pythonhosted.org",
            "a-b.example.com",
            "EXAMPLE.com",
            "pypi.org.",
        ] {
            assert!(valid_allow_entry(ok), "{ok} should be valid");
        }
        for bad in [
            "a.com,b.com", // comma would corrupt the CSV argv
            "a com",       // space
            "a.com b.com",
            "-lead.com",  // label starts with hyphen
            "trail-.com", // label ends with hyphen
            "a..com",     // empty label
            "",
            "e\nvil.com", // internal control char
            "e\tvil.com",
            "e vil.com", // internal space
        ] {
            assert!(!valid_allow_entry(bad), "{bad:?} should be refused");
        }

        // ── THE LENGTH BOUNDARIES, which nothing asserted ────────────────────────────────────
        //
        // A mutation sweep turned `e.len() > 253` into `>= 253` and every test above stayed green:
        // the character-class rules were covered and not one length was. 253 is the FQDN limit and
        // 63 the label limit, and this is a length check on a name that arrives from outside, so an
        // off-by-one here is the same class as the two security controls the same sweep found
        // uncovered in this file.
        //
        // Both sides of both boundaries, because a check that refuses everything would satisfy a
        // one-sided assertion.
        let label = |n: usize| "a".repeat(n);
        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 exactly.
        let at_253 = format!("{}.{}.{}.{}", label(63), label(63), label(63), label(61));
        assert_eq!(at_253.len(), 253, "the fixture must sit ON the boundary");
        assert!(
            valid_allow_entry(&at_253),
            "253 characters is the limit, not past it"
        );

        let past_253 = format!("{}.{}.{}.{}", label(63), label(63), label(63), label(62));
        assert_eq!(past_253.len(), 254);
        assert!(
            !valid_allow_entry(&past_253),
            "254 characters is past the limit"
        );

        // The LABEL limit, isolated from the total: both of these are far below 253 overall, so only
        // the per-label rule can decide them.
        assert!(
            valid_allow_entry(&label(63)),
            "a 63-character label is the limit"
        );
        assert!(
            !valid_allow_entry(&label(64)),
            "a 64-character label is past it"
        );
        assert!(
            valid_allow_entry(&format!("{}.example.com", label(63))),
            "a 63-character label inside a longer name is still fine"
        );
        assert!(!valid_allow_entry(&format!("{}.example.com", label(64))));

        // The trailing dot is trimmed BEFORE the length is measured, so a 253-name with one is still
        // 253. Without this a reader could not tell which of the two orders the code uses.
        assert!(valid_allow_entry(&format!("{at_253}.")));
    }

    #[test]
    fn origin_form_is_what_the_origin_is_sent() {
        let h = |s: &str| origin_form(s.as_bytes());
        assert_eq!(
            h("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec()
        );
        assert_eq!(
            h("GET http://example.com HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            "an empty path is /"
        );
        assert_eq!(
            h("POST HTTP://User@Example.com:8080/a/b?x=1#frag HTTP/1.0\r\nHost: x\r\n\r\nbody"),
            b"POST /a/b?x=1 HTTP/1.0\r\nHost: x\r\n\r\nbody".to_vec(),
            "scheme in any case, userinfo and port dropped, fragment never sent, the rest as it came"
        );
        assert_eq!(
            h("GET http://example.com?q=2 HTTP/1.1\r\n\r\n"),
            b"GET /?q=2 HTTP/1.1\r\n\r\n".to_vec()
        );
        assert_eq!(
            h("GET /already HTTP/1.1\r\n\r\n"),
            b"GET /already HTTP/1.1\r\n\r\n".to_vec(),
            "origin form is left alone"
        );
        assert_eq!(
            h("GET http://example.com/ HTTP/1.1\nHost: a\n\n"),
            b"GET / HTTP/1.1\nHost: a\n\n".to_vec(),
            "a bare LF line end is kept"
        );
        assert_eq!(h("garbage"), b"garbage".to_vec());
    }

    #[test]
    fn http_target_port_parses_authority_port() {
        assert_eq!(http_target_port("GET http://pypi.org/ HTTP/1.1"), 80); // no port → 80
        assert_eq!(http_target_port("GET http://pypi.org:443/x HTTP/1.1"), 443);
        assert_eq!(
            http_target_port("GET http://pypi.org:8080/x HTTP/1.1"),
            8080
        ); // → port_allowed refuses
        assert_eq!(
            http_target_port("GET http://user@pypi.org:80/x HTTP/1.1"),
            80
        ); // userinfo-aware
        assert_eq!(http_target_port("GET /origin-form HTTP/1.1"), 80); // no absolute-URI → 80
    }

    #[test]
    fn userinfo_in_authority_is_stripped_so_vet_equals_dial() {
        // RFC 3986 authority is `[userinfo@]host[:port]`; the host is what follows the LAST '@'. Without
        // stripping, the vetted string would differ from the host a resolver dials.
        // Benign: userinfo before the real (allowed) host.
        assert_eq!(
            parse_http_host("GET http://user:pw@allowed.com/ HTTP/1.1", ""),
            Some("allowed.com".into())
        );
        // THE BYPASS (now closed): an allowlisted-looking userinfo in front of the REAL host. Must vet
        // `evil.com` (the RFC host), not `allowed.com` (the userinfo), so the allowlist refuses it.
        assert_eq!(
            parse_http_host("GET http://allowed.com@evil.com/ HTTP/1.1", ""),
            Some("evil.com".into())
        );
        // Same via CONNECT authority + with a port; last '@' wins even if userinfo contains one.
        assert_eq!(
            host_of_authority("a@b@evil.com:443"),
            Some("evil.com".into())
        );
        assert_eq!(
            host_of_authority("user@[2606:4700::1]:443"),
            Some("2606:4700::1".into())
        );
    }
}

#[cfg(test)]
mod transparent_tests {
    use super::*;

    /// A REAL ClientHello (OpenSSL 3's `s_client -servername example.com`, captured), its SNI read;
    /// every prefix of it is incomplete (`None`), the case a client's first segment is.
    #[test]
    fn the_sni_of_a_real_client_hello_is_read_and_a_prefix_is_not() {
        let hello = include_bytes!("testdata/clienthello-example.com.bin");
        assert_eq!(tls_sni(hello).as_deref(), Some("example.com"));
        for n in [0, 4, 5, 40, hello.len() - 1] {
            assert_eq!(tls_sni(&hello[..n]), None, "{n} bytes");
        }
        // Not a handshake record at all, and decided as soon as the first byte says so.
        assert_eq!(tls_sni(b"GET / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(tls_sni_state(b"G"), Some(None));
        // Incomplete is not "no name"; complete without the extension is.
        assert_eq!(tls_sni_state(&hello[..40]), None);
        assert_eq!(tls_sni_state(hello), Some(Some("example.com".to_string())));
        let bare = include_bytes!("testdata/clienthello-no-sni.bin");
        assert_eq!(
            tls_sni_state(bare),
            Some(None),
            "a whole ClientHello with no name ends at once"
        );
    }

    #[test]
    fn the_http_host_is_read_without_its_port_and_only_once_the_head_is_complete() {
        assert_eq!(
            http_host(b"GET / HTTP/1.1\r\nHost: Example.com:8080\r\nA: b\r\n\r\n").as_deref(),
            Some("example.com")
        );
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: example.com\r\n"), None);
        assert_eq!(
            http_host(b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n"),
            None,
            "not a host name"
        );
    }

    /// Every `A` is the egress address; an `AAAA` is an empty NOERROR; a response is no question.
    #[test]
    fn the_name_server_answers_every_a_with_the_egress_address() {
        // id 0x1234, RD, one question: example.com A IN
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x07example\x03com\x00");
        q.extend_from_slice(&[0, 1, 0, 1]);
        let r = dns_answer(&q).expect("an answer");
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(r[3] & 0x0f, 0, "NOERROR");
        assert_eq!(&r[6..8], &[0, 1], "one answer");
        assert!(r.ends_with(&kern_isolation::nft::EGRESS_ADDR));
        let mut aaaa = q.clone();
        let n = aaaa.len();
        aaaa[n - 3] = 28;
        let r = dns_answer(&aaaa).expect("an answer");
        assert_eq!(&r[6..8], &[0, 0], "no AAAA answer");
        let mut resp = q.clone();
        resp[2] |= 0x80;
        assert_eq!(dns_answer(&resp), None);
        assert_eq!(dns_answer(&q[..10]), None);
    }
}

#[cfg(test)]
mod transparent_relay_tests {
    use super::*;

    /// The upstream is told to close after one answer, whatever the client asked; a WebSocket
    /// upgrade keeps its headers.
    #[test]
    fn a_forwarded_head_closes_after_one_answer() {
        let h = b"GET http://a/ HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nKeep-Alive: 5\r\nX: y\r\n\r\n";
        let out = String::from_utf8(with_connection_close(h)).unwrap_or_default();
        assert_eq!(
            out,
            "GET http://a/ HTTP/1.1\r\nHost: a\r\nX: y\r\nConnection: close\r\n\r\n"
        );
        let ws = b"GET http://a/ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        assert_eq!(with_connection_close(ws), ws.to_vec());
    }

    /// Port 80's request reaches the proxy in absolute form; an authority or asterisk target, or a
    /// line with more than three parts, is no request.
    #[test]
    fn a_transparent_request_is_put_in_absolute_form() {
        let got = absolute_form(b"GET /x?y HTTP/1.1\r\nHost: a.com\r\n\r\nBODY", "a.com");
        assert_eq!(
            got.as_deref(),
            Some(&b"GET http://a.com/x?y HTTP/1.1\r\nHost: a.com\r\n\r\nBODY"[..])
        );
        let kept = absolute_form(
            b"GET http://b.com/ HTTP/1.1\r\nHost: a.com\r\n\r\n",
            "a.com",
        );
        assert!(
            kept.is_some_and(|k| k.starts_with(b"GET http://b.com/ ")),
            "left for the proxy's one-host check"
        );
        for bad in [
            &b"CONNECT a.com:80 HTTP/1.1\r\n\r\n"[..],
            b"OPTIONS * HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1 x\r\n\r\n",
        ] {
            assert!(absolute_form(bad, "a.com").is_none());
        }
    }
}
