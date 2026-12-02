//! `kern port-forward <box> [LOCAL:]BOX_PORT...`: a port of a RUNNING box on this machine's loopback,
//! with nothing published when the box started and nothing restarted, as `kubectl port-forward`
//! reaches a pod. It runs in the foreground until Ctrl-C or until the box ends.
//!
//! Every connection is opened INTO the box's network namespace (`kern_isolation::connect_in_box`,
//! through the single-threaded `__osb-connect` helper), so the box needs no route to the host and
//! the host no route to the box. Only this user's programs (and root's) are let through: the owner
//! of a connecting loopback socket is read from the kernel's table, because a port on loopback is
//! reachable by every user of the machine.

use crate::error::Error;
use crate::registry;
use std::io::Write;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// One `[LOCAL:]BOX_PORT`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Spec {
    /// 0: a free port, printed.
    pub local: u16,
    pub remote: u16,
}

fn port(v: &str, what: &str) -> Result<u16, String> {
    v.parse::<u16>()
        .map_err(|_| format!("port-forward: {what} {v:?} is not a port"))
}

/// `8080` (a free local port), `9000:8080`, `:8080` (a free local port too).
pub(crate) fn parse_spec(v: &str) -> Result<Spec, String> {
    let (local, remote) = match v.split_once(':') {
        Some((l, r)) => (
            if l.is_empty() {
                0
            } else {
                port(l, "local port")?
            },
            port(r, "box port")?,
        ),
        None => (0, port(v, "box port")?),
    };
    if remote == 0 {
        return Err("port-forward: the box port must not be 0".into());
    }
    Ok(Spec { local, remote })
}

/// The box's PID 1 and supervisor, or why there are none.
fn box_pids(name: &str) -> Result<(i32, i32), Error> {
    let inst = registry::find_ref(name)
        .ok_or_else(|| Error::NotRunning(format!("no running box named '{name}'")))?;
    let pid1 = match inst.live_pid1() {
        Some(p) => p,
        None => registry::box_init_under(inst.pid).ok_or_else(|| {
            Error::Sandbox(format!("could not locate the main process of box '{name}'"))
        })?,
    };
    Ok((pid1, inst.pid))
}

/// Copy both ways until either side ends.
fn pump(client: TcpStream, up: TcpStream) {
    let (Ok(mut c2), Ok(mut u2)) = (client.try_clone(), up.try_clone()) else {
        return;
    };
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut u2, &mut c2);
        let _ = c2.shutdown(Shutdown::Write);
    });
    let (mut c, mut u) = (client, up);
    let _ = std::io::copy(&mut c, &mut u);
    let _ = u.shutdown(Shutdown::Write);
    let _ = t.join();
}

fn serve(
    listener: TcpListener,
    name: Arc<str>,
    remote: u16,
    helper: Arc<std::path::PathBuf>,
    stop: Arc<AtomicBool>,
) {
    // SAFETY: geteuid takes nothing and cannot fail.
    let me = unsafe { libc::geteuid() };
    for conn in listener.incoming() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Ok(client) = conn else { continue };
        let allowed = match (client.peer_addr(), client.local_addr()) {
            (Ok(p), Ok(l)) => {
                kern_isolation::loopback_peer_uid(p, l).is_some_and(|u| u == me || u == 0)
            }
            _ => false,
        };
        if !allowed {
            let _ = client.shutdown(Shutdown::Both);
            continue;
        }
        let (name, helper) = (Arc::clone(&name), Arc::clone(&helper));
        let _ = std::thread::Builder::new()
            .name("port-forward".into())
            .spawn(move || {
                let up = box_pids(&name)
                    .map_err(|e| e.to_string())
                    .and_then(|(p1, sup)| {
                        kern_isolation::connect_in_box_via_helper(&helper, p1, sup, remote)
                            .map_err(|e| e.to_string())
                    });
                match up {
                    Ok(up) => {
                        let _ = up.set_nodelay(true);
                        let _ = client.set_nodelay(true);
                        pump(client, up);
                    }
                    Err(e) => {
                        eprintln!("kern: port-forward: {name}:{remote}: {e}");
                        let _ = client.shutdown(Shutdown::Both);
                    }
                }
            });
    }
}

/// `http://<addr>` for a listening address, with an unspecified one shown as loopback.
fn link_of(a: std::net::SocketAddr) -> String {
    let ip = match a.ip() {
        std::net::IpAddr::V4(v) if v.is_unspecified() => {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        }
        std::net::IpAddr::V6(v) if v.is_unspecified() => {
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        }
        ip => ip,
    };
    format!("http://{}", std::net::SocketAddr::new(ip, a.port()))
}

/// `kern port-forward <box> [--address A] [LOCAL:]BOX_PORT...`.
pub(crate) fn port_forward(name: &str, address: &str, specs: &[String]) -> Result<(), Error> {
    if specs.is_empty() {
        return Err(Error::Usage(
            "port-forward <box> [--address ADDR] [LOCAL:]BOX_PORT...",
        ));
    }
    let specs: Vec<Spec> = specs
        .iter()
        .map(|s| parse_spec(s))
        .collect::<Result<_, _>>()
        .map_err(Error::Cli)?;
    let ip: std::net::IpAddr = address.parse().map_err(|_| {
        Error::Cli(format!(
            "port-forward: --address {address:?} is not an IP address"
        ))
    })?;
    // LOOPBACK ONLY. The forward lets in this user's processes alone, told by the owner of the
    // connecting socket; on another of the host's addresses every box of the user reaches the
    // listener through its NAT as the user, and a remote machine is refused anyway. MEASURED with
    // `--address 0.0.0.0`: another box read the forwarded box's page.
    if !kern_isolation::is_loopback_ip(ip) {
        return Err(Error::Cli(format!(
            "port-forward: --address {address} is not a loopback address; the forward is for this \
             user's programs on this machine, so it listens on 127.0.0.1 or ::1 (`kern run -p` \
             publishes a port on another address)"
        )));
    }
    // The box must be there now; each connection looks it up again, so a restart is followed.
    box_pids(name)?;
    let helper =
        Arc::new(std::env::current_exe().map_err(|e| {
            Error::Cli(format!("port-forward: cannot name kern's own binary: {e}"))
        })?);
    let stop = Arc::new(AtomicBool::new(false));
    let name: Arc<str> = Arc::from(name);
    let mut out = std::io::stdout();
    let mut bound = Vec::new();
    for s in &specs {
        let l = TcpListener::bind((ip, s.local)).map_err(|e| {
            Error::Cli(format!(
                "port-forward: cannot listen on {}: {e}",
                std::net::SocketAddr::new(ip, s.local)
            ))
        })?;
        let local = l.local_addr().map_err(|e| Error::Cli(e.to_string()))?;
        bound.push((l, s.remote, local));
    }
    // EVERY PORT IS BOUND BEFORE ANY LINK IS PRINTED: a later port already in use used to fail the
    // command after the first link had been printed, a link to a listener that was then closed
    // (MEASURED with `18080:8000 18081:8001` and 18081 taken).
    for (_, remote, local) in &bound {
        // A LINK a terminal makes clickable (an address without the scheme is not), opened on this
        // machine: an unspecified listen address is shown as loopback, which it also serves.
        let _ = writeln!(out, "Forwarding {} -> {}:{}", link_of(*local), name, remote);
    }
    let _ = writeln!(out, "Ctrl-C to stop; it also ends with the box.");
    let _ = out.flush();
    let mut wakers = Vec::new();
    for (l, remote, local) in bound {
        let (n, h, st) = (Arc::clone(&name), Arc::clone(&helper), Arc::clone(&stop));
        std::thread::Builder::new()
            .name("port-forward-accept".into())
            .spawn(move || serve(l, n, remote, h, st))
            .map_err(|e| Error::Cli(format!("port-forward: {e}")))?;
        wakers.push(local);
    }
    // The box ending ends the forward: checked once a second, from the registry kern keeps.
    while box_pids(&name).is_ok() {
        std::thread::sleep(Duration::from_secs(1));
    }
    stop.store(true, Ordering::Release);
    for a in wakers {
        let _ = TcpStream::connect_timeout(&a, Duration::from_millis(200));
    }
    eprintln!("kern: port-forward: box '{name}' is no longer running");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_printed_address_is_a_link_opened_locally() {
        assert_eq!(
            link_of("127.0.0.1:9443".parse().unwrap()),
            "http://127.0.0.1:9443"
        );
        assert_eq!(
            link_of("0.0.0.0:9443".parse().unwrap()),
            "http://127.0.0.1:9443"
        );
        assert_eq!(link_of("[::]:80".parse().unwrap()), "http://[::1]:80");
        assert_eq!(
            link_of("192.168.1.5:80".parse().unwrap()),
            "http://192.168.1.5:80"
        );
    }

    #[test]
    fn specs_read_like_kubectl() {
        assert_eq!(
            parse_spec("8080").unwrap(),
            Spec {
                local: 0,
                remote: 8080
            }
        );
        assert_eq!(
            parse_spec("9000:80").unwrap(),
            Spec {
                local: 9000,
                remote: 80
            }
        );
        assert_eq!(
            parse_spec(":80").unwrap(),
            Spec {
                local: 0,
                remote: 80
            }
        );
        assert!(parse_spec("0").is_err());
        assert!(parse_spec("x:80").is_err());
        assert!(parse_spec("80:").is_err());
        assert!(parse_spec("70000").is_err());
    }
}
