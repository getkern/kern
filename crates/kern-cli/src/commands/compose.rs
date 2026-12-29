//! `kern compose …`: the orchestration verb.
//!
//! Parsing lives in the CLI-free `kern-compose` crate (so it can be fuzzed in isolation); what is
//! here is the orchestration that turns a parsed file into boxes, a pod and a dependency order.
//! Split out of `commands/mod.rs` for size; the box lifecycle it drives stays in the parent.

use super::*;

/// The `up|down|…` fragment both help sites print, built from [`COMPOSE_VERBS`] so it cannot drift.
pub fn compose_verbs_help() -> String {
    COMPOSE_VERBS
        .iter()
        .map(|(v, _)| *v)
        .collect::<Vec<_>>()
        .join("|")
}

/// Rewrite every box's `name` to its BOX name and every `depends_on` edge with it, returning the
/// service-to-box map so the caller can resolve command-line selectors through the same table.
///
/// ## What it decides
///
/// Docker names a container `<project>-<service>`; kern used the bare service name, and box names
/// are global, so two projects that both have a `db` could not coexist. The rename happens once,
/// right after parsing, and everything downstream - topological order, conditional waits, exit
/// sidecars, health lookups, liveness - works on one consistent set of names without knowing about
/// projects at all.
///
/// A `container_name:` wins over the scoped form, so `docker exec <name>` ports 1:1 to
/// `kern exec <name>`. It does NOT change what peers resolve: the bare service name is pushed onto
/// `net_aliases` here and registered in the pod's `/etc/hosts` at bring-up.
///
/// ## Why it is its own function
///
/// It was inline in `compose`, which meant the naming contract - the one a field report got wrong,
/// and acted on by editing a working file - could not be asserted without starting a stack. Every
/// claim in the paragraph above is now a case in this module's tests.
/// The descriptor number the gate's read end is pinned to in the box process.
///
/// HIGH AND FIXED. kern's own setup opens descriptors from the bottom of the table and marks them
/// `CLOEXEC`, so anything it hands out is recycled well below this; 900 sits above every one of them
/// and below the 1024 that `shed_inherited_fds_keeping` sweeps, which is what lets that sweep keep
/// exactly this descriptor and close the rest.
const GATE_FD: libc::c_int = 900;

/// The wiring every sentence about `networks:`, `network_mode: service:` and the shared loopback
/// describes, decided ONCE: they were chosen in five places with three different rules, and a
/// `start` on a stack running without a pod was told about a bridge while it ran on relays.
/// `already_without_pod`: some service of this stack is up with no pod, which `start` keeps.
fn stack_mode(
    no_pod: bool,
    want_bridge: bool,
    already_without_pod: bool,
) -> crate::compose::StackNet {
    if no_pod || already_without_pod {
        crate::compose::StackNet::PerService
    } else if want_bridge {
        crate::compose::StackNet::Bridged
    } else {
        crate::compose::StackNet::Pod
    }
}

/// `(network, cidr)` for each bridge of a stack with one per network, in bridge order.
type BridgeNets = Vec<(String, String)>;

/// The networks of a stack that gets ONE BRIDGE PER NETWORK, with the subnet each is built on, in
/// name order (the order decides the bridge numbers, `kbr0` onwards, so it must not depend on the
/// order services happen to be written in). Returns the notes the reader is owed alongside.
///
/// THE FILE'S OWN SUBNET WHERE IT DECLARED ONE, so an `ipv4_address:` on that network is the
/// address the service answers on. A declared subnet kern cannot build a bridge on, or one that
/// overlaps a network already placed, is replaced by kern's own and SAID, because silently moving a
/// network moves every address a peer may hard-code. Networks with no declaration take
/// `10.89.<n>.0/24`, skipping any that overlap one already placed.
/// Whether a service's network is the stack's: every service but one with its own `network_mode`
/// (`host`, `none`), which stays out of the pod and off its bridges. THE ONE STATEMENT of that rule,
/// read by the pod decision, the bridges, the join and the one-offs.
pub(crate) fn in_pod_network(b: &crate::compose::ComposeBox) -> bool {
    !b.net && !b.net_none
}

fn stack_bridge_networks(
    boxes: &[crate::compose::ComposeBox],
) -> Result<(BridgeNets, Vec<String>), Error> {
    let mut names: Vec<String> = boxes
        .iter()
        .filter(|b| in_pod_network(b))
        .flat_map(|b| crate::nopod::effective_networks(&b.networks))
        .collect();
    names.sort_unstable();
    names.dedup();
    let declared = |n: &str| -> Option<String> {
        boxes.iter().find_map(|b| {
            b.net_subnets
                .iter()
                .find(|(name, _)| name == n)
                .map(|(_, c)| c.clone())
        })
    };
    // (network base, prefix) of every network placed so far.
    let span = |cidr: &str| -> Option<(u32, u8)> {
        let (gw, mask, prefix) = kern_isolation::pod_bridge_parts(cidr)?;
        Some((u32::from(gw) & u32::from(mask), prefix))
    };
    let mut placed: Vec<(u32, u8)> = Vec::new();
    // Free: overlapping no network already placed, compared under the wider of the two masks.
    let free = |placed: &[(u32, u8)], sp: (u32, u8)| {
        placed.iter().all(|p| {
            let mask = u32::from(kern_isolation::mask_of(p.1.min(sp.1)));
            p.0 & mask != sp.0 & mask
        })
    };
    let mut out: Vec<(String, String)> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut next = 0u32;
    for n in names {
        let wanted = declared(&n);
        let usable = wanted
            .as_deref()
            .and_then(|c| span(c).map(|sp| (c.to_string(), sp)))
            .filter(|(_, sp)| free(&placed, *sp));
        let (cidr, sp) = match usable {
            Some(found) => found,
            None => {
                let generated = loop {
                    if next > 255 {
                        return Err(Error::Compose(
                            "this stack has more networks than kern can give a bridge each (256)"
                                .to_string(),
                        ));
                    }
                    let c = format!("10.89.{next}.0/24");
                    next += 1;
                    if let Some(sp) = span(&c).filter(|sp| free(&placed, *sp)) {
                        break (c, sp);
                    }
                };
                if let Some(w) = wanted {
                    notes.push(format!(
                        "network '{n}' declares {w}, which kern cannot build a bridge on here \
                         (not an IPv4 network with a prefix between 8 and 30, or it overlaps \
                         another network of this stack), so it is built on {} and an \
                         `ipv4_address:` from {w} is not the address a peer reaches",
                        generated.0
                    ));
                }
                generated
            }
        };
        placed.push(sp);
        out.push((n, cidr));
    }
    Ok((out, notes))
}

/// What `config` prints, as `docker compose config` prints it: every file through the parser's
/// front end, merged, normalised and emitted by `kern_compose::canon`, or one of the views its
/// flags ask for. The project name is the one this run uses; the directory is the first file's,
/// absolute as Go's `filepath.Abs` makes it (no link is resolved). `services` narrows the project
/// to those and what they depend on, as `config SERVICE...` does.
fn render_config(
    files: &[String],
    dotenv: &crate::compose::DotEnv,
    pod: &str,
    flags: &crate::commands::ConfigFlags,
    format: Option<&str>,
    volumes_view: bool,
    services: &[String],
) -> Result<String, Error> {
    use crate::compose::canon;
    let json = match format {
        None | Some("yaml") => false,
        Some("json") => true,
        Some(other) => {
            return Err(Error::Compose(format!("unsupported format {other:?}")));
        }
    };
    let interpolate = !flags.no_interpolate;
    let mut vals = Vec::with_capacity(files.len());
    let mut texts = Vec::with_capacity(files.len());
    // A `!reset` or `!override` in file N removes its key from what files 0..N built, as `up`
    // reads them (see `merge_tag_keys`): without this, `config` printed the base's ports beside an
    // override's `ports: !override [...]` that `up` had replaced them with.
    let tagged: Vec<Vec<(String, String)>> = files
        .iter()
        .map(|f| {
            let text = read_compose_file(std::path::Path::new(f))
                .map_err(|e| Error::Compose(format!("reading {f}: {e}")))?;
            crate::compose::merge_tag_keys(&text).map_err(Error::Compose)
        })
        .collect::<Result<_, _>>()?;
    for (i, f) in files.iter().enumerate() {
        let later: Vec<(String, String)> = tagged.get(i + 1..).unwrap_or_default().concat();
        crate::compose::with_dropped_merge_keys(&later, || {
            load_config_file(
                std::path::Path::new(f),
                dotenv,
                0,
                interpolate,
                &mut vals,
                &mut texts,
            )
        })?;
    }
    let lines = |v: Vec<String>| -> String { v.into_iter().map(|l| format!("{l}\n")).collect() };
    if flags.variables {
        return Ok(canon::variables_table(&canon::extract_variables(&texts)));
    }
    if flags.profiles {
        return Ok(lines(canon::view_profiles(&vals)));
    }
    if flags.environment {
        // The environment interpolation reads: the process's, the `.env` under it, and the project
        // name compose-go adds. Docker's CLI also has its own plugin variables in its environment,
        // which kern does not.
        let mut env: Vec<(String, String)> = crate::global_env_all()
            .into_iter()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect();
        for (k, v) in dotenv.clone().into_pairs() {
            if !env.iter().any(|(ek, _)| *ek == k) {
                env.push((k, v));
            }
        }
        if !env.iter().any(|(k, _)| k == "COMPOSE_PROJECT_NAME") {
            env.push(("COMPOSE_PROJECT_NAME".into(), pod.to_string()));
        }
        env.sort();
        return Ok(lines(
            env.into_iter().map(|(k, v)| format!("{k}={v}")).collect(),
        ));
    }
    let first = files.first().map(String::as_str).unwrap_or(".");
    let dir = std::path::absolute(compose_dir(first))
        .map_err(|e| Error::Compose(format!("the project directory: {e}")))?;
    // `--no-interpolate` prints the model before profiles apply, as Docker does (measured: a
    // service behind an inactive profile is in that output and in no other).
    let profiles: Vec<String> = if flags.no_interpolate {
        vec!["*".to_string()]
    } else {
        crate::global_env_str("COMPOSE_PROFILES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect()
    };
    let env = |k: &str| crate::global_env_str(k).ok();
    let env_file = |p: &std::path::Path| -> Result<Vec<(String, Option<String>)>, String> {
        let text = std::fs::read_to_string(p)
            .map_err(|e| format!("env file {} not found: {e}", p.display()))?;
        Ok(crate::compose::parse_dotenv(&text)
            .into_pairs()
            .into_iter()
            .map(|(k, v)| (k, Some(v)))
            .collect())
    };
    let input = canon::ProjectInput {
        name: pod,
        dir: &dir,
        profiles: &profiles,
        env: &env,
        env_file: &env_file,
        json: json || flags.hash.is_some(),
        prune: !flags.no_interpolate,
    };
    let mut project = canon::project(&vals, &input).map_err(Error::Compose)?;
    if !services.is_empty() {
        project = canon::select_services(project, services).map_err(Error::Compose)?;
    }
    if flags.images {
        return Ok(lines(canon::view_images(&project, pod)));
    }
    if volumes_view {
        return Ok(lines(canon::view_volumes(&project)));
    }
    if flags.networks {
        return Ok(lines(canon::view_networks(&project)));
    }
    if let Some(h) = &flags.hash {
        let mut names: Vec<String> = if h == "*" {
            canon::service_names(&project)
        } else {
            h.split(',').map(|n| n.trim().to_string()).collect()
        };
        names.sort();
        let mut out = String::new();
        for n in names {
            let Some(input) = canon::hash_input(&project, &n) else {
                return Err(Error::Compose(format!("no such service: {n}")));
            };
            out.push_str(&format!("{n} {}\n", sha256_hex(input.as_bytes())?));
        }
        return Ok(out);
    }
    if flags.no_interpolate {
        let sorted = canon::sort_all(project);
        return Ok(if json {
            canon::emit_json(&sorted)
        } else {
            canon::emit(&sorted)
        });
    }
    let escaped = canon::escape_dollars(project);
    Ok(if json {
        canon::emit_json(&escaped)
    } else {
        canon::emit(&escaped)
    })
}

/// The SHA-256 of `bytes` as hex, through coreutils' `sha256sum` as kern-oci computes its digests.
fn sha256_hex(bytes: &[u8]) -> Result<String, Error> {
    use std::io::Write;
    let mut child = std::process::Command::new("sha256sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| Error::Compose(format!("sha256sum: {e}")))?;
    if let Some(mut si) = child.stdin.take() {
        si.write_all(bytes)
            .map_err(|e| Error::Compose(format!("sha256sum: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| Error::Compose(format!("sha256sum: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .next()
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_string)
        .ok_or_else(|| Error::Compose("sha256sum gave no digest".to_string()))
}

/// One compose file for `config`, with what it `include:`s before it: each file's paths resolved
/// against its own directory (`canon::absolutize`), the `include` key itself dropped, as Docker
/// prints a project whose includes are merged in. Bounded in depth, as the parser bounds it.
fn load_config_file(
    path: &std::path::Path,
    dotenv: &crate::compose::DotEnv,
    depth: usize,
    interpolate: bool,
    out: &mut Vec<crate::compose::canon::Val>,
    texts: &mut Vec<String>,
) -> Result<(), Error> {
    use crate::compose::canon::Val;
    if depth > 16 {
        return Err(Error::Compose(format!(
            "include: {} is nested more than 16 files deep",
            path.display()
        )));
    }
    let text = read_compose_file(path)
        .map_err(|e| Error::Compose(format!("reading {}: {e}", path.display())))?;
    let dir = std::path::absolute(compose_dir(&path.to_string_lossy()))
        .map_err(|e| Error::Compose(format!("{}: {e}", path.display())))?;
    let val = crate::compose::config_document(&text, dotenv, Some(&dir), interpolate)
        .map_err(Error::Compose)?;
    texts.push(text);
    let val = crate::compose::canon::absolutize(val, &dir);
    let Val::Map(mut top) = val else {
        out.push(val);
        return Ok(());
    };
    if let Some(pos) = top.iter().position(|(k, _)| k == "include") {
        let (_, inc) = top.remove(pos);
        let entries = match inc {
            Val::Seq(items) => items,
            other => vec![other],
        };
        for e in entries {
            let paths: Vec<String> = match &e {
                Val::Map(_) => match e.get("path") {
                    Some(Val::Seq(ps)) => ps
                        .iter()
                        .filter_map(|p| p.text().map(str::to_string))
                        .collect(),
                    Some(p) => p.text().map(str::to_string).into_iter().collect(),
                    None => Vec::new(),
                },
                other => other.text().map(str::to_string).into_iter().collect(),
            };
            for p in paths {
                let inc_path = if p.starts_with('/') {
                    std::path::PathBuf::from(&p)
                } else {
                    dir.join(&p)
                };
                load_config_file(&inc_path, dotenv, depth + 1, interpolate, out, texts)?;
            }
        }
    }
    out.push(Val::Map(top));
    Ok(())
}

/// The bridge addresses every running box holds, by box name (see `registry::Instance::bridges`).
fn live_bridge_addrs() -> std::collections::HashMap<String, Vec<u32>> {
    crate::registry::list()
        .into_iter()
        .filter(|i| !i.bridges.is_empty())
        .map(|i| {
            let addrs = crate::registry::recorded_bridge_addrs(&i.bridges)
                .into_iter()
                .map(u32::from)
                .collect();
            (i.name, addrs)
        })
        .collect()
}

/// The address plan of a BRIDGE stack, one bridge or one per network: every service gets an
/// address on each bridge network it is on, the file's `ipv4_address:` where it pinned one inside
/// that network, the next free one otherwise.
///
/// ONE ALLOCATOR FOR BOTH SHAPES. The single bridge is the per-network case with one network that
/// every service is on (`one_bridge`); its address is the service's `alias` and nothing per network
/// is recorded. Per network, each address goes into `net_addrs` in the service's own network order
/// (`eth0` is its first network, as Docker numbers a container's interfaces) and `alias` is the
/// first of them, which the code shared with the other wirings reads.
///
/// `live` is what [`live_bridge_addrs`] read: the addresses running boxes hold, which they keep.
/// Passed in so this stays a function of its arguments.
fn bridge_plan(
    boxes: &[crate::compose::ComposeBox],
    nets: &[(String, String)],
    one_bridge: bool,
    live: &std::collections::HashMap<String, Vec<u32>>,
) -> Result<(Vec<crate::nopod::Assigned>, Vec<String>), Error> {
    let services: Vec<crate::nopod::ServiceInput> = boxes
        .iter()
        .map(|b| {
            (
                b.service_name().to_string(),
                b.name.clone(),
                declared_container_ports(b)
                    .iter()
                    .map(|(p, _)| *p)
                    .collect(),
                b.networks.clone(),
                b.net_aliases.clone(),
                b.replica_of.clone(),
            )
        })
        .collect();
    let mut plan = crate::nopod::assign_aliases(&services).map_err(Error::Compose)?;
    // Each service's pinned addresses, parsed once.
    let pins: Vec<Vec<u32>> = plan
        .iter()
        .map(|a| {
            boxes
                .iter()
                .find(|b| b.service_name() == a.service)
                .map(|b| {
                    b.net_ipv4
                        .iter()
                        .filter_map(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                        .map(u32::from)
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();
    // THE ADDRESSES RUNNING BOXES HOLD, pinned BEHIND the file's own pins (see
    // `registry::Instance::bridges` for the duplicate address this closes). A running box keeps its
    // address while the stack around it changes; a recorded address another service pins in the
    // file, or one a second running box also claims (the state the defect left behind), is not
    // pinned, so the plan stays decidable instead of refusing the `up`.
    let file_pinned: std::collections::HashSet<u32> = pins.iter().flatten().copied().collect();
    let mut live_taken: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let alloc_pins: Vec<Vec<u32>> = plan
        .iter()
        .zip(&pins)
        .map(|(a, file)| {
            let mut all = file.clone();
            for v in live.get(&a.box_name).into_iter().flatten() {
                if !file_pinned.contains(v) && live_taken.insert(*v) {
                    all.push(*v);
                }
            }
            all
        })
        .collect();
    for (idx, (net, cidr)) in nets.iter().enumerate() {
        let bridge = u8::try_from(idx).map_err(|_| {
            Error::Compose("more networks than a pod has bridges (256)".to_string())
        })?;
        let (gw, _, prefix) = kern_isolation::pod_bridge_parts(cidr)
            .ok_or_else(|| Error::Compose(format!("'{cidr}' is not a network kern can bridge")))?;
        let members: Vec<usize> = if one_bridge {
            (0..plan.len()).collect()
        } else {
            plan.iter()
                .enumerate()
                .filter(|(_, a)| crate::nopod::effective_networks(&a.networks).contains(net))
                .map(|(i, _)| i)
                .collect()
        };
        let label = if one_bridge {
            format!("the bridge network {cidr}")
        } else {
            format!("network '{net}' ({cidr})")
        };
        for (i, addr) in allocate_on(&members, &alloc_pins, u32::from(gw), prefix, &label)? {
            if one_bridge {
                plan[i].alias = addr;
            } else {
                plan[i].net_addrs.push(crate::nopod::NetAddr {
                    network: net.clone(),
                    addr,
                    bridge,
                    prefix,
                });
            }
        }
    }
    let mut outside: Vec<String> = Vec::new();
    for (a, pinned) in plan.iter_mut().zip(&pins) {
        if !one_bridge {
            let order = crate::nopod::effective_networks(&a.networks);
            a.net_addrs.sort_by_key(|n| {
                order
                    .iter()
                    .position(|x| x == &n.network)
                    .unwrap_or(usize::MAX)
            });
            if let Some(n) = a.net_addrs.first() {
                a.alias = n.addr;
            }
        }
        for v in pinned {
            let taken = a.alias == *v || a.net_addrs.iter().any(|n| n.addr == *v);
            if !taken {
                outside.push(format!("{} at {}", a.service, std::net::Ipv4Addr::from(*v)));
            }
        }
    }
    let mut notes = Vec::new();
    if !outside.is_empty() {
        let shown: Vec<&str> = outside.iter().map(String::as_str).collect();
        notes.push(format!(
            "`ipv4_address:` outside every network the service is on is not taken ({}): the \
             address would not be routable here, so the service answers on the address its \
             network gives it",
            crate::compose::name_list(&shown)
        ));
    }
    Ok((plan, notes))
}

/// The addresses on one bridge network for `members` (indices into the plan, with `pins` their
/// pinned addresses): a pinned one inside the network first, so an allocated address can never
/// take one a later service pinned, then the next free one. `gw` is the bridge's own address,
/// which is never handed out, nor is the broadcast. Two services pinned to one address is the
/// file's error and is refused: the second would silently take the first's traffic.
fn allocate_on(
    members: &[usize],
    pins: &[Vec<u32>],
    gw: u32,
    prefix: u8,
    label: &str,
) -> Result<Vec<(usize, u32)>, Error> {
    let first = gw + 1;
    let last = gw | (!0u32 >> prefix);
    let mut taken: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut out: Vec<(usize, u32)> = Vec::with_capacity(members.len());
    for &i in members {
        let pinned = pins
            .get(i)
            .and_then(|p| p.iter().copied().find(|v| *v >= first && *v < last));
        if let Some(v) = pinned {
            if !taken.insert(v) {
                return Err(Error::Compose(format!(
                    "two services are pinned to {} on {label} with `ipv4_address:`; only one of \
                     them can answer there",
                    std::net::Ipv4Addr::from(v)
                )));
            }
            out.push((i, v));
        }
    }
    let mut next = first;
    for &i in members {
        if out.iter().any(|(j, _)| *j == i) {
            continue;
        }
        while taken.contains(&next) && next < last {
            next += 1;
        }
        if next >= last {
            return Err(Error::Compose(format!(
                "{label} has room for {} services and this stack puts {} on it",
                last - first,
                members.len()
            )));
        }
        taken.insert(next);
        out.push((i, next));
        next += 1;
    }
    Ok(out)
}

/// The network ONE bridge will carry, from the subnets the file declares. Pure: the notes about a
/// file that declares several, or one kern cannot build a bridge on, stay at the bring-up site that
/// owns them. Split out so `config` can answer the `ipv4_address:` question with the same value the
/// bring-up will use instead of a second derivation that can drift from it.
fn bridge_cidr_for<'a>(declared: &[&'a str]) -> &'a str {
    match declared.first() {
        Some(cidr) if kern_isolation::pod_bridge_parts(cidr).is_some() => cidr,
        _ => COMPOSE_BRIDGE_CIDR,
    }
}

/// Give every service the memory ceiling the policy says it gets, and return the sentence that owes
/// the reader, if any.
///
/// TAKES THE POLICY RATHER THAN READING IT, so the whole rule can be asserted without a `kern.toml`
/// on the developer's machine - the split `apply_publish_policy` already makes for the same reason.
/// It also keeps the decision out of `compose()`, which is long enough that a block buried in it is
/// a block nobody finds.
/// The sentences a stack is owed about a service that died on a port something else holds.
///
/// A FUNCTION AND NOT AN INLINE `eprintln`, so a test can ask what a given shape is told. The two
/// wirings fail for MIRROR reasons and one sentence would be wrong for one of them: in a pod a PEER
/// holds the port, and without a pod it is kern's OWN relay that took it before the workload could.
fn dead_service_port_notes(
    dead: &[String],
    boxes: &[crate::compose::ComposeBox],
    use_pod: bool,
    address_plan: &[crate::nopod::Assigned],
) -> Vec<String> {
    let mut out = Vec::new();
    // Any LIVE member sees the pod's shared socket table; the dead one's namespace is already gone.
    let live_pid1 = if use_pod {
        boxes
            .iter()
            .filter(|b| !dead.iter().any(|d| d == b.service_name()))
            .find_map(|b| crate::registry::find(&b.name).and_then(|i| i.live_pid1()))
    } else {
        None
    };
    for name in dead {
        let Some(b) = boxes.iter().find(|b| b.service_name() == name) else {
            continue;
        };
        for (port, udp) in crate::commands::declared_container_ports(b) {
            if udp {
                continue; // the check below reads the TCP table
            }
            let held = live_pid1.is_some_and(|pid1| {
                !matches!(
                    crate::relayhold::port_state(pid1, port),
                    crate::relayhold::PortState::NotListening
                )
            });
            if use_pod && held {
                out.push(format!(
                    "service '{name}' declares container port {port} and something else in this \
                     stack is already listening on it. Every service here shares ONE network \
                     namespace, so only one of them can bind a given port; under Docker each has its \
                     own and both can. Change one of the two container ports, or run the stack with \
                     `--no-pod` and read the note it prints about ports a peer also binds"
                ));
            }
        }
    }
    // WITHOUT A POD THE DEAD SERVICE IS USUALLY THE ONE THAT DECLARED NOTHING, so its own ports say
    // nothing about why it died. What kern DOES know is what kern itself bound in that box: a relay
    // for every port a PEER declares. A workload that then binds the same port on `0.0.0.0` cannot
    // start, and this is the one place that can say so, because nothing in the file mentions it.
    if !use_pod {
        for name in dead {
            let Some(me) = boxes.iter().find(|b| b.service_name() == name) else {
                continue;
            };
            let mut ports: Vec<u16> = crate::nopod::relay_plan(address_plan)
                .into_iter()
                .filter(|r| r.in_box == me.name)
                .map(|r| r.port)
                .collect();
            ports.sort_unstable();
            ports.dedup();
            if ports.is_empty() {
                continue;
            }
            let list = ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            out.push(format!(
                "service '{name}' died, and kern had bound port(s) {list} inside its network \
                 namespace to serve a peer's alias. A workload that binds one of those on 0.0.0.0 \
                 cannot start: the address is already taken. Under Docker a peer is reached over a \
                 network rather than a loopback alias, so those ports stay free"
            ));
        }
    }
    out
}

fn apply_memory_policy(
    boxes: &mut [crate::compose::ComposeBox],
    (ceiling, host_ram): (Option<u64>, Option<u64>),
    host_swap: Option<u64>,
) -> Option<String> {
    let mut moved: Vec<String> = Vec::new();
    for b in boxes.iter_mut() {
        let before = b.memory.clone();
        b.memory = crate::commands::service_memory_cap(before.as_deref(), ceiling, host_ram);
        // NAMED ONLY WHEN THE CEILING ACTUALLY MOVED THE SERVICE, compared by VALUE and not by the
        // string. The first version compared the strings, so a service whose `mem_limit: 32m` was
        // already under the ceiling was named as capped: `"32m"` and `"33554432"` are different text
        // for the same number. An operator reading that goes looking for a limit that was never
        // applied, which is the false-alarm class that teaches people to skip the line that matters.
        if ceiling.is_some() && crate::commands::ceiling_moved(before.as_deref(), &b.memory) {
            moved.push(b.service_name().to_string());
        }
        // THE SWAP ALLOWANCE, for the same reason and from the same facts. See
        // `service_swap_allowance`: zero was a choice taken on a premise that podman disproves, and
        // it is the difference that turns a workload which survives under Docker into an OOM here.
        if b.swap_max.is_none() {
            b.swap_max =
                crate::commands::service_swap_allowance(None, before.as_deref(), host_swap);
        }
        // THE TASK CEILING, on the same argument as the two above and from the same kind of
        // measurement. A box with no `pids_limit:` inherited the SANDBOX default of 512 tasks, which
        // is a fork-bomb ceiling for a snippet and not a budget for a server: on Sentry's official
        // file ClickHouse aborts under it with "Couldn't get 512 threads from global thread pool"
        // and reaches `healthy` in 25 s at 2048. Docker imposes nothing here; a ceiling is kept, at
        // podman's own default, so a downloaded stack still cannot take the machine.
        if b.pids_limit.is_none() {
            b.pids_limit = Some(kern_isolation::DEFAULT_COMPOSE_PIDS_MAX.to_string());
        }
    }
    let named: Vec<&str> = moved.iter().map(String::as_str).collect();
    crate::commands::memory_ceiling_note(&named, ceiling?)
}

/// The refusal a stack has earned by declaring `external: true` on a volume that does not exist, or
/// `None`. `exists` answers "is this volume present on this host".
///
/// A FUNCTION TAKING THE EXISTENCE TEST, rather than the check written inline where the volumes
/// directory is at hand: the decision is the behaviour, and a decision taken inline inside the `up`
/// path can be asserted by nothing short of creating volumes on the developer's own machine. The
/// same reasoning already produced `internal_note` and `outbound_targets`.
///
/// SORTED AND DEDUPED because the same volume is normally mounted by several services, and a message
/// naming it three times reads as three problems.
fn missing_external_volumes(
    boxes: &[crate::compose::ComposeBox],
    exists: impl Fn(&str) -> bool,
) -> Option<String> {
    let mut missing: Vec<&str> = boxes
        .iter()
        .flat_map(|b| b.external_volumes.iter())
        .map(String::as_str)
        .filter(|n| !exists(n))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    if missing.is_empty() {
        return None;
    }
    let one = missing.len() == 1;
    Some(format!(
        // The VERB and the IMPERATIVE agree with the count too, not just the pronouns. With six
        // missing volumes this read "and they does not exist" and then "Create it": measured on
        // Sentry's file, which declares exactly six.
        "the file declares {} `external: true`, which means kern must NOT create {}, and {}: {}. \
         Create {} with `kern volume create <name>` (or drop `external: true` to let kern create \
         {} on first use, accepting that the service starts on empty storage).",
        if one { "this volume" } else { "these volumes" },
        if one { "it" } else { "them" },
        if one {
            "it does not exist"
        } else {
            "they do not exist"
        },
        missing.join(", "),
        if one { "it" } else { "them" },
        if one { "it" } else { "them" },
    ))
}

/// A `CLOEXEC` pipe for one box's pre-exec gate: `(read, write)`.
///
/// `pipe2(O_CLOEXEC)` and not `pipe()` + two `fcntl`s, because the atomic form is the only one with
/// no window in which a concurrently spawning worker can inherit a descriptor it must not hold. The
/// read end's `CLOEXEC` is cleared later, in the child, where exactly one process sees it.
///
/// Panic-free: every failure is the caller's `Error`, and no descriptor leaks on the error path
/// because `pipe2` either fills both slots or fills neither.
/// The network a `--bridge` stack meets on.
///
/// A FIXED PRIVATE /24, which holds 253 services and is the range Docker's own default bridge pools
/// draw from. It lives only inside the pod's network namespaces, so it cannot collide with anything
/// on the host: two stacks with the same number are two different bridges in two different
/// namespaces.
const COMPOSE_BRIDGE_CIDR: &str = "10.89.0.0/24";

/// Which services get a NAT of their own, decided from the file before anything starts.
///
/// A FUNCTION AND NOT AN INLINE FILTER, because this decides where a workload can reach and that is
/// the kind of decision a test has to be able to ask about. The same lesson as `internal_note`: a
/// rule written inside the loop that consumes it can be checked by nothing.
///
/// IN A POD, NOBODY. The pod carries one NAT for every member, and attaching a second per box would
/// put two default routes in one namespace.
///
/// WITHOUT A POD, EVERY SERVICE EXCEPT THREE KINDS:
///  * one confined to internal networks - this is the first wiring in which `internal: true` can
///    mean what Compose says it means, and it means it by the ABSENCE of a route rather than by a
///    filter that has to stay correct;
///  * one on the host network, which already has the host's own connectivity;
///  * one with `restart:` that SYSTEMD will start, which is a different thing from a service that
///    merely writes `restart:`. A standalone persistent box is installed as a unit and started later
///    by the manager, so `up` never holds it at the gate and there is no instant at which a NAT
///    could be attached. A POD MEMBER is not: `persistent_supervision` puts every pod member on the
///    in-process supervisor regardless of systemd, because it needs the holder's namespace - so it
///    IS held at the gate and can be given one.
///
/// THAT DISTINCTION WAS MISSING AND IT COST A WHOLE STACK. The filter asked "does it write
/// `restart:`" instead of "will systemd start it", so on a bridge - where every member has its own
/// namespace and needs its own NAT - a stack that sets `restart: unless-stopped` on its services got
/// no route out and no `/etc/resolv.conf` at all. MEASURED on Sentry self-hosted, which sets it on
/// nearly every service: `ip route` inside a member showed the on-link `10.89.0.0/24` and nothing
/// else, and pgbouncer died in libevent's `evdns_base_new` for want of a resolver.
#[must_use]
fn outbound_targets(
    boxes: &[crate::compose::ComposeBox],
    shared_namespace: bool,
    members_supervised_in_process: bool,
) -> std::collections::HashSet<String> {
    if shared_namespace {
        return std::collections::HashSet::new();
    }
    boxes
        .iter()
        .filter(|b| in_pod_network(b) && !b.only_internal_networks)
        .filter(|b| members_supervised_in_process || !b.restart_always)
        .map(|b| b.name.clone())
        .collect()
}

fn gate_pipe() -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd), Error> {
    use std::os::fd::FromRawFd;
    let mut fds: [libc::c_int; 2] = [-1, -1];
    // SAFETY: `fds` is a live array of exactly the two elements `pipe2` writes; the flag is a valid
    // constant. On failure nothing is written and both slots stay `-1`.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(Error::Compose(format!(
            "cannot create the pre-exec gate pipe: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: both descriptors were just created by `pipe2` and are owned by this process; each is
    // wrapped exactly once, so ownership is not duplicated.
    let rd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let wr = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    Ok((rd, wr))
}

/// Release one prepared box by writing the single gate byte. `true` when the box was released.
///
/// A short write cannot happen for one byte on a pipe with a live reader, and `EINTR` is retried
/// because a signal is not an answer. Any other error means the box is already gone, which is not a
/// reason to fail the stack: the settle check reports a box that died, and reporting the same fact
/// twice in two different words is worse than reporting it once.
fn gate_release(fd: &std::os::fd::OwnedFd) -> bool {
    let raw = std::os::fd::AsRawFd::as_raw_fd(fd);
    let byte: [u8; 1] = [1];
    // SIGPIPE IS SET TO `SIG_DFL` BY THIS BINARY, ON PURPOSE (`main.rs`: so `kern … | head` dies like
    // a Unix tool). A write to a gate whose reader is gone therefore KILLS `up` instead of returning
    // `EPIPE`, and the caller never gets to report which service went missing. Ignoring it for the
    // duration of this one write turns the signal back into the error code the loop below already
    // handles, and the previous disposition is restored immediately so the pipe behaviour of every
    // other path is untouched.
    //
    // THE DISPOSITION IS PROCESS-WIDE, so this is only correct because the release loop is
    // sequential: `topo_levels` is walked one box at a time under the registry lock, and two
    // overlapping save/restore pairs would end with whichever thread restored last, leaving SIGPIPE
    // ignored for the rest of the run. If that loop is ever given a worker pool, this has to become
    // a single ignore around the whole loop rather than one per write.
    //
    // SAFETY: `signal` on the calling process with a valid handler constant; the returned previous
    // disposition is restored below on every path out of this function.
    let prev = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let restore = |r: bool| -> bool {
        // SAFETY: restoring the disposition captured one statement above.
        unsafe { libc::signal(libc::SIGPIPE, prev) };
        r
    };
    loop {
        // SAFETY: writing one byte from a live local buffer to a descriptor this process owns.
        let n = unsafe { libc::write(raw, byte.as_ptr().cast::<libc::c_void>(), 1) };
        if n == 1 {
            return restore(true);
        }
        // SAFETY: `__errno_location` is always valid for the calling thread.
        let err = unsafe { *libc::__errno_location() };
        if err != libc::EINTR {
            return restore(false);
        }
    }
}

/// Expand every service with more than one replica (`scale:`, `deploy.replicas`, `--scale
/// svc=N`, the flag winning) into one box per replica, BEFORE the names are scoped: replica 1 keeps
/// the service's name, replica N becomes the service `<name>-N`, a box of its own with its own
/// namespace, address and ports, and a replica of a service that publishes ports starts after the
/// one before it, so replicas sharing a host port range pick their ports one at a time (MEASURED: three replicas of
/// `18410-18413:80` took three different ports in each of four runs). A replica count of 0 runs
/// none, as Docker's does.
///
/// MEASURED against Docker Compose v5: `up -d --scale web=3` started `<project>-web-1..3`, each with
/// its own port of an `8080-8095:80` range and `compose port --index N` answering each; a fixed
/// host port under `--scale 2` started one replica and refused the other with "port is already
/// allocated"; `deploy.replicas: 2` started two. kern refused `--scale` and warned that it ran one
/// box per service. `container_name` cannot be shared by replicas, as under Docker.
fn expand_replicas(
    boxes: &mut Vec<crate::compose::ComposeBox>,
    scale: &[String],
    pod: &str,
    sets_count: bool,
) -> Result<Vec<String>, Error> {
    let mut wanted: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    for spec in scale {
        let (svc, n) = spec
            .split_once('=')
            .and_then(|(s, n)| n.trim().parse::<u32>().ok().map(|n| (s.trim(), n)))
            .ok_or(Error::Usage("compose up --scale SERVICE=NUM"))?;
        if !boxes.iter().any(|b| b.name == svc) {
            return Err(Error::Compose(format!(
                "--scale {spec}: no such service: {svc}"
            )));
        }
        wanted.insert(svc.to_string(), n);
    }
    // THE REPLICAS RUNNING NOW, by name (`<pod>-<service>-<N>`): `--scale` is a flag of one `up`, and
    // a `ps`, `logs` or `down` after it must still see every replica it started, as Docker finds
    // them by project. MEASURED: `down` after `up --scale web=3` stopped `web` alone and left two
    // replicas running with their pod gone.
    //
    // AND THE ONES THAT ENDED: MEASURED, `up --scale cache=3`, `stop`, `start` brought back one copy of
    // three and exited 0, and `ps -a` named no other; Docker starts all three.
    let mut live: Vec<String> = crate::registry::list()
        .into_iter()
        .map(|i| i.name)
        .collect();
    live.extend(crate::registry::ended_replicas(pod));
    let running = |svc: &str| -> u32 {
        let prefix = format!("{pod}-{svc}-");
        live.iter()
            .filter_map(|n| n.strip_prefix(&prefix)?.parse::<u32>().ok())
            .filter(|k| *k >= 2)
            .max()
            .unwrap_or(1)
    };
    let mut surplus: Vec<String> = Vec::new();
    let mut out: Vec<crate::compose::ComposeBox> = Vec::with_capacity(boxes.len());
    for b in boxes.drain(..) {
        let desired = wanted.get(&b.name).copied().or(b.replicas).unwrap_or(1);
        let up_to = running(&b.name);
        // `up` brings the service to the count asked for and stops the replicas above it, as
        // Docker's does; every other verb sees every replica there is.
        let n = if sets_count {
            for k in (desired + 1).max(2)..=up_to {
                surplus.push(format!("{pod}-{}-{k}", b.name));
            }
            desired
        } else {
            desired.max(up_to)
        };
        if n == 0 {
            continue;
        }
        if n > 1 && b.container_name.is_some() {
            return Err(Error::Compose(format!(
                "service '{}': `container_name` is one name and the service runs {n} replicas; \
                 remove the custom name to scale the service, as Docker requires",
                b.name
            )));
        }
        let base = b.name.clone();
        for k in 2..=n {
            let mut r = b.clone();
            r.name = format!("{base}-{k}");
            r.replica_of = Some(base.clone());
            r.replicas = None;
            let previous = if k == 2 {
                base.clone()
            } else {
                format!("{base}-{}", k - 1)
            };
            // ONLY A SERVICE THAT PUBLISHES PORTS IS CHAINED: the order exists so replicas take a
            // shared host range one at a time. Without ports there is nothing to pick, and the chain
            // only serialised the start and printed one dependency level per replica (MEASURED on a
            // Jetson: three CUDA replicas as `[cuda-1] -> [cuda-2] -> [cuda-3]`), where docker starts
            // them together.
            if !b.ports.is_empty() && !r.depends_on.contains(&previous) {
                r.depends_on.push(previous);
            }
            out.push(r);
        }
        let mut first = b;
        first.replicas = None;
        // The first replica sits where the service did, so peers named in the file keep their order.
        let at = out.len() - (n as usize - 1);
        out.insert(at, first);
    }
    *boxes = out;
    Ok(surplus)
}

/// The names a change of replica count touches: each replicated service's name and every replica's
/// box name, those of the replicas `surplus` stops included. Empty for a stack without replicas,
/// which is what keeps the hosts-file upkeep for them off every other stack.
fn replica_names(
    boxes: &[crate::compose::ComposeBox],
    surplus: &[String],
    pod: &str,
) -> std::collections::HashSet<String> {
    let mut names = std::collections::HashSet::new();
    for b in boxes {
        if let Some(base) = &b.replica_of {
            names.insert(base.clone());
            names.insert(b.name.clone());
        }
    }
    let scope = format!("{pod}-");
    for n in surplus {
        names.insert(n.clone());
        if let Some((base, _)) = n.strip_prefix(&scope).and_then(|r| r.rsplit_once('-')) {
            names.insert(base.to_string());
        }
    }
    names
}

/// DOCKER'S CREATE PHASE: what the file asks of every box this `up` starts, read by the parser that
/// reads it at launch, before ANY box starts.
///
/// Docker creates every container before it starts one, so a service whose configuration the
/// daemon refuses stops the whole `up` with nothing running, while a failure at START (a port
/// another process holds) leaves the services that started. MEASURED on Docker Compose 2.40.3:
/// `second` (depends on `first`) with `mem_limit: 64` gave `Minimum memory limit allowed is 6MB`,
/// exit 1, and `first` was created and NOT running; with a held port range, the other services ran.
/// kern's bring-up prepares boxes one by one, so without this the refusal arrived after `first`
/// was prepared, and with the partial bring-up `first` would run. The flags are the ones
/// `push_box_flags` writes, which are exactly the file's; what the bring-up adds (addresses,
/// gates, DNS) is kern's own and cannot be the file's mistake.
fn refuse_what_docker_would_not_create(
    boxes: &[crate::compose::ComposeBox],
    levels: &[Vec<String>],
) -> Result<(), Error> {
    for name in levels.iter().flatten() {
        let Some(b) = boxes.iter().find(|b| &b.name == name) else {
            continue;
        };
        let mut cmd = std::process::Command::new("kern");
        cmd.arg("box").arg(&b.name);
        b.push_box_flags(&mut cmd);
        // Detached, as every service is launched: `--restart` is refused without it.
        cmd.arg("-d");
        if !b.command.is_empty() {
            cmd.arg("--").args(&b.command);
        }
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        if let Err(e) = crate::cli::parse(&args) {
            return Err(Error::Compose(format!(
                "service '{}': {e}\n  no service was started",
                b.service_name()
            )));
        }
        // THE kern.toml PROFILES TOO, with the resolver the box itself runs: a `vcpu:`/`vgpio:`/
        // `vdisk:` the file names and kern.toml does not declare is the file's mistake, and it must
        // be refused before the images are fetched, for the reason `config` gives.
        let tokens = b.profile_tokens();
        if !tokens.is_empty() {
            let mut ap = super::AppliedProfiles::default();
            if let Err(e) = super::apply_profile_list(&tokens, b.config.as_deref(), &mut ap) {
                return Err(Error::Compose(format!(
                    "service '{}': {e}\n  no service was started",
                    b.service_name()
                )));
            }
        }
    }
    Ok(())
}

/// Take the replicas a scale-down stopped out of the hosts files of the boxes it left running.
///
/// A stopped replica's BOX NAME goes, and so does every line of the service's name at an address
/// that box name held, since that address now answers nothing. An address a pod member shares with
/// every other ([`kern_isolation::BOX_ADDR`]) is never one of them: in a pod the service's name
/// stays where it is.
fn forget_stopped_replicas(
    kept: &[String],
    names: &std::collections::HashSet<String>,
    stopped: &[String],
) {
    if stopped.is_empty() {
        return;
    }
    let shared = kern_isolation::BOX_ADDR.to_string();
    for k in kept {
        let r = crate::network::set_box_names(k, names, |held| {
            let gone: std::collections::HashSet<String> = held
                .iter()
                .filter(|(n, a)| stopped.contains(n) && *a != shared)
                .map(|(_, a)| a.clone())
                .collect();
            held.into_iter()
                .filter(|(n, a)| !stopped.contains(n) && !gone.contains(a))
                .collect()
        });
        if let Err(e) = r {
            eprintln!("kern: warning: {e}: it may still resolve a replica that was stopped");
        }
    }
}

/// A service's box name, the ONE rule: Docker's `<project>-<service>-1` when `numbered`, kern's
/// earlier `<project>-<service>` for a stack still running under it (and for a replica, whose key
/// is already `<service>-<k>`).
fn scoped_box_name(pod: &str, svc: &str, numbered: bool) -> String {
    if numbered {
        format!("{pod}-{svc}-1")
    } else {
        format!("{pod}-{svc}")
    }
}

fn resolve_box_names(
    boxes: &mut [crate::compose::ComposeBox],
    pod: &str,
    numbered: bool,
) -> std::collections::HashMap<String, String> {
    // `<project>-<service>-1`, Docker's name, when `numbered`; a replica's key is already
    // `<service>-<k>` (see `expand_replicas`), so it takes no second number.
    let replica_keys: std::collections::HashSet<String> = boxes
        .iter()
        .filter(|b| b.replica_of.is_some())
        .map(|b| b.name.clone())
        .collect();
    let scoped = |svc: &str| scoped_box_name(pod, svc, numbered && !replica_keys.contains(svc));
    // Each service's BOX name, built ONCE so the box's own name and every `depends_on` edge that
    // names a service map to the SAME box name.
    let box_name_of: std::collections::HashMap<String, String> = boxes
        .iter()
        .map(|b| {
            (
                b.name.clone(),
                b.container_name.clone().unwrap_or_else(|| scoped(&b.name)),
            )
        })
        .collect();
    let box_name = |svc: &str| box_name_of.get(svc).cloned().unwrap_or_else(|| scoped(svc));
    for b in boxes.iter_mut() {
        // The service name must survive as an alias: it is what peers connect to inside the pod,
        // regardless of what the box itself is named (a `container_name` does not change the DNS).
        let svc = b.name.clone();
        // Kept before the rewrite below destroys it: `config` reports the FILE, and the file calls
        // this service `svc` whatever the box ends up being named.
        b.service = svc.clone();
        // A REPLICA ANSWERS TO ITS SERVICE'S NAME, not to its own key (`web-2`): see
        // `nopod::Assigned::replica_of` for the measurement.
        let answers_to = b.replica_of.clone().unwrap_or_else(|| svc.clone());
        if !b.net_aliases.contains(&answers_to) {
            b.net_aliases.push(answers_to);
        }
        // EVERY EDGE THAT NAMES A SERVICE, and `degraded_health` is one. It was added later and
        // missed here once: the parser records SERVICE names, this rewrite makes everything else
        // speak BOX names, and the settler then looked up `svc` in a map keyed by
        // `<project>-<hash>-svc` and found nothing. The gate it was restoring stayed degraded, with
        // the warning saying the image had no healthcheck when it had one. A field that reaches the
        // struct but not this loop is dropped in silence, which is the same class the merge guard
        // in `kern-compose` exists to catch.
        for d in b
            .depends_on
            .iter_mut()
            .chain(b.depends_healthy.iter_mut())
            .chain(b.depends_completed.iter_mut())
            .chain(b.degraded_health.iter_mut())
        {
            *d = box_name(d);
        }
        b.name = box_name(&svc);
    }
    box_name_of
}

/// The four names `docker compose` looks for when no `-f` is given, most specific first.
const DEFAULT_COMPOSE_NAMES: [&str; 4] = [
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
];

/// The four override names, searched in this order and INDEPENDENTLY of which base name was used.
///
/// MEASURED on Docker 29.6.2: a project whose base file is `compose.yaml` still picks up
/// `docker-compose.override.yml`, so the two searches do not have to agree on a spelling.
const DEFAULT_OVERRIDE_NAMES: [&str; 4] = [
    "compose.override.yaml",
    "compose.override.yml",
    "docker-compose.override.yaml",
    "docker-compose.override.yml",
];

/// The text of compose file `path`, where `-` is STDIN, as `docker compose -f -` reads it: read once
/// per process, so the several reads of one invocation see the same text. Its directory is the
/// current one (`compose_dir("-")` is `.`), which is Docker's project directory for a stdin file.
fn read_compose_file(path: &std::path::Path) -> std::io::Result<String> {
    static STDIN: std::sync::OnceLock<Result<String, String>> = std::sync::OnceLock::new();
    if path.as_os_str() != "-" {
        return std::fs::read_to_string(path);
    }
    STDIN
        .get_or_init(|| {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .map(|_| text)
                .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(std::io::Error::other)
}
/// The override file `docker compose` would have loaded beside `files[0]`, if there is one.
///
/// THE SILENT DIFFERENCE THIS CLOSES. A developer whose project has `docker-compose.yml` plus
/// `docker-compose.override.yml` - the standard way to keep source bind-mounts and debug ports out
/// of the committed file - runs `docker compose up` and gets both. The same person runs
/// `kern compose docker-compose.yml up` and got only the base: the overrides vanished with no
/// message, which is the worst shape a compose difference can take.
///
/// The mapping is not exact and the deviation is deliberate. `kern compose F` is literally Docker's
/// `-f F`, and `-f` SUPPRESSES the auto-override (measured: with `-f docker-compose.yml` the
/// override's `command`, `environment` and second port were all absent). kern follows the
/// no-`-f` behaviour instead, because that is the command the file's author actually runs, and it
/// PRINTS the file it added, so the difference is visible rather than silent.
///
/// Three conditions, each one measured against Docker rather than assumed:
///
///  * exactly ONE file was given - two files are already an explicit list, and Docker adds nothing
///    to an explicit list;
///  * that file carries one of the four default names - a file named `ci.yml` is not a default
///    project file, and Docker would not have found it without `-f` either;
///  * `COMPOSE_FILE` is unset - setting it declares the exact list, and Docker suppresses the
///    auto-override when it is set (measured: `COMPOSE_FILE=docker-compose.yml docker compose
///    config` printed `B: base`, the un-overridden value). That is also the escape hatch here, and
///    it needs no flag kern does not already have. A list that CAME from `COMPOSE_FILE` is the
///    same declaration when the working directory's `.env` set it, which the environment does not
///    show, so `from` carries it.
fn default_override_for(files: &[String], from: ComposeFilesFrom) -> Option<String> {
    let [only] = files else {
        return None;
    };
    if from == ComposeFilesFrom::ComposeFileVar || crate::global_env("COMPOSE_FILE").is_some() {
        return None;
    }
    let path = std::path::Path::new(only);
    let name = path.file_name()?.to_str()?;
    if !DEFAULT_COMPOSE_NAMES.contains(&name) {
        return None;
    }
    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    DEFAULT_OVERRIDE_NAMES
        .iter()
        .map(|n| dir.join(n))
        .find(|p| p.is_file())
        .and_then(|p| p.to_str().map(str::to_string))
}

/// The message for a `docker compose` verb kern does not have, or `None` when the word is not one.
///
/// `on_box` is the scoped box name the NEXT word refers to, when it names a service, so the
/// suggested command can be copied and run rather than adapted. kern's own verbs take a BOX name
/// (`<project>-<service>-1`), which is exactly the thing a reader of a compose file does not know.
///
/// Every target named here is a verb kern actually has: `kern --help` lists cp, events, exec,
/// images, inspect, kill, logs, ps, run, stats, stop, top, wait.
fn docker_only_verb_hint(word: &str, on_box: Option<&str>) -> Option<String> {
    // A word that IS one of kern compose's verbs, standing where a service goes (`compose f.yml logs
    // top`), is not a verb kern lacks: it is a name that matches no service, and the generic answer
    // says that, as Docker's `no such service` does.
    if crate::commands::COMPOSE_VERBS
        .iter()
        .any(|(name, _)| *name == word)
    {
        return None;
    }
    let target = on_box.unwrap_or("<box>");
    let what = match word {
        "kill" => format!("`kern kill {target}`"),
        "wait" => format!("`kern wait {target}`"),
        "top" => "`kern top`".to_string(),
        "stats" => "`kern stats`".to_string(),
        "images" => "`kern images`".to_string(),
        "events" => "`kern events`".to_string(),
        "ls" => "`kern ps`".to_string(),
        "rm" => format!("`kern stop {target}`, or `compose down` for the whole stack"),
        "create" => {
            "`compose up` (`kern create` makes a single box without starting it)".to_string()
        }
        "version" => "`kern --version`".to_string(),
        _ => return None,
    };
    // THE VERB LIST IS DERIVED, not retyped. `run` was in the table above until kern grew the verb,
    // and a hand-written list here would still be telling readers it does not exist.
    let verbs: Vec<&str> = crate::commands::COMPOSE_VERBS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    Some(format!(
        "'{word}' is a `docker compose` verb that kern's compose does not have; run \
         {what}. kern compose takes: {}.",
        verbs.join(", ")
    ))
}

/// Fetch every service's image before the wiring is decided, for the verbs that are about to start
/// boxes.
///
/// See the call site for the measurement: without this, the FIRST `up` on a machine that has never
/// pulled an image decides the wiring blind and can put two services that both EXPOSE one port into
/// a single namespace, where the second one dies. The second `up` then succeeds, which is the worst
/// shape a defect can take: it repairs itself for whoever is watching.
///
/// A `build:` service is skipped. Its image does not exist yet by definition, and asking a registry
/// for a tag that is about to be built locally is a request that can only fail, slowly.
///
/// DISTINCT IMAGES ONLY, in file order: a stack of eight services on one image resolves it once.
///
/// Returns every image that could not be fetched, with the services that wanted it and why. `up`
/// refuses on a non-empty answer BEFORE starting anything: MEASURED on a real stack (2026-11-18,
/// ten services), the failures were ignored here, five services were started, and `up` then
/// stopped on the sixth's pull, leaving the stack half up with the reason scrolled away. Compose
/// pulls as a phase and stops there.
fn ensure_images_for_wiring(
    boxes: &[crate::compose::ComposeBox],
) -> Vec<(String, Vec<String>, String)> {
    let mut done: Vec<&str> = Vec::with_capacity(boxes.len());
    let mut failed: Vec<(String, Vec<String>, String)> = Vec::new();
    for b in boxes {
        if b.build.is_some() {
            continue;
        }
        let Some(img) = b.image.as_deref() else {
            continue;
        };
        if done.contains(&img) {
            if let Some(f) = failed.iter_mut().find(|(i, _, _)| i == img) {
                f.1.push(b.service_name().to_string());
            }
            continue;
        }
        done.push(img);
        crate::progress::service(&b.name, "pulling", img);
        crate::progress::pulling_for(&b.name);
        let fetched =
            crate::commands::resolve_image_depth(img, 0, crate::commands::PullPolicy::Missing);
        crate::progress::pulled();
        // THE ROW MOVES ON WHEN THE IMAGE IS IN PLACE: it otherwise read `pulling` until the box
        // started, which on a stack with a build is the whole build (measured: 4 s on a cached image).
        if fetched.is_ok() {
            crate::progress::service(&b.name, "pulled", img);
        }
        if let Err(e) = fetched {
            crate::progress::service(&b.name, "failed", "image could not be pulled");
            failed.push((
                img.to_string(),
                vec![b.service_name().to_string()],
                e.to_string(),
            ));
        }
    }
    failed
}

/// The refusal `up` gives when [`ensure_images_for_wiring`] could not fetch every image.
fn unpulled_refusal(failed: &[(String, Vec<String>, String)]) -> Error {
    let mut msg = format!(
        "{} image(s) could not be pulled, so no service was started:",
        failed.len()
    );
    for (img, services, why) in failed {
        msg.push_str(&format!(
            "\n  {img} (service {}): {}",
            services.join(", "),
            why.trim()
        ));
    }
    Error::Compose(msg)
}

/// Scope a project's NAMED volumes to that project, as Docker names them `<project>_<volume>`.
///
/// THE DEFECT THIS CLOSES IS DATA CROSSING BETWEEN UNRELATED STACKS. kern mounted a named volume at
/// `<volumes dir>/<name>/data`, with nothing in the path naming the project, so every stack that
/// declares the ordinary names - `data`, `db_data`, `pgdata`, `redis-data` - shared ONE directory.
///
/// MEASURED, both runtimes, same two files: project A writes `/d/who`, project B mounts a volume
/// with the same name and reads it. Docker 29.6.2 printed `EMPTY` and holds two volumes, `pa_shared`
/// and `pb_shared`. kern printed `FROM_PROJECT_A`. Two Postgres stacks that both call their volume
/// `pgdata` were sharing one data directory.
///
/// THE KEY IS KERN'S PROJECT NAME, not Docker's. Docker keys on the directory's basename, so
/// `/a/myapp` and `/b/myapp` are ONE project and share volumes; kern's project name carries a hash
/// of the file's path, so those two do not collide. The cost is the mirror case: moving a project
/// directory changes its project name, and its volumes stay behind under the old one. `-p NAME`
/// pins the project name and is the answer to both, exactly as it is under Docker.
///
/// NOT SCOPED: a volume declared `external: true`. Docker uses an external name verbatim, because
/// the whole meaning of the key is "this one already exists and is not mine to name".
///
/// Returns the scoped names this project owns, deduped, for `down -v` to remove.
fn scope_named_volumes(boxes: &mut [crate::compose::ComposeBox], project: &str) -> Vec<String> {
    let mut owned: Vec<String> = Vec::new();
    for b in boxes.iter_mut() {
        for v in b.volumes.iter_mut() {
            // A NETWORK MOUNT IS NOT A NAME (`nfs://host/x:/dst`, which a volume's `driver_opts:
            // {type: nfs}` becomes): split at its first `:` it read as the volume `nfs` and came out
            // `<project>_nfs://...`, a spec the box then refused for its shape (MEASURED).
            if crate::volume::is_network(v) {
                continue;
            }
            let Some((src, rest)) = v.split_once(':') else {
                continue; // malformed spec: `kern box` reports it precisely
            };
            if !matches!(
                crate::volume::classify(src),
                crate::volume::SourceKind::Named
            ) {
                continue; // a host path is not ours to rename
            }
            if b.external_volumes.iter().any(|e| e == src) {
                continue;
            }
            // NAMED BY THE FILE (`name:`): the project's own, under that exact name.
            if b.named_volumes.iter().any(|n| n == src) {
                if !owned.iter().any(|o| o == src) {
                    owned.push(src.to_string());
                }
                continue;
            }
            let scoped = format!("{project}_{src}");
            if !owned.iter().any(|o| o == &scoped) {
                owned.push(scoped.clone());
            }
            *v = format!("{scoped}:{rest}");
        }
    }
    owned
}

/// Name the volumes that hold data under the OLD unscoped layout, so an upgrade cannot look like
/// data loss.
///
/// A stack that ran before volumes were project-scoped left its data at `<volumes dir>/<name>/data`.
/// After the scoping the same stack looks for `<project>_<name>` and finds nothing, so it would
/// create an empty volume and the reader would see an empty database with no explanation.
///
/// NOTHING IS MOVED. Two projects may hold data under one legacy name - that is the defect being
/// fixed - so no rule here can decide whose it is. The paths are printed and the reader decides.
fn legacy_volume_notes(owned: &[String], project: &str) -> Vec<String> {
    let dir = crate::volume::volumes_dir();
    let mut notes = Vec::new();
    for scoped in owned {
        let Some(bare) = scoped.strip_prefix(&format!("{project}_")) else {
            continue;
        };
        let legacy = dir.join(bare).join("data");
        // Only when the old volume HOLDS something and the new one does not exist yet: an empty
        // leftover directory is not data, and a project already migrated must stay quiet.
        let has_data = std::fs::read_dir(&legacy).is_ok_and(|mut e| e.next().is_some());
        if has_data && !dir.join(scoped).exists() {
            notes.push(format!(
                "volume '{bare}' now belongs to this project as '{scoped}' (volumes used to be \
                 shared by name across every stack). Its old contents are still at {}; move them \
                 with `mv {} {}` if they are this project's.",
                legacy.display(),
                dir.join(bare).display(),
                dir.join(scoped).display()
            ));
        }
    }
    notes
}

/// Removes a pod THIS invocation created when the bring-up leaves it holding nothing.
///
/// MEASURED: `kern compose <file> up` on a stack whose first box refuses to start printed
/// `created pod '<p>'`, failed, and left the pod behind - `up` with 0 boxes. `kern ps` cannot show it
/// (that lists boxes) and `kern pod ls` gains one per attempt, so a reader fixing a typo in a
/// `mem_limit:` accumulates debris they were never told about. Reproduced on 0.9.32-37-g02ecedf with a
/// refusal that binary already had, so it predates the memory floor that exposed it.
///
/// EMPTY IS THE CONDITION, and deliberately not "the function returned `Err`". A partial bring-up
/// leaves already-started peers running on purpose (Docker does the same), and those peers are the
/// pod's reason to exist; a pod with no members is debris on every path, success or failure. So this
/// can never remove a pod that holds a box, and it needs no disarming across the twenty-odd `?`
/// between the pod's creation and the end of the bring-up.
///
/// Drop, not a cleanup call per error path: those `?`s are the reason the leak existed.
struct EmptyPodGuard<'a> {
    pod: &'a str,
    /// How many boxes THIS invocation started, recorded by the bring-up as it finishes.
    ///
    /// IT IS HERE BECAUSE THE MESSAGE WITHOUT IT WAS FALSE HALF THE TIME. The guard's condition is
    /// "does the pod hold anything NOW", and the sentence it printed was "no service started" - two
    /// different statements, which agree only when the bring-up never started anything. MEASURED on a
    /// stack of two services that print a line and exit: the output read `compose up: 2 box(es)
    /// started.` and then `removed pod 'x' again: no service started, so it held nothing`, two
    /// sentences contradicting each other four lines apart. A count makes the two cases sayable, and
    /// they are genuinely different news: nothing came up (look at the errors above) versus
    /// everything that came up has already finished (look at the logs).
    started: std::cell::Cell<usize>,
}

impl Drop for EmptyPodGuard<'_> {
    fn drop(&mut self) {
        // The registry is the authority on membership, and it is what `pod::teardown` counts too, so
        // the two cannot disagree about whether this pod holds anything.
        let holds = || crate::registry::list().iter().any(|i| i.pod == self.pod);
        // A BRING-UP THAT FAILED IS STILL EMPTYING THE POD WHEN THIS RUNS. The gates closed just
        // before (see where `_pod_guard` is declared), and every box that was prepared and not yet
        // released has read EOF and is exiting. MEASURED with a GPU service asking for a card the
        // host lacks, under `--abort-on-container-exit`: this check still listed `gpr9-web` and
        // `gpr9-cache`, and the pod stayed `0 up`, its holder alive, after every such CI job. This
        // guard is armed only for a pod THIS invocation created, so every member is this
        // bring-up's: when it never reached its "started" line they get a bounded moment to leave.
        // One that was released and keeps running does not leave, and the pod is kept, as before.
        // BOTH HALVES MEASURED: with the declaration order fixed and no wait, the pod stayed 3 of 3
        // times (the boxes leave milliseconds after the gates close); with both, it was removed 2
        // of 2 times, the whole failed `up` taking 145 ms.
        if self.started.get() == 0 {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while holds() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        if holds() {
            return;
        }
        let (removed, _) = crate::pod::teardown(self.pod);
        if removed {
            // The creation was announced on stderr, so the removal is announced too: a pod that
            // appears in the output and then silently vanishes is the same half-told story.
            let pod = self.pod;
            match self.started.get() {
                0 => eprintln!(
                    "kern: note: removed pod '{pod}' again: no service started, so it held nothing"
                ),
                n => eprintln!(
                    "kern: note: removed pod '{pod}' again: all {n} service(s) it held have already \
                     exited (`kern ps -a` lists them with their status)"
                ),
            }
        }
    }
}

/// Set once `up_done` is written, so a failure after it does not write a second.
static UP_DONE_SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn compose(o: ComposeOpts<'_>) -> Result<(), Error> {
    let brings_up = matches!(
        o.action,
        ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart
    );
    let result = compose_inner(o);
    // A FAILED `up` IS AN EVENT TOO: a reader of `--progress json` gets an answer either way.
    if let Err(e) = &result {
        if brings_up
            && kern_common::progress_mode() == kern_common::ProgressMode::Json
            && !UP_DONE_SENT.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            kern_common::progress_event(
                "up_done",
                &format!(
                    "\"ok\":false,\"error\":{}",
                    kern_common::json_str(&e.to_string())
                ),
            );
        }
    }
    result
}

fn compose_inner(o: ComposeOpts<'_>) -> Result<(), Error> {
    // `run`'s STDOUT IS THE WORKLOAD'S, and this has to be decided BEFORE anything narrates - the
    // pod is created (and announced) further down this same function. A caller doing
    // `state=$(docker compose run --rm -T svc sh -c 'printf skipped')` was getting three lines of
    // kern's pod narration ahead of the word it was testing; Sentry's `install.sh` then reported
    // "Could not determine whether the SeaweedFS encryption key migration is needed".
    if o.action == ComposeAction::Run {
        crate::pod::narrate_to_stderr_from_now_on();
    }
    // THE VERBS THAT ONLY NARRATE SAY IT ON STDERR, as Docker Compose does: see
    // `ui::narration_to_stderr`. MEASURED on Docker Compose 5.3.1, bytes on stdout: `up -d`,
    // `stop`, `start`, `restart`, `down`, `pull`, `cp` print 0, while `build` (723) and `rm -sf`
    // (24) print on stdout, so those two keep it, as do the verbs whose stdout is an answer (`ps`,
    // `config`, `logs`, `images`, ...) or the workload's (`exec`, `run`).
    if matches!(
        o.action,
        ComposeAction::Up
            | ComposeAction::Down
            | ComposeAction::Stop
            | ComposeAction::Kill
            | ComposeAction::Start
            | ComposeAction::Restart
            | ComposeAction::Pull
            | ComposeAction::Cp
    ) {
        crate::ui::narration_to_stderr();
    }
    let ComposeOpts {
        files,
        action,
        pull: pull_override,
        stop_timeout,
        kill_signal,
        ignore_pull_failures,
        build_args,
        build_policy,
        rmi,
        run_name,
        run_entrypoint,
        run_env,
        run_volumes,
        scale,
        index,
        run_user,
        bridge: want_bridge,
        allow_privileged,
        force_pod,
        no_pod,
        allow_device_grants,
        detach,
        remove_volumes,
        wait_ready,
        wait_timeout,
        run_cmd,
        run_rm,
        no_deps,
        exit_code_from,
        abort_on_exit,
        remove_orphans,
        ps_quiet,
        ps_services,
        ps_format,
        tail,
        follow,
        all,
        services,
        project,
        env_file,
        project_root,
        profiles,
        files_from,
        config_flags,
        recreate,
        renew_anon_volumes,
        log_timestamps,
        log_window,
        no_log_prefix,
    } = o;
    // THE OPERATOR'S PROJECT ROOT, recorded once for the whole run (see `compose_root`).
    if let Some(root) = project_root {
        crate::commands::set_project_root(root)?;
        // EVERY FILE INSIDE IT, checked here and not at the first path that happens to need it, so
        // a root beside the project is refused for every stack and not only for those with binds.
        for f in files {
            crate::commands::compose_root(f)?;
        }
    } else {
        // SAID ONLY BY THE VERBS THAT READ THE FILE'S PATHS. MEASURED on WSL with Supabase (its
        // compose file sits in `docker/` of a git clone): `exec`, `ps`, `logs` and `down` printed the
        // note too, on every call, into the output a script reads.
        let say = matches!(
            action,
            ComposeAction::Up
                | ComposeAction::Build
                | ComposeAction::Config
                | ComposeAction::Run
                | ComposeAction::Watch
        );
        crate::commands::adopt_git_project_root(files, say)?;
    }
    // `--profile` is DEFINED by Docker as equivalent to `COMPOSE_PROFILES`, so it is applied by
    // exporting that variable once here, at the CLI boundary, before any parsing. One assignment in a
    // one-shot process, never from library code - the parser keeps reading a single source of truth.
    if !profiles.is_empty() {
        let mut all: Vec<String> = crate::global_env_str("COMPOSE_PROFILES")
            .ok()
            .into_iter()
            .flat_map(|v| v.split(',').map(str::to_string).collect::<Vec<_>>())
            .filter(|p| !p.is_empty())
            .collect();
        all.extend(profiles.iter().cloned());
        crate::set_global_env("COMPOSE_PROFILES", all.join(","));
    }
    // A VERB THAT ACTS ON WHAT IS RUNNING SEES EVERY SERVICE, whatever profile is active, because
    // Docker finds those containers by project and not by profile. MEASURED against Docker on a file
    // whose only service is behind `profiles: [frontend]`, started with `--profile frontend up -d`:
    // a plain `ps` listed it under Docker and was refused by kern ("every service is behind an
    // inactive profile"), and so was `down`, which left the service running. `down` here stops it
    // (Docker's `down` without the profile leaves it running and exits 0, which is the one place
    // kern does more). Starting verbs keep the profile rule.
    if matches!(
        action,
        ComposeAction::Down
            | ComposeAction::Stop
            | ComposeAction::Kill
            | ComposeAction::Ps
            | ComposeAction::Logs
            | ComposeAction::Port
            | ComposeAction::Wait
            | ComposeAction::Events
            | ComposeAction::Rm
            | ComposeAction::Top
            | ComposeAction::Exec
            | ComposeAction::Cp
            | ComposeAction::Images
    ) {
        crate::set_global_env("COMPOSE_PROFILES", "*");
    }
    // The override `docker compose` would have loaded, appended so it merges LAST (see
    // `default_override_for` for the three conditions and what each one was measured against).
    let with_override: Vec<String>;
    let files: &[String] = match default_override_for(files, files_from) {
        Some(extra) => {
            eprintln!(
                "kern: note: also loading {extra} (docker compose loads it too; set COMPOSE_FILE \
                 to pin an exact list)"
            );
            with_override = files
                .iter()
                .cloned()
                .chain(std::iter::once(extra))
                .collect();
            &with_override
        }
        None => files,
    };
    // The FIRST file names the project (pod, relative paths, `.env` location), as in Docker.
    let file = files
        .first()
        .map(String::as_str)
        .ok_or_else(|| Error::Compose("compose needs at least one file".to_string()))?;
    let text = read_compose_file(std::path::Path::new(file))
        .map_err(|e| Error::Compose(format!("reading {file}: {e}")))?;
    // Docker loads a `.env` sitting next to the compose file and uses it for `${VAR}` interpolation.
    // Without this, every real project (nearly all ship one) silently substituted EMPTY: a
    // `"${PORT}:80"` became `":80"` and a `${POSTGRES_PASSWORD}` became blank, with only a warning.
    // Absent/unreadable `.env` → an empty table, i.e. exactly the previous behaviour.
    // `--env-file` REPLACES the project `.env` (Docker's rule), and is required to exist when named:
    // a typo'd path must not silently fall back to no interpolation at all.
    let dotenv = match env_file {
        Some(p) => crate::compose::parse_dotenv(
            &std::fs::read_to_string(p)
                .map_err(|e| Error::Compose(format!("--env-file {p}: {e}")))?,
        ),
        None => {
            let read = |p: &std::path::Path| {
                std::fs::read_to_string(p)
                    .map(|t| crate::compose::parse_dotenv(&t))
                    .unwrap_or_default()
            };
            let project_env = compose_dir(file).join(".env");
            let project = read(&project_env);
            // A RUN THAT NAMED NO FILE IS CONFIGURED BY THE WORKING DIRECTORY'S `.env` TOO, and its
            // values win: see `ComposeFilesFrom` for the measurement. Read once when the two are
            // the same file, which is the ordinary case of `kern compose up` beside the file.
            let cwd_env = std::path::Path::new(".env");
            let same =
                std::fs::canonicalize(cwd_env).ok() == std::fs::canonicalize(&project_env).ok();
            if files_from == ComposeFilesFrom::Named || same {
                project
            } else {
                project.overlaid_by(read(cwd_env))
            }
        }
    };
    // COMPOSE'S OWN VARIABLES COME FROM THE `.env` TOO, which is what Docker means by loading that
    // file "both for self-configuration and interpolation". kern read `COMPOSE_PROFILES` from the
    // process environment alone, so a project that ships its profile selection in its `.env` - the
    // ordinary way to ship one - had every profiled service silently skipped.
    //
    // MEASURED on Sentry self-hosted, whose `.env` opens with `COMPOSE_PROFILES=feature-complete`:
    // 28 of its 55 services were reported "skipped - profile(s) [feature-complete] not active",
    // advising the reader to set a variable their file already sets.
    //
    // THE SHELL STILL WINS, and `--profile` (merged into the same variable above) with it: this only
    // fills in a value nobody supplied. One assignment, at the CLI boundary, exactly like the flag.
    if crate::global_env_str("COMPOSE_PROFILES")
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        if let Some(v) = dotenv
            .get("COMPOSE_PROFILES")
            .filter(|v| !v.trim().is_empty())
        {
            crate::set_global_env("COMPOSE_PROFILES", v);
        }
    }
    // The project name follows the same rule, in Docker's order: `-p` wins, then the environment,
    // then the `.env`, then the name kern derives from the file. Without it a stack that names
    // itself in its `.env` came up under a different name than `docker compose` gives it, so its
    // boxes and its pod answered to something else.
    let project_from_env = crate::global_env_str("COMPOSE_PROJECT_NAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            dotenv
                .get("COMPOSE_PROJECT_NAME")
                .filter(|v| !v.trim().is_empty())
                .map(str::to_string)
        });
    // THE MODE IS KNOWN HERE AND ONLY HERE, so it is handed to the parser rather than guessed there.
    // `networks:` means opposite things in the two wirings, and the parser's sentence about it is a
    // claim about what this run will do.
    // THE WIRING IS CHOSEN FROM THE FILE, so the parser cannot be told which one it is yet.
    //
    // A file that puts two services on networks with nothing in common has asked for a boundary, and
    // the only wiring that can give it one is a namespace per service. Deciding that needs the parse,
    // and the parse's own sentence about `networks:` needs the decision - so the parser is handed
    // `Undecided`, stays silent about `networks:` and `internal:`, and this function says both once
    // it knows. An explicit `--no-pod` or `--pod` settles it before the file is read at all.
    // ALWAYS `Undecided`, even when a flag settled the wiring before the file was read.
    //
    // The driver is the ONE emitter of the `networks:`/`internal:` sentences now, and letting the
    // parser also emit them when the mode happened to be known produced the file's note TWICE:
    // measured with `--pod`, the `networks: ignored` line appeared once from the parser's
    // `warn_once` and once from here. Two copies of one fact is the defect class this codebase keeps
    // paying for, and the fix is one emitter, not a second deduplication.
    let stack_net = crate::compose::StackNet::Undecided;
    if o.no_pod && force_pod {
        return Err(Error::Compose(
            "--no-pod and --pod ask for opposite wirings; pass one or neither (without either, kern \
             uses a namespace per service only when the file's `networks:` actually separate two \
             services)"
                .to_string(),
        ));
    }
    // THE FILE'S OWN DIRECTORY, not the working one: a cross-file `extends: {file: …}` resolves
    // against the file that wrote it (the Specification says so), and `kern compose -f
    // ../stack/compose.yaml` is run from somewhere else entirely. Each `-f` carries its own.
    let dir_of = |f: &str| {
        std::path::Path::new(f)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| std::path::PathBuf::from("."))
    };
    // DOCKER'S REFUSAL FIRST, in its words: compose-go converts, deduplicates and checks every file
    // against the Compose schema before it reads a service (see `kern_compose::schema`), and names
    // the file by its absolute path. `config --no-interpolate` checks the text as written, as
    // compose-go's `SkipInterpolation` does.
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
    let interpolate = !(action == ComposeAction::Config && config_flags.no_interpolate);
    // EVERY FILE READ ONCE, and checked once: the check's tree also carries the file's `name:`,
    // which the project name below reads instead of parsing each file a third time.
    let mut texts: Vec<String> = vec![text.clone()];
    for extra in files.iter().skip(1) {
        texts.push(
            read_compose_file(std::path::Path::new(extra))
                .map_err(|e| Error::Compose(format!("reading {extra}: {e}")))?,
        );
    }
    // DOCKER'S CHECK ON THE VERBS THAT BUILD FROM THE FILE. Docker validates on every verb; kern
    // does it where the file is about to create or describe something, and not on the read-only
    // verbs (`ps`, `logs`, `exec`, `port`, `stop`, `down`, ...), where a file `up` refuses cannot
    // have started anything. MEASURED on the VPS (ab-measure, 40 paired runs): the check cost
    // `compose ps` +5.2 ms on a 181-line file and +19.4 ms on a 1081-line one, against HEAD.
    let validating = matches!(
        action,
        ComposeAction::Up
            | ComposeAction::Start
            | ComposeAction::Restart
            | ComposeAction::Run
            | ComposeAction::Build
            | ComposeAction::Pull
            | ComposeAction::Push
            | ComposeAction::Config
            | ComposeAction::Watch
            | ComposeAction::Systemd
    );
    let checks: Vec<crate::compose::schema::DockerCheck> = files
        .iter()
        .zip(&texts)
        .filter(|_| validating)
        .map(|(f, t)| {
            crate::compose::schema::docker_check(
                t,
                &dotenv,
                Some(dir_of(f).as_path()),
                &crate::compose::schema::file_label(f, &cwd),
                interpolate,
            )
        })
        .collect();
    let refusal_of = |i: usize| checks.get(i).and_then(|c| c.refusal.clone());
    // ONE FILE: profiles are decided inside the parse, as they always were. SEVERAL: every file is
    // read with its profiles left open, merged left to right, and the decision is taken ONCE on the
    // result, which is Docker's order. MEASURED 2026-11-12: deciding them per file refused
    // murtaza-nasir/maestro and perminder-klair/subwave, both accepted by docker, because the base
    // dropped a profile-gated service and its GPU override was then added as a service with no image.
    // An `include:` is read under the same boundary as every other path: the operator's root when
    // there is one, else each document's own directory.
    let include_root = crate::commands::project_root_override();
    let mut boxes = if files.len() > 1 {
        // EVERY TEXT FIRST, because a `!reset` or `!override` in file N removes its key from what files
        // 0..N built, which is Docker's merge; kern merges interpreted services, so the key is
        // dropped from each earlier file's tree before it is read. See `merge_tag_keys`.
        let tagged: Vec<Vec<(String, String)>> = texts
            .iter()
            .map(|t| crate::compose::merge_tag_keys(t))
            .collect::<Result<_, _>>()
            .map_err(Error::Compose)?;
        let later = |i: usize| -> Vec<(String, String)> { tagged[i + 1..].concat() };
        let mut merged = crate::compose::schema::refused_or(refusal_of(0), || {
            crate::compose::parse_stack_file_in_dropping(
                &texts[0],
                &dotenv,
                stack_net,
                Some(dir_of(&files[0]).as_path()),
                include_root.as_deref(),
                &later(0),
            )
        })
        .map_err(Error::Compose)?;
        // Merge every additional `-f`, left to right (see `merge_stacks` for the exact rules).
        for (i, extra) in files.iter().enumerate().skip(1) {
            let over = crate::compose::schema::refused_or(refusal_of(i), || {
                crate::compose::parse_stack_file_in_dropping(
                    &texts[i],
                    &dotenv,
                    stack_net,
                    Some(dir_of(extra).as_path()),
                    include_root.as_deref(),
                    &later(i),
                )
            })
            .map_err(Error::Compose)?;
            merged = crate::compose::merge_stacks(merged, over);
        }
        crate::compose::apply_profiles(merged).map_err(Error::Compose)?
    } else {
        crate::compose::schema::refused_or(refusal_of(0), || {
            crate::compose::parse_with_env_in(
                &text,
                &dotenv,
                stack_net,
                Some(dir_of(&files[0]).as_path()),
                include_root.as_deref(),
            )
        })
        .map_err(Error::Compose)?
    };
    // Per-service validation, on the MERGED stack and UNCONDITIONALLY. Merged, because an override
    // legitimately carries no `image:` and only the result must be runnable. Unconditional, because
    // these are per-service facts that do not depend on how many files stated them: gated on
    // `files.len() > 1`, the single-file case skipped them entirely, which left a lone YAML stack
    // unchecked (the TOML parser refuses "nothing to run" itself, the YAML front end defers it here)
    // and let a `port:`/`PORT=` contradiction through in the common one-file case.
    crate::compose::validate_runnable(&boxes).map_err(Error::Compose)?;
    // THE PROJECT NAME IS DOCKER'S, in Docker's order: `-p`, then `COMPOSE_PROJECT_NAME`, then the
    // `name:` of the files (the last one that sets it), then the directory of the first file,
    // normalized. MEASURED on Docker Compose 5.3.1: a directory `usbim-assets` is the project
    // `usbim-assets` whatever file in it is read, its network `usbim-assets_usbim`, its containers
    // `usbim-assets-<service>-1`. kern named it `usbim-assets-<hash of the file>`, so `docker run
    // --network usbim-assets_usbim` and `docker exec usbim-assets-api-server-1` named nothing, and
    // `-f docker-compose.dev.yml` in the same directory was a different project.
    let declared_name: Option<String> = texts
        .iter()
        .rev()
        .find_map(|t| crate::compose::top_level_name(t, &dotenv));
    let defaulted = project.is_none() && project_from_env.is_none() && declared_name.is_none();
    let pod = match project {
        Some(p) => {
            if crate::commands::normalize_project_name(p) != p || p.is_empty() {
                return Err(Error::Compose(format!(
                    "invalid project name {}: must consist only of lowercase alphanumeric \
                     characters, hyphens, and underscores as well as start with a letter or number",
                    crate::compose::schema::go_quote(p)
                )));
            }
            p.to_string()
        }
        None => match project_from_env.clone() {
            // ⛔ VALIDATED AS `-p` IS. The variable comes from the environment or from the
            // project's own `.env`, which a cloned repository writes: unchecked, `../../tmp/x`
            // became the stack's name and `down` worked on the directory it named, killing the pid
            // recorded there and deleting its files.
            Some(n) if crate::commands::normalize_project_name(&n) != n => {
                return Err(Error::Compose(format!(
                    "invalid project name {}: must consist only of lowercase alphanumeric \
                     characters, hyphens, and underscores as well as start with a letter or number",
                    crate::compose::schema::go_quote(&n)
                )));
            }
            Some(n) => n,
            None => {
                let n = match &declared_name {
                    Some(d) => crate::commands::normalize_project_name(d),
                    None => compose_pod_name(file),
                };
                if n.is_empty() {
                    return Err(Error::Compose("project name must not be empty".to_string()));
                }
                n
            }
        },
    };
    // A STACK STILL RUNNING UNDER THE NAME KERN USED BEFORE keeps it until it is taken down: its
    // boxes, its pod and its relays carry that name, and a `down` or `ps` under the new one would
    // find nothing of it. Said once; `down` then `up` moves it.
    let legacy = crate::commands::legacy_pod_name(file);
    let running_as_legacy = defaulted
        && legacy != pod
        && (crate::pod::holder_pid(&legacy).is_some()
            || crate::registry::list()
                .iter()
                .any(|i| i.pod == legacy || i.name.starts_with(&format!("{legacy}-"))));
    let pod = if running_as_legacy {
        eprintln!(
            "kern: note: this stack is running under the name kern gave it before, '{legacy}'; \
             `down` and `up` move it to '{pod}', the name Docker gives it"
        );
        legacy.clone()
    } else {
        pod
    };
    // Docker's container names carry the replica number (`<project>-<service>-1`); a stack still
    // running under the old name keeps the old ones (`<project>-<service>`).
    let numbered = !running_as_legacy;

    // PROJECT-SCOPED BOX NAMES. Docker names a container `<project>-<service>`; kern used the bare
    // service name, and box names are global, so two projects that both have a `db` (or `web`, or
    // `api` - the most common names there are) could not coexist: the second `up` failed with
    // "a box named 'db' is already running".
    //
    // The rename happens HERE, once, right after parsing: `depends_on` lists are rewritten with it, so
    // everything downstream (topological order, conditional waits, exit sidecars, health lookups,
    // liveness) keeps working on one consistent set of names without knowing about projects at all.
    // The bare service name is registered as a pod ALIAS below, so peers still reach each other as
    // `db` inside the stack - the name that appears in the compose file is the name that resolves.
    // `start` brings back what there was: only an `up` sets a count.
    let sets_count = action == ComposeAction::Up;
    let surplus = expand_replicas(&mut boxes, scale, &pod, sets_count)?;
    // Replicas above the count this `up` asks for: stopped as a compose teardown stops a service.
    if !surplus.is_empty() {
        let running: Vec<String> = surplus
            .iter()
            .filter(|n| is_box_alive(n))
            .cloned()
            .collect();
        if !running.is_empty() {
            println!("→ scaling down, stopping: {}", running.join(", "));
            let _ = crate::commands::inspect::stop_with_grace(
                &running,
                false,
                None,
                crate::commands::DeafInit::KillIdle,
            );
        }
        for n in &surplus {
            crate::commands::remove_logs_of(n);
        }
        crate::registry::clear_waitexit_pod(&pod, &surplus);
    }
    let service_names: Vec<String> = boxes.iter().map(|b| b.name.clone()).collect();
    let box_name_of = resolve_box_names(&mut boxes, &pod, numbered);
    let replica_names = replica_names(&boxes, &surplus, &pod);
    // `up --remove-orphans`, AS DOCKER READS IT: this project's boxes the file no longer names are
    // stopped and removed before the file's own come up, so an old service still holding a port does
    // not fail the new `up` on a bind conflict. The flag was parsed for `up` and advertised in the
    // help, and only `down` acted on it. HERE, after `resolve_box_names`: membership is read in box
    // names, the ones the registry holds.
    if action == ComposeAction::Up && remove_orphans {
        let orphans = crate::commands::remove_orphan_boxes(&boxes, &pod);
        if !orphans.is_empty() {
            println!(
                "compose up: {} orphan(s) stopped: {}",
                orphans.len(),
                orphans.join(", ")
            );
        }
    }
    let box_name = |svc: &str| {
        box_name_of
            .get(svc)
            .cloned()
            .unwrap_or_else(|| scoped_box_name(&pod, svc, numbered))
    };
    // Selectors from the command line name SERVICES; map them onto the boxes they now identify.
    // `--index N` names replica N of the first service: the service `<name>-N` (1 is the service).
    let indexed: Vec<String> = services
        .iter()
        .enumerate()
        .map(|(i, s)| match index {
            Some(n) if i == 0 && n > 1 => format!("{s}-{n}"),
            _ => s.clone(),
        })
        .collect();
    // A SERVICE NAMED ON THE COMMAND LINE IS ALL OF ITS REPLICAS, as `logs web` and `stop web` are
    // under Docker, unless `--index` picked one.
    let services: Vec<String> = indexed
        .iter()
        .flat_map(|s| {
            let mut v: Vec<String> = Vec::new();
            if service_names.iter().any(|n| n == s) {
                v.push(box_name(s));
                // `port`, `exec`, `cp` and `run` address ONE box, replica 1 unless `--index`
                // says otherwise, as Docker's do.
                let one_box = matches!(
                    action,
                    ComposeAction::Port
                        | ComposeAction::Exec
                        | ComposeAction::Cp
                        | ComposeAction::Run
                );
                if index.is_none() && !one_box {
                    for b in boxes
                        .iter()
                        .filter(|b| b.replica_of.as_deref() == Some(s.as_str()))
                    {
                        v.push(b.name.clone());
                    }
                }
            } else {
                v.push(s.clone());
            }
            v
        })
        .collect();
    let services = &services[..];

    // AN `external: true` NETWORK MUST EXIST BEFORE A STACK MAY USE IT, which is what Docker does.
    //
    // The key means "this network is not mine, somebody else made it and other projects are on it".
    // Creating it here would turn a typo in the name into a second, empty network whose members
    // resolve nothing - the exact failure the key exists to prevent - and it would do so silently,
    // because an empty network looks just like one whose peers have not come up yet.
    //
    // REFUSED FOR EVERY VERB THAT WOULD WIRE THE STACK, and NOT for `config`: a dry run answers what
    // the file means, and a file is not wrong because a network has not been created on THIS machine
    // yet. `config` names the missing network as a difference instead, which is what the
    // compatibility measurement reads.
    let external_nets: Vec<String> = {
        let mut v: Vec<String> = boxes
            .iter()
            .flat_map(|b| b.external_networks.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let missing_nets: Vec<&String> = external_nets
        .iter()
        .filter(|n| !crate::network::exists(n))
        .collect();
    if !missing_nets.is_empty() {
        if matches!(
            action,
            ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart | ComposeAction::Run
        ) {
            return Err(Error::Compose(format!(
                "network {} declared `external: true`, which means this file does not create it: \
                 make it first with `kern network create {}`. Docker refuses the same file for the \
                 same reason",
                missing_nets
                    .iter()
                    .map(|n| format!("'{n}'"))
                    .collect::<Vec<_>>()
                    .join(", "),
                missing_nets
                    .iter()
                    .map(|n| (*n).clone())
                    .collect::<Vec<_>>()
                    .join(" ")
            )));
        }
        eprintln!(
            "kern: warning: compose: network {} is declared `external: true` and does not exist on \
             this machine; `up` would refuse the stack, as Docker does. `kern network create {}` \
             makes it",
            missing_nets
                .iter()
                .map(|n| format!("'{n}'"))
                .collect::<Vec<_>>()
                .join(", "),
            missing_nets
                .iter()
                .map(|n| (*n).clone())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }

    // NAMED VOLUMES BELONG TO THE PROJECT, as they do under Docker. Done here, before the verbs
    // split, so `config` prints the name that will be mounted and `down -v` removes the name that
    // was. See `scope_named_volumes` for the measurement that made this necessary.
    let owned_volumes = scope_named_volumes(&mut boxes, &pod);
    // A VOLUME THE FILE PUTS AT A DIRECTORY (`driver_opts: {type: none, o: bind, device: <dir>}`)
    // is a kern volume at that directory, made here, on the verbs that start boxes only: `config`
    // reports the file and makes nothing. Scoped as every named volume of the project is.
    if matches!(
        action,
        ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart | ComposeAction::Run
    ) {
        for b in &boxes {
            for (key, dir) in &b.volume_paths {
                let name = if b.named_volumes.contains(key) {
                    key.clone()
                } else {
                    format!("{pod}_{key}")
                };
                crate::volume::ensure_at_path(&name, dir)?;
            }
        }
    }
    // THE OLD NAME'S VOLUMES ARE MOVED TO THE NEW ONE, so taking Docker's project name loses no
    // data: `<old>_<volume>` becomes `<project>_<volume>` when the new name does not exist yet and
    // nothing has the old one mounted. Only by a bring-up, which is about to mount them.
    if defaulted
        && !running_as_legacy
        && legacy != pod
        && matches!(
            action,
            ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart
        )
    {
        let scope = format!("{pod}_");
        for v in &owned_volumes {
            let Some(bare) = v.strip_prefix(&scope) else {
                continue;
            };
            let old = format!("{legacy}_{bare}");
            match crate::volume::rename_if_absent(&old, v) {
                Ok(true) => eprintln!(
                    "kern: note: volume '{old}' is now '{v}', the stack's name under Docker's \
                     naming; its data is unchanged"
                ),
                Ok(false) => {}
                Err(e) => eprintln!("kern: warning: compose: volume '{old}' kept its name: {e}"),
            }
        }
    }
    // THE MIGRATION NOTE BELONGS TO A BRING-UP, NOT TO A READING OF THE FILE. It reports what is on
    // this machine's disk, so emitting it from `config` made a STATIC answer depend on local state:
    // MEASURED on the neutral corpus, where leftover volumes from unrelated stacks made 15 files
    // print it and cost the measured rate 12 points that had nothing to do with the files. `config`
    // answers what the file means; only a verb that is about to MOUNT something needs to say where
    // the old contents are.
    if matches!(
        action,
        ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart
    ) {
        for note in legacy_volume_notes(&owned_volumes, &pod) {
            eprintln!("kern: note: {note}");
        }
    }

    // A `--filter`/service selection narrows the read-only verbs to the named services; empty = all.
    // Validated up front so a typo names itself instead of silently matching nothing.
    //
    // `port` IS THE ONE VERB WHOSE POSITIONALS ARE NOT ALL SERVICE NAMES: it takes
    // `<service> <container-port>`. Running the port through this check reported a mistyped NUMBER as
    // an unknown service, which sends the reader to look for a service that was never meant to exist.
    // Only the first positional is a name here; the arm itself validates the port, and does it as a
    // port.
    // `cp` IS THE OTHER VERB WHOSE POSITIONALS ARE NOT SERVICE NAMES: they are `<service>:<path>`
    // and `<host path>`, neither of which can match a service, so running them through this check
    // refused every `cp` with "no service 'web:/etc/nginx.conf'" - a sentence about a service
    // nobody wrote. The arm itself resolves the service half and hands the rest to `kern cp`, which
    // reports a name that is not a box.
    let to_validate: &[String] = if action == ComposeAction::Port {
        services.get(..1).unwrap_or(&[])
    } else if action == ComposeAction::Cp {
        &[]
    } else if action == ComposeAction::Exec {
        // Only the FIRST positional is a service; everything after it is the command, which the
        // parser has already split off into `run_cmd`. Validating the rest would report a shell
        // word as a missing service.
        services.get(..1).unwrap_or(&[])
    } else {
        services
    };
    for (i, want) in to_validate.iter().enumerate() {
        if boxes.iter().any(|b| &b.name == want) {
            continue;
        }
        // A DOCKER VERB IS NOT A MISSING SERVICE. The parser takes the first bare word that is not
        // one of kern's verbs as the FILE and every later bare word as a SERVICE, so
        // `kern compose x.yml exec web sh` reported "no service 'exec' in x.yml" - a sentence about
        // a service the reader never wrote, for a verb they did. Only the FIRST positional can be a
        // mistaken verb; a later one really is a service name.
        if i == 0 {
            // The box the next word names, so the suggested command can be run as printed.
            let on_box = to_validate
                .get(1)
                .and_then(|next| boxes.iter().find(|b| &b.name == next || &b.service == next))
                .map(|b| b.name.as_str());
            if let Some(msg) = docker_only_verb_hint(want, on_box) {
                return Err(Error::Compose(msg));
            }
        }
        {
            return Err(Error::Compose(format!(
                // `b.service` is the name as WRITTEN IN THE FILE; `b.name` is the scoped box name
                // kern gives it. Listing the latter answered a typo with names the reader's file does
                // not contain, which is a worse sentence than saying nothing.
                "no service '{}' in {file} (services: {})",
                boxes
                    .iter()
                    .find(|b| &b.name == want)
                    .map(|b| b.service.as_str())
                    .unwrap_or(want.as_str()),
                boxes
                    .iter()
                    .map(|b| b.service.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    }
    // THE WIRING IS DECIDED HERE, BEFORE THE VERBS SPLIT, and said here for the same reason.
    //
    // `config` is the verb that answers "what will this file be", so it must give the same answer as
    // `up`. Deciding inside the `up` path put the selection after this dispatch and left `config`
    // saying nothing at all about `networks:` - which is exactly the split this file already closed
    // once, for the `--no-pod` trade and again for the segregated pairs. One decision, before the
    // fork, read by every verb.
    //
    // AUTO-SELECTION: a file whose `networks:` leave two services with nothing in common has asked
    // for a boundary that ONE namespace cannot provide, so the stack is wired per service and the
    // boundary is real. Every other file keeps the pod, which is faster (measured previously at -34%
    // bulk throughput and -16% connection rate for the relay hop) and simpler. MEASURED on a neutral
    // corpus of 259 compose files, one per repository: 75 of them express segregation the pod
    // silently dropped, the largest remaining difference from Docker after the publish default.
    //
    // Never silent and never irreversible: the selection is announced with what it costs, and
    // `--pod` keeps the old wiring for anyone who prefers the speed to the boundary.
    let segregates = !crate::nopod::segregated_pairs(
        &boxes
            .iter()
            .map(|b| (b.service.clone(), b.networks.clone()))
            .collect::<Vec<_>>(),
    )
    .is_empty();
    // THE SECOND REASON ONE NAMESPACE CANNOT EXPRESS THE FILE: two services claiming the same
    // internal port. Docker runs such a stack because each container has its own namespace; kern
    // used to refuse it outright. MEASURED on a real project (`AP0827/Multi-Threaded-Web-Server`, an
    // app and a modsecurity proxy both on 8080): `config` errored, and the same file with `--no-pod`
    // parsed and ran. A file Docker runs and kern refuses is the difference this implementation
    // exists to remove, so the collision now SELECTS the wiring that expresses it instead of ending
    // the run. `--pod` still gets the refusal, which is the right answer for someone who asked for
    // one namespace.
    // THE IMAGES COME FIRST WHEN A BRING-UP IS ABOUT TO HAPPEN, because the decision below reads
    // them and a decision taken without them is taken wrong.
    //
    // MEASURED, and this is a RUNTIME defect and not a cosmetic one. Two services on
    // `memcached:1.6.34-alpine`, whose collision exists only in the image's EXPOSE and nowhere in
    // the file. On a machine that has never pulled it:
    //
    // ```text
    // up -d   ->  wiring: pod  ->  "1 service(s) died within 150ms of starting: a"
    // up -d   ->  wiring: bridge (the image is now cached)  ->  both services up
    // ```
    //
    // The same command, twice, two outcomes: the first `up` on a clean machine breaks the stack and
    // the second one fixes it. A later pass predicted exactly this shape from the `config`
    // behaviour and asked which side of the pull the decision falls on. It falls on the wrong one.
    //
    // Pulling here is also what Docker does: MEASURED on 29.6.2, `docker compose up -d` on a cold
    // cache prints every `Pulling` line before the first `Creating`, so the images are resolved as a
    // phase and the containers are made afterwards. The bytes are the same bytes the launch loop
    // would have fetched moments later.
    //
    // NOT for `config`, which must stay a dry run: there the answer is left provisional and SAID so
    // (`wiring-images-unread:`). For `up`, an image that cannot be fetched stops the stack HERE,
    // before any box starts (see `ensure_images_for_wiring`); the other verbs leave the decision
    // where it was, and the launch reports the failure with the service that wanted it.
    // What could not be fetched is KEPT, not acted on here: `up` refuses on it after the create
    // phase below, so a file the create phase refuses is refused for its own reason first (the
    // order Compose has: the file, then the images, then the containers).
    // THE LIVE VIEW of an `up` on a terminal (`--progress tty`, or `auto` on one), started before
    // the pulls and builds while this process has no thread yet, and dropped before the result
    // lines, or by any early return.
    let mut up_board = if action == ComposeAction::Up {
        // AN INTERRUPTED `up` SAYS WHAT MAY BE LEFT, and how to see it and take it down.
        crate::progress::say_on_interrupt(format!(
            "\nkern: interrupted: what this `up` created may be left behind; `kern compose {file} \
             ps` lists it, `kern compose {file} down` removes it\n"
        ));
        crate::progress::Board::start("kern compose up", &pod)
    } else {
        None
    };
    let unpulled = if matches!(
        action,
        ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart | ComposeAction::Run
    ) {
        ensure_images_for_wiring(&boxes)
    } else {
        Vec::new()
    };
    // NOW THAT IMAGES CAN BE READ, the health gates the parser deferred are decided. Before the
    // wiring note below, so a reader sees the gate's fate next to the rest of the stack's plan.
    crate::commands::settle_deferred_health_gates(&mut boxes);
    let declared_collision = crate::commands::pod_would_collide(&boxes);
    let collides = declared_collision.is_some()
        // THE SAME KNOWLEDGE THE WARNING HAS. A collision between two IMAGES' exposed ports is a
        // collision: kern named it and then ran the stack in one namespace anyway, where the second
        // service died of the EADDRINUSE the warning had just predicted. Measured on Sentry
        // (postgres and pgbouncer, both 5432) and on Supabase (studio and rest, both 3000).
        || !crate::commands::image_expose_collisions(&boxes).is_empty();
    // THE THIRD REASON ONE NAMESPACE CANNOT EXPRESS THE FILE: an `extra_hosts` entry that shadows a
    // service name. Under Docker each container has its own `/etc/hosts`, so a service mapping
    // `postgres` to a fixed address shadows the name for ITSELF and the file is unambiguous; one
    // shared namespace makes the two entries fight over a single file and kern refused the stack.
    // MEASURED: the two `bitmagnet` files in the corpus do exactly this, and both are files Docker
    // runs. They were being accepted only because a service with `network_mode:` used to fall onto
    // the implicit `default` network and segregate the stack by accident, so the refusal was already
    // reachable and was being dodged rather than answered.
    let hosts_collide = crate::commands::pod_hosts_collision(&boxes).is_some();
    // `--bridge` ANSWERS TWO OF THE THREE REASONS, so it must be consulted before the selection and
    // not after it. A port collision and an `extra_hosts` collision are both "one namespace cannot
    // hold this", and a bridge gives each service its own namespace: they are exactly what it is for.
    // Segregation is answered too, with ONE BRIDGE PER NETWORK: a service is attached to the bridges
    // of its own networks only, so two services with no network in common share no segment and no
    // route.
    //
    // Without this the flag was silently ignored on the files that need it most: MEASURED on a
    // two-service file where both bind 8080, `--bridge` fell through to the relay wiring and the
    // stack behaved as if the flag had not been typed.
    // A COLLISION SELECTS THE BRIDGE, NOT THE RELAY WIRING, and that is a correctness change rather
    // than a preference. Both reasons are "one namespace cannot hold this", and both wirings answer
    // it by giving each service its own namespace - but the relay wiring then BINDS the colliding
    // port inside each box to serve a peer's alias, and a workload that wants that port on
    // `0.0.0.0` cannot start. MEASURED on Docker's own `nginx-golang`, where `proxy` and `backend`
    // both bind 80: the pod cannot run it, the relay wiring kills `backend`, and the bridge answers
    // HTTP 200. A bridge costs one `veth` per service, which is less than a relay per ordered pair
    // per port.
    //
    // SEGREGATION GETS A BRIDGE PER NETWORK, which is Docker's arrangement exactly: one bridge per
    // compose network, each service attached to the bridges of the networks it names and to no
    // other, and no forwarding between them in the holder. It used to go to the relay wiring, which
    // held the boundary but reached a peer only on the ports it declared - so a service whose image
    // EXPOSEs nothing was unreachable by name until the file grew an `expose:` it does not need
    // under Docker.
    // WHERE THE WIRING CAME FROM, captured BEFORE the automatic decisions are folded into the two
    // flags below, because after that the answer is unrecoverable. Reported next to the wiring
    // itself: today `wiring: pod` can only mean "kern chose it", but once a compose file can pin the
    // wiring explicitly the same token will also mean "the file asked for it", and the two count in
    // opposite directions. One is the divergence from Docker that a default change would remove; the
    // other is a file that diverges ON PURPOSE and must not be counted as anything to fix. A census
    // taken after the change would otherwise not be comparable with one taken before it.
    let wiring_from_flag = no_pod || want_bridge || force_pod;
    // THE DEFAULT WIRING, AND THE ONE LINE THAT CHANGES IT.
    //
    // A bridge gives every service its OWN network namespace and therefore its own `127.0.0.1`,
    // which is Docker's arrangement. A pod gives the stack one shared namespace, which is faster and
    // is a WEAKER boundary than the reference: a service that binds loopback is private under Docker
    // and reachable by every peer here.
    //
    // WHAT IT COSTS, MEASURED: alternated runs of this binary, whole `up -d`, images warm, medians
    // of five (`scripts/wiring-cost.py`). A pod is FLAT at about 172 ms for 1, 4 or 8 services (paid
    // once, and the bring-up is concurrent per level); a bridge is 190 ms for 2, 195 for 4, 202 for
    // 8. It is nearly flat too, because the two things that made it per-service are gone: a veth
    // peer is created directly inside the member's namespace instead of being MOVED there, which
    // saves a full RCU grace period (14-22 ms) each, and every NAT is attached concurrently before
    // any service is released instead of one at a time (about 17 ms each). Before those two the same
    // eight-service stack cost +239 ms instead of +27.
    //
    // WHAT IT BUYS, MEASURED: on the neutral corpus 135 files carry the shared-loopback note and 101
    // carry nothing else, so the wiring is the single largest difference from Docker that remains.
    // A census of 22 of those stacks, read from inside with a probe that discriminates on both axes,
    // found 2 with a loopback-only listener and 0 with a collision; both of the 2 were then
    // classified NOMINAL (one publishes the port to the host itself, the other binds its own service
    // name, which a pod resolves to 127.0.0.1 and which Docker's peers reach just as well).
    //
    // So the benefit on the measured sample is silence, not correctness, and the cost is real. The
    // default is nevertheless the ARRANGEMENT THE REFERENCE HAS, because a runtime whose reason is
    // confinement does not ship a weaker boundary than the reference by default to save 20 ms,
    // and because "no exposure in 22 stacks" is not "no exposure".
    //
    // ONE SERVICE KEEPS THE POD: it has no peer to be separated from, so a bridge would buy nothing
    // and cost a namespace. `--pod` restores the old wiring for anyone who prefers the speed.
    // A FILE THAT ASKS FOR A SHARED NAMESPACE GETS ONE. `network_mode: service:X` is not a nicety
    // about naming, it is the tightest coupling compose can express: the service wants X's loopback,
    // X's interfaces, X's published ports and X's route out, which is how every gluetun-and-client
    // file on the internet puts one service behind another's VPN.
    //
    // MEASURED, AND IT IS WHY THIS CLAUSE EXISTS. Before the default became a namespace per service,
    // such a file got the pod and the key was satisfied. After, it was wired on a bridge: `client`
    // came up on 10.89.0.3 with `vpn` on 10.89.0.2, `nc 127.0.0.1 8080` from the client reached
    // nothing, and the traffic the file put behind a VPN went out directly. Silently: there WAS a
    // warning, and it was the pod arm of the note, claiming the key was satisfied.
    //
    // ONE NAMESPACE FOR THE WHOLE STACK IS COARSER THAN DOCKER, which puts only the naming service
    // in the named one and leaves the rest apart. It is what kern can express today, it is what
    // these files had until the default changed, and it satisfies the key rather than dropping it.
    // The note says which of the two a stack got, and `--bridge` still asks for the other and is
    // then told, truthfully, what it does not get.
    // ONLY WHEN ONE NAMESPACE IS ACTUALLY POSSIBLE, and that clause was added after the corpus gate
    // went red. Forcing the pod unconditionally turned five real files into REFUSALS: a stack whose
    // services collide on a container port cannot be a pod at all - kern says so at `config` and has
    // always said so - and `network_mode: service:` files are full of exactly that shape, because
    // the client and the VPN container in front of it routinely declare the same port. Docker
    // accepts those files and lets the second bind fail at run time.
    //
    // So the order is: honour the key when the wiring that honours it can be built, and otherwise
    // keep the bridge and SAY the key is not given, which the note's other arm does. Refusing the
    // file is the one answer that is worse than both, because it is the one Docker does not give.
    // `network_mode: service:` NO LONGER CHOOSES THE WIRING. It used to force one namespace for the
    // whole stack (coarser than Docker, which puts only the naming service in the named one), or the
    // relays when the file also separated services, and on a bridge it was not honoured at all: the
    // traffic a file put behind a VPN container went out directly. A box now JOINS the named
    // service's network namespace in every wiring (`--network container:`), which is Docker's
    // arrangement exactly, so the stack takes the wiring its other properties call for.
    // TWO SERVICES OF THE FILE, not of this `up`: a service under a profile that is not active now
    // joins this stack when an `up --profile` names it, and a pod made without a bridge cannot take
    // it then (see `kern_compose::services_skipped_by_profile`).
    let services_in_file = boxes.len() + kern_compose::services_skipped_by_profile();
    let auto_bridge =
        !no_pod && !force_pod && (segregates || collides || hosts_collide || services_in_file >= 2);
    let want_bridge = want_bridge || auto_bridge;
    // THE DEFAULT ARM SPEAKS FOR ITSELF, and does not borrow the sentence below.
    //
    // That sentence is built for a file that ASKS for something one namespace cannot give, and its
    // last clause ("`--pod` refuses the stack rather than running it with the separation dropped")
    // is TRUE only there: with `--pod` a colliding or segregating file is refused, and a file whose
    // only property is having two services is wired as a pod and run. Splicing the default case into
    // that frame printed a threat kern does not carry out, which is the class of defect this file
    // spends the most comment on. The default arm therefore prints its own line, and the `if` below
    // sees only the three cases the frame was written for.
    let default_bridge = auto_bridge && !collides && !hosts_collide;
    // ONLY WHERE THE WIRING IS ABOUT TO BE BUILT, OR ASKED FOR.
    //
    // The three arms below fire on a property of the FILE and are rare (a collision, a segregation,
    // an `extra_hosts:` self-address): about twenty files in 259. This one fires on "two services",
    // which is 71% of them, and it is emitted from the shared decision path every verb goes through
    // - so before this line `kern compose ... ps` and `... logs` printed a paragraph about bridges
    // above the output the reader asked for, on almost every stack. A note whose reader has already
    // seen it twice is a note that stops being read.
    //
    // `Config` is in the list because a dry run is where the question is asked on purpose.
    let wiring_is_the_subject = matches!(
        action,
        ComposeAction::Up
            | ComposeAction::Start
            | ComposeAction::Restart
            | ComposeAction::Run
            | ComposeAction::Config
    );
    // AND ONLY WHEN THE WIRING IS BUILT NOW: an `up` on a stack whose pod is already running builds
    // nothing, and the note was printed on every `up` (reported: "the notes are repeated").
    // `config` keeps it, because there the question is asked on purpose.
    let wiring_built_now =
        matches!(action, ComposeAction::Config) || crate::pod::holder_pid(&pod).is_none();
    if default_bridge && wiring_is_the_subject && wiring_built_now {
        eprintln!(
            "kern: note: compose: each of this stack's {} services gets its own network namespace \
             on a bridge, which is the arrangement Docker has: a port a service binds on its \
             127.0.0.1 stays private to it. That costs about 20 ms for the stack, nearly flat in \
             the number of services; `--pod` puts the whole stack in ONE namespace instead, which \
             is faster still and makes every loopback port reachable by every peer",
            boxes.len()
        );
    }
    // GATED ON THE SAME PREDICATE AS THE NOTE ABOVE, and it was not. This explains the WIRING kern
    // chose for a bring-up, and it was printed by every verb that loads the file - `ps`, `restart`,
    // `logs`, `port` - where no wiring is being decided and the reader cannot act on it. A field
    // report named it: the note "came out on every command". A standing note on a correct stack is
    // what teaches a reader to skim past kern's output, which costs more than the line buys.
    // Said when the wiring is BUILT, like the note above: it repeated on every `up` of a running
    // stack (reported as noise on a real stack).
    if wiring_is_the_subject && auto_bridge && !default_bridge && wiring_built_now {
        // NAMED, because an unactionable note is a note nobody acts on. The collision is identified
        // by service and by port when it comes from the FILE; when it comes from two images' EXPOSE
        // the names live in `image_expose_collisions`, so the generic wording stands for that case
        // rather than a claim this branch cannot support.
        let collision_detail = declared_collision.as_ref().map(|c| {
            format!(
                "puts '{}' and '{}' both on container port {}/{}",
                c.first,
                c.second,
                c.port,
                if c.udp { "udp" } else { "tcp" }
            )
        });
        let why = if segregates {
            "separates services with `networks:`".to_string()
        } else if let Some(detail) = collision_detail {
            detail
        } else if collides {
            "puts two services on the same internal port (from the images' own EXPOSE)".to_string()
        } else {
            "gives a service's own name a fixed address with `extra_hosts:`".to_string()
        };
        // THE 30 ms IS MEASURED AND BROKEN DOWN, because the breakdown is what decides whether the
        // bridge can ever become the default wiring. Alternated runs of this same binary, whole
        // `up -d`, image warm: a pod is FLAT at 172 ms for 1, 4 or 8 services (it is paid once and
        // the bring-up is concurrent per level), while a bridge is 198 ms for 1, 312 for 4 and 402
        // for 8 - about 30 ms per service. Of those 30, roughly 12 are the per-member NAT and 17
        // are the namespace, the veth and its addressing: the same 8 services on a bridge whose
        // network is `internal: true`, which gets no NAT at all (measured: 9 pasta processes for 8
        // members with outbound, 0 without, 1 for the whole pod), come up in 305 ms. So one NAT per
        // bridge instead of one per member would buy back 12 ms a service and not the other 17.
        let how = if segregates {
            "so kern gives each compose network its own bridge and each service its own network \
             namespace, attached to the bridges of its networks and no other, which is Docker's \
             arrangement. That costs about 20 ms for the stack"
        } else {
            "so kern gives each service its own network namespace on a bridge, which is Docker's \
             arrangement. That costs about 20 ms for the stack"
        };
        eprintln!(
            "kern: note: this file {why}, which ONE shared namespace cannot do, {how}; pass `--pod` \
             to keep one shared namespace instead, where kern refuses the stack rather than running \
             it with the separation dropped"
        );
    }
    // COMPUTED HERE, before the sentences about the wiring, because it decides the wiring too:
    // `start` on a stack running without a pod keeps it without one (see `use_pod` below), and a
    // sentence chosen without it described the bridge on a stack that ran on relays.
    let running_without_pod: Vec<String> = boxes
        .iter()
        .filter(|b| in_pod_network(b) && registry::find(&b.name).is_some_and(|i| i.pod.is_empty()))
        .map(|b| b.service.clone())
        .collect();
    let mode = stack_mode(no_pod, want_bridge, !running_without_pod.is_empty());
    // The two sentences the parser no longer says, said once, now that the wiring is settled.
    //
    // ONLY WHEN THE MEMBERSHIPS SEPARATE SOMETHING. A file can name three networks and still put
    // every pair of services on a shared one, and then the pod reaches exactly what the file says it
    // reaches: nothing is dropped, nothing is enforced, and "'networks:' ignored" is a warning about
    // a loss that did not happen. MEASURED on a neutral corpus of 259 files: 75 declared per-service
    // networks and only 11 of them actually separate a pair, so the sentence was firing on 64 files
    // where it had nothing to report - which is how a reader learns to skip the line that matters.
    // GATED LIKE THE WIRING NOTES ABOVE: it is a sentence about the wiring a bring-up chooses, and
    // `exec`, `ps`, `logs` or `down` choose none. MEASURED: `compose exec` printed it before every
    // command's output, and on a stack brought up with `--no-pod` it described the bridge wiring
    // the `exec` would have chosen rather than the relays the stack actually had.
    if segregates && wiring_is_the_subject {
        if let Some(note) = crate::compose::networks_note(mode) {
            eprintln!("kern: warning: compose: {note}");
        }
        if boxes.iter().any(|b| b.on_internal_network) {
            if let Some(note) =
                crate::compose::internal_note(mode, crate::compose::stack_is_internal_only(&boxes))
            {
                eprintln!("kern: warning: compose: {note}");
            }
        }
    }
    // `network_mode: service:X` ANSWERED HERE, for the reason the two sentences above are answered
    // here: what to say about it is a claim about the wiring, and the wiring is settled one line
    // above rather than while the file is being read. Outside the `segregates` block on purpose - a
    // file can reach the per-service wiring through a port collision without any `networks:` key at
    // all, and that stack is owed the sentence just as much.
    //
    // ONLY THE SHARES THAT RESOLVED. A target the file names but does not define was already
    // reported by the parser as naming no service, and listing it here again would put it in a
    // sentence that says what the wiring gives it - a claim about a service that does not exist.
    let net_share_pairs: Vec<(String, String)> = boxes
        .iter()
        .filter_map(|b| b.net_share.as_ref().map(|t| (b.service.clone(), t.clone())))
        .filter(|(_, target)| {
            boxes
                .iter()
                .any(|o| o.service == *target || o.name == *target)
        })
        .collect();
    // WHICH ARM OF THE NOTE IS TRUE DEPENDS ON THE NAMESPACES, NOT ON WHETHER A POD EXISTS. A
    // bridge-wired stack IS in a pod - the bridge lives in the pod's namespace - so asking `no_pod`
    // read `--bridge` as "one shared namespace" and printed the arm that says the key is satisfied
    // about a stack where every service has its own loopback. MEASURED: `wiring: bridge` printed
    // beside "every service in this stack shares ONE network namespace", with the two services on
    // 10.89.0.2 and 10.89.0.3 and nothing answering on the client's 127.0.0.1.
    //
    // `want_bridge` is read AFTER the automatic decision above has been folded into it, so this is
    // the wiring the stack will actually get and not the flag someone typed.
    // A NOTE AND NOT A WARNING: the key is satisfied in every wiring now. And only where the wiring
    // is the subject, like the other wiring notes, so `ps` and `logs` do not repeat it.
    if wiring_is_the_subject {
        if let Some(note) = crate::compose::net_share_note(mode, &net_share_pairs) {
            eprintln!("kern: note: compose: {note}");
        }
    }
    // THE MEMORY CEILING EVERY SERVICE ACTUALLY GETS, RESOLVED ONCE FOR THE WHOLE STACK.
    //
    // A Docker container with no `mem_limit:` has no memory limit and is bounded by the machine; a
    // kern box with no `--memory` used to get `kern box`'s 512 MiB default, so a service that runs
    // under Docker was OOM-killed at a number written NOWHERE in the file. MEASURED on a neutral
    // corpus of 259 files: 243 have at least one service in that position, which made it the largest
    // remaining difference from Docker after the publish default.
    //
    // A service with nothing written now gets the HOST'S RAM - the same bound Docker leaves it, and
    // the same decision the build step already took for the same measured reason - so the failure
    // stays attributable to the box's own cgroup instead of the host OOM killer choosing a victim.
    // `[kern] compose_memory_max` restores a strict ceiling and is a CEILING: it also caps a
    // `mem_limit:` that asks for more, because a limit a downloaded file can raise limits nothing.
    //
    // `--pull <policy>` OVERRIDES EVERY SERVICE'S `pull_policy:` for this invocation, which is what
    // `docker compose run --pull=never` means. Applied here, once, before any verb sees the boxes:
    // a flag honoured by `run` and not by `up` would be the same class of defect as a key honoured
    // by `up` and not by `pull`, which this file fixed two days ago.
    if let Some(p) = pull_override {
        for b in &mut boxes {
            b.pull = Some(p.to_string());
        }
    }
    // BEFORE THE VERB DISPATCH, so `config` shows the caps `up` applies. This file has paid three
    // times for a decision taken inside the `up` branch.
    if let Some(note) = apply_memory_policy(
        &mut boxes,
        crate::commands::compose_memory_policy(),
        crate::commands::host_meminfo_bytes("SwapTotal:"),
    ) {
        eprintln!("kern: note: compose: {note}");
    }
    // THE DIFFERENCES FROM DOCKER THAT BREAK NOTHING AND THEREFORE SAY NOTHING.
    //
    // Each is a difference the compatibility measurement CANNOT see, because that measurement counts
    // a file as compatible when kern prints nothing about it - the tool is kern's own warnings, so it
    // is blind by construction to whatever kern does not know it does. A service holding a socket
    // with no daemon behind it, and services sharing one loopback, both come up green and behave
    // differently from Docker. Closing that gap is naming them; the numbers move or they do not.
    if let Some(note) = crate::compose::docker_socket_note(&boxes) {
        eprintln!("kern: warning: compose: {note}");
    }
    // A BRIDGE POD IS NOT A SHARED NAMESPACE, and this sentence is only true of one. It says the
    // stack's services share `127.0.0.1`; on a bridge each of them has its own, which is the whole
    // reason the wiring exists. Keyed on `no_pod` alone it fired on every bridge stack and told the
    // reader the opposite of what was happening: MEASURED on the corpus, 17 files gained that
    // difference under `--bridge` instead of losing it.
    if let Some(note) = crate::compose::wiring_note(mode, boxes.len()) {
        eprintln!("kern: note: compose: {note}");
    }
    // Verbs that answer a question about the stack rather than changing it return here.
    // The read-only verbs answer questions about a bring-up, so they are told what that bring-up
    // would do, not which flag was typed: `--bridge` gives each service its own namespace exactly as
    // `--no-pod` does, and a check keyed on the flag refused files the bridge runs.
    // `privileged: true` IS DECIDED HERE, BEFORE ANY VERB, so `config` answers exactly what `up`
    // would do rather than describing a stack the bring-up will refuse to build that way. The grant
    // comes from the command line or the operator's own config, never from the file; without it the
    // field is cleared, so nothing downstream can emit the flag by accident.
    if let Some(note) = crate::commands::apply_privileged_grant(
        &mut boxes,
        allow_privileged || crate::commands::privileged_allowed_by_config(),
    ) {
        eprintln!("kern: note: compose: {note}");
    }
    // THE PRIVILEGED-PORT DECISION BELONGS BEFORE THE READ-ONLY VERBS, for `apply_privileged_grant`'s
    // reason directly above: `config` must answer what `up` would do. The collision check runs first
    // and on the ports THE FILE NAMES, so a file publishing 80 twice is refused saying 80 rather than
    // the port the shift would have moved both onto.
    check_port_collisions(&boxes)?;
    // WHAT HAPPENS TO A PRIVILEGED PORT IS DECIDED HERE, FOR THE WHOLE STACK, BEFORE ANYTHING RUNS.
    //
    // It used to be decided inside each box, which cannot see its peers: MEASURED on a two-service
    // file publishing `80` and `8080`, `web`'s 80 was moved onto the 8080 `other` had already bound
    // and `web` died with `Address already in use`, naming neither the move nor the service it
    // collided with. One plan over the union of the stack's ports cannot do that, and `config`
    // reports the same plan `up` will carry out.
    //
    // `refuse` refuses HERE too, for the reason the shift moved: at the box it is one service
    // failing after its peers have started, and the operator has to read a log to find out which.
    {
        let floor = crate::commands::unprivileged_port_start_at(
            "/proc/sys/net/ipv4/ip_unprivileged_port_start",
        );
        match crate::commands::privileged_port_policy() {
            Ok(true) => {
                let moved = crate::commands::shift_privileged_ports_across(&mut boxes, floor);
                if !moved.is_empty() {
                    let list = moved
                        .iter()
                        .map(|(svc, from, to)| format!("{svc} {from} -> {to}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    // THE ONE CLASS THE SHIFT BREAKS, named when it is actually in play. An ACME
                    // challenge is answered to a REMOTE certificate authority, which reaches the
                    // published address on 80 (HTTP-01) or 443 (TLS-ALPN) and never reads this
                    // note: Caddy's automatic HTTPS and Traefik's Let's Encrypt resolver both fail
                    // issuance on a moved port, and the error surfaces from the CA rather than from
                    // kern. Every other consequence of a shift is visible to whoever typed the
                    // command; this one is not.
                    let acme = if moved.iter().any(|(_, from, _)| *from == 80 || *from == 443) {
                        " A certificate authority cannot be redirected: if a service issues its own \
                         TLS certificates (Caddy's automatic HTTPS, Traefik with Let's Encrypt), \
                         ACME needs the CA to reach 80 or 443 themselves and issuance will fail \
                         here."
                    } else {
                        ""
                    };
                    // THE REMEDY THAT KEEPS THE FILE AS WRITTEN, named because a rootless peer
                    // names it and kern did not. podman refuses the same port with
                    // "you can add 'net.ipv4.ip_unprivileged_port_start=80' to /etc/sysctl.conf
                    // (currently 1024)", which tells the reader how to make their compose file work
                    // unchanged. kern moved the port and offered only `privileged_port = "refuse"`,
                    // which turns a moved port into a failed one: the two options it named were
                    // "different" and "broken", and the one that gives the file what it asked for
                    // was missing. The floor is read from the host, so the number in the sentence is
                    // this machine's and not a constant.
                    eprintln!(
                        "kern: note: this host binds from {floor} upward, so kern publishes these \
                         on a port it can bind: {list}. The service still listens where its own \
                         config says it does. To keep the port the file asks for, lower the floor on \
                         this host: `sudo sysctl -w net.ipv4.ip_unprivileged_port_start=80` (add it \
                         to /etc/sysctl.conf to survive a reboot), which is what a rootless daemon \
                         needs too. Set `[kern] privileged_port = \"refuse\"` to fail instead of \
                         moving them.{acme}"
                    );
                }
            }
            Ok(false) => {
                // ONE SENTENCE PER SERVICE, with all of its ports: caddy publishes 80 and 443, and
                // "caddy publishes 80; caddy publishes 443" reads like two different problems.
                let low: Vec<String> = boxes
                    .iter()
                    .filter_map(|b| {
                        let ports: Vec<String> = crate::commands::declared_host_ports(b)
                            .into_iter()
                            .filter(|p| *p < floor)
                            .map(|p| p.to_string())
                            .collect();
                        (!ports.is_empty())
                            .then(|| format!("{} publishes {}", b.service_name(), ports.join(", ")))
                    })
                    .collect();
                if !low.is_empty() {
                    return Err(Error::Compose(format!(
                        "{}, and this host only lets an unprivileged process bind from {floor} \
                         upward. `[kern] privileged_port = \"refuse\"` is set, so kern does not \
                         move it: publish a port at or above {floor}, or lower \
                         `net.ipv4.ip_unprivileged_port_start` on the host.",
                        low.join("; ")
                    )));
                }
            }
            Err(e) => eprintln!(
                "kern: warning: {e}; a privileged port is moved rather than refused, which is the \
                 default"
            ),
        }
    }
    // `ipv4_address:` IS A QUESTION `config` MUST ANSWER, and it was answered only at bring-up.
    //
    // MEASURED on the corpus: of the 29 files kern wires with relays, 19 pin a service with
    // `ipv4_address:` and for 16 of them `kern compose <file> config` said nothing at all. That key
    // is how those files address each other - ICS simulations, data diodes, router topologies - and
    // under the relay wiring a box claims only its OWN address, so the service answers there and a
    // peer connecting to it does not. A dry run that stays silent about it is the silence this
    // project treats as the expensive defect, not a missing feature.
    //
    // THE SAME SENTENCE, from the same function the bring-up calls: only the wiring selection is
    // repeated here, because at this point the file's wiring is known and the registry's is not.
    // The bring-up keeps its own call, where `use_pod` also reflects a stack that is already
    // running without a pod, and prints the subnet notes that belong to it.
    if matches!(action, ComposeAction::Config | ComposeAction::Systemd) {
        let pairs: Vec<(String, String)> = boxes
            .iter()
            .flat_map(|b| {
                b.net_ipv4
                    .iter()
                    .map(move |ip| (b.service.clone(), ip.clone()))
            })
            .collect();
        // A BRIDGE PER NETWORK says what the bring-up says, from the same two functions: which
        // subnets were replaced and which pinned addresses fall outside every network.
        if want_bridge && segregates && !no_pod {
            let (nets, mut notes) = stack_bridge_networks(&boxes)?;
            notes.extend(bridge_plan(&boxes, &nets, false, &live_bridge_addrs())?.1);
            for n in notes {
                eprintln!("kern: warning: compose: {n}");
            }
        } else {
            let note = if want_bridge {
                let mut declared: Vec<&str> = boxes
                    .iter()
                    .filter_map(|b| b.net_subnet.as_deref())
                    .collect();
                declared.sort_unstable();
                declared.dedup();
                crate::compose::net_ipv4_bridge_note(bridge_cidr_for(&declared), &pairs)
            } else {
                crate::compose::net_ipv4_note(mode, &pairs)
            };
            if let Some(note) = note {
                eprintln!("kern: warning: compose: {note}");
            }
        }
    }
    // `config`'s answer, as Docker Compose prints it, from the same files and the same `.env`.
    // `-q` VALIDATES AND PRINTS NOTHING, as Docker's does, and the validation is done by then (the
    // parse and Docker's check above): rendering the project only to drop it cost `config -q` the
    // whole emitter (MEASURED on the VPS, +6.0 ms on 181 lines, +31 ms on 1081).
    let config_yaml = if action == ComposeAction::Config && !ps_services && !ps_quiet {
        let answer = render_config(
            files,
            &dotenv,
            &pod,
            config_flags,
            ps_format,
            remove_volumes,
            services,
        )?;
        // `-o FILE`: the answer goes there, as Docker writes it (only when there is one).
        match config_flags.output.as_deref() {
            Some(path) if !ps_quiet => {
                if !answer.is_empty() {
                    std::fs::write(path, &answer)
                        .map_err(|e| Error::Compose(format!("writing {path}: {e}")))?;
                }
                Some(String::new())
            }
            _ => Some(answer),
        }
    } else {
        None
    };
    if run_terminal_verb(
        action,
        &mut boxes,
        &TerminalOpts {
            stop_timeout,
            kill_signal,
            ignore_pull_failures,
            build_args,
            rmi,
            pod: &pod,
            file,
            tail,
            follow,
            log_timestamps,
            log_window,
            no_log_prefix,
            all,
            services,
            own_namespaces: no_pod || want_bridge,
            wiring_from_flag,
            // A bridge stack has NO relays: its members meet on a real network. See the field's doc.
            relay_wiring: no_pod && !want_bridge,
            allow_device_grants,
            remove_volumes,
            remove_orphans,
            ps_quiet,
            ps_services,
            ps_format,
            config_yaml,
        },
    )? {
        return Ok(());
    }

    // A STACK'S MODE IS READ FROM THE REGISTRY, NOT FROM A FILE'S PRESENCE.
    //
    // The first version inferred it from the relay plan existing on disk, which is a presence test
    // standing in for a state: `down` removes that directory but a SIGKILL, an OOM or a reboot does
    // not, so a leftover file made the next `up` behave as though a stack were running when none was.
    // The registry holds facts about processes that exist, and a no-pod box carries an EMPTY pod
    // field (measured), so "some box of this stack is up and is in no pod" is the same question asked
    // of something that cannot be stale.

    // `up` WITHOUT `--no-pod` ON SUCH A STACK IS AMBIGUOUS, so it is refused.
    //
    // It is either a forgotten flag or a deliberate move back into a pod, and nothing on disk can say
    // which. Both readings are defensible, which is exactly when inferring is wrong: one of them
    // silently changes the stack's network topology. `start` answers differently and carries the
    // mode, because "put back what was running" has only one reading.
    //
    // THIS SITS BEFORE THE RECONCILER, and the first version did not. Placed after it, `up` on a
    // stack whose definitions still match returns "already up to date" and exits 0 without ever
    // reaching the check, which is the same silent success it was written to prevent.
    if action == ComposeAction::Up && !no_pod && !running_without_pod.is_empty() {
        return Err(Error::Compose(format!(
            "this stack is already running WITHOUT a pod: {} {} up with no pod. `up` without \
             --no-pod would move {} back into one, and kern will not guess which you meant. Either \
             pass --no-pod to keep the stack as it is, or run `kern compose {file} down` first to \
             bring it up in a pod.",
            running_without_pod.join(", "),
            if running_without_pod.len() == 1 {
                "is"
            } else {
                "are"
            },
            if running_without_pod.len() == 1 {
                "it"
            } else {
                "them"
            },
        )));
    }

    // `external: true` MEANS "DO NOT CREATE IT", so a missing one is a refusal and not a warning.
    //
    // kern auto-creates a named volume on first use, which is the right answer for a volume the file
    // owns and the worst possible answer for this one: the key is written precisely when the data
    // belongs to something else, and handing the service a fresh empty directory instead lets it
    // start, find nothing, and initialise over the top of where the real data was supposed to be.
    // Docker refuses the stack; kern used to say nothing at all, because the top-level `volumes:`
    // block was skipped unread.
    //
    // ON THE MUTATING PATH ONLY, deliberately, and this is not the `config`-must-agree-with-`up`
    // class: the answer depends on which volumes exist ON THIS HOST rather than on anything in the
    // file, so it is not a fact `config` is being asked about. Docker draws the line in the same
    // place (`docker compose config` renders such a file, `up` refuses it).
    if let Some(msg) =
        missing_external_volumes(&boxes, |n| crate::volume::volumes_dir().join(n).exists())
    {
        return Err(Error::Compose(msg));
    }

    let mut levels = crate::compose::topo_levels(&boxes).map_err(Error::Compose)?;
    // `start` launches only what is NOT already running. Filtering the LEVELS (not `boxes`) keeps the
    // dependency graph exactly as computed - dropping a service from `boxes` would make its dependents
    // reference an unknown name - and keeps every level entry backed by a real box.
    // A SERVICE SELECTION NARROWS WHAT IS STARTED, and it did not before: `start b` on an a/b/c
    // stack launched all three, because the selector reached the read-only verbs and stopped there.
    // Filtered on the LEVELS for the same reason `start` is just below - dropping a service from
    // `boxes` would leave its dependents naming a box that is no longer there.
    //
    // `up` EXPANDS to what the named services depend on and the others do not, which is Docker
    // Compose's split: `up web` has to bring the `db` it declares or it starts something that cannot
    // work, while `start web` and `restart web` are instructions about web alone.
    if !services.is_empty() {
        // `--no-deps` TURNS THE EXPANSION OFF, which is what `up -d --no-deps --build web` is for:
        // redeploying one service without restarting the database under it. Honoured HERE and not
        // only in `run`, because a flag that parses and changes nothing is the defect this codebase
        // refuses everywhere else, and it would have been one the moment `run` introduced the flag.
        let wanted: std::collections::HashSet<String> = if action == ComposeAction::Up && !no_deps {
            crate::compose::with_dependencies(&boxes, services)
        } else {
            services.iter().cloned().collect()
        };
        for level in &mut levels {
            level.retain(|n| wanted.contains(n));
        }
    }
    // ⛔ A POD WHOSE HOLDER IS GONE HAS MEMBERS THAT RUN AND REACH NOTHING. Its namespaces, its
    // bridge and its published ports went with the holder, and every member still running read as
    // up to date, so `up` and `start` left the stack broken and said it was fine (see
    // `pod::holder_lost`). Those members are stopped here, before either verb decides what is
    // running, so the bring-up below creates the pod again and starts them in it.
    if matches!(action, ComposeAction::Up | ComposeAction::Start) && crate::pod::holder_lost(&pod) {
        let cut_off: Vec<String> = boxes
            .iter()
            .filter(|b| registry::find(&b.name).is_some_and(|i| i.pod == pod))
            .map(|b| b.name.clone())
            .collect();
        if !cut_off.is_empty() {
            let short: Vec<String> = cut_off
                .iter()
                .map(|n| short_service_name(&boxes, n, &pod))
                .collect();
            println!(
                "→ pod '{pod}' lost its holder, the process that owns its network: its services \
                 run but reach neither each other nor their published ports. Recreating: {}",
                short.join(", ")
            );
            let _ = crate::commands::inspect::stop_with_grace(
                &cut_off,
                false,
                None,
                crate::commands::DeafInit::KillIdle,
            );
        }
    }
    if action == ComposeAction::Start {
        for level in &mut levels {
            level.retain(|n| !is_box_alive(n));
        }
        if levels.iter().all(|l| l.is_empty()) {
            println!("compose start: every service is already running");
            return Ok(());
        }
    }
    // Docker resolves a RELATIVE bind source (`./certs:/dst`, `.:/app`) against the compose file's
    // directory. kern's `-v` needs an absolute path or a named volume, so rewrite relative binds here
    // to absolute (confined under the compose dir - traversal guard, like a build context). A `named:`
    // source or an already-absolute `/host:/dst` passes through untouched.
    //
    // ⛔ BEFORE THE BUILDS AND THE PULLS, because it costs nothing and they cost minutes. MEASURED
    // in the field: Kokoro-FastAPI's file, whose `../../web` bind kern refuses outside a repository,
    // downloaded its multi-GB image for nine minutes and was refused after it.
    //
    // ⛔ AND BEFORE THE DRIFT DETECTION BELOW, which hashes the same flags the launch records. It ran
    // after it: the launch recorded the hash of `/abs/x:/x` and the next `up` compared it with the
    // hash of `./x:/x`, so a service with a relative bind was "changed" at every `up` and recreated
    // with its connections dropped. MEASURED 2026-11-14 on a web stack (nginx with its config bound
    // from `./nginx`, two APIs with `./app`): every `up -d` on the healthy stack recreated all three,
    // and on a four-service file only the one with `./x:/x` was recreated; v0.33.0 the same.
    resolve_relative_binds(&mut boxes, file, &crate::commands::compose_root(file)?)?;
    // DRIFT DETECTION. `up` on a running stack used to fail with "a box named 'x' is already
    // running", so an edit to the compose file was never applied and the user had to know to run
    // `down` first. Reconcile instead: a service whose definition still matches is LEFT ALONE (no
    // needless restart, no dropped connections), one whose definition changed is stopped here so the
    // launch loop below recreates it from the new definition.
    //
    // This is only safe because `up` now verifies the stack after bring-up: without that check a
    // service that dies immediately would be recreated on every invocation, silently, forever.
    // The boxes this `up` leaves running as they are: the ones whose hosts file a change of replica
    // count has to reach (see `network::set_box_names`).
    let mut kept_boxes: Vec<String> = Vec::new();
    // The services the reconcile below recreates: stopped AFTER the builds (see there).
    let mut stale_to_stop: Vec<String> = Vec::new();
    // Running `build:` services under `--build`, with the hash they were launched with: decided once
    // their images are built (see the reconcile below and the builds).
    let mut decide_after_build: Vec<(String, String)> = Vec::new();
    if action == ComposeAction::Up {
        let mut kept = 0usize;
        let mut stale: Vec<String> = Vec::new();
        // Services that are NOT running and that `--force-recreate` makes anew: their old runs'
        // logs go too. MEASURED on Docker Compose 5.3.1: a service that had died, brought back with
        // `up -d --force-recreate`, logs only its new run; kern's `logs` still began with the dead
        // run's `httpd: applet not found`.
        let mut fresh: Vec<String> = Vec::new();
        for level in &mut levels {
            level.retain(|n| {
                let Some(b) = boxes.iter().find(|b| &b.name == n) else {
                    return true;
                };
                match registry::find(n) {
                    None => {
                        if matches!(recreate, RecreatePolicy::Always) {
                            fresh.push(n.clone());
                        }
                        true // not running: launch it
                    }
                    Some(inst) => match reconcile_decision(&inst, &definition_hash(b), recreate) {
                        // UNDER `--build` A BUILT SERVICE IS DECIDED AFTER ITS BUILD: whether its
                        // image changed is known only then. Kept in the plan for now.
                        Reconcile::UpToDate
                            if build_policy == crate::commands::BuildPolicy::Always
                                && b.build.is_some() =>
                        {
                            decide_after_build.push((n.clone(), inst.def_hash.clone()));
                            true
                        }
                        Reconcile::UpToDate => {
                            kept += 1;
                            kept_boxes.push(n.clone());
                            false
                        }
                        Reconcile::Recreate => {
                            stale.push(n.clone());
                            true
                        }
                    },
                }
            });
        }
        for n in &fresh {
            crate::commands::remove_logs_of(n);
        }
        if !fresh.is_empty() {
            crate::registry::clear_waitexit_pod(&pod, &fresh);
        }
        if !stale.is_empty() {
            let short: Vec<String> = stale
                .iter()
                .map(|n| short_service_name(&boxes, n, &pod))
                .collect();
            // SAY WHICH REASON, because the two are not the same news. "The file changed" invites a
            // reader to go and look at what changed; under `--force-recreate` nothing changed and
            // sending them to diff the file would be sending them nowhere.
            match recreate {
                RecreatePolicy::Always => {
                    println!("→ --force-recreate, recreating: {}", short.join(", "))
                }
                _ => println!("→ definition changed, recreating: {}", short.join(", ")),
            }
            stale_to_stop = stale.clone();
        }
        // What this `up` leaves as it is, is up: its row said `pulled`, and stayed "in progress" to the end.
        for n in &kept_boxes {
            crate::progress::service(n, "running", "");
        }
        if kept > 0 && levels.iter().all(|l| l.is_empty()) {
            // A SCALE-DOWN STARTS NOTHING, so the plan below is never reached: the replicas it
            // stopped are taken out of the running boxes' hosts files here.
            forget_stopped_replicas(&kept_boxes, &replica_names, &surplus);
            println!("compose up: {kept} service(s) already up to date");
            return Ok(());
        }
        if kept > 0 {
            println!("→ {kept} service(s) already up to date, left running");
        }
    }
    // Static rejection of conditions that can NEVER be satisfied - caught here, not left to time out
    // at runtime (adversarial pass 2d). `topo_order` above already rejects cycles and unknown deps.
    validate_conditions(&boxes)?;
    // Static rejection of DUPLICATE published host ports: the bring-up below is CONCURRENT per level,
    // so two services on the same host port would race for the bind - one wins, the other dies with
    // EADDRINUSE buried in its own log while `up` still reports success (a silent partial failure,
    // empirically confirmed). Caught here from the parsed file: deterministic, before any box starts.
    check_port_collisions(&boxes)?;
    // Self-gated (see its doc comment): `config` and `systemd` reach the SAME rejection through the
    // same call, so the dry run can never disagree with the bring-up about what is startable.
    // THE ARGUMENT IS "DOES EACH SERVICE HAVE ITS OWN NAMESPACE", not "was --no-pod typed". All
    // three checks below are about ONE SHARED NAMESPACE: two services cannot both bind a port, two
    // cannot set the same `net.*` sysctl differently, and one `/etc/hosts` cannot hold two entries
    // for a name. `--bridge` gives each service its own namespace, so none of the three applies, and
    // asking the raw flag refused a stack the bridge runs perfectly well.
    let own_namespaces = no_pod || want_bridge;
    check_pod_global_conflicts(&boxes, own_namespaces)?;
    // Self-explaining (see its doc): a device grant a compose file asked for needs a command-line
    // acknowledgement, because the file cannot reach the command line.
    //
    // ⛔ NOT FOR `exec`: it enters a box that is ALREADY RUNNING and grants nothing; the grant was
    // given, or refused, by the `up` that started it. MEASURED in the field (jellyfin's documented
    // file on WSL2): `up --allow-device-grants` brought the service up healthy, and every following
    // `kern compose exec jellyfin ...` was refused with "asks for a GPU and nothing granted it".
    // docker asks nothing at exec, and neither does `kern exec` on the same box.
    // THE SERVICES THIS VERB STARTS, the one rule both the device gate and the builds read: no
    // selection is the whole file, `--no-deps` the services named, otherwise those and what they
    // depend on, as docker reads `up <svc>` and `run <svc>`.
    let starting = services_started(&boxes, services, no_deps);
    // ⛔ ONLY THOSE ARE GATED. MEASURED 2026-11-14: `up -d agent` and `run --rm agent ...`, on a
    // file whose `ollama` service asks for a GPU, were refused over `ollama`, which neither verb
    // was starting; docker starts `agent`.
    if action != ComposeAction::Exec {
        if let Some(msg) =
            device_grant_problem(only(&boxes, starting.as_deref()), allow_device_grants)
        {
            return Err(Error::Compose(msg));
        }
    }
    // Softer sibling: two services whose IMAGES expose the same port without either DECLARING it (two
    // nginx on :80, two node apps on :3000). Best-effort and cache-only (never pulls just to warn),
    // a WARNING not an error because an image's EXPOSE is a hint, not a guaranteed bind.
    warn_image_expose_collisions(&boxes, own_namespaces);
    // THE ESCAPE HATCH SAYS WHAT IT COSTS. `--no-pod` is what the port-collision refusal sends people
    // to, and it is not free: MEASURED on the same two-service stack, `getent hosts db` answers
    // `127.0.0.1 db db` in a pod and NOTHING under `--no-pod`. Trading a loud refusal at bring-up for
    // a silent name-resolution failure inside a service, with nothing said in between, is the shape
    // this project treats as the expensive kind of defect. Once per bring-up, not once per service.
    // THE UNDECLARED-PORT NOTE BELONGS HERE, at config time: it follows from the file alone, and its
    // whole value is arriving before a service logs `Connection refused`.
    // THE RELAY WIRING, not "its own namespace": a relay is built per DECLARED port, and a bridge
    // builds none - its members reach any port of a peer by name. Printed for a bridge stack this
    // note tells an operator to declare a port that nothing needs.
    if let Some(note) = no_pod_undeclared_ports_note(&boxes, no_pod && !want_bridge) {
        eprintln!("{note}");
    }
    // The peer-names note does NOT belong here: it promises the colliding pairs, and those are
    // measured from the RUNNING services. Printed at this point it was separated from them by the
    // whole build, so it moved next to them; see the relay block below.
    // A pod shares ONE network namespace, so a `net.*` sysctl written on one service applies to every
    // service in the stack and the last one to start wins. The file makes it look per-service; say so
    // rather than let an operator tune one service and silently retune the others.
    if !no_pod && boxes.len() > 1 {
        for b in &boxes {
            for kv in b.sysctls.iter().filter(|s| s.starts_with("net.")) {
                let key = kv.split('=').next().unwrap_or(kv);
                eprintln!(
                    "kern: warning: compose: service '{}': sysctl '{key}' applies to the WHOLE pod (services \
                     share one network namespace) - the last service to start wins; use --no-pod for \
                     per-service network settings",
                    b.name
                );
            }
        }
    }
    let self_exe =
        std::env::current_exe().map_err(|e| Error::Compose(format!("locating kern: {e}")))?;
    // Docker's PROJECT DIRECTORY: every service's box runs with CWD = the compose file's dir, so a
    // relative `env_file: ./x.env`, `-v ./data:/d`, or `rootfs: ./root` resolves against it (as Docker
    // anchors them) instead of against kern's own CWD - which broke `up` from any other directory. The
    // box reads `env_file` before the systemd-scope re-exec, and `systemd-run --scope` keeps the cwd, so
    // both the pre- and post-re-exec resolutions land in the project dir.
    let project_dir = compose_dir(file);

    // A MISSING `env_file:` stops the file before any build or download: see `missing_env_file`.
    if action != ComposeAction::Exec {
        let starting = if services.is_empty() {
            None
        } else {
            Some(crate::compose::with_dependencies(&boxes, services))
        };
        crate::commands::missing_env_file(&boxes, &project_dir, starting.as_ref())?;
    }

    // Compose `build:` - build each service's image via `kern build` BEFORE the launch loop, so a box
    // with `build:` gets a real image to run. Four hardenings the adversarial pass demanded, because
    // `build:` is the first place the YAML parser drives a privileged operation on host paths:
    //  1. `context`/`dockerfile` are CONFINED under the compose file's directory (traversal guard).
    //  2. `build.args` are already `${VAR}`-interpolated by the parser (never literal `${VAR}`).
    //  3. a build failure fails the WHOLE `up` with a linked message ("service X: build failed …"),
    //     since a box whose image never built can't start (and its depends_completed/healthy peers
    //     would hang) - fail-fast beats a half-up stack.
    //  4. `image:` + `build:` together = the image when it is here or can be pulled, else build AND
    //     tag as `image` (Docker's rule, see `BuildPolicy`); a `build:` with no `image:` gets a
    //     synthesized tag and is always rebuilt. Which of the two images runs is always said.
    // `run`'s stdout is the WORKLOAD'S. Every other verb here narrates to a terminal and its stdout
    // is kern's to use. See `resolve_builds_narrating`.
    //
    // ⛔ `exec` BUILDS NOTHING, which is what Docker does and what the verb means. It enters a box
    // that is ALREADY RUNNING - the arm below refuses with "is not running" otherwise - so every
    // image it could need exists by definition, and an image it does not need cannot make the
    // difference. Before this, `kern compose exec web sh` ran the whole `build:` section of the file
    // first and printed all of it, so entering a running container cost a rebuild and buried the
    // command's own output under it. There is nothing after this call that exec consumes from a
    // build: it reads the service's name, its workdir and its user, and finds the box in the
    // registry.
    if action != ComposeAction::Exec {
        // ONLY WHAT WILL START IS BUILT, as docker does: `up <svc>` and `run <svc>` build that
        // service and its dependencies, `--no-deps` the service alone, and no selection the whole
        // file. MEASURED in the field: `kern compose up ollama ollama-webui` on
        // valiantlynx/ollama-docker built the file's `app` service too, which nothing was starting.
        let needed = starting.clone();
        crate::commands::resolve_builds_for(
            &mut boxes,
            file,
            &self_exe,
            action != ComposeAction::Run,
            needed.as_deref(),
            build_args,
            build_policy,
        )?;
    }

    // `--build`: a running built service whose image the build changed is recreated, one whose
    // image is the same is left running, as Docker compares image IDs.
    if !decide_after_build.is_empty() {
        let mut unchanged: Vec<String> = Vec::new();
        let mut rebuilt: Vec<String> = Vec::new();
        for (n, launched) in &decide_after_build {
            let Some(b) = boxes.iter().find(|b| &b.name == n) else {
                continue;
            };
            if launched.is_empty() || *launched == crate::commands::definition_hash(b) {
                unchanged.push(n.clone());
            } else {
                rebuilt.push(n.clone());
            }
        }
        for level in &mut levels {
            level.retain(|n| !unchanged.contains(n));
        }
        if !rebuilt.is_empty() {
            let short: Vec<String> = rebuilt
                .iter()
                .map(|n| short_service_name(&boxes, n, &pod))
                .collect();
            println!("→ image rebuilt, recreating: {}", short.join(", "));
            stale_to_stop.extend(rebuilt);
        }
        if !unchanged.is_empty() {
            let short: Vec<String> = unchanged
                .iter()
                .map(|n| short_service_name(&boxes, n, &pod))
                .collect();
            println!("→ image unchanged, left running: {}", short.join(", "));
        }
    }

    // ⛔ THE RECREATED SERVICES STOP AFTER THE BUILDS, as Docker builds and then recreates. MEASURED
    // on Docker Compose 5.3.1 with `up -d --build --force-recreate --no-deps api-server`: the old
    // container served while the image built; kern stopped it first and the service was down for
    // the whole build, and stayed down when the build failed.
    if !stale_to_stop.is_empty() {
        let stale = &stale_to_stop;
        // Before the launch loop so the name is free when it is recreated. Docker's grace, as
        // every compose teardown: see `DeafInit::KillIdle`.
        let _ = crate::commands::inspect::stop_with_grace(
            stale,
            false,
            None,
            crate::commands::DeafInit::KillIdle,
        );
        // A RECREATED service starts a new history, as a new container does under Docker: its
        // logs and its exit record go with the old box.
        for n in stale {
            crate::commands::remove_logs_of(n);
        }
        crate::registry::clear_waitexit_pod(&pod, stale);
    }
    if action == ComposeAction::Up {
        // `-V/--renew-anon-volumes`: AFTER the stop and BEFORE the launch loop, which is the only
        // window where the volume is neither held by the old box nor yet needed by the new one. A
        // volume still mounted by a running box cannot be removed from under it, and one removed
        // after the launch would come back empty under a service already reading it.
        //
        // SCOPED TO THE SERVICES THIS `up` IS ABOUT TO START, which after the stop above is exactly
        // what `levels` still holds. Docker's `-V` renews the volumes of the containers it
        // recreates, not of the ones it leaves running, and the difference is not cosmetic: the
        // wider reading deletes storage out from under a service nobody asked to touch.
        if renew_anon_volumes {
            let launching: std::collections::HashSet<&str> =
                levels.iter().flatten().map(String::as_str).collect();
            let scope = format!("{pod}_");
            let renew: std::collections::HashSet<String> = boxes
                .iter()
                .filter(|b| launching.contains(b.name.as_str()))
                .flat_map(|b| b.volumes.iter())
                .filter_map(|v| v.split_once(':').map(|(src, _)| src))
                .filter_map(|src| src.strip_prefix(&scope))
                .filter(|bare| bare.starts_with("anon-"))
                .map(str::to_string)
                .collect();
            let n = remove_project_volumes_matching(&boxes, &pod, |bare| renew.contains(bare))?;
            if n > 0 {
                println!("→ --renew-anon-volumes: {n} anonymous volume(s) discarded");
            }
        }
    }

    // `run` DIVERGES HERE, after the builds and the bind resolution and before the bring-up: it
    // needs a service's fully resolved definition and none of the stack-wide launch that follows.
    // `exec` diverges at the same point but NOT for the same reason, and the difference is the one
    // above: `run` starts a new box and may need an image built for it, while `exec` enters one that
    // is already running and the build above is skipped for it entirely. Both are answered before the
    // bring-up, and not in the terminal-verb function, because that function has no access to
    // `run_cmd`.
    if action == ComposeAction::Exec {
        let Some(target) = services.first() else {
            return Err(Error::Compose(format!(
                "exec needs a service: `kern compose {file} exec <service> <command…>`"
            )));
        };
        let Some(b) = boxes.iter().find(|b| &b.name == target) else {
            return Err(Error::Compose(format!(
                "exec: no service '{target}' in {file}"
            )));
        };
        if registry::find_ref(&b.name).is_none() {
            return Err(Error::NotRunning(format!(
                "service '{}' is not running; `kern compose {file} up -d {}` first, or use \
                 `kern compose {file} run {} <command…>` for a one-off",
                b.service_name(),
                b.service_name(),
                b.service_name()
            )));
        }
        // `exec` REPLACES THIS PROCESS'S STATUS with the command's (it calls `process::exit` with
        // the code), which is Docker's behaviour: `compose exec -T web sh -c 'exit 7'` exits 7 there
        // and here. The service's own working directory is used, as Docker uses the container's.
        //
        // AND THE SERVICE'S OWN USER, which is the same rule applied to the same question. Docker's
        // `compose exec` runs as the user the service declares; this entered as box root, so a file
        // written from an `exec` landed owned by root inside a box whose workload runs as someone
        // else, and `whoami` answered differently here than there. MEASURED on a service with
        // `user: "5050"`: the workload reported 5050 and `compose exec ... id -u` reported 0.
        // `kern exec <box>` does the same since 0.56.0; `-u root` is the root way in.
        return crate::commands::exec(
            &b.name,
            run_cmd,
            &[],
            b.workdir.as_deref(),
            unsafe { libc::isatty(0) } == 1,
            crate::commands::ExecAs::Workload,
        );
    }
    // A fresh epoch token for THIS `up`. Stamped into every `depends_completed` target's exit sidecar
    // and required to match on read, so a sidecar left by a previous `up` of the same stack can't
    // satisfy this run's wait (adversarial pass 1a). Uniqueness only needs to hold within this
    // process's lifetime; our pid + a monotonic-ish clock read is plenty and needs no rng/new deps.
    let up_token = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );

    // Auto-pod: a stack gets a shared network (name resolution + outbound) unless the user opts out
    // or every box already shares the host net (`--net`). Reuse an existing pod so `up` is
    // idempotent.
    //
    // THE COUNT IS NOT THE CONDITION. This read `boxes.len() >= 2`, because a pod's OTHER job is
    // letting services reach each other by name and one service has nobody to reach. But the pod is
    // also the only thing that attaches `pasta`, so a ONE-service stack came up with no egress at
    // all: not "no DNS", no route. MEASURED with the reporter's own file (one service, published
    // port, two binds): `curl http://1.1.1.1` failed in 0 ms, and the box's `/etc/resolv.conf` came
    // from the IMAGE and looked perfectly healthy, which is why it reads as a DNS fault. A single
    // service is the first thing anyone tries.
    // A POD ONLY FOR A STACK WITH A SERVICE TO PUT IN IT: one whose services all keep their own
    // network mode (`host`, `none`) made a pod nobody joined, announced its outbound, and removed it
    // again saying every service had exited, about a `network_mode: none` service that was running
    // (measured; Docker says nothing of the kind).
    let mut use_pod = !no_pod && boxes.iter().any(in_pod_network);
    // `start` CARRIES THE MODE, from the same registry fact the refusal above uses.
    //
    // MEASURED, and it is the reason this exists rather than a precaution. Bring a stack up with
    // `--no-pod`, stop ONE service, and run `kern compose <file> start` (which is exactly what
    // `watch` does on every edit): without this, the flag is gone, the restarted service joins a pod
    // the others are not in, its peers' relays still point into the namespace it no longer has, and
    // `start` exits 0. A `nc` to the peer still CONNECTS, because the relay's listener is up in the
    // box that did not restart, so even a careful check reports success while no byte crosses.
    //
    // It is announced rather than applied in silence: a flag that takes effect without having been
    // typed is worth one line.
    if use_pod && !running_without_pod.is_empty() {
        use_pod = false;
        eprintln!(
            "kern: note: this stack is running without a pod ({} {} up with no pod); starting in \
             the same mode, so peers stay reachable",
            running_without_pod.join(", "),
            if running_without_pod.len() == 1 {
                "is"
            } else {
                "are"
            },
        );
    }
    let use_pod = use_pod;
    // THE BRIDGE WIRING: A POD THAT HOLDS A BRIDGE INSTEAD OF A LOOPBACK.
    //
    // WHY IT EXISTS. A shared namespace is fast and is the one thing kern does that Docker does not:
    // every service sees the same `127.0.0.1`, so two services cannot both bind a port and a port one
    // binds on the loopback is reachable by every peer. The wiring kern had for a private loopback
    // pays a TCP relay per ORDERED PAIR PER PORT, which is quadratic and takes a port the workload
    // may want. On a bridge each service keeps its own namespace and its own loopback and meets its
    // peers at their addresses: Docker's arrangement, one `veth` per service, no relay.
    //
    // MEASURED on Docker's own `nginx-golang`, which fails under BOTH older wirings because `proxy`
    // and `backend` each bind port 80 and neither declares it: in a shared namespace the second
    // cannot bind, and without a pod kern's own relay takes the port first.
    //
    // A FILE WHOSE `networks:` SEPARATE SERVICES gets one bridge per network: see
    // `stack_bridge_networks` and `bridge_plan`.
    // THE FILE'S OWN NETWORK IS USED WHEN IT DECLARES ONE, and that is what makes `ipv4_address:`
    // honoured rather than approximated: the address the file pinned IS the address the service
    // answers on, which is Docker's arrangement. Without it kern invents a network, the declared
    // addresses fall outside it, and a peer that hard-codes one has no route.
    //
    // ONE BRIDGE CARRIES ONE NETWORK. A file that declares two subnets is told which one was taken,
    // because silently picking decides where a service answers.
    // OWNED, not borrowed from `boxes`: the `run` dispatch below needs `&mut boxes` (it applies the
    // one-off's `--entrypoint`), and a `&str` held from here would pin the whole slice immutably for
    // the rest of the function.
    let declared: Vec<String> = {
        let mut v: Vec<String> = boxes.iter().filter_map(|b| b.net_subnet.clone()).collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    // ONE BRIDGE PER NETWORK when the file's `networks:` separate services: see
    // `stack_bridge_networks`. Its first network's subnet is the `bridge_cidr` the rest of this
    // function already reads, so everything that only asks "is there a bridge" keeps asking that.
    let bridge_nets: Vec<(String, String)> = if want_bridge && use_pod && segregates {
        let (nets, notes) = stack_bridge_networks(&boxes)?;
        for n in notes {
            eprintln!("kern: note: compose: {n}");
        }
        nets
    } else {
        Vec::new()
    };
    let bridge_cidr: Option<&str> = if let Some((_, first)) = bridge_nets.first() {
        Some(first.as_str())
    } else if want_bridge && use_pod {
        match declared.first() {
            // A subnet kern cannot build a bridge on (a /31, an IPv6 prefix, a typo) falls back to
            // kern's own rather than failing the stack: the addresses then do not match, and the
            // note below says so.
            Some(cidr) if kern_isolation::pod_bridge_parts(cidr).is_some() => {
                if declared.len() > 1 {
                    eprintln!(
                        "kern: note: compose: this file declares {} subnets and one bridge carries \
                         one: kern uses {cidr}. A service pinned inside another one keeps its \
                         address on its own loopback but is not reachable there by a peer",
                        declared.len()
                    );
                }
                Some(cidr)
            }
            Some(cidr) => {
                eprintln!(
                    "kern: note: compose: '{cidr}' is not a network kern can put a bridge on \
                     (expected an IPv4 network with a prefix between 8 and 30), so the stack meets \
                     on {COMPOSE_BRIDGE_CIDR} instead and an `ipv4_address:` from that subnet is \
                     not the address a peer reaches"
                );
                Some(COMPOSE_BRIDGE_CIDR)
            }
            None => Some(COMPOSE_BRIDGE_CIDR),
        }
    } else {
        None
    };
    // ONE SHARED NETWORK NAMESPACE FOR THE WHOLE STACK: a pod with no bridge. NAMED ONCE, because
    // "a pod" is not the question: a bridge stack is a pod too, and each of its members has its own
    // loopback and needs its own NAT. Asked as `use_pod`, a `links:` alias on a bridge resolved to
    // the service's own `127.0.0.1`.
    let shared_ns = use_pod && bridge_cidr.is_none();
    // `network_mode: service:X` IN A STACK WITH A NAMESPACE PER SERVICE: the box joins X's network
    // namespace (`--network container:<X's box>`), so it has no address, no NAT, no relay and no name
    // of its own on the stack's networks, and every plan below is built without it. In ONE shared
    // namespace there is nothing to join: the key is satisfied by the wiring itself.
    //
    // A TARGET ON THE HOST NETWORK IS NOT JOINED: it has no namespace of its own to enter, and the
    // parser already said the posture is not carried across.
    let joins: std::collections::HashMap<String, String> = if shared_ns {
        std::collections::HashMap::new()
    } else {
        boxes
            .iter()
            .filter(|b| in_pod_network(b))
            .filter_map(|b| {
                let t = b.net_share.as_deref()?;
                let target = boxes.iter().find(|o| o.service == t || o.name == t)?;
                (!target.net).then(|| (b.name.clone(), target.name.clone()))
            })
            .collect()
    };
    // DOCKER'S TWO REFUSALS, in Docker's words (measured with `docker compose up`): a published port
    // would be the target's port under this service's name, and the hostname belongs to the
    // namespace being joined.
    for name in joins.keys() {
        if let Some(b) = boxes.iter().find(|b| &b.name == name) {
            if !b.ports.is_empty() {
                return Err(Error::Compose(format!(
                    "service '{}': conflicting options: port publishing and the container type \
                     network mode (`network_mode: service:` shares another service's network, so \
                     publish the port on that service), as Docker refuses it",
                    b.service_name()
                )));
            }
            if b.hostname.is_some() {
                return Err(Error::Compose(format!(
                    "service '{}': conflicting options: hostname and the network mode (the name \
                     belongs to the network namespace it joins), as Docker refuses it",
                    b.service_name()
                )));
            }
        }
    }
    let joins = &joins;

    // `ipv4_address:` ANSWERED HERE TOO, and for the same reason: the key is honoured in one wiring
    // and only half honoured in the other, so the parser cannot say which without knowing the
    // wiring. Pairs are (service, address); a service on two networks contributes two.
    let net_ipv4_pairs: Vec<(String, String)> = boxes
        .iter()
        .flat_map(|b| {
            b.net_ipv4
                .iter()
                .map(move |ip| (b.service.clone(), ip.clone()))
        })
        .collect();
    // THREE WIRINGS, THREE DIFFERENT FACTS about the same key, so the bridge gets its own sentence
    // rather than the pod's: there the address is an alias on a shared loopback and the PORT picks
    // the service, here it is the service's own address on the file's own network.
    // A bridge per network places each pinned address on ITS network, and the plan says what it
    // could not place; the one-bridge sentence would name a single network that is not the whole
    // story.
    let ipv4_note = match bridge_cidr {
        Some(_) if !bridge_nets.is_empty() => None,
        Some(cidr) => crate::compose::net_ipv4_bridge_note(cidr, &net_ipv4_pairs),
        // `use_pod` and not `no_pod`: a stack running without a pod is started without one.
        None => crate::compose::net_ipv4_note(
            if use_pod {
                crate::compose::StackNet::Pod
            } else {
                crate::compose::StackNet::PerService
            },
            &net_ipv4_pairs,
        ),
    };
    if let Some(note) = ipv4_note {
        eprintln!("kern: warning: compose: {note}");
    }
    if want_bridge && !use_pod {
        eprintln!(
            "kern: note: --bridge needs a pod to hold the bridge, and this stack is wired without \
             one; it keeps the per-service relay wiring"
        );
    }
    // THE PRE-EXEC GATE IS ACTIVE EXACTLY WHEN PEER RELAYS WILL BE BUILT, and that condition is
    // written once here rather than re-derived at the three points that consume it. A stack with no
    // relays has no network to finish building, so its boxes exec the moment they are set up and the
    // gate costs nothing but the variable being unset.
    // THE GATE IS ABOUT NAMESPACES BEING BUILT FROM OUTSIDE, not about the pod. Two things are done
    // to a box while it is held: peer relays, and the NAT. A bridge stack has no relays but every
    // member gets its own NAT, and pasta configures an interface INSIDE the box's namespace from
    // outside it - a workload already running would see no route one instant and a route the next.
    // MEASURED: with the gate keyed on `!use_pod`, a bridge member came up with an address on the
    // bridge, reached its peers, and could not reach the internet at all.
    //
    // A ONE-SERVICE BRIDGE STACK IS HELD TOO. The `> 1` is a relay argument (one service has no
    // peers), and it does not carry over: one service still needs its route.
    let gate_active = bridge_cidr.is_some() || (!use_pod && boxes.len() > 1);
    // WHICH SERVICES GET EGRESS, decided once, from the file, before anything starts.
    //
    // In a pod this is empty: the pod itself carries one NAT for every member, and attaching a
    // second per box would put two default routes in one namespace.
    //
    // Without a pod each service has its own namespace, so egress is per service - which is the
    // first time `internal: true` can mean what it says in Compose. A service every one of whose
    // networks is marked internal gets NO NAT, and that is a real boundary: there is no route in its
    // namespace at all, not a filter that has to stay correct. Every other service gets one, which
    // is what Docker gives it.
    //
    // A SERVICE WITH `restart:` IS EXCLUDED, for the same reason it is excluded from the gate: it is
    // installed as a systemd unit and started later by the manager, so `up` never holds it and there
    // is no safe instant to attach a NAT to. It is already named in the bring-up note.
    // ON A BRIDGE EVERY MEMBER NEEDS ITS OWN NAT: the pod's single NAT lives in the holder's
    // namespace, which a bridge member is not in. The rule is about ONE SHARED NAMESPACE and not
    // about the word "pod", which is why the argument is the shared-namespace question.
    let outbound_for: std::collections::HashSet<String> =
        outbound_targets(&boxes, shared_ns, use_pod)
            .into_iter()
            .filter(|n| !joins.contains_key(n))
            .collect();
    // Armed only in the branch that CREATES the pod, so an `up` onto a pod that already existed can
    // never remove it. Declared out here because the guard has to outlive that branch: it is the whole
    // bring-up that can fail. See `EmptyPodGuard`.
    //
    // ⛔ DECLARED BEFORE `gates`, SO IT IS DROPPED AFTER THEM. Locals drop in reverse order, and the
    // guard used to be declared after: it ran while the write ends were still open, so the boxes
    // prepared for a failed bring-up were still held at their gate, still registered, and the guard
    // kept the pod. They read EOF only when `up` exited, and the pod stayed `0 up` with its holder
    // alive. MEASURED: waiting 5 s inside the guard changed nothing, because the guard itself was
    // what held them.
    let mut _pod_guard: Option<EmptyPodGuard> = None;
    // Write ends, one per PREPARED box, held by `up` and keyed by box name so the release can be
    // ordered by dependency level.
    //
    // `OwnedFd` AND NOT A RAW `c_int`, because every early `return Err(...)` between here and the
    // release must close them. A closed write end is EOF on the box's side, and the box reads EOF as
    // REFUSAL: it never execs and leaves a "never released" record. That is fail-closed obtained
    // from the type system rather than from remembering to clean up on eleven error paths.
    let gates: std::sync::Mutex<Vec<(String, std::os::fd::OwnedFd)>> =
        std::sync::Mutex::new(Vec::new());
    // Whether this `up` made the pod: what the closing summary is said for (see there).
    let pod_created_now = use_pod && crate::pod::holder_pid(&pod).is_none();
    if pod_created_now {
        // Map a uid RANGE into the pod's shared user ns when ANY member needs it (`wants_uid_range`,
        // the single statement of that rule). A pod member setns's into the holder's user ns and writes
        // NO map of its own, so the holder's map is authoritative - `--uid-range` on the member alone is
        // a no-op, and the decision must be made HERE, before the holder unshares. A pod of only
        // single-uid rootfs services stays single-uid (faster). The pod reports an unavailable range
        // only if a member ASKED for it, matching the per-box rule.
        let pod_needs_range = if boxes.iter().any(|b| b.uid_range) {
            UidRange::Requested
        } else if boxes.iter().any(|b| b.wants_uid_range()) {
            UidRange::ImageDefault
        } else {
            UidRange::Off
        };
        // `internal: true`, HONOURED WHERE IT CAN BE. kern gives a stack ONE network namespace, so
        // the key is all-or-nothing: it maps onto the pod's existing `--no-outbound` only when EVERY
        // service is exclusively on networks the file marks internal. One service on an ordinary
        // network, or one with no `networks:` key at all, and the pod keeps its egress - because a
        // single netns cannot give one service the internet and deny it to another.
        //
        // MEASURED BEFORE THIS EXISTED, with a payload rather than a connection: a service on a
        // network marked `internal: true` reached 1.1.1.1:443 and 8.8.8.8:443 and resolved DNS,
        // exactly like one on an ordinary network. That is the declaration people use to keep a
        // database off the internet, so accepting it and doing nothing is the "runs and lies" failure
        // this codebase refuses everywhere else.
        //
        // The predicate is positive evidence per service (see `ComposeBox::only_internal_networks`),
        // so anything the parser cannot confirm leaves outbound ON. That direction is deliberate: a
        // stack that silently loses the internet fails in a way nobody attributes to a compose key
        // that used to be ignored.
        let stack_is_internal = kern_compose::stack_is_internal_only(&boxes);
        // DERIVED, not named: this pod exists because a stack does, so it is torn down when its last
        // member stops, exactly as it was before the marker existed. `compose down` stays the verb.
        // EVERY BRIDGE THE STACK NEEDS, one per network when its `networks:` separate services.
        let bridges: Vec<&str> = if bridge_nets.is_empty() {
            bridge_cidr.into_iter().collect()
        } else {
            bridge_nets.iter().map(|(_, c)| c.as_str()).collect()
        };
        crate::pod::create_with_range(
            &pod,
            !stack_is_internal,
            pod_needs_range,
            &bridges,
            crate::pod::PodOrigin::Derived,
        )?;
        _pod_guard = Some(EmptyPodGuard {
            pod: &pod,
            started: std::cell::Cell::new(0),
        });
        // Feedback-first, and the counterpart of the rule just above: the pod's user namespace has ONE
        // map, the holder's, so a member that asked for the narrow one does not get it when a peer needs
        // the range. That is structural, not a bug to fix, but silently handing a service a WIDER map
        // than its file asked for is the "accepted it and did something else" failure this codebase
        // refuses. Name the services and the peer that decided it, so the reader can split the stack or
        // drop the peer's default instead of wondering why `uid_range = false` changed nothing.
        if !matches!(pod_needs_range, UidRange::Off) {
            let opted_out: Vec<&str> = boxes
                .iter()
                .filter(|b| b.uid_range_explicit_false)
                .map(|b| b.service_name())
                .collect();
            if !opted_out.is_empty() {
                let because: Vec<&str> = boxes
                    .iter()
                    .filter(|b| b.wants_uid_range())
                    .map(|b| b.service_name())
                    .collect();
                eprintln!(
                    "kern: note: {} asked for the single-uid map (`uid_range = false`), but a pod shares \
                     ONE user namespace and {} needs the range, so every member gets it. Split the stack \
                     or set `uid_range = false` on {} too if the narrow map is what you want.",
                    opted_out.join(", "),
                    because.join(", "),
                    because.join(", ")
                );
            }
        }
    }
    // Feedback-first: a `--net` (host-network) service in a podded stack is NOT on the pod net, so its
    // peers can't reach it by name - say so rather than let it silently not resolve.
    if use_pod {
        for b in boxes.iter().filter(|b| b.net) {
            eprintln!(
                "kern: note: service '{}' uses --net (host network) - it is NOT reachable by name inside pod '{pod}'",
                b.name
            );
        }
    }
    // THE TRADE IS STATED, NOT MADE IN SILENCE. A pod member is supervised IN-PROCESS and never by a
    // systemd unit: `start.rs` excludes it deliberately, because a unit that outlives the pod holder
    // cannot re-join the network namespace it was started in. So `restart: always`/`unless-stopped`
    // inside a pod restarts on ANY exit and does NOT survive a reboot, which is not what the same key
    // does under Docker.
    //
    // It is printed now because the auto-pod stopped requiring two services. While it did, only
    // multi-service stacks lost reboot-survival and nobody filed it; the same gap now reaches a
    // ONE-service stack, which is the first thing anyone writes. The gap is older than the change
    // that exposes it, and being consistent with an existing gap is not the same as it being
    // acceptable, so the operator is told rather than left to discover it after a reboot.
    // ONCE, WHEN THE POD IS MADE: three services with `restart:` printed this paragraph three times
    // on EVERY `up` of a running stack (reported). The fact it states does not change between ups.
    if use_pod && pod_created_now {
        // The unit name the `systemd` verb suggests, so the two commands can be pasted.
        let project_slug = pod.trim_start_matches("kern-");
        for b in boxes.iter().filter(|b| b.restart_always) {
            // THE PATH THAT KEEPS THE STACK, named first. This used to offer only "run it as a
            // standalone box", which trades the pod away: no peer-by-name, no shared egress, and
            // the file's `depends_on` stops meaning anything. The mechanism that keeps all of it is
            // the unit the `systemd` verb already emits, and the unit's own header prints the same
            // two commands. Docker survives a reboot because its daemon starts at boot and owns the
            // containers; kern has no daemon, so the unit IS the daemon's job.
            eprintln!(
                "kern: note: service '{}' sets `restart:` and is a pod member - kern supervises it \
                 in-process (restarted on ANY exit) but NOTHING brings it back after a REBOOT, \
                 because kern has no daemon that starts at boot. To keep this stack across reboots: \
                 `kern compose {file} systemd > ~/.config/systemd/user/kern-{}.service`, then \
                 `systemctl --user daemon-reload && systemctl --user enable --now kern-{}.service`, \
                 and `loginctl enable-linger` so the user manager starts without a login. A single \
                 service that needs no pod can instead be a standalone box: `kern box <name> \
                 --restart unless-stopped`.",
                b.name, project_slug, project_slug
            );
        }
    }

    // THE `--no-pod` ADDRESS PLAN, built before a single box starts.
    //
    // Without a pod each service holds only its own loopback, so peers are unreachable by name and by
    // address. Every service is given a stack-wide alias (127.0.0.2 upward) and every box is told, via
    // `--add-host`, to resolve its peers there and ITSELF at 127.0.0.1. The relays that make those
    // aliases answer are spawned after the boxes exist, in `peer_relays_for`.
    //
    // Built here rather than per box so a refusal (an unusable service name, a duplicate, a stack
    // larger than the address range) happens once and before anything is launched, instead of leaving
    // half a stack up behind an error about the other half.
    let address_plan: Vec<crate::nopod::Assigned> = if !use_pod && boxes.len() > 1 {
        // A UDP PORT GETS NO RELAY, AND THAT IS SAID RATHER THAN LEFT TO BE DISCOVERED. The relay is
        // a `SOCK_STREAM` pump, so a UDP peer is not addressed; filtering silently would make a
        // `statsd` or a DNS service unreachable under `--no-pod` with nothing having reported it,
        // which is the accepted-and-ignored shape this codebase treats as a defect of its own. A
        // service whose ONLY declared ports are UDP loses every peer, so it is named; one that also
        // has TCP ports keeps those, and the UDP ones are named per service.
        let mut udp_only: Vec<String> = Vec::new();
        let mut udp_ports: Vec<String> = Vec::new();
        let services: Vec<crate::nopod::ServiceInput> = boxes
            .iter()
            // A box that joins another's namespace has no alias of its own (see `joins`).
            .filter(|b| !joins.contains_key(&b.name))
            // NOR DOES A SERVICE OFF THE STACK'S NETWORK (`network_mode: host` / `none`): under
            // Docker its peers do not reach it by name and it does not reach theirs, and a relay
            // cannot enter it. MEASURED in an external round: `--no-pod` with a `host` service and
            // nginx failed `up` with "peer relay: entering the calling box's namespaces to serve
            // 127.0.0.3:80: errno 1", where Docker started both.
            .filter(|b| in_pod_network(b))
            .map(|b| {
                // ITS JOINERS' PORTS ARE ITS PORTS: a box that joined this one listens in this
                // namespace, so a peer reaches it at this service's name, as under Docker.
                let mut declared = relay_ports(b);
                for j in boxes.iter().filter(|j| joins.get(&j.name) == Some(&b.name)) {
                    for p in relay_ports(j) {
                        if !declared.contains(&p) {
                            declared.push(p);
                        }
                    }
                }
                let tcp: Vec<u16> = declared
                    .iter()
                    .filter(|(_, udp)| !*udp)
                    .map(|(p, _)| *p)
                    .collect();
                let udp: Vec<u16> = declared
                    .iter()
                    .filter(|(_, udp)| *udp)
                    .map(|(p, _)| *p)
                    .collect();
                if !udp.is_empty() {
                    let list = udp
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    if tcp.is_empty() {
                        udp_only.push(format!("{} ({list}/udp)", b.service));
                    } else {
                        udp_ports.push(format!("{} ({list}/udp)", b.service));
                    }
                }
                (
                    b.service.clone(),
                    b.name.clone(),
                    tcp,
                    b.networks.clone(),
                    b.net_aliases.clone(),
                    b.replica_of.clone(),
                )
            })
            .collect();
        for who in &udp_only {
            eprintln!(
                "kern: note: {who} declares only UDP ports, and a peer relay carries TCP, so no peer \
                 can reach it under --no-pod. Keep the stack in its pod if that service is talked to."
            );
        }
        for who in &udp_ports {
            eprintln!(
                "kern: note: {who} keeps its TCP ports reachable, but its UDP ports are not relayed."
            );
        }
        let mut plan = crate::nopod::assign_aliases(&services).map_err(Error::Compose)?;
        // The aliases running boxes hold stay theirs: see `nopod::keep_live_aliases`.
        let live = crate::relayhold::stack_dir(&pod)
            .map(|d| crate::relayhold::live_aliases(&d))
            .unwrap_or_default();
        crate::nopod::keep_live_aliases(&mut plan, &live).map_err(Error::Compose)?;
        // THE PAIRS THE FILE ASKED TO SEPARATE, NAMED BEFORE ANYTHING STARTS. A removed edge shows
        // up as `bad address '<peer>'` in a service log, which is the same symptom as a typo or a
        // dead peer; saying it here is what makes it readable as enforcement. Printed before the
        // boxes so it precedes the failure it explains, unlike the unreachable-pair report, which
        // can only be measured from RUNNING services.
        let cut = crate::nopod::segregated_pairs(&crate::nopod::membership_of(&plan));
        if !cut.is_empty() {
            eprintln!(
                "kern: note: {} service pair(s) share no network, so they get no relay and do not \
                 resolve each other: {}",
                cut.len(),
                cut.join("; ")
            );
        }
        // THE MESH IS QUADRATIC, and the 253-service alias cap does not bound it: 253 services with
        // one port each is 63,756 relays and 127,513 processes, more than the `RLIMIT_NPROC` of the
        // machine this was measured on. Refused with the arithmetic, because the alternative is
        // failing somewhere in the middle with an errno from a fork nobody can attribute.
        //
        // CHECKED HERE, BEFORE A SINGLE BOX STARTS, and the first version checked it after. The relay
        // block runs once the boxes are up, so refusing there left the stack running with no relays
        // and an error, which is the worst of both: the user pays the bring-up and gets nothing. The
        // count follows from the file alone, so nothing has to run to know it.
        let n = crate::nopod::relay_plan(&plan).len();
        if n > kern_isolation::peer::MAX_RELAYS {
            return Err(Error::Compose(format!(
                "this stack needs {n} peer relays under --no-pod ({} services and their declared \
                 ports), which is {} processes: kern refuses past {}. A relay costs two processes and \
                 about 240 kB, and a mesh this wide is not what --no-pod is for. Keep the stack in \
                 its pod, where peers reach each other with no relays at all, or declare fewer ports.",
                plan.len(),
                2 * n + 1,
                kern_isolation::peer::MAX_RELAYS
            )));
        }
        plan
    } else {
        Vec::new()
    };

    // THE BRIDGE ADDRESS PLAN, built separately from the relay one and not by rewriting it.
    //
    // The relay plan carries decisions that only make sense with relays: a UDP port gets none and is
    // named, a wide mesh is refused by an arithmetic about processes. On a bridge there are no
    // relays, UDP works like everything else, and the cost is one `veth` per service. Reusing that
    // block would print warnings about a mechanism this wiring does not have.
    //
    // `assign_aliases` is still what validates the services (a name a hosts file can hold, no
    // duplicates), and only the ADDRESS is replaced afterwards: the alias field is a full 32-bit
    // address already, so a bridge address travels through `add_host_args` and `links` unchanged.
    let address_plan: Vec<crate::nopod::Assigned> = match bridge_cidr {
        None => address_plan,
        Some(cidr) => {
            let one = [(String::new(), cidr.to_string())];
            let (nets, one_bridge) = if bridge_nets.is_empty() {
                (&one[..], true)
            } else {
                (&bridge_nets[..], false)
            };
            let (mut plan, notes) = bridge_plan(&boxes, nets, one_bridge, &live_bridge_addrs())?;
            // A box that joins another's namespace takes no bridge address (see `joins`): its entry
            // is dropped after the assignment, which leaves only a gap in the numbering.
            plan.retain(|a| {
                !boxes
                    .iter()
                    .any(|b| b.service == a.service && joins.contains_key(&b.name))
            });
            for n in notes {
                eprintln!("kern: warning: compose: {n}");
            }
            plan
        }
    };

    // A STACK ON A BRIDGE RECORDS ITS NETWORKS, so a box started later with `kern box --network
    // <project>_<network>` (Docker's `docker run --network <project>_<network>` one-off) gets an
    // address on that bridge and the names on it. MEASURED: such a box was put in the bridge's
    // holder namespace with the pod's hosts file, where every name was `192.0.0.8`, its own
    // loopback: `wget api-server:3100` was refused and `ev-api` (a `container_name:`) did not
    // resolve, where Docker's one-off reached both.
    if let Some(cidr) = bridge_cidr {
        if matches!(
            action,
            ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart | ComposeAction::Run
        ) {
            let single = bridge_nets
                .is_empty()
                .then(|| kern_isolation::pod_bridge_parts(cidr).map(|(_, _, prefix)| prefix))
                .flatten();
            let mut nets = crate::nopod::bridge_networks(&address_plan, single);
            // WHICH OF THEM THE FILE MARKS INTERNAL, from the services on it: a network no service
            // joins is not recorded at all, so the services are the whole of what can be said.
            for n in &mut nets {
                n.internal = boxes
                    .iter()
                    .any(|b| b.internal_networks.contains(&n.network));
            }
            if let Err(e) = crate::pod::write_bridge_networks(&pod, &nets) {
                eprintln!(
                    "kern: warning: compose: recording the stack's networks for `kern box \
                     --network`: {e}"
                );
            }
        }
    }

    // `run` IS DISPATCHED HERE, AFTER THE ADDRESS PLAN, and that position is the fix rather than a
    // tidy-up. It used to run before the wiring was decided, so the one-off joined the pod's USER
    // namespace with no address of its own on the bridge and with the pod-style hosts file: MEASURED
    // on Sentry's `install.sh`, `getent hosts kafka` inside the one-off answered `127.0.0.1` while
    // that Kafka was at `10.89.0.7`, and `snuba-api bootstrap` died on a broker it could not reach.
    // Everything between the old position and this one is work a `run` needs too - the builds, the
    // relative binds, the memory policy and the wiring decision.
    if action == ComposeAction::Run {
        // A `run` IS A ONE-SHOT, so the service's `restart:` does not apply to it and is dropped
        // rather than refused. Docker documents the same: `compose run` starts a one-off container
        // and does not apply the restart policy. kern answered `--restart always/unless-stopped
        // needs -d` and ended the invocation - which is correct for `kern box` and wrong for this
        // verb, and it stopped Sentry's `install.sh` at `docker compose run --rm relay credentials`.
        for b in &mut boxes {
            b.restart = false;
            b.restart_always = false;
        }
        return compose_run(
            &address_plan,
            bridge_cidr,
            &mut boxes,
            &pod,
            file,
            services,
            run_cmd,
            run_rm,
            no_deps,
            &self_exe,
            &project_dir,
            run_name,
            run_entrypoint,
            run_env,
            run_volumes,
            run_user,
            detach,
            _pod_guard.as_ref().map(|g| &g.started),
        );
    }

    // Count what will actually be LAUNCHED, not how many services the file has: with drift
    // reconciliation the levels may already have been filtered down to the changed ones, and a
    // header promising more boxes than it starts is the kind of small untruth this codebase avoids.
    let total: usize = levels.iter().map(Vec::len).sum();
    // WHAT THIS INVOCATION WILL ACTUALLY START, by box name, taken from the plan AFTER every filter
    // that narrows it (service selection, `--no-deps`, `start`'s already-running skip, drift
    // reconciliation). It answers one question for `wait_for_conditions`: is a `service_completed_
    // successfully` dependency going to be re-run by THIS command, or did it complete under an
    // earlier one?
    //
    // THE EPOCH GUARD IS RIGHT AND ITS CONDITION WAS WRONG. Every `depends_completed` target's exit
    // sidecar carries `up_token`, and the wait requires a match so a sidecar left by a PREVIOUS `up`
    // cannot satisfy this run: correct, because an `up` is about to re-run that target and accepting
    // the old record would call a migration done before it ran. The guard was gated on `--no-deps`,
    // which is only ONE of the ways a dependency ends up outside the plan.
    //
    // MEASURED, from a field report on a 10-service stack: `kern compose -p kernfull compose.yml
    // restart hatchet-worker api-server`, where `hatchet-worker` declares
    // `depends_on: {hatchet-setup: {condition: service_completed_successfully}}` and `hatchet-setup`
    // had already exited 0 during the `up`. `restart` does NOT expand to dependencies (the `wanted`
    // set above expands only for `Up` without `--no-deps`), so `hatchet-setup` was not in the plan,
    // nothing was going to write a sidecar under the new token, and the wait burned the full
    // COMPOSE_CONDITION_TIMEOUT_SECS and exited 1. The worker was left dead and silent; `api-server`,
    // which depends only on `service_healthy`, restarted normally. `docker compose restart` does not
    // re-evaluate dependencies at all, so the divergence was ours.
    //
    // Membership, not the flag, is therefore the condition: a dependency inside the plan is started
    // here and must satisfy THIS token; one outside it never will, and the question becomes whether
    // it ever completed, answered from the cross-token `waitexit` breadcrumb.
    let will_start: std::collections::HashSet<String> = levels.iter().flatten().cloned().collect();
    // A reference for the per-level `move` closures below. The set itself outlives the scope, and a
    // `&HashSet` is `Copy`, so every spawned worker captures the same read-only plan without cloning
    // it per box - a `move` of the set would not compile for more than one closure anyway.
    let will_start_plan: &std::collections::HashSet<String> = &will_start;
    kern_common::progress!(
        "→ bringing up {} in {} dependency {}: {}",
        crate::ui::containers(total),
        levels.len(),
        if levels.len() == 1 { "level" } else { "levels" },
        levels
            .iter()
            .map(|l| format!("[{}]", l.join(", ")))
            .collect::<Vec<_>>()
            .join(" → ")
    );
    // Bring each dependency LEVEL up CONCURRENTLY - every box in a level is independent (its deps live
    // in earlier levels) - with a barrier before the next level so `depends_on` still holds. Wall-clock
    // becomes Σ-per-LEVEL instead of Σ-per-box: a wide flat stack starts in one shot, not one-by-one.
    let started = std::sync::atomic::AtomicUsize::new(0);
    // Cap concurrent starts so a very WIDE level (100s of independent services) doesn't fork a
    // thundering herd of simultaneous overlay-mount/cgroup/userns setups (and reserve 100s of thread
    // stacks on a small board). A normal stack (≤cap services in a level) runs fully parallel as a
    // single chunk; a huge level is barriered into cap-sized chunks. I/O-bound starts want generous
    // concurrency (kern handles 200 parallel boxes), so cap = 4×CPUs clamped to [8, 32].
    // THE FOREIGN PEERS, READ BEFORE ANY BOX EXISTS, because their names have to be in
    // `/etc/hosts` from the first instruction the workload runs. Our OWN membership cannot be
    // registered yet - a member record whose box is not in the registry is pruned on the next read,
    // by us as much as by anyone - so the two halves of joining a network happen at two different
    // moments, and this is the first: read who is already there.
    //
    // A PEER'S ADDRESS IS STABLE FOR AS LONG AS IT IS ON THE NETWORK, so reading it before our boxes
    // exist is not a race with its owner: it was allocated when that box joined and is released only
    // when it leaves.
    let cross_hosts: std::collections::HashMap<String, Vec<String>> = {
        let mut map: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        if !external_nets.is_empty() {
            let peers = crate::network::peers_of(&external_nets, &pod);
            for b in &boxes {
                // A joining box reads its hosts file from the box it joins (see `joins`).
                if b.external_networks.is_empty() || b.net || joins.contains_key(&b.name) {
                    // A service on the HOST network resolves what the host resolves; pointing its
                    // peers at a loopback alias would break that, which is the same reason the
                    // intra-stack hosts entries skip it.
                    continue;
                }
                let mut entries: Vec<String> = peers
                    .iter()
                    .filter(|(net, _, _)| b.external_networks.iter().any(|n| n == net))
                    .map(|(_, m, addr)| {
                        format!("{}:{}", m.service, std::net::Ipv4Addr::from(*addr))
                    })
                    .collect();
                entries.sort();
                entries.dedup();
                if !entries.is_empty() {
                    map.insert(b.name.clone(), entries);
                }
            }
        }
        map
    };
    // A SHARED REFERENCE, because the workers below are `move` closures: moving a map into one of
    // them would take it from every other worker and from the join step after the loop. The same
    // shape `address_plan` already uses, and for the same reason.
    let cross_hosts = &cross_hosts;

    let start_cap = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .saturating_mul(4)
        .clamp(8, 32);
    // THE SERVICES THAT FAILED TO START, and the ones not started because one they depend on did.
    //
    // A FAILURE STOPS ITS DEPENDENTS AND NOTHING ELSE, as under Docker. The first failure used to
    // end the bring-up with `?`, which under the pre-exec gate closed every gate: no service of the
    // stack ran, though the comment here promised Docker's partial bring-up. MEASURED on Docker
    // Compose 2.40.3, with the one host port range of `b` held by another process: `up -d` exited 1
    // naming `b`, and `a`, `c`, three replicas of `d` and `f` (which depends on `a`) were running,
    // `e` (which depends on `b`) was not. kern ran none of them. The `up` still exits with the
    // failure, after the rest is released.
    refuse_what_docker_would_not_create(&boxes, &levels)?;
    // THE IMAGES AND THE PORTS, ALSO BEFORE ANY BOX STARTS, for `up`. An image that cannot be
    // fetched is Compose's own behaviour (it pulls as a phase and stops there). A taken host port is
    // DELIBERATELY STRICTER than the Compose measurement above, which starts the other services:
    // MEASURED on a real ten-service stack on 2026-11-18, that left five services running around
    // four busy ports, and the operator asked for the stack to start whole or not at all.
    if matches!(action, ComposeAction::Up) {
        if !unpulled.is_empty() {
            return Err(unpulled_refusal(&unpulled));
        }
        crate::commands::start::preflight_stack_ports(&boxes, &pod)?;
    }
    let mut failed: Vec<(String, Error)> = Vec::new();
    let mut not_started: Vec<String> = Vec::new();
    for level in &levels {
        let runnable: Vec<String> = level
            .iter()
            .filter(|n| {
                let Some(b) = boxes.iter().find(|b| &b.name == *n) else {
                    return true;
                };
                let blocked = b
                    .depends_on
                    .iter()
                    .chain(&b.depends_healthy)
                    .chain(&b.depends_completed)
                    .any(|d| failed.iter().any(|(f, _)| f == d) || not_started.contains(d));
                if blocked {
                    crate::progress::service(n, "skipped", "a dependency failed to start");
                    not_started.push((*n).clone());
                }
                !blocked
            })
            .cloned()
            .collect();
        for chunk in runnable.chunks(start_cap) {
            // One worker per service in this chunk; `thread::scope` joins them ALL (the barrier) before
            // we advance. Each worker runs the exact same start sequence the old serial loop did.
            let results: Vec<(String, Result<(), Error>)> = std::thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .iter()
                    .filter_map(|name| -> Option<_> {
                        // A LEVEL NAMES BOXES THAT ARE IN `boxes`, and this `unwrap` said so by
                        // aborting. `topo_levels` builds the levels FROM `boxes`, so the miss is
                        // unreachable today - which is the shape of a panic that ships. A box that
                        // is not there simply has nothing to start, and the level barrier below
                        // still waits for the ones that are.
                        let b = boxes.iter().find(|b| &b.name == name)?;
                        // `ipc:` resolved here, where every service is in view: the worker below
                        // is a `move` closure and takes only this box's answer.
                        let ipc_arg = ipc_flag(b, &boxes[..]);
                        // `boxes` is no longer captured: it was here only to ask whether some peer
                        // waited on this box's completion, and every box gets the exit key now.
                        // REBOUND AS REFERENCES so the `move` closure borrows instead of taking
                        // ownership: every one of these is read by more than one worker and by the
                        // release loop after them, and a `move` that consumed one would compile only
                        // for the first spawn.
                        let (
                            started,
                            pod,
                            up_token,
                            self_exe,
                            project_dir,
                            address_plan,
                            gates,
                            outbound_for,
                        ) = (
                            &started,
                            &pod,
                            &up_token,
                            &self_exe,
                            &project_dir,
                            &address_plan[..],
                            &gates,
                            &outbound_for,
                        );
                        // `Some(...)`: `filter_map` wants an `Option`, and the `?` above is the
                        // miss. The spawn itself always succeeds.
                        Some((
                            name.clone(),
                            scope.spawn(move || -> Result<(), Error> {
                                // Conditional deps (healthy/completed) live in an earlier, already-started
                                // level; plain `depends_on` is honored by the level barrier itself.
                                //
                                // UNDER THE GATE THIS MOVES TO RELEASE. `service_healthy` asks about a
                                // workload, and under the gate no workload has run yet: waiting here would
                                // block forever on a health that cannot exist, which is the same deadlock
                                // the gate was added to remove, arriving through the other door. The wait
                                // is performed in the release loop, in dependency order, which is where
                                // "start only after the dependency is healthy" actually means something.
                                if !gate_active {
                                    let deps = crate::progress::deps_of(b);
                                    if !deps.is_empty() {
                                        crate::progress::service(
                                            &b.name,
                                            "waiting",
                                            &format!("for {deps}"),
                                        );
                                    }
                                    wait_for_conditions(
                                        b,
                                        pod,
                                        up_token,
                                        wait_timeout,
                                        no_deps,
                                        will_start_plan,
                                    )?;
                                }
                                let n =
                                    started.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                                let dep = if b.depends_on.is_empty() {
                                    String::new()
                                } else {
                                    format!(" (after {})", b.depends_on.join(", "))
                                };
                                let src = b
                                    .image
                                    .as_deref()
                                    .or(b.rootfs.as_deref())
                                    .unwrap_or("(no source)");
                                kern_common::progress!(
                                    "→ [{n}/{total}] starting '{}'  {src}{dep}",
                                    b.name
                                );
                                crate::progress::service(&b.name, "starting", src);
                                let mut cmd = std::process::Command::new(self_exe);
                                // Anchor the box's relative paths (env_file/-v/rootfs) to the project dir.
                                cmd.current_dir(project_dir);
                                cmd.arg("box").arg(&b.name);
                                // Record the fingerprint WITH the box, so the next `up` can compare.
                                cmd.arg("--def-hash").arg(definition_hash(b));
                                b.push_box_flags(&mut cmd);
                                // DNS FOR A SERVICE THAT WILL GET A NAT, handed over as `--dns` at
                                // launch rather than as a file bound later.
                                //
                                // The pod binds a `resolv.conf` it wrote; a box outside a pod writes its
                                // own from these arguments, which is the mechanism `dns:` already uses.
                                // The CONTENT is the same function in both wirings, so a stack cannot
                                // resolve names differently depending on how it was started.
                                //
                                // Only when the file named none: an explicit `dns:` is the service's
                                // decision and must not be appended to, or a service that pinned one
                                // resolver would quietly get three.
                                if outbound_for.contains(&b.name) && b.dns.is_empty() {
                                    for ns in crate::pod::host_nameservers() {
                                        cmd.arg("--dns").arg(ns);
                                    }
                                }
                                // And the host's search domains, as Docker gives a service, unless
                                // the file names its own.
                                if outbound_for.contains(&b.name) && b.dns_search.is_empty() {
                                    for d in crate::pod::host_search_domains() {
                                        cmd.arg("--dns-search").arg(d);
                                    }
                                }
                                // A box not on the host net joins the stack pod → reachable by name from peers.
                                //
                                // `network_mode: none` STAYS OUT TOO, for the opposite reason to `host`:
                                // that one already has the host's network, this one asked for none at
                                // all, and a pod would hand it both peers and egress.
                                // A BOX THAT JOINS ANOTHER'S NAMESPACE is in no pod and on no bridge of
                                // its own: it enters the namespace of the box it names, and takes that
                                // box's name, hosts file and resolvers with it (see `joins`).
                                let joining = joins.get(&b.name);
                                if let Some(target) = joining {
                                    cmd.arg("--network").arg(format!("container:{target}"));
                                }
                                if let Some(f) = &ipc_arg {
                                    cmd.arg("--ipc").arg(f);
                                }
                                if use_pod && in_pod_network(b) && joining.is_none() {
                                    cmd.arg("--pod").arg(pod);
                                    // ON A BRIDGE the box joins the pod's USER namespace and keeps its
                                    // OWN network one, taking its address on the bridge. That is what
                                    // gives it a `127.0.0.1` no peer can reach.
                                    // One `--pod-bridge` per network on a stack with a bridge
                                    // per network: see `nopod::pod_bridge_flags`.
                                    if let Some(cidr) = bridge_cidr {
                                        if let Some(a) =
                                            address_plan.iter().find(|a| a.service == b.service)
                                        {
                                            let single = kern_isolation::pod_bridge_parts(cidr)
                                                .map(|(_, _, prefix)| prefix);
                                            for f in crate::nopod::pod_bridge_flags(a, single) {
                                                cmd.arg("--pod-bridge").arg(f);
                                            }
                                        }
                                    }
                                }
                                // Without a pod, the same reachability is spelled out: every peer at its
                                // alias, this box at its own loopback. A box on the host net is skipped -
                                // it already resolves whatever the host resolves, and pointing its name
                                // at a loopback alias would break that.
                                if !b.net && joining.is_none() {
                                    if let Some(entries) = crate::nopod::add_host_args(
                                        address_plan,
                                        &b.service,
                                        bridge_cidr.is_none(),
                                    ) {
                                        for e in entries {
                                            cmd.arg("--add-host").arg(e);
                                        }
                                    }
                                    // `links:` ALIASES, IN EITHER MODE. A box on the host net is skipped
                                    // for the same reason as above: it resolves what the host resolves,
                                    // and a stack alias pointing at a loopback would break that.
                                    // ONE NAMESPACE FOR THE STACK, not "a pod": on a bridge each
                                    // member has its own loopback, so a link alias must name the
                                    // peer's address and not `127.0.0.1`.
                                    for e in crate::nopod::link_host_args(
                                        &b.links,
                                        address_plan,
                                        shared_ns,
                                        &b.service,
                                    ) {
                                        cmd.arg("--add-host").arg(e);
                                    }
                                }
                                // AND THE PEERS ON AN `external:` NETWORK, which are services of OTHER
                                // projects. Their addresses are their identity on that network and were
                                // allocated when they joined it, so they are known before this box
                                // exists; the relay that makes each one answer is built below, while
                                // every box is still held at its gate.
                                if !b.net && joining.is_none() {
                                    for e in cross_hosts.get(&b.name).into_iter().flatten() {
                                        cmd.arg("--add-host").arg(e);
                                    }
                                }
                                // EVERY box gets the stack+run-scoped exit KEY, and that key is CLEARED
                                // before the spawn. Each box owns a unique one (it carries this `up`'s
                                // token), so concurrent workers never touch each other's.
                                //
                                // IT USED TO BE HANDED OUT ONLY TO A `depends_completed` TARGET, and that
                                // made the settle check below unable to tell success from failure. It asks
                                // `exit_of(key) != Some(0)` to spare a service that finished CLEANLY inside
                                // the window; with no key there is no file, `exit_of` answers `None`, and
                                // the carve-out could never fire for any service that was not some peer's
                                // completion target. MEASURED from a field report on 0.8.5: a one-shot
                                // service running `/bin/echo` and exiting 0 was reported as
                                // "died within 150ms of starting" and `up` exited 1, so a stack with a
                                // migration or a build step failed its CI run by succeeding. The exit code
                                // was already being recorded for `kern wait` under a different key the
                                // whole time; only compose's own key was withheld.
                                let key = exit_key(pod, up_token, &b.name);
                                registry::clear_exit(&key);
                                cmd.env("KERN_EXIT_KEY", &key);
                                // THE GATE PIPE. Both ends are created `CLOEXEC` so no other child of
                                // `up` (a health checker, a relay half, the timeout watchdog) can inherit
                                // the write end and keep the gate from closing when `up` dies. The READ
                                // end has its `CLOEXEC` cleared in the child, between fork and exec, so
                                // it survives into the box and nowhere else - which is why this is done
                                // in `pre_exec` rather than by creating the pipe without `CLOEXEC`: with
                                // concurrent workers a non-`CLOEXEC` read end would leak into every box
                                // started at the same moment.
                                let mut gate_rd: Option<std::os::fd::OwnedFd> = None;
                                // A BOX THAT WILL BE RUN BY SYSTEMD CANNOT BE GATED, AND MUST NOT BE
                                // GIVEN A GATE IT WILL NEVER READ.
                                //
                                // Outside a pod, a service that sets `restart:` is installed as a systemd
                                // unit: this launcher writes the unit and exits, and the box is started
                                // later by the manager, in a process that inherits nothing from here. A
                                // descriptor does not cross that boundary, so the gate's read end dies
                                // with the launcher while `up` still holds the write end and later writes
                                // to it. MEASURED, three runs of three: `EXIT=141` - SIGPIPE, because
                                // `main` sets `SIGPIPE` to `SIG_DFL` on purpose so `kern … | head`
                                // behaves like a Unix tool - and no peer payload delivered.
                                //
                                // The box is therefore left ungated. It starts when the manager starts
                                // it, which is also when it would have started without any of this, so
                                // nothing regresses for it; what it does not get is the guarantee that
                                // its peers' relays exist first. That limit is the manager's, not the
                                // gate's, and it is stated in the note below rather than papered over.
                                //
                                // A POD MEMBER IS NOT THAT CASE. `persistent_supervision` puts every pod
                                // member on the in-process supervisor whatever systemd offers (it needs
                                // the holder's namespace), so the descriptor does cross into the box and
                                // the gate works exactly as it does for any other member. Asking the
                                // question as "does it write `restart:`" instead of "will systemd start
                                // it" is what left every `restart:` service on a bridge with no NAT.
                                let gate_this = gate_active && (use_pod || !b.restart_always);
                                if gate_this {
                                    let (rd, wr) = gate_pipe()?;
                                    let raw = std::os::fd::AsRawFd::as_raw_fd(&rd);
                                    // A RESERVED NUMBER, NOT WHATEVER `pipe2` HANDED OUT. The gate is
                                    // read by the box's PID 1, hundreds of setup steps after the fork:
                                    // mounts, the pivot, the uid map and the loopback all open and close
                                    // descriptors, so the low number `pipe2` returned is long since
                                    // recycled by the time it is read. MEASURED: the launcher passed
                                    // `fd=3`, PID 1 resolved `gate=Some(3)` correctly, read one byte
                                    // from whatever now sat on 3, and released itself instantly - the
                                    // workload ran while the relays were still being built, and the
                                    // number was right the whole time. `dup2` in the child pins it above
                                    // everything kern opens; `shed_inherited_fds_keeping` covers the
                                    // range and keeps exactly this one.
                                    cmd.env("KERN_GATE_FD", GATE_FD.to_string());
                                    // SAFETY: `pre_exec` runs between fork and exec in the child. The
                                    // closure calls one async-signal-safe syscall on a descriptor the
                                    // child inherited, allocates nothing and takes no lock.
                                    unsafe {
                                        std::os::unix::process::CommandExt::pre_exec(
                                            &mut cmd,
                                            move || {
                                                // Pin to the reserved number, then clear CLOEXEC on the
                                                // pinned copy: `dup2` already returns a descriptor
                                                // WITHOUT `FD_CLOEXEC`, but the clear is kept explicit so
                                                // the invariant does not depend on that detail of dup2.
                                                if libc::dup2(raw, GATE_FD) < 0 {
                                                    return Err(std::io::Error::last_os_error());
                                                }
                                                if libc::fcntl(GATE_FD, libc::F_SETFD, 0) < 0 {
                                                    return Err(std::io::Error::last_os_error());
                                                }
                                                Ok(())
                                            },
                                        )
                                    };
                                    match gates.lock() {
                                    Ok(mut g) => g.push((b.name.clone(), wr)),
                                    // A poisoned lock means another worker panicked while holding it.
                                    // Dropping `wr` here closes it, the box reads EOF and refuses to
                                    // exec: the stack fails closed rather than starting half gated.
                                    Err(_) => return Err(Error::Compose(
                                        "internal: the pre-exec gate registry was poisoned by a \
                                             failed worker; no box was released"
                                            .to_string(),
                                    )),
                                }
                                    // THE READ END STAYS OPEN UNTIL AFTER THE SPAWN. Closing it here
                                    // closed the number the child was told to read, and every box failed
                                    // with `Bad file descriptor (os error 9)`: `Command` does not
                                    // duplicate the descriptor at configuration time, it inherits
                                    // whatever is open at fork. It is dropped below, once the child has
                                    // it, so the parent does not hold a pipe open for a box that is gone.
                                    gate_rd = Some(rd);
                                }
                                cmd.arg("-d");
                                // The box's own start line and its `next:` hints are for a person who
                                // typed `kern box`; under `up` the stack's summary says it, as Docker
                                // prints one line for the stack. What the box has to SAY (a cap it
                                // could not apply) is still printed.
                                cmd.env("KERN_COMPOSE_LAUNCH", "1");
                                if !b.command.is_empty() {
                                    cmd.arg("--").args(&b.command);
                                }
                                let status = cmd.status().map_err(|e| {
                                    Error::Compose(format!("starting '{}': {e}", b.name))
                                });
                                // The child has the read end now (or the spawn failed and nobody will).
                                // Either way the parent must not keep it: a live read end in `up` means
                                // the pipe never reaches EOF, so a box whose launcher died would wait
                                // forever instead of refusing.
                                drop(gate_rd);
                                let status = status?;
                                if !status.success() {
                                    return Err(Error::Compose(format!(
                                        "box '{}' failed to start",
                                        b.name
                                    )));
                                }
                                Ok(())
                            }),
                        ))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|(n, h)| {
                        let r = h.join().unwrap_or_else(|_| {
                            Err(Error::Compose("compose worker panicked".into()))
                        });
                        (n, r)
                    })
                    .collect()
            });
            for (n, r) in results {
                match r {
                    Err(e) => {
                        crate::progress::service(&n, "failed", &e.to_string());
                        failed.push((n, e));
                    }
                    Ok(()) if !gate_active => crate::progress::service(&n, "started", ""),
                    // UNDER THE GATE a box with dependencies waits from here until its release,
                    // so that is what its row says, before those dependencies are released.
                    Ok(()) => {
                        let deps = boxes
                            .iter()
                            .find(|b| b.name == n)
                            .map(crate::progress::deps_of)
                            .unwrap_or_default();
                        if deps.is_empty() {
                            crate::progress::service(&n, "created", "");
                        } else {
                            crate::progress::service(&n, "waiting", &format!("for {deps}"));
                        }
                    }
                }
            }
        }
        // Register this level's pod aliases AFTER the barrier - serial, so the racy /etc/hosts
        // read-modify-write in `add_member` never runs concurrently, and the NEXT level resolves them.
        if use_pod {
            for name in runnable
                .iter()
                .filter(|n| !failed.iter().any(|(f, _)| f == *n))
            {
                // Same as above: the level was built from `boxes`, so a miss cannot happen and
                // aborting on it would be the only way it ever could.
                let Some(b) = boxes.iter().find(|b| &b.name == name) else {
                    continue;
                };
                if !b.net {
                    for alias in &b.net_aliases {
                        crate::pod::add_member(&pod, alias)?;
                    }
                }
            }
        }
    }
    // A FAILED BOX'S GATE GOES NOW, so the release below neither writes to a box that is gone nor
    // stops at it: closing the write end is the refusal the box already acted on.
    if !failed.is_empty() {
        if let Ok(mut g) = gates.lock() {
            g.retain(|(n, _)| !failed.iter().any(|(f, _)| f == n));
        }
    }
    // THE BOXES LEFT RUNNING LEARN THE REPLICAS THIS `up` STARTED OR STOPPED, from the same
    // `add_host_args` a box is started with, so a running box and a new one cannot disagree about
    // what `web` means. On a bridge, and under `--no-pod`, where the relay holder is respawned below
    // with the whole plan and so builds the new replica's relay inside the running boxes too. Not in
    // a pod: every member answers at one address the shared file already holds.
    let own_addresses = bridge_cidr.is_some() || (!use_pod && !address_plan.is_empty());
    if action == ComposeAction::Up && own_addresses && !replica_names.is_empty() {
        for k in &kept_boxes {
            let Some(b) = boxes.iter().find(|b| &b.name == k) else {
                continue;
            };
            if b.net || joins.contains_key(&b.name) {
                continue;
            }
            let Some(entries) =
                crate::nopod::add_host_args(&address_plan, &b.service, bridge_cidr.is_none())
            else {
                continue;
            };
            let want: Vec<(String, String)> = entries
                .iter()
                .filter_map(|e| e.split_once(':'))
                .filter(|(n, _)| replica_names.contains(*n))
                .map(|(n, a)| (n.to_string(), a.to_string()))
                .collect();
            if let Err(e) = crate::network::set_box_names(k, &replica_names, |_| want) {
                eprintln!("kern: warning: {e}: it may not resolve every replica");
            }
        }
    }
    // FAIL-CLOSED sul bring-up. Launching a box only proves the launcher returned; a service that
    // dies half a second later (an internal port already taken by a pod peer, a missing binary, a
    // config it reads at startup) left `up` printing "started" and exiting 0 while the stack was
    // already broken. That is the "reports success while losing something" class this codebase
    // refuses everywhere else.
    //
    // We wait for an EVENT, not for a duration: a settle window just long enough to observe an
    // IMMEDIATE failure (failed execve, failed bind, permissions), shared by the whole stack rather
    // than paid per service. A service that dies later is NOT `up`'s business - that is supervision,
    // and stretching this window to catch it would reintroduce the arbitrary wait it avoids.
    //
    // Healthy services are left RUNNING. A stack whose database holds data in a volume must not be
    // torn down because an unrelated service failed; the exit code and the message carry the failure.
    // PEER RELAYS, after the boxes exist and before the death report.
    //
    // They need every box's PID 1, which is recorded by its supervisor, so this cannot run earlier.
    // It runs before the death check so a stack that is up but unreachable is reported as the
    // reachability failure it is, rather than as whatever the first service does when its peer never
    // answers.
    //
    // The holder is a detached process that OWNS the relays: `up` exits, and relays forked here would
    // die with it through their own PDEATHSIG. `down` kills the holder, and every relay goes with it.
    // JOIN EVERY `external:` NETWORK AND WIRE BOTH DIRECTIONS, in the same window: every box of this
    // stack exists and is held at its pre-exec gate, so its PID 1 is recorded and no workload has run.
    //
    // WHY BOTH DIRECTIONS ARE OURS. A relay is two forked halves, each entering only its OWN box, so
    // building one INTO another project's box needs nothing from that project - measured before any
    // of this was written: two stacks brought up separately, a plan naming one box from each, and the
    // box in the second project read the first project's listener through an alias on its own
    // loopback. The other project's holder is never asked to adopt anything, and when this stack
    // goes down its relays go with it, which is right, because what they reached is going away too.
    //
    // MERGED INTO THE STACK'S OWN PLAN rather than given a second holder. One holder per stack is
    // what `down` kills and what heals a box that restarted; a second one would be a process nothing
    // in the teardown path knows about.
    let cross = if external_nets.is_empty()
        || !matches!(
            action,
            ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart
        ) {
        crate::network::CrossPlan::default()
    } else {
        let mine: Vec<crate::network::Joining> = boxes
            .iter()
            .filter(|b| !b.external_networks.is_empty() && !b.net)
            // Not a member in its own right: it lives in the namespace of the box it joins.
            .filter(|b| !joins.contains_key(&b.name))
            .filter(|b| registry::find(&b.name).is_some())
            .map(|b| crate::network::Joining {
                box_name: b.name.clone(),
                service: b.service_name().to_string(),
                // TCP ONLY, and the same derivation the intra-stack plan uses: a relay carries TCP,
                // so a UDP port would be a peer that resolves and answers nothing. The intra-stack
                // path names those per service; here the set simply does not include them.
                ports: relay_ports(b)
                    .into_iter()
                    .filter(|(_, udp)| !*udp)
                    .map(|(p, _)| p)
                    .collect(),
                networks: b.external_networks.clone(),
            })
            .collect();
        crate::network::join_and_plan(&mine, &pod)?
    };
    for net in &cross.alone_on {
        eprintln!(
            "kern: note: compose: this stack is the only project on network '{net}' right \
             now, so there is nothing else to resolve yet. A stack that joins later is \
             wired to these services when it comes up"
        );
    }
    if !cross.foreign_hosts.is_empty() {
        // THE OTHER PROJECT'S BOXES LEARN OUR NAMES, written into the `/etc/hosts` they are already
        // running with. MEASURED: a write into the box's own filesystem from outside it is visible
        // inside immediately and `getent hosts` answers the new name on the next call, so no resolver
        // and no restart of the other stack is needed. Resolved inside that box's root and never
        // through it as a path: see `add_foreign_host`.
        for (box_name, line) in &cross.foreign_hosts {
            if let Err(e) = crate::network::add_foreign_host(box_name, line, &pod) {
                eprintln!(
                    "kern: warning: compose: '{box_name}' could not be told this stack's names \
                     ({e}); it can be reached from here, and cannot reach back by name"
                );
            }
        }
    }

    if !use_pod && !address_plan.is_empty() || !cross.relays.is_empty() {
        let mut relays = if address_plan.is_empty() || use_pod {
            Vec::new()
        } else {
            crate::nopod::relay_plan(&address_plan)
        };
        relays.extend(cross.relays.iter().cloned());
        if !relays.is_empty() {
            let dir = crate::relayhold::stack_dir(&pod)?;
            let report = crate::relayhold::spawn_holder(&dir, &relays)?;
            // THE NOTE AND THE PAIRS IT PROMISES, TOGETHER. It used to print before the build, and on
            // a stack that builds first that put minutes between a sentence saying a pair would be
            // named and the naming: reported from a real stack where the next line was
            // `building 'sidecar'` and the reader concluded nothing had been named.
            if let Some(note) = no_pod_peer_names_note(&boxes, no_pod) {
                eprintln!("{note}");
            }
            // WITH the pairs, for the same reason they are: this names the services whose bring-up
            // order kern does not control, and it is only actionable next to the relay report.
            if let Some(note) = no_pod_restart_gate_note(&boxes, no_pod) {
                eprintln!("{note}");
            }
            if report.up > 0 {
                // A `kern: note:` and NOT `progress!`, though it opens with the same arrow. Gating it
                // on a terminal was wrong and a test said so: with `--no-pod` the relays ARE the
                // mechanism peers reach each other by, so how many came up is state a reader needs,
                // not narration of a step kern is taking. The prefix keeps it out of a model's context
                // while a pipe still gets it, which is the split the two mechanisms exist to make.
                eprintln!(
                    "kern: note: {} peer relay(s) up: services reach each other by name without a pod",
                    report.up
                );
            }
            // THE BLOCKED PAIRS ARE NAMED BY THE HOLDER, which measured them, rather than guessed at
            // from the file before anything ran. A relay listens on `alias:port` inside the holder,
            // and MEASURED on one port: two specific binds on different addresses do not conflict,
            // while a specific bind and a WILDCARD bind refuse each other in both orders with or
            // without SO_REUSEADDR. So the pair is only lost when the holder binds `0.0.0.0`, which
            // is a fact about a running process and not about a declaration.
            // ITS OWN PREFIX, not `note:`, and that is not cosmetics. A field report: "we had
            // filtered it out of our own output. A message that named the pair would have been hard
            // to filter and harder to misread." They lost a debugging round with the line on screen,
            // because the general note and the named pair shared a prefix and one `grep -v` took
            // both. The note explains a model and can be skipped; this names TWO SERVICES OF YOURS,
            // RIGHT NOW, and is the only actionable half. Follows the `kern: pod:` / `kern: vdisk:`
            // convention already in this tree.
            for line in &report.blocked {
                eprintln!("kern: unreachable: {line}");
            }
        }
    }
    // THE ALIASES THIS `up` GAVE, for the next one to keep (see `nopod::keep_live_aliases`). After
    // the holder, whose spawn clears the directory.
    if !use_pod && bridge_cidr.is_none() && !address_plan.is_empty() {
        if let Err(e) = crate::relayhold::stack_dir(&pod)
            .map_err(|e| std::io::Error::other(e.to_string()))
            .and_then(|d| crate::relayhold::record_aliases(&d, &address_plan))
        {
            eprintln!(
                "kern: warning: compose: the services' aliases were not recorded ({e}); the next \
                 `up` of this stack may move them"
            );
        }
    }
    // RELEASE, IN DEPENDENCY ORDER, AFTER EVERY EDGE EXISTS.
    //
    // This is the second half of the pre-exec gate and the reason the first half is worth its cost.
    // Every box above is PREPARED: namespaces, cgroup, mounts, uid map, capability drop, Landlock and
    // seccomp are all done, PID 1 is registered, and the workload has not run. The relay block ran
    // against that, so by the time the first instruction of the first workload executes, every peer
    // alias it can resolve already answers.
    //
    // THE CONDITION WAITS HAPPEN HERE, not in the prepare loop, and the order is the reason. Under
    // the gate no workload has run, so `depends_on: condition: service_healthy` evaluated during
    // preparation would wait for a health that cannot exist - the same deadlock the gate removes,
    // through the other door. Waiting here, level by level, is what "start only after the dependency
    // is healthy" means when "start" is the release.
    //
    // LEVELS, IN ORDER, AND SEQUENTIALLY WITHIN A LEVEL. `topo_levels` already ordered them; a level
    // holds boxes with no dependency on each other, so releasing them one after another costs one
    // write each and needs no worker pool. The cost of a pool here would be paid on every stack to
    // save microseconds on none.
    //
    // A BOX WITH NO GATE IS NOT AN ERROR. `levels` may name a box that was filtered out of this run
    // by reconciliation, and `gates` only holds the ones this `up` prepared. The lookup misses and
    // the loop moves on, which is the same tolerance the prepare loop applies to the same case.
    // How many services were given a NAT and how many did not get one, for the closing line: it
    // said "reaches the internet through its own NAT" on a host without pasta, two lines under the
    // warning that every service had no outbound. MEASURED on a Jetson with no `passt` installed.
    let mut nat_tried = 0usize;
    let mut nat_failed = 0usize;
    if gate_active {
        let released = match gates.lock() {
            Ok(g) => g,
            Err(_) => {
                return Err(Error::Compose(
                    "internal: the pre-exec gate registry was poisoned; no box was released"
                        .to_string(),
                ))
            }
        };
        // EVERY NAT, BEFORE ANY RELEASE, AND ALL AT ONCE.
        //
        // OUTBOUND IS ATTACHED WHILE THE BOX IS STILL HELD, and that ordering is the whole
        // correctness argument. pasta configures an interface INSIDE the box's network namespace
        // from outside it; a workload that had already started would observe a namespace with no
        // route one instant and a route the next, which is precisely the half-built network the gate
        // exists to make impossible. Held at the gate, PID 1 has every namespace built, has run no
        // instruction, and its pid cannot be recycled. That held when this ran inside the release
        // loop and it holds harder here: no box in the stack is released until every NAT is up.
        //
        // WHY IT MOVED OUT OF THE LOOP, MEASURED. Attaching a NAT costs about 17 ms: pasta is spawned
        // and daemonizes, and its pidfile is polled for. Done once per service in a loop that is
        // sequential by construction, a stack of eight services spent about 140 ms of its bring-up
        // waiting for eight processes to say they were ready - which after the veth fix below was
        // the ENTIRE remaining cost of the bridge wiring, to the millisecond: eight services on a
        // bridge whose network is `internal: true` and takes no NAT came up in 173 ms against the
        // pod's 171, and with the NATs in 314.
        //
        // THE ATTACHES DO NOT DEPEND ON EACH OTHER: every box is prepared and held before this block
        // runs, so every PID 1 already exists, and each attach writes only into its own service's
        // directory. `depends_on` orders RELEASES, which is the loop below, and never orders the
        // wiring - a dependency waits for its dependency's health, and health needs a workload, and
        // no workload has run yet.
        //
        // THE WARNINGS ARE COLLECTED AND PRINTED IN FILE ORDER rather than as they happen, because
        // the order threads finish in is not a fact about the stack and a reader who ran the same
        // command twice would see the same failures in a different order.
        let mut outbound_warnings: Vec<String> = Vec::new();
        if !outbound_for.is_empty() {
            let attach = |b: &crate::compose::ComposeBox| -> Option<String> {
                let Some(pid1) = registry::find(&b.name).and_then(|i| i.live_pid1()) else {
                    return Some(format!(
                        "kern: warning: service '{}': no outbound - its PID 1 is not recorded yet, \
                         so there was no namespace to attach the NAT to",
                        b.service
                    ));
                };
                // The stack's own directory, which `down` already removes: the NAT's pid file and
                // identity record go with the stack rather than into a second lifetime somebody has
                // to own.
                let dir = match crate::relayhold::stack_dir(&pod) {
                    Ok(d) => d.join("outbound").join(&b.service),
                    Err(e) => {
                        return Some(format!(
                            "kern: warning: service '{}': no outbound - the stack directory is \
                             unavailable ({e})",
                            b.service
                        ))
                    }
                };
                // A FAILURE HERE IS NAMED AND NOT FATAL. The stack without egress is the behaviour
                // `--no-pod` had before this existed, so refusing to start would take away more than
                // the failure did; but a service that cannot reach the internet fails later, inside
                // its own code, where the reason is invisible - so it is said here, once, per box.
                crate::pod::attach_box_outbound(
                    &dir,
                    pid1,
                    kern_isolation::nft::TcpChosen::among(
                        b.sysctls.iter().filter_map(|s| s.split('=').next()),
                    ),
                )
                .err()
                .map(|why| {
                    format!(
                        "kern: warning: service '{}': no outbound - {why}. The box starts, and \
                         reaches its peers; it cannot reach the internet",
                        b.service
                    )
                })
            };
            let subject: Vec<&crate::compose::ComposeBox> = boxes
                .iter()
                .filter(|b| outbound_for.contains(&b.name))
                .filter(|b| released.iter().any(|(n, _)| n == &b.name))
                .collect();
            // ONE THREAD EACH, SCOPED, so nothing outlives this block and no pool has to be owned.
            // A single subject is done inline: a thread to serialise on would be pure overhead, and
            // most stacks that get here have two or three services.
            nat_tried = subject.len();
            if subject.len() < 2 {
                outbound_warnings.extend(subject.iter().filter_map(|b| attach(b)));
            } else {
                std::thread::scope(|scope| {
                    let handles: Vec<_> =
                        subject.iter().map(|b| scope.spawn(|| attach(b))).collect();
                    for h in handles {
                        // A PANIC IN ONE ATTACH IS NOT SILENCE. `join` returns `Err` only if the
                        // thread panicked, and swallowing that would turn a bug into a stack with
                        // no egress and no reason given.
                        match h.join() {
                            Ok(Some(w)) => outbound_warnings.push(w),
                            Ok(None) => {}
                            Err(_) => outbound_warnings.push(
                                "kern: warning: a NAT attachment panicked; that service has no \
                                 outbound"
                                    .to_string(),
                            ),
                        }
                    }
                });
            }
        }
        for w in &outbound_warnings {
            eprintln!("{w}");
        }
        nat_failed = outbound_warnings.len();
        for level in &levels {
            for name in level {
                let Some(b) = boxes.iter().find(|b| &b.name == name) else {
                    continue;
                };
                let Some((_, fd)) = released.iter().find(|(n, _)| n == name) else {
                    continue;
                };
                // The wait can fail (a dependency that died, a timeout). Returning here drops
                // `released`, which closes every remaining write end, and every still-prepared box
                // reads EOF and refuses to exec. The stack does not come up half-released.
                // Every NAT was attached above, before this loop, and the ordering argument that
                // used to live here is made there instead.
                // Its row has said `waiting` since it was prepared (above).
                wait_for_conditions(b, &pod, &up_token, wait_timeout, no_deps, &will_start)?;
                crate::progress::service(&b.name, "started", "");
                if !gate_release(fd) {
                    return Err(Error::Compose(format!(
                        "service '{}': the box was prepared but could not be released (it is no \
                         longer there) - no other service was released either",
                        b.service
                    )));
                }
                // COUNTED AS IT IS RELEASED, so a later failure in this loop does not leave the guard
                // believing nothing started: it then waited its 5 s for a released box that was never
                // going to leave. MEASURED: `up --wait-timeout 5` on a dependency still running
                // returned after 10.0 s, Docker after 5.5 s.
                if let Some(g) = _pod_guard.as_ref() {
                    g.started.set(g.started.get() + 1);
                }
                // ITS RUN STARTS NOW, not when it was prepared: `ps` counts `Up` from the attempt
                // record, which the supervisor wrote before the gate. MEASURED in an external round:
                // a service released after an 8 s dependency read `Up 10 seconds` at once, Docker
                // `Up Less than a second`.
                if !b.depends_healthy.is_empty() || !b.depends_completed.is_empty() {
                    if let Some(i) = crate::registry::find(&b.name) {
                        crate::registry::set_box_attempt(
                            &i.name,
                            i.pid,
                            crate::registry::Attempt::Running {
                                since_ms: crate::registry::unix_ms(),
                                restarts: 0,
                            },
                        );
                    }
                }
            }
        }
    }
    // ONLY WHAT THIS INVOCATION STARTED. `boxes` is the whole file; `levels` is what was launched,
    // after `up web` narrowed it to web and its dependencies. See `settle_and_collect_dead`.
    // A box that failed to start, or was not started for a dependency that did, did not start: it
    // is reported below as what it is, not as a service that died after starting.
    let started: std::collections::HashSet<&str> = levels
        .iter()
        .flatten()
        .map(String::as_str)
        .filter(|n| !failed.iter().any(|(f, _)| f == n) && !not_started.iter().any(|x| x == n))
        .collect();
    let mine: Vec<&crate::compose::ComposeBox> = boxes
        .iter()
        .filter(|b| started.contains(b.name.as_str()))
        .collect();
    // `up -d` DOES NOT WAIT TO SEE WHO DIES, as Docker's does not: it exits 0 whatever happens
    // next (measured), so the window only delayed a warning. MEASURED on this desktop: a
    // three-service `up -d` took ~190 ms, ~150 of them this window. The services already gone are
    // still reported; `--wait`, and an `up` that stays to show the stack, keep the window.
    let window = if detach && !wait_ready {
        0
    } else {
        BRING_UP_SETTLE_MS
    };
    // Told to the guard BEFORE anything below can return, so the two numbers come from one place:
    // if the whole stack has exited by the time the guard runs, its message says how many services
    // this invocation started rather than claiming none did. It was told AFTER the dead-service
    // check, whose `--wait` branch returns early: the guard then believed nothing had started and
    // waited its full 5 s for a pod whose other services were running as asked (reported: a job
    // exiting 1 beside a service took 5.1 s to fail `up --wait`, Docker 0.8 s).
    if let Some(g) = _pod_guard.as_ref() {
        g.started.set(started.len());
    }
    let dead = settle_and_collect_dead(&mine, &pod, &up_token, window);
    // UNDER `--abort-on-container-exit` AN EARLY EXIT IS THE RESULT, NOT A FAILED START. A test
    // service that pings its database and exits does so well inside the settle window, and this
    // reported it as "died within 150ms", exited 1 whatever the test returned, and left the rest of
    // the stack running for the next CI job to find "up to date". MEASURED with a two-service file
    // (`redis` + a `redis-cli ping` test). [`watch_and_abort`] already reads who ended first, tears
    // the stack down and returns that service's own status, which is Docker's contract.
    for d in &dead {
        // `dead` names services as the reader knows them; the rows are keyed by box name.
        let row = boxes
            .iter()
            .find(|b| b.name == *d || short_service_name(&boxes, &b.name, &pod) == *d)
            .map_or(d.as_str(), |b| b.name.as_str());
        // Under the abort flags the exit is the result (a test run), so the row is not a failure:
        // a red row and a pointer to the logs beside a green exit code read as a broken stack.
        if abort_on_exit {
            crate::progress::service(
                row,
                "completed",
                "ended: the stack stops and `up` returns the status",
            );
        } else {
            crate::progress::service(row, "exited", "`kern compose logs` says why");
        }
    }
    if !dead.is_empty() && !abort_on_exit {
        // WHY IT DIED, WHEN KERN CAN SEE WHY. A service that binds a port another service in the same
        // network namespace already holds fails with `Address already in use` in its OWN logs, and
        // kern reported only that it "died within 150ms". The reader is then looking at nginx's
        // error with no reason to suspect the stack's wiring, which is the whole cause.
        //
        // MEASURED on Docker's own `nginx-golang` sample: `proxy` (nginx) and `backend` (a Go binary
        // built `FROM scratch`) BOTH bind port 80, and neither declares it anywhere kern can read.
        // Under Docker each service has its own network namespace and both bind it.
        for note in dead_service_port_notes(&dead, &boxes, use_pod, &address_plan) {
            eprintln!("kern: note: {note}");
        }
        let when = if window == 0 {
            "the bring-up".to_string()
        } else {
            format!("{window}ms of starting")
        };
        let msg = format!(
            "{} service(s) died within {when}: {}\n  the rest of the \
             stack is still running; inspect with `kern compose {file} logs <service>`\n  (`up` \
             reports deaths at STARTUP; a service that dies later is not detected yet)",
            dead.len(),
            dead.join(", ")
        );
        if !wait_ready {
            eprintln!("kern: warning: compose: {msg}");
        }
        // WHY, ON THE SPOT: the last lines each one wrote, so the reader does not need the next
        // command to learn what the service said before it stopped.
        for d in &dead {
            let Some(b) = boxes
                .iter()
                .find(|b| b.name == *d || short_service_name(&boxes, &b.name, &pod) == *d)
            else {
                continue;
            };
            let tail = crate::commands::boxlog::tail_lines_of(&b.name, 10);
            if kern_common::progress_mode() == kern_common::ProgressMode::Json {
                let lines: Vec<String> = tail.iter().map(|l| kern_common::json_str(l)).collect();
                kern_common::progress_event(
                    "service_log",
                    &format!(
                        "\"service\":{},\"lines\":[{}]",
                        kern_common::json_str(&b.name),
                        lines.join(",")
                    ),
                );
            } else if !tail.is_empty() {
                // `kern: ` ON EVERY LINE, the service's own included: it is the one mark an SDK reads to
                // tell kern's words from a workload's, and these lines are kern quoting the workload.
                eprintln!("kern: {d}, its last {} line(s):", tail.len());
                for l in &tail {
                    eprintln!("kern:   {l}");
                }
                eprintln!("kern: the rest: kern compose {file} logs {d}");
            }
        }
        // ⛔ DOCKER'S EXIT CODE: `up` started what it was asked to start, and a container that then
        // exits is a fact about the container, not a failed `up`. MEASURED on Docker Compose
        // 5.3.1: `up -d` with a service that dies at once exits 0, and `up -d --wait` exits 1. kern
        // exited 1 for both. The sentence is still printed, on stderr, where Docker prints its
        // progress; `--wait` still fails, as it asked for running services.
        if wait_ready {
            return Err(Error::Compose(msg));
        }
    }
    // THE BRING-UP FAILED FOR SOME SERVICES, AND THE REST RUNS: said as Docker says it, with exit 1.
    if let Some((first, e)) = failed.first() {
        let short = |n: &str| short_service_name(&boxes, n, &pod);
        let mut msg = format!("service '{}': {e}", short(first));
        for (n, e) in failed.iter().skip(1) {
            msg.push_str(&format!("\n  service '{}': {e}", short(n)));
        }
        if !not_started.is_empty() {
            let names: Vec<String> = not_started.iter().map(|n| short(n)).collect();
            msg.push_str(&format!(
                "\n  not started, dependency failed to start: {}",
                names.join(", ")
            ));
        }
        if !started.is_empty() {
            msg.push_str(&format!(
                "\n  running: the other {}; `kern compose {file} down` stops what started",
                crate::ui::containers(started.len())
            ));
        }
        return Err(Error::Compose(msg));
    }
    drop(up_board.take());
    let local_urls = local_urls_for(&mine, &pod);
    if kern_common::progress_mode() == kern_common::ProgressMode::Json {
        for (service, url) in &local_urls {
            kern_common::progress_event(
                "local_url",
                &format!(
                    "\"service\":{},\"url\":{}",
                    kern_common::json_str(service),
                    kern_common::json_str(url)
                ),
            );
        }
        UP_DONE_SENT.store(true, std::sync::atomic::Ordering::Relaxed);
        kern_common::progress_event(
            "up_done",
            &format!("\"ok\":true,\"started\":{total},\"exited\":{}", dead.len()),
        );
    } else {
        println!("{}", up_line(total, dead.len()));
        for (service, url) in &local_urls {
            println!("  {service}: {url}");
        }
        // THE POD'S SENTENCE WHEN IT IS NEWS: the pod was made by this `up`, or a service did not get its
        // way out. On an `up` that only started a service in a pod already there it repeated, word for
        // word, what the first `up` said (reported as noise on a real stack).
        if use_pod && (pod_created_now || nat_failed > 0) {
            // SAY WHETHER THERE IS EGRESS, not only whether services can find each other. `pod create`
            // distinguishes five outbound states and prints the one you got; this line reported name
            // resolution alone, so a stack with no internet and a stack with internet printed the SAME
            // sentence. On a REUSED pod there is no `create` line above this one, so this was the only
            // thing the operator saw. `DOCKER-COMPAT.md` promised "the bring-up line says which of the
            // two you got" and for compose it did not.
            // The SENTENCE comes from `pod`, not a flag decided here. This read `has_outbound()` and
            // printed "install `passt`/`pasta`" on every false, so a pod whose pasta was installed and
            // refused to start told its owner to install it (#6), two lines under kern's own correct
            // "pasta IS installed but did not start". Five states, one bool, wrong branch.
            // A BRIDGE MEMBER IS NOT IN THE POD'S NAMESPACE, so the pod's outbound is not its outbound.
            // `network_summary` answers about the namespace pasta runs in - the holder's - and printing
            // it here told the operator "services reach each other by name + outbound to the internet
            // (pasta)" about a stack whose members have NO default route at all. MEASURED inside a
            // bridge member of a 56-service stack: `ip route` shows the on-link `10.89.0.0/24` and
            // nothing else, and there is no `/etc/resolv.conf` - pgbouncer died in libevent's
            // `evdns_base_new` because of it. Saying what is true is the least this can do until a
            // member gets a route out.
            let net = if want_bridge {
                let egress = if nat_tried == 0 {
                    "and has no NAT: no service in it is given one (internal networks only)"
                } else if nat_failed == 0 {
                    "and reaches the internet through its own NAT (pasta)"
                } else if nat_failed >= nat_tried {
                    "and has NO route to the internet: no service got its NAT (the warnings above say why)"
                } else {
                    "and reaches the internet through its own NAT (pasta), except the services named above"
                };
                format!(
                "each service has its own namespace and its own 127.0.0.1, meets its peers on the \
                 pod's bridge, {egress}"
            )
            } else {
                crate::pod::network_summary(&pod)
            };
            println!("  pod '{pod}': {net}. tear down with `kern compose {file} down`.");
        }
    }
    // ATTACHED `up`. Everything above is unchanged; this is the part `docker compose up` does next.
    // `--wait` BEFORE the attach decision: both spellings of `up` mean the same thing by it, and a
    // CI job that asked to wait must have waited by the time this call returns either way.
    if wait_ready {
        wait_until_ready(&mine, wait_timeout)?;
    }
    // `--abort-on-container-exit` / `--exit-code-from` take over from here: they wait for an exit
    // rather than returning, and they tear the stack down themselves, so neither `--wait` nor the
    // attach below has anything left to do.
    if abort_on_exit {
        return watch_and_abort(&mine, &boxes, &pod, exit_code_from);
    }
    // ⛔ ONLY `up` FOLLOWS THE STACK. `start` and `restart` reach this line too, and they followed
    // the logs on a terminal and stopped the stack on Ctrl-C: MEASURED on Docker Compose 5.3.1,
    // `docker compose restart rest` and `docker compose start rest` return at once with exit 0 on a
    // terminal, and kern's `restart rest` did not return, and interrupted it left `rest` STOPPED.
    // ATTACHED WHATEVER STDOUT IS, as Docker is (since 0.56.0): `--wait` implies `-d`, as Docker's
    // does. See [`should_attach`].
    if action == ComposeAction::Up && should_attach(detach || wait_ready) {
        return attach_to_stack(&mine, &boxes, &pod, file);
    }
    Ok(())
}

/// `(service, URL)` for each started service with a published TCP port, starting the local router
/// that answers those names (`localrouter.rs`). Empty when none publishes one, when
/// `[kern] local_domains = false`, or when the router could not listen (said once on stderr).
fn local_urls_for(mine: &[&crate::compose::ComposeBox], project: &str) -> Vec<(String, String)> {
    // A `container_name` box has no `<project>-<service>` name to be found by, so it gets no URL.
    let routable: Vec<(String, String)> = mine
        .iter()
        .filter_map(|b| {
            if !b.name.starts_with(&format!("{project}-")) {
                return None;
            }
            let inst = crate::registry::find(&b.name)?;
            if !crate::localrouter::has_tcp_port(&inst.ports) {
                return None;
            }
            let (label, _) = crate::localrouter::name_of(&b.name, project);
            Some((b.service.clone(), label))
        })
        .collect();
    if routable.is_empty() || !crate::localrouter::enabled() {
        return Vec::new();
    }
    let Some(port) = crate::localrouter::ensure() else {
        eprintln!(
            "kern: note: the local router did not start, so <service>.{project}.localhost names \
             do not answer; the published ports above still do. `[kern] local_domains_port` picks \
             its port, `local_domains = false` turns it off"
        );
        return Vec::new();
    };
    routable
        .into_iter()
        .map(|(service, label)| {
            let url = crate::localrouter::url(&label, project, port);
            (service, url)
        })
        .collect()
}

/// The `kern box --ipc` value for a service's `ipc:`, with `service:<name>` resolved to that
/// service's box; `None` when the service keeps its own IPC namespace.
fn ipc_flag(
    b: &crate::compose::ComposeBox,
    boxes: &[crate::compose::ComposeBox],
) -> Option<String> {
    let v = b.ipc.as_deref()?;
    match v.strip_prefix("service:") {
        Some(t) => boxes
            .iter()
            .find(|o| o.service == t || o.name == t)
            .map(|o| format!("container:{}", o.name)),
        None => Some(v.to_string()),
    }
}

/// `compose run [--rm] [--no-deps] <service> [command…]`: a one-off box from a service definition.
///
/// THE VERB THAT COMES FIRST IN EVERY DOCKER WORKFLOW. It is step 2 of nearly every project README
/// (`run --rm web python manage.py migrate`, `run --rm app npm test`, `run --rm db psql`), and
/// nothing kern had could stand in for it: the service's environment, volumes, working directory,
/// user and network, with a different command, once.
///
/// THE DEPENDENCIES ARE BROUGHT UP BY RE-INVOKING THIS BINARY, not by a second copy of the ordering
/// rules. `up -d <deps>` already expands the graph, waits on `service_healthy`, honours profiles and
/// creates the pod; a `run` that reimplemented any of that would drift from it on the first change.
/// The cost is one process, which is what every service in a stack already costs.
///
/// PORTS ARE NOT PUBLISHED, which is Docker's rule and not tidiness: the service's own box may be
/// running and holding those host ports, so publishing them would make `run` fail with a bind
/// conflict against the very stack it is meant to join.
///
/// THE EXIT CODE IS THE COMMAND'S. `run --rm web sh -c 'exit 7'` exits 7 under Docker (measured on
/// 29.6.2) and here, through [`Error::Workload`], so a CI job can tell a failing test suite from a
/// failing runtime.
#[allow(clippy::too_many_arguments)]
fn compose_run(
    // The stack's wiring, so the one-off is addressed the way its peers are.
    address_plan: &[crate::nopod::Assigned],
    bridge_cidr: Option<&str>,
    boxes: &mut [crate::compose::ComposeBox],
    pod: &str,
    file: &str,
    selected: &[String],
    cmd: &[String],
    rm: bool,
    no_deps: bool,
    self_exe: &std::path::Path,
    project_dir: &std::path::Path,
    // `--name <n>`: the one-off's box name, instead of the generated `<service>-run-<pid>`.
    name: Option<&str>,
    // `--entrypoint <cmd>`: replaces the image's entrypoint for this run only.
    entrypoint: Option<&str>,
    // `-e KEY=VALUE`: environment for this one-off, applied over the service's own.
    env: &[String],
    // `-v SRC:DST[:ro]`: mounts for this one-off, beside the service's own.
    volumes: &[String],
    // `--user <uid[:gid]>`: the identity this one-off runs as, over the service's own.
    user: Option<&str>,
    // `-d`: start the one-off and return, instead of waiting for it.
    detach: bool,
    // WHERE THIS INVOCATION RECORDS THAT IT STARTED A BOX, for [`EmptyPodGuard`].
    //
    // MEASURED on 2026-11-12, running a GPU workload as a compose service: `compose run --rm`
    // printed the one-off's output, the workload's own verdict line, and then
    // `removed pod 'gpucases-...' again: no service started, so it held nothing`. The service HAD
    // started; it had just exited. That is the identical sentence the count was introduced to stop
    // printing, and it survived on this path because the count was set next to `up`'s own "N box(es)
    // started." line instead of where a box actually starts. `run` returns before that line.
    //
    // A `&Cell` rather than a return value, so the fact is recorded AT THE MOMENT IT BECOMES TRUE
    // and no error path between here and the end of the function can lose it.
    started: Option<&std::cell::Cell<usize>>,
) -> Result<(), Error> {
    let Some(target) = selected.first() else {
        return Err(Error::Compose(format!(
            "run needs a service: `kern compose {file} run <service> [command…]`"
        )));
    };
    let Some(idx) = boxes.iter().position(|b| &b.name == target) else {
        return Err(Error::Compose(format!(
            "run: no service '{target}' in {file}"
        )));
    };

    // 1. THE DEPENDENCIES, through `up` itself.
    //
    // ALL THREE KINDS, and that omission is what made this step do nothing on a real file. A
    // `depends_on:` written with CONDITIONS - `condition: service_healthy` / `service_completed_
    // successfully`, which is how every non-trivial compose file writes it - lands in
    // `depends_healthy` / `depends_completed`, and only the bare form lands in `depends_on`. Reading
    // the bare list alone, `run` started nothing for a service whose dependencies were all
    // conditional. MEASURED on Sentry's `install.sh`: `dcr snuba-api bootstrap --force` ran with no
    // Kafka, no ClickHouse and no Redis, and died in `list_topics` with
    // `KafkaError{code=_TRANSPORT}` - an error about a broker that was never started.
    //
    // DEDUPED, because a service may name the same dependency in two of the three lists.
    let deps: Vec<String> = boxes
        .get(idx)
        .map(|b| {
            let mut all: Vec<String> = b
                .depends_on
                .iter()
                .chain(b.depends_healthy.iter())
                .chain(b.depends_completed.iter())
                .cloned()
                .collect();
            all.sort_unstable();
            all.dedup();
            all
        })
        .unwrap_or_default();
    if !no_deps && !deps.is_empty() {
        // BOX names, which is what these lists hold after the rename at the top of this file - and
        // what `up`'s selector accepts beside the service name.
        let mut up = std::process::Command::new(self_exe);
        up.current_dir(project_dir);
        // `--wait`, BECAUSE THE CONDITIONS ARE THE POINT. A dependency written
        // `condition: service_healthy` is a promise that the one-off will not run before the
        // dependency answers, and starting the box is not that promise: MEASURED on Sentry's
        // `install.sh`, `snuba-api bootstrap` ran the instant Kafka's box existed and died in
        // `list_topics` with `KafkaError{code=_TRANSPORT}` while that Kafka was still opening its
        // sockets. `up --wait` is the same wait `up` already performs for a stack, so there is one
        // implementation of "ready" and not two.
        up.arg("compose")
            .arg(file)
            .arg("up")
            .arg("-d")
            .arg("--wait");
        for d in &deps {
            up.arg(d);
        }
        let st = up
            .status()
            .map_err(|e| Error::Compose(format!("run: starting dependencies: {e}")))?;
        if !st.success() {
            return Err(Error::Compose(format!(
                "run: the dependencies of '{}' did not come up",
                boxes.get(idx).map_or(target.as_str(), |b| b.service_name())
            )));
        }
    }

    // 2. THE ONE-OFF BOX. A distinct name, because the service's own box may be running and box
    // names are global. Docker's is `<project>-<service>-run-<hash>`; this is the same idea with the
    // pid, which is unique among live boxes by construction.
    let Some(b) = boxes.get_mut(idx) else {
        return Err(Error::Compose("run: the service disappeared".to_string()));
    };
    // `--name` IS THE NAME, when one was given: a caller that named its one-off intends to find it
    // again (Sentry's installer runs `--name sentry_seaweedfs_migration` and then waits on it), and
    // a generated name would make that lookup fail. Validated by `kern box` itself, which is the one
    // authority on what a box may be called.
    // The FILE's name for this service, which is the key the address plan and the hosts wiring use.
    let target_service = b.service_name().to_string();
    let one_off = match name {
        Some(n) => n.to_string(),
        None => format!("{}-run-{}", b.name, std::process::id()),
    };
    // `--entrypoint` REPLACES the image's, for this run only, which is what Docker does. Applied to
    // the box definition rather than to the argv so it goes through the same path as the file's own
    // `entrypoint:`.
    if let Some(e) = entrypoint {
        if let Some(bm) = boxes.get_mut(idx) {
            // DOCKER TAKES A STRING HERE AND SPLITS IT AS A SHELL WOULD, through the same splitter
            // a string `command:` goes through. MEASURED against Docker: `run --entrypoint "sh -c
            // 'exit 42'" svc` exited 42 under Docker and 127 under kern, which looked for a program
            // named `sh -c 'exit 42'`. An empty value keeps its meaning, clearing the entrypoint.
            bm.entrypoint = Some(if e.is_empty() {
                vec![String::new()]
            } else {
                crate::compose::split_argv(e)
            });
        }
    }
    // `network_mode: service:X` HOLDS FOR THE ONE-OFF TOO, as under Docker: it runs in X's network
    // namespace (X is a dependency, so it was started above), and is in no pod and on no bridge.
    let join_target: Option<String> = boxes.get(idx).and_then(|b| {
        let t = b.net_share.as_deref()?;
        let host = boxes.iter().find(|o| o.service == t || o.name == t)?;
        (!host.net && in_pod_network(b)).then(|| host.name.clone())
    });
    // `ipc:` for the one-off, resolved before the service is borrowed mutably below.
    let ipc_value: Option<String> = boxes.get(idx).and_then(|b| ipc_flag(b, boxes));
    let Some(b) = boxes.get_mut(idx) else {
        return Err(Error::Compose(format!("run: service '{target}' vanished")));
    };
    // See the doc: published ports belong to the service's own box, not to a one-off beside it.
    b.ports.clear();
    b.expose.clear();
    let mut c = std::process::Command::new(self_exe);
    c.current_dir(project_dir);
    // THE CHILD NARRATES TO STDERR TOO: it is the process that creates the pod and announces it, and
    // this invocation's stdout belongs to the workload. See `pod::narrate_to_stderr`.
    c.env("KERN_NARRATE_STDERR", "1");
    c.arg("box").arg(&one_off);
    b.push_box_flags(&mut c);
    // Join the stack's pod when there IS one, so the one-off reaches `db` by name exactly as the
    // service would. There is none when the stack was never started and the target has no
    // dependencies, and then a one-off with no peers needs no network of its own.
    if let Some(t) = &join_target {
        if !crate::commands::is_box_alive(t) {
            return Err(Error::Compose(format!(
                "run: service '{target_service}' lives in the network namespace of '{t}' \
                 (`network_mode: service:`), and that box is not running; start it first"
            )));
        }
        c.arg("--network").arg(format!("container:{t}"));
    // `network_mode: none` AND `host` STAY OUT OF THE POD FOR A ONE-OFF TOO, as they do at `up`: a
    // pod would hand a `none` service peers and egress. MEASURED with a sandbox service declaring
    // `network_mode: none`: `compose run` joined the stack's pod and announced outbound through
    // pasta, where Docker's one-off had no network at all.
    } else if in_pod_network(b) && crate::pod::holder_pid(pod).is_some() {
        c.arg("--pod").arg(pod);
        // ON A BRIDGE, JOINING THE POD IS NOT ENOUGH. A member keeps its own network namespace and
        // takes an address on the bridge; a one-off that only joined the pod's USER namespace had no
        // address there and a hosts file pointing every peer at its own `127.0.0.1`. MEASURED inside
        // the one-off: `getent hosts kafka` answered `127.0.0.1` while that Kafka was at 10.89.0.7,
        // so `snuba-api bootstrap` died on `KafkaError{code=_TRANSPORT}`.
        //
        // THE ADDRESS IS THE SERVICE'S OWN, because the one-off IS that service for the length of the
        // command and the file's peers already expect it there. If the service's own box is running,
        // taking its address would give two boxes one address, so the one-off goes without and keeps
        // the previous behaviour rather than breaking the member that is up.
        if let Some(cidr) = bridge_cidr {
            let mine = address_plan.iter().find(|a| a.service == target_service);
            if let (Some(a), false) = (mine, crate::commands::is_box_alive(&b.name)) {
                let single = kern_isolation::pod_bridge_parts(cidr).map(|(_, _, prefix)| prefix);
                for f in crate::nopod::pod_bridge_flags(a, single) {
                    c.arg("--pod-bridge").arg(f);
                }
            }
        }
    }
    if let Some(f) = &ipc_value {
        c.arg("--ipc").arg(f);
    }
    // THE PEERS, AT THE ADDRESSES THEY ACTUALLY HOLD. `add_host_args` is the same function every
    // member is wired with, asked for this service's view: peers at their aliases, itself at its own.
    if let (Some(entries), None) = (
        crate::nopod::add_host_args(address_plan, &target_service, false),
        &join_target,
    ) {
        for e in entries {
            c.arg("--add-host").arg(e);
        }
    }
    // `-d` DETACHES, and until this the flag was accepted and ignored: `run -d` ran the one-off in
    // the FOREGROUND and returned when it exited, so a caller starting a server this way waited
    // forever. MEASURED on Sentry's `install.sh`, which starts a temporary SeaweedFS filer with
    // `run -d` and then polls it: the installer sat on that line for 14 minutes with the box up and
    // healthy, because the command that started it had not returned.
    //
    // ⛔ BEFORE THE `--`, AND THAT IS NOT A DETAIL: after it, every token is the WORKLOAD'S, so a
    // `-d` appended at the end reached `weed` as an argument and the server printed its usage
    // instead of starting. Measured the same way the defect above was.
    if detach {
        c.arg("-d");
    }
    // AFTER the service's own environment (`push_box_flags` above), so a key given on the command
    // line wins: `kern box` lets a later `--env` override an earlier one, and the flag is the
    // caller's answer for this one run.
    for e in env {
        c.arg("--env").arg(e);
    }
    // The one-off's own mounts, beside the service's: `kern box -v` takes the same spec Docker does.
    for v in volumes {
        c.arg("-v").arg(v);
    }
    // AFTER the service's own `user:`, for the same reason: the flag is the caller's answer for this
    // one run, and `kern box` lets the later `--user` win.
    if let Some(u) = user {
        c.arg("--user").arg(u);
    }
    // The command: what was typed, or the service's own when nothing was.
    let argv: &[String] = if cmd.is_empty() { &b.command } else { cmd };
    if !argv.is_empty() {
        c.arg("--");
        for a in argv {
            c.arg(a);
        }
    }
    // FOREGROUND, stdio inherited: this is an interactive one-off and its output is the point.
    // Detached, `kern box -d` prints its own line and returns, which is what `-d` asks for.
    let st = c
        .status()
        .map_err(|e| Error::Compose(format!("run: launching '{one_off}': {e}")))?;
    // THE ONE-OFF RAN. `status()` returning Ok means the child was launched and has been waited on,
    // so from here on "no service started" is a false statement about this invocation whatever the
    // exit code was. The `?` above is the other case: nothing was launched and the count stays 0.
    if let Some(counter) = started {
        counter.set(counter.get() + 1);
    }
    if rm {
        // Best effort, and after the fact: a foreground box leaves no running entry, so this only
        // reaps an exit record the run may have left. Never fails the command, whose status is the
        // workload's.
        crate::registry::clear_waitexit_pod(pod, std::slice::from_ref(&one_off));
    }
    match st.code() {
        Some(0) | None => Ok(()),
        Some(code) => Err(Error::Workload(code)),
    }
}

/// `--abort-on-container-exit` / `--exit-code-from S`: tear the stack down when a service exits,
/// and adopt a status.
///
/// THE CI LINE THIS EXISTS FOR is `up --exit-code-from tests`, which turns a test service's status
/// into the job's. MEASURED on Docker 29.6.2, three cases, all reproduced here:
///
///  * `--exit-code-from tests` with `tests` exiting 3: exit 3, and NO container left running.
///  * `--abort-on-container-exit` alone, same file: exit 3. The service that ended decides.
///  * `--exit-code-from db`, where `db` never exits on its own and `tests` exits 3: exit **137**.
///    The abort is what ended `db`, and 137 is what the abort left behind. The flag reports the
///    NAMED service's status, not the one that triggered the teardown.
///
/// A name the file does not define is refused, as Docker refuses it ("no such service").
///
/// THE LOGS ARE STREAMED while it waits, through the same multiplexer `up` attaches with, stopped
/// at the FIRST exit rather than the last. Streaming here cannot hang a script the way a plain
/// attached `up` could: this loop ends when a service exits, which is the flag's whole contract.
fn watch_and_abort(
    mine: &[&crate::compose::ComposeBox],
    all: &[crate::compose::ComposeBox],
    pod: &str,
    exit_code_from: Option<&str>,
) -> Result<(), Error> {
    // The named service must be one of the ones this invocation started.
    let named: Option<&crate::compose::ComposeBox> = match exit_code_from {
        Some(s) => {
            let found = mine
                .iter()
                .find(|b| b.service_name() == s || b.name == s)
                .copied();
            if found.is_none() {
                return Err(Error::Compose(format!(
                    "no such service: {s}. `--exit-code-from` names a service this `up` started: {}",
                    mine.iter()
                        .map(|b| b.service_name())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            found
        }
        None => None,
    };

    // Stream until the first service ends. A service that has already gone contributes its log and
    // ends the follow on the first pass.
    //
    // ⛔ "ALREADY GONE" MUST BE FOLLOWED TOO, and it was skipped: the loop took only services still
    // in the registry, so a test service that exited before this point was left out, its output was
    // never shown, and the follow waited on a database that never exits. MEASURED: `up
    // --abort-on-container-exit --exit-code-from tests` on a `redis-cli ping` test hung until the
    // job's own timeout. A gone box is opened with pid 0, which no live entry has, so the follow
    // drains its log once and reads it as ended.
    // The service whose run ended first, as the watcher below saw it.
    let ended_first: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let mut who = Vec::with_capacity(mine.len());
    for b in mine {
        let pid = registry::find_ref(&b.name).map_or(0, |ins| ins.pid);
        match crate::commands::Followed::open(
            docker_log_label(b, pod),
            b.name.clone(),
            pid,
            crate::commands::Replay::ThisRun,
        ) {
            Ok(Some(f)) => who.push(f),
            Ok(None) => {}
            Err(e) => eprintln!("kern: warning: {}: {e}", b.service_name()),
        }
    }
    // The teardown, run once by whichever side sees the stack end first.
    let tear_down = || {
        println!("compose up: a service exited, stopping the stack");
        let selected: Vec<String> = mine.iter().map(|b| b.name.clone()).collect();
        // KEEPING THE EXIT RECORDS, because the status being adopted may be one this very teardown
        // is about to produce: `--exit-code-from db`, where `db` never exits on its own, reports
        // the 137 the stop leaves behind. Reaping inside the teardown made every one of these exit 0.
        crate::commands::tear_down_stack_keeping(
            all,
            &selected,
            pod,
            false,
            None,
            // Docker's wait, whole: another service may be finishing its work.
            crate::commands::DeafInit::WaitGrace,
        )
    };
    let torn_down = if who.is_empty() {
        // NO LOG TO FOLLOW IS NOT A REASON TO ABORT AT ONCE. Every box could have been launched in
        // a way that left no log file, and tearing the stack down on the first pass would report a
        // status for a service that had not run. Poll the registry instead, which is the same
        // observable `follow_many` uses to decide a service is done.
        while mine
            .iter()
            .all(|b| crate::registry::find_ref(&b.name).is_some())
        {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        None
    } else {
        // A SERVICE WITH NO LOG FILE STILL ENDS THE WAIT: a watcher on the registry sees ANY of
        // them go, including one whose log did not exist yet when the follow opened.
        //
        // THE LOGS KEEP STREAMING WHILE THE STACK STOPS, as Docker's do. The watcher that sees the
        // first exit runs the teardown itself, and the follow goes on until every box is gone.
        // MEASURED against Docker: with `cpu-worker` exiting at once beside an `ml-trainer` still
        // importing torch, Docker's `up --abort-on-container-exit` printed the trainer's two result
        // lines while it stopped the stack, and kern, which ended the follow at the first exit,
        // printed neither.
        let teardown_done = std::sync::atomic::AtomicBool::new(false);
        let finished = std::sync::atomic::AtomicBool::new(false);
        let torn = std::sync::Mutex::new(None);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                use std::sync::atomic::Ordering;
                // A RUN THAT ENDS IS AN EXIT, even when the service's restart policy is about to
                // start the next one, which is what Docker's flag reads ("stops all containers if
                // any container was stopped"). The box outlives its runs, so its init is watched:
                // gone, or replaced by a new one, means the run ended. MEASURED against Docker on
                // an `on-failure:3` service that always fails: Docker stopped the stack after the
                // first exit, kern after the third restart.
                let mut inits: Vec<Option<(i32, u64)>> = vec![None; mine.len()];
                while !finished.load(Ordering::Acquire) {
                    let mut gone: Option<String> = None;
                    for (i, b) in mine.iter().enumerate() {
                        let Some(ins) = registry::find_ref(&b.name) else {
                            gone = Some(b.name.clone());
                            break;
                        };
                        // THE RUN'S OWN EXIT RECORD, which the supervisor writes before its restart
                        // backoff and which stays there for the whole backoff: a run of a few ms is
                        // seen here even when it began and ended between two polls of its init.
                        // MEASURED: an `echo; exit 1` service ran four times before the stack
                        // stopped, the init check alone having missed every run.
                        if registry::box_exit(ins.pid, ins.starttime).is_some() {
                            gone = Some(b.name.clone());
                            break;
                        }
                        if ins.pid1_recorded <= 0 {
                            continue;
                        }
                        let now = (ins.pid1_recorded, ins.pid1_starttime);
                        let seen = *inits[i].get_or_insert(now);
                        if seen != now || ins.live_pid1().is_none() {
                            gone = Some(b.name.clone());
                            break;
                        }
                    }
                    if let Some(g) = gone {
                        // Who ended it is read BEFORE the teardown, or every service looks exited.
                        if let Ok(mut w) = ended_first.lock() {
                            w.get_or_insert(g);
                        }
                        let result = tear_down();
                        if let Ok(mut t) = torn.lock() {
                            *t = Some(result);
                        }
                        teardown_done.store(true, Ordering::Release);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            });
            let r = crate::commands::follow_many(who, &teardown_done, false);
            finished.store(true, std::sync::atomic::Ordering::Release);
            r
        })?;
        torn.into_inner().ok().flatten()
    };

    // Whoever is gone now is who ended it, or the service whose run ended first (a restart policy
    // keeps its box). Read BEFORE a teardown this side still has to run.
    let first_gone: Option<String> =
        ended_first.lock().ok().and_then(|w| w.clone()).or_else(|| {
            mine.iter()
                .find(|b| registry::find_ref(&b.name).is_none())
                .map(|b| b.name.clone())
        });
    let ((stopped, pod_existed), names) = match torn_down {
        Some(done) => done,
        None => tear_down(),
    };
    crate::commands::print_down_summary(stopped, pod_existed, pod);

    // The status: the NAMED service's if one was named (137 when the teardown is what ended it),
    // otherwise the one that exited first.
    let want = named.map(|b| b.name.clone()).or(first_gone);
    let code = want.as_ref().and_then(|w| {
        crate::registry::list_exited()
            .into_iter()
            .find(|e| &e.name == w)
            .map(|e| e.code)
    });
    // The reap the teardown did not do. After this the stack is as `down` leaves it, so
    // `compose ps -a` is empty either way.
    crate::registry::clear_waitexit_pod(pod, &names);
    match code {
        Some(0) | None => Ok(()),
        Some(c) => Err(Error::Workload(c)),
    }
}

/// `--wait`: hold until every service this invocation started is ready, or say which one is not.
///
/// THE FOUR RULES ARE DOCKER'S, MEASURED on 29.6.2 rather than read off the documentation:
///
///  * a service WITH a healthcheck must reach `healthy`. One whose check flips at 6 s returned at
///    7 s with status 0.
///  * a service WITHOUT a healthcheck only has to be RUNNING: that case returned in 1 second.
///  * a service that has already EXITED fails the wait, even with status 0 (measured: `command:
///    ["true"]` and no healthcheck exits 1 after a second, `container <name> exited (0)`), EXCEPT
///    one that exited 0 while another service waits on it with `condition:
///    service_completed_successfully`: the migration job of a stack. MEASURED on Compose v5.0.2, the
///    same one-shot fails `--wait` alone, with a plain `depends_on`, and beside an unrelated
///    service, and passes (exit 0, `Exited`) under that condition. kern applied only the first half
///    and said Docker did the same, which a real stack (a migration before its app) disproved.
///  * `--wait-timeout 8` on a check that never passes exits 1 after 8 seconds.
///
/// The default bound is kern's own condition timeout, the same one `depends_on: service_healthy`
/// already waits under, so a stack cannot wait longer here than it would there. Docker's default is
/// unbounded; a CLI that hangs forever is the one shape this cannot take.
fn wait_until_ready(
    mine: &[&crate::compose::ComposeBox],
    timeout: Option<u64>,
) -> Result<(), Error> {
    use std::time::{Duration, Instant};
    let limit = timeout.unwrap_or(crate::commands::COMPOSE_CONDITION_TIMEOUT_SECS);
    let deadline = Instant::now() + Duration::from_secs(limit);
    // The services another one waits on to COMPLETE: the only ones whose exit 0 is a success here.
    let awaited: std::collections::HashSet<&str> = mine
        .iter()
        .flat_map(|b| b.depends_completed.iter().map(String::as_str))
        .collect();
    for b in mine {
        let has_check = b.health_cmd.is_some() || !b.health_argv.is_empty();
        loop {
            // ORDER MATTERS: a box that is gone can still have a stale `healthy` sidecar from the
            // seconds before it exited, so liveness is read FIRST and decides.
            let alive = registry::find_ref(&b.name).is_some();
            if !alive {
                let code = registry::list_exited()
                    .into_iter()
                    .find(|e| e.name == b.name)
                    .map(|e| e.code);
                let completed = code == Some(0)
                    && (awaited.contains(b.service_name()) || awaited.contains(b.name.as_str()));
                if completed {
                    break; // a job that ran to success for the service waiting on it
                }
                let status = code.map_or_else(|| "exited".to_string(), |c| format!("exited ({c})"));
                return Err(Error::Compose(format!(
                    "--wait: container {} {status}. A service that has exited is not ready, unless \
                     it exited 0 for a service that depends on it with `condition: \
                     service_completed_successfully`, as Docker reads it.",
                    b.name
                )));
            }
            if !has_check {
                break; // running is the whole requirement
            }
            match crate::commands::current_health(&b.name).as_str() {
                "healthy" => break,
                "unhealthy" => {
                    return Err(Error::Compose(format!(
                        "--wait: service '{}' is unhealthy. Its own check is failing; \
                         `kern compose <file> logs {}` has what it printed.",
                        b.service_name(),
                        b.service_name()
                    )));
                }
                _ => {}
            }
            if Instant::now() >= deadline {
                return Err(Error::Compose(format!(
                    "--wait: service '{}' did not become healthy within {limit}s (its check has \
                     not reported yet). Raise the bound with `--wait-timeout N`.",
                    b.service_name()
                )));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    println!("compose up: {} service(s) ready", mine.len());
    Ok(())
}

/// Does this `up` stream the stack, or return as soon as it is up?
///
/// A FUNCTION AND NOT AN INLINE `&&`, so the polarity is testable. Getting it backwards is a defect
/// with no visible symptom on the machine that writes it: an interactive `up` that returns looks
/// like the old behaviour, and a piped `up` that attaches hangs somebody else's script.
///
/// AS DOCKER DOES, WHATEVER STDOUT IS: `docker compose up` attaches on a pipe or a file too (MEASURED on
/// Docker 29.6.2: `timeout 5 sh -c 'docker compose up 2>&1 | cat'` exits 124, a plain `> file`
/// redirect exits 124, stdin closed exits 124; only `-d` exits 0).
///
/// kern returned on a pipe until 0.56.0, and that was a deviation that cost a real stack: docker-elk's
/// documented flow is `up setup` (blocks until the setup service exits) and then `up -d`, and with
/// `up setup` returning at once the setup ran in parallel with the stack, timed out, and Kibana and
/// Logstash could not authenticate (MEASURED on 0.51.3). Scripts and CI rely on the wait.
///
/// The unit `kern compose <file> systemd` emits is `Type=oneshot` + `RemainAfterExit=yes` and writes
/// `-d` explicitly (a test holds it), so it does not depend on this default.
fn should_attach(detach: bool) -> bool {
    !detach
}

/// Stream a just-started stack until it exits or Ctrl-C, then tear it down: `docker compose up`
/// without `-d`.
///
/// It ends when every service has exited or a signal arrives, on a terminal or not (see
/// [`should_attach`]); a caller that wants it back at once writes `-d`.
///
/// CTRL-C STOPS THE STACK, as it does under Docker, rather than detaching. Leaving it running would
/// strand a stack whose owner believes they cancelled it, and the next `up` would then fail on a box
/// name that is already taken. `kern attach` keeps the opposite meaning for a single box and says so
/// in its own message; the two are different verbs and each states which it is.
///
/// The teardown is `compose down`'s, through the shared [`tear_down_stack`], restricted to what THIS
/// invocation started - an `up web` that pulled in `db` stops both and nothing else.
fn attach_to_stack(
    mine: &[&crate::compose::ComposeBox],
    all: &[crate::compose::ComposeBox],
    pod: &str,
    file: &str,
) -> Result<(), Error> {
    let mut who = Vec::with_capacity(mine.len());
    for b in mine {
        // A SERVICE THAT HAS ALREADY EXITED IS SHOWN TOO, as Docker shows it. MEASURED 2026-11-18:
        // `command: echo ...` finished before the attach, was skipped here, and `up` on a terminal
        // printed nothing of it. With no live pid (0 is never a registry pair) its log is replayed
        // once and the follow is done with it.
        let pid = registry::find_ref(&b.name).map_or(0, |ins| ins.pid);
        // `None` replays THIS RUN's log from its start (`this_run_only`): what the box printed since
        // this `up` started it, which is what an attached `up` shows under Docker.
        match crate::commands::Followed::open(
            docker_log_label(b, pod),
            b.name.clone(),
            pid,
            crate::commands::Replay::ThisRun,
        ) {
            Ok(Some(f)) => who.push(f),
            Ok(None) => {}
            Err(e) => eprintln!("kern: warning: {}: {e}", b.service_name()),
        }
    }
    if who.is_empty() {
        return Ok(());
    }
    // The handler is armed AFTER the stack is up, so a Ctrl-C during bring-up keeps its default
    // disposition and kills this process without a half-built stack to tear down.
    let stop = crate::commands::arm_follow_interrupt();
    eprintln!(
        "kern: attached to {} service(s) - Ctrl-C stops the stack (`-d` returns instead)",
        who.len()
    );
    crate::commands::follow_many(who, stop, false)?;
    if !stop.load(std::sync::atomic::Ordering::Acquire) {
        // Every service exited on its own. Docker leaves the containers in place and returns 0; so
        // does kern, and `compose ps -a` still shows them.
        println!("compose up: every service exited. tear down with `kern compose {file} down`.");
        return Ok(());
    }
    println!("\ncompose up: stopping the stack");
    let selected: Vec<String> = mine.iter().map(|b| b.name.clone()).collect();
    let (stopped, pod_existed) = crate::commands::tear_down_stack(all, &selected, pod);
    crate::commands::print_down_summary(stopped, pod_existed, pod);
    Ok(())
}

/// The last line of `up -d`: what started, and what of it was already gone again. It counted a service
/// that died at once among the started ones and said no more.
fn up_line(started: usize, exited: usize) -> String {
    let up = crate::ui::containers(started);
    match exited {
        0 => format!("compose up: {up} started"),
        n => format!("compose up: {up} started, {n} already exited"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_line_of_up_counts_what_already_exited() {
        assert_eq!(up_line(1, 0), "compose up: 1 container started");
        assert_eq!(up_line(4, 0), "compose up: 4 containers started");
        assert_eq!(
            up_line(4, 1),
            "compose up: 4 containers started, 1 already exited"
        );
    }
    use crate::compose::ComposeBox;

    /// `up` attaches unless told `-d` (or `--wait`, which implies it), on a terminal or not, as Docker.
    #[test]
    fn up_attaches_unless_detached_whatever_stdout_is() {
        assert!(
            should_attach(false),
            "a bare `up` follows the stack, tty or pipe"
        );
        assert!(!should_attach(true), "`-d` returns");
    }

    /// THE GENERATED UNIT DOES NOT DEPEND ON A DEFAULT. It is `Type=oneshot` + `RemainAfterExit`,
    /// which requires `up` to exit; written without `-d` it was one behaviour change away from
    /// hanging in `activating`, and that change was made in this same session.
    #[test]
    fn the_systemd_unit_asks_for_detach_explicitly() {
        let unit = crate::systemd::render_unit(&crate::systemd::UnitSpec {
            kern_bin: "/usr/local/bin/kern",
            compose_file: "/srv/app/compose.yaml",
            workdir: "/srv/app",
            project: "app",
            scope: crate::systemd::UnitScope::User,
            allow_device_grants: false,
        })
        .expect("the unit renders");
        assert!(
            unit.contains("compose") && unit.contains("up -d"),
            "ExecStart must spell `-d`, not rely on the default: {unit}"
        );
        assert!(
            unit.contains("Type=oneshot") && unit.contains("RemainAfterExit=yes"),
            "and the unit shape that REQUIRES the exit must still be the one asserted: {unit}"
        );
    }

    /// THE OVERRIDE FILE IS FOUND, and only where Docker finds one.
    ///
    /// MEASURED on Docker 29.6.2: `docker compose` (no `-f`) in a directory holding
    /// `docker-compose.yml` + `docker-compose.override.yml` merged both - the override's `command`,
    /// its extra port and its `environment` keys were all in `config`. kern loaded only the base and
    /// said nothing, so a project's dev overrides vanished in silence.
    ///
    /// The `COMPOSE_FILE` condition is NOT asserted here on purpose: it reads a process-wide
    /// environment variable, and these tests share one process with tests that read the same
    /// environment. Asserting it would mean mutating global state under a thread pool.
    #[test]
    fn the_default_override_is_discovered_beside_a_default_named_file() {
        let _g = crate::env_guard();
        let root = std::env::temp_dir().join(format!("kern-ovr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch dir");
        let write = |n: &str| {
            let p = root.join(n);
            std::fs::write(&p, "services: {}\n").expect("fixture");
            p.to_string_lossy().to_string()
        };
        let base = write("docker-compose.yml");
        let over = write("docker-compose.override.yml");

        for from in [ComposeFilesFrom::Named, ComposeFilesFrom::Discovered] {
            assert_eq!(
                default_override_for(std::slice::from_ref(&base), from).as_deref(),
                Some(over.as_str()),
                "a default-named file must pick up its sibling override, as `docker compose` does"
            );
        }
        // A list that came from `COMPOSE_FILE` is exact, also when the `.env` set it and the
        // environment does not show it. MEASURED on Docker Compose 2.40.3.
        assert_eq!(
            default_override_for(
                std::slice::from_ref(&base),
                ComposeFilesFrom::ComposeFileVar
            ),
            None,
            "`COMPOSE_FILE` declares the exact list"
        );

        // Two files are already an explicit list; Docker adds nothing to one.
        assert_eq!(
            default_override_for(&[base.clone(), over], ComposeFilesFrom::Named),
            None
        );

        // A file Docker would not have found without `-f` gets no override either.
        let odd = write("ci.yml");
        assert_eq!(default_override_for(&[odd], ComposeFilesFrom::Named), None);

        // POSITIVE CONTROL: with the override removed, the same base file discovers nothing. Without
        // this the first assertion could pass on a function that returns a path it never checked.
        std::fs::remove_file(root.join("docker-compose.override.yml")).expect("removable");
        assert_eq!(
            default_override_for(std::slice::from_ref(&base), ComposeFilesFrom::Named),
            None,
            "no override file, no override"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// THE READER IS TOLD WHY A SERVICE DIED, WHEN KERN CAN SEE WHY, and the two wirings need two
    /// different sentences because they fail for mirror reasons.
    ///
    /// MEASURED on Docker's own `nginx-golang`: `proxy` (nginx) and `backend` (a Go binary built
    /// `FROM scratch`) both bind port 80 and NEITHER declares it anywhere kern can read. In one
    /// shared namespace the second one to try cannot bind. Without a pod the mirror happens: kern
    /// binds port 80 inside `backend` to serve `proxy`'s alias, and `backend`'s own bind on
    /// `0.0.0.0:80` then fails, so the service kern killed is the one that declared nothing. Its own
    /// ports say nothing, and the relay plan says everything.
    #[test]
    fn a_service_that_died_on_a_port_is_told_which_port_and_which_wiring_took_it() {
        let _g = crate::env_guard();
        let plan = crate::nopod::assign_aliases(&[
            (
                "proxy".into(),
                "p-proxy".into(),
                vec![80],
                vec![],
                vec![],
                None,
            ),
            (
                "backend".into(),
                "p-backend".into(),
                vec![],
                vec![],
                vec![],
                None,
            ),
        ])
        .expect("a two-service plan");
        let mut boxes = crate::compose::parse(
            "services:\n  proxy:\n    image: nginx\n    ports: [\"80:80\"]\n  \
             backend:\n    image: alpine\n",
        )
        .expect("parses");
        for b in &mut boxes {
            b.service = b.name.clone();
            b.name = format!("p-{}", b.service);
        }

        // WITHOUT A POD: the dead service declared nothing, and the sentence still names the port,
        // because it comes from what kern bound rather than from the file.
        let notes = dead_service_port_notes(&["backend".into()], &boxes, false, &plan);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("port(s) 80"), "{}", notes[0]);
        assert!(notes[0].contains("peer's alias"), "{}", notes[0]);

        // THE CONTROL: a service kern bound nothing in gets no sentence, so the one above is about
        // the relay and not about dying.
        assert!(dead_service_port_notes(&["proxy".into()], &boxes, false, &plan).is_empty());

        // IN A POD the relay does not exist, so that sentence must not be said at all. The pod arm
        // needs a live member's socket table, which a unit test has no way to stand up; what is
        // asserted here is that the wrong sentence is never printed for the wrong wiring.
        let pod_notes = dead_service_port_notes(&["backend".into()], &boxes, true, &plan);
        assert!(
            pod_notes.iter().all(|n| !n.contains("peer's alias")),
            "{pod_notes:?}"
        );
    }

    /// `external: true` on a missing volume is a REFUSAL, and the existence test is injected so the
    /// decision can be asserted without creating volumes on the machine running the suite.
    #[test]
    fn a_missing_external_volume_is_refused_and_a_present_one_is_not() {
        let mut db = ComposeBox {
            name: "db".into(),
            external_volumes: vec!["pgdata".into()],
            ..Default::default()
        };
        // Present: kern must say nothing. This is the arm a mutation that inverts the filter breaks.
        assert_eq!(
            missing_external_volumes(std::slice::from_ref(&db), |_| true),
            None
        );
        // Absent: refused, naming the volume and the way out.
        let msg = missing_external_volumes(std::slice::from_ref(&db), |_| false)
            .expect("a missing external volume must be refused");
        assert!(msg.contains("pgdata"), "must name the volume: {msg}");
        assert!(
            msg.contains("kern volume create"),
            "must give the way out: {msg}"
        );
        assert!(
            msg.contains("this volume") && msg.contains("does not exist"),
            "singular for one: {msg}"
        );

        // A volume with no `external:` declaration reaches this at all only through that field, so a
        // stack that declares none is never refused however many volumes it mounts.
        db.external_volumes.clear();
        assert_eq!(missing_external_volumes(&[db], |_| false), None);
        assert_eq!(missing_external_volumes(&[], |_| false), None);

        // ONE VOLUME MOUNTED BY THREE SERVICES IS ONE PROBLEM. Naming it three times reads as three.
        let shared: Vec<ComposeBox> = ["a", "b", "c"]
            .iter()
            .map(|n| ComposeBox {
                name: (*n).to_string(),
                external_volumes: vec!["shared".into()],
                ..Default::default()
            })
            .collect();
        let msg = missing_external_volumes(&shared, |_| false).expect("still missing");
        assert_eq!(msg.matches("shared").count(), 1, "said once: {msg}");
        assert!(msg.contains("this volume"), "one volume, singular: {msg}");

        // Two distinct volumes: plural, sorted, both named.
        let two = vec![
            ComposeBox {
                name: "a".into(),
                external_volumes: vec!["zeta".into()],
                ..Default::default()
            },
            ComposeBox {
                name: "b".into(),
                external_volumes: vec!["alpha".into()],
                ..Default::default()
            },
        ];
        let msg = missing_external_volumes(&two, |_| false).expect("both missing");
        assert!(msg.contains("alpha, zeta"), "sorted and both: {msg}");
        assert!(msg.contains("these volumes"), "plural for two: {msg}");

        // The test is a MIXTURE, not "all present" or "all absent": only the absent one is named.
        let msg = missing_external_volumes(&two, |n| n == "zeta").expect("one still missing");
        assert!(msg.contains("alpha") && !msg.contains("zeta"), "{msg}");
    }

    /// THE CEILING IS A CEILING, and the truth table is the behaviour.
    ///
    /// A Docker container with no `mem_limit:` is bounded by the machine and nothing else; kern used
    /// to hand such a service `kern box`'s 512 MiB, so it died at a number written nowhere in the
    /// file. The default now matches Docker's bound, and `[kern] compose_memory_max` is the strict
    /// posture - as a CEILING, because a limit a downloaded file can raise by writing a bigger
    /// number is not a limit. Asserted here rather than at the call site for `internal_note`'s
    /// reason: a decision taken inline can be asserted by nothing.
    #[test]
    fn the_memory_ceiling_caps_a_bigger_request_and_never_raises_a_smaller_one() {
        const MIB: u64 = 1024 * 1024;
        let cap = |asked, ceiling, ram| crate::commands::service_memory_cap(asked, ceiling, ram);

        // NOTHING WRITTEN ANYWHERE: the machine's RAM, which is Docker's bound.
        assert_eq!(
            cap(None, None, Some(64 * MIB)),
            Some((64 * MIB).to_string())
        );
        // ...and when `/proc/meminfo` cannot be read, no flag at all: the box keeps its own default,
        // which is exactly what kern did before, so an unreadable host never fails in a NEW way.
        assert_eq!(cap(None, None, None), None);

        // THE OPERATOR'S CEILING BEATS THE MACHINE, and applies to a service that asked for nothing.
        assert_eq!(
            cap(None, Some(512 * MIB), Some(64 * MIB)),
            Some((512 * MIB).to_string())
        );

        // THE FILE ASKED AND THERE IS NO CEILING: forwarded verbatim, units and all.
        assert_eq!(cap(Some("256m"), None, Some(64 * MIB)), Some("256m".into()));

        // A BIGGER REQUEST IS CAPPED. This is the arm that makes the key a policy.
        assert_eq!(
            cap(Some("8g"), Some(512 * MIB), None),
            Some((512 * MIB).to_string())
        );
        // A SMALLER ONE IS LEFT ALONE: asking for less than the operator allows is allowed, and
        // raising it to the ceiling would hand a service memory its own file refused.
        assert_eq!(
            cap(Some("128m"), Some(512 * MIB), None),
            Some((128 * MIB).to_string())
        );

        // AN UNPARSEABLE `mem_limit:` IS FORWARDED, NOT SWALLOWED. Substituting the ceiling would
        // start the service on a limit nobody wrote; forwarded, the box's flag parser names it.
        assert_eq!(
            cap(Some("512 gigs"), Some(512 * MIB), None),
            Some("512 gigs".into())
        );
    }

    /// `"32m"` AND `"33554432"` ARE THE SAME LIMIT, and the first version of the caller compared the
    /// TEXT. Every service in a stack was then reported as capped the moment a ceiling existed,
    /// including ones already well under it, which sends an operator looking for a limit that was
    /// never applied. MEASURED before the fix: `mem_limit: 32m` under a 64 MiB ceiling was named.
    #[test]
    fn a_service_is_named_as_capped_only_when_the_number_actually_fell() {
        let moved = crate::commands::ceiling_moved;
        // Same value, different spelling: NOT a move.
        assert!(!moved(Some("32m"), &Some("33554432".into())));
        assert!(!moved(Some("512m"), &Some("512m".into())));
        // The ceiling brought it down: a move.
        assert!(moved(Some("8g"), &Some("67108864".into())));
        // The file wrote nothing, so the ceiling decided the number. It would otherwise have had the
        // host's RAM, so this is a move and is worth naming.
        assert!(moved(None, &Some("67108864".into())));
        // Nothing to apply at all: no move, and nothing to say.
        assert!(!moved(Some("32m"), &None));
        assert!(!moved(None, &None));
        // Never counted as a move UPWARDS: a ceiling only lowers, and a report of a raise would be
        // describing something the policy cannot do.
        assert!(!moved(Some("32m"), &Some("67108864".into())));
    }

    /// A CONFIG THAT WILL NOT LOAD MUST NOT WIDEN A LIMIT.
    ///
    /// The two wrong answers are not symmetric: falling back to the historic 512 MiB costs a service
    /// that needed more an error naming a cap, while falling through to "no ceiling" hands every
    /// stack on the machine the whole of its RAM because of a typo in `kern.toml`, silently. The
    /// same asymmetry `publish_policy` is built on, and the same one this project has already been
    /// bitten by once (that first version answered `None` on any config error and widened every
    /// published port to `0.0.0.0`).
    #[test]
    fn a_config_that_will_not_load_falls_back_to_the_box_default_and_never_to_no_ceiling() {
        let ceiling = crate::commands::compose_memory_ceiling;
        assert_eq!(
            ceiling(Err(())),
            Some(kern_isolation::DEFAULT_MEMORY_MAX),
            "a config that will not load must NOT leave the stack uncapped"
        );
        // The key absent is the shipped behaviour: no ceiling, so the host's RAM decides.
        assert_eq!(ceiling(Ok(None)), None);
        assert_eq!(ceiling(Ok(Some("64m"))), Some(64 * 1024 * 1024));
        // A value the config parser would have refused cannot reach here through the shipped path,
        // and if it did it must NOT read as "no ceiling": that is the fail-open shape again, one
        // layer down. It falls back to the same historic default an unloadable config does.
        assert_eq!(
            ceiling(Ok(Some("banane"))),
            Some(kern_isolation::DEFAULT_MEMORY_MAX)
        );
    }

    /// THE WHOLE POLICY IN ONE PLACE: what each service ends up with AND who gets named for it.
    ///
    /// Applied and reported were two loops apart before this was extracted, which is how a service
    /// came to be named as capped without its number changing.
    #[test]
    fn the_policy_caps_each_service_and_names_only_the_ones_it_moved() {
        const MIB: u64 = 1024 * 1024;
        let svc = |name: &str, mem: Option<&str>| ComposeBox {
            name: name.to_string(),
            service: name.to_string(),
            memory: mem.map(str::to_string),
            ..Default::default()
        };

        // NO CEILING: every service gets the host's RAM unless its file named a limit, and nothing
        // is reported, because kern then does what Docker does.
        let mut b = vec![svc("free", None), svc("asked", Some("256m"))];
        assert_eq!(
            apply_memory_policy(&mut b, (None, Some(64 * MIB)), None),
            None
        );
        assert_eq!(b[0].memory.as_deref(), Some("67108864"));
        assert_eq!(b[1].memory.as_deref(), Some("256m"), "verbatim");

        // A CEILING: it decides for the service that asked nothing, caps the one that asked for
        // more, and leaves the one that asked for less exactly where it was.
        let mut b = vec![
            svc("free", None),
            svc("big", Some("8g")),
            svc("small", Some("32m")),
        ];
        let note = apply_memory_policy(&mut b, (Some(64 * MIB), Some(999 * MIB)), None)
            .expect("a ceiling that moved two services owes a sentence");
        assert_eq!(b[0].memory.as_deref(), Some("67108864"));
        assert_eq!(b[1].memory.as_deref(), Some("67108864"));
        assert_eq!(b[2].memory.as_deref(), Some("33554432"), "never raised");
        assert!(note.contains("free, big"), "names the two it moved: {note}");
        assert!(
            !note.contains("small"),
            "and NOT the one already under it: {note}"
        );

        // A ceiling nothing sits above is a ceiling that moved nothing: silent.
        let mut b = vec![svc("small", Some("32m"))];
        assert_eq!(
            apply_memory_policy(&mut b, (Some(64 * MIB), None), None),
            None
        );

        // NEITHER CEILING NOR READABLE HOST: no `--memory` at all, so the box keeps its own default.
        // This is exactly what kern did before any of this, so an unreadable host never fails in a
        // new way.
        let mut b = vec![svc("free", None)];
        assert_eq!(apply_memory_policy(&mut b, (None, None), None), None);
        assert_eq!(b[0].memory, None);
    }

    /// A CEILING THAT BINDS IS NEVER SILENT, and one that does not bind says nothing.
    #[test]
    fn the_ceiling_note_fires_only_when_the_ceiling_moved_something() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(crate::commands::memory_ceiling_note(&[], 512 * MIB), None);
        let note = crate::commands::memory_ceiling_note(&["db", "web"], 512 * MIB)
            .expect("a ceiling that moved two services owes a sentence");
        assert!(note.contains("db, web"), "must name them: {note}");
        assert!(note.contains("512 MiB"), "and quote the ceiling: {note}");
        assert!(
            note.contains("these services run under"),
            "plural for two: {note}"
        );
        let one = crate::commands::memory_ceiling_note(&["db"], 64 * MIB).expect("one is enough");
        assert!(
            one.contains("this service runs under") && one.contains("64 MiB"),
            "singular, and the figure comes from the argument: {one}"
        );
    }

    fn svc(name: &str, container_name: Option<&str>) -> ComposeBox {
        ComposeBox {
            name: name.to_string(),
            container_name: container_name.map(str::to_string),
            ..Default::default()
        }
    }

    /// A `container_name` NAMES THE BOX AND NOTHING ELSE.
    ///
    /// A field report concluded the opposite - that kern used it as the service hostname too, so
    /// "every inter-service URL in the file silently stops resolving" - and deleted four
    /// `container_name` keys from a working file over it. Measured on a live pod, both names are in
    /// `/etc/hosts` and peers resolve the service name. The output was the whole defect: `config`
    /// printed the box name while claiming to print service names.
    ///
    /// This asserts the three things that were confused for one another, on one input.
    /// Docker's container names: `<project>-<service>-1`, a replica `<project>-<service>-<k>`, a
    /// `container_name:` as written; `depends_on` follows the box names.
    #[test]
    fn a_service_box_is_named_as_docker_names_its_container() {
        let mut boxes = vec![svc("db", None), svc("web", None), svc("x", Some("ev-x"))];
        let mut r = svc("web-2", None);
        r.replica_of = Some("web".to_string());
        r.depends_on = vec!["web".to_string(), "db".to_string()];
        boxes.push(r);
        resolve_box_names(&mut boxes, "proj", true);
        let names: Vec<&str> = boxes.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, ["proj-db-1", "proj-web-1", "ev-x", "proj-web-2"]);
        assert_eq!(boxes[3].depends_on, ["proj-web-1", "proj-db-1"]);
    }

    #[test]
    fn a_container_name_renames_the_box_and_leaves_the_service_name_resolving() {
        let mut boxes = vec![svc("keycloak", Some("myapp-keycloak")), svc("db", None)];
        let map = resolve_box_names(&mut boxes, "proj", false);

        // 1. The BOX takes the container_name; without one it is the project-scoped form.
        assert_eq!(boxes[0].name, "myapp-keycloak");
        assert_eq!(boxes[1].name, "proj-db");

        // 2. The SERVICE name is kept, which is what `config` reports and what a reader compares
        //    against their own file.
        assert_eq!(boxes[0].service, "keycloak");
        assert_eq!(boxes[1].service, "db");

        // 3. The service name is registered as a pod alias, which is what peers resolve. This is
        //    the claim the report got wrong, and it holds for the renamed box too.
        assert!(
            boxes[0].net_aliases.contains(&"keycloak".to_string()),
            "a renamed box must still answer to its service name: {:?}",
            boxes[0].net_aliases
        );
        assert!(boxes[1].net_aliases.contains(&"db".to_string()));

        // And the map the caller resolves command-line selectors through agrees with all of it.
        assert_eq!(
            map.get("keycloak").map(String::as_str),
            Some("myapp-keycloak")
        );
        assert_eq!(map.get("db").map(String::as_str), Some("proj-db"));
    }

    /// EVERY `depends_on` EDGE IS REWRITTEN WITH THE SAME TABLE.
    ///
    /// The edges name SERVICES in the file and must name BOXES afterwards, or the topological order,
    /// the conditional waits and the health lookups downstream all look up a name that no longer
    /// exists. All three edge lists go through it, not just the plain one.
    #[test]
    fn dependency_edges_are_rewritten_onto_box_names() {
        let mut api = svc("api", None);
        api.depends_on = vec!["db".into()];
        api.depends_healthy = vec!["keycloak".into()];
        api.depends_completed = vec!["migrate".into()];
        let mut boxes = vec![
            svc("keycloak", Some("myapp-keycloak")),
            svc("db", None),
            svc("migrate", Some("myapp-migrate")),
            api,
        ];
        resolve_box_names(&mut boxes, "proj", false);

        let api = &boxes[3];
        assert_eq!(api.depends_on, vec!["proj-db".to_string()]);
        assert_eq!(
            api.depends_healthy,
            vec!["myapp-keycloak".to_string()],
            "an edge onto a renamed service must follow the rename"
        );
        assert_eq!(api.depends_completed, vec!["myapp-migrate".to_string()]);

        // AN EDGE ONTO A SERVICE THAT IS NOT IN THE FILE still gets the scoped form rather than
        // being left bare: a bare name would collide with another project's box of that name.
        let mut orphan = svc("x", None);
        orphan.depends_on = vec!["nowhere".into()];
        let mut boxes = vec![orphan];
        resolve_box_names(&mut boxes, "proj", false);
        assert_eq!(boxes[0].depends_on, vec!["proj-nowhere".to_string()]);
    }

    /// The rewrite is IDEMPOTENT in the field it must not lose, and does not duplicate the alias.
    ///
    /// `net_aliases` is a list a user also writes into (`networks.<net>.aliases`), so pushing the
    /// service name must not add a second copy when it is already there.
    #[test]
    fn the_service_alias_is_added_once_and_a_user_alias_survives() {
        let mut b = svc("db", None);
        b.net_aliases = vec!["db".into(), "database".into()];
        let mut boxes = vec![b];
        resolve_box_names(&mut boxes, "proj", false);
        assert_eq!(
            boxes[0].net_aliases,
            vec!["db".to_string(), "database".to_string()],
            "the alias list must not gain a duplicate, and a user's own alias must survive"
        );
    }
}

#[cfg(test)]
mod outbound_tests {
    use super::outbound_targets;
    use crate::compose::ComposeBox;

    fn svc(name: &str) -> ComposeBox {
        ComposeBox {
            name: name.to_string(),
            service: name.to_string(),
            ..Default::default()
        }
    }

    /// WHO GETS A ROUTE OUT IS A SECURITY DECISION, so it is asserted rather than read.
    ///
    /// `internal: true` finally means something here: with one namespace per service, a service the
    /// file confines gets NO NAT, so there is no route out of its namespace at all. MEASURED end to
    /// end on a two-service stack: the public one reported two routes and reached `1.1.1.1:443`, the
    /// confined one reported zero and could not. The positive control matters as much as the
    /// assertion - a build that attached no NAT to anything would satisfy "the confined service has
    /// no route" while having removed the feature instead of enforcing the boundary.
    ///
    /// The exclusions fail differently and are asserted separately: a confined service must not have
    /// egress, a host-network service already has the host's own, and a `restart:` service can be
    /// given one exactly when kern supervises it in process - which is every POD member, and no
    /// standalone box, because that one is started later by systemd and never held at the gate.
    #[test]
    fn only_the_services_that_may_reach_out_are_given_a_nat() {
        let mut confined = svc("db");
        confined.only_internal_networks = true;
        let mut on_host = svc("edge");
        on_host.net = true;
        let mut managed = svc("cache");
        managed.restart_always = true;
        let plain = svc("web");
        let boxes = [plain, confined, on_host, managed];

        // Standalone (no pod): `restart:` means systemd starts it, so it cannot be held.
        let got = outbound_targets(&boxes, false, false);
        assert!(
            got.contains("web"),
            "an ordinary service reaches out: {got:?}"
        );
        assert!(
            !got.contains("db"),
            "a service confined to internal networks must get no NAT: {got:?}"
        );
        assert!(
            !got.contains("edge"),
            "a service on the host network already has the host's connectivity: {got:?}"
        );
        assert!(
            !got.contains("cache"),
            "a standalone `restart:` service is started by systemd and cannot be held while a NAT \
             is attached: {got:?}"
        );
        assert_eq!(got.len(), 1, "and nobody else: {got:?}");

        // ON A BRIDGE the members are pod members, and `persistent_supervision` puts every pod
        // member on the in-process supervisor whatever systemd offers - so a `restart:` service IS
        // held at the gate and does get a NAT. Excluding it is what left Sentry self-hosted, which
        // writes `restart: unless-stopped` on nearly every service, with no route out at all.
        let bridge = outbound_targets(&boxes, false, true);
        assert!(
            bridge.contains("cache") && bridge.contains("web"),
            "a bridge member with `restart:` is supervised in-process and gets its own NAT: \
             {bridge:?}"
        );
        assert!(
            !bridge.contains("db") && !bridge.contains("edge"),
            "the other two exclusions are unchanged by the wiring: {bridge:?}"
        );

        // In ONE SHARED namespace the pod carries the single NAT: a second per box would put two
        // default routes in one namespace.
        assert!(outbound_targets(&boxes, true, true).is_empty());
    }
}

#[cfg(test)]
mod bridge_per_network_tests {
    use super::*;

    /// The shape every test here reads: `web` on `front`, `db` on `back`, `app` on both. None of
    /// the images declares a port, which is the case the relay wiring could not reach by name.
    const STACK: &str = "services:
  web:
    image: alpine
    networks: [front]
  app:
    image: alpine
    networks: [front, back]
  db:
    image: alpine
    networks:
      back:
        ipv4_address: 172.30.0.10
networks:
  front: {}
  back:
    ipam:
      config:
        - subnet: 172.30.0.0/24
";

    fn boxes() -> Vec<crate::compose::ComposeBox> {
        crate::compose::parse(STACK).expect("fixture parses")
    }

    /// One bridge per network, in name order; a declared subnet is the network's, an undeclared
    /// one gets kern's own.
    #[test]
    fn each_network_gets_its_own_bridge_on_its_own_subnet() {
        let (nets, notes) = stack_bridge_networks(&boxes()).expect("networks");
        assert_eq!(
            nets,
            vec![
                ("back".to_string(), "172.30.0.0/24".to_string()),
                ("front".to_string(), "10.89.0.0/24".to_string()),
            ]
        );
        assert!(notes.is_empty(), "{notes:?}");
    }

    /// A declared subnet that overlaps a network already placed is replaced, and SAID.
    #[test]
    fn an_overlapping_declared_subnet_is_replaced_and_said() {
        let y = STACK.replace(
            "  front: {}\n",
            "  front:\n    ipam:\n      config:\n        - subnet: 172.30.0.0/16\n",
        );
        let b = crate::compose::parse(&y).expect("fixture parses");
        let (nets, notes) = stack_bridge_networks(&b).expect("networks");
        assert_eq!(nets[0], ("back".to_string(), "172.30.0.0/24".to_string()));
        assert_eq!(nets[1].0, "front");
        assert_ne!(nets[1].1, "172.30.0.0/16");
        assert!(
            notes.len() == 1 && notes[0].contains("'front'") && notes[0].contains("172.30.0.0/16"),
            "{notes:?}"
        );
    }

    /// The plan: an address per network per service, the pinned one where the file pinned it,
    /// `eth0` on the service's first network, and a peer named at the address the two SHARE.
    #[test]
    fn a_service_on_two_networks_answers_each_peer_on_the_network_they_share() {
        let b = boxes();
        let (nets, _) = stack_bridge_networks(&b).expect("networks");
        let none = std::collections::HashMap::new();
        let (plan, notes) = bridge_plan(&b, &nets, false, &none).expect("plan");
        assert!(notes.is_empty(), "{notes:?}");
        let get = |s: &str| plan.iter().find(|a| a.service == s).expect("in plan");
        let ip = |v: u32| std::net::Ipv4Addr::from(v).to_string();
        // db pinned on back; app on both, front first because the file lists it first.
        assert_eq!(ip(get("db").net_addrs[0].addr), "172.30.0.10");
        let app = get("app");
        assert_eq!(app.net_addrs.len(), 2);
        assert_eq!(app.net_addrs[0].network, "front");
        assert_eq!(app.net_addrs[1].network, "back");
        let app_front = ip(app.net_addrs[0].addr);
        let app_back = ip(app.net_addrs[1].addr);
        assert!(app_front.starts_with("10.89.0.") && app_back.starts_with("172.30.0."));
        // The flags: one per network, each naming its bridge (back is kbr0, front kbr1).
        assert_eq!(
            crate::nopod::pod_bridge_flags(app, Some(24)),
            vec![format!("{app_front}/24@1"), format!("{app_back}/24@0")]
        );
        // web sees app on front, db sees app on back, and web does not see db at all.
        let web_hosts = crate::nopod::add_host_args(&plan, "web", false).expect("web");
        let db_hosts = crate::nopod::add_host_args(&plan, "db", false).expect("db");
        assert!(
            web_hosts.contains(&format!("app:{app_front}")),
            "{web_hosts:?}"
        );
        assert!(
            db_hosts.contains(&format!("app:{app_back}")),
            "{db_hosts:?}"
        );
        assert!(
            !web_hosts.iter().any(|h| h.starts_with("db:")),
            "web shares no network with db: {web_hosts:?}"
        );
        // A `links:` alias on a bridge names the peer's address, never this box's own loopback.
        let links = crate::nopod::link_host_args(&["app:backend".to_string()], &plan, false, "db");
        assert_eq!(links, vec![format!("backend:{app_back}")]);
    }

    /// A RUNNING BOX KEEPS ITS ADDRESS WHEN THE STACK AROUND IT CHANGES, and a recorded address
    /// that collides is dropped rather than refusing the plan.
    ///
    /// MEASURED on WSL2: `up --scale web=2` put `cm` on 10.89.0.4, and `up --scale web=3` then
    /// started `web-3` on 10.89.0.4 as well, because addresses followed positions in the file.
    #[test]
    fn a_running_box_keeps_its_bridge_address_when_a_replica_is_added() {
        let y = "services:\n  web:\n    image: alpine\n  web-2:\n    image: alpine\n  web-3:\n    image: alpine\n  cm:\n    image: alpine\n";
        let mut b = crate::compose::parse(y).expect("fixture parses");
        // As `resolve_box_names` leaves them: the service keeps its name, the box is scoped.
        for x in &mut b {
            x.service = x.name.clone();
            x.name = format!("p-{}", x.name);
        }
        let nets = [(String::new(), "10.89.0.0/24".to_string())];
        let addr = |plan: &[crate::nopod::Assigned], svc: &str| {
            plan.iter()
                .find(|a| a.service == svc)
                .map(|a| std::net::Ipv4Addr::from(a.alias).to_string())
                .unwrap_or_default()
        };
        // Control: with nothing running, positions decide, and `web-3` takes .4.
        let none = std::collections::HashMap::new();
        let (plan, _) = bridge_plan(&b, &nets, true, &none).expect("plan");
        assert_eq!(addr(&plan, "web-3"), "10.89.0.4");
        assert_eq!(addr(&plan, "cm"), "10.89.0.5");
        // `cm` running at .4 keeps it, and `web-3` goes to the next free address.
        let four = u32::from(std::net::Ipv4Addr::new(10, 89, 0, 4));
        let live: std::collections::HashMap<String, Vec<u32>> =
            [("p-cm".to_string(), vec![four])].into_iter().collect();
        let (plan, _) = bridge_plan(&b, &nets, true, &live).expect("plan");
        assert_eq!(addr(&plan, "cm"), "10.89.0.4");
        assert_eq!(addr(&plan, "web-3"), "10.89.0.5");
        // Two running boxes recorded at one address (the state the defect left): the first keeps
        // it, the second is given a free one, and the plan is not refused.
        let live: std::collections::HashMap<String, Vec<u32>> = [
            ("p-web-3".to_string(), vec![four]),
            ("p-cm".to_string(), vec![four]),
        ]
        .into_iter()
        .collect();
        let (plan, _) = bridge_plan(&b, &nets, true, &live).expect("not refused");
        let mut all: Vec<String> = plan
            .iter()
            .map(|a| std::net::Ipv4Addr::from(a.alias).to_string())
            .collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 4, "four distinct addresses: {all:?}");
    }

    /// Two services pinned to one address on one network is the file's error, refused.
    #[test]
    fn two_services_pinned_to_one_address_on_a_network_are_refused() {
        let y = STACK.replace(
            "  app:\n    image: alpine\n    networks: [front, back]\n",
            "  app:\n    image: alpine\n    networks:\n      front: {}\n      back:\n        ipv4_address: 172.30.0.10\n",
        );
        let b = crate::compose::parse(&y).expect("fixture parses");
        let (nets, _) = stack_bridge_networks(&b).expect("networks");
        let err = bridge_plan(&b, &nets, false, &std::collections::HashMap::new())
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err.contains("172.30.0.10") && err.contains("'back'"),
            "{err}"
        );
    }
}

/// The services a verb starts: `None` for the whole file (no service named), the services named
/// under `--no-deps`, otherwise those and every service they depend on.
pub(super) fn services_started(
    boxes: &[crate::compose::ComposeBox],
    services: &[String],
    no_deps: bool,
) -> Option<Vec<String>> {
    if services.is_empty() {
        None
    } else if no_deps {
        Some(services.to_vec())
    } else {
        Some(
            crate::compose::with_dependencies(boxes, services)
                .into_iter()
                .collect(),
        )
    }
}

/// `boxes` narrowed to `names`, every box when `names` is `None`.
pub(super) fn only<'a>(
    boxes: &'a [crate::compose::ComposeBox],
    names: Option<&[String]>,
) -> Vec<&'a crate::compose::ComposeBox> {
    boxes
        .iter()
        .filter(|b| names.is_none_or(|n| n.contains(&b.name)))
        .collect()
}
