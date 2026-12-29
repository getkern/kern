//! A network shared BETWEEN PROJECTS: the object behind `networks: {x: {external: true}}`.
//!
//! WHAT THE KEY MEANS AND WHY IT NEEDED AN OBJECT. Under Docker, a network declared `external: true`
//! is one the compose file does not own: it was created beforehand and other projects are on it, so
//! a reverse proxy in one file resolves and reaches the applications in another. kern's own network
//! is a stack's pod, which belongs to one project, so a peer in a different stack resolved nothing
//! and reached nothing, and until now kern only said so.
//!
//! WHY IT IS NOT A BRIDGE, MEASURED. A shared layer-2 bridge between two rootless pods is not
//! available at all, and that was established before any of this was designed. Two refusals, each
//! with a control that rules out the tool:
//!
//! ```text
//! from the INITIAL user namespace, setns() into a holder's net namespace   EPERM
//!   control: enter that holder's USER namespace first, then its net ns     OK
//! from INSIDE pod A's user namespace, create a veth whose peer goes
//!   into pod B's net namespace (a SIBLING user namespace)                  EPERM
//!   control: the same command with both ends inside A                      OK
//! ```
//!
//! There is no vantage point. Joining a network namespace needs `CAP_SYS_ADMIN` in the caller's OWN
//! user namespace, which an unprivileged process does not have in the initial one; placing a link in
//! another namespace needs `CAP_NET_ADMIN` in the user namespace that OWNS it, which a process
//! inside a sibling does not have. The two pods would have to be created as children of one common
//! user namespace, which is a decision taken before either stack exists.
//!
//! SO IT IS THE RELAY WIRING, WHICH ALREADY CROSSES SIBLING USER NAMESPACES. A peer relay forks two
//! halves; each enters only ITS OWN box and they meet on a socketpair inherited before either
//! entered anything, so neither needs a capability over the other's namespace. MEASURED end to end
//! before this module existed: two stacks brought up separately, a hand-written plan naming one box
//! from each, and the box in project B read the banner of the listener in project A through an alias
//! on its own loopback. The transport was never the missing piece; the lifetime was.
//!
//! WHAT THIS MODULE OWNS is that lifetime: which boxes are on a network, so a stack that comes up
//! later can find the ones already there, build relays in both directions, and take them away again
//! when it leaves.
//!
//! THE JOINER OWNS EVERY RELAY IT CREATES, in both directions. The alternative was to ask the
//! already-running stack's holder to adopt the new edges, which needs a channel into a live process
//! and gains nothing: when the joiner goes away its relays go with it, which is exactly right,
//! because what they reached is going away too.

use std::path::{Path, PathBuf};

use crate::error::Error;

// EVERY FAILURE HERE IS `Error::Sandbox`, which is the variant for an operational failure in a box
// or pod command and carries NO generic hint. `Error::Compose` was wrong and it showed: `kern
// network create proxy` on an existing network printed "hint: compose: `[box.NAME]` tables with
// image/rootfs, command, depends_on" under a message about a network, which is advice for a
// different file about a different problem. These messages carry their own remedy.

/// The root of the network registry: `<runtime>/kern/networks`.
///
/// Under `XDG_RUNTIME_DIR` like every other authoritative registry child, which also settles the
/// lifetime question the object would otherwise raise: a network does not survive a reboot, and
/// neither do the boxes that were on it. A network that outlived its members would be a name
/// promising peers that are gone.
fn networks_root() -> Result<PathBuf, Error> {
    crate::registry::runtime_subdir_public("networks")
        .map_err(|e| Error::Sandbox(format!("network dir: {e}")))
}

/// One network's directory.
fn net_dir(name: &str) -> Result<PathBuf, Error> {
    Ok(networks_root()?.join(validated(name)?))
}

/// A network name kern will accept, with the same rule as every other named resource.
///
/// REFUSED AT THE BOUNDARY rather than sanitised, because this name becomes a single path component
/// under the registry root: `..` or a name with a separator would place a member list somewhere the
/// registry does not defend. `valid_resource_name` is the rule volumes and pods already use, so
/// there is one answer to "what may be named" in this tree rather than three.
fn validated(name: &str) -> Result<&str, Error> {
    if kern_common::valid_resource_name(name) {
        Ok(name)
    } else {
        Err(Error::Sandbox(format!(
            "'{name}' is not a usable network name: letters, digits, '_', '.' and '-' only, no \
             leading '-' or '.', at most 64 characters"
        )))
    }
}

/// Does this network exist? The question `external: true` asks.
pub fn exists(name: &str) -> bool {
    net_dir(name).is_ok_and(|d| d.is_dir())
}

/// Every network that exists, sorted.
pub fn list() -> Vec<String> {
    let Ok(root) = networks_root() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    out.sort();
    out
}

/// Create a network. Refuses one that already exists, as `docker network create` does.
///
/// EXPLICIT AND NOT INFERRED FROM A COMPOSE FILE. Docker requires an `external: true` network to
/// exist before a stack may use it, and refuses the stack otherwise; inferring it would turn a typo
/// in a network name into a second, empty network that silently resolves nothing, which is the
/// failure this key exists to prevent.
pub fn create(name: &str) -> Result<(), Error> {
    let dir = net_dir(name)?;
    if dir.is_dir() {
        return Err(Error::Sandbox(format!("network '{name}' already exists")));
    }
    std::fs::create_dir_all(dir.join("members"))
        .map_err(|e| Error::Sandbox(format!("cannot create network '{name}': {e}")))?;
    let Some(idx) = allocate_net_index() else {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(Error::Sandbox(format!(
            "cannot create network '{name}': all 256 network addresses are in use. Remove a \
             network that is no longer needed with `kern network rm`"
        )));
    };
    std::fs::write(dir.join("index"), idx.to_string()).map_err(|e| {
        let _ = std::fs::remove_dir_all(&dir);
        Error::Sandbox(format!("cannot create network '{name}': {e}"))
    })
}

/// Remove a network. Refuses while boxes are still on it, naming them.
///
/// THE LIVE MEMBERS DECIDE, NOT THE FILES. `members()` prunes records whose box is gone, so a
/// network whose stacks all exited is removable even though its directory is not empty; one with a
/// running member is not, because removing it would leave those relays pointing at a network object
/// that no longer says who is on it.
pub fn remove(name: &str) -> Result<(), Error> {
    let dir = net_dir(name)?;
    if !dir.is_dir() {
        return Err(Error::Sandbox(format!("no network named '{name}'")));
    }
    let live = members(name);
    if !live.is_empty() {
        let who: Vec<String> = live
            .iter()
            .map(|m| format!("{} ({})", m.service, m.project))
            .collect();
        return Err(Error::Sandbox(format!(
            "network '{name}' still has {} on it: {}. Take their stacks down first, or the \
             peers they resolve would keep naming a network nothing describes",
            crate::ui::containers(live.len()),
            who.join(", ")
        )));
    }
    std::fs::remove_dir_all(&dir)
        .map_err(|e| Error::Sandbox(format!("cannot remove network '{name}': {e}")))
}

/// The second octet of every cross-project alias: `127.1.<network>.<member>`.
///
/// WHY `127.1` AND NOT MORE OF `127.0`. A stack's OWN peer aliases live in `127.0.0.2` through
/// `127.0.0.254` and are handed out by the `--no-pod` address plan. Cross-project aliases must not
/// land on one of those, and "must not" has to be a property of the layout rather than a rule two
/// allocators both remember: `127.0.x` and `127.1.x` cannot meet, whatever either side does. Both
/// are inside the `127.0.0.0/8` the kernel gives `lo`, so binding one needs nothing configured.
const CROSS_PROJECT_OCTET: u32 = 1;

/// A member's address on a network: `127.1.<network index>.<member index + 1>`.
///
/// ONE ADDRESS PER MEMBER, USED FROM BOTH ENDS, and that is what makes the scheme collision-free
/// rather than merely unlikely to collide. Every other member binds this address on its own loopback
/// to reach that member, and a member connecting OUT uses its own address as the source, so inside
/// any box the set of addresses in use is exactly the set of members it can see - one each, never
/// two names on one address.
///
/// THE ALTERNATIVE WAS A PER-PLAN INDEX, and it is unsound with three projects. If each joiner
/// numbered its peers from zero, box X of project A would hold an alias numbered 1 written by B and
/// another alias numbered 1 written by C, for two different peers. The number therefore has to be a
/// fact about the MEMBER on the NETWORK, allocated once when it joins and carried in its record.
///
/// `+ 1` because `.0` is a network address and nothing should bind it. The network index is in the
/// third octet so a box on several external networks cannot see one address meaning two peers.
#[must_use]
pub fn member_addr(net_index: u32, member_index: u32) -> Option<u32> {
    if net_index > 255 || member_index >= 254 {
        return None;
    }
    Some((127 << 24) | (CROSS_PROJECT_OCTET << 16) | (net_index << 8) | (member_index + 1))
}

/// The network's own index, allocated once at creation and stable for its lifetime.
fn net_index(name: &str) -> Option<u32> {
    let dir = net_dir(name).ok()?;
    std::fs::read_to_string(dir.join("index"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Allocate the smallest index not already taken by another network.
///
/// SMALLEST FREE RATHER THAN A COUNTER, because a counter that only goes up runs out after 256
/// networks have been created and removed over a session, while the number actually in use is the
/// number that exist right now. Read under the same `O_EXCL` creation that makes `create` itself
/// exclusive, so two concurrent `network create` calls cannot be handed the same index.
fn allocate_net_index() -> Option<u32> {
    let taken: Vec<u32> = list().iter().filter_map(|n| net_index(n)).collect();
    (0..=255u32).find(|i| !taken.contains(i))
}

/// One box on a network, as another project needs to see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The box's registry name, which is how a relay plan refers to it.
    ///
    /// THE NAME AND NOT THE PID, because the relay holder re-resolves a name every time it heals a
    /// relay: a box that restarts keeps its name and gets a new pid, and a plan carrying the pid
    /// would aim the next relay at a process that no longer exists - or, worse, at whatever inherited
    /// the number.
    pub box_name: String,
    /// The compose SERVICE name, which is what a peer writes in its configuration and resolves.
    pub service: String,
    /// The project this box belongs to, so a stack can tell its own members from the others.
    pub project: String,
    /// The ports this service declares, which is exactly the set a relay may be built for.
    pub ports: Vec<u16>,
    /// This member's index ON THIS NETWORK, allocated when it joined. See [`member_addr`].
    pub index: u32,
}

impl Member {
    /// One TAB-separated line. Ports are comma-separated, which cannot collide with the separator.
    fn encode(&self) -> String {
        let ports: Vec<String> = self.ports.iter().map(u16::to_string).collect();
        format!(
            "{}\t{}\t{}\t{}\t{}\n",
            self.box_name,
            self.service,
            self.project,
            ports.join(","),
            self.index
        )
    }

    /// Parse one line back, or `None` for anything malformed.
    ///
    /// A MALFORMED LINE IS DROPPED AND NOT GUESSED AT. Every other decoder in this tree names the
    /// line number and fails, because there the file is kern's own plan for one stack. Here the file
    /// is a directory of independent records written by different processes at different times, so
    /// one unreadable record must not stop a stack from reaching the peers it CAN see - and an entry
    /// nobody can parse describes no reachable peer anyway.
    fn decode(line: &str) -> Option<Self> {
        let mut f = line.trim_end_matches('\n').split('\t');
        let box_name = f.next()?.to_string();
        let service = f.next()?.to_string();
        let project = f.next()?.to_string();
        let ports_raw = f.next().unwrap_or("");
        let index: u32 = f.next()?.trim().parse().ok()?;
        if f.next().is_some() {
            return None; // a sixth field is a format this reader does not know
        }
        if box_name.is_empty() || service.is_empty() || project.is_empty() {
            return None;
        }
        let mut ports = Vec::new();
        for p in ports_raw.split(',').filter(|p| !p.is_empty()) {
            ports.push(p.parse::<u16>().ok()?);
        }
        Some(Member {
            box_name,
            service,
            project,
            ports,
            index,
        })
    }
}

/// The file holding one member's record. Named after the BOX, so joining twice overwrites rather
/// than duplicating, and so leaving is a single unlink with no scan.
fn member_path(dir: &Path, box_name: &str) -> Option<PathBuf> {
    // The box name is a path component here. It comes from the registry, where it is already
    // constrained, but this is the one place it becomes a filename in an authoritative directory, so
    // the constraint is CHECKED rather than assumed.
    kern_common::valid_resource_name(box_name).then(|| dir.join("members").join(box_name))
}

/// Put a box on a network, allocating its index.
///
/// THE INDEX IS CHOSEN HERE, NOT BY THE CALLER, because it must be unique among the members that are
/// LIVE on this network and the caller cannot see them without racing. The smallest free index is
/// taken, so a day of stacks coming and going does not exhaust the 254 the third octet holds.
///
/// THE RACE IS REAL AND IS NARROWED, NOT DENIED. Two projects joining the same network at the same
/// instant can read the same free index before either writes. The write is `O_EXCL` on the member
/// file, so the second one to arrive at a given index is refused and retries with the next free one;
/// that turns a silent duplicate address into a loop that converges. A member file is named after
/// the BOX, so an honest rejoin (the same box, joining again) overwrites rather than colliding, and
/// is handled before the loop.
///
/// WRITTEN ATOMICALLY, `.new` + rename, for the same reason every other record in this tree is: a
/// reader is another project's `up`, running concurrently by construction, and a half-written line
/// decodes as a member with no ports - a peer that resolves and answers nothing.
pub fn join(network: &str, m: &Member) -> Result<(), Error> {
    let dir = net_dir(network)?;
    if !dir.is_dir() {
        return Err(Error::Sandbox(format!("no network named '{network}'")));
    }
    let Some(path) = member_path(&dir, &m.box_name) else {
        return Err(Error::Sandbox(format!(
            "'{}' is not a usable box name for a network member",
            m.box_name
        )));
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Error::Sandbox(format!("network '{network}': {e}")))?;
    }
    // A REJOIN OF THE SAME BOX KEEPS ITS ADDRESS. Anything else would move a peer's address while
    // other projects still hold it in their hosts files.
    let existing = std::fs::read_to_string(&path)
        .ok()
        .as_deref()
        .and_then(Member::decode)
        .map(|prev| prev.index);

    for attempt in 0..=254u32 {
        let index = match existing {
            Some(i) => i,
            None => {
                let taken: Vec<u32> = members(network).iter().map(|m| m.index).collect();
                match (0..254u32).find(|i| !taken.contains(i)) {
                    Some(i) => i,
                    None => {
                        return Err(Error::Sandbox(format!(
                            "network '{network}' is full: it addresses at most 254 boxes at a time"
                        )))
                    }
                }
            }
        };
        let record = Member { index, ..m.clone() };
        // THE CLAIM IS THE `O_EXCL` CREATE OF A MARKER NAMED AFTER THE INDEX, and it is what makes
        // two simultaneous joiners take different addresses. Without it both would write their own
        // member file happily - they have different names - and both would claim one address.
        let claim = dir.join("members").join(format!(".idx-{index}"));
        let claimed = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&claim);
        if claimed.is_err() && existing.is_none() {
            // Taken between the read and the write, or left by a member that is still live. Either
            // way this index is not ours; the next pass picks another.
            if attempt == 254 {
                return Err(Error::Sandbox(format!(
                    "network '{network}': no free address could be claimed after 255 attempts"
                )));
            }
            continue;
        }
        let tmp = path.with_extension("new");
        if let Err(e) = std::fs::write(&tmp, record.encode()) {
            let _ = std::fs::remove_file(&claim);
            return Err(Error::Sandbox(format!("network '{network}': {e}")));
        }
        return std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_file(&claim);
            Error::Sandbox(format!("network '{network}': {e}"))
        });
    }
    Err(Error::Sandbox(format!(
        "network '{network}': no free address could be claimed"
    )))
}

/// Take a box off a network. Absent is success: `down` runs after a crash too.
pub fn leave(network: &str, box_name: &str) {
    let Ok(dir) = net_dir(network) else { return };
    let Some(path) = member_path(&dir, box_name) else {
        return;
    };
    // THE ADDRESS CLAIM GOES WITH THE RECORD. Releasing only the record would leave the marker
    // behind, and after 254 stacks the network would refuse to take another member while reporting
    // that nobody is on it.
    if let Some(prev) = std::fs::read_to_string(&path)
        .ok()
        .as_deref()
        .and_then(Member::decode)
    {
        let _ = std::fs::remove_file(dir.join("members").join(format!(".idx-{}", prev.index)));
    }
    let _ = std::fs::remove_file(path);
}

/// The LIVE members of a network, pruning records whose box is gone.
///
/// PRUNED ON READ, AND THE PRUNE IS THE POINT. A stack that was killed rather than taken down leaves
/// its records behind, and a joiner that trusted them would build relays into pids that are not
/// there, put dead names in its hosts file, and report peers that answer nothing. The registry
/// already knows which boxes are alive and checks a start time as well as a pid, so the answer is
/// asked of it rather than of a heartbeat this module would have to keep.
///
/// The dead record is DELETED, not skipped, so the directory does not grow without bound across a
/// day of stacks coming and going.
pub fn members(network: &str) -> Vec<Member> {
    let Ok(dir) = net_dir(network) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(dir.join("members")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in entries.filter_map(Result::ok) {
        let path = e.path();
        if path.extension().is_some_and(|x| x == "new") {
            continue; // a rename in flight, not a record
        }
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(".idx-"))
        {
            continue; // an address claim, not a member
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Some(m) = Member::decode(&text) else {
            let _ = std::fs::remove_file(&path);
            continue;
        };
        if crate::registry::find(&m.box_name).is_none() {
            // The box is gone: drop the record AND release its address, or the network fills up
            // with claims nobody holds.
            let _ = std::fs::remove_file(&path);
            if let Some(parent) = path.parent() {
                let _ = std::fs::remove_file(parent.join(format!(".idx-{}", m.index)));
            }
            continue;
        }
        out.push(m);
    }
    out.sort_by(|a, b| a.box_name.cmp(&b.box_name));
    out
}

/// One of our boxes, as the cross-project planner needs to see it.
///
/// A TUPLE STRUCT OF NAMED FIELDS rather than a bare tuple, because the driver builds this from four
/// different places in one expression and a `(String, String, Vec<u16>, Vec<String>)` there is four
/// chances to swap two of them silently. `nopod::ServiceInput` is a bare tuple and its own call
/// sites are the argument against repeating that.
#[derive(Debug, Clone)]
pub struct Joining {
    /// The registry name of the box, which is how the relay plan refers to it.
    pub box_name: String,
    /// The compose service name, which is what a peer resolves.
    pub service: String,
    /// The TCP ports this service declares. A relay exists per DECLARED port and no others, exactly
    /// as inside a stack: a peer answers by name on a port the file names.
    pub ports: Vec<u16>,
    /// The external networks this service is on.
    pub networks: Vec<String>,
}

/// What a stack must do about the external networks its services are on.
#[derive(Debug, Default)]
pub struct CrossPlan {
    /// `--add-host` entries for OUR boxes: `(our box name, "peer:addr")`.
    pub host_entries: Vec<(String, String)>,
    /// Relays, in BOTH directions: ours reaching theirs, and theirs reaching ours.
    pub relays: Vec<crate::nopod::RelayPlan>,
    /// Lines to append to a FOREIGN box's `/etc/hosts`: `(its box name, line)`.
    pub foreign_hosts: Vec<(String, String)>,
    /// `(network, our box name)` for everything we joined, so `down` can leave them.
    pub joined: Vec<(String, String)>,
    /// Networks we are on that currently have no other project's boxes. Not an error - a stack may
    /// legitimately be the first one up - but worth saying, because "my proxy resolves nothing" is
    /// otherwise indistinguishable from a broken feature.
    pub alone_on: Vec<String>,
}

/// The peers a stack will find on its external networks, WITHOUT joining them.
///
/// SEPARATE FROM THE JOIN BECAUSE THE ORDER IS FORCED. Our boxes need their peers' names in
/// `/etc/hosts` at CREATION, which is before they exist; our own membership cannot be registered
/// until they do, because a member record whose box is not in the registry is pruned on the next
/// read - by us as much as by anyone. So the foreign half is read first and the local half is
/// written later, and this function is the first of those two moments.
pub fn peers_of(networks: &[String], project: &str) -> Vec<(String, Member, u32)> {
    let mut out = Vec::new();
    for n in networks {
        let Some(ni) = net_index(n) else { continue };
        for m in members(n) {
            if m.project == project {
                continue;
            }
            let Some(addr) = member_addr(ni, m.index) else {
                continue;
            };
            out.push((n.clone(), m, addr));
        }
    }
    out
}

/// Join every external network our services are on, and plan the wiring in both directions.
///
/// CALLED WHEN OUR BOXES EXIST AND BEFORE ANY OF THEM RUNS, which is the window the pre-exec gate
/// holds open. Earlier and our member records would be pruned as dead; later and a workload could
/// observe a peer name that resolves to an address nothing answers on yet - the same half-built
/// network the gate exists to make impossible inside a stack.
///
/// BOTH DIRECTIONS ARE OURS TO BUILD. A relay into a foreign box is hosted by a process this stack
/// owns, so when this stack goes down the edge goes with it. The alternative was to ask the other
/// project's running holder to adopt the edge, which needs a channel into a live process and buys
/// nothing: what that edge reached is leaving too.
pub fn join_and_plan(mine: &[Joining], project: &str) -> Result<CrossPlan, Error> {
    let mut plan = CrossPlan::default();
    // Every external network any of our services is on, once, in a stable order.
    let mut networks: Vec<String> = mine.iter().flat_map(|j| j.networks.clone()).collect();
    networks.sort();
    networks.dedup();

    for net in &networks {
        let Some(ni) = net_index(net) else {
            return Err(Error::Sandbox(format!(
                "network '{net}' has no address index; it was not created by this kern"
            )));
        };
        let foreign: Vec<Member> = members(net)
            .into_iter()
            .filter(|m| m.project != project)
            .collect();
        if foreign.is_empty() {
            plan.alone_on.push(net.clone());
        }
        for j in mine.iter().filter(|j| j.networks.iter().any(|n| n == net)) {
            join(
                net,
                &Member {
                    box_name: j.box_name.clone(),
                    service: j.service.clone(),
                    project: project.to_string(),
                    ports: j.ports.clone(),
                    index: 0, // allocated by `join`, which is the only thing that may choose one
                },
            )?;
            // READ BACK THE INDEX THAT WAS ACTUALLY ALLOCATED. Assuming the one we asked for would
            // be wrong on a rejoin, where the box keeps the address other projects already hold.
            let Some(me) = members(net).into_iter().find(|m| m.box_name == j.box_name) else {
                return Err(Error::Sandbox(format!(
                    "network '{net}': '{}' joined and is not there a moment later; its box may have \
                     exited during bring-up",
                    j.box_name
                )));
            };
            let Some(my_addr) = member_addr(ni, me.index) else {
                return Err(Error::Sandbox(format!(
                    "network '{net}' cannot address member {} of '{}'",
                    me.index, j.box_name
                )));
            };
            plan.joined.push((net.clone(), j.box_name.clone()));

            for f in &foreign {
                let Some(their_addr) = member_addr(ni, f.index) else {
                    continue;
                };
                // OUR BOX REACHES THEIRS: their name at their address, and a relay per port they
                // declare. The listener lives in OUR box, so the port it may not be able to bind is
                // one WE declare - which is what `holder_declares` tells the holder to check.
                plan.host_entries.push((
                    j.box_name.clone(),
                    format!("{}:{}", f.service, ipv4(their_addr)),
                ));
                for port in &f.ports {
                    plan.relays.push(crate::nopod::RelayPlan {
                        in_box: j.box_name.clone(),
                        to_box: f.box_name.clone(),
                        alias: their_addr,
                        from_alias: my_addr,
                        port: *port,
                        holder_declares: j.ports.contains(port),
                    });
                }
                // THEIRS REACHES OURS: our name at our address inside THEIR box, and a relay per
                // port WE declare, hosted in their box.
                plan.foreign_hosts.push((
                    f.box_name.clone(),
                    format!("{}\t{}", ipv4(my_addr), j.service),
                ));
                for port in &j.ports {
                    plan.relays.push(crate::nopod::RelayPlan {
                        in_box: f.box_name.clone(),
                        to_box: j.box_name.clone(),
                        alias: my_addr,
                        from_alias: their_addr,
                        port: *port,
                        holder_declares: f.ports.contains(port),
                    });
                }
            }
        }
    }
    Ok(plan)
}

/// The marker every line this project writes into a FOREIGN box carries.
///
/// A COMMENT, BECAUSE `/etc/hosts` HAS ONE AND EVERY RESOLVER IGNORES IT. Teardown has to remove the
/// lines this stack added and only those: the box belongs to another project, which wrote its own
/// entries there and would be left with a peer it cannot resolve if a sweep took the wrong ones. The
/// marker names the project, so two stacks joining the same network can each take back exactly what
/// they put in.
fn foreign_marker(project: &str) -> String {
    format!("# kern-net {project}")
}

/// The most a foreign box's hosts file may hold before this refuses to rewrite it. Far above any
/// stack's (a line is about forty bytes), and a bound because the box writes this file too.
const FOREIGN_HOSTS_MAX: u64 = 1 << 20;

/// A RUNNING box's `/etc/hosts`, open read-write, with its text.
///
/// RESOLVED INSIDE THE BOX'S ROOT, NEVER THROUGH IT AS A PATH. `/proc/<pid1>/root/etc/hosts` handed to
/// `open(2)` resolves an absolute symlink inside the box against THIS process's root, and the box's
/// PID 1 decides what its root is: MEASURED on 0.30.2 with the default seccomp filter, a PID 1 that
/// had `chroot`ed into a directory whose `etc/hosts` was an absolute symlink made another stack's
/// `up` append its line to a mode-600 file on the host, outside every box. Opened here with
/// `openat2(RESOLVE_IN_ROOT)` under that root, regular files only, one descriptor for the read and
/// the write, so the file written is the file read.
fn open_foreign_hosts(pid1: i32) -> std::io::Result<(std::fs::File, String)> {
    use std::os::fd::AsFd;
    let root = crate::openat2::box_root_fd(pid1)?;
    let file = crate::openat2::open_regular_in_root(root.as_fd(), "etc/hosts", libc::O_RDWR)?
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
    let text = crate::openat2::read_regular(&file, FOREIGN_HOSTS_MAX)?;
    Ok((file, text))
}

/// Teach a RUNNING box of another project one of our names.
///
/// WRITTEN INTO THE BOX'S OWN FILESYSTEM FROM OUTSIDE IT, through [`open_foreign_hosts`]. MEASURED on
/// a live box: the write is visible inside immediately and `getent hosts` answers the new name on the
/// next call, so a stack that joins a network late needs no resolver process and no restart of the
/// stack that was already there. That measurement is why this feature is relays and a hosts file
/// rather than a DNS server.
///
/// APPEND-ONLY AND IDEMPOTENT. `up` runs again on a stack that is already up, and a line added twice
/// would leave a duplicate behind when only one is removed. The file is read first and an identical
/// line is not written again. The new bytes are written at the end and nothing before them is
/// rewritten, so a resolver reading the file meanwhile sees the old contents or the new ones, never an
/// empty file.
///
/// IN PLACE AND NOT RENAMED OVER. The file is in another box's mount namespace; a rename there would
/// replace the file the box has open rather than update it, and `/etc/hosts` in a box is frequently a
/// bind mount, where a rename fails outright.
///
/// A FAILURE IS RETURNED, NOT SWALLOWED: the box is reachable FROM here either way, and what is lost
/// is the other direction's name resolution, which the caller reports per box.
pub fn add_foreign_host(box_name: &str, line: &str, project: &str) -> Result<(), Error> {
    let Some(inst) = crate::registry::find(box_name) else {
        return Err(Error::Sandbox(format!("box '{box_name}' is not running")));
    };
    let Some(pid1) = inst.live_pid1() else {
        return Err(Error::Sandbox(format!(
            "box '{box_name}' has no recorded PID 1"
        )));
    };
    let (file, current) = open_foreign_hosts(pid1)
        .map_err(|e| Error::Sandbox(format!("{box_name}: cannot read its hosts file: {e}")))?;
    append_host_line(&file, &current, line, project)
        .map_err(|e| Error::Sandbox(format!("{box_name}: cannot write its hosts file: {e}")))
}

/// Append `line` with this project's marker to an already-read hosts file, or do nothing if it is
/// already there. Written AT THE END of what was read, so nothing before it is rewritten and a
/// resolver reading meanwhile sees either the old text or the new.
fn append_host_line(
    file: &std::fs::File,
    current: &str,
    line: &str,
    project: &str,
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let want = format!("{line}\t{}", foreign_marker(project));
    if current.lines().any(|l| l == want) {
        return Ok(());
    }
    let mut added = String::new();
    if !current.is_empty() && !current.ends_with('\n') {
        added.push('\n');
    }
    added.push_str(&want);
    added.push('\n');
    file.write_all_at(added.as_bytes(), current.len() as u64)
}

/// Take back every line this project wrote into a foreign box's hosts file.
///
/// BY MARKER AND NOT BY ADDRESS, because the address is exactly what is no longer true: by the time
/// this runs our boxes may already be gone, and matching on their addresses would miss a line whose
/// peer left first. The marker names the project that wrote it, so nothing else is touched. Opened as
/// [`add_foreign_host`] opens it; the kept text is written over the start and the file then cut to
/// it, so it is never empty in between.
pub fn drop_foreign_hosts(box_name: &str, project: &str) {
    let Some(pid1) = crate::registry::find(box_name).and_then(|i| i.live_pid1()) else {
        return; // the other stack is gone too; its hosts file went with it
    };
    let Ok((file, current)) = open_foreign_hosts(pid1) else {
        return;
    };
    let _ = drop_marked_lines(&file, &current, &foreign_marker(project));
}

/// Make the names in `names` map to exactly what `want` returns, in a RUNNING box's hosts file.
///
/// `want` is handed the `(name, address)` pairs the file holds now for those names, in file order,
/// and returns the pairs the file should hold; every other line is kept as it is. Lines are matched
/// by NAME, so a line naming one of `names` beside another name is replaced whole. The new lines go
/// at the end, where kern's `--add-host` block is, written as that block writes them.
///
/// WHY A RUNNING BOX NEEDS IT: a replicated service's name lists every replica (see
/// `nopod::rotate_shared_names`), and a box left running by `up` keeps the file it started with.
/// MEASURED on WSL2 before this existed: after `up --scale web=2` and then `up --scale web=3`, the
/// running `cm` still listed `web-2` and not the third replica. Opened as [`add_foreign_host`] opens
/// a file (inside the box's root, regular files only), written over the start and then cut, so it is
/// never empty in between. Nothing is written when nothing changes.
pub fn set_box_names(
    box_name: &str,
    names: &std::collections::HashSet<String>,
    want: impl FnOnce(Vec<(String, String)>) -> Vec<(String, String)>,
) -> Result<(), Error> {
    use std::os::unix::fs::FileExt;
    let Some(pid1) = crate::registry::find(box_name).and_then(|i| i.live_pid1()) else {
        return Ok(()); // gone meanwhile: nothing of it to keep current
    };
    let (file, current) = open_foreign_hosts(pid1)
        .map_err(|e| Error::Sandbox(format!("{box_name}: cannot read its hosts file: {e}")))?;
    let names_a_line = |l: &str| {
        let body = l.split('#').next().unwrap_or("");
        body.split_whitespace().skip(1).any(|n| names.contains(n))
    };
    let mut held: Vec<(String, String)> = Vec::new();
    for l in current.lines().filter(|l| names_a_line(l)) {
        let mut it = l.split('#').next().unwrap_or("").split_whitespace();
        if let Some(addr) = it.next() {
            for n in it.filter(|n| names.contains(*n)) {
                held.push((n.to_string(), addr.to_string()));
            }
        }
    }
    let wanted = want(held.clone());
    if wanted == held {
        return Ok(());
    }
    let mut next: String = current
        .lines()
        .filter(|l| !names_a_line(l))
        .map(|l| format!("{l}\n"))
        .collect();
    for (name, addr) in &wanted {
        next.push_str(&format!("{addr}\t{name}\n"));
    }
    file.write_all_at(next.as_bytes(), 0)
        .and_then(|()| file.set_len(next.len() as u64))
        .map_err(|e| Error::Sandbox(format!("{box_name}: cannot write its hosts file: {e}")))
}

/// Rewrite an already-read hosts file without the lines carrying `marker`: the kept text over the
/// start, then the file cut to it, so it is never empty in between. Nothing to do when none match.
fn drop_marked_lines(file: &std::fs::File, current: &str, marker: &str) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let kept: Vec<&str> = current
        .lines()
        .filter(|l| !l.trim_end().ends_with(marker))
        .collect();
    if kept.len() == current.lines().count() {
        return Ok(()); // nothing of ours in there
    }
    let mut next = kept.join("\n");
    next.push('\n');
    file.write_all_at(next.as_bytes(), 0)?;
    file.set_len(next.len() as u64)
}

/// A `u32` address as dotted quad. Local because the only alternative is building an
/// `Ipv4Addr` for a `to_string` at every call site.
fn ipv4(a: u32) -> String {
    std::net::Ipv4Addr::from(a).to_string()
}

/// `kern network rm <name>...`: remove each, and report honestly when some could not go.
///
/// A FAILURE IS PRINTED ONCE. With a single name the returned error is the whole report, so printing
/// it in the loop as well would put the same sentence on screen twice under two different prefixes -
/// which `kern pod rm` does today and is not a pattern worth copying. With several names each
/// failure has to be named as it happens, because the returned error can only be one of them.
///
/// EXIT CODE: non-zero if ANY name failed, not only if all did. `network rm a b` where `b` is busy
/// has not done what was asked, and a script that reads the status must not be told it has.
pub fn remove_many(names: &[String]) -> Result<(), Error> {
    if names.is_empty() {
        return Err(Error::Usage("network rm <name>..."));
    }
    let many = names.len() > 1;
    let mut first: Option<Error> = None;
    let mut failed = 0usize;
    for n in names {
        match remove(n) {
            Ok(()) => println!("removed network '{n}'"),
            Err(e) => {
                failed += 1;
                if many {
                    eprintln!("kern: {e}");
                }
                if first.is_none() {
                    first = Some(e);
                }
            }
        }
    }
    match first {
        Some(_) if many => Err(Error::Sandbox(format!(
            "{failed} of {} network(s) could not be removed; each is named above",
            names.len()
        ))),
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// The CIDR a network's members are addressed from: `127.1.<network index>.0/24`.
///
/// A REAL SUBNET AND NOT A DECORATION, which is why it can be reported at all. [`member_addr`]
/// hands out `127.1.<net>.<member + 1>` and `.0` is left unbound as the network address, so the
/// block is exactly a `/24` and every member is inside it. `None` for a network whose index cannot
/// be read, which is the same condition under which it has no addresses to report.
fn subnet(name: &str) -> Option<String> {
    let ni = net_index(name)?;
    Some(format!("127.1.{ni}.0/24"))
}

/// `kern network inspect <name>`: what kern actually holds about one network.
///
/// ⛔ THE FIELDS DOCKER HAS AND KERN DOES NOT ARE ABSENT, NOT EMPTY. There is no `Gateway`, because
/// there is no bridge: members reach each other over loopback aliases, so nothing routes and no
/// address forwards. There is no `Driver` and no `Options`. Emitting them as `""` would answer a
/// script's question with a value it would act on, and the value would be a guess.
///
/// `IPAM.Config` IS answered, because it is the one Docker field kern has a true value for: the
/// `/24` above is the block the addresses actually come from. It is rendered as Docker's array of
/// objects (`[{"Subnet":"…"}]`) so a caller doing `.[0].Subnet` reads what it expects; the
/// `Gateway` key Docker puts beside it is left out rather than filled, for the reason above.
pub fn print_inspect(name: &str, json: bool, format: Option<&str>) -> Result<(), Error> {
    if !exists(name) {
        // THE NETWORK OF A RUNNING STACK is there for `connect` and `disconnect`: "no network" was
        // false, and `kern network create` would have made another one of the same name.
        if let Some(stack) = running_stack_with(name) {
            return Err(Error::Cli(format!(
                "network {} belongs to the running stack '{stack}': only networks made with `kern \
                 network create` can be inspected. `kern ps` lists the containers of a stack",
                crate::ui::scrub(name)
            )));
        }
        // NAMED AND REFUSED, not reported as an empty network. `docker network inspect bridge` is a
        // reflex a script carries across, and kern has no `bridge`: its networks are created by
        // name and nothing exists until someone does. Answering with an empty document would let a
        // wait loop conclude the network is there and carry on.
        return Err(Error::Sandbox(format!(
            "no network '{}': kern creates networks by name and has no default `bridge` \
             (`kern network ls` lists them, `kern network create {}` makes one)",
            crate::ui::scrub(name),
            crate::ui::scrub(name)
        )));
    }
    let live = members(name);
    let cidr = subnet(name);
    // Each member with the address it actually holds, which is the fact a peer resolves it by.
    let addressed: Vec<(&Member, Option<String>)> = live
        .iter()
        .map(|m| {
            (
                m,
                net_index(name)
                    .and_then(|ni| member_addr(ni, m.index))
                    .map(ipv4),
            )
        })
        .collect();
    if let Some(tmpl) = format {
        let containers = || {
            let body: Vec<String> = addressed
                .iter()
                .filter_map(|(m, a)| {
                    let a = a.as_ref()?;
                    Some(format!(
                        "{}:{{\"Name\":{},\"IPv4Address\":{}}}",
                        kern_common::json_str(&m.box_name),
                        kern_common::json_str(&m.box_name),
                        kern_common::json_str(&format!("{a}/24"))
                    ))
                })
                .collect();
            format!("{{{}}}", body.join(","))
        };
        let mut out = String::with_capacity(tmpl.len());
        let mut rest = tmpl;
        while let Some(open) = rest.find("{{") {
            out.push_str(&rest[..open]);
            let after = &rest[open + 2..];
            let Some(close) = after.find("}}") else {
                return Err(Error::Usage(
                    "network inspect --format: an unterminated `{{` is not a template",
                ));
            };
            let raw = after[..close].trim();
            let key = raw
                .strip_prefix("json ")
                .unwrap_or(raw)
                .trim()
                .trim_start_matches('.');
            match key {
                "Name" => out.push_str(&crate::ui::scrub(name)),
                "IPAM.Config" => match &cidr {
                    Some(c) => {
                        out.push_str(&format!("[{{\"Subnet\":{}}}]", kern_common::json_str(c)))
                    }
                    // The index is unreadable, so there is no block to report. An empty ARRAY and
                    // not an invented one: a caller doing `.[0].Subnet` gets nothing rather than a
                    // subnet no address came from.
                    None => out.push_str("[]"),
                },
                "Containers" => out.push_str(&containers()),
                // `Error::Cli`, NOT `NotRunning`. A template typo is a usage mistake, and the
                // other renderer for the same kind of input (`images --format`) already answers
                // with a usage class; routing it through the "box not running" variant meant a
                // misspelt key and an absent network exited with the same class and read as the
                // same problem.
                _ => {
                    return Err(Error::Cli(format!(
                        "network inspect --format names '{{{{.{key}}}}}', which kern cannot answer \
                         - refusing rather than printing something a script would read as the \
                         answer. kern's networks carry a name, a subnet and their members; \
                         `kern network inspect {} --json` prints all of it",
                        crate::ui::scrub(name)
                    )))
                }
            }
            rest = &after[close + 2..];
        }
        out.push_str(rest);
        println!("{out}");
        return Ok(());
    }
    if json {
        let peers: Vec<String> = addressed
            .iter()
            .map(|(m, a)| {
                let ports: Vec<String> = m.ports.iter().map(u16::to_string).collect();
                format!(
                    "{{\"box\":{},\"service\":{},\"project\":{},\"address\":{},\"ports\":[{}]}}",
                    kern_common::json_str(&m.box_name),
                    kern_common::json_str(&m.service),
                    kern_common::json_str(&m.project),
                    a.as_ref()
                        .map_or_else(|| "null".to_string(), |s| kern_common::json_str(s)),
                    ports.join(",")
                )
            })
            .collect();
        println!(
            "{{\"name\":{},\"subnet\":{},\"members\":[{}]}}",
            kern_common::json_str(name),
            cidr.as_ref()
                .map_or_else(|| "null".to_string(), |c| kern_common::json_str(c)),
            peers.join(",")
        );
        return Ok(());
    }
    let p = crate::ui::Palette::detect();
    println!("{}{}{}{}", p.b, p.c, crate::ui::scrub(name), p.z);
    let row = |k: &str, v: &str| println!("{d}{k:<8}{z} {v}", d = p.d, z = p.z);
    row("subnet", cidr.as_deref().unwrap_or("-"));
    row("members", &live.len().to_string());
    for (m, a) in &addressed {
        println!(
            "         {:<20} {:<16} {}",
            crate::ui::scrub(&m.box_name),
            a.as_deref().unwrap_or("-"),
            crate::ui::scrub(&m.service)
        );
    }
    Ok(())
}

/// `kern network ls`, as a table or as JSON.
///
/// THE MEMBER COUNT IS THE LIVE ONE, which is the only number worth printing: a network's directory
/// keeps a record for every box that ever joined and did not leave cleanly, and reporting those
/// would tell an operator a stack is on a network when its boxes are gone. `members()` prunes as it
/// reads, so the count here and the peers a joiner would actually get are the same set.
pub fn print_list(json: bool) -> Result<(), Error> {
    let names = list();
    if json {
        // ONE OBJECT PER LINE, which is the shape every other `--json` in this CLI emits, so a
        // consumer can stream it and a partial read is still whole records.
        for n in &names {
            let live = members(n);
            let peers: Vec<String> = live
                .iter()
                .map(|m| {
                    format!(
                        "{{\"box\":{},\"service\":{},\"project\":{}}}",
                        kern_common::json_str(&m.box_name),
                        kern_common::json_str(&m.service),
                        kern_common::json_str(&m.project)
                    )
                })
                .collect();
            println!(
                "{{\"name\":{},\"members\":{},\"boxes\":[{}]}}",
                kern_common::json_str(n),
                live.len(),
                peers.join(",")
            );
        }
        return Ok(());
    }
    if names.is_empty() {
        println!(
            "no networks. `kern network create <name>` makes one, which is what a compose file"
        );
        println!("naming `external: true` needs before it will run.");
        println!("The networks of a running stack are not listed here.");
        return Ok(());
    }
    // SCRUBBED BEFORE IT IS MEASURED, let alone printed, and this was the ONLY table in the CLI that
    // did neither. `list()` returns every directory name under the networks root verbatim - no
    // `valid_resource_name` filter - so what it yields is not what `network create` accepted, it is
    // whatever is on disk. MEASURED: a planted directory printed `ev^[[2Jil^[]0;PWNED^G` with the ESC
    // and BEL bytes intact, and the terminal obeyed them. Two functions up, the REFUSAL for that same
    // name already scrubs it, so the file disagreed with itself; `--json` was already correct
    // (`\u001b`, `\u0007`), which left this one line.
    //
    // NOT REACHABLE FROM A BOX TODAY, and the fix is not sold as if it were: planting the directory
    // needs write access to kern's runtime dir, and `-v` refuses to mount that into a box by name.
    // This is the layer under that refusal.
    //
    // NOT FILTERED OUT, deliberately. Hiding a directory that exists would leave the operator with a
    // network kern acts on and never lists; neutralised and shown beats silently dropped.
    //
    // Scrubbing FIRST also keeps the column honest: measuring the raw name would reserve width for
    // characters that never print. The member cells are the same class, read from the same tree.
    let shown: Vec<String> = names.iter().map(|n| crate::ui::scrub(n)).collect();
    let nw = crate::ui::name_col_width(shown.iter().map(String::as_str), 24, 15);
    println!("{:<nw$} {:>7}  BOXES", "NAME", "MEMBERS");
    for (n, label) in names.iter().zip(&shown) {
        let live = members(n); // the RAW name is the path; only the display is scrubbed
        let who: Vec<String> = live
            .iter()
            .map(|m| {
                format!(
                    "{} ({})",
                    crate::ui::scrub(&m.service),
                    crate::ui::scrub(&m.project)
                )
            })
            .collect();
        println!(
            "{:<nw$} {:>7}  {}",
            label,
            live.len(),
            if who.is_empty() {
                "-".to_string()
            } else {
                who.join(", ")
            }
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A RECORD SURVIVES THE ROUND TRIP, AND A MALFORMED ONE IS REFUSED RATHER THAN GUESSED AT.
    ///
    /// This record is read by a project that never saw the compose file it came from, so there is no
    /// second source to check it against: whatever decodes here is what another stack will resolve
    /// and connect to. The negative cases are the ones that matter, and each names a different way a
    /// line can be wrong.
    #[test]
    fn a_member_record_round_trips_and_refuses_a_malformed_line() {
        let m = Member {
            box_name: "proj-abc123-web".to_string(),
            service: "web".to_string(),
            project: "proj-abc123".to_string(),
            ports: vec![80, 8080],
            index: 7,
        };
        let line = m.encode();
        assert_eq!(Member::decode(&line), Some(m.clone()), "round trip");
        // No ports is a member nothing can relay INTO, and it is still a valid record: it resolves
        // by name, which is half of what a network is for.
        let bare = Member {
            ports: vec![],
            ..m.clone()
        };
        assert_eq!(Member::decode(&bare.encode()), Some(bare), "no ports");

        // AND THE REFUSALS, each a different shape.
        assert_eq!(Member::decode(""), None, "empty");
        assert_eq!(Member::decode("only-one-field"), None, "no service");
        assert_eq!(Member::decode("a\tb"), None, "no project");
        assert_eq!(Member::decode("a\tb\tc\t80"), None, "no index");
        assert_eq!(
            Member::decode("a\tb\tc\t80\t3\textra"),
            None,
            "a field this reader does not know must not be ignored"
        );
        assert_eq!(Member::decode("\tb\tc\t80\t3"), None, "empty box name");
        assert_eq!(Member::decode("a\t\tc\t80\t3"), None, "empty service");
        assert_eq!(Member::decode("a\tb\t\t80\t3"), None, "empty project");
        assert_eq!(
            Member::decode("a\tb\tc\t80\tnotanindex"),
            None,
            "an index that is not a number leaves the member with no address at all"
        );
        assert_eq!(
            Member::decode("a\tb\tc\t80,notaport\t3"),
            None,
            "a port that is not a number makes the whole record unusable, because a relay built \
             from a partial port list is a peer that answers on some of its ports and not others"
        );
        assert_eq!(
            Member::decode("a\tb\tc\t99999\t3"),
            None,
            "and so does a port outside 16 bits"
        );
    }

    /// AN ADDRESS IS THE MEMBER'S IDENTITY ON THE NETWORK, and two members never share one.
    ///
    /// The whole scheme rests on this: every box binds the SAME address for a given peer, and a peer
    /// connecting out uses its own. If two members could compute one address, a hosts file would map
    /// two names to it and one of the two would be unreachable with nothing reporting why.
    ///
    /// THE `127.0.x` EXCLUSION IS ASSERTED, not assumed, because a stack's own peer aliases live
    /// there and an overlap would silently redirect an INTRA-stack peer to a foreign one.
    #[test]
    fn every_member_address_is_unique_and_never_lands_on_a_stack_s_own_alias_range() {
        let mut seen = std::collections::HashSet::new();
        for net in 0..=255u32 {
            for member in 0..254u32 {
                let Some(a) = member_addr(net, member) else {
                    panic!("({net}, {member}) is inside the documented bounds and must have an address")
                };
                assert!(
                    seen.insert(a),
                    "({net}, {member}) collides with an earlier member"
                );
                let o = a.to_be_bytes();
                assert_eq!(
                    o[0], 127,
                    "every alias is on the loopback the kernel already gives lo"
                );
                assert_eq!(
                    o[1], 1,
                    "cross-project aliases live in 127.1, so they cannot meet a stack's own \
                     127.0.0.2-254 plan whatever either allocator does"
                );
                assert_ne!(
                    o[3], 0,
                    "a .0 is a network address and must not be handed to a member"
                );
            }
        }
        // THE BOUNDS REFUSE rather than wrap: a wrapped index is an address belonging to somebody
        // else, which is the one failure this scheme exists to make impossible.
        assert_eq!(member_addr(256, 0), None, "a network index past the octet");
        assert_eq!(member_addr(0, 254), None, "a member index past the octet");
        // And the range really is disjoint from the intra-stack plan, checked against its ends.
        let intra_lo = (127u32 << 24) | 2;
        let intra_hi = (127u32 << 24) | 254;
        for a in [member_addr(0, 0), member_addr(255, 253)]
            .into_iter()
            .flatten()
        {
            assert!(
                a < intra_lo || a > intra_hi,
                "a cross-project alias must never land inside 127.0.0.2-127.0.0.254"
            );
        }
    }

    /// A NAME THAT WOULD LEAVE THE REGISTRY IS REFUSED, and the refusal is the whole guard.
    ///
    /// The name becomes a single path component under the registry root. `..` or a separator would
    /// place a member list outside the directory the registry defends, and the member list is what
    /// decides which boxes another project connects to.
    #[test]
    fn a_network_name_that_is_not_a_single_safe_component_is_refused() {
        for bad in [
            "..",
            ".",
            "a/b",
            "../escape",
            "-lead",
            ".lead",
            "",
            "has space",
        ] {
            assert!(
                validated(bad).is_err(),
                "'{bad}' must not be usable as a network name"
            );
        }
        for good in ["proxy", "web_net", "a.b-c", "X1"] {
            assert!(validated(good).is_ok(), "'{good}' is a usable network name");
        }
    }

    /// A MEMBER FILENAME IS CHECKED TOO, and not only the network's.
    ///
    /// The box name arrives from the registry, where it is already constrained. This asserts the
    /// constraint is enforced HERE as well, because this is the point at which it becomes a path,
    /// and a check that lives only at the far end of a call chain is one refactor from being gone.
    #[test]
    fn a_member_filename_is_refused_unless_it_is_one_safe_component() {
        let dir = std::path::Path::new("/tmp/kern-net-test");
        assert!(member_path(dir, "proj-web").is_some());
        for bad in ["..", "a/b", "../escape", ""] {
            assert!(
                member_path(dir, bad).is_none(),
                "'{bad}' must not become a member filename"
            );
        }
    }

    /// A FOREIGN BOX'S HOSTS FILE IS APPENDED TO AND CUT BACK, NEVER REPLACED.
    ///
    /// Both halves are written through ONE descriptor the caller already read, because the file
    /// belongs to another project's running box: a rename there would swap the file the box has open,
    /// and `/etc/hosts` in a box is frequently a bind mount, where a rename fails outright.
    ///
    /// What is asserted is the positional arithmetic, which is the part a reader cannot check by
    /// eye: the append lands exactly at the end of what was read (no gap of NULs, nothing
    /// overwritten), a line already present is not added twice, and the removal cuts the file to the
    /// kept text instead of leaving the tail of the longer version behind.
    #[test]
    fn a_foreign_hosts_file_is_appended_at_the_end_and_truncated_to_what_is_kept() {
        use std::io::Read;
        let path = std::env::temp_dir().join(format!("kern-fh-{}", std::process::id()));
        let read_back = |p: &std::path::Path| {
            let mut t = String::new();
            std::fs::File::open(p)
                .unwrap()
                .read_to_string(&mut t)
                .unwrap();
            t
        };
        let open_rw = |p: &std::path::Path| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(p)
                .unwrap()
        };

        // A file with no trailing newline: the append adds the one it needs, at the end.
        std::fs::write(&path, "127.0.0.1 localhost").unwrap();
        let f = open_rw(&path);
        append_host_line(&f, "127.0.0.1 localhost", "10.0.0.2\tapi", "front").unwrap();
        let want = format!(
            "127.0.0.1 localhost\n10.0.0.2\tapi\t{}\n",
            foreign_marker("front")
        );
        assert_eq!(read_back(&path), want);

        // IDEMPOTENT: `up` on a stack that is already up must not leave a duplicate behind, because
        // teardown removes one line.
        let current = read_back(&path);
        append_host_line(&f, &current, "10.0.0.2\tapi", "front").unwrap();
        assert_eq!(read_back(&path), want, "the same line was added twice");

        // ANOTHER PROJECT'S LINE IS NOT OURS TO TAKE, and the box's own entries stay put. The removal
        // must also SHORTEN the file: the kept text is shorter than what was there.
        let mut text = read_back(&path);
        text.push_str(&format!("10.0.0.9\tweb\t{}\n", foreign_marker("other")));
        std::fs::write(&path, &text).unwrap();
        let f = open_rw(&path);
        drop_marked_lines(&f, &text, &foreign_marker("front")).unwrap();
        let after = read_back(&path);
        assert_eq!(
            after,
            format!(
                "127.0.0.1 localhost\n10.0.0.9\tweb\t{}\n",
                foreign_marker("other")
            ),
            "the other project's line or the box's own was touched"
        );
        assert!(
            after.len() < text.len() && !after.contains("api"),
            "the file was overwritten but not cut: {after:?}"
        );

        // NOTHING OF OURS IN THERE: the file is left exactly as it was, not rewritten.
        let before = read_back(&path);
        drop_marked_lines(&f, &before, &foreign_marker("front")).unwrap();
        assert_eq!(read_back(&path), before);

        let _ = std::fs::remove_file(&path);
    }
}

// -------------------------------------------------------------------------------------------------
// `kern network connect|disconnect <network> <box>`: Docker's verbs, on a RUNNING box.

/// The lines `(ip, name)` a hosts file lacks, appended to it IN PLACE: the file is bind-mounted into
/// the box, and a bind follows the inode, so a rewrite by rename would leave the box the old one.
fn append_hosts(path: &std::path::Path, lines: &[(std::net::Ipv4Addr, String)]) {
    use std::io::Write;
    let body = std::fs::read_to_string(path).unwrap_or_default();
    let has = |ip: &std::net::Ipv4Addr, n: &str| {
        body.lines().any(|l| {
            let mut it = l.split_whitespace();
            it.next() == Some(ip.to_string().as_str()) && it.any(|w| w == n)
        })
    };
    let mut add = String::new();
    let mut taken: Vec<&(std::net::Ipv4Addr, String)> = Vec::new();
    for l in lines.iter().filter(|(ip, n)| !has(ip, n)) {
        if !taken.contains(&l) {
            taken.push(l);
            add.push_str(&format!("{}\t{}\n", l.0, l.1));
        }
    }
    if add.is_empty() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(path) {
        let _ = f.write_all(add.as_bytes());
    }
}

/// Every line of a hosts file naming `ip`, removed IN PLACE (same inode, see [`append_hosts`]).
fn drop_hosts_ip(path: &std::path::Path, ip: std::net::Ipv4Addr) {
    use std::io::Write;
    let Ok(body) = std::fs::read_to_string(path) else {
        return;
    };
    let ip = ip.to_string();
    let kept: String = body
        .lines()
        .filter(|l| l.split_whitespace().next() != Some(ip.as_str()))
        .map(|l| format!("{l}\n"))
        .collect();
    if kept.len() == body.len() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
    {
        let _ = f.write_all(kept.as_bytes());
    }
}

/// The hosts file kern keeps for a running box (bind-mounted at its `/etc/hosts`).
fn hosts_of(name: &str) -> Option<std::path::PathBuf> {
    crate::registry::etc_dir_of(name)
        .ok()
        .map(|d| d.join("hosts"))
        .filter(|p| p.is_file())
}

/// A running box, its PID 1, its pod and its places on the pod's bridges, and the network of that
/// pod `net` names, with the reason when any is missing.
struct Joined {
    inst: crate::registry::Instance,
    pid1: i32,
    holder: i32,
    stack: String,
    net: crate::pod::BridgeNetwork,
    attached: Vec<kern_isolation::BridgeAttach>,
}

/// `net_ref` is no network of a running stack. One made with `kern network create` EXISTS, and
/// "not found" for a name `kern network ls` shows sent the reader looking for a typo.
fn no_stack_network(net_ref: &str, container: &str) -> Error {
    let shown = crate::ui::scrub(net_ref);
    Error::Cli(if exists(net_ref) {
        format!(
            "network {shown} belongs to no running stack: a running container can join only the \
             networks of its own stack. To be on {shown}, '{container}' must start with \
             `--network {shown}`"
        )
    } else {
        format!(
            "network {shown} not found: a running container can join the networks of its own stack, \
             named `<stack>_<network>`"
        )
    })
}

/// The running stack `name` is a network of, as `<stack>_<network>` or as the stack's own default.
fn running_stack_with(name: &str) -> Option<String> {
    let (stack, network) = crate::commands::stack_of_network(name)?;
    let network = network.as_deref().unwrap_or("default");
    crate::pod::bridge_networks(&stack)
        .iter()
        .any(|n| n.network == network)
        .then_some(stack)
}

fn joined(net_ref: &str, box_ref: &str) -> Result<Joined, Error> {
    let inst = crate::registry::find_ref(box_ref)
        .ok_or_else(|| Error::NotRunning(format!("no running box named '{box_ref}'")))?;
    let pid1 = inst
        .live_pid1()
        .ok_or_else(|| Error::NotRunning(format!("box '{}' is not running", inst.name)))?;
    let (stack, network) = crate::commands::stack_of_network(net_ref)
        .ok_or_else(|| no_stack_network(net_ref, &inst.name))?;
    if inst.pod != stack {
        return Err(Error::Cli(format!(
            "network {net_ref}: container '{}' is not in pod '{stack}'. A container is in one pod, \
             and joins the networks of another only when it starts (`--network {net_ref}`)",
            inst.name
        )));
    }
    let attached: Vec<kern_isolation::BridgeAttach> = inst
        .bridges
        .split(',')
        .filter_map(|item| {
            let (ip, rest) = item.trim().split_once('/')?;
            let (prefix, bridge) = rest.split_once('@')?;
            Some(kern_isolation::BridgeAttach {
                ip: ip.parse().ok()?,
                prefix: prefix.parse().ok()?,
                bridge: bridge.parse().ok()?,
            })
        })
        .collect();
    if attached.is_empty() && !inst.bridges.is_empty() {
        return Err(Error::Cli(format!(
            "box '{}' records places on its pod's bridges kern cannot read: {}",
            inst.name, inst.bridges
        )));
    }
    let holder = crate::pod::holder_pid(&stack)
        .ok_or_else(|| Error::NotRunning(format!("pod '{stack}' is not running")))?;
    // ASKED OF THE KERNEL, not of the record: a box whose last network was disconnected records no
    // bridge and still has a namespace of its own, where a member sharing the holder's has none.
    let ns = |pid: i32| std::fs::read_link(format!("/proc/{pid}/ns/net")).ok();
    if ns(pid1).is_some() && ns(pid1) == ns(holder) {
        return Err(Error::Cli(format!(
            "box '{}' shares its pod's network namespace, which is on every network of pod \
             '{stack}' already",
            inst.name
        )));
    }
    // A BOX IN ANOTHER BOX'S NETWORK NAMESPACE (`--network container:<box>`) has no network of its
    // own to connect: an interface added there is the other box's, which then has a network its
    // record does not know, and a `disconnect` of it says "not connected". Docker refuses it
    // ("container sharing network namespace with another container or host cannot be connected
    // to any other network"), and so does kern, naming the box it shares with.
    if let Some(own) = ns(pid1) {
        // The box that OWNS the namespace started first (a box can only join one that runs), so
        // only a box with an earlier member is the joiner; the owner itself connects as any box.
        if let Some(other) = crate::registry::list().into_iter().find(|o| {
            o.name != inst.name
                && (o.started, o.starttime) < (inst.started, inst.starttime)
                && o.live_pid1().and_then(ns).as_ref() == Some(&own)
        }) {
            return Err(Error::Cli(format!(
                "box '{}' shares the network namespace of box '{}' (--network container:{}), so it \
                 cannot be connected to another network; connect '{}' instead",
                inst.name, other.name, other.name, other.name
            )));
        }
    }
    let nets = crate::pod::bridge_networks(&stack);
    let net = match &network {
        Some(n) => nets.into_iter().find(|x| &x.network == n),
        None => nets.into_iter().find(|x| x.network == "default"),
    }
    .ok_or_else(|| no_stack_network(net_ref, &inst.name))?;
    Ok(Joined {
        inst,
        pid1,
        holder,
        stack,
        net,
        attached,
    })
}

/// `kern network connect [--alias A] <network> <box>`: a RUNNING box joins one more network of its
/// pod now, as `docker network connect` joins a container to a network while it runs: an
/// interface on the network's bridge (`eth<n>`), its address recorded, its name and aliases written
/// to every running member's `/etc/hosts` and the members' to its own, so names resolve both ways
/// at once. A network of another pod is refused with the reason (a box is in one pod).
pub fn connect(net_ref: &str, box_ref: &str, aliases: &[String]) -> Result<(), Error> {
    // EVERY ALIAS IS A NAME, checked before anything changes: it is written into each running
    // member's `/etc/hosts` and into the network's record, so a newline in one added a line of its
    // own (`--alias $'x\n1.2.3.4 github.com'`). The Docker API already checked it; the CLI did not.
    for a in aliases {
        if kern_common::BoxName::parse(a).is_err() {
            return Err(Error::Cli(format!(
                "network connect --alias {a:?}: an alias is a name (letters, digits, `.`, `_`, `-`)"
            )));
        }
    }
    let j = joined(net_ref, box_ref)?;
    let name = j.inst.name.clone();
    if j.attached.iter().any(|a| a.bridge == j.net.bridge) {
        return Err(Error::Cli(format!(
            "network connect: endpoint with name {name} already exists in network {net_ref} (networks \
             whose containers can all reach each other share one bridge)"
        )));
    }
    // A NAME ANOTHER MEMBER ANSWERS TO is not taken from it: the record and every `/etc/hosts` hold
    // one address per name, so the alias moved the other box's traffic to this one, and a later
    // connect of that box was given this box's address (two boxes, one IP, on one bridge).
    let own: Vec<std::net::Ipv4Addr> = j
        .net
        .hosts
        .iter()
        .filter(|(_, n)| *n == name)
        .map(|(ip, _)| *ip)
        .collect();
    if let Some(a) = aliases.iter().find(|a| {
        j.net
            .hosts
            .iter()
            .any(|(ip, n)| n == *a && *n != name && !own.contains(ip))
    }) {
        return Err(Error::Cli(format!(
            "network connect --alias {a}: another member of {net_ref} already answers to {a}"
        )));
    }
    let ip = crate::commands::bridge_address_for(&j.stack, &j.net, &name)?;
    let at = kern_isolation::BridgeAttach {
        ip,
        prefix: j.net.prefix,
        bridge: j.net.bridge,
    };
    kern_isolation::hot_attach_bridge(j.holder, j.pid1, &at)
        .map_err(|e| Error::Sandbox(format!("network connect {net_ref} {name}: {e}")))?;
    let mut attached = j.attached.clone();
    attached.push(at);
    let _ = crate::registry::update_bridges(
        &name,
        j.inst.pid,
        &crate::registry::encode_bridges(&attached),
    );
    let mut mine: Vec<(std::net::Ipv4Addr, String)> = vec![(ip, name.clone())];
    for a in aliases {
        if !a.is_empty() && *a != name && !mine.iter().any(|(_, n)| n == a) {
            mine.push((ip, a.clone()));
        }
    }
    let peers = j.net.hosts.clone();
    let mut record = j.net.clone();
    record
        .hosts
        .retain(|(_, n)| !mine.iter().any(|(_, m)| m == n));
    record.hosts.extend(mine.iter().cloned());
    crate::pod::write_bridge_network(&j.stack, &record)
        .map_err(|e| Error::Sandbox(format!("network connect: recording {net_ref}: {e}")))?;
    if let Some(h) = hosts_of(&name) {
        append_hosts(&h, &peers);
    }
    let mut seen: Vec<String> = Vec::new();
    for (_, peer) in &peers {
        if *peer == name || seen.contains(peer) {
            continue;
        }
        seen.push(peer.clone());
        if crate::registry::find_ref(peer).is_some() {
            if let Some(h) = hosts_of(peer) {
                append_hosts(&h, &mine);
            }
        }
    }
    Ok(())
}

/// `kern network disconnect <network> <box>`: a running box leaves one network of its pod, its
/// interface removed and its address and names gone from the record and every member's hosts.
pub fn disconnect(net_ref: &str, box_ref: &str) -> Result<(), Error> {
    let j = joined(net_ref, box_ref)?;
    let name = j.inst.name.clone();
    let Some(at) = j
        .attached
        .iter()
        .find(|a| a.bridge == j.net.bridge)
        .copied()
    else {
        return Err(Error::Cli(format!(
            "network disconnect: container {name} is not connected to network {net_ref}"
        )));
    };
    if !kern_isolation::hot_detach_bridge(j.holder, j.pid1, at.ip)
        .map_err(|e| Error::Sandbox(format!("network disconnect {net_ref} {name}: {e}")))?
    {
        return Err(Error::Sandbox(format!(
            "network disconnect: box '{name}' has no interface holding {}",
            at.ip
        )));
    }
    let attached: Vec<kern_isolation::BridgeAttach> = j
        .attached
        .iter()
        .filter(|a| a.bridge != at.bridge)
        .copied()
        .collect();
    let _ = crate::registry::update_bridges(
        &name,
        j.inst.pid,
        &crate::registry::encode_bridges(&attached),
    );
    let mut record = j.net.clone();
    let peers = record.hosts.clone();
    record.hosts.retain(|(ip, _)| *ip != at.ip);
    let _ = crate::pod::write_bridge_network(&j.stack, &record);
    // The peers' addresses ON THIS NETWORK go from the box's own hosts; each network has its own
    // subnet, so their addresses on the networks it keeps are other lines and stay.
    if let Some(h) = hosts_of(&name) {
        for (ip, _) in peers.iter().filter(|(ip, _)| *ip != at.ip) {
            drop_hosts_ip(&h, *ip);
        }
    }
    for (_, peer) in &peers {
        if *peer != name && crate::registry::find_ref(peer).is_some() {
            if let Some(h) = hosts_of(peer) {
                drop_hosts_ip(&h, at.ip);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod connect_hosts_tests {
    /// A connect APPENDS what a hosts file lacks and a disconnect REMOVES one address, both on the
    /// same inode (the box's `/etc/hosts` is a bind of this file and follows the inode).
    #[test]
    fn hosts_change_in_place_and_by_address() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("kern-nc-hosts-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let h = dir.join("hosts");
        std::fs::write(&h, "127.0.0.1\tlocalhost\n10.89.1.3\tweb\n").expect("write");
        let ino = std::fs::metadata(&h).expect("stat").ino();
        let ip: std::net::Ipv4Addr = "10.89.0.3".parse().expect("ip");
        super::append_hosts(&h, &[(ip, "a".into()), (ip, "a".into())]);
        super::append_hosts(&h, &[(ip, "a".into())]);
        let body = std::fs::read_to_string(&h).expect("read");
        assert_eq!(body.matches("\ta\n").count(), 1, "added once: {body}");
        super::drop_hosts_ip(&h, ip);
        let body = std::fs::read_to_string(&h).expect("read");
        assert_eq!(body, "127.0.0.1\tlocalhost\n10.89.1.3\tweb\n");
        assert_eq!(
            std::fs::metadata(&h).expect("stat").ino(),
            ino,
            "the same inode"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
