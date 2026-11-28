//! A YAML-lite parser for `docker-compose.yml` → kern [`ComposeBox`](super::ComposeBox)es.
//!
//! **Why hand-rolled.** The whole compose surface is dependency-free by design (like the TOML parser
//! and the OCI tar vetter). We parse the SUBSET of compose that real stacks use and **degrade the long
//! tail with a warning** rather than promise full compatibility - the honest "drop-in-with-degrade"
//! posture. A field we can't map is warned about and skipped (or reconstructed), never silently
//! mis-converted: a mis-converted field is worse than a skipped one because it *runs and lies*.
//!
//! **Security posture (this is semi-trusted input - a compose from a third-party repo).**
//!  * Never a panic on any input: only `char_indices`/byte-safe slicing, iterative (no recursion → no
//!    stack overflow on deep nesting), and a nesting cap. Property-fuzzed (see `crates/fuzz/`).
//!  * **Anchors and merge keys ARE expanded; the billion-laughs SHAPE is refused by form.** An alias
//!    used as a token inside an inline collection (`[*a]`, `{k: *a}`) is rejected outright, and that is
//!    exactly the construction a bomb needs (`&a [x,x]`, `&b [*a,*a]`, `&c [*b,*b]`…): measured, a
//!    ten-level bomb is refused in 3 ms at 6.7 MB RSS. What IS expanded is the useful subset - a
//!    block-style anchor, a merge key (`<<: *base`, `<<: [*a, *b]`), an alias as a whole value, an
//!    anchor on a scalar list item (`- &v ./data:/data`, reused as `- *v`) - and
//!    that expansion additionally spends from a node budget. An earlier version of this paragraph said
//!    anchors were never expanded at all, which was a stronger claim than the code makes and the wrong
//!    kind of claim to leave standing in a security note.
//!  * Every value is treated as a raw string - no numeric coercion, so YAML 1.1's sexagesimal trap
//!    (`22:22` → 1342) can't fire on a port.
//!  * `build:` `context`/`dockerfile` are paths the caller CONFINES under the compose dir (traversal).
//!
//! The grammar we accept: space-indented `key: value`, `- ` list items, inline `[…]`/`{…}`, `#`
//! comments, double/single quotes, **block scalars** (`|` keeps its line breaks, `>` folds them; both
//! are folded onto one logical line by `fold_multiline`), **block-style anchors and merge keys**
//! (`<<: *base`, `<<: [*a, *b]`), and an **alias used as a whole value**.
//!
//! ONE DELIBERATE LENIENCY, measured and left in place: an alias may appear BEFORE its anchor
//! (`<<: *base` above the `&base` that defines it). YAML requires the anchor first and a strict
//! reader refuses the document; this one collects every anchor before resolving, so a forward
//! reference resolves to what its author meant rather than being lost. Nothing is mis-converted and
//! nothing is silently dropped - the file is simply accepted where another runtime would refuse it,
//! which is the direction that costs the author an error elsewhere rather than a wrong box here.
//! Making it strict means either a line number on every node or a single ordered pass through the
//! resolver, and that is surgery on the one component in this crate that is property-fuzzed for
//! panic-freedom. Written down rather than changed on a whim.
//!
//! We REFUSE (with a clear error): tab indentation, type tags (`!!`), 2nd+ documents (`---`), a NUL
//! byte (U+0000) or a U+0001 anywhere in the file, and an **alias used as a token inside an inline
//! collection** (`[*a]`, `{k: *a}`) unless the line is a merge key. Each of those was verified against
//! this parser rather than assumed: an earlier version of this list named block scalars, anchors and
//! merge keys as refused, and all three are supported.

use super::{BuildDirective, ComposeBox, ABSENT_PROFILE_KINDS, PROFILE_KINDS};

/// Max indentation depth we track - a compose service tree is 3-4 deep; anything past this is refused
/// rather than parsed, bounding work and stack (we're iterative, but this caps pathological input).
/// What a compose file loses when kern ignores `networks:`, stated as a loss and not as a feature.
///
/// The line used to read "kern connects pod members by name (shared netns)". Every word of that is
/// true and it describes what the reader GAINS, so a reader who separated frontend from backend
/// concluded "convenient, they resolve each other" and moved on. What actually happened to their file
/// is the opposite, and it was MEASURED with a payload rather than a connection, because a connection
/// succeeding proves nothing about an arc:
///
/// * a service on `rete_a` read `TOKEN-BETA` off a service on `rete_b`. Docker refuses that; here the
///   two networks are one namespace, so segmentation put in the file to contain a compromised service
///   does not exist.
/// * a network marked `internal: true` reached `1.1.1.1:443` and `8.8.8.8:443` and resolved DNS,
///   exactly like an ordinary one - verified against a service on a normal network as the positive
///   control, and against the host, so "blocked" could not be a dead target. That is the declaration
///   people use to keep a database off the internet.
///
/// So the warning names both consequences and then names the tool kern actually has, because a
/// warning that leaves the reader without a remedy gets read once and skipped after that. Aliases are
/// mentioned in the same breath since they ARE honoured, and a reader who thinks nothing works would
/// rewrite a file that needs no rewriting.
const NETWORKS_IGNORED: &str = "'networks:' ignored - every service shares ONE namespace, so services you put on separate networks CAN reach each other. Names and aliases still resolve. Keep services that must not see each other in separate stacks, or run with --no-pod, where the memberships are enforced";

/// What `networks:` means under `--no-pod`, where it is NOT ignored.
///
/// The pod sentence is the exact opposite claim and would be FALSE here: without a pod each service
/// has its own namespace and reachability is built edge by edge, so two services with no network in
/// common get no relay and no hosts entry for each other. Saying "ignored" there would send a reader
/// to redesign a stack whose segmentation kern is already enforcing.
///
/// It names the DEFAULT rule too, because that is the half people get wrong: a service with no
/// `networks:` key is on the implicit `default` network, so it is segregated FROM the services that
/// name one. That is the Compose Specification's rule, NOT measured against a Docker daemon here
/// (none is installed on this host), and it surprises anyone who thinks an absent key means "all".
/// What `networks:` means on a bridge per network, where it is enforced by the topology itself.
const NETWORKS_BRIDGED: &str = "'networks:' is ENFORCED: each network is its own bridge and each \
     service is attached to the bridges of its networks and no other, so a service on no shared \
     network has neither a route to it nor its name. A service with no `networks:` key is on the \
     implicit `default` network, so it is separated from the services that name one";

const NETWORKS_SEGREGATED: &str =
    "'networks:' is ENFORCED under --no-pod: each service has its own \
     namespace and only services sharing a network get a peer relay, so a service on no shared \
     network does not resolve its name at all. A service with no `networks:` key \
     is on the implicit `default` network, so it is separated from the services that name one";

/// The `internal: true` half of the networks warning, said ONLY when it is true.
///
/// It cannot live in [`NETWORKS_IGNORED`] because it is not always a fact: when EVERY service in the
/// file is exclusively on internal networks, the driver creates the pod with no outbound and the key
/// IS honoured. Printing "does NOT block outbound" there would be the parser contradicting what the
/// run then does, which is worse than the silence this warning replaced.
const INTERNAL_NOT_APPLIED: &str = "a network is marked `internal: true` but at least one \
     service is not confined to internal networks, and kern gives the stack ONE namespace - so \
     outbound and DNS stay open for every service. Put the confined services in their own stack, \
     use --egress-allow, or run with --no-pod, where no service reaches the internet at all";

/// `internal: true` with a namespace per service, where it is ENFORCED and not merely satisfied.
///
/// THIS SENTENCE USED TO SAY THE OPPOSITE HALF AND WAS RIGHT AT THE TIME. Before kern attached a NAT
/// per box, NO service outside a pod had egress, so the key was satisfied for the services that
/// asked and over-applied to the ones that had not - and that over-application was the part worth
/// warning about. With a NAT per box the two cases separate, and the sentence had to follow:
/// MEASURED on one stack, one run, `web` on a public network reached `1.1.1.1:443` and resolved a
/// name, while `db` on the internal one held only `lo` and the same connect was refused.
///
/// WHAT IT IS WORTH SAYING NOW is that the boundary is real and where it does NOT reach: a service
/// with `restart:` is installed as a systemd unit, `up` never holds it at the gate, and there is no
/// instant at which a NAT can be attached to it - so it gets none, whether or not its networks are
/// internal. That is named at bring-up per service as well.
const INTERNAL_SATISFIED_BY_NO_POD: &str = "a network is marked `internal: true`, and with a \
     namespace per service kern ENFORCES it: a service whose networks are all internal gets no NAT \
     at all, so there is no route out of its namespace rather than a filter. Services on other \
     networks keep their egress. A service with `restart:` that SYSTEMD starts gets no NAT either \
     way - kern cannot hold a box the manager launches later; a pod member with `restart:` is \
     supervised in-process instead, so it does get one";

const MAX_DEPTH: usize = 32;
/// Total nodes an anchor/alias/merge expansion may materialize. Every aliased clone spends from this
/// budget; exhausting it is the billion-laughs defence (a `&a [*a,*a]`…`&z [*y,*y]` bomb blows the
/// budget long before it blows memory), so anchors are supported WITHOUT reintroducing the DoS the
/// old blanket refusal guarded against. A real compose's `x-*` templates spend a handful.
const MAX_ANCHOR_NODES: usize = 10_000;

/// Parse a compose YAML document into boxes. Warnings for the degraded long tail go to stderr; the
/// return is the mappable boxes (or a hard error for a malformed / unsupported-structural document).
///
/// `pub(crate)`: reached only through the crate's one public door, [`super::parse`] (which sniffs
/// YAML vs TOML first). The `yaml` module itself is private, so this was never externally reachable -
/// the narrower marker just says so.
/// Test-only shim: the pre-`.env` one-argument entry point, so the existing suite keeps exercising
/// `parse` exactly as callers without a project `.env` reach it.
#[cfg(test)]
fn parse(text: &str) -> Result<Vec<ComposeBox>, String> {
    parse_with_env(
        text,
        &crate::DotEnv::default(),
        true,
        crate::StackNet::Pod,
        None,
        false,
    )
}

/// The `--no-pod` counterpart of [`parse`], for tests that assert what segregation changes.
#[cfg(test)]
fn parse_no_pod(text: &str) -> Result<Vec<ComposeBox>, String> {
    parse_with_env(
        text,
        &crate::DotEnv::default(),
        true,
        crate::StackNet::PerService,
        None,
        false,
    )
}

thread_local! {
    /// How many services the last profile decision ON THIS THREAD skipped: what a caller that wires
    /// a stack needs besides the services it runs now, because a later `up --profile` adds them to
    /// the SAME stack. Per thread, so the parse and its reader (one `compose` command) see one
    /// decision, and parses on other threads (tests run in parallel) cannot change it.
    pub(crate) static PROFILE_SKIPPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Split a stack into the services that run and the ones an inactive profile keeps out.
///
/// Docker profiles: a service with a non-empty profile list is INACTIVE unless one of its profiles is
/// enabled via COMPOSE_PROFILES. A plain `up` starts only the profile-less services, so an inactive
/// one is SKIPPED (never started by accident), with a line saying how to enable it.
///
/// ⛔ ONE FUNCTION, CALLED ON WHATEVER STACK IS FINAL. The skip used to sit inside the per-file
/// parse, so with `-f base -f override` the BASE dropped its profile-gated service before the
/// override was read, and the override's restatement of it was then ADDED as a new service with no
/// image. MEASURED 2026-11-12 on two real projects that docker accepts: murtaza-nasir/maestro (`cli`
/// behind `profiles: [cli]`, its GPU override restating `cli` with only a reservation) and
/// perminder-klair/subwave (`tts-heavy`), both refused by kern with "has no `image:` ... (nothing
/// to run)" one line after saying the same service was skipped. Docker merges and THEN applies
/// profiles; a multi-file run now does the same, through this function and not a copy of it.
///
/// Returns the kept boxes, the skipped service names (so a `depends_on` pointing at one can be told
/// apart from a typo) and the PROFILE names that gated them, kept apart from the service names
/// because the error in [`finish_profiles`] must quote profiles: a reader who copies a service name
/// gets a `COMPOSE_PROFILES` that activates nothing.
pub(crate) fn split_inactive_profiles(
    boxes: Vec<ComposeBox>,
) -> (
    Vec<ComposeBox>,
    std::collections::HashSet<String>,
    std::collections::HashSet<String>,
) {
    let mut kept = Vec::with_capacity(boxes.len());
    let mut skipped = std::collections::HashSet::new();
    let mut inactive = std::collections::HashSet::new();
    for b in boxes {
        if !b.profiles.is_empty() && !any_profile_active(&b.profiles) {
            warn(&format!(
                "service '{}': skipped - profile(s) [{}] not active (set COMPOSE_PROFILES to enable)",
                b.name,
                b.profiles.join(", ")
            ));
            skipped.insert(b.name.clone());
            inactive.extend(b.profiles.iter().cloned());
            continue;
        }
        kept.push(b);
    }
    PROFILE_SKIPPED.with(|c| c.set(skipped.len()));
    (kept, skipped, inactive)
}

/// What a profile decision leaves to settle: the empty-stack error and the dependencies that now
/// point at a skipped service. Shared by the single-file parse and the multi-file merge for the same
/// reason [`split_inactive_profiles`] is.
pub(crate) fn finish_profiles(
    mut boxes: Vec<ComposeBox>,
    skipped_by_profile: &std::collections::HashSet<String>,
    inactive_profiles: &std::collections::HashSet<String>,
) -> Result<Vec<ComposeBox>, String> {
    if boxes.is_empty() {
        // Distinguish "the block has nothing in it" from "everything in it is behind an inactive
        // profile". Hoppscotch puts EVERY service behind one, so a plain run legitimately starts
        // nothing (Docker behaves identically) and kern answered "`services:` is empty" about a file
        // that defines ten of them. Correct outcome, wrong noun: the reader goes looking for a
        // missing block instead of setting COMPOSE_PROFILES.
        if !skipped_by_profile.is_empty() {
            // The names quoted here are the PROFILES to activate, not the services that were
            // skipped. It listed the services before, and told the reader to put them in
            // COMPOSE_PROFILES: following the message exactly activated nothing, because a service
            // name is not a profile name. Measured on a real file: the message suggested
            // `hoppscotch-backend`, which does nothing, where `backend` is what works.
            let mut profiles: Vec<&str> = inactive_profiles.iter().map(String::as_str).collect();
            profiles.sort_unstable();
            let mut services: Vec<&str> = skipped_by_profile.iter().map(String::as_str).collect();
            services.sort_unstable();
            // ⛔ SEVERAL PROFILES ARE CHOICES, NOT ONE VALUE. MEASURED 2026-11-12 on
            // NVIDIA-AI-Blueprints/nemotron-voice-agent: its 28 profiles are alternatives
            // (`generic-assistant`, `generic-assistant/server`, `.../single-gpu`), the line used to
            // print all 28 joined as the value to set, and setting exactly that was refused because two
            // alternatives publish the same host port. One profile at a time, kern and docker list the
            // same services. A remedy that fails when followed is not a remedy.
            return Err(if profiles.len() == 1 {
                format!(
                    "every service is behind an inactive profile: {} would run under \
                     COMPOSE_PROFILES={} (or `--profile {}`), and nothing runs without one",
                    services.join(", "),
                    profiles[0],
                    profiles[0]
                )
            } else {
                format!(
                    "every service is behind an inactive profile, so nothing runs without one. This \
                     file's {} profiles: {}. Choose with COMPOSE_PROFILES=<profile> (or `--profile \
                     <profile>`), and combine several with commas only when they are meant to run \
                     together: alternatives often publish the same port",
                    profiles.len(),
                    profiles.join(", ")
                )
            });
        }
        return Err("`services:` is empty".to_string());
    }
    // A `depends_on` toward a service that was dropped as profile-inactive must not fail the topo sort
    // with "unknown box". Docker treats a dependency on an inactive-profile service as an error only
    // when the dependent is itself active; here we DROP the dangling edge with a warning (the depended
    // service simply isn't part of this run). Only prune names that vanished - a truly unknown name
    // still errors later in `topo_order`.
    // The comment above said a truly unknown name "still errors later in topo_order". It did not:
    // this loop pruned EVERY absent name, so `topo_order` never saw the typo and the ordering the
    // file asked for vanished with one vague line that even suggested looking at profiles. A
    // dependency on a name that was never defined is a mistake in the file (Docker refuses it); a
    // dependency on a service this run skipped for a profile is not. Only the second gets pruned.
    let present: std::collections::HashSet<String> = boxes.iter().map(|b| b.name.clone()).collect();
    for b in boxes.iter_mut() {
        let mut dropped = 0usize;
        let mut prune = |list: &mut Vec<String>| {
            list.retain(|d| {
                if present.contains(d) {
                    return true;
                }
                if skipped_by_profile.contains(d) {
                    dropped += 1;
                    return false;
                }
                true // unknown: kept, so `topo_order` reports it by name
            });
        };
        prune(&mut b.depends_on);
        prune(&mut b.depends_healthy);
        prune(&mut b.depends_completed);
        if dropped > 0 {
            warn(&format!(
                "service '{}': {dropped} dependency/ies dropped - the target is skipped by an inactive profile in this run",
                b.name
            ));
        }
    }
    Ok(boxes)
}

#[cfg(test)]
pub(crate) fn parse_with_env(
    text: &str,
    dotenv: &crate::DotEnv,
    require_runnable: bool,
    net: crate::StackNet,
    dir: Option<&std::path::Path>,
    defer_profiles: bool,
) -> Result<Vec<ComposeBox>, String> {
    parse_with_env_rooted(
        text,
        dotenv,
        require_runnable,
        net,
        dir,
        defer_profiles,
        None,
    )
}

/// [`parse_with_env`] with the directory an `include:` may not leave, when the operator widened it
/// (`kern compose --project-root`); `None` keeps the document's own directory.
pub(crate) fn parse_with_env_rooted(
    text: &str,
    dotenv: &crate::DotEnv,
    require_runnable: bool,
    net: crate::StackNet,
    dir: Option<&std::path::Path>,
    defer_profiles: bool,
    root: Option<&std::path::Path>,
) -> Result<Vec<ComposeBox>, String> {
    parse_document(
        text,
        dotenv,
        require_runnable,
        net,
        dir,
        defer_profiles,
        &IncludeChain::top(root.or(dir)),
    )
}

/// The refusal for `${VAR:?...}` references that have no value, named once for every reader of a
/// file (the parse and `config`).
fn required_unset_error(missing: &[String]) -> String {
    format!(
            "{} required by this file with `${{VAR:?...}}` {} no value: {}. That form exists to STOP \
             the file being rendered without it - it is what a compose file writes for a password or \
             a token - so kern refuses rather than substituting an empty string. Set {} in your \
             shell or in the project `.env`.",
            if missing.len() == 1 {
                "a variable"
            } else {
                "variables"
            },
            if missing.len() == 1 { "has" } else { "have" },
            missing.join(", "),
            if missing.len() == 1 { "it" } else { "them" },
        )
}

/// THE FRONT END EVERY READER OF A FILE GOES THROUGH: multi-line folding, the structural
/// prescreen, the line parse, anchors, per-value interpolation of the parsed tree, `extends:` and
/// `!reset`. One
/// function, so `parse_document` (which builds the boxes) and [`document_val`] (which `config`
/// prints) read the same tree and cannot drift apart.
fn front_end(
    text: &str,
    dotenv: &crate::DotEnv,
    dir: Option<&std::path::Path>,
    interpolate: bool,
) -> Result<Node, String> {
    // Fold multi-line block scalars (`|`/`>`) and multi-line flow collections onto single logical lines
    // first, so the rest of the pipeline stays line-at-a-time (block-scalar bodies become opaque values).
    let folded = fold_multiline(text)?;

    // Refuse structural YAML we deliberately don't support, BEFORE any parsing - so a billion-laughs
    // or a tab-indented file fails fast with a clear reason, never reaches the line scanner.
    prescreen(&folded)?;

    // Interpolation is NOT done on this text: it runs on the parsed tree below, on every value
    // (ports, command, volumes, environment, build.args alike). See [`interpolate_tree`] for what
    // substituting into the text did to a value that looked like YAML.
    let text = folded.as_str();
    let mut lines = lex(text)?;
    rewrite_merge_tags(&mut lines, true);
    let mut root = build_tree(&lines)?;
    // Expand YAML anchors (`&x`), aliases (`*x`) and merge keys (`<<: *x`) - the common `x-*` template
    // DRY pattern real compose files use - under a hard node budget (billion-laughs-safe). After this,
    // the tree holds only concrete values.
    resolve_anchors(&mut root)?;
    // Interpolate `${VAR}` / `${VAR:-default}` in every VALUE, like Compose: after the anchors (an
    // alias copies the text written, and the copy is interpolated like the original), before
    // `extends:` (whose `file:` may itself be a `${VAR}`). Unset with no default -> empty + warn,
    // never a literal `${VAR}` left to confuse a downstream tool. `config --no-interpolate` reads the
    // file with its `${...}` as written.
    if interpolate {
        interpolate_tree(&mut root, dotenv);
    }
    // TAKEN, not read: draining here is what stops one document's missing variables being reported
    // against the next one parsed in this process. A mutation replacing the take with a clone leaves
    // the second parse refusing a variable its file never mentions, which the test pins.
    //
    // A separate clear on ENTRY was written first and then removed: nothing can run between the
    // interpolation and this line, so it was unreachable, and its comment claimed a failure mode the
    // control flow makes impossible. Defensive code whose justification is false is worse than none.
    let missing = one_entry_per_variable(take_required_unset());
    if !missing.is_empty() {
        return Err(required_unset_error(&missing));
    }
    // Resolve `extends:` (a service inheriting another service's fields) - a real Compose feature the
    // `x-`/anchor pattern doesn't cover, since it references another SERVICE by name. Same-file only.
    resolve_extends(&mut root, dir, dotenv)?;
    // `!reset` in THIS file, and the keys a LATER `-f` resets or overrides: see `merge_tag_keys`.
    drop_reset_keys(&mut root);
    Ok(root)
}

/// The file as a YAML value, after [`front_end`], for `config` to print (see `crate::canon`).
///
/// # Errors
///
/// What the front end refuses.
pub(crate) fn document_val(
    text: &str,
    dotenv: &crate::DotEnv,
    dir: Option<&std::path::Path>,
    interpolate: bool,
) -> Result<crate::canon::Val, String> {
    // A byte-order mark is not part of the first key: read as one, `\u{feff}name:` lost the
    // project's `name:`, as the other entry points already strip it.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // ONE READING PER FILE PER PROCESS: `config` asks Docker's check and its own rendering for the
    // same tree of the same file, and each reading cost ~12 us per line (MEASURED on the VPS).
    type Key = (
        String,
        Option<std::path::PathBuf>,
        bool,
        Vec<(String, String)>,
    );
    thread_local! {
        static READ: std::cell::RefCell<Vec<(Key, Result<crate::canon::Val, String>)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    let key: Key = (
        text.to_string(),
        dir.map(std::path::Path::to_path_buf),
        interpolate,
        dotenv.0.clone(),
    );
    // The interpolation also reads the process environment, which kern sets once before any file
    // is read; the crate's own tests change it between readings, so they read afresh.
    if let Some(hit) = READ.with(|r| {
        r.borrow()
            .iter()
            .find(|(k, _)| *k == key && !cfg!(test))
            .map(|(_, v)| v.clone())
    }) {
        return hit;
    }
    let read = document_val_uncached(text, dotenv, dir, interpolate);
    READ.with(|r| r.borrow_mut().push((key, read.clone())));
    read
}

fn document_val_uncached(
    text: &str,
    dotenv: &crate::DotEnv,
    dir: Option<&std::path::Path>,
    interpolate: bool,
) -> Result<crate::canon::Val, String> {
    // The front end's notes are the parse's to give, and the parse of the same file has given them;
    // `config` takes the tree only, so they are not printed twice.
    //
    // INTERPOLATED VALUE BY VALUE, AFTER THE PARSE, as compose-go does it, and not on the text:
    // a value an interpolation produced is a STRING whatever it reads as. MEASURED on Docker
    // Compose 5.3.1: `C: ${ALT:+alt}` with ALT unset is `C: ""`, where the text-level pass leaves
    // `C: ` and reads it as null; and the service hash (`config --hash`) follows the string.
    //
    // THE SAME INTERPOLATION AS THE BOXES, by construction: this used to interpolate here, value by
    // value, while the parse that builds the boxes substituted into the text, and the two disagreed
    // on a real file (`config` printed `V: 'a #b'` while the box got `V=a`). Both now read the tree
    // [`front_end`] interpolates, which refuses a missing `${VAR:?}` itself.
    SILENT_WARNINGS.with(|s| s.set(true));
    let root = front_end(text, dotenv, dir, interpolate);
    SILENT_WARNINGS.with(|s| s.set(false));
    Ok(node_val(&root?))
}

/// One parsed node as a [`crate::canon::Val`]: children are a mapping, items a sequence (each item a
/// scalar or the flow form `build_tree` renders a block item to), a scalar decoded by
/// [`scalar_str`] and marked quoted when it was quoted or a block scalar.
fn node_val(n: &Node) -> crate::canon::Val {
    use crate::canon::Val;
    if !n.children.is_empty() {
        return Val::Map(
            n.children
                .iter()
                .map(|(k, v)| (k.clone(), node_val(v)))
                .collect(),
        );
    }
    if !n.items.is_empty() {
        return Val::Seq(n.items.iter().map(|i| raw_val(i)).collect());
    }
    match &n.scalar {
        None => Val::Null,
        Some(s) => raw_val(s),
    }
}

/// A raw scalar or flow collection as kern's line parser keeps it.
fn raw_val(raw: &str) -> crate::canon::Val {
    use crate::canon::Val;
    let t = raw.trim();
    let block = t.contains(BLOCK_OPAQUE) || t.contains(BLOCK_NL);
    let t = t.strip_prefix("!!str").map_or(t, str::trim);
    let quoted = block || t.starts_with('"') || t.starts_with('\'');
    if !quoted && (t.starts_with('[') || t.starts_with('{')) {
        return Val::from_flow(&strip_unset_mark(t));
    }
    if !quoted && matches!(t, "" | "~" | "null" | "Null" | "NULL") {
        return Val::Null;
    }
    Val::Scalar(scalar_str(t), quoted)
}

/// [`parse_with_env`] with the `include:` chain it is being read under; the top-level document
/// starts one, and every included model is read through here with the chain extended.
#[allow(clippy::too_many_arguments)]
fn parse_document(
    text: &str,
    dotenv: &crate::DotEnv,
    require_runnable: bool,
    net: crate::StackNet,
    dir: Option<&std::path::Path>,
    defer_profiles: bool,
    chain: &IncludeChain,
) -> Result<Vec<ComposeBox>, String> {
    let root = front_end(text, dotenv, dir, true)?;

    // Top level must have `services:`. `volumes:`/`networks:`/`version:`/`name:` are recognized;
    // everything else at the top is warned and ignored.
    // Top-level `secrets:` definitions (`name -> file`) - collected first so a service's
    // `secrets: [name]` reference can be resolved to its file. Only the `file:`-backed form maps to
    // kern (`--secret <file>:<name>` → `/run/secrets/<name>`); `external:`/`environment:` secrets warn.
    let secret_files = collect_secret_files(&root);
    let secret_envs = collect_secret_envs(&root);
    let internal_networks = collect_internal_networks(&root);
    // WHICH NETWORKS THIS FILE DOES NOT OWN. The parser only collects them; the DRIVER decides what
    // to do, because the answer depends on state no parser can see - whether the network exists and
    // which boxes of other projects are on it right now. It used to warn here that kern had no such
    // thing, which is no longer true.
    let external_networks = collect_external_networks(&root);
    let network_subnets = collect_network_subnets(&root);
    // Collected first for the same reason as the secrets above: `volumes:` may sit below `services:`
    // in the file, and a service that mounts an external volume has to be marked whichever order the
    // two blocks appear in.
    let external_volumes = collect_external_volumes(&root)?;

    let mut boxes = Vec::new();

    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut have_services = false;
    let mut include_node: Option<Node> = None;
    for (key, node) in &root.children {
        match key.as_str() {
            "services" => {
                have_services = true;
                // THE SHAPE BEFORE THE CONTENTS, because a wrongly shaped block has no contents and
                // the emptiness check far below would then report the wrong noun.
                //
                // MEASURED, and it is why this exists: `services:` written as a LIST
                // (`- web`, `- db`) produced no children, fell through to the emptiness check, and
                // kern answered "`services:` is empty" about a file holding two entries. The reader
                // is told their block is missing when it is present and mis-shaped, which is the
                // commonest way a compose file is written wrong by hand.
                //
                // THE REFERENCE'S WORDING IS ADOPTED, measured on Docker 29.6.2 / compose v5.3.1,
                // which answers `services must be a mapping` for a list, for a scalar and for an
                // empty block alike. kern keeps its own, more specific sentence for the genuinely
                // empty mapping (see the emptiness check below), because that one names a different
                // repair; for the two mis-shaped cases there is nothing to add to Docker's words
                // except the shape actually found, so that is what is added.
                if !node.items.is_empty() {
                    return Err(format!(
                        "`services:` must be a mapping of service names to their definitions, and \
                         this one is a LIST of {} item(s). Write `services:` then `  <name>:` \
                         indented under it, not `  - <name>`",
                        node.items.len()
                    ));
                }
                if node.children.is_empty() {
                    // `{}` IS A MAPPING, an empty one, and it is how a file made of `include:`
                    // writes that it has no services of its own. MEASURED on docker compose v5.0.2:
                    // `include: [m.yml]` with `services: {}` runs `m`, and `services: {}` alone is
                    // accepted as an empty stack. It falls through to the emptiness check below.
                    let is_empty_flow_map = node
                        .scalar
                        .as_deref()
                        .is_some_and(|v| v.chars().filter(|c| !c.is_whitespace()).eq("{}".chars()));
                    if let Some(scalar) = node
                        .scalar
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty() && !is_empty_flow_map)
                    {
                        return Err(format!(
                            "`services:` must be a mapping of service names to their definitions, \
                             and this one is the value '{scalar}'"
                        ));
                    }
                }
                for (name, svc) in &node.children {
                    // A duplicate service key is a real authoring mistake (two blocks, same name) -
                    // reject it rather than launch two boxes with the same name (which then collide at
                    // start with an opaque "already running", or silently shadow). Docker's YAML parser
                    // rejects duplicate mapping keys too.
                    // O(1) membership, not a scan of everything parsed so far: the scan made the
                    // whole parse quadratic in the number of services (measured 3x per doubling in
                    // the tail, and a 60k-service file never finished).
                    if !seen_names.insert(name.clone()) {
                        return Err(format!("duplicate service '{name}'"));
                    }
                    let mut b = service_to_box(
                        name,
                        svc,
                        &ServiceCtx {
                            secret_files: &secret_files,
                            secret_envs: &secret_envs,
                            internal_networks: &internal_networks,
                            net,
                            dir,
                            dotenv,
                        },
                    )?;
                    // Every network this service joins that declares a subnet, in the service's
                    // order; the first of them is the one bridge's network.
                    b.net_subnets = b
                        .networks
                        .iter()
                        .filter_map(|n| {
                            network_subnets
                                .iter()
                                .find(|(name, _)| name == n)
                                .map(|(name, cidr)| (name.clone(), cidr.clone()))
                        })
                        .collect();
                    b.net_subnet = b.net_subnets.first().map(|(_, cidr)| cidr.clone());
                    // PROFILES ARE DECIDED AFTER THIS LOOP, by `split_inactive_profiles`, so a merge
                    // of several files can decide them on the MERGED stack instead. See that function.
                    boxes.push(b);
                }
            }
            "volumes" | "networks" | "version" | "name" | "configs" | "secrets" => {
                // `volumes:`/`secrets:` top-level are consumed elsewhere (volumes auto-created on `-v`
                // use; secrets pre-collected above). `networks:` is the one we actively warn about.
                if key == "networks" {
                    // `warn_once`: the same fact is also reachable from a per-service `networks:`,
                    // and a file with both would otherwise say it twice (plus once per service).
                    if let Some(n) = networks_note(net) {
                        warn_once(n);
                    }
                }
            }
            // `x-…` is the Compose Specification's EXTENSION mechanism, not an unknown key: it is
            // how the `x-common:` + anchors DRY idiom works, so warning about it means every file
            // using the most common pattern in the ecosystem gets a false alarm.
            other if other.starts_with("x-") => {}
            // READ AFTER THIS LOOP, once every own service is known, so a name an included model
            // also defines is refused rather than silently shadowed.
            "include" => include_node = Some(node.clone()),
            other if COMPOSE_SPEC_TOP_KEYS.contains(&other) => {
                warn(&format!("top-level '{other}:' ignored (unsupported)"))
            }
            other => return Err(not_a_compose_key("top level", other)),
        }
    }
    // A FILE THAT ONLY INCLUDES IS A FILE: the Specification allows a top-level document whose
    // services all come from `include:`.
    if !have_services && include_node.is_none() {
        return Err("no `services:` block found".to_string());
    }
    // THE INCLUDED MODELS JOIN HERE, before the profile decision, so their services are decided with
    // the rest, and after every own service is known, so a clash is refused by name. Compose refuses
    // it too: an included model is not overridden by the file that includes it (an override belongs
    // in the entry's own `path` list).
    let mut imported = match &include_node {
        Some(n) => load_includes(n, dir, net, chain)?,
        None => Vec::new(),
    };
    // A NAME THIS FILE SHARES WITH AN INCLUDED MODEL IS AN OVERRIDE OF IT. The Specification's text
    // says Compose reports an error; the reference implementation does not, and the reference is
    // what files are written against. MEASURED on docker compose 5.0.2: the including file's `x`
    // on top of the included `x` keeps the including file's image, the environment of both and the
    // included volume. So the included service is the base and this file's is merged onto it, in
    // this file's position, and its relative paths stay this project's (they are resolved late,
    // against the project, as an override's are).
    let mut combined: Vec<ComposeBox> = Vec::with_capacity(boxes.len() + imported.len());
    for own in boxes {
        match imported.iter().position(|i| i.name == own.name) {
            Some(pos) => {
                let mut base = imported.remove(pos);
                base.merge_from(own);
                combined.push(base);
            }
            None => combined.push(own),
        }
    }
    let imported_names: std::collections::HashSet<String> =
        imported.iter().map(|b| b.name.clone()).collect();
    combined.extend(imported);
    let boxes = combined;
    // THE PROFILE DECISION, once and here: after every service is read and before anything below
    // resolves one service's key against another (`volumes_from`, `network_mode: service:`), which
    // is exactly the set the old in-loop skip left them to see. Deferred entirely when the caller
    // is going to merge several files: Docker merges first and applies profiles to the result.
    let (kept, skipped_by_profile, inactive_profiles) = if defer_profiles {
        (boxes, Default::default(), Default::default())
    } else {
        split_inactive_profiles(boxes)
    };
    let mut boxes = kept;
    // `volumes_from:` RESOLVED AFTER THE LOOP, because the service it names may be defined below the
    // one that names it and a single-pass copy would then silently inherit nothing. Docker's `:ro`
    // suffix narrows every inherited entry rather than being dropped, and an entry that is already
    // read-only stays so: a copy may only ever be as permissive as its source.
    //
    // ONE LEVEL, NOT TRANSITIVE. Docker resolves chains; kern does not, and says so, because a chain
    // needs cycle detection and this parser has no case in a 259-file corpus that uses one. A
    // silently truncated chain would be worse than a named limit.
    let inherited: Vec<(usize, Vec<String>)> = boxes
        .iter()
        .enumerate()
        .filter(|(_, b)| !b.volumes_from.is_empty())
        .map(|(i, b)| {
            let mut add: Vec<String> = Vec::new();
            for entry in &b.volumes_from {
                let (svc, ro) = match entry.trim().split_once(':') {
                    Some((s, m)) => (s.trim(), m.trim().eq_ignore_ascii_case("ro")),
                    None => (entry.trim(), false),
                };
                match boxes.iter().find(|o| o.service == svc || o.name == svc) {
                    Some(src) => {
                        if !src.volumes_from.is_empty() {
                            warn(&format!(
                                "service '{}': 'volumes_from: {svc}' - '{svc}' itself inherits \
                                 volumes, and kern does not follow the chain: only what '{svc}' \
                                 declares directly is copied",
                                b.service_name()
                            ));
                        }
                        for v in &src.volumes {
                            let already_ro = v.ends_with(":ro");
                            add.push(if ro && !already_ro {
                                format!("{v}:ro")
                            } else {
                                v.clone()
                            });
                        }
                    }
                    None => warn(&format!(
                        "service '{}': 'volumes_from: {svc}' names no service in this file - ignored",
                        b.service_name()
                    )),
                }
            }
            (i, add)
        })
        .collect();
    for (i, add) in inherited {
        if let Some(b) = boxes.get_mut(i) {
            for v in add {
                if !b.volumes.contains(&v) {
                    b.volumes.push(v);
                }
            }
        }
    }
    // `network_mode: service:X` RESOLVED AFTER THE LOOP, for the reason `volumes_from` is: the
    // service it names may be written below the one that names it.
    //
    // WHAT IT RESOLVES INTO IS MEMBERSHIP. A container inside another's network namespace is on that
    // namespace's networks, so the sharer inherits the memberships of the service it names. Before
    // this it inherited nothing: a service with `network_mode:` has no `networks:` key of its own, so
    // it sat on the implicit `default` network while the service it named sat on another, and kern
    // read the pair as SEGREGATED - no relay, no hosts entry, no name resolution - in exactly the
    // file that asked the two to be one host.
    //
    // THE CHAIN IS FOLLOWED, unlike `volumes_from`, because it terminates in a single namespace and
    // truncating it would copy a membership that is itself a copy: `a` inside `b` inside `c` is one
    // namespace, `c`'s. The walk is bounded by the service count, so a file that points a service at
    // itself is reported instead of spinning.
    let shared = resolve_net_share(&boxes);
    for note in &shared.notes {
        warn(note);
    }
    for (i, nets) in shared.inherit {
        if let Some(b) = boxes.get_mut(i) {
            b.networks = nets;
            // THE SERVICE IT NAMES STARTS FIRST, as Docker compose orders it: a box joins a network
            // namespace that has to exist, so the named service is an implicit `depends_on`.
            if let Some(t) = b.net_share.clone() {
                if !b.depends_on.contains(&t) {
                    b.depends_on.push(t);
                }
            }
        }
    }
    // AFTER the `volumes_from` inheritance above: an inherited mount of an external volume is still a
    // mount of an external volume, and marking before this pass would miss exactly those.
    // THIS DOCUMENT'S declarations apply to THIS document's services. The own services are a
    // prefix (they were read before the imported ones were appended, and the profile split keeps
    // order); an included model was already marked against its own top-level declarations.
    let own_len = boxes
        .iter()
        .take_while(|b| !imported_names.contains(&b.name))
        .count();
    mark_external_volumes(&mut boxes[..own_len], &external_volumes);
    let drivers = collect_volume_drivers(&root)?;
    apply_volume_drivers(&mut boxes[..own_len], &drivers);
    let renamed = collect_renamed_volumes(&root)?;
    mark_renamed_volumes(&mut boxes[..own_len], &renamed);
    // AND THE EXTERNAL NETWORKS EACH SERVICE IS ON, which is the intersection of two blocks that may
    // appear in either order: the top-level `networks:` says which are external, each service's own
    // `networks:` says which it joined. Done here, after every service exists, for the same reason
    // the volume marking above is.
    //
    // A SERVICE THAT NAMES NO NETWORK IS ON `default` AND THEREFORE ON NO EXTERNAL ONE. That is not
    // a shortcut: `default` is a network the FILE owns, so a service that never opted in is not
    // published to other projects by omission. The compose specification says the same thing, and
    // the alternative - treating "no networks key" as "every network" - would put a database on a
    // proxy network because its author never wrote the key.
    if !external_networks.is_empty() {
        for b in &mut boxes[..own_len] {
            // AN UNION, NOT AN ASSIGNMENT: a service this file merged onto an included one already
            // carries the externals its own model declared. For any other service the list starts
            // empty, so the result is what the assignment gave.
            let mine: Vec<String> = b
                .networks
                .iter()
                .filter(|n| external_networks.iter().any(|e| e == *n))
                .cloned()
                .collect();
            for n in mine {
                if !b.external_networks.contains(&n) {
                    b.external_networks.push(n);
                }
            }
        }
    }
    // SAID AFTER THE LOOP, because it is a fact about the WHOLE file. `internal: true` is
    // all-or-nothing under one namespace: it is honoured when every service is confined to internal
    // networks, and dropped otherwise. Deciding it per service would print "not applied" on a file
    // where it IS applied, one line per service, which is the shape of a warning nobody reads.
    if !internal_networks.is_empty() {
        if let Some(note) = internal_note(net, super::stack_is_internal_only(&boxes)) {
            warn_once(note);
        }
    }
    let mut boxes = finish_profiles(boxes, &skipped_by_profile, &inactive_profiles)?;
    // A service must resolve to something runnable: an `image` (or a `build:` that produces one). Catch
    // it HERE with a precise message, not later as an opaque "need --rootfs or --image" from the box -
    // parity with the TOML parser's image/rootfs check.
    for b in &boxes {
        let has_image = b.image.as_deref().is_some_and(|s| !s.is_empty());
        let has_rootfs = b.rootfs.as_deref().is_some_and(|s| !s.is_empty());
        // Skipped for an OVERRIDE layer: it restates only what it changes, so "nothing to run" is
        // asserted on the MERGED stack instead (see `parse_override` / `validate_runnable`).
        if require_runnable && !has_image && !has_rootfs && b.build.is_none() {
            return Err(format!(
                "service '{}' has no `image:`, `rootfs:` or `build:` (nothing to run)",
                b.name
            ));
        }
    }
    // A LAYER THAT WILL BE MERGED DOES NOT DECIDE ITS GATES. MEASURED 2026-11-12 on usd-search:
    // `gpu-plugins.yml` restates siglip2-triton only to give it a GPU, with no healthcheck, and read
    // alone that layer concluded the service had none and degraded every `service_healthy` gate on
    // it for good, while docker, reading the merged model, honours them (the base layer has the
    // `test`). Like the profile decision, it is taken on the merged stack: `apply_profiles` for
    // several `-f` files, the including document for an included model.
    if !defer_profiles {
        degrade_orphan_health_gates(&mut boxes);
    }
    Ok(boxes)
}

/// Resolve `depends_healthy` edges that point at a box with NO `health_cmd` (typically because that
/// box's healthcheck wasn't convertible and we omitted it). Instead of letting `validate_conditions`
/// hard-abort the whole `up` with a message disconnected from the root cause, we DEGRADE the edge to a
/// plain `depends_on` (start-order) and warn ONCE with the causal chain - the honest drop-in-with-
/// degrade posture, and what the omit-healthcheck warning already promised. (Adversarial pass: the
/// parser must not promise a degrade it doesn't deliver.)
pub(crate) fn degrade_orphan_health_gates(boxes: &mut [ComposeBox]) {
    // Which service names lack a health command (so a `service_healthy` gate toward them is unsatisfiable).
    let no_health: std::collections::HashSet<String> = boxes
        .iter()
        .filter(|b| !b.has_health())
        .map(|b| b.name.clone())
        .collect();
    // WHICH TARGETS HAVE AN IMAGE, and therefore a `HEALTHCHECK` this parser cannot read. The
    // decision for those is DEFERRED, not taken: see `ComposeBox::degraded_health`.
    let has_image: std::collections::HashSet<String> = boxes
        .iter()
        .filter(|b| b.image.is_some())
        .map(|b| b.name.clone())
        .collect();
    for b in boxes.iter_mut() {
        let mut kept = Vec::new();
        for dep in std::mem::take(&mut b.depends_healthy) {
            if no_health.contains(&dep) {
                // A target with an image may still be healthy-gateable: its `HEALTHCHECK` lives in
                // the image config, which only a caller that can resolve images may read. Recorded
                // and left unwarned; the CLI restores the gate or reports it, with the facts.
                if !has_image.contains(&dep) {
                    warn(&format!(
                        "service '{}': dependency '{dep}' has no usable healthcheck → its `service_healthy` gate is degraded to start-order (depends_on); verify that's acceptable",
                        b.name
                    ));
                } else {
                    b.degraded_health.push(dep.clone());
                }
                if !b.depends_on.contains(&dep) {
                    b.depends_on.push(dep);
                }
            } else {
                kept.push(dep);
            }
        }
        b.depends_healthy = kept;
    }
}

/// True if any of a service's `profiles` is enabled via `COMPOSE_PROFILES` (comma/space-separated,
/// Docker's env). The special profile `*` enables all. No env / empty → nothing profiled is active.
fn any_profile_active(profiles: &[String]) -> bool {
    let active = std::env::var("COMPOSE_PROFILES").unwrap_or_default();
    if active.trim().is_empty() {
        return false;
    }
    let set: Vec<&str> = active
        .split([',', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if set.contains(&"*") {
        return true;
    }
    profiles.iter().any(|p| set.contains(&p.as_str()))
}

/// Private newline sentinel. A folded block scalar keeps its line breaks in a SINGLE-line value as
/// U+0001, decoded back to `\n` by [`scalar_str`]. This keeps block scalars inside the one-line-per-node
/// model without losing real newlines (the verbatim unquoting never expands a `\n` escape), and marks
/// a line as an opaque scalar so prescreen/lex don't scan its shell-script bytes as YAML structure.
const BLOCK_NL: char = '\u{1}';

/// Private marker for "a `${VAR}` with no default resolved to nothing", written by the interpolator
/// and erased by [`scalar_str`], so it never reaches a value.
///
/// It exists to keep two spellings apart that Docker treats differently and that interpolation
/// otherwise flattens into the same thing. MEASURED: `K:` and `K: ${UNSET}` both arrive at the
/// parser as `scalar: None`, and Docker passes the FIRST from the environment (omitting it when
/// nothing is bound) while setting the SECOND to the empty string. Sentry self-hosted needs both in
/// one file: `SENTRY_EVENT_RETENTION_DAYS:` must pick up its `.env` value, and a valueless key whose
/// name is bound nowhere must be absent, not empty - passed as empty, its config dies on
/// `value[0]` with `IndexError: string index out of range`.
const UNSET_MARK: char = '\u{2}';

/// Leads every value that came from a block scalar (`|`, `>`), and is erased by [`scalar_str`]: the
/// value is OPAQUE text, so nothing may read YAML structure out of it.
///
/// ⛔ A BLOCK OPENING A LIST ITEM WAS READ AS A MAPPING when its text held a `: `. The body is folded
/// onto the `- ` line, and the item reader then took the first `: ` in the SCRIPT for a key. MEASURED
/// against Docker Compose: `- |` with `echo A` and `echo key: value` ran only `echo key: value` (and
/// a comment line `# note: x` dropped the lines above it); a Python `-c` block with
/// `# ... minimal: use TCP` reached the interpreter as `{import os, ...` and died on `SyntaxError`,
/// where Docker ran it. [`BLOCK_NL`] could not be the mark: a one-line `|-` block has no line break.
const BLOCK_OPAQUE: char = '\u{3}';

/// Fold the multi-line YAML the line scanner can't span, before prescreen/lex:
///  * BLOCK SCALARS - `key: |`/`>` and the list form `- |`/`- >` (with `-`/`+`/indent indicators): the
///    indented body becomes ONE value; `|` (literal) keeps line breaks as [`BLOCK_NL`], `>` (folded)
///    joins with spaces; trailing blank lines are clipped. Comments inside the body are LITERAL (a `#`
///    in a shell script is kept), so the body lines are taken raw.
///  * MULTI-LINE FLOW - `key: [ … ]` / `{ … }` (or `- [ … ]`) spanning lines: joined onto one line.
///
/// Each consumed line is emitted BLANK so downstream error line numbers stay exact.
fn fold_multiline(text: &str) -> Result<String, String> {
    if text.contains(BLOCK_NL) {
        return Err("control character U+0001 is not allowed in a compose file".into());
    }
    if text.contains(BLOCK_OPAQUE) {
        return Err("control character U+0003 is not allowed in a compose file".into());
    }
    // U+0000 is refused for a different reason than U+0001, which is only barred because it is the
    // sentinel above. Every consumer of a compose value downstream is a C string or a path, so a NUL
    // is either truncated silently or rejected far from the file that carries it. It was measured
    // reaching an image name intact and printing raw to the terminal. Refused here, at the same door.
    if text.contains('\0') {
        return Err("NUL byte (U+0000) is not allowed in a compose file".into());
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let raw = lines[i];
        let code = split_at_comment(raw).0;
        let indent = code.len() - code.trim_start_matches(' ').len();

        // Block scalar: gather the indented body (raw - comments literal) until a dedent.
        if let Some((prefix, folded, chomp)) = block_intro(code) {
            let mut body: Vec<String> = Vec::new();
            let mut base: Option<usize> = None;
            let mut j = i + 1;
            while j < lines.len() {
                let l = lines[j];
                if l.trim().is_empty() {
                    body.push(String::new());
                    j += 1;
                    continue;
                }
                let li = l.len() - l.trim_start_matches(' ').len();
                if li <= indent {
                    break;
                }
                let b = *base.get_or_insert(li);
                body.push(l[b.min(l.len())..].to_string());
                j += 1;
            }
            // COUNT the trailing blank lines before dropping them: the chomping indicator decides how
            // many come back. Dropping them all unconditionally is what made `|`, `|-` and `|+`
            // indistinguishable.
            let mut trailing_blanks = 0usize;
            while body.last().is_some_and(String::is_empty) {
                body.pop();
                trailing_blanks += 1;
            }
            // FOLDING IS PER LINE BREAK, not one separator for the whole body. In a `>` scalar a
            // break folds to a space only BETWEEN two lines that are both at the block's own
            // indentation and both non-empty; a break next to a MORE-INDENTED line, or next to a
            // blank one, is kept. Joining everything with spaces was measured to turn
            // `alp / <2 spaces>ine / fine` into `alp   ine fine`, one line where YAML says three:
            // a more-indented run inside a folded scalar is exactly how a shell snippet or a
            // formatted paragraph is embedded, and flattening it changes the text a service emits.
            //
            // The extra indentation is still IN the stored line (only the base indent was stripped
            // above), so "more indented" is "starts with a space" and needs no second pass.
            let joined = if folded {
                let mut acc =
                    String::with_capacity(body.iter().map(String::len).sum::<usize>() + body.len());
                for (idx, line) in body.iter().enumerate() {
                    if idx > 0 {
                        let prev = &body[idx - 1];
                        let keep_break = line.starts_with(' ')
                            || prev.starts_with(' ')
                            || line.is_empty()
                            || prev.is_empty();
                        acc.push(if keep_break { BLOCK_NL } else { ' ' });
                    }
                    acc.push_str(line);
                }
                acc
            } else {
                body.join(&BLOCK_NL.to_string())
            };
            // THE TRAILING BREAKS THE INDICATOR ASKED FOR. `-` none, default exactly one, `+` every
            // one that was there. An empty body gets none whatever the indicator says: there is no
            // content for a break to follow.
            let tail = if joined.is_empty() {
                0
            } else {
                match chomp {
                    Chomp::Strip => 0,
                    Chomp::Clip => 1,
                    Chomp::Keep => 1 + trailing_blanks,
                }
            };
            let mut value = joined;
            for _ in 0..tail {
                value.push(BLOCK_NL);
            }
            out.push(format!("{prefix}{BLOCK_OPAQUE}{value}"));
            for _ in (i + 1)..j {
                out.push(String::new());
            }
            i = j;
            continue;
        }

        // Multi-line flow collection on the SAME line: join until the brackets balance.
        if let Some((prefix, first)) = flow_intro(code) {
            let mut acc = first;
            let mut j = i;
            while !brackets_balanced(acc.trim()) && j + 1 < lines.len() {
                j += 1;
                acc.push(' ');
                acc.push_str(split_at_comment(lines[j]).0.trim());
            }
            out.push(format!("{prefix}{acc}"));
            for _ in (i + 1)..=j {
                out.push(String::new());
            }
            i = j + 1;
            continue;
        }

        // A bare `key:` whose value is a FLOW collection on the FOLLOWING line(s) - `command:` then an
        // indented `["postgres"]`. Fold it up (only a pure flow value with no top-level `:`, so a real
        // nested mapping/sequence is untouched).
        if let Some(prefix) = key_only(code) {
            let mut k = i + 1;
            while k < lines.len() && lines[k].trim().is_empty() {
                k += 1;
            }
            if let Some(nl) = lines.get(k) {
                let nc = split_at_comment(nl).0;
                let ni = nc.len() - nc.trim_start_matches(' ').len();
                let nv = nc.trim();
                // A SEQUENCE ENTRY IS NOT A VALUE TO FOLD UP. `ports:` followed by `- "80:80"`
                // is a block sequence, and folding it would produce `ports: - "80:80"`, which is a
                // plain scalar starting with a dash. `colon_index` is quote-aware, so `- "80:80"`
                // has no top-level colon and would have slipped past the guard below on its own.
                let is_seq = nv == "-" || nv.starts_with("- ") || nv.starts_with("-\t");
                let is_flow_open = nv.starts_with('[') || nv.starts_with('{');
                // A SCALAR on the following line is a value too, not only a flow collection. YAML
                // lets a mapping value start on the line after its key, and three shapes of that
                // reached this parser as `expected key: value` in a 240-file corpus of real compose
                // files: `postgres-data:` then `null` (with a blank line between), `args:` then the
                // bare alias `*appArgs`, and `ARGUMENTS:` then a double-quoted string spanning two
                // lines. All three are what PyYAML reads as one mapping entry.
                //
                // The guards are the ones the flow branch already needed, for the same reason: more
                // indented than the key (or it belongs to something else), no top-level colon (or it
                // is a nested mapping key, and an indentation typo must still fail loudly), not a
                // block scalar intro (`|`/`>` are handled above), and not a sequence entry.
                let is_scalar_value =
                    !is_seq && !is_flow_open && !nv.is_empty() && block_intro(nc).is_none();
                if ni > indent && (is_flow_open || is_scalar_value) && colon_index(nc).is_none() {
                    let mut acc = nv.to_string();
                    let mut j = k;
                    // Flow collections close on brackets; a quoted scalar closes on its quote. Both
                    // fold the line break to a space, which is what YAML does.
                    let unclosed = |v: &str| {
                        if is_flow_open {
                            !brackets_balanced(v)
                        } else {
                            has_unterminated_quote(v)
                        }
                    };
                    while unclosed(acc.trim()) && j + 1 < lines.len() {
                        j += 1;
                        acc.push(' ');
                        acc.push_str(split_at_comment(lines[j]).0.trim());
                    }
                    out.push(format!("{prefix}{acc}"));
                    for _ in (i + 1)..=j {
                        out.push(String::new());
                    }
                    i = j + 1;
                    continue;
                }
            }
        }

        // PLAIN multi-line scalar: `command: echo uno` continued by MORE-indented lines. Legal YAML
        // and the one multi-line form kern used to refuse outright ("expected `key: value`").
        //
        // A continuation line must NOT contain a top-level `: ` - in block context YAML forbids that
        // inside a plain scalar precisely because it is ambiguous with a mapping. Keeping that guard
        // means an over-indented KEY still fails loudly (an indentation typo cannot be swallowed into
        // the previous value), while genuine prose/command continuations fold. A `- ` line is a
        // sequence entry and also stops the fold.
        // A SEQUENCE ENTRY folds the same way, and used not to. The branch below only fired on a
        // `key: value` line, so `- EMAIL_BODY_TEXT="Im Anhang ...` continued on the next line died as
        // `expected key: value`. `flow_intro` already handles a `- ` entry whose value OPENS with a
        // quote; this one opens the quote in the MIDDLE (`KEY="text`), which YAML reads as a plain
        // scalar where the quote is an ordinary character, and plain scalars fold. Measured on
        // `emysliwietz/latex-email-daemon` from the corpus.
        let fold_value = match colon_index(code) {
            Some(ci) => Some(code[ci + 1..].trim()),
            None => code
                .trim_start()
                .strip_prefix("- ")
                .map(str::trim)
                .filter(|v| !v.is_empty()),
        };
        if let Some(value) = fold_value {
            let is_block = block_intro(code).is_some();
            let is_flow = value.starts_with('[') || value.starts_with('{');
            if !value.is_empty() && !is_block && !is_flow {
                let mut acc = String::new();
                let mut j = i;
                while j + 1 < lines.len() {
                    let nl = lines[j + 1];
                    if nl.trim().is_empty() {
                        break;
                    }
                    let nc = split_at_comment(nl).0;
                    let ni = nc.len() - nc.trim_start_matches(' ').len();
                    let nt = nc.trim();
                    // `- ` AND A BARE `-`, NOT ANY LEADING DASH. A block sequence entry is a dash
                    // followed by whitespace, or a dash alone on the line; `--source`, `-drive` and
                    // `-netdev` are plain scalars and YAML folds them. Breaking on the first `-`
                    // character refused exactly the continuations that carry command-line flags,
                    // which is the form every long `command:` and every QEMU argument list takes -
                    // the compose files complex enough to be worth proving kern handles.
                    //
                    // MEASURED against PyYAML on the case from `adrianursu/s7pot`: a real parser
                    // reads `command: python3 x.py` + `--source a.json` + `--output b.ndjson` as one
                    // scalar, kern answered `expected key: value` at the first continuation. Six
                    // files of a 240-compose corpus died here.
                    //
                    // AND THE COMMENT ABOVE ALREADY SAID `- `, WITH THE SPACE. The intent was written
                    // down correctly and the code did not implement it, which is why re-reading this
                    // function never found the defect: the prose and the predicate disagreed, and the
                    // prose is what a reader checks.
                    let is_seq_entry = nt == "-" || nt.starts_with("- ") || nt.starts_with("-\t");
                    if ni <= indent
                        || is_seq_entry
                        || colon_index(nc).is_some()
                        || block_intro(nc).is_some()
                    {
                        break;
                    }
                    acc.push(' ');
                    acc.push_str(nt);
                    j += 1;
                }
                if j > i {
                    out.push(format!("{}{acc}", raw.trim_end()));
                    for _ in (i + 1)..=j {
                        out.push(String::new());
                    }
                    i = j + 1;
                    continue;
                }
            }
        }

        out.push(raw.to_string());
        i += 1;
    }
    Ok(out.join("\n"))
}

/// A block-scalar introducer → (line prefix up to & including the `key:`/`- ` marker, is-folded `>`).
/// What a block scalar does with the line breaks at its END.
///
/// The indicator was PARSED AND DISCARDED: `|`, `|-` and `|+` all produced the same value, so an
/// author who wrote `+` on purpose got `-` behaviour and nothing said so. MEASURED on an
/// `environment` value of `ab`: all three yielded 2 bytes, where YAML says 3, 2 and 4.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Chomp {
    /// Default: exactly one trailing line break is kept.
    Clip,
    /// `-`: no trailing line break.
    Strip,
    /// `+`: every trailing line break is kept.
    Keep,
}

fn block_intro(code: &str) -> Option<(String, bool, Chomp)> {
    let indicator = |v: &str| -> Option<(bool, Chomp)> {
        let mut c = v.chars();
        let folded = match c.next()? {
            '|' => false,
            '>' => true,
            _ => return None,
        };
        // The rest is the (optional) chomping indicator and an explicit indentation digit, in either
        // order per the spec. The digit is read and ignored, as before: this parser derives the block
        // indentation from the first body line, which is what every real compose file relies on.
        let mut chomp = Chomp::Clip;
        for ch in c {
            match ch {
                '-' => chomp = Chomp::Strip,
                '+' => chomp = Chomp::Keep,
                d if d.is_ascii_digit() => {}
                _ => return None,
            }
        }
        Some((folded, chomp))
    };
    // A TAG MAY SIT BEFORE THE INDICATOR (`command: !!str |`). The tag is stripped for the scan and
    // kept out of the folded value, exactly as it is for a plain scalar; see `without_str_tag`.
    fn after_tag(v: &str) -> &str {
        without_str_tag(v).unwrap_or(v)
    }
    if let Some(ci) = colon_index(code) {
        if let Some((f, ch)) = indicator(after_tag(code[ci + 1..].trim())) {
            return Some((format!("{}: ", &code[..ci]), f, ch));
        }
    }
    let trimmed = code.trim_start();
    let indent = &code[..code.len() - trimmed.len()];
    if let Some(rest) = trimmed.strip_prefix("- ") {
        if let Some((f, ch)) = indicator(after_tag(rest.trim())) {
            return Some((format!("{indent}- "), f, ch));
        }
    }
    None
}

/// A bare `key:` (no inline value) → its `"key: "` prefix, for folding a following-line value onto it.
fn key_only(code: &str) -> Option<String> {
    let ci = colon_index(code)?;
    code[ci + 1..]
        .trim()
        .is_empty()
        .then(|| format!("{}: ", &code[..ci]))
}

/// A value that spans lines: a flow collection `[`/`{` unbalanced on its line, OR a quoted string whose
/// closing quote is on a later line (YAML folds the break to a space). → (prefix, opening fragment).
fn flow_intro(code: &str) -> Option<(String, String)> {
    let opens = |v: &str| {
        ((v.starts_with('[') || v.starts_with('{')) && !brackets_balanced(v))
            || ((v.starts_with('"') || v.starts_with('\'')) && has_unterminated_quote(v))
    };
    if let Some(ci) = colon_index(code) {
        let v = code[ci + 1..].trim();
        if opens(v) {
            return Some((format!("{}: ", &code[..ci]), v.to_string()));
        }
    }
    let trimmed = code.trim_start();
    let indent = &code[..code.len() - trimmed.len()];
    if let Some(rest) = trimmed.strip_prefix("- ") {
        let v = rest.trim();
        if opens(v) {
            return Some((format!("{indent}- "), v.to_string()));
        }
    }
    None
}

/// Reject structural YAML we don't support, up front, with a precise reason. This is the billion-laughs
/// / tab-indent / multi-doc guard - cheaper and safer than parsing-then-detecting.
/// Is this value introduced by the `!!str` tag, as a whole token?
///
/// `!!str` is the one explicit type tag this parser accepts, and refusing it was refusing a file
/// whose semantics it already implements: every value here is carried as a RAW STRING and coerced by
/// whoever consumes it, never by the parser, so "read this scalar as a string" asks for exactly what
/// already happens. Every other `!!` still fails - `!!float`, `!!int`, `!!binary` request a
/// conversion nothing here performs, and accepting one would mean accepting a file and then doing
/// something else with it.
///
/// A WHOLE TOKEN, not a prefix: `!!strange` is not `!!str`, and treating it as one would silently
/// swallow a tag kern cannot honour.
fn is_str_tag(v: &str) -> bool {
    without_str_tag(v).is_some()
}

/// The value with a leading `!!str` removed, or `None` when there is no such tag.
///
/// THE SAME TOKEN RULE AS [`is_str_tag`], in one function, because a second reader appeared: a block
/// scalar may carry the tag before its indicator (`command: !!str |`), and the indicator scan has to
/// look PAST the tag to find the `|`. Written as its own `strip_prefix` at that call site, the two
/// would have been free to disagree about what counts as the tag.
///
/// MEASURED DEFECT THIS EXISTS TO FIX: `command: !!str |` with a body was not folded at all, because
/// the scan required the value to BEGIN with `|`. The literal `|` then survived into the value, and
/// the service tried to execute a program called `|`. It was invisible while a string command was
/// wrapped in `sh -c`, where it merely became a shell syntax error at run time.
fn without_str_tag(v: &str) -> Option<&str> {
    let rest = v.strip_prefix("!!str")?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then(|| rest.trim_start())
}

/// The refusal for `!!str` applied to a list or a map, in one place because two call sites reach it
/// from opposite directions: the flow forms (`!!str [a, b]`, `!!str {a: b}`) are visible on the tag's
/// own line, the block form is only visible on the line AFTER it.
///
/// The message names the node kind rather than the tag, because the tag is not the mistake - `!!str`
/// over a scalar is accepted. Removing it is the fix in every case, so the message says so.
fn str_tag_on_collection(ln: usize) -> String {
    format!("line {ln}: `!!str` applies to a list/map (it can only tag a scalar); remove the tag")
}

fn prescreen(text: &str) -> Result<(), String> {
    let mut seen_content = false; // has a real (non-comment, non-marker) line appeared yet?
                                  // A `key: !!str` with NOTHING after the tag, remembered as (line number, indent width) until the
                                  // next content line tells us what the tag was actually applied to. `key: !!str` alone is an empty
                                  // string and legal; `key: !!str` followed by a deeper-indented block collection applies the tag to
                                  // a sequence or a map, which is not a scalar and not something this parser can honour. Only the
                                  // NEXT line distinguishes the two, so the decision has to wait for it. See `str_tag_on_collection`.
    let mut bare_str_tag: Option<(usize, usize)> = None;
    for (i, raw) in text.lines().enumerate() {
        let ln = i + 1;
        // Strip a trailing comment for this scan (a `#` inside quotes is handled by the lexer; here we
        // only need to catch structural markers, and those never live inside quotes in a real compose).
        let line = strip_comment_rough(raw);
        let t = line.trim_start();
        if t.is_empty() {
            continue;
        }
        // Tab INDENTATION is invalid YAML and a classic parser trap - refuse rather than guess. Only
        // the indentation, though: a tab is an ordinary character everywhere else, and the previous
        // rule ("this line has leading spaces AND contains a tab anywhere") refused
        // `image:<TAB>alpine`, which is valid, with a message that pointed at the indentation. A
        // script pasted into a block scalar is full of tabs and would have been refused for the same
        // reason. Measured before the fix: `image:\talpine` answered "line 3: tab indentation not
        // supported".
        let indent = &line[..line.len() - line.trim_start().len()];
        if indent.contains('\t') {
            return Err(format!(
                "line {ln}: tab indentation not supported (use spaces)"
            ));
        }
        // Resolve a `!!str` left pending by the previous line: if THIS line is nested under that key,
        // the tag sits on a block collection, not on a scalar. Deeper indentation is the test, and it
        // holds for both shapes a block collection can take (`  - a` and `  a: b`). A line at the same
        // indent or shallower ends the key, which means the tag was on an empty scalar - legal, and
        // what every YAML reader makes of `key: !!str` with nothing after it.
        if let Some((tag_ln, tag_indent)) = bare_str_tag.take() {
            if indent.len() > tag_indent {
                return Err(str_tag_on_collection(tag_ln));
            }
        }
        // A `---`/`...` marker: a LEADING one (only comments/blanks before it - as a licensed header
        // like Apache Airflow's produces) is a document-start and fine; one AFTER real content begins a
        // SECOND document, which we don't read.
        if t == "---" || t == "..." {
            if !seen_content {
                continue;
            }
            return Err(format!(
                "line {ln}: multi-document YAML not supported (kern reads one compose per file)"
            ));
        }
        seen_content = true;
        // A folded block scalar (`fold_multiline` marked it with U+0001) is an OPAQUE value - its bytes
        // are shell-script text, not YAML structure. Skip every value-scanning check for it.
        if line.contains(BLOCK_NL) || line.contains(BLOCK_OPAQUE) {
            continue;
        }
        // Block-level anchors (`key: &c`), aliases (`key: *c`) and merge keys (`<<: *c` / `<<: [*a,*b]`)
        // ARE supported - `resolve_anchors` expands them after the tree is built, under a hard node
        // budget (`MAX_ANCHOR_NODES`) that defuses the billion-laughs bomb the old refusal guarded
        // against. Only anchors/aliases nested INSIDE a flow collection (`[*x]`, `{k: *x}`) remain
        // unsupported - `line_has_inline_anchor` below still refuses those.
        if let Some(v) = value_after_colon(line) {
            let vt = v.trim();
            if vt == "|"
                || vt == ">"
                || vt.starts_with("|-")
                || vt.starts_with(">-")
                || vt.starts_with("|+")
                || vt.starts_with(">+")
            {
                return Err(format!(
                    "line {ln}: block scalars (`|`/`>`) not supported (use a single-line value)"
                ));
            }
        }
        // An anchor/alias as a TOKEN inside an inline collection - `[*x]`, `[a, *x]`, `{k: *x}`. An alias
        // nested inside `[…]`/`{…}` would otherwise reach the box as the literal `*x`. EXCEPTION: a merge
        // key with an alias-LIST value (`<<: [*a, *b]`, and the `<< :` spacing) is the standard way to
        // merge several templates - `resolve_anchors` expands it, so it's allowed. Everything else with
        // an aliased flow token is refused.
        // Flow collections nested past the reader's depth are refused here, by name: the reader
        // stops at `FLOW_MAX_DEPTH` and has no error path to say so. This runs on the FOLDED text,
        // where a flow value split over lines is already one line.
        if flow_depth(line) > crate::canon::FLOW_MAX_DEPTH {
            return Err(format!(
                "line {ln}: a flow collection (`[...]`/`{{...}}`) nested deeper than {} levels",
                crate::canon::FLOW_MAX_DEPTH
            ));
        }
        let is_merge_line = colon_index(line).map(|ci| line[..ci].trim()) == Some("<<");
        if !is_merge_line && line_has_inline_anchor(line) && !flow_map_of_whole_aliases(line) {
            return Err(format!(
                "line {ln}: an anchor or alias INSIDE a flow collection (`[*x]`, `{{k: *x}}`) is \
                 not expanded. Block-level anchors, aliases and merge keys are: write `<<: *x`, or \
                 the sequence as block items. If this line has no anchor in it, look for an \
                 unclosed `[` or `{{` earlier in the value: it makes a later `&` or `*` read as one"
            ));
        }
        // Explicit type tags (`!!str`, `!!float`, …) - refuse ONLY when the tag is at value position
        // (right after `key:`), not when `!!` appears inside a value's text (a `WARNING!!!` in a shell
        // command, an image tag, …), which is a plain scalar and perfectly fine.
        //
        // `!!str` IS THE EXCEPTION, and refusing it was refusing a file whose semantics this parser
        // already implements. Every value here is carried as a raw string and coerced by whoever
        // consumes it, never by the parser, so "read this scalar as a string" is a request for what
        // already happens. The tag is stripped and the value parsed as usual; every OTHER `!!` still
        // fails, because `!!float`, `!!int`, `!!binary` and friends ask for a conversion nothing here
        // performs, and accepting them would mean accepting a file and doing something else with it.
        //
        // And `!!str` is honoured only over a SCALAR, which is the only node a "read this as a string"
        // request means anything for. Over a collection it was accepted and then quietly meant
        // something else - the exact outcome this paragraph says it refuses. Measured against PyYAML
        // 6.0.1 before the guard existed:
        //
        //     command: !!str [sh, -c, "echo A"]   PyYAML ConstructorError   kern ACCEPTED, box DIED
        //     command: !!str {a: b}               PyYAML ConstructorError   kern ACCEPTED, box DIED
        //     command: !!str \n  - sh \n  - -c    PyYAML ConstructorError   kern ACCEPTED, box RAN
        //     command: !!str echo E               PyYAML 'echo E'           kern 'echo E'      OK
        //
        // The third line is the one that decided this: it SUCCEEDS, with the tag dropped and the
        // sequence read as a list, so nothing anywhere tells the author their file was reinterpreted.
        // The flow forms were not caught by the unbalanced-`[` guard below either, because that guard
        // asks whether the value STARTS with `[` and after a tag it starts with `!`.
        if let Some(v) = value_after_colon(line) {
            let v = v.trim_start();
            if v.starts_with("!!") && !is_str_tag(v) {
                return Err(format!("line {ln}: YAML type tags (`!!`) not supported"));
            }
            if is_str_tag(v) {
                let rest = v["!!str".len()..].trim();
                if rest.starts_with('[') || rest.starts_with('{') {
                    return Err(str_tag_on_collection(ln));
                }
                if rest.is_empty() {
                    // Nothing on this line to apply the tag to. Whether that is an empty scalar or a
                    // block collection is decided by the next content line, at the top of this loop.
                    bare_str_tag = Some((ln, indent.len()));
                }
            }
        }
        // Unbalanced inline collection at value position - a `[` / `{` that doesn't close on the same
        // line. Without this a `command: [unterminated` would be SILENTLY accepted as the single
        // element `[unterminated` (a lie: a malformed list treated as valid). Refuse it explicitly.
        if let Some(v) = value_after_colon(line) {
            let vt = v.trim();
            if (vt.starts_with('[') || vt.starts_with('{')) && !brackets_balanced(vt) {
                return Err(format!(
                    "line {ln}: unbalanced `[`/`{{` in an inline value (unterminated list/map)"
                ));
            }
            // A value that OPENS with a quote must close it on the line (`image: "alpine`). Without
            // this the stray-quoted value is taken literally and fails later with a confusing
            // downstream error (a garbage image name → "no layers in manifest"). Only enforce closure
            // when the value STARTS quoted - an unquoted scalar may legitimately contain a bare
            // apostrophe (`command: don't`), which is not an opened string.
            if (vt.starts_with('"') || vt.starts_with('\'')) && has_unterminated_quote(vt) {
                return Err(format!("line {ln}: unterminated quoted string"));
            }
        }
    }
    Ok(())
}

/// True if `s` opens a `"` or `'` quote that is never closed. Double-quoted strings honor a `\"`
/// escape (YAML basic strings); single-quoted YAML strings have no backslash escapes (a literal `\`),
/// so a `'` always closes them. Called only for a value that STARTS with a quote, so a bare apostrophe
/// in an unquoted scalar (`don't`) is not misread as an opened string.
fn has_unterminated_quote(s: &str) -> bool {
    let mut q: Option<char> = None;
    let mut esc = false;
    for c in s.chars() {
        match q {
            Some('"') => {
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    q = None;
                }
            }
            Some(_) => {
                if c == '\'' {
                    q = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    q = Some(c);
                }
            }
        }
    }
    q.is_some()
}

/// Are `[`/`]` and `{`/`}` balanced in `s`, ignoring brackets inside quotes? Depth never goes negative
/// and returns to zero. Used to reject an inline collection that isn't closed on its line.
fn brackets_balanced(s: &str) -> bool {
    let mut depth = 0i32;
    let mut q: Option<char> = None;
    for c in s.chars() {
        if let Some(qc) = q {
            if c == qc {
                q = None;
            }
        } else {
            match c {
                '"' | '\'' => q = Some(c),
                '[' | '{' => depth += 1,
                ']' | '}' => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }
    depth == 0 && q.is_none()
}

/// Byte index of the FIRST top-level key-terminating `:` in `line` (not inside quotes, followed by
/// end-of-line or whitespace), or `None`. The single source of truth for "where does the key end" -
/// both `value_after_colon` and `split_key` derive from it, so key/value slicing can't drift. `:` is
/// ASCII, so the returned index is always a char boundary.
fn colon_index(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut q = 0u8; // 0 = none, else the quote char
                     // FLOW DEPTH: a block key's `:` is never inside `{...}` or `[...]`. Without this,
                     // `- {capabilities: [gpu], count: all}` read as a block-mapping item keyed `{capabilities`, and
                     // the value checks then refused `[gpu], count: all}` as an unterminated list. A closer with no
                     // opener on the line (a continuation of a multi-line flow value) leaves the depth at zero.
    let mut depth = 0u32;
    for (i, &c) in bytes.iter().enumerate() {
        if q != 0 {
            if c == q {
                q = 0;
            }
        } else if c == b'"' || c == b'\'' {
            q = c;
        } else if c == b'{' || c == b'[' {
            depth += 1;
        } else if c == b'}' || c == b']' {
            depth = depth.saturating_sub(1);
        } else if c == b':'
            && depth == 0
            && (i + 1 >= bytes.len() || bytes[i + 1] == b' ' || bytes[i + 1] == b'\t')
        {
            return Some(i);
        }
    }
    None
}

/// The substring of `line` after the key-terminating `:` (see [`colon_index`]), or `None` if none.
fn value_after_colon(line: &str) -> Option<&str> {
    colon_index(line).map(|i| &line[i + 1..])
}

/// True if `line` contains a YAML anchor (`&x`) or alias (`*x`) as a structural TOKEN (`[*x]`,
/// `[a, *x]`, `{k: *x}`, `{&a k: v}`) - as opposed to a `&`/`*` that is ordinary scalar text
/// (`my*repo`, `2*2`, `a&b`, or anything inside quotes).
///
/// Closed BY CONSTRUCTION, not by enumerating openers. A `&`/`*` outside quotes starts a token - and
/// is therefore an anchor/alias - iff it is NOT preceded (ignoring spaces) by *scalar content*. The
/// complement is the whole trick: if the previous significant byte is scalar content (alphanumeric or
/// the plain-scalar punctuation `_ - . / %% @ + ~`), the `&`/`*` is part of a value; otherwise it opens
/// one - after a separator/opener (`[ { , :`), a `-` list marker, at line start, whatever. Defining
/// "starts a token" (rather than listing the openers that can precede one) means any present-or-future
/// flow separator is covered, and the fuzz can PROVE completeness (no unflagged token-opening `&`/`*`)
/// instead of trusting a hand-kept opener list - the same move as `IpAddr::is_loopback()` for the push
/// loopback check: a canonical definition, not a maintained enumeration.
/// A `key: {k: *x, <<: *y}` line whose every alias is the WHOLE value of a top-level entry.
///
/// That shape is parsed into the same children a block mapping gives (`parse_inline_table`), so
/// `resolve_anchors` expands it exactly as it expands `k: *x` written on its own line. Docker
/// accepts it and real files write it to stamp out services from a template,
/// `gpu1: { <<: *gpu }`; kern refused the file (measured on a Jetson, a 30-service stack). An alias
/// anywhere else in a flow collection (`[*x]`, `{k: [*x]}`, `{k: *x y}`) is still refused, because
/// nothing would expand it.
fn flow_map_of_whole_aliases(line: &str) -> bool {
    value_after_colon(line).is_some_and(|v| flow_aliases_expandable(v.trim(), 0))
}

/// Whether every alias in a flow value sits where `expand_flow_aliases` expands it: as the whole
/// value of a mapping entry (a `<<` merge included), or as a whole sequence item, at any depth of
/// mappings and sequences. Anything else (`{k: *x y}`, an anchor `&x` inside) is refused.
fn flow_aliases_expandable(v: &str, depth: usize) -> bool {
    // `line_has_inline_anchor` sees a token only inside a collection, so a fragment is asked about
    // inside one: bare, `&a v` reads as plain text and the anchor was let through.
    let has_token = |frag: &str| line_has_inline_anchor(&format!("k: [{frag}]"));
    let whole_alias = |val: &str| {
        val.strip_prefix('*').is_some_and(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        })
    };
    if depth > MAX_DEPTH {
        return false;
    }
    if let Some(inner) = v.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
        return split_top_commas(inner).into_iter().all(|entry| {
            let entry = entry.trim();
            let Some(ci) = colon_index_or_first(entry) else {
                return !has_token(entry);
            };
            let key = entry[..ci].trim();
            let val = entry[ci + 1..].trim();
            !has_token(key)
                && (whole_alias(val) || flow_aliases_expandable(val, depth + 1) || !has_token(val))
        });
    }
    if let Some(inner) = v.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        return split_top_commas(inner).into_iter().all(|item| {
            let item = item.trim();
            whole_alias(item) || flow_aliases_expandable(item, depth + 1) || !has_token(item)
        });
    }
    false
}

/// The deepest `[`/`{` nesting on a line, outside quotes.
fn flow_depth(line: &str) -> usize {
    let (mut q, mut depth, mut max) = (0u8, 0usize, 0usize);
    let mut escaped = false;
    for &c in line.as_bytes() {
        if q != 0 {
            if escaped {
                escaped = false;
            } else if c == b'\\' && q == b'"' {
                escaped = true;
            } else if c == q {
                q = 0;
            }
            continue;
        }
        match c {
            b'"' | b'\'' => q = c,
            b'[' | b'{' => {
                depth += 1;
                max = max.max(depth);
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

fn line_has_inline_anchor(line: &str) -> bool {
    fn is_scalar_content(b: u8) -> bool {
        b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'-' | b'.' | b'/' | b'%' | b'@' | b'+' | b'~')
    }
    let mut q = 0u8; // active quote char, else 0
    let mut prev_content = false; // was the last non-space significant byte scalar content?
    let mut depth = 0i32; // flow-collection nesting: inside `[…]` / `{…}`
    for &c in line.as_bytes() {
        if q != 0 {
            if c == q {
                q = 0;
                prev_content = false; // a closing quote ends a scalar; the quote is not content
            }
            continue;
        }
        match c {
            b'"' | b'\'' => {
                q = c;
                prev_content = false; // an opening quote starts a NEW scalar, not a continuation
            }
            b' ' | b'\t' => {} // spaces don't change whether the last token was content
            b'[' | b'{' => {
                depth += 1;
                prev_content = false;
            }
            b']' | b'}' => {
                depth = (depth - 1).max(0);
                prev_content = true; // a closed collection is content-like
            }
            b'&' | b'*' => {
                // A token-opening `&`/`*` INSIDE a flow collection (`[*x]`, `{k: *x}`) is an anchor/alias
                // we still don't expand - refuse it. A block-level one (`<<: *c`, `key: *c`, `k: &c`) is
                // now supported (see `resolve_anchors`), so at depth 0 it is NOT flagged here.
                if !prev_content && depth > 0 {
                    return true;
                }
                prev_content = true;
            }
            other => prev_content = is_scalar_content(other),
        }
    }
    false
}

/// The code part of `line` with any trailing `#` comment removed (quote-aware, `#` at BOL or after
/// whitespace). A thin wrapper over the one comment scanner, [`split_at_comment`], so the prescreen,
/// the lexer, and the interpolation pass can never drift on where a comment starts.
fn strip_comment_rough(line: &str) -> &str {
    split_at_comment(line).0
}

/// One lexed line: its indentation (in spaces) and content (comment-stripped, right-trimmed).
struct Line {
    lineno: usize,
    indent: usize,
    content: String,
}

/// Lex the document into non-blank, comment-stripped lines with their space-indent measured.
fn lex(text: &str) -> Result<Vec<Line>, String> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let ln = i + 1;
        if raw.trim() == "---" || raw.trim() == "..." {
            continue; // document markers (prescreen already bounded to the first doc)
        }
        // A folded block scalar carries literal `#`s (shell comments) inside its U+0001-joined body -
        // do NOT run the comment scanner over it, or the body would be truncated at the first `#`.
        let stripped = if raw.contains(BLOCK_NL) || raw.contains(BLOCK_OPAQUE) {
            raw.to_string()
        } else {
            strip_comment_precise(raw)
        };
        if stripped.trim().is_empty() {
            continue;
        }
        let indent = stripped.len() - stripped.trim_start_matches(' ').len();
        out.push(Line {
            lineno: ln,
            indent,
            content: stripped.trim().to_string(),
        });
    }
    Ok(out)
}

/// The code part of `line` (comment removed), owned, with leading indentation preserved (the lexer
/// measures indent after). A thin wrapper over the one comment scanner, [`split_at_comment`].
fn strip_comment_precise(line: &str) -> String {
    split_at_comment(line).0.to_string()
}

/// A parsed node: a scalar value and/or child mappings and/or list items. YAML is a tree; we model the
/// slice we need - a mapping (`children`) whose values may be scalars, nested mappings, or sequences.
#[derive(Default, Clone)]
struct Node {
    /// Inline scalar on the same line as the key (`image: alpine` → `"alpine"`), if any.
    scalar: Option<String>,
    /// Child mappings, in document order (`key -> node`). Order-preserving for determinism.
    children: Vec<(String, Node)>,
    /// Sequence items (`- x`) as raw scalar strings, in order.
    items: Vec<String>,
    /// A YAML anchor `&name` declared on this node (stripped from the value at parse time). Resolved
    /// away by [`resolve_anchors`] into aliases (`*name`) and merge keys (`<<: *name`); never survives
    /// into a `ComposeBox`.
    anchor: Option<String>,
}

impl Node {
    fn child(&self, key: &str) -> Option<&Node> {
        self.children.iter().find(|(k, _)| k == key).map(|(_, n)| n)
    }
}

/// Build the mapping tree from lexed lines using an explicit indentation stack (iterative - no
/// recursion, so a deeply-nested document can't overflow the stack; `MAX_DEPTH` caps it anyway).
fn build_tree(lines: &[Line]) -> Result<Node, String> {
    let mut root = Node::default();
    // `path` = child-index chain from root to the CURRENTLY-OPEN mapping; `cols[k]` = the indentation
    // column of the key that opened `path[k]`. Invariant: a child at column C belongs to the deepest
    // open mapping whose opening column is < C. Before placing a line we pop every open level whose
    // column is >= C (they've ended). Iterative - deep nesting can't overflow the stack.
    let mut path: Vec<usize> = Vec::new();
    let mut cols: Vec<usize> = Vec::new();
    // A block-mapping list item being folded into an inline `{…}` string (long-form ports, device
    // reservations, `include:` entries): the owning node's path, the index in its `items`, the dash
    // column, and EVERY line of the item as (column, content). `None` when no item-map is open.
    //
    // ⛔ IT USED TO KEEP ONLY `key: value` CONTINUATION LINES, and a nested block closed it early.
    // MEASURED 2026-11-12, against Docker Compose v5.0.2 reading the same files:
    //
    //   - driver: nvidia            docker: {driver: nvidia, capabilities: [gpu], count: 1}
    //     capabilities:             kern:   {driver: nvidia, capabilities:}  and `count: 1` LOST,
    //       - gpu                           then "names a GPU and says neither how many nor which"
    //     count: 1                          about a file that says `count: 1`, and no card.
    //
    // and `include:`'s long form (`path:` followed by a block list, then `project_directory:`)
    // came out as `{path:}`, `c.yml`, `d.yml`, with `project_directory` gone. Every line deeper than
    // the dash belongs to the item in YAML, so all of them are kept now and the item is rendered as
    // flow YAML when it closes (`render_item_map`). A flat item renders byte-identically to the old
    // fold (`{published: 80, target: 8080}`), so the readers of these strings did not change.
    let mut item_map: Option<ItemMap> = None;

    for ln in lines {
        if let Some(im) = item_map.as_mut() {
            if ln.indent > im.dash_col {
                im.lines.push((ln.indent, ln.content.clone()));
                continue;
            }
        }
        if let Some(im) = item_map.take() {
            let rendered = render_item_map(&im.lines)?;
            descend_mut(&mut root, &im.owner).items[im.idx] = rendered;
        }

        // A YAML sequence item is a dash FOLLOWED BY WHITESPACE (`- x`) or a bare `-` (empty). A dash
        // NOT followed by space is part of a key - e.g. `--net:` is a (bad) key, NOT the list item
        // `-net:`. Matching a bare `strip_prefix('-')` mis-parsed `--net:` as a list item; require the
        // space/EOL boundary. Decided BEFORE the dedent below, which needs to know.
        let is_list_item = ln.content == "-"
            || ln
                .content
                .strip_prefix('-')
                .is_some_and(|r| r.starts_with([' ', '\t']));

        // Dedent / sibling: pop levels whose opening column is >= this line's column.
        //
        // A LIST ITEM POPS ONLY ON A STRICTLY SMALLER COLUMN, because YAML lets a block sequence sit
        // at ITS KEY'S OWN indentation - the `-` is itself an indentation indicator:
        //
        //     ports:
        //     - "8080:80"
        //
        // That is not an exotic spelling. It is what `docker compose config` prints, what PyYAML and
        // every other dumper emit, and how a large share of hand-written files are written. Under the
        // `<=` rule the `ports:` level was popped by its own first item, so the items landed on the
        // PARENT mapping, where nothing reads them: the key parsed, the value vanished, and kern said
        // NOTHING. MEASURED on a two-service file written that way: `ports`, `depends_on`, `volumes`,
        // `environment` and `command` all silently empty, `kern compose config` printing a service
        // with no ports and no dependencies, exit 0. Found while running Zabbix, whose `healthcheck.
        // test` is written this way and was reported "not convertible" - the only visible symptom of
        // a defect that is otherwise completely quiet.
        let pop_at_equal = !is_list_item;
        while let Some(&c) = cols.last() {
            if ln.indent < c || (pop_at_equal && ln.indent == c) {
                path.pop();
                cols.pop();
            } else {
                break;
            }
        }
        if path.len() > MAX_DEPTH {
            return Err(format!(
                "line {}: nesting too deep (max {MAX_DEPTH})",
                ln.lineno
            ));
        }

        // List item: append to the mapping that opened the current level.
        if is_list_item {
            let item = ln.content[1..].trim();
            if item.is_empty() {
                // AN EMPTY ITEM IS NOT A SYNTAX ERROR, IN YAML OR IN COMPOSE, AND REFUSING IT COST A
                // WHOLE CLASS OF REAL FILES.
                //
                // YAML: a bare `-` is a NULL entry. PyYAML reads `a:\n  - \n  - x` as
                // `{'a': [None, 'x']}`, so the file kern was calling malformed is one a real parser
                // accepts without comment.
                //
                // Compose: an unset variable interpolates to the empty string, which is how the item
                // becomes empty in practice. `- ${DOCKERNETWORK}` with nothing in the environment is
                // the shape, and it is everywhere: seven files of a 240-compose corpus died here, all
                // of them `networks:`/`dns:`/`security_opt:` entries written against a `.env` the
                // reader does not have. Docker warns that the variable is not set and carries on.
                //
                // SKIPPED, NOT KEPT AS "". A network, a dns server or a security option named by the
                // empty string is not a thing that exists; carrying `""` downstream would turn a
                // clear parse-time complaint into an obscure runtime one. Dropping it is the reading
                // that matches YAML's `null` and leaves the rest of the file usable.
                warn(&format!(
                    "line {}: empty list item (an unset `${{VAR}}` or a bare `-`) - skipped",
                    ln.lineno
                ));
                continue;
            }
            let cur = descend_mut(&mut root, &path);
            // A NODE IS A MAPPING OR A LIST, NEVER BOTH. A `key:` line and a `- item` under the same
            // key is a file every YAML parser refuses ("did not find expected key"); kern kept the
            // items and dropped the keys. MEASURED (Grok's round 17, case y02): `volumes:` with
            // `<<: *list` and then `- b:/data` ran with only `b`, where Docker refused the file.
            if !cur.children.is_empty() && !path.is_empty() {
                return Err(format!(
                    "line {}: a list item (`- ...`) under a key that already holds `key: value` \
                     entries; a YAML value is a mapping or a list, not both",
                    ln.lineno
                ));
            }
            // A list item that is itself a `key: value` (a block-mapping element, e.g. the long-form
            // `- target: 443` with `published: 8443` on the next deeper line) opens a mapping. Model it
            // WITHOUT a full list-of-maps type: start folding it into an inline `{k: v, …}` string that
            // `reconstruct_port_item` already parses; continuation lines append (see the loop top),
            // and it's closed with `}` when the mapping ends. A plain scalar item is pushed as-is.
            // A FLOW MAPPING ITEM (`- {driver: nvidia, count: all, capabilities: [gpu]}`) has no
            // block-key colon (see `colon_index`) and is pushed as it is, the shape the readers parse.
            // MEASURED on a Jetson before that rule: it was wrapped a second time, `{{...}}`, its keys
            // were lost, and a GPU reservation written that way ran WITHOUT the GPU.
            // A block scalar's text is never a mapping, whatever it contains (see `BLOCK_OPAQUE`).
            if !item.starts_with(BLOCK_OPAQUE) && colon_index(item).is_some() {
                // A placeholder, overwritten with the rendered item when it closes.
                cur.items.push(format!("{{{item}}}"));
                item_map = Some(ItemMap {
                    owner: path.clone(),
                    idx: cur.items.len() - 1,
                    dash_col: ln.indent,
                    lines: vec![(ln.indent + item_offset(&ln.content), item.to_string())],
                });
            } else {
                cur.items.push(item.to_string());
            }
            continue;
        }

        // A bare `&anchor` on its OWN line anchors the currently-open mapping. This is the form Apache
        // Airflow (and others) use: `x-common:` then an indented `&common` then the mapping's keys -
        // the anchor decorates the node, not a `key: value`. `resolve_anchors` consumes it.
        if ln.content.starts_with('&') && colon_index(&ln.content).is_none() {
            let after = ln.content[1..].trim();
            let name_len = after.find(char::is_whitespace).unwrap_or(after.len());
            descend_mut(&mut root, &path).anchor = Some(after[..name_len].to_string());
            continue;
        }

        // `key:` or `key: value`.
        let (key, val) = split_key(&ln.content, ln.lineno)?;
        let mut node = Node::default();
        // Peel a leading anchor `&name` off the value. What remains is the real value - often empty
        // (`x-common: &common` then a nested mapping on the following lines), so it must reset `inline`
        // to `None` and let the key open a mapping as usual. `resolve_anchors` consumes `node.anchor`.
        let val = match val {
            Some(v) if v.trim_start().starts_with('&') => {
                let after = v.trim_start()[1..].trim_start();
                let name_len = after
                    .find(|c: char| c.is_whitespace())
                    .unwrap_or(after.len());
                node.anchor = Some(after[..name_len].to_string());
                Some(after[name_len..].trim_start())
            }
            other => other,
        };
        let inline = val.filter(|v| !v.is_empty());
        if let Some(v) = inline {
            let vt = v.trim();
            // ALWAYS keep the raw value as `scalar` - a converter that wants the verbatim value
            // (`environment`, where `CFG: {"k":"v"}` is a JSON string that must NOT be structured) reads
            // it as-is. ADDITIONALLY, for an inline TABLE (`{…}`), also parse it into `children`, so a
            // converter that wants structure (`healthcheck`/`depends_on`/`build`) reads children. Keeping
            // BOTH avoids the two-sided bug: an inline table was dropped when only-scalar (env/health/
            // conditions vanished), and a JSON env value was over-structured when only-children (the
            // env var came out empty). Each converter picks the representation it needs.
            node.scalar = Some(v.to_string());
            if vt.starts_with('{') {
                let parsed = parse_inline_table(vt);
                node.children = parsed.children;
            }
        }
        let cur = descend_mut(&mut root, &path);
        if !cur.items.is_empty() {
            return Err(format!(
                "line {}: `{key}:` under a key that already holds list items (`- ...`); a YAML \
                 value is a mapping or a list, not both",
                ln.lineno
            ));
        }
        cur.children.push((key.to_string(), node));
        // No inline scalar → this key opens a nested mapping/sequence: push it as the new open level.
        // AND A TAG ALONE (`ports: !override` then `- '6000:6000'` on the next lines) opens one too:
        // the tag decorates the block below it. Kept as `scalar` for the merge-tag reader; the items
        // used to land on the PARENT mapping, which only went unnoticed because nothing read them.
        let lone_tag = inline.is_some_and(|v| {
            let v = v.trim();
            (v.starts_with('!') && !v.contains(char::is_whitespace))
                || v == RESET_SENTINEL
                || v == OVERRIDE_SENTINEL
        });
        if inline.is_none() || lone_tag {
            let idx = cur.children.len() - 1;
            path.push(idx);
            cols.push(ln.indent);
        }
    }
    // Close a block-mapping list item still open at end-of-document.
    if let Some(im) = item_map {
        let rendered = render_item_map(&im.lines)?;
        descend_mut(&mut root, &im.owner).items[im.idx] = rendered;
    }
    Ok(root)
}

/// One block-mapping sequence item being collected by [`build_tree`].
struct ItemMap {
    /// Child-index path of the node whose `items` holds this element.
    owner: Vec<usize>,
    /// Index of the element in that node's `items`.
    idx: usize,
    /// Column of the `-` that opened the element: every deeper line belongs to it.
    dash_col: usize,
    /// Every line of the element as (column, content); the first is the text after the dash, at the
    /// column where that text starts.
    lines: Vec<(usize, String)>,
}

/// Is `text` a sequence entry (`- x`, or a bare `-`)? The same rule `build_tree` applies.
fn is_seq_entry(text: &str) -> bool {
    text == "-"
        || text
            .strip_prefix('-')
            .is_some_and(|r| r.starts_with([' ', '\t']))
}

/// How far the content of a sequence entry sits from its dash: `- x` is 2, `-   x` is 4.
fn item_offset(text: &str) -> usize {
    let after = text.get(1..).unwrap_or("");
    1 + (after.len() - after.trim_start().len())
}

/// Render the lines of one block-mapping sequence item as a flow mapping, `{k: v, k2: [a], k3: {x: y}}`.
fn render_item_map(lines: &[(usize, String)]) -> Result<String, String> {
    Ok(format!("{{{}}}", render_mapping_entries(lines, 0)?))
}

/// The entries of a block mapping, rendered `k: v` and joined with `, `.
///
/// A key with no inline value takes the lines below it, and also a sequence written at the KEY'S
/// OWN column right after it, which YAML allows (`path:` then `- a.yml` at the same indentation). A
/// line that is neither a key nor a sequence entry continues the previous plain scalar, which is how
/// YAML folds a multi-line plain value.
fn render_mapping_entries(lines: &[(usize, String)], depth: usize) -> Result<String, String> {
    if depth > MAX_DEPTH {
        return Err(format!(
            "nesting inside a list item is deeper than {MAX_DEPTH} levels"
        ));
    }
    let Some(&(base, _)) = lines.first() else {
        return Ok(String::new());
    };
    let mut entries: Vec<String> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let text = lines[i].1.as_str();
        let colon = colon_index(text);
        let opens = colon.is_some_and(|ci| text[ci + 1..].trim().is_empty());
        let mut j = i + 1;
        while j < lines.len()
            && (lines[j].0 > base || (opens && lines[j].0 == base && is_seq_entry(&lines[j].1)))
        {
            j += 1;
        }
        let below = &lines[i + 1..j];
        match colon {
            Some(ci) => {
                let key = text[..ci].trim();
                let val = text[ci + 1..].trim();
                if !val.is_empty() {
                    let mut v = val.to_string();
                    for (_, t) in below {
                        v.push(' ');
                        v.push_str(t.trim());
                    }
                    entries.push(format!("{key}: {v}"));
                } else if below.is_empty() {
                    entries.push(format!("{key}:"));
                } else {
                    entries.push(format!("{key}: {}", render_block_value(below, depth + 1)?));
                }
            }
            None => match entries.last_mut() {
                Some(last) => {
                    last.push(' ');
                    last.push_str(text.trim());
                }
                None => entries.push(text.trim().to_string()),
            },
        }
        i = j;
    }
    Ok(entries.join(", "))
}

/// A nested block value: a flow sequence when it starts with an entry, a flow mapping otherwise.
fn render_block_value(lines: &[(usize, String)], depth: usize) -> Result<String, String> {
    match lines.first() {
        Some((_, t)) if is_seq_entry(t) => render_sequence(lines, depth),
        Some(_) => Ok(format!("{{{}}}", render_mapping_entries(lines, depth)?)),
        None => Ok(String::new()),
    }
}

/// A block sequence rendered as `[a, {k: v}, b]`. An empty entry is dropped, as `build_tree` drops
/// one at the top level.
fn render_sequence(lines: &[(usize, String)], depth: usize) -> Result<String, String> {
    if depth > MAX_DEPTH {
        return Err(format!(
            "nesting inside a list item is deeper than {MAX_DEPTH} levels"
        ));
    }
    let Some(&(base, _)) = lines.first() else {
        return Ok("[]".to_string());
    };
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let text = lines[i].1.as_str();
        let mut j = i + 1;
        while j < lines.len() && lines[j].0 > base {
            j += 1;
        }
        let below = &lines[i + 1..j];
        if is_seq_entry(text) {
            let item = text.get(1..).unwrap_or("").trim();
            if item.is_empty() && below.is_empty() {
                // a null entry
            } else if item.is_empty() {
                out.push(render_block_value(below, depth + 1)?);
            } else if colon_index(item).is_some() {
                let mut map = vec![(base + item_offset(text), item.to_string())];
                map.extend_from_slice(below);
                out.push(format!("{{{}}}", render_mapping_entries(&map, depth + 1)?));
            } else {
                let mut v = item.to_string();
                for (_, t) in below {
                    v.push(' ');
                    v.push_str(t.trim());
                }
                out.push(v);
            }
        } else if let Some(last) = out.last_mut() {
            last.push(' ');
            last.push_str(text.trim());
        }
        i = j;
    }
    Ok(format!("[{}]", out.join(", ")))
}

/// Walk `root` down the child-index `path`, returning `&mut` to the addressed node.
fn descend_mut<'a>(root: &'a mut Node, path: &[usize]) -> &'a mut Node {
    let mut cur = root;
    for &idx in path {
        cur = &mut cur.children[idx].1;
    }
    cur
}

/// Expand YAML anchors/aliases/merge keys in the built tree, in place - so no converter ever sees a raw
/// `*alias`. Pass 1 records every `&name` node (children-first, so a nested anchor is known before an
/// outer one merges it), stripping the marker. Pass 2 substitutes each `*name` value and folds each
/// `<<: *name` mapping, cloning the recorded node and resolving IT too - all spending one shared
/// `MAX_ANCHOR_NODES` budget, so a self-referential bomb is refused rather than followed.
fn resolve_anchors(root: &mut Node) -> Result<(), String> {
    // AN ALIAS NEEDS ITS ANCHOR EARLIER IN THE FILE, as go-yaml reads it: the collection below is
    // over the whole tree, so `environment: *env` above `x-env: &env` resolved, where Docker refuses
    // the file (MEASURED 3 of 3, Compose 5.0.2: "yaml: unknown anchor 'env' referenced").
    check_anchor_order(root, &mut std::collections::HashSet::new())?;
    let mut anchors: std::collections::HashMap<String, Node> = std::collections::HashMap::new();
    collect_anchors(root, &mut anchors);
    // Always apply - even with no anchors defined, a stray `*alias` must surface as a clear "unknown
    // anchor" error, never reach a box as the literal string `*alias`.
    let mut budget = MAX_ANCHOR_NODES;
    apply_anchors(root, &anchors, &mut budget)
}

/// Walk `node` in document order, an anchor counting from where it is written: every alias the
/// resolver would expand (a `*x` value or item, a `<<` merge, an alias inside a flow collection)
/// must name an anchor already seen. Reads the tree before [`collect_anchors`] takes the markers.
fn check_anchor_order(
    node: &Node,
    seen: &mut std::collections::HashSet<String>,
) -> Result<(), String> {
    fn used(name: &str, seen: &std::collections::HashSet<String>) -> Result<(), String> {
        if seen.contains(name) {
            Ok(())
        } else {
            Err(format!("yaml: unknown anchor '{name}' referenced"))
        }
    }
    fn flow(text: &str, seen: &mut std::collections::HashSet<String>) -> Result<(), String> {
        let t = text.trim();
        if let Some(name) = t.strip_prefix('*') {
            return used(name.trim(), seen);
        }
        if t.starts_with('{') && t.ends_with('}') {
            return check_anchor_order(&parse_inline_table(t), seen);
        }
        if let Some(inner) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            for item in split_top_commas(inner) {
                flow(item, seen)?;
            }
        }
        Ok(())
    }
    if let Some(name) = &node.anchor {
        seen.insert(name.clone());
    }
    if let Some(sc) = &node.scalar {
        flow(sc, seen)?;
    }
    for (key, child) in &node.children {
        if key == "<<" {
            for name in merge_alias_names(child.scalar.as_deref().unwrap_or_default()) {
                used(&name, seen)?;
            }
        } else {
            check_anchor_order(child, seen)?;
        }
    }
    for item in &node.items {
        let t = item.trim_start();
        match t.strip_prefix('&') {
            Some(after) => {
                let len = after.find(char::is_whitespace).unwrap_or(after.len());
                seen.insert(after[..len].to_string());
            }
            None => flow(t, seen)?,
        }
    }
    Ok(())
}

/// Record `&name` → the node it decorates (its children already stripped of their own markers),
/// removing the marker from the live tree. Children-first so an inner anchor is registered first.
fn collect_anchors(node: &mut Node, anchors: &mut std::collections::HashMap<String, Node>) {
    for (_, child) in &mut node.children {
        collect_anchors(child, anchors);
    }
    if let Some(name) = node.anchor.take() {
        anchors.insert(name, node.clone());
    }
    // A SCALAR ITEM may carry an anchor too (`- &v1 ./data:/data`, later `- *v1`): docker accepts it,
    // and kern refused the whole file. MEASURED on stable-diffusion-webui-docker, whose template
    // anchors each volume of its base service that way. The marker is peeled off the item here and
    // its value registered, so the item reads as plain `./data:/data` and an alias inlines the same.
    // An anchor with nothing after it (on a mapping item) is left for `apply_anchors` to refuse.
    for item in &mut node.items {
        let Some(after) = item.trim_start().strip_prefix('&') else {
            continue;
        };
        let name_len = after.find(char::is_whitespace).unwrap_or(after.len());
        let (name, value) = (&after[..name_len], after[name_len..].trim());
        if name.is_empty() || value.is_empty() {
            continue;
        }
        let (name, value) = (name.to_string(), value.to_string());
        anchors.insert(
            name,
            Node {
                scalar: Some(value.clone()),
                ..Node::default()
            },
        );
        *item = value;
    }
}

/// Nodes in a subtree (mappings + sequence items) - what an expansion spends from the budget.
fn count_nodes(node: &Node) -> usize {
    1 + node.items.len()
        + node
            .children
            .iter()
            .map(|(_, c)| count_nodes(c))
            .sum::<usize>()
}

fn spend(budget: &mut usize, n: usize) -> Result<(), String> {
    *budget = budget.checked_sub(n).ok_or_else(|| {
        "YAML anchor expansion too large (possible billion-laughs bomb) - refused".to_string()
    })?;
    Ok(())
}

/// The anchor names a merge value references: `*c` → `["c"]`, `[*a, *b]` → `["a","b"]`.
fn merge_alias_names(scalar: &str) -> Vec<String> {
    let s = scalar.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(s);
    inner
        .split(',')
        .filter_map(|t| t.trim().strip_prefix('*'))
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect()
}

/// In-place alias substitution + `<<` merge, recursively, against the collected `anchors`.
/// A flow collection holding an alias, with its aliases expanded; `None` when `s` is not a flow
/// collection or holds none.
///
/// A SEQUENCE ITEM THAT IS A MAPPING IS KEPT AS A FLOW STRING by `build_tree`, and so is a flow
/// value, so `apply_anchors` never saw the aliases inside one. MEASURED: a GPU reservation written
/// `devices:` then `- <<: *gpu` and `device_ids: ["1"]`, the usual way to share the driver and
/// capability lines, ran WITHOUT the GPU ("nothing in it was read as a GPU request"), where docker
/// compose v5 merges the anchor and gives the service card 1; the same in flow form was refused.
/// The string is parsed, expanded with the same rules and the same budget, and written back.
fn expand_flow_aliases(
    s: &str,
    anchors: &std::collections::HashMap<String, Node>,
    budget: &mut usize,
) -> Result<Option<String>, String> {
    let t = s.trim();
    let is_map = t.starts_with('{') && t.ends_with('}');
    let is_seq = t.starts_with('[') && t.ends_with(']');
    if !(is_map || is_seq) || !line_has_inline_anchor(&format!("k: {t}")) {
        return Ok(None);
    }
    if is_map {
        let mut n = parse_inline_table(t);
        apply_anchors(&mut n, anchors, budget)?;
        return Ok(Some(render_flow_map(&n)));
    }
    let mut out = Vec::new();
    for item in split_top_commas(&t[1..t.len() - 1]) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if let Some(name) = item.strip_prefix('*').map(str::trim) {
            let src = anchors
                .get(name)
                .ok_or_else(|| format!("unknown YAML anchor `*{name}`"))?;
            // THE BLOCK RULE, for the same reason: an item that is a whole mapping alias reached
            // readers that take a list of names as the name `{a: 1}`. `- *x` refuses it; so does this.
            let sc = src.scalar.clone().ok_or_else(|| {
                format!("YAML alias `*{name}` refers to a mapping - not usable as a list item")
            })?;
            spend(budget, 1)?;
            out.push(sc);
        } else {
            out.push(
                expand_flow_aliases(item, anchors, budget)?.unwrap_or_else(|| item.to_string()),
            );
        }
    }
    Ok(Some(format!("[{}]", out.join(", "))))
}

/// A mapping node as a flow mapping, the shape `parse_inline_table` reads back.
fn render_flow_map(n: &Node) -> String {
    let parts: Vec<String> = n
        .children
        .iter()
        .map(|(k, v)| format!("{k}: {}", render_flow_value(v)))
        .collect();
    format!("{{{}}}", parts.join(", "))
}

/// A node as a flow value: a mapping, a sequence, or its scalar as written.
fn render_flow_value(v: &Node) -> String {
    if !v.children.is_empty() {
        render_flow_map(v)
    } else if !v.items.is_empty() {
        format!("[{}]", v.items.join(", "))
    } else {
        v.scalar.clone().unwrap_or_default()
    }
}

fn apply_anchors(
    node: &mut Node,
    anchors: &std::collections::HashMap<String, Node>,
    budget: &mut usize,
) -> Result<(), String> {
    // Merge keys: fold each `<<: *name` (or `<<: [*a, *b]`) into this node. A key ALREADY on the node
    // wins over the merged one (YAML merge semantics); among sources the earlier alias wins. `<<` is
    // then dropped. `src` is resolved before merging, so its own aliases/merges are already gone.
    let mut i = 0;
    while i < node.children.len() {
        if node.children[i].0 == "<<" {
            let scalar = node.children[i].1.scalar.clone().unwrap_or_default();
            node.children.remove(i);
            for name in merge_alias_names(&scalar) {
                let src = anchors
                    .get(&name)
                    .ok_or_else(|| format!("unknown YAML anchor `*{name}` in a `<<` merge"))?;
                let mut src = src.clone();
                spend(budget, count_nodes(&src))?;
                apply_anchors(&mut src, anchors, budget)?;
                for (ck, cv) in src.children {
                    // A LOCAL `!reset` KEY TAKES THE MERGED VALUE: Docker drops the reset key from
                    // the mapping before it folds the merge in, so `<<: *base` + `ports: !reset []`
                    // keeps the base's ports (MEASURED, Compose 5.0.2: published 18082).
                    match node.children.iter_mut().find(|(ek, _)| *ek == ck) {
                        None => node.children.push((ck, cv)),
                        Some((_, ev)) if ev.scalar.as_deref() == Some(RESET_SENTINEL) => *ev = cv,
                        Some(_) => {}
                    }
                }
            }
            continue; // children[i] is now the next sibling
        }
        i += 1;
    }
    // Value aliases (`key: *name`) and recursion into ordinary children.
    for (_, child) in &mut node.children {
        let alias = child
            .scalar
            .as_deref()
            .and_then(|s| s.trim().strip_prefix('*').map(|n| n.trim().to_string()));
        if let Some(name) = alias {
            let src = anchors
                .get(&name)
                .ok_or_else(|| format!("unknown YAML anchor `*{name}`"))?;
            let mut src = src.clone();
            spend(budget, count_nodes(&src))?;
            apply_anchors(&mut src, anchors, budget)?;
            *child = src;
        } else {
            apply_anchors(child, anchors, budget)?;
            if let Some(expanded) = child
                .scalar
                .as_deref()
                .map(|v| expand_flow_aliases(v, anchors, budget))
                .transpose()?
                .flatten()
            {
                if expanded.trim_start().starts_with('{') {
                    child.children = parse_inline_table(&expanded).children;
                }
                child.scalar = Some(expanded);
            }
        }
    }
    // Sequence-item aliases (`- *name`): inline a SCALAR anchor's value. An unknown alias, an alias to
    // a MAPPING (no scalar to inline), or an ANCHOR in list position (`- &x …`) are all hard errors -
    // never left as the literal `*name`/`&x` string (the silent mis-conversion the module forbids).
    for item in &mut node.items {
        if let Some(expanded) = expand_flow_aliases(item, anchors, budget)? {
            *item = expanded;
            continue;
        }
        let t = item.trim();
        if let Some(rest) = t.strip_prefix('*') {
            let name = rest.trim().to_string();
            let src = anchors
                .get(&name)
                .ok_or_else(|| format!("unknown YAML anchor `*{name}`"))?;
            let sc = src.scalar.clone().ok_or_else(|| {
                format!("YAML alias `*{name}` refers to a mapping - not usable as a list item")
            })?;
            *item = sc;
        } else if t.starts_with('&') {
            return Err(format!(
                "YAML anchor `{t}` on a list item with no value on its line is not supported: an \
                 anchor on a scalar item (`- &x value`) is; for a mapping, anchor it under a key \
                 (`x-name: &x`) and merge it with `<<: *x`"
            ));
        }
    }
    Ok(())
}

/// Resolve Compose `extends:` - a service inheriting another service's fields, in this file
/// (`extends: base`, `extends: {service: base}`) or in ANOTHER (`extends: {file: b.yaml, service:
/// base}`). Merge is SHALLOW and the extending service WINS on a key conflict - the same rule kern
/// uses for `<<` merge - resolved transitively (A extends B extends C) with a cycle guard that spans
/// files.
///
/// CROSS-FILE USED TO BE A REFUSAL ("inline the base service"), and inlining is exactly what a
/// project cannot do when the base file is the thing it maintains. MEASURED on Zabbix's own stack:
/// 17 services, every one of them an `extends` into `compose_zabbix_components.yaml`, so the file
/// its maintainers run daily did not start at all. The refusal was honest and complete: it named
/// the construct and stopped, which is why this is a missing feature and not a defect.
///
/// `dir` is the directory of the file being parsed - `file:` resolves against it, per the
/// Specification, and against nothing else. With no directory (a string parsed in a test, stdin)
/// there is nothing to resolve from, and the refusal says that instead of guessing a cwd.
fn resolve_extends(
    root: &mut Node,
    dir: Option<&std::path::Path>,
    dotenv: &crate::DotEnv,
) -> Result<(), String> {
    // One cache and one chain for the whole pass: Zabbix's 17 services all extend into the SAME
    // file, and parsing it once per service would read and interpolate a 725-line document
    // seventeen times. The chain is shared for a stronger reason - a cycle can leave this file and
    // come back, and only a chain that crosses files can see it. Each service still starts from the
    // state it left (push/pop are symmetric), so sharing costs no accuracy.
    let mut loaded: Vec<(std::path::PathBuf, Node)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    resolve_extends_in(root, dir, dotenv, &mut loaded, &mut seen)
}

fn resolve_extends_in(
    root: &mut Node,
    dir: Option<&std::path::Path>,
    dotenv: &crate::DotEnv,
    loaded: &mut Vec<(std::path::PathBuf, Node)>,
    seen: &mut Vec<String>,
) -> Result<(), String> {
    let Some(si) = root.children.iter().position(|(k, _)| k == "services") else {
        return Ok(());
    };
    // Nothing to resolve if no service uses `extends` - and that is almost every file. Without this
    // guard the pass still ran once per service, and each run scanned every service to find its index:
    // O(N^2) paid by files that never asked for the feature.
    if !root.children[si]
        .1
        .children
        .iter()
        .any(|(_, svc)| svc.children.iter().any(|(k, _)| k == "extends"))
    {
        return Ok(());
    }
    let names: Vec<String> = root.children[si]
        .1
        .children
        .iter()
        .map(|(k, _)| k.clone())
        .collect();
    for name in &names {
        resolve_service_extends(&mut root.children[si].1, name, seen, dir, dotenv, loaded)?;
    }
    Ok(())
}

/// The keys a service NEVER inherits through `extends`, per the Specification: they name OTHER
/// services, and copying them would give the extending service dependencies and links its author
/// never wrote - in a different file, against services that may not even exist there.
const EXTENDS_NOT_INHERITED: &[&str] = &["depends_on", "links", "external_links", "volumes_from"];

/// How deep an `extends` chain may go before it is treated as a mistake. A real chain is one or two
/// links; this exists so a hostile pair of files cannot drive unbounded recursion, and it is checked
/// in ADDITION to the exact-cycle guard (which catches the honest case with a better message).
const MAX_EXTENDS_DEPTH: usize = 32;

/// Load another compose file as a node tree, ready to be extended from: folded, prescreened,
/// anchor-expanded, its values interpolated with the same `.env`, and with its OWN `extends` resolved
/// relative to ITS directory. Cached by path within one parse.
fn load_extends_base<'a>(
    path: &std::path::Path,
    dotenv: &crate::DotEnv,
    loaded: &'a mut Vec<(std::path::PathBuf, Node)>,
    seen: &mut Vec<String>,
) -> Result<&'a Node, String> {
    if let Some(i) = loaded.iter().position(|(p, _)| p == path) {
        return Ok(&loaded[i].1);
    }
    if seen.len() > MAX_EXTENDS_DEPTH {
        return Err(format!(
            "`extends` chains more than {MAX_EXTENDS_DEPTH} files deep - refusing to follow further"
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("`extends` reads {}: {e}", path.display()))?;
    let folded = fold_multiline(&text)?;
    prescreen(&folded)?;
    // The SAME `.env`, because a base file is written with the same variables as the file that
    // extends it - Zabbix's components file is `${ZABBIX_SERVER_PGSQL_IMAGE}` from end to end. A
    // `${VAR:?}` it requires is collected by the same thread-local and reported with the rest.
    let lines = lex(&folded)?;
    let mut root = build_tree(&lines)?;
    resolve_anchors(&mut root)?;
    interpolate_tree(&mut root, dotenv);
    // ITS extends, from ITS directory: a base file may extend a third file next to itself. The
    // cache and the chain travel with it, which is what makes a cycle through two files visible
    // instead of a recursion that runs until the stack ends (measured: it did).
    resolve_extends_in(&mut root, path.parent(), dotenv, loaded, seen)?;
    loaded.push((path.to_path_buf(), root));
    let last = loaded.len() - 1;
    Ok(&loaded[last].1)
}

/// What an `extends` names: a service, and the file it lives in when that is not this one.
#[derive(Debug, PartialEq, Eq)]
struct ExtendsTarget {
    service: String,
    /// `file:` verbatim, as written. Resolved against the EXTENDING file's directory by the caller,
    /// which is the only place that knows what that directory is.
    file: Option<String>,
}

/// The target of an `extends` node: the scalar short form (`extends: base`), or the map form's
/// `service:` plus optional `file:`.
fn extends_target(n: &Node) -> Result<ExtendsTarget, String> {
    // STRUCTURED form first. A flow mapping (`extends: {service: b}`) carries BOTH the expanded
    // `children` and the raw `{…}` text as a scalar; reading the scalar first took that raw text as a
    // service NAME and reported "unknown service '{file: base.yml, service: b}'" instead of resolving
    // it (or giving the honest cross-file message below).
    if n.children.is_empty() {
        if let Some(s) = n.scalar.as_deref().map(str::trim) {
            // The short form is a bare service name; a leftover `{…}` is a mapping we failed to expand,
            // never a name - fall through to the structured errors rather than inventing a target.
            if !s.is_empty() && !s.starts_with('{') {
                return Ok(ExtendsTarget {
                    service: s.to_string(),
                    file: None,
                });
            }
        }
    }
    let value_of = |key: &str| -> Option<String> {
        n.children
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| v.scalar.as_deref())
            .map(|s| scalar_str(s.trim()))
            .filter(|s| !s.is_empty())
    };
    let file = value_of("file");
    if let Some(service) = value_of("service") {
        return Ok(ExtendsTarget { service, file });
    }
    // A `file:` with no `service:` names a document, not a service: there is nothing to inherit.
    Err(
        "`extends` needs a service name (`extends: base`, `extends: {service: base}` or \
         `extends: {file: other.yaml, service: base}`)"
            .to_string(),
    )
}

/// Resolve one service's `extends`, first expanding the target (so chains fully flatten), then folding
/// the target's keys in where this service doesn't already define them.
///
/// `seen` carries the chain being resolved, so a cycle is named rather than followed - and it holds
/// `file#service` keys, because a cycle can leave this file and come back.
fn resolve_service_extends(
    services: &mut Node,
    name: &str,
    seen: &mut Vec<String>,
    dir: Option<&std::path::Path>,
    dotenv: &crate::DotEnv,
    loaded: &mut Vec<(std::path::PathBuf, Node)>,
) -> Result<(), String> {
    let Some(idx) = services.children.iter().position(|(k, _)| k == name) else {
        return Ok(());
    };
    let Some(ep) = services.children[idx]
        .1
        .children
        .iter()
        .position(|(k, _)| k == "extends")
    else {
        return Ok(());
    };
    let target = extends_target(&services.children[idx].1.children[ep].1)?;
    // The parent's keys, from this file or from the one it names.
    let parent = match &target.file {
        None => {
            if target.service == name || seen.iter().any(|s| s == name) {
                return Err(format!("circular `extends` involving service '{name}'"));
            }
            seen.push(name.to_string());
            let r = resolve_service_extends(services, &target.service, seen, dir, dotenv, loaded);
            seen.pop();
            r?;
            let Some(tidx) = services
                .children
                .iter()
                .position(|(k, _)| k == &target.service)
            else {
                return Err(format!(
                    "service '{name}' extends unknown service '{}'",
                    target.service
                ));
            };
            services.children[tidx].1.children.clone()
        }
        Some(f) => {
            // RESOLVED AGAINST THE EXTENDING FILE'S DIRECTORY, which the Specification requires and
            // a cwd would only accidentally match: `kern compose -f ../stack/compose.yaml` runs from
            // somewhere else entirely.
            let Some(dir) = dir else {
                return Err(format!(
                    "service '{name}' extends `{f}`, but this stack was not read from a file on \
                     disk, so there is no directory to resolve `{f}` against"
                ));
            };
            let path = dir.join(f);
            let key = format!("{}#{}", path.display(), target.service);
            if seen.contains(&key) {
                return Err(format!(
                    "circular `extends` involving service '{}' in {}",
                    target.service,
                    path.display()
                ));
            }
            seen.push(key);
            let base = load_extends_base(&path, dotenv, loaded, seen);
            let out = base.and_then(|root| {
                root.child("services")
                    .and_then(|s| s.child(&target.service))
                    .map(|svc| svc.children.clone())
                    .ok_or_else(|| {
                        format!(
                            "service '{name}' extends '{}' in {}, which has no such service",
                            target.service,
                            path.display()
                        )
                    })
            });
            seen.pop();
            out?
        }
    };
    // Drop the `extends` key now that it's being resolved, then fold the base in underneath.
    services.children[idx].1.children.remove(ep);
    let base: Vec<(String, Node)> = parent
        .into_iter()
        .filter(|(pk, _)| pk != "extends" && !EXTENDS_NOT_INHERITED.contains(&pk.as_str()))
        .collect();
    fold_base_into(&mut services.children[idx].1, base, "");
    Ok(())
}

/// Fold a base service's keys into the service extending it, by the Compose Specification's merge
/// rules: a mapping gains the base's missing entries and merges the conflicting ones, a sequence is
/// the base's items followed by the extending service's, and a scalar the extending service sets
/// wins outright.
///
/// IT USED TO BE "WHOLE KEY, CHILD WINS", which is right for a scalar and wrong for everything else.
/// MEASURED on Zabbix: `server-pgsql` extends `server` and then writes `networks: {backend:
/// {aliases: […]}}` purely to add an alias. Replacing the key dropped the `database` network the
/// base put it on, so kern reported that its Zabbix server and its PostgreSQL "share no network and
/// do not resolve each other" - a stack that cannot work, produced from a file that does.
///
/// `path` is the key path being merged (empty at the service level), for the one exception that
/// needs to know where it is: `healthcheck.test`.
fn fold_base_into(child: &mut Node, base: Vec<(String, Node)>, path: &str) {
    for (bk, bv) in base {
        let Some(pos) = child.children.iter().position(|(ck, _)| *ck == bk) else {
            child.children.push((bk, bv));
            continue;
        };
        // SHELL COMMANDS ARE REPLACED, NEVER APPENDED - the Specification names the three, and the
        // reason is plain: two concatenated argv run neither program.
        let full = if path.is_empty() {
            bk.clone()
        } else {
            format!("{path}.{bk}")
        };
        if matches!(full.as_str(), "command" | "entrypoint" | "healthcheck.test") {
            continue;
        }
        let slot = &mut child.children[pos].1;
        if !bv.children.is_empty() {
            fold_base_into(slot, bv.children, &full);
            continue;
        }
        if !bv.items.is_empty() {
            // The base's items first, then the extending service's - "appending values from the
            // overriding file to the previous one".
            let mut merged = bv.items;
            // UNIQUE RESOURCES: `volumes`, `secrets` and `configs` are keyed by their TARGET, so an
            // entry the extending service writes for a target REPLACES the base's rather than
            // mounting twice over the same path.
            if matches!(bk.as_str(), "volumes" | "secrets" | "configs") {
                let targets: Vec<String> = slot.items.iter().map(|i| mount_target(i)).collect();
                merged.retain(|b| !targets.contains(&mount_target(b)));
            } else {
                // Everything else appends, minus exact duplicates: a repeated `- backend` or
                // `- K=V` says nothing the first one did not.
                merged.retain(|b| !slot.items.contains(b));
            }
            merged.extend(std::mem::take(&mut slot.items));
            slot.items = merged;
            continue;
        }
        // A scalar the extending service already set: it wins, which is the one part of the old
        // rule that was right.
    }
}

/// The TARGET of a mount-shaped entry (`src:target[:opts]`, `target`, or `name:target`), which is
/// the key the Specification makes these sequences unique on. Bare entries (an anonymous volume, a
/// secret named without a target) are their own target.
fn mount_target(entry: &str) -> String {
    let e = scalar_str(entry.trim());
    match e.split(':').nth(1) {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => e,
    }
}

/// Split a `key: value` line into `(key, Some(value))` or a bare `key:` into `(key, Some(""))`.
/// Quote-aware on the key side so a quoted key with a `:` is handled; the value keeps its raw form
/// (unquoted here - `scalar_str` unquotes at use).
fn split_key(content: &str, lineno: usize) -> Result<(&str, Option<&str>), String> {
    let Some(colon) = colon_index(content) else {
        return Err(format!("line {lineno}: expected `key: value`"));
    };
    // Slice at the colon index directly - no length arithmetic, so no risk of an unsigned underflow
    // if the helpers ever change. `colon` and `colon + 1` are ASCII-`:` boundaries.
    let key = strip_quotes(content[..colon].trim());
    if key.is_empty() {
        return Err(format!("line {lineno}: empty key"));
    }
    Ok((key, Some(content[colon + 1..].trim())))
}

/// Strip one layer of matching single/double quotes from a scalar, if present. YAML single-quotes
/// don't process escapes; double-quotes do, but for compose values (paths, images, commands) we treat
/// the inner text verbatim - no numeric coercion, no escape expansion - which is exactly what we want
/// (verbatim → the sexagesimal trap can't fire, and argv values reach `kern box` unmodified).
fn strip_quotes(s: &str) -> &str {
    let b = s.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// A scalar value as an owned, unquoted string, with the quoting style's escapes decoded.
///
/// YAML 1.2 gives the two quote styles different rules and the difference is not cosmetic: in a
/// DOUBLE-quoted scalar `\n` is a line feed, in a SINGLE-quoted one it is a backslash and an `n`.
/// This used to strip the quotes and stop, so `command: ["sh","-c","a\nb"]` handed the process a
/// literal `a\nb` where Docker Compose hands it two lines. The program then failed for a reason
/// nothing in the file explained.
///
/// Deliberate deviation, stated rather than hidden: an UNKNOWN escape (`\q`) is kept verbatim,
/// where a strict parser errors. Keeping it cannot change the meaning of any file that works
/// today, and this landed close to a release; erroring is the more correct behaviour and is the
/// thing to revisit, not a decision to leave undocumented.
fn scalar_str(s: &str) -> String {
    let t = s.trim();
    // `!!str` is stripped HERE, at the single place a scalar becomes a value, so every consumer sees
    // the same thing and none of them has to know the tag existed. See `is_str_tag` for why this one
    // tag is honoured and the others are refused.
    if let Some(rest) = t.strip_prefix("!!str") {
        if rest.is_empty() || rest.starts_with(char::is_whitespace) {
            return scalar_str(rest);
        }
    }
    let b = t.as_bytes();
    let dq = b.len() >= 2 && b[0] == b'"' && b[b.len() - 1] == b'"';
    let sq = b.len() >= 2 && b[0] == b'\'' && b[b.len() - 1] == b'\'';
    // Decode a folded block scalar's U+0001 line-break sentinel back to a real newline.
    if dq {
        decode_double_quoted(&t[1..t.len() - 1])
            .replace(BLOCK_NL, "\n")
            .replace([UNSET_MARK, BLOCK_OPAQUE], "")
    } else if sq {
        // Single quotes take no backslash escapes at all; `''` is the only one, and it means `'`.
        t[1..t.len() - 1]
            .replace("''", "'")
            .replace(BLOCK_NL, "\n")
            .replace([UNSET_MARK, BLOCK_OPAQUE], "")
    } else {
        t.replace(BLOCK_NL, "\n")
            .replace([UNSET_MARK, BLOCK_OPAQUE], "")
    }
}

/// Decode the escapes YAML 1.2 defines for a double-quoted scalar (§5.7), over the body with the
/// quotes already removed.
fn decode_double_quoted(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut it = body.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(e) = it.next() else {
            // A trailing lone backslash: keep it rather than swallow a character that is there.
            out.push('\\');
            break;
        };
        match e {
            '0' => out.push('\0'),
            'a' => out.push('\u{7}'),
            'b' => out.push('\u{8}'),
            't' | '\t' => out.push('\t'),
            'n' => out.push('\n'),
            'v' => out.push('\u{b}'),
            'f' => out.push('\u{c}'),
            'r' => out.push('\r'),
            'e' => out.push('\u{1b}'),
            ' ' => out.push(' '),
            '"' => out.push('"'),
            '/' => out.push('/'),
            '\\' => out.push('\\'),
            'N' => out.push('\u{85}'),
            '_' => out.push('\u{a0}'),
            'L' => out.push('\u{2028}'),
            'P' => out.push('\u{2029}'),
            'x' | 'u' | 'U' => {
                let want = match e {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                // Peek exactly `want` hex digits WITHOUT consuming on failure: a malformed `\uZZ`
                // stays verbatim instead of eating the characters after it.
                let rest: String = it.clone().take(want).collect();
                match u32::from_str_radix(&rest, 16)
                    .ok()
                    .filter(|_| rest.chars().count() == want)
                    .and_then(char::from_u32)
                {
                    Some(ch) => {
                        for _ in 0..want {
                            it.next();
                        }
                        out.push(ch);
                    }
                    None => {
                        out.push('\\');
                        out.push(e);
                    }
                }
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// Parse a YAML inline table `{k: v, k2: {…}, k3: [a, b]}` into a [`Node`] with `children`. Values that
/// are themselves inline tables recurse; inline lists / scalars are stored as the child's `scalar`
/// (the value converters already parse a `[…]` scalar). Depth- and quote-aware comma split; slicing on
/// ASCII delimiters only. This is what makes `healthcheck: {…}` / `environment: {…}` / `depends_on:
/// {…}` all work from the inline form, uniformly.
fn parse_inline_table(s: &str) -> Node {
    let mut node = Node::default();
    let inner = s
        .trim()
        .strip_prefix('{')
        .and_then(|x| x.strip_suffix('}'))
        .unwrap_or(s);
    for entry in split_top_commas(inner) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some(colon) = colon_index_or_first(entry) else {
            continue;
        };
        let key = scalar_str(&entry[..colon]);
        if key.is_empty() {
            continue;
        }
        let val = entry[colon + 1..].trim();
        let mut child = Node::default();
        if val.starts_with('{') {
            child = parse_inline_table(val); // nested table (e.g. depends_on's `{condition: …}`)
        } else if !val.is_empty() {
            child.scalar = Some(val.to_string()); // scalar or inline list `[…]`
        }
        node.children.push((key, child));
    }
    node
}

/// The index of the first `:` in an inline-table entry that separates key from value - quote-aware so
/// a `:` inside a quoted key/value doesn't split early. Unlike `colon_index` (which requires the `:`
/// be followed by space/EOL, YAML block rule), an inline-table `{k:v}` may have no space, so we take
/// the first top-level unquoted `:`.
fn colon_index_or_first(s: &str) -> Option<usize> {
    let mut q: Option<char> = None;
    let mut depth = 0i32;
    for (i, c) in s.char_indices() {
        match c {
            _ if Some(c) == q => q = None,
            '"' | '\'' if q.is_none() => q = Some(c),
            '{' | '[' if q.is_none() => depth += 1,
            '}' | ']' if q.is_none() => depth -= 1,
            ':' if q.is_none() && depth == 0 => return Some(i),
            _ => {}
        }
    }
    None
}

/// Is a node's scalar a YAML truthy (`true`/`yes`/`on`/`1`)? For boolean compose keys like `read_only`.
fn scalar_is_true(node: &Node) -> bool {
    node.scalar
        .as_deref()
        .map(scalar_str)
        .map(|s| matches!(s.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1"))
        .unwrap_or(false)
}

/// Parse an inline YAML list `[a, b, "c d"]` OR a block list (already collected in `node.items`) into a
/// vec of unquoted strings. Depth-aware split so a nested `[]`/`{}` inside an item isn't broken on its
/// commas; quote-aware so a comma inside quotes is preserved.
fn parse_inline_list(s: &str) -> Vec<String> {
    let s = s.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(s);
    split_top_commas(inner)
        .into_iter()
        .map(scalar_str)
        .filter(|x| !x.is_empty())
        .collect()
}

/// Which kind of quoted scalar the scanner is inside, if any.
///
/// AN ENUM AND NOT THE QUOTE CHARACTER. The state used to be `Option<char>`, which admits every
/// `char` in the language while only two are reachable, so the scanner needed a branch for a state
/// that cannot exist. The two variants also behave DIFFERENTLY, which is the actual reason to name
/// them: YAML escapes are not one rule.
#[derive(Clone, Copy)]
enum Quoted {
    /// `"…"`: backslash escapes, per YAML 1.2 §5.7.
    Double,
    /// `'…'`: no backslash escape exists; `''` is a literal quote.
    Single,
}

/// Split on top-level commas: a comma inside a quoted scalar or inside a nested `[...]`/`{...}` does
/// not split.
///
/// ## The defect this replaced
///
/// The scanner tracked quotes and NOT escapes. Inside `"…"`, a `\"` was read as the closing quote,
/// so the scanner believed it had left the string, and the next comma split the value in half.
///
/// It reached users through compose healthchecks, where it is expensive: `healthcheck.test` in the
/// `["CMD-SHELL", "…"]` form is taken as `rest.first()`, so a truncated split silently hands the
/// health-checker a FRAGMENT of the command. The fragment fails, the service is marked `unhealthy`
/// forever while answering traffic correctly, and `depends_on: condition: service_healthy` - the one
/// feature built to trust that verdict - never opens. Measured, two services differing only in the
/// health string, everything else identical:
///
/// ```text
/// test: ["CMD-SHELL", "exit 0"]                                       -> healthy
/// test: ["CMD-SHELL", "sh -c \"echo hi, there\" >/dev/null; exit 0"] -> unhealthy
/// ```
///
/// Both commands exit 0. The second contains an escaped quote followed by a comma, which is the
/// ordinary shape of a Python or shell one-liner, and it is why a simple `pg_isready` check passed
/// while a real one did not: the difference was never CMD-SHELL.
///
/// ## Why the two quote styles are not one rule
///
/// YAML gives them different escapes, and treating them alike would trade this defect for another:
///
///   * `"…"` takes backslash escapes. `\"` is a quote that does not close, and `\\` is a backslash
///     that does not escape the character after it.
///   * `'…'` takes NO backslash escape at all. The single escape is `''`, meaning one literal quote,
///     and a `\` inside is an ordinary character. Applying backslash logic here would make
///     `'C:\path\'` swallow the closing quote and run the scan off the end of the value.
///
/// `scalar_str` already draws this distinction when it DECODES a scalar; this is the same rule
/// applied where the scalar's BOUNDARIES are found. The two had to agree and did not.
///
/// Returns borrowed slices: the items are handed straight to `trim`/`split_once`/`scalar_str`, all of
/// which take `&str`, so the owned copy this used to build per item was never read as an owned value.
fn split_top_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut q: Option<Quoted> = None;
    let mut start = 0usize;
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        match q {
            Some(Quoted::Double) => {
                if c == '\\' {
                    // Consume the escaped character WHOLE. This is what makes `\"` not close the
                    // scalar, and equally what makes `\\` not turn the next `"` into an escape.
                    // A trailing lone backslash simply ends the iteration: `next()` yields `None`
                    // and the loop stops, so there is no index to run past.
                    let _ = it.next();
                } else if c == '"' {
                    q = None;
                }
            }
            Some(Quoted::Single) => {
                // A LONE `'` CLOSES, AND `''` NEEDS NO SPECIAL CASE HERE - which is not obvious and
                // is why it is written down rather than left as an omission.
                //
                // YAML's only escape inside single quotes is `''`, one literal quote, and the first
                // version of this consumed the pair to stay inside the scalar. That code could not
                // change a single answer: `''` is TWO quote characters, so reading it as
                // close-then-open leaves the scanner inside or outside at exactly the same
                // positions. Parity is preserved, every split decision is identical, and an
                // injected removal of it stayed green on 584 constructed inputs because there is
                // nothing to catch.
                //
                // Code that cannot affect the output is code a reader will believe does something,
                // and the comment on it claimed a correctness it was not providing. The pair DOES
                // matter where a scalar is DECODED - `scalar_str` turns `''` into `'` - and that is
                // the function that owns the rule. This one only finds boundaries.
                if c == '\'' {
                    q = None;
                }
            }
            None => {
                if c == '"' {
                    q = Some(Quoted::Double);
                } else if c == '\'' {
                    q = Some(Quoted::Single);
                } else if c == '[' || c == '{' {
                    depth += 1;
                } else if c == ']' || c == '}' {
                    // CLAMPED AT ZERO. An unmatched closer is malformed input, and letting the
                    // depth go negative would make every comma after it stop splitting - one stray
                    // character silently swallowing the rest of the line. Refusing to go below the
                    // top level costs nothing on well-formed input, where the counter is balanced.
                    if depth > 0 {
                        depth -= 1;
                    }
                } else if c == ',' && depth == 0 {
                    out.push(&s[start..i]);
                    // `len_utf8` and not `+ 1`: the comma is one byte, but deriving the step from
                    // the character is what keeps this correct if the separator ever is not.
                    start = i + c.len_utf8();
                }
            }
        }
    }
    out.push(&s[start..]);
    out
}

/// A list value for a compose key: either the inline `[…]` scalar or the block `- ` items.
/// Collect `networks.<net>.aliases` across every network of a service's `networks:` node (the map
/// form `networks: {net: {aliases: [db, …]}}`). The list form (`networks: [net]`) has no aliases →
/// empty. Order-stable and de-duplicated.
/// Parse a Docker duration (`10s`, `1m30s`, `2h`, `500ms`, or a bare number of seconds) into SECONDS.
///
/// Compose writes durations, kern's flag takes seconds. The combined forms are the ones that bite: a
/// naive "strip the last unit" reading turns `1m30s` into 0, which would silently mean "no graceful
/// phase" for a service whose author asked for ninety seconds.
///
/// Sub-second values round UP to 1 s: someone writing `500ms` asked for a graceful phase, and 0 would
/// remove it entirely. An unparsable value yields 0, which the caller reports through the flag's own
/// validation rather than guessing a default here.
fn duration_secs(v: &str) -> u64 {
    let t = v.trim();
    if let Ok(n) = t.parse::<u64>() {
        return n; // bare number = seconds
    }
    let (mut total, mut num, mut seen) = (0u64, 0u64, false);
    let mut chars = t.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(d) = c.to_digit(10) {
            num = num.saturating_mul(10).saturating_add(d as u64);
            seen = true;
            continue;
        }
        let unit_secs = match c {
            'h' => 3600,
            'm' => {
                // `ms` is milliseconds, `m` alone is minutes.
                if chars.peek() == Some(&'s') {
                    chars.next();
                    total = total.saturating_add(num.div_ceil(1000).max(1));
                    num = 0;
                    seen = false;
                    continue;
                }
                60
            }
            's' => 1,
            _ => return 0, // unknown unit: refuse to guess
        };
        total = total.saturating_add(num.saturating_mul(unit_secs));
        num = 0;
        seen = false;
    }
    // A trailing bare number (`1m30`) counts as seconds, matching the bare-number case above.
    if seen {
        total = total.saturating_add(num);
    }
    total
}

/// Split a YAML **flow mapping** (`{a: 1, b: {c: 2}}`) into its TOP-LEVEL `key → value` pairs.
///
/// The block form arrives as parsed `children`; the flow form arrives as one opaque scalar, and
/// treating it as a plain string is how `sysctls: {net.core.somaxconn: 1500}` reached the box as a
/// single unparsable argument. Real compose files use both spellings, so both must resolve to the
/// same thing.
///
/// Splitting tracks brace/bracket DEPTH, so a nested value (`nofile: {soft: 1, hard: 2}`) stays whole
/// and a comma inside it is not a separator. The key ends at the first TOP-LEVEL `:`, which keeps a
/// value that itself contains colons (a URL label, an IPv6 address) intact. Returns an empty vec for
/// anything that is not a flow mapping, so callers can fall through to their other forms.
fn parse_inline_map(s: &str) -> Vec<(String, String)> {
    let t = s.trim();
    let Some(body) = t.strip_prefix('{').and_then(|b| b.strip_suffix('}')) else {
        return Vec::new();
    };
    // Top-level comma split.
    let mut items: Vec<&str> = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (i, c) in body.char_indices() {
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(&body[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    items.push(&body[start..]);

    let unquote = |v: &str| -> String {
        let v = v.trim();
        v.strip_prefix('"')
            .and_then(|r| r.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
            .unwrap_or(v)
            .to_string()
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        // First TOP-LEVEL ':' separates key from value.
        let mut d = 0usize;
        let mut cut = None;
        for (i, c) in item.char_indices() {
            match c {
                '{' | '[' => d += 1,
                '}' | ']' => d = d.saturating_sub(1),
                ':' if d == 0 => {
                    cut = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let Some(cut) = cut else { continue }; // no `k: v` shape - skip, never guess
        let k = unquote(&item[..cut]);
        if !k.is_empty() {
            out.push((k, unquote(&item[cut + 1..])));
        }
    }
    out
}

/// `extra_hosts:` → kern `--add-host` specs, normalised to `name:ip`.
///
/// Docker accepts three spellings and all three appear in real files:
///   `extra_hosts: ["api.local:10.0.0.5"]`   (list, colon)
///   `extra_hosts: ["api.local=10.0.0.5"]`   (list, equals - the newer spelling)
///   `extra_hosts: {api.local: 10.0.0.5}`    (mapping)
/// An entry with no separator cannot name a host AND an address, so it is dropped with a warning
/// instead of being forwarded: kern would refuse the whole box over one malformed line, and a stack
/// that fails to start is worse than one host alias missing (which the warning names precisely).
/// A `key: value` mapping (or an already-joined `key<sep>value` list) flattened to `key<sep>value`
/// strings. Used for `sysctls:`, which Docker accepts in both shapes.
fn collect_kv(node: &Node, sep: char) -> Vec<String> {
    // ONE source wins, in this order - they must never be summed. The lexer already expands a FLOW
    // mapping (`{a: 1}`) into `children`, while `list_value` still hands back the raw `{a: 1}` text:
    // consulting both appended that raw text as if it were an entry, and the box received
    // `--sysctl {net.core.somaxconn: 1500}` (a hard error) or an unusable label.
    if !node.children.is_empty() {
        return node
            .children
            .iter()
            .map(|(k, def)| {
                let v = def.scalar.as_deref().map(scalar_str).unwrap_or_default();
                format!("{k}{sep}{v}")
            })
            .collect();
    }
    if let Some(sc) = &node.scalar {
        let pairs = parse_inline_map(sc);
        if !pairs.is_empty() {
            return pairs
                .into_iter()
                .map(|(k, v)| format!("{k}{sep}{v}"))
                .collect();
        }
    }
    // List form: `- KEY=VALUE`.
    list_value(node)
        .into_iter()
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
        .collect()
}

/// `ulimits:` → `NAME=SOFT:HARD` specs. Docker allows a scalar (`nofile: 1024`, meaning soft == hard)
/// and a mapping (`nofile: {soft: 20000, hard: 40000}`); a mapping missing one bound reuses the other,
/// which is what Docker does and keeps `soft <= hard` true by construction. Values are NOT validated
/// here - the box owns the resource-name table and the bounds check, so there is exactly one authority.
fn collect_ulimits(node: &Node, svc: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // Flow mapping, flat (`{nofile: 1024}`) or nested (`{nofile: {soft: 1, hard: 2}}`). Silently
    // dropping it (the pre-fix behaviour) meant a limit the operator wrote was simply not in force.
    if node.children.is_empty() {
        if let Some(sc) = &node.scalar {
            for (name, val) in parse_inline_map(sc) {
                let inner = parse_inline_map(&val);
                if inner.is_empty() {
                    if !val.trim().is_empty() {
                        out.push(format!("{name}={}", val.trim()));
                    }
                    continue;
                }
                let get = |k: &str| {
                    inner
                        .iter()
                        .find(|(ik, _)| ik == k)
                        .map(|(_, v)| v.trim().to_string())
                        .filter(|v| !v.is_empty())
                };
                match (get("soft"), get("hard")) {
                    (Some(s), Some(h)) => out.push(format!("{name}={s}:{h}")),
                    (Some(s), None) => out.push(format!("{name}={s}")),
                    (None, Some(h)) => out.push(format!("{name}={h}")),
                    (None, None) => warn(&format!(
                    "service '{svc}': ulimits '{name}' has neither a value nor soft/hard - ignored"
                )),
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    for (name, def) in &node.children {
        // Scalar form: `nofile: 1024`, AND the one-line mapping `nofile: {soft: N, hard: M}`, which
        // is a scalar to this parser. Without the inline-map test the brace text was passed through
        // as the value and the box refused the whole invocation with `usage: kern --ulimit
        // NAME=SOFT[:HARD]`, so a service using Docker's flow spelling never started - and under
        // `up -d` the reader saw only "failed to start". Sentry writes the block form, which is why
        // this survived: the two spellings mean the same thing and only one of them worked.
        if let Some(sc) = &def.scalar {
            let v = scalar_str(sc);
            let inline = parse_inline_map(&v);
            if !inline.is_empty() {
                let get = |k: &str| {
                    inline
                        .iter()
                        .find(|(ik, _)| ik == k)
                        .map(|(_, iv)| iv.trim().to_string())
                        .filter(|iv| !iv.is_empty())
                };
                match (get("soft"), get("hard")) {
                    (Some(sv), Some(h)) => out.push(format!("{name}={sv}:{h}")),
                    (Some(sv), None) => out.push(format!("{name}={sv}")),
                    (None, Some(h)) => out.push(format!("{name}={h}")),
                    (None, None) => warn(&format!(
                        "service '{svc}': ulimits '{name}' has neither a value nor soft/hard - ignored"
                    )),
                }
                continue;
            }
            if !v.trim().is_empty() {
                out.push(format!("{name}={}", v.trim()));
                continue;
            }
        }
        // Mapping form: `nofile: {soft: N, hard: M}`.
        let get = |k: &str| -> Option<String> {
            def.child(k)
                .and_then(|n| n.scalar.as_deref())
                .map(scalar_str)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        match (get("soft"), get("hard")) {
            (Some(s), Some(h)) => out.push(format!("{name}={s}:{h}")),
            (Some(s), None) => out.push(format!("{name}={s}")),
            (None, Some(h)) => out.push(format!("{name}={h}")),
            (None, None) => warn(&format!(
                "service '{svc}': ulimits '{name}' has neither a value nor soft/hard - ignored"
            )),
        }
    }
    out
}

fn collect_extra_hosts(node: &Node, svc: &str) -> Vec<String> {
    // Normalise `name=ip` / `name:ip` to kern's `name:ip`, splitting on the FIRST separator so an
    // IPv6 value keeps its colons.
    let norm = |entry: &str, out: &mut Vec<String>| {
        let entry = entry.trim();
        if entry.is_empty() {
            return;
        }
        let cut = match (entry.find('='), entry.find(':')) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => {
                warn(&format!(
                    "service '{svc}': extra_hosts entry '{entry}' has no ':' or '=' separator - ignored"
                ));
                return;
            }
        };
        let (host, ip) = (entry[..cut].trim(), entry[cut + 1..].trim());
        if host.is_empty() || ip.is_empty() {
            warn(&format!(
                "service '{svc}': extra_hosts entry '{entry}' is incomplete - ignored"
            ));
            return;
        }
        out.push(format!("{host}:{ip}"));
    };

    let mut out: Vec<String> = Vec::new();
    // ONE source, in precedence order - summing them would append the raw `{...}` text of a flow
    // mapping that the lexer has already expanded into `children`.
    if !node.children.is_empty() {
        for (host, def) in &node.children {
            let ip = def.scalar.as_deref().map(scalar_str).unwrap_or_default();
            if host.is_empty() || ip.trim().is_empty() {
                warn(&format!(
                    "service '{svc}': extra_hosts entry '{host}' has no address - ignored"
                ));
                continue;
            }
            out.push(format!("{host}:{}", ip.trim()));
        }
        return out;
    }
    if let Some(sc) = &node.scalar {
        let pairs = parse_inline_map(sc);
        if !pairs.is_empty() {
            for (host, ip) in pairs {
                if !host.is_empty() && !ip.trim().is_empty() {
                    out.push(format!("{host}:{}", ip.trim()));
                }
            }
            return out;
        }
    }
    for raw in list_value(node) {
        norm(&raw, &mut out);
    }
    out
}

/// The network names a service declares, in BOTH spellings compose allows.
///
/// The mapping form (`networks: {rete: {aliases: [...]}}`) puts the names in `children`; the list
/// form (`networks: [rete_a, rete_b]`) puts them in `items`. Reading only one of the two would make
/// the internal-network decision below depend on how the author wrote the file, and the list form is
/// the more common of the two.
fn collect_net_names(networks: &Node) -> Vec<String> {
    if !networks.children.is_empty() {
        return networks
            .children
            .iter()
            .map(|(n, _)| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .collect();
    }
    list_value(networks)
        .into_iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect()
}

/// The top-level networks marked `internal: true`.
///
/// Collected from the whole document before any service is read, the same way `collect_secret_files`
/// is, because the top-level `networks:` block may appear AFTER `services:` in the file and a
/// single-pass decision would then depend on key order.
/// Top-level `volumes:` entries declared `external: true`, as `compose key -> the name kern must
/// mount`.
///
/// THE MAP IS NOT AN IDENTITY, and treating it as one would make the check and the mount disagree.
/// A declaration may carry `name:` to point at a volume whose real name differs from the key the
/// services write (`pgdata: {external: true, name: prod_pgdata}`), and then the volume that has to
/// exist is `prod_pgdata` while every service says `pgdata`. Returning the pair lets the caller
/// rewrite the mount and check the same string.
///
/// `external:` also has a long form (`external: {name: x}`), which is deprecated by the Compose
/// Specification but still in the wild; it declares external-ness by its presence, so it counts.
///
/// THE OVERRIDE NAME IS VALIDATED AS A VOLUME NAME, and the first version was not. MEASURED: with
/// `name: /var/tmp/x` the rewrite produced the `-v` source `/var/tmp/x`, which kern's `-v` classifier
/// reads as a HOST PATH, and the box bind-mounted that directory and read a file out of it. A compose
/// file can already ask for a bind mount in the service's own `volumes:` list, so this granted no
/// capability the file did not have - but it moved the request out of the line a reader looks at and
/// into a top-level block, and Docker would refuse it outright (there `name:` is a volume name and
/// never a path). Refusing matches Docker and keeps the mount legible where it is written.
fn collect_external_volumes(
    root: &Node,
) -> Result<std::collections::HashMap<String, String>, String> {
    let mut out = std::collections::HashMap::new();
    let Some(vols) = root.child("volumes") else {
        return Ok(out);
    };
    for (key, def) in &vols.children {
        let Some(ext) = def.child("external") else {
            continue;
        };
        // `external: false` is the default written out, and it is NOT a declaration of external-ness.
        if ext.scalar.is_some() && !scalar_is_true(ext) {
            continue;
        }
        // `name:` at either level: the modern spelling is a sibling of `external:`, the deprecated
        // one is nested under it.
        let renamed = def
            .child("name")
            .or_else(|| ext.child("name"))
            .and_then(|n| n.scalar.as_deref())
            .map(scalar_str)
            .filter(|s| !s.is_empty());
        let key = key.trim().to_string();
        let real = renamed.unwrap_or_else(|| key.clone());
        if !kern_common::valid_resource_name(&real) {
            return Err(format!(
                "volume '{key}' declares `name: {real}`, which is not a volume name (letters, \
                 digits, `_`, `.` and `-` only, no leading `-` or `.`, at most 64 characters). \
                 `name:` renames the VOLUME; to mount a host path, write it in the service's own \
                 `volumes:` list, where a reader can see it."
            ));
        }
        out.insert(key, real);
    }
    Ok(out)
}

/// The top-level volumes that are not external and carry `name:`: key -> the name to mount.
///
/// IGNORED BEFORE, and MEASURED (Grok's round 17, case y06): `data: {name: app-explicit}` gave
/// `<project>_data`, where Docker creates and mounts `app-explicit`.
fn collect_renamed_volumes(
    root: &Node,
) -> Result<std::collections::HashMap<String, String>, String> {
    let mut out = std::collections::HashMap::new();
    let Some(vols) = root.child("volumes") else {
        return Ok(out);
    };
    for (key, def) in &vols.children {
        if def
            .child("external")
            .is_some_and(|e| e.scalar.is_none() || scalar_is_true(e))
        {
            continue; // `collect_external_volumes` reads its `name:`
        }
        let Some(real) = def
            .child("name")
            .and_then(|n| n.scalar.as_deref())
            .map(scalar_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let key = key.trim().to_string();
        if !kern_common::valid_resource_name(&real) {
            return Err(format!(
                "volume '{key}' declares `name: {real}`, which is not a volume name (letters, \
                 digits, `_`, `.` and `-` only, no leading `-` or `.`, at most 64 characters)"
            ));
        }
        out.insert(key, real);
    }
    Ok(out)
}

/// Mount each renamed volume by its name, and say so on the box (see [`ComposeBox::named_volumes`]).
fn mark_renamed_volumes(
    boxes: &mut [ComposeBox],
    renamed: &std::collections::HashMap<String, String>,
) {
    if renamed.is_empty() {
        return;
    }
    for b in boxes.iter_mut() {
        for v in &mut b.volumes {
            let Some((src, rest)) = v.split_once(':') else {
                continue;
            };
            let Some(real) = renamed.get(src) else {
                continue;
            };
            b.named_volumes.push(real.clone());
            *v = format!("{real}:{rest}");
        }
        for (key, _) in &mut b.volume_paths {
            if let Some(real) = renamed.get(key.as_str()) {
                *key = real.clone();
            }
        }
        b.named_volumes.sort();
        b.named_volumes.dedup();
    }
}

/// What a top-level volume's `driver`/`driver_opts` ask for, read as Docker's `local` driver reads them.
#[derive(Debug, Clone, PartialEq)]
enum VolumeDriverDecl {
    /// `type: none` (or `bind`), `o: bind`, `device: <dir>`: the volume's files are in that directory.
    Bind(String),
    /// `type: tmpfs`: memory, with `o: size=N` when given.
    Tmpfs(Option<String>),
}

/// The top-level volumes whose `driver`/`driver_opts` say where their files are.
///
/// SILENTLY IGNORED BEFORE, and MEASURED: `driver_opts: {type: none, o: bind, device: /srv/x}` put
/// the data in a kern volume of its own while `/srv/x`, where Docker writes it, stayed empty. On a
/// server that is the form a stack keeps its data on a disk with. Every shape Docker's local driver
/// takes is honoured, and anything else is refused with what to write instead: nothing is ignored.
fn collect_volume_drivers(
    root: &Node,
) -> Result<std::collections::HashMap<String, VolumeDriverDecl>, String> {
    let mut out = std::collections::HashMap::new();
    let Some(vols) = root.child("volumes") else {
        return Ok(out);
    };
    let text = |n: Option<&Node>| -> Option<String> {
        n.and_then(|n| n.scalar.as_deref())
            .map(scalar_str)
            .filter(|s| !s.is_empty())
    };
    for (key, def) in &vols.children {
        let key = key.trim().to_string();
        if def.child("external").is_some_and(scalar_is_true) {
            continue;
        }
        let driver = text(def.child("driver"));
        if let Some(d) = driver.as_deref().filter(|d| *d != "local") {
            return Err(format!(
                "volume '{key}' uses the volume driver '{d}'; kern has Docker's local driver only. \
                 For a NAS use `driver_opts: {{type: nfs, o: addr=HOST, device: \":/export\"}}` or \
                 mount it on the host and use `device:` with `type: none, o: bind`"
            ));
        }
        let Some(opts) = def.child("driver_opts") else {
            continue;
        };
        let typ = text(opts.child("type"));
        let o = text(opts.child("o")).unwrap_or_default();
        let device = text(opts.child("device"));
        let o_has = |k: &str| o.split(',').any(|x| x.trim() == k);
        let o_val = |k: &str| {
            o.split(',')
                .find_map(|x| x.trim().strip_prefix(&format!("{k}=")).map(str::to_string))
        };
        let decl = match typ.as_deref() {
            Some("none" | "bind") | None if o_has("bind") || o_has("rbind") || typ.is_some() => {
                let dev = device.ok_or_else(|| {
                    format!("volume '{key}': a bind volume names its directory in `device:`")
                })?;
                if !dev.starts_with('/') {
                    return Err(format!(
                        "volume '{key}': `device: {dev}` must be an absolute path, as Docker's local \
                         driver requires"
                    ));
                }
                VolumeDriverDecl::Bind(dev)
            }
            // A NETWORK SHARE IS REFUSED HERE, with the way that works. kern mounts `nfs://` and
            // `smb://` for a foreground box only, and a stack's services are detached: translated, the
            // mount failed at start with a sentence about `-d` (MEASURED). Mounted on the host, the
            // share is a directory, and a bind volume puts the stack's data on it.
            Some(t @ ("nfs" | "nfs4" | "cifs" | "smb")) => {
                return Err(format!(
                    "volume '{key}': `driver_opts: {{type: {t}}}` - kern mounts a network share for a \
                     foreground box (`kern run -v nfs://host/path:/dst`), not for a stack's services. \
                     Mount the share on the host (fstab, autofs, your file manager) and use `type: \
                     none, o: bind, device: <its mount point>`"
                ))
            }
            Some("tmpfs") => VolumeDriverDecl::Tmpfs(o_val("size")),
            Some(t) => {
                return Err(format!(
                    "volume '{key}': `driver_opts` type '{t}' is not one kern mounts (it takes none \
                     with o: bind, nfs, cifs and tmpfs); mount it on the host and use `type: none, \
                     o: bind, device: <dir>`"
                ))
            }
            None => continue,
        };
        out.insert(key, decl);
    }
    Ok(out)
}

/// Point each service's mount of a declared volume where its driver options say.
fn apply_volume_drivers(
    boxes: &mut [ComposeBox],
    drivers: &std::collections::HashMap<String, VolumeDriverDecl>,
) {
    if drivers.is_empty() {
        return;
    }
    for b in boxes.iter_mut() {
        let mut keep = Vec::with_capacity(b.volumes.len());
        for v in std::mem::take(&mut b.volumes) {
            let decl = v
                .split_once(':')
                .and_then(|(src, _)| drivers.get(src).map(|d| (src, d)));
            match decl {
                Some((src, VolumeDriverDecl::Bind(dev))) => {
                    let pair = (src.to_string(), dev.clone());
                    if !b.volume_paths.contains(&pair) {
                        b.volume_paths.push(pair);
                    }
                    keep.push(v);
                }
                Some((_, VolumeDriverDecl::Tmpfs(size))) => {
                    let dst = v.split(':').nth(1).unwrap_or_default();
                    b.tmpfs_from_volumes.push(match size {
                        Some(n) => format!("{dst}:size={n}"),
                        None => dst.to_string(),
                    });
                }
                None => keep.push(v),
            }
        }
        b.volumes = keep;
    }
}

/// Mark (and, where `name:` renames them, rewrite) the mounts of volumes declared `external: true`.
///
/// AFTER THE WHOLE FILE IS READ, not while the service is converted: `volumes:` at the top level is
/// legal below `services:`, and `volumes_from` inheritance adds entries to a box after its own
/// conversion has finished. Running this before either would mark a subset and let the rest through,
/// which is the failure this exists to prevent.
fn mark_external_volumes(
    boxes: &mut [ComposeBox],
    external: &std::collections::HashMap<String, String>,
) {
    if external.is_empty() {
        return;
    }
    for b in boxes.iter_mut() {
        for v in &mut b.volumes {
            let Some((src, rest)) = v.split_once(':') else {
                continue;
            };
            let Some(real) = external.get(src) else {
                continue;
            };
            b.external_volumes.push(real.clone());
            if real != src {
                *v = format!("{real}:{rest}");
            }
        }
        b.external_volumes.sort();
        b.external_volumes.dedup();
    }
}

/// The subnet a top-level network declares, as `networks.<name>.ipam.config[].subnet`.
///
/// WHY IT IS READ AT ALL. A file that pins services with `ipv4_address:` declares the network those
/// addresses belong to, and kern used to invent its own bridge network instead: the declared
/// addresses then fell outside it and a peer that hard-coded one had no route. With the file's own
/// subnet on the bridge, the address the file wrote IS the address the service answers on, which is
/// exactly what Docker does and the only way this key is honoured rather than approximated.
///
/// THE FIRST `subnet` OF THE FIRST NETWORK THAT HAS ONE. A file may declare several networks with
/// several subnets; one bridge can carry one of them, so kern takes the first and the driver refuses
/// to use it when a service's address falls outside. Guessing which of several was meant would be a
/// silent choice about where a service answers.
fn collect_network_subnets(root: &Node) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let Some(nets) = root.child("networks") else {
        return out;
    };
    for (name, def) in &nets.children {
        let Some(ipam) = def.child("ipam") else {
            continue;
        };
        let Some(config) = ipam.child("config") else {
            continue;
        };
        // `config:` IS A SEQUENCE OF MAPPINGS, AND THIS PARSER FOLDS EACH ITEM INTO ONE INLINE
        // SCALAR: a block item `- subnet: 172.28.0.0/16` arrives as the text `{subnet:
        // 172.28.0.0/16}`, exactly as `reconstruct_volume_item` documents for the long-form volume.
        // Walking `children` finds nothing, which is what it did: the file's own network was never
        // read and the bridge got one kern invented.
        for item in list_value(config) {
            let inner = item.trim().trim_start_matches('{').trim_end_matches('}');
            for field in split_top_commas(inner) {
                let Some((k, v)) = field.split_once(':') else {
                    continue;
                };
                if k.trim() != "subnet" {
                    continue;
                }
                let v = scalar_str(v).trim().to_string();
                if !v.is_empty() {
                    out.push((name.trim().to_string(), v));
                    break;
                }
            }
            if out.last().is_some_and(|(n, _)| n == name.trim()) {
                break;
            }
        }
    }
    out
}

/// The networks this file declares `external: true`, which under Docker are shared BETWEEN projects.
///
/// MEASURED, and silent until now: two files each declaring `networks: {proxy: {external: true}}`,
/// one service in each. Under Docker they meet on that network and resolve each other by name; it
/// is the reverse-proxy pattern (Traefik or nginx-proxy in one stack, the applications in others).
/// Under kern the second service printed `NON_RISOLVE` and nothing said why: a kern stack's network
/// is its POD, and a pod belongs to one project.
///
/// Named rather than fixed, because sharing one namespace across projects is a different design and
/// not a message. The line says what will happen, so the reader does not debug DNS.
fn collect_external_networks(root: &Node) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(nets) = root.child("networks") {
        for (name, def) in &nets.children {
            if def.child("external").is_some_and(scalar_is_true) {
                out.push(name.trim().to_string());
            }
        }
    }
    out
}

fn collect_internal_networks(root: &Node) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    if let Some(nets) = root.child("networks") {
        for (name, def) in &nets.children {
            if def.child("internal").is_some_and(scalar_is_true) {
                out.insert(name.trim().to_string());
            }
        }
    }
    out
}

/// The `networks:` sentence for the wiring this run will use.
///
/// A FUNCTION AND NOT TWO CALL SITES CHOOSING: the note is emitted from two places (the top-level
/// block and a per-service key), and the whole point of `warn_once` is that they agree. Two `if`s
/// would be two chances to say opposite things about one file.
/// Which `internal: true` sentence this run owes the reader, or `None` when it owes none.
///
/// A FUNCTION BECAUSE THE DECISION IS THE BEHAVIOUR, and a decision made inline at a `warn_once`
/// call can be asserted by nothing: a mutation that swapped the two sentences left the test suite
/// green, which is how this function came to exist. The same reasoning already produced
/// [`networks_note`] and the `returned rather than printed` notes in the driver.
///
/// The three arms are the whole truth table. In a pod with every service confined, the driver
/// creates the pod with `--no-outbound` and the key IS honoured, so there is nothing to say - and
/// saying "not applied" there would be the parser contradicting the run. In a pod with any service
/// outside, it is dropped. Without a pod it is always satisfied AND always over-applied, so the note
/// fires whenever the key appears at all.
#[must_use]
pub const fn internal_note(
    net: crate::StackNet,
    stack_internal_only: bool,
) -> Option<&'static str> {
    match net {
        crate::StackNet::Pod if stack_internal_only => None,
        crate::StackNet::Pod => Some(INTERNAL_NOT_APPLIED),
        // A bridge member has its own namespace and its own NAT, exactly as under `--no-pod`, and
        // a member whose networks are all internal gets none: the same fact, the same sentence.
        crate::StackNet::PerService | crate::StackNet::Bridged => {
            Some(INTERNAL_SATISFIED_BY_NO_POD)
        }
        // The driver has not chosen the wiring yet and will say this itself once it has.
        crate::StackNet::Undecided => None,
    }
}

#[must_use]
pub const fn networks_note(net: crate::StackNet) -> Option<&'static str> {
    match net {
        crate::StackNet::Pod => Some(NETWORKS_IGNORED),
        crate::StackNet::PerService => Some(NETWORKS_SEGREGATED),
        crate::StackNet::Bridged => Some(NETWORKS_BRIDGED),
        crate::StackNet::Undecided => None,
    }
}

/// The sentence a stack is owed about `ipv4_address:`, once the wiring is settled.
///
/// THE KEY IS HALF-CLOSED AND THE HALF DEPENDS ON THE WIRING, which is exactly why this cannot be
/// said by the parser. In one shared namespace every service's address lands on the one loopback, so
/// a peer that hard-codes the address reaches the service and the key is honoured: measured on a
/// two-service file, `web` connecting to `172.28.1.10:6000` read back what `db` was serving, three
/// runs out of three, where before the change there was no route at all. With a namespace per
/// service a box claims only its OWN address, so the service answers on it and a PEER still cannot
/// reach it. Saying "applied" in that case would be the same defect this branch exists to remove.
#[must_use]
pub fn net_ipv4_note(net: crate::StackNet, pairs: &[(String, String)]) -> Option<String> {
    if pairs.is_empty() {
        return None;
    }
    let rendered: Vec<String> = pairs.iter().map(|(a, b)| format!("{a} at {b}")).collect();
    let shown: Vec<&str> = rendered.iter().map(String::as_str).collect();
    let list = crate::name_list(&shown);
    match net {
        crate::StackNet::Pod => Some(format!(
            "`ipv4_address:` is applied here ({list}): each address is claimed as a /32 on the \
             stack's shared loopback, so a peer that connects to the literal address reaches the \
             service. In one namespace it is the PORT that selects the service and not the address, \
             so a stack whose services share an internal port is wired with a namespace per service \
             instead, where the two cannot be confused"
        )),
        crate::StackNet::PerService => Some(format!(
            "`ipv4_address:` is claimed only where each service itself runs ({list}), because this \
             stack has a namespace per service: the service answers on its own address, and a PEER \
             connecting to that literal address still has no route to it. Peers reach each other by \
             name, so use the service name rather than a fixed address, which also keeps the file \
             working under Docker"
        )),
        // A bridge honours the address exactly, and the driver says so with
        // `net_ipv4_bridge_note`, which knows the network it is honoured on.
        crate::StackNet::Bridged | crate::StackNet::Undecided => None,
    }
}

/// The sentence a `--bridge` stack is owed about `ipv4_address:`, which is the one wiring that
/// honours the key exactly.
///
/// A THIRD SENTENCE AND NOT A THIRD ARM OF [`net_ipv4_note`], because it is not a variation on the
/// other two: in a pod the address is an alias on a shared loopback and the PORT selects the
/// service, with a namespace per service the peer has no route at all, and on a bridge the address
/// IS the service's address on a real network - the same thing Docker gives it. Folding three
/// different facts into one function keyed on an enum with two wiring values is how the first two
/// came to say each other's sentence.
#[must_use]
pub fn net_ipv4_bridge_note(cidr: &str, pairs: &[(String, String)]) -> Option<String> {
    if pairs.is_empty() {
        return None;
    }
    let rendered: Vec<String> = pairs.iter().map(|(a, b)| format!("{a} at {b}")).collect();
    let shown: Vec<&str> = rendered.iter().map(String::as_str).collect();
    Some(format!(
        "`ipv4_address:` is honoured exactly here ({}): the bridge carries this file's own network \
         {cidr}, so the address the file pinned IS the address the service answers on and a peer \
         that hard-codes it reaches that service and no other",
        crate::name_list(&shown)
    ))
}

/// The sentence a stack is owed about `network_mode: service:X`, once the wiring is settled.
///
/// A FUNCTION AND NOT AN INLINE `warn`, so a test can ask what the stack was told for a given
/// wiring. This key had a sentence at parse time and it was WRONG in the wiring kern now picks by
/// itself: it said "kern already does this" and pointed the reader at `--no-pod` as the case to
/// worry about, while kern selects that case from the file. MEASURED on the corpus: 75 files use the
/// key and 20 of them get the per-service wiring, so the reassurance was false for one file in four
/// that reads it.
///
/// THE TWO ARMS ARE DIFFERENT CLAIMS, not two phrasings. In one namespace the key is satisfied
/// exactly: the services do share a stack, a loopback and a route. In a namespace per service the
/// membership is inherited (so the pair resolves and gets a relay, which is the half kern can give)
/// and the rest is not, and the half that is missing is the reason people write this key: a service
/// pinned behind a VPN or proxy container egresses through it. Saying "not shared" without saying
/// where the traffic goes instead would leave the reader believing the safer of the two readings.
#[must_use]
pub fn net_share_note(net: crate::StackNet, pairs: &[(String, String)]) -> Option<String> {
    if pairs.is_empty() {
        return None;
    }
    let rendered: Vec<String> = pairs.iter().map(|(a, b)| format!("{a} -> {b}")).collect();
    let shown: Vec<&str> = rendered.iter().map(String::as_str).collect();
    let list = crate::name_list(&shown);
    match net {
        crate::StackNet::Pod => Some(format!(
            "'network_mode: service:' is satisfied here ({list}): every service in this stack shares \
             ONE network namespace, so each of these reaches the service it names on 127.0.0.1 and \
             leaves through the same route"
        )),
        crate::StackNet::PerService | crate::StackNet::Bridged => Some(format!(
            "'network_mode: service:' is satisfied here ({list}): each of these services JOINS the \
             network namespace of the one it names, as under Docker, so it shares that service's \
             127.0.0.1 and leaves through its route (a service put behind a VPN or a proxy \
             container stays behind it), and has no address or name of its own on the stack's \
             networks"
        )),
        crate::StackNet::Undecided => None,
    }
}

/// Name the per-service network sub-keys kern does NOT honour, one line per service.
///
/// SILENCE HERE WAS THE WORST DEFECT THIS PARSER HAD. MEASURED before this existed, on a file
/// pinning a service to a fixed address inside a declared subnet: kern printed nothing at all, the
/// service started, its name and its alias resolved, and a peer connecting to the literal
/// `172.28.1.10` got `FALLITO`. Under Docker that address answers. A difference nobody is told about
/// is exactly what this compose implementation refuses to ship, and it was being counted as a clean
/// file by the very measurement used to claim compatibility - the instrument was kern's own
/// warnings, so a gap kern did not know about was invisible to it.
///
/// WHAT KERN CAN AND CANNOT DO WITH THESE. `aliases` is honoured (extra names in the shared hosts
/// file, or extra `--add-host` entries without a pod). A fixed `ipv4_address`/`ipv6_address` is not:
/// a kern stack has no user-defined subnet to allocate it from - services meet on loopback in a pod
/// and on per-service loopback aliases without one - so the address simply does not exist anywhere.
/// `priority` orders which network's gateway a container defaults to, which needs more than one
/// gateway to mean anything. `link_local_ips` and `mac_address` need an interface kern does not give
/// a box.
///
/// NAMED, NOT REFUSED: every one of these files runs, reaches its peers by name and by alias, and
/// the only thing that does not work is a hard-coded address. Refusing the file would take away far
/// more than the gap costs.
fn unhonoured_net_keys(networks: &Node) -> Vec<&'static str> {
    /// The per-service `networks:` sub-keys kern cannot honour, in the order they are reported.
    ///
    /// A TABLE AND NOT A `matches!`, so the set is one list a reader can check against the Compose
    /// Specification rather than a pattern spread across a condition and a mapping.
    // `ipv4_address` LEFT THIS TABLE WHEN IT STOPPED BEING UNHONOURED. It is now claimed as a /32 on
    // the box's loopback, so the literal address exists; what a peer can do with it depends on the
    // wiring, and that sentence is said by the driver, where the wiring is known. `ipv6_address`
    // stays: kern claims no IPv6 address for a box.
    const UNHONOURED: [&str; 4] = ["ipv6_address", "link_local_ips", "priority", "gw_priority"];
    // ITERATED OVER THE TABLE, NOT OVER THE FILE, so the order of the report is the order of this
    // list and not the order the author happened to type the keys in. A message whose wording depends
    // on the input's layout is one that reads differently for two files that mean the same thing.
    UNHONOURED
        .iter()
        .copied()
        .filter(|u| {
            networks
                .children
                .iter()
                .any(|(_net, def)| def.children.iter().any(|(k, _)| k.trim() == *u))
        })
        .collect()
}

/// Say it, once per service, when there is something to say.
fn warn_unhonoured_net_keys(networks: &Node, service: &str) {
    let seen = unhonoured_net_keys(networks);
    if seen.is_empty() {
        return;
    }
    warn(&format!(
        "service '{service}': under `networks:` the key(s) {} are NOT applied - a kern stack has no \
         user-defined subnet to allocate an address from (services meet on loopback in a pod, and on \
         per-service loopback aliases without one), so a peer that connects to a hard-coded address \
         will not reach it. The service name and its `aliases:` DO resolve; use those instead of a \
         fixed address, which also keeps the file working under Docker",
        seen.iter()
            .map(|k| format!("`{k}`"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
}

/// The literal addresses a service is pinned to under `networks.<net>.ipv4_address`.
///
/// ONE PER NETWORK, IN FILE ORDER, and all of them: a service on two networks has two addresses and
/// keeping only the first would drop a peer's route without saying so. Validated as IPv4 literals
/// here rather than passed on as text, so a typo is caught while the file is being read instead of
/// by a box that cannot say which key it came from.
fn collect_net_ipv4(networks: &Node) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (_net, def) in &networks.children {
        let Some(node) = def.child("ipv4_address") else {
            continue;
        };
        let Some(v) = node.scalar.as_deref().map(scalar_str) else {
            continue;
        };
        let v = v.trim();
        if v.parse::<std::net::Ipv4Addr>().is_ok() && !out.iter().any(|o| o == v) {
            out.push(v.to_string());
        }
    }
    out
}

fn collect_net_aliases(networks: &Node) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (_net, def) in &networks.children {
        if let Some(aliases) = def.child("aliases") {
            for a in list_value(aliases) {
                let a = a.trim().to_string();
                if !a.is_empty() && !out.contains(&a) {
                    out.push(a);
                }
            }
        }
    }
    out
}

fn list_value(node: &Node) -> Vec<String> {
    if let Some(sc) = &node.scalar {
        if sc.trim_start().starts_with('[') {
            return parse_inline_list(sc);
        }
        // A bare scalar where a list is expected (`command: echo hi`) → single element.
        return vec![scalar_str(sc)];
    }
    node.items
        .iter()
        .map(|it| {
            // A block item may itself be an inline list element or a quoted string.
            scalar_str(it)
        })
        .collect()
}

/// How many `include:` levels deep a chain may go before it is treated as a mistake. A real
/// project nests one or two; the bound exists so a hostile set of files cannot drive unbounded
/// recursion, IN ADDITION to the exact-cycle guard, which gives the honest case a better message.
const MAX_INCLUDE_DEPTH: usize = 16;

/// Where an `include:` chain stands while one document is being read.
///
/// `root` is the PROJECT directory, the canonical directory of the top-level file: every file an
/// include names, and every relative path inside an included model, must stay beneath it. That is
/// kern's rule for every other path a compose file writes (a build context, a bind source, a
/// secret file), and an included file is not allowed to be the way around it. `files` are the
/// included files already open above this one, canonical, so a cycle is named instead of recursed.
#[derive(Clone, Debug)]
pub(crate) struct IncludeChain {
    root: Option<std::path::PathBuf>,
    files: Vec<std::path::PathBuf>,
}

impl IncludeChain {
    /// The chain for a top-level document read from `dir`, or one with no root when the text is
    /// not a file on disk (an `include:` there is refused with that reason).
    pub(crate) fn top(dir: Option<&std::path::Path>) -> Self {
        IncludeChain {
            root: dir.and_then(|d| std::fs::canonicalize(d).ok()),
            files: Vec::new(),
        }
    }
}

/// One `include:` entry, in either spelling of the Specification:
///
/// ```yaml
/// include:
///   - infra/redis.yml                       # short: one file
///   - path: [infra/db.yml, infra/db.override.yml]
///     project_directory: infra              # where the model's relative paths resolve
///     env_file: infra/db.env                # what its `${VAR}` interpolate against
/// ```
#[derive(Debug, Default, PartialEq, Eq)]
struct IncludeEntry {
    /// The model's file, then the files that override it, merged in that order.
    paths: Vec<String>,
    project_directory: Option<String>,
    env_files: Vec<String>,
}

/// A scalar or an inline list, as the Specification allows for `path` and `env_file`.
fn scalar_or_list(v: &str) -> Vec<String> {
    let v = v.trim();
    if v.starts_with('[') {
        parse_inline_list(v)
            .iter()
            .map(|s| scalar_str(s))
            .filter(|s| !s.is_empty())
            .collect()
    } else if v.is_empty() {
        Vec::new()
    } else {
        vec![scalar_str(v)]
    }
}

/// The entries of a top-level `include:` node.
fn include_entries(node: &Node) -> Result<Vec<IncludeEntry>, String> {
    if !node.children.is_empty() {
        return Err(
            "`include:` is a LIST of files (`- path.yml`, or `- path: …` entries), not a mapping"
                .to_string(),
        );
    }
    let mut raw: Vec<String> = Vec::new();
    if let Some(sc) = node.scalar.as_deref() {
        let t = sc.trim();
        if t.starts_with('[') {
            raw.extend(parse_inline_list(t));
        } else if !t.is_empty() {
            return Err(format!(
                "`include: {t}`: the value is a list of files; write `include: [{t}]` or a `- {t}` entry"
            ));
        }
    }
    raw.extend(node.items.iter().cloned());
    let mut out = Vec::new();
    for item in raw {
        let t = item.trim();
        let Some(inner) = t.strip_prefix('{').and_then(|r| r.strip_suffix('}')) else {
            let path = scalar_str(t);
            if !path.is_empty() {
                out.push(IncludeEntry {
                    paths: vec![path],
                    ..IncludeEntry::default()
                });
            }
            continue;
        };
        let mut e = IncludeEntry::default();
        for field in split_top_commas(inner) {
            let Some((k, v)) = field.split_once(':') else {
                return Err(format!(
                    "`include:` entry `{t}`: `{field}` is not a `key: value` pair"
                ));
            };
            match k.trim() {
                "path" => e.paths = scalar_or_list(v),
                "project_directory" => {
                    let d = scalar_str(v.trim());
                    e.project_directory = (!d.is_empty()).then_some(d);
                }
                "env_file" => e.env_files = scalar_or_list(v),
                other => {
                    return Err(format!(
                        "`include:` entry `{t}`: unknown key `{other}`. The Specification defines \
                         `path`, `project_directory` and `env_file`"
                    ))
                }
            }
        }
        if e.paths.is_empty() {
            return Err(format!("`include:` entry `{t}` names no `path`"));
        }
        out.push(e);
    }
    Ok(out)
}

/// `p` with `.` and `..` removed WITHOUT touching the filesystem. A `..` at the top stays at the top,
/// as the kernel resolves `/..`.
fn normalize_lexically(p: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for c in p.components() {
        match c {
            Component::Prefix(_) | Component::RootDir => out.push(c.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("/");
                }
                if out.as_os_str().is_empty() {
                    out.push("/");
                }
            }
            Component::Normal(n) => out.push(n),
        }
    }
    out
}

/// `rel` resolved against `base` and kept beneath `root`, or why not.
///
/// ONE GUARD FOR EVERY PATH A COMPOSE FILE WRITES, top-level and included alike: kern-cli's
/// `resolve_relative_binds` asks this function too, so the two cannot come to disagree about what
/// "inside the project" means (the recurring defect of this repo is one derived condition computed
/// in two places).
///
/// LEXICAL FIRST, so a path that leaves the project is refused before anything is created or even
/// looked at; THEN through the canonical form of the nearest part that exists, so a symlink inside
/// the project cannot carry the path out of it. The returned path is the canonical one when the
/// whole path exists, the lexical one otherwise (a bind source that does not exist yet is created
/// later, beneath the same root). `root` must be canonical.
pub fn path_under_root(
    root: &std::path::Path,
    base: &std::path::Path,
    rel: &str,
) -> Result<std::path::PathBuf, String> {
    let joined = if std::path::Path::new(rel).is_absolute() {
        std::path::PathBuf::from(rel)
    } else {
        base.join(rel)
    };
    // A RELATIVE BASE IS ANCHORED TO THE WORKING DIRECTORY FIRST. `kern compose` hands over the
    // compose file's directory as written, which is `.` for a file in the current directory, and a
    // relative result compared with an absolute root reads as "outside": MEASURED on usd-search, every
    // include was refused as escaping the project it sits in.
    let joined = if joined.is_absolute() {
        joined
    } else {
        std::env::current_dir()
            .map_err(|e| format!("'{rel}': resolving against the working directory: {e}"))?
            .join(joined)
    };
    let lexical = normalize_lexically(&joined);
    if !lexical.starts_with(root) {
        return Err(format!(
            "'{rel}' resolves to {} and escapes the project directory {}",
            lexical.display(),
            root.display()
        ));
    }
    let mut probe = lexical.clone();
    while std::fs::symlink_metadata(&probe).is_err() {
        if !probe.pop() {
            break;
        }
    }
    let canon = std::fs::canonicalize(&probe)
        .map_err(|e| format!("'{rel}': resolving {}: {e}", probe.display()))?;
    if !canon.starts_with(root) {
        return Err(format!(
            "'{rel}' leaves the project directory {} through a symlink ({} is {})",
            root.display(),
            probe.display(),
            canon.display()
        ));
    }
    Ok(if probe == lexical { canon } else { lexical })
}

/// Is a bind SOURCE a relative path (resolved against the project) rather than an absolute path or
/// a named volume? `.` and `..` are paths with no slash in them; anything else without a slash is a
/// volume NAME. Shared with kern-cli's `resolve_relative_binds`, for the reason `path_under_root` is.
pub fn is_relative_bind_source(src: &str) -> bool {
    src == "." || src == ".." || (!src.starts_with('/') && src.contains('/'))
}

/// Anchor every relative path of an INCLUDED model to its project directory, now.
///
/// DOCKER RESOLVES AN INCLUDED MODEL'S PATHS AGAINST THAT MODEL, AT LOAD TIME. MEASURED 2026-11-12
/// on NVIDIA-Omniverse/usd-search, where `infra/compose/siglip2-triton.yml` writes
/// `context: ../../services/siglip2-triton`: through `include:` docker resolved it to
/// `<project>/services/siglip2-triton/docker`, through the same file as an extra `-f` to
/// `/services/siglip2-triton/docker`. kern resolves a top-level file's relative paths LATE, against
/// the project directory, which is right for `-f` layers and wrong for an included model; turning
/// the included ones absolute here keeps both right, including a later `-f` override that adds a
/// relative path to an included service (that one stays relative to the project, as in docker).
fn anchor_included_paths(
    boxes: &mut [ComposeBox],
    project_dir: &std::path::Path,
    root: &std::path::Path,
    file: &str,
) -> Result<(), String> {
    let anchor = |svc: &str, what: &str, rel: &str| -> Result<String, String> {
        path_under_root(root, project_dir, rel)
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| format!("service '{svc}' (included from {file}): {what} {e}"))
    };
    for b in boxes.iter_mut() {
        let svc = b.name.clone();
        for v in b.volumes.iter_mut().chain(b.devices.iter_mut()) {
            if let Some((src, rest)) = v.split_once(':') {
                if is_relative_bind_source(src) {
                    *v = format!("{}:{rest}", anchor(&svc, "bind source", src)?);
                }
            }
        }
        for s in b.secrets.iter_mut() {
            if let Some((f, name)) = s.split_once(':') {
                if !f.starts_with('/') && !f.is_empty() {
                    *s = format!("{}:{name}", anchor(&svc, "secret file", f)?);
                }
            }
        }
        for e in b.env_file.iter_mut() {
            if !e.starts_with('/') && !e.is_empty() {
                *e = anchor(&svc, "env_file", e)?;
            }
        }
        if let Some(bd) = b.build.as_mut() {
            if !bd.context.starts_with('/') && !bd.context.contains("://") {
                bd.context = anchor(&svc, "build context", &bd.context)?;
            }
        }
        for field in [&mut b.rootfs, &mut b.ssh_key, &mut b.config] {
            if let Some(v) = field.as_mut() {
                if !v.starts_with('/') && !v.is_empty() {
                    *v = anchor(&svc, "path", v)?;
                }
            }
        }
    }
    Ok(())
}

/// A regular file beneath the project, named from `including_dir`, or why not.
fn included_file(
    root: &std::path::Path,
    including_dir: &std::path::Path,
    rel: &str,
) -> Result<std::path::PathBuf, String> {
    let p = path_under_root(root, including_dir, rel).map_err(|e| format!("`include:` {e}"))?;
    let meta =
        std::fs::metadata(&p).map_err(|e| format!("`include:` '{rel}' ({}): {e}", p.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "`include:` '{rel}' ({}) is not a regular file",
            p.display()
        ));
    }
    std::fs::canonicalize(&p).map_err(|e| format!("`include:` '{rel}': {e}"))
}

/// Read every model a top-level `include:` names, as services ready to join this document's.
///
/// Each entry is an INDEPENDENT model, per the Specification: its own files (the first, then its
/// overrides, merged as `-f` merges), its own project directory (default: the directory of its
/// first file) and its own `.env` (its `env_file`, or the `.env` in that project directory). Its
/// profiles are left undecided, so they are decided once on the whole stack. Its relative paths are
/// anchored to its project directory before it is handed back.
fn load_includes(
    node: &Node,
    including_dir: Option<&std::path::Path>,
    net: crate::StackNet,
    chain: &IncludeChain,
) -> Result<Vec<ComposeBox>, String> {
    let entries = include_entries(node)?;
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let (Some(root), Some(including_dir)) = (chain.root.as_deref(), including_dir) else {
        return Err(
            "`include:` names files relative to the compose file, and this text was not read from a \
             file on disk"
                .to_string(),
        );
    };
    // Canonical, because the caller passes the directory as written (`.` for a file here).
    let including_dir = std::fs::canonicalize(including_dir).map_err(|e| {
        format!(
            "`include:` resolving the including file's directory {}: {e}",
            including_dir.display()
        )
    })?;
    let including_dir = including_dir.as_path();
    if chain.files.len() >= MAX_INCLUDE_DEPTH {
        return Err(format!(
            "`include:` nests more than {MAX_INCLUDE_DEPTH} files deep - refusing to follow further"
        ));
    }
    let mut out: Vec<ComposeBox> = Vec::new();
    for e in &entries {
        let files: Vec<std::path::PathBuf> = e
            .paths
            .iter()
            .map(|p| included_file(root, including_dir, p))
            .collect::<Result<_, _>>()?;
        let Some(first) = files.first() else {
            continue;
        };
        if let Some(open) = chain.files.iter().find(|f| files.contains(f)) {
            return Err(format!(
                "`include:` cycle: {} includes itself through the chain {}",
                open.display(),
                chain
                    .files
                    .iter()
                    .map(|f| f.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" -> ")
            ));
        }
        let project_dir = match &e.project_directory {
            Some(d) => {
                let p = path_under_root(root, including_dir, d)
                    .map_err(|err| format!("`include:` project_directory {err}"))?;
                if !p.is_dir() {
                    return Err(format!(
                        "`include:` project_directory '{d}' ({}) is not a directory",
                        p.display()
                    ));
                }
                std::fs::canonicalize(&p)
                    .map_err(|err| format!("`include:` project_directory '{d}': {err}"))?
            }
            None => first
                .parent()
                .map(std::path::Path::to_path_buf)
                .unwrap_or_else(|| root.to_path_buf()),
        };
        // ITS OWN `.env`, not the including file's: an included model is written against the
        // variables of its own project, and the process environment still wins over both, as it does
        // everywhere else.
        let dotenv = if e.env_files.is_empty() {
            let dot = project_dir.join(".env");
            match std::fs::read_to_string(&dot) {
                Ok(t) if dot.is_file() => crate::parse_dotenv(&t),
                _ => crate::DotEnv::default(),
            }
        } else {
            let mut pairs: Vec<(String, String)> = Vec::new();
            for f in &e.env_files {
                let p = included_file(root, including_dir, f)?;
                let t = std::fs::read_to_string(&p)
                    .map_err(|err| format!("`include:` env_file '{f}': {err}"))?;
                pairs.extend(crate::parse_dotenv(&t).into_pairs());
            }
            crate::DotEnv(pairs)
        };
        let mut inner = chain.clone();
        let mut model: Option<Vec<ComposeBox>> = None;
        for f in &files {
            inner.files.push(f.clone());
            let text = std::fs::read_to_string(f)
                .map_err(|err| format!("`include:` reads {}: {err}", f.display()))?;
            // Docker checks an included file as it checks a top-level one, and names it in the
            // message (MEASURED: `validating <abs>/inc/bad.yml: services.b.cap_add must be a
            // array`, with nothing about the including file).
            let refusal = crate::schema::docker_refusal(
                &text,
                &dotenv,
                f.parent(),
                &f.display().to_string(),
                true,
            );
            let layer = crate::schema::refused_or(refusal, || {
                parse_document(&text, &dotenv, false, net, f.parent(), true, &inner)
                    .map_err(|err| format!("`include:` {}: {err}", f.display()))
            })?;
            inner.files.pop();
            model = Some(match model {
                None => layer,
                Some(base) => crate::merge_stacks(base, layer),
            });
        }
        let mut boxes = model.unwrap_or_default();
        anchor_included_paths(&mut boxes, &project_dir, root, &first.display().to_string())?;
        // THE SAME NAME IN TWO INCLUDES IS MERGED, THE EARLIER ONE WINNING. MEASURED on docker
        // compose 5.0.2, in both orders: `include: [a.yml, b.yml]` each defining `y` gives `y` the
        // image of a.yml, the environment of both, and b.yml's volume. That is `merge_from` with the
        // later model as the base and the earlier one on top of it.
        for b in boxes {
            match out.iter().position(|o| o.name == b.name) {
                Some(pos) => {
                    let earlier = std::mem::replace(&mut out[pos], b);
                    out[pos].merge_from(earlier);
                }
                None => out.push(b),
            }
        }
    }
    Ok(out)
}

/// The required-but-unset list with ONE entry per variable, keeping the author's message.
///
/// MEASURED 2026-11-12 on NVIDIA-Omniverse/usd-search: `LOCAL_FS_DATA_DIR` is written three times as
/// `${...:?}` (once with the author's text, twice bare), and the refusal listed it three times,
/// twice as "(required but not set)". A reader counts three things to set where there is one.
/// Entries are `NAME (message)`; the first occurrence carrying a message other than the generic one
/// wins, and the order of first appearance is kept.
fn one_entry_per_variable(entries: Vec<String>) -> Vec<String> {
    const GENERIC: &str = "(required but not set)";
    let mut out: Vec<String> = Vec::new();
    for e in entries {
        let name = e.split(" (").next().unwrap_or(&e).to_string();
        match out
            .iter_mut()
            .find(|o| o.split(" (").next() == Some(name.as_str()))
        {
            Some(kept) if kept.ends_with(GENERIC) && !e.ends_with(GENERIC) => *kept = e,
            Some(_) => {}
            None => out.push(e),
        }
    }
    out
}

/// `devices:` in BOTH of its spellings, folded to the short one `normalise_devices` reads.
///
/// THE LONG FORM IS REAL AND WAS READ AS A PATH. MEASURED 2026-11-12 with Docker Compose v5.0.2:
///
/// ```yaml
/// devices:
///   - source: /dev/nvidia0
///     target: /dev/nvidia0
///     permissions: rwm
/// ```
///
/// is accepted by `docker compose config` and the container sees `/dev/nvidia0`. kern received it
/// folded into `{source: /dev/nvidia0, target: …}` (the same folding `env_file`'s long form gets),
/// split it on `:` as `HOST:CONTAINER:PERMS`, printed a note about mknod whose `m` came from inside
/// the text, previewed clean under `config`, and failed `up` with
/// `invalid volume name '{source'`. It becomes `source:target[:permissions]` now, so everything
/// downstream (the grant gate, the missing-device check, the mknod note) sees what a short entry
/// would have given it.
///
/// ⛔ AND A GPU RESERVATION WRITTEN HERE IS REFUSED, NOT READ. Generated example lists put
/// `driver: nvidia, count: 1, capabilities: [gpu]` directly under `devices:`, which is
/// `deploy.resources.reservations.devices`'s grammar in the wrong place. Docker refuses it
/// ("is missing a mount target", measured); kern failed it with
/// `-v '{driver:nvidia, count:ro': target must be absolute`, which names neither the key nor where
/// it belongs. Converting it into a grant would make kern the one runtime that runs such a file.
fn devices_value(node: &Node, svc: &str) -> Result<Vec<String>, String> {
    const RESERVATION_KEYS: [&str; 5] =
        ["driver", "count", "capabilities", "device_ids", "options"];
    let mut out = Vec::new();
    for entry in list_value(node) {
        let e = entry.trim();
        let Some(inner) = e.strip_prefix('{').and_then(|r| r.strip_suffix('}')) else {
            out.push(entry);
            continue;
        };
        let (mut source, mut target, mut perms) = (None, None, None);
        let mut unknown: Vec<String> = Vec::new();
        for field in split_top_commas(inner) {
            let Some((k, v)) = field.split_once(':') else {
                unknown.push(field.trim().to_string());
                continue;
            };
            match k.trim() {
                "source" => source = Some(scalar_str(v.trim())),
                "target" => target = Some(scalar_str(v.trim())),
                "permissions" => perms = Some(scalar_str(v.trim())),
                other => unknown.push(other.to_string()),
            }
        }
        if unknown
            .iter()
            .any(|k| RESERVATION_KEYS.contains(&k.as_str()))
        {
            return Err(format!(
                "service '{svc}': `devices:` entry `{e}` uses the grammar of a GPU RESERVATION \
                 (driver/count/capabilities), which belongs under \
                 `deploy.resources.reservations.devices`. Under `devices:` an entry is a host node, \
                 `/dev/x:/dev/x` or `{{source: /dev/x, target: /dev/x}}`. Docker refuses this entry \
                 too; for a card, `gpus: all` is the short way"
            ));
        }
        if !unknown.is_empty() {
            return Err(format!(
                "service '{svc}': `devices:` entry `{e}`: unknown key(s) {}. The long form takes \
                 `source`, `target` and `permissions`",
                unknown.join(", ")
            ));
        }
        match (source, target) {
            (Some(s), Some(t)) if !s.is_empty() && !t.is_empty() => out.push(match perms {
                Some(p) if !p.is_empty() => format!("{s}:{t}:{p}"),
                _ => format!("{s}:{t}"),
            }),
            _ => {
                return Err(format!(
                    "service '{svc}': `devices:` entry `{e}` needs both `source` and `target`, as \
                     Docker Compose requires (it refuses a missing target)"
                ))
            }
        }
    }
    Ok(out)
}

/// `env_file:` in BOTH of its spellings: the short one (a path, or a list of paths) and the long one
/// the Specification added for optional files:
///
/// ```yaml
/// env_file:
///  - path: ./env_vars/.env_db
///    required: true
///  - path: ./env_vars/.env_db_override
///    required: false
/// ```
///
/// A `required: false` entry whose file is not there is DROPPED - that is the whole meaning of the
/// key, and it is how a project ships an override file the user may never create. Every other entry
/// is forwarded as a path, and a missing one still fails the box, loudly, as before.
///
/// IT USED TO BE READ AS A PATH, verbatim: kern handed `kern box --env-file` the string
/// `{path: ./env_vars/.env_db_pgsql, required: true}` and the box refused a file by that name.
/// MEASURED on Zabbix, where it stopped the database service and with it the stack.
///
/// `dir` is the compose file's own directory, which is what a relative path in it is relative to;
/// without one, the check falls back to the working directory, which is where kern was run from.
fn env_file_value(node: &Node, svc: &str, dir: Option<&std::path::Path>) -> Vec<String> {
    let mut out = Vec::new();
    for entry in list_value(node) {
        let e = entry.trim();
        // The long form arrives folded into `{path: …, required: …}` - the same shape the long-form
        // port takes, from the same folding in `build_tree`.
        let Some(inner) = e.strip_prefix('{').and_then(|r| r.strip_suffix('}')) else {
            out.push(entry);
            continue;
        };
        let mut path: Option<String> = None;
        let mut required = true; // the Specification's default
        for field in split_top_commas(inner) {
            let Some((k, v)) = field.split_once(':') else {
                continue;
            };
            match k.trim() {
                "path" => path = Some(scalar_str(v.trim())),
                "required" => required = !matches!(scalar_str(v.trim()).as_str(), "false" | "no"),
                // `format:` (the newer `raw` reader) is not implemented; a file kern reads with its
                // own rules is still read, so saying nothing here would be silent. Named below.
                other => warn(&format!(
                    "service '{svc}': env_file `{other}:` is not applied (kern reads the file with \
                     Docker's default rules)"
                )),
            }
        }
        let Some(p) = path else {
            warn(&format!(
                "service '{svc}': an `env_file:` entry has no `path:` - skipped"
            ));
            continue;
        };
        if !required {
            let full = match dir {
                Some(d) => d.join(&p),
                None => std::path::PathBuf::from(&p),
            };
            if !full.exists() {
                continue; // exactly what `required: false` asks for
            }
        }
        out.push(p);
    }
    out
}

/// A service's `secrets:` reference names. Short form is a list of names (`[db_pw, api_key]`); long
/// form is a list of maps each with a `source:` (`[{source: db_pw, target: …}]`) - we take `source`
/// (the target is always `/run/secrets/<source>` in kern). Returns the referenced secret names.
/// Also returns the `mode:` the long form declares, when it declares one; see [`secret_mode_of`].
fn secret_refs(
    node: &Node,
) -> (
    Vec<String>,
    Result<Option<String>, String>,
    Vec<&'static str>,
) {
    let mut out = Vec::new();
    let mut modes: Vec<String> = Vec::new();
    let mut unhonoured: Vec<&'static str> = Vec::new();
    for it in list_value(node) {
        let it = it.trim();
        if it.starts_with('{') {
            // long-form inline `{source: name, target: …}` - pull `source`.
            let n = parse_inline_table(it);
            if let Some(src) = n.child("source").and_then(|s| s.scalar.as_deref()) {
                out.push(scalar_str(src));
            }
            if let Some(m) = n.child("mode").and_then(|m| m.scalar.as_deref()) {
                modes.push(scalar_str(m));
            }
            // The long-syntax keys kern does NOT honour. Collected in the specification's own order
            // so a file declaring several reads back the way it was written.
            for k in UNHONOURED_SECRET_KEYS {
                if n.child(k).is_some() && !unhonoured.contains(k) {
                    unhonoured.push(k);
                }
            }
        } else if !it.is_empty() {
            out.push(scalar_str(it));
        }
    }
    // Block long-form (`- source: name` on its own lines) is handled too: `build_tree` folds each
    // block list item's `key: value` children into an inline `{source: name, …}` scalar, so it arrives
    // at the `{`-prefixed branch above. No separate code path needed.
    (out, secret_mode_of(&modes), unhonoured)
}

/// The service-`secrets:` long-syntax keys kern reads and does not apply, in the specification's
/// order.
///
/// NAMED RATHER THAN IMPLEMENTED, and the reason is the same one that put the mode on the BOX: none
/// of the three appears once in 259 real compose files, nor in any of Docker's own samples that use
/// secrets. Building a per-secret channel for them would be machinery with no reader; leaving them
/// silent would be the exact defect this branch exists to remove, because each one changes where the
/// file lands or who may read it, and a service that cannot find its secret fails inside its own
/// code with an error that points nowhere near the mount.
pub const UNHONOURED_SECRET_KEYS: &[&str] = &["target", "uid", "gid"];

/// The sentence a service is owed for the secret keys kern did not apply, or `None`.
///
/// A FUNCTION so the decision is assertable: printed inline at a `warn`, nothing can ask whether the
/// right keys were named, which is how the `internal:` note came to need one too.
pub fn unhonoured_secret_note(keys: &[&str]) -> Option<String> {
    if keys.is_empty() {
        return None;
    }
    Some(format!(
        "under `secrets:` the key(s) {} are NOT applied: kern delivers every secret at \
         `/run/secrets/<source>`, owned by the box's root, with the mode from `mode:` (default \
         0444). A service that opens the path `target:` names, or that expects the file to belong \
         to `uid:`/`gid:`, will not find it where it looks",
        keys.iter()
            .map(|k| format!("`{k}`"))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// The ONE mode a service's secrets share, or a refusal when it declares more than one.
///
/// kern carries the mode PER BOX, and that is a measured choice rather than a shortcut: `mode:`
/// under a service's `secrets:` does not appear once in 259 real compose files, nor in any of
/// Docker's own eight samples that use secrets. Building a per-secret channel for a case that does
/// not occur is machinery with no reader.
///
/// A file that DOES declare two different modes for one service is refused rather than silently
/// given one of them. Two identical declarations are not a conflict and pass.
fn secret_mode_of(modes: &[String]) -> Result<Option<String>, String> {
    let mut seen: Vec<&str> = Vec::new();
    for m in modes {
        let m = m.trim().trim_start_matches("0o");
        if !seen.contains(&m) {
            seen.push(m);
        }
    }
    match seen.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some((*one).to_string())),
        many => Err(format!(
            "declares {} different `mode:` values for its secrets ({}), and kern applies ONE mode \
             per box. Give them the same mode, or split the service. (Measured: no `mode:` appears \
             in 259 real compose files, so this is refused rather than silently resolved.)",
            many.len(),
            many.join(", ")
        )),
    }
}

/// Collect top-level `secrets:` definitions into `name -> file` for the `file:`-backed form (the only
/// one kern maps: it delivers the file at `/run/secrets/<name>`). A secret with no `file:` (external,
/// or environment-backed) yields no entry → a service referencing it warns at conversion.
fn collect_secret_files(root: &Node) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    if let Some(sec) = root.child("secrets") {
        for (name, def) in &sec.children {
            if let Some(file) = def.child("file").and_then(|f| f.scalar.as_deref()) {
                out.insert(name.clone(), scalar_str(file));
            }
        }
    }
    out
}

/// Top-level secrets whose CONTENT comes from an environment variable
/// (`secrets: {db_pw: {environment: DB_PW}}`), as `secret name -> variable name`.
///
/// A SPECIFICATION FEATURE THAT WAS BEING SKIPPED, and skipping it breaks the stack rather than
/// degrading it: the service still reads `/run/secrets/<name>`, the file is not there, and the
/// workload fails inside its own code. MEASURED on a held-out corpus of 167 recent compose files: a
/// MySQL stack whose `MYSQL_PASSWORD_FILE` points at a secret declared this way.
///
/// THE VARIABLE NAME AND NOT ITS VALUE, because this runs while the document is being read and the
/// value belongs to the environment the driver will hand the box. Carrying the value from here
/// would put a secret in a struct that is cloned, printed by `config` and compared in tests.
fn collect_secret_envs(root: &Node) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    if let Some(sec) = root.child("secrets") {
        for (name, def) in &sec.children {
            if let Some(v) = def.child("environment").and_then(|f| f.scalar.as_deref()) {
                let v = scalar_str(v).trim().to_string();
                if !v.is_empty() {
                    out.insert(name.clone(), v);
                }
            }
        }
    }
    out
}

/// Convert one `services:` entry into a `ComposeBox`, applying every mapping rule + degrade-with-warn.
/// `secret_files` maps a top-level secret name to its backing file (for `secrets: [name]` refs).
/// What a service needs from the DOCUMENT around it to become a box: the tables collected from the
/// top-level blocks, the wiring the stack will be given, and where the file itself lives.
///
/// A struct because these six travel together and always will: every one of them is a fact about
/// the file rather than about the service, and passing them one by one made the signature grow a
/// parameter each time the parser learned to read another top-level block.
struct ServiceCtx<'a> {
    /// `secrets:` name -> the file backing it.
    secret_files: &'a std::collections::HashMap<String, String>,
    /// `secrets:` name -> the environment variable backing it.
    secret_envs: &'a std::collections::HashMap<String, String>,
    /// The networks declared `internal: true`.
    internal_networks: &'a std::collections::HashSet<String>,
    /// How the stack will be wired, which decides what `networks:` MEANS here.
    net: crate::StackNet,
    /// The compose file's own directory: what a relative `extends: {file:}` or `env_file:` is
    /// relative to. `None` when the document did not come from a file on disk.
    dir: Option<&'a std::path::Path>,
    /// The project `.env`, for the one lookup that is not interpolation: a bare `build.args` name.
    dotenv: &'a crate::DotEnv,
}

fn service_to_box(name: &str, svc: &Node, cx: &ServiceCtx) -> Result<ComposeBox, String> {
    let ServiceCtx {
        secret_files,
        secret_envs,
        internal_networks,
        net,
        dir,
        dotenv,
    } = *cx;
    kern_common::BoxName::parse(name)
        .map_err(|e| format!("service '{name}': invalid name: {e}"))?;
    let mut b = ComposeBox::new(name.to_string());
    // `entrypoint` + `command` are composed as `entrypoint ++ command` (Docker semantics) - but ONLY
    // after the whole service is parsed, since the two keys can appear in EITHER order in the file.
    // Merging inline (as before) was order-dependent: if `entrypoint` came first, `command` hadn't been
    // read yet, then `command` overwrote the merge → the entrypoint was dropped and the box tried to
    // exec the bare command as a program.
    // `cpu_quota` and `cpu_period` are ONE setting written as two keys, and they may appear in either
    // order, so they are collected here and divided after the loop - the same reason `entrypoint` and
    // `command` are composed after it.
    let (mut cpu_quota, mut cpu_period): (Option<f64>, Option<f64>) = (None, None);
    let mut entrypoint: Vec<String> = Vec::new();
    // Whether the entrypoint was written in SHELL form (a bare string `entrypoint: /init here` →
    // `sh -c "/init here"`) vs EXEC form (a list). It changes how `command` composes: Docker appends
    // `command` only to an EXEC-form entrypoint; a shell-form entrypoint is the whole command and
    // `command` is dropped (appending it would make the args shell positional params, not entrypoint
    // args - the box would run `/init here` and silently discard `command`). See the merge below.

    // A KEY WRITTEN TWICE IN ONE SERVICE IS REFUSED, not resolved to the last one.
    //
    // YAML mappings have no duplicate keys, and this file already refuses two services with one name
    // and two `x-kern-vcpu` in one service. `image` was the exception: MEASURED, a second `image` at
    // the bottom of a service silently won, which is the cheapest way to make a downloaded file run an
    // image other than the one a reader sees at the top. Three shapes of the same mistake had three
    // different answers; now they have one.
    //
    // Counted on the keys as the SERVICE carries them, after any merge key has been resolved, so a
    // local key that also exists in a merged base is not a duplicate - it is the override that
    // `<<:` exists for, and `ANC-01` asserts it still wins.
    {
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (key, _) in &svc.children {
            if !seen.insert(key.as_str()) {
                return Err(format!(
                    "service '{name}': key '{key}' appears twice - a YAML mapping has no duplicate \
                     keys, so which one wins would be this parser's invention. Remove one."
                ));
            }
        }
    }
    // `runtime: nvidia`, decided after the loop (see there): keys arrive in file order.
    let mut runtime_nvidia = false;
    for (key, node) in &svc.children {
        match key.as_str() {
            "image" => b.image = node.scalar.as_deref().map(scalar_str),
            // `rootfs`/`bind_rootfs` are kern-native keys (not Docker compose) - accepted so a kern
            // stack authored in YAML can use a host rootfs dir instead of an OCI image.
            "rootfs" => b.rootfs = node.scalar.as_deref().map(scalar_str),
            "bind_rootfs" => b.bind_rootfs = scalar_is_true(node),
            // Honour Docker's `container_name:` as the box's exact name (see `ComposeBox`), so
            // `docker exec <name>` ports 1:1. Trimmed; an empty value falls back to the default name.
            // VALIDATE it as a `BoxName` (like the service key at the top): it becomes `b.name` and is
            // printed to the operator by `compose up` BEFORE the spawned `kern box` could reject it, so
            // an unvalidated value from a third-party file (`container_name: "x\e[2J…"`) would inject
            // terminal-control bytes into the operator's screen. Reject at parse time instead.
            "container_name" => {
                let cn = node.scalar.as_deref().map(scalar_str);
                if let Some(cn) = cn.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    kern_common::BoxName::parse(cn).map_err(|e| {
                        format!("service '{name}': invalid container_name '{cn}': {e}")
                    })?;
                    b.container_name = Some(cn.to_string());
                }
            }
            "command" => b.command = command_value(node),
            "entrypoint" => {
                let (ep, _) = entrypoint_value(node);
                entrypoint = ep;
            }
            "environment" => b.env = kv_pairs_from(node, Some(dotenv)),
            "env_file" => b.env_file = env_file_value(node, name, dir),
            "ports" => b.ports = ports_value(node, name),
            // `expose:` is Compose's spelling of "I listen here": the same pod port space as
            // `ports:` and `port:`, so it enters the same preflight. It injects nothing, since in
            // Docker the key only documents. The syntax is read by `parse_expose_entry`, shared with
            // the kern profile, so the same string means the same thing in both spellings.
            //
            // What DOES differ is the disposal of a malformed entry, deliberately: here it is warned
            // and skipped, in kern's own TOML it is refused with a line number. A
            // `docker-compose.yml` is someone else's file, and refusing a whole working stack over
            // one line of documentation would be the wrong trade; a kern profile is kern's format,
            // where a typo should be said at once. Same parser, different disposal, pinned by a test
            // that asserts BOTH spellings together so neither can drift in silence.
            //
            // RANGES (`3000-3005`) are declared unsupported rather than silently expanded: expanding
            // them would make the collision message unreadable, and nobody writes one for a service
            // that listens on a single port.
            "expose" => {
                for raw in list_value(node) {
                    match crate::parse_expose_entry(&raw) {
                        Ok(e) => b.expose.push(e),
                        Err(m) => warn(&format!("service '{name}': expose: {m} - ignored")),
                    }
                }
            }
            // `port:` is kern's own key, not a Compose Specification one: it declares the port this
            // service LISTENS on inside the shared namespace, so the preflight can see a service that
            // publishes nothing. Parsed here rather than passed through as text, so a malformed value
            // fails at the file that wrote it. An out-of-range or non-numeric value is warned and
            // ignored rather than fatal, for the same reason `expose:` is: this key is an addition to
            // a Docker file that is otherwise valid.
            "port" => match node.scalar.as_deref().map(scalar_str) {
                Some(v) => match v.trim().parse::<u16>() {
                    Ok(n) if n > 0 => b.port = Some(n),
                    _ => warn(&format!(
                        "service '{name}': port: '{v}' is not a port in 1..=65535 - ignored"
                    )),
                },
                None => warn(&format!("service '{name}': port: needs a number - ignored")),
            },
            // `tmpfs:` MAY ALREADY HAVE BEEN SET by its own key, and a long-form `type: tmpfs`
            // volume appends to it rather than replacing it: a file is allowed to write both.
            "volumes" => {
                b.volumes = volumes_value(
                    node,
                    &mut b.tmpfs_from_volumes,
                    &mut b.binds_must_exist,
                    name,
                )?
            }
            "devices" => {
                let raw = devices_value(node, name)?;
                b.devices = normalise_devices(&raw, name, &mut b.tun, &mut b.device);
            }
            // `dns:` ACCEPTS A SCALAR OR A LIST in Docker, and `list_value` already normalises both
            // to a vector, so the three arms need no shape handling of their own.
            "links" => {
                let raw = list_value(node);
                b.links = normalise_links(&raw, &mut b.depends_on);
            }
            "dns" => b.dns = list_value(node),
            "dns_search" => b.dns_search = list_value(node),
            "dns_opt" | "dns_options" => b.dns_options = list_value(node),
            "depends_on" => apply_depends(&mut b, node),
            "healthcheck" => apply_healthcheck(&mut b, node, name),
            "restart" => apply_restart(&mut b, node, name),
            "user" => b.user = node.scalar.as_deref().map(scalar_str),
            "working_dir" | "workdir" => b.workdir = node.scalar.as_deref().map(scalar_str),
            "build" => {
                let (build, missing) = build_value(node, dotenv, secret_files, secret_envs);
                for m in missing {
                    warn(&format!(
                        "service '{name}': build secret '{m}' has no top-level `file:` or \
                         `environment:` definition - not given to the build (a RUN that requires it \
                         will say so)"
                    ));
                }
                b.build = Some(build);
            }
            // Resource / capability / hardening keys - these map 1:1 to `kern box` flags the runtime
            // already enforces, so CONVERT them (not warn-and-ignore): a compose that sets `mem_limit`
            // or `read_only` must get those limits, else the stack "runs but without the constraints
            // the user asked for" - worse than a visible gap.
            "mem_limit" | "memory" => b.memory = node.scalar.as_deref().map(scalar_str),
            "memswap_limit" | "mem_swap_limit" => {
                b.swap_max = node.scalar.as_deref().map(scalar_str)
            }
            "cpus" => b.cpus = node.scalar.as_deref().map(scalar_str),
            "cpuset" => b.cpuset = node.scalar.as_deref().map(scalar_str),
            "pids_limit" => b.pids_limit = node.scalar.as_deref().map(scalar_str),
            // A SOFT FLOOR, NOT A CAP, and the difference is why kern has both. `mem_limit` becomes
            // `memory.max` and kills; this becomes `memory.low` and only changes who the kernel
            // reclaims from first. A file that sets only the reservation asked to be protected under
            // pressure, never to be bounded, and mapping it onto the cap would kill a service that
            // Docker would have let run.
            "mem_reservation" | "memory_reservation" => {
                b.memory_reservation = node.scalar.as_deref().map(scalar_str)
            }
            // DOCKER'S SCALE IS NOT CGROUP V2's, so the value is CONVERTED rather than forwarded.
            // Shares are 2..=262144 with 1024 normal; `cpu.weight` is 1..=10000 with 100 normal. The
            // mapping is the one systemd documents. A value outside Docker's range is named rather
            // than clamped: it is not a share, so guessing what it meant would be inventing intent.
            "cpu_shares" => match node
                .scalar
                .as_deref()
                .map(scalar_str)
                .and_then(|v| v.trim().parse::<u64>().ok())
            {
                Some(shares) if (2..=262_144).contains(&shares) => {
                    b.cpu_weight = Some(docker_shares_to_cpu_weight(shares).to_string());
                }
                _ => warn(&format!(
                    "service '{name}': 'cpu_shares:' needs a number in 2..=262144 (Docker's scale) - ignored"
                )),
            },
            // `cpu_quota`/`cpu_period` ARE `--cpus` WRITTEN THE LONG WAY. cgroup v2 spells the same
            // thing as one `cpu.max` line (`<quota> <period>`), and kern already computes that from
            // `--cpus`, so the pair is divided here rather than given a second mechanism that could
            // disagree with the first. A period of 0, or a quota without a period, is not a ratio:
            // Docker's own default period is 100000us and that is what a lone quota means.
            "cpu_quota" | "cpu_period" => {
                let v = node
                    .scalar
                    .as_deref()
                    .map(scalar_str)
                    .and_then(|v| v.trim().parse::<f64>().ok());
                match (key.as_str(), v) {
                    (_, None) | (_, Some(0.0)) => warn(&format!(
                        "service '{name}': '{key}:' needs a positive number of microseconds - ignored"
                    )),
                    ("cpu_quota", Some(q)) => cpu_quota = Some(q),
                    (_, Some(p)) => cpu_period = Some(p),
                }
            }
            // `pull_policy:` IS `--pull`, with Docker's vocabulary mapped onto kern's three values.
            // `build`/`daily`/`weekly` have no kern equivalent and are named, because a policy that
            // silently became "pull if missing" would change when a stack picks up a new image.
            // `platform:` IS SATISFIED OR IMPOSSIBLE, and which one is a fact about this machine.
            //
            // kern runs the host's architecture and emulates nothing, so a platform naming that
            // architecture is already what the box will be and there is nothing to do or say. One
            // naming a different architecture cannot be honoured at all, and that is worth a
            // sentence: the image would pull (registries serve multi-arch manifests) and the
            // workload would fail to exec with a message about a binary format, a long way from the
            // line that caused it.
            //
            // The OS half is checked too: `windows/amd64` on Linux is the same class of impossible.
            "platform" => {
                let v = node
                    .scalar
                    .as_deref()
                    .map(scalar_str)
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                // ANOTHER LINUX ARCHITECTURE RUNS, as under Docker: `kern box --platform`, through
                // the kernel's qemu-user handler, which kern checks before anything is pulled and
                // names when it is missing. MEASURED before: this was a warning and the service ran
                // this machine's image. Another OS (`windows/amd64`) stays impossible on Linux.
                if !v.is_empty() && !platform_matches_host(&v) {
                    let parts: Vec<&str> = v.split('/').filter(|p| !p.is_empty()).collect();
                    match parts.as_slice() {
                        [arch] => b.platform = Some(format!("linux/{arch}")),
                        ["linux", arch] | ["linux", arch, _] => {
                            b.platform = Some(format!("linux/{arch}"));
                        }
                        _ => warn(&format!(
                            "service '{name}': 'platform: {v}' cannot be honoured - kern runs \
                             Linux images ({}), so the image would pull and then fail to exec. \
                             Run this service on a matching host",
                            host_platform()
                        )),
                    }
                }
            }
            // `volumes_from:` IS A COPY OF ANOTHER SERVICE'S MOUNTS, resolved after every service is
            // parsed (the target may be defined below this one). Docker's `:ro` suffix narrows the
            // copy, so it is applied to each inherited entry rather than dropped.
            "volumes_from" => b.volumes_from = list_value(node),
            "pull_policy" => {
                let v = node
                    .scalar
                    .as_deref()
                    .map(scalar_str)
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                // THE SAME TABLE THE `--pull` FLAG USES (`pull_policy_word`), so the key and the
                // flag cannot come to mean different things.
                match crate::pull_policy_word(&v) {
                    Some(mapped) => b.pull = Some(mapped.to_string()),
                    None => warn(&format!(
                        "service '{name}': 'pull_policy: {v}' has no kern equivalent - kern pulls \
                         when the image is absent (`missing`); use always/never/missing"
                    )),
                }
            }
            "hostname" => b.hostname = node.scalar.as_deref().map(scalar_str),
            "cap_add" => b.cap_add = list_value(node),
            "group_add" => b.group_add = list_value(node),
            "cap_drop" => b.cap_drop = list_value(node),
            "tmpfs" => b.tmpfs = tmpfs_value(node),
            "read_only" => b.read_only = scalar_is_true(node),
            // `privileged: true` has no kern equivalent (rootless by design) - warn, don't silently
            // pretend. The box runs UNprivileged; a workload needing real privilege will notice.
            // `privileged: true` IS RECORDED, NOT ANSWERED HERE. Whether kern gives it depends on
            // something the parser cannot see: whether the OPERATOR granted it, on the command line
            // or in their own config. The parser's old sentence ("no kern equivalent (rootless)")
            // was wrong on both halves - there is an equivalent, and it is not the file's to take.
            "privileged" => b.privileged = scalar_is_true(node),
            "secrets" => {
                // A service `secrets: [name, …]` (or long-form `{source: name, target: …}`) references
                // top-level secret definitions. Map each `file:`-backed one to `--secret <file>:<name>`
                // (kern delivers it at `/run/secrets/<name>`) - matching compose's mount point
                // exactly. `<file>` is relative → `compose()` makes it absolute (dir-confined).
                //
                // The MODE travels with them: the specification's default is world-readable, and a
                // long-form `mode:` overrides it. See `secret_mode_of` for why it is one per box.
                let (refs, mode, unhonoured) = secret_refs(node);
                match mode {
                    Ok(m) => b.secret_mode = m,
                    Err(why) => return Err(format!("service '{name}': {why}")),
                }
                if let Some(note) = unhonoured_secret_note(&unhonoured) {
                    warn(&format!("service '{name}': {note}"));
                }
                for entry in refs {
                    match (secret_files.get(&entry), secret_envs.get(&entry)) {
                        (Some(file), _) => b.secrets.push(format!("{file}:{entry}")),
                        // The VARIABLE travels, never the value: the driver puts the value in the
                        // box's environment, so it never appears in `argv` where `/proc/<pid>/cmdline`
                        // makes it world-readable.
                        (None, Some(var)) => b.secret_envs.push(format!("{entry}={var}")),
                        (None, None) => warn(&format!(
                            "service '{name}': secret '{entry}' has no top-level `file:` or \
                             `environment:` definition - skipped (an `external: true` secret has no \
                             daemon to come from here)"
                        )),
                    }
                }
            }
            "profiles" => b.profiles = list_value(node),
            // Docker Compose v3 puts the hard caps under `deploy.resources.limits` (memory/cpus/pids).
            // CONVERT them - kern enforces them exactly like its own `--memory`/`--cpus`/`--pids-limit`
            // flags, and Docker rootless famously IGNORES them without cgroup-v2+systemd, so this is a
            // place kern is *stronger*, not weaker. A silently-dropped cap is worse than a visible gap.
            "deploy" => apply_deploy(&mut b, node, name),
            // `networks:` itself is ignored (kern uses a shared-netns pod, not per-network bridges),
            // but a service's `networks.<net>.aliases` ARE honoured: each alias is another name the
            // service answers to inside the pod, so we collect them for `kern compose` to add to the
            // shared /etc/hosts. The map form (`networks: {net: {aliases: [db]}}`) carries them; the
            // list form (`networks: [net]`) has none.
            "networks" => {
                b.net_aliases = collect_net_aliases(node);
                b.networks = collect_net_names(node);
                b.net_ipv4 = collect_net_ipv4(node);
                warn_unhonoured_net_keys(node, name);
                // POSITIVE EVIDENCE ONLY: at least one network, and every one of them marked
                // `internal: true` at the top level. A name the file does not mark internal, or a
                // service with no networks at all, leaves this false and keeps the stack's outbound
                // ON. Uncertainty must not turn the internet off for a stack that needs it.
                let names = collect_net_names(node);
                b.only_internal_networks =
                    !names.is_empty() && names.iter().all(|n| internal_networks.contains(n));
                b.on_internal_network = names.iter().any(|n| internal_networks.contains(n));
                b.internal_networks = names
                    .iter()
                    .filter(|n| internal_networks.contains(*n))
                    .cloned()
                    .collect();
                // Only RECORDED here, announced once for the whole document. A per-service
                // `networks:` used to pass in total silence when the file declared no top-level
                // block (Docker rejects such a file; kern accepted it and said nothing about the
                // segmentation it was dropping). Warning per service instead put eight identical
                // lines on a seven-service file, and stating the same fact in two places is the
                // exact defect class this codebase keeps paying for. One fact, one statement.
                // Not flagged when aliases came out of it: something WAS honoured, and "ignored"
                // would then be the lie.
                if b.net_aliases.is_empty() {
                    if let Some(n) = networks_note(net) {
                        warn_once(n);
                    }
                }
            }
            // `init: true` → `--init`. kern already ships the reaping PID 1; this only wires the
            // compose spelling to it.
            "init" => b.init = scalar_is_true(node),
            // `extra_hosts:` → one `--add-host name:ip` per entry. Docker accepts three spellings:
            // the list forms `"name:ip"` and `"name=ip"`, and the mapping form `name: ip`. All are
            // normalised to kern's `name:ip`. An entry without a separator is dropped with a warning
            // rather than forwarded, because kern would reject the whole box for one malformed line.
            "extra_hosts" => b.add_host = collect_extra_hosts(node, name),
            // `ulimits:` → `--ulimit NAME=SOFT:HARD`; `sysctls:` → `--sysctl KEY=VALUE`. Both are
            // forwarded VERBATIM to the box, which owns the validation (resource-name table, bounds,
            // key shape): one authority, so a compose file and a `kern box` flag can never disagree.
            // `labels:` → `--label k=v`. Descriptive metadata, but recorded so `kern ps --filter
            // label=` can select a stack's boxes - which is what compose users use labels FOR.
            "labels" => b.labels = collect_kv(node, '='),
            // Docker's shutdown contract. Without it every service is hard-killed: redis loses
            // whatever it had not saved and postgres does crash recovery on the next start.
            "stop_signal" => b.stop_signal = node.scalar.as_deref().map(scalar_str),
            "stop_grace_period" => {
                b.stop_grace_period = node
                    .scalar
                    .as_deref()
                    .map(scalar_str)
                    .map(|v| duration_secs(&v).to_string())
            }
            "ulimits" => b.ulimits = collect_ulimits(node, name),
            "sysctls" => b.sysctls = collect_kv(node, '='),
            // `shm_size` is RECOGNISED but intentionally not mapped, and that is a design decision worth
            // stating rather than a generic "unsupported": kern mounts `/dev/shm` UNSIZED and charges it
            // to the box memory cgroup, so `mem_limit`/`--memory` is the real bound (measured: a 32 MB
            // box admits ~30 MB into an unsized /dev/shm before ENOSPC). A fixed `shm_size` would either
            // be moot (below that bound) or reintroduce Docker's 64 MB default - the footgun that breaks
            // Postgres under load. Say why, so a reader does not think a feature is missing.
            // APPLIED NOW. The old note said kern bounds `/dev/shm` by the memory cgroup instead,
            // which is true and was the right answer for a file asking for LESS than that bound - a
            // fixed size would have been moot, or would have reintroduced Docker's 64 MB default,
            // the footgun that breaks Postgres under load.
            //
            // Real files ask for MORE. MEASURED on a neutral corpus of 259 compose files, the two
            // that set this key ask for `1g` and `8GB`, both above kern's 512 MiB default memory
            // cap: the file asked for more shared memory than the box had, and silently got less.
            // The value is forwarded; the memory cgroup still bounds the total, which is kern's own
            // guarantee and is not weakened by naming a size inside it.
            "shm_size" => b.shm_size = node.scalar.as_deref().map(scalar_str),
            // `tty:` IS SILENT, and `stdin_open:` speaks only when it is true. Both used to fall
            // into the generic "ignored (unsupported)" bucket below, which was wrong twice: it
            // fired on the KEY rather than the value, so `tty: false` warned about nothing at all,
            // and it told a user a feature was missing when nothing is missing for the thing they
            // are running.
            //
            // A compose service is always detached, and MEASURED on a detached box: stdin is
            // non-tty and at EOF, stdout is non-tty. `tty: true` therefore changes nothing kern
            // can act on, and a terminal is available on demand anyway: `kern exec -it <service>`
            // gives a real PTY inside the running box, which is more than `docker attach` offers.
            // It appears in thousands of compose files out of habit, on daemons that never read a
            // terminal, and warning all of them is noise. The reporter's own service is one:
            // measured, it serves HTTP 200 and stays up with both keys ignored.
            //
            // `stdin_open: true` is the one with a consequence worth naming, and only that one: a
            // program that waits on stdin gets EOF instead of a held-open pipe, so one written to
            // block there will exit at once. That is a real behaviour difference, so it is stated
            // as a behaviour rather than as a missing feature.
            "tty" => {}
            "stdin_open" => {
                if scalar_is_true(node) {
                    warn(&stdin_open_note(name));
                }
            }
            // `security_opt` IS MOSTLY ALREADY TRUE, AND SAYING "unsupported" ABOUT IT WAS A FALSE
            // STATEMENT ABOUT KERN'S OWN POSTURE.
            //
            // Measured inside a box, with and without this key: `NoNewPrivs: 1` and `Seccomp: 2`
            // (filter mode) on every box, unconditionally, with no flag to turn either off. In a
            // 240-file corpus of real compose files, 105 of the 203 `security_opt` values were
            // `no-new-privileges` - so the majority of this key asked for a property kern enforces
            // and could not disable if it wanted to, and kern answered "ignored (unsupported)".
            // A user reading that has been told their hardening was dropped when it was not.
            //
            // The other three forms are genuinely not honoured, and each is named on its own rather
            // than lumped together, because they fail differently: a custom seccomp profile is not
            // loaded (kern's own deny-by-default allowlist runs instead, which is not the same
            // policy), an AppArmor profile name is not applied (kern has its own posture), and an
            // SELinux label is not set at all.
            "security_opt" => {
                let mut already: Vec<&str> = Vec::new();
                let mut matched: Vec<&str> = Vec::new();
                let mut absent: Vec<String> = Vec::new();
                for raw in list_value(node) {
                    let v = raw.trim().to_string();
                    let (head, tail) = match v.split_once([':', '=']) {
                        Some((h, t)) => (h.trim().to_ascii_lowercase(), t.trim().to_string()),
                        None => (v.trim().to_ascii_lowercase(), String::new()),
                    };
                    // The value carries its own punctuation in real files (`unconfined;`,
                    // "unconfined`"): compare on the word rather than on the token.
                    let word = tail
                        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '/' && c != '-' && c != '_')
                        .to_ascii_lowercase();
                    match head.as_str() {
                        // APPLIED, as docker applies it: a kern box no longer sets no-new-privileges
                        // by default (docker's default), so a file asking for it gets it. `false`
                        // is docker's default and kern's too.
                        "no-new-privileges" => {
                            if word != "false" {
                                b.no_new_privs = true;
                            }
                        }
                        // THE ONLY ONE OF THE FOUR THAT IS STILL A DIFFERENCE, and it is one by
                        // design: the file asks for NO filter and kern keeps its deny-by-default
                        // allowlist on every box. Honouring it would let a downloaded file switch
                        // off the guard, which is the one thing this runtime does not do.
                        "seccomp" if word == "unconfined" => absent.push(
                            "seccomp=unconfined: kern keeps its deny-by-default allowlist on every \
                             box, because a file that can switch off the filter is not a filter. \
                             The workload runs; a syscall outside the allowlist does not"
                                .to_string(),
                        ),
                        "seccomp" => absent.push(format!(
                            "seccomp={tail}: a Docker seccomp profile is a JSON format kern does not \
                             read, so its own allowlist runs instead"
                        )),
                        // MEASURED, and the sentence this replaces was false: inside a box
                        // `/proc/self/attr/current` reads the same as the caller's, because kern
                        // applies no AppArmor profile of its own. A file asking for `unconfined`
                        // therefore gets exactly what it asked for.
                        "apparmor" if word == "unconfined" => {
                            matched.push("apparmor=unconfined");
                        }
                        // A NAMED PROFILE IS FORWARDED, which it never was. `kern box --apparmor`
                        // has existed all along; a profile the host has not loaded fails the box
                        // CLOSED, which is the flag's own documented behaviour and the right one.
                        "apparmor" if !word.is_empty() => b.apparmor = Some(word.clone()),
                        // `label=disable` asks for no SELinux labelling, and kern sets no SELinux
                        // label on anything: the outcome is what the key asks for.
                        "label" if word == "disable" => matched.push("label=disable"),
                        "label" => absent.push(format!(
                            "label={tail}: kern sets no SELinux label, so a label OTHER than \
                             `disable` cannot be applied"
                        )),
                        // An unresolved `${VAR}` or a spelling this parser does not know: name the
                        // value verbatim rather than guess what it asked for.
                        _ => absent.push(format!("{v}: no kern equivalent")),
                    }
                }
                // Nothing is "already enforced" any more: no-new-privileges is applied above.
                let _ = &mut already;
                if !matched.is_empty() {
                    warn(&format!(
                        "service '{name}': 'security_opt: {}' is ALREADY WHAT KERN DOES - it loads \
                         no AppArmor profile of its own and sets no SELinux label, so the box runs \
                         as the key asks",
                        matched.join(", ")
                    ));
                }
                if !absent.is_empty() {
                    warn(&format!(
                        "service '{name}': 'security_opt:' not honoured - {}",
                        absent.join("; ")
                    ));
                }
            }
            // `network_mode` IS THE POD MODEL FOR FOUR VALUES OUT OF FIVE.
            //
            // 123 of the 156 `network_mode` values in the corpus are `service:X`, which asks for
            // exactly what a kern stack does by default: every service in the stack shares ONE
            // network namespace.
            //
            // THE PARSER NO LONGER ANSWERS `service:X` WITH A SENTENCE, because the sentence was
            // about a wiring the parser cannot know. It said "kern already does this, NOT satisfied
            // under --no-pod" at a point where nothing has decided whether this stack gets one
            // namespace or one per service, and kern now makes that choice ITSELF from the file.
            // MEASURED on the corpus: 75 files use the key, and in 20 of them kern selects the
            // per-service wiring, so the reassurance was false and pointed at a flag the reader
            // never passed. It is recorded as a field and answered where the wiring is known, which
            // is the same correction `networks:` already got two commits ago.
            "network_mode" => {
                let v = node
                    .scalar
                    .as_deref()
                    .map(scalar_str)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let head = v.split(':').next().unwrap_or("").to_ascii_lowercase();
                match head.as_str() {
                    "service" => match v.split_once(':').map(|(_, t)| t.trim()) {
                        Some(target) if !target.is_empty() => {
                            b.net_share = Some(target.to_string())
                        }
                        // `network_mode: service` with nothing after it names no service. Docker
                        // rejects the value; kern reports it rather than recording an empty target
                        // that would silently match no service later.
                        _ => warn(&format!(
                            "service '{name}': 'network_mode: {v}' names no service - ignored"
                        )),
                    },
                    // `container:X` NAMES A CONTAINER, NOT A SERVICE, and kern has no container
                    // outside this file to join: the value is Docker's way of reaching something
                    // started elsewhere. Zero of the 240 corpus files use it, so this is the arm
                    // that reports rather than the arm that works.
                    "container" => warn(&format!(
                        "service '{name}': 'network_mode: {v}' names a container outside this file, \
                         and kern joins no namespace it did not create - ignored. If '{}' is a \
                         service in this file, write `network_mode: service:{}` instead",
                        v.split_once(':').map(|(_, t)| t.trim()).unwrap_or(""),
                        v.split_once(':').map(|(_, t)| t.trim()).unwrap_or("")
                    )),
                    // SAID WITHOUT NAMING A WIRING, which is the only way the parser can say it and
                    // be right. The sentence used to read "maps to the stack's pod - one shared
                    // namespace", and MEASURED on a file whose `networks:` segregate, kern printed
                    // that line and then, four lines below, that it was giving each service its own
                    // namespace. `bridge` and `default` ask for the stack's ordinary network, and
                    // that request is satisfied under both wirings: the service is wired like every
                    // peer that wrote no `network_mode` at all.
                    "bridge" | "default" => warn(&format!(
                        "service '{name}': 'network_mode: {v}' is the stack's own network, which is \
                         what a service that names no `network_mode` gets: kern wires it exactly \
                         like its peers"
                    )),
                    // APPLIED NOW, PER SERVICE, and the sentence that said otherwise was written
                    // when a stack was always one namespace. It is not: a service on the host
                    // network simply does not join the pod, which is exactly what Docker does with
                    // `network_mode: host` - the container leaves the compose network and its peers
                    // stop resolving it by name. kern already skips the pod join, the peer relays
                    // and the hosts entries for a box with `net`, so the whole semantics is one
                    // field.
                    //
                    // MEASURED as a gap on a neutral corpus of 259 real compose files: 6 of them
                    // use it, and it was the second most common remaining difference after the keys
                    // that ask kern to be less confining.
                    // HONOURED, AND SAID OUT LOUD. It was applied in silence, which a release pass
                    // caught: this is the largest posture change a compose file can ask for (the service
                    // gets NO network namespace, so the host's interfaces, its loopback and its sysctls
                    // are the service's), and every smaller one in this file is named - `privileged`,
                    // `runtime:`, a GPU reservation. Two consequences a reader cannot infer from the key
                    // itself travel with it: peers stop resolving this service by name, because it is not
                    // on the stack's network any more, and `ports:` for it does nothing, because it is
                    // already on the host's.
                    "host" => {
                        b.net = true;
                        warn(&format!(
                            "service '{name}': 'network_mode: host' is applied and removes this \
                             service's network isolation - it shares the HOST's interfaces, loopback \
                             and sysctls, so a port on the host's 127.0.0.1 is reachable from it. Its \
                             peers stop resolving it by name (it leaves the stack's network, as under \
                             Docker) and any `ports:` it declares is a no-op"
                        ));
                    }
                    // `none` IS THE ISOLATION KERN GIVES BY DEFAULT OUTSIDE A POD: loopback and
                    // nothing else. Expressed by keeping the box out of the pod and attaching no
                    // NAT to it, so there is no route out of its namespace rather than a filter.
                    "none" => b.net_none = true,
                    _ => warn(&format!(
                        "service '{name}': 'network_mode: {v}' has no kern equivalent"
                    )),
                }
            }
            // `logging` WITH A FILE DRIVER IS WHAT KERN ALREADY DOES. 86 of the 94 `logging` values
            // in the corpus are `json-file` or `local`, both of which mean "write this container's
            // output to a file on the host". kern captures stdout and stderr of every box and serves
            // them with `kern logs`. What is genuinely dropped is the ROTATION (`max-size`,
            // `max-file`) and every network driver, and those are named separately.
            "logging" => {
                let driver = node
                    .children
                    .iter()
                    .find(|(k, _)| k == "driver")
                    .and_then(|(_, n)| n.scalar.as_deref())
                    .map(scalar_str)
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                // `max-size` AND `max-file` ARE APPLIED NOW, so this no longer says they are not.
                // kern's capture has always been a size-capped log with one rotated generation; the
                // two options set that cap and that generation count, which is the whole of what
                // the `json-file` driver's options mean. Docker counts the ACTIVE file in
                // `max-file` and so does kern's flag, so `max-file: "3"` bounds the capture at
                // three files on both runtimes.
                //
                // The VALUES are not parsed here: they travel as written and `kern box` refuses one
                // it cannot read, by name, before the box starts. A second size grammar in this
                // crate is how two parsers come to disagree about `10m`.
                let opts = node.child("options");
                let opt = |k: &str| -> Option<String> {
                    opts.and_then(|o| o.child(k))
                        .and_then(|n| n.scalar.as_deref())
                        .map(scalar_str)
                        .map(|v| v.trim().trim_matches('"').to_string())
                        .filter(|v| !v.is_empty())
                };
                let max_size = opt("max-size");
                let max_file = opt("max-file");
                let other_opts: Vec<String> = opts
                    .map(|o| {
                        o.children
                            .iter()
                            .map(|(k, _)| k.clone())
                            .filter(|k| k != "max-size" && k != "max-file")
                            .collect()
                    })
                    .unwrap_or_default();
                match driver.as_str() {
                    "json-file" | "local" | "" => {
                        b.log_max_size = max_size.clone();
                        b.log_max_file = max_file.clone();
                        // NAMED ONLY WHEN SOMETHING IS ACTUALLY LOST. An `options:` block holding
                        // nothing but the two kern applies is fully honoured, and a warning there
                        // would teach the reader to skip the line that reports a real gap.
                        if !other_opts.is_empty() {
                            warn(&format!(
                                "service '{name}': 'logging:' - kern applies max-size and max-file \
                                 to its own capture (`kern logs {name}`); {} {} no kern equivalent",
                                other_opts
                                    .iter()
                                    .map(|k| format!("'{k}'"))
                                    .collect::<Vec<_>>()
                                    .join(", "),
                                if other_opts.len() == 1 { "has" } else { "have" }
                            ));
                        } else if max_size.is_none() && max_file.is_none() {
                            warn(&format!(
                                "service '{name}': 'logging: {driver}' is what kern already does - \
                                 stdout/stderr are captured to a file, read them with `kern logs`"
                            ));
                        }
                    }
                    // `none` IS DOCKER'S "KEEP NOTHING", and kern has it: the box's output goes
                    // nowhere and `kern logs` says so. It used to be one of the warnings below,
                    // with the output captured anyway, which is the opposite of what was asked.
                    // OPTIONS WITH `none` ARE DROPPED, as Docker Compose drops them: MEASURED,
                    // `docker compose up` with `driver: none` and `max-size`/`max-file` starts the
                    // service, exit 0, where `docker run --log-driver none --log-opt max-size=1m`
                    // is refused (125). `kern box` follows the second and a stack the first.
                    "none" => b.log_driver_none = true,
                    // JOURNALD IS HONOURED: the journal gets every line, the file stays for
                    // `kern logs`; options other than kern's two are named as above.
                    "journald" => {
                        b.log_driver_journald = true;
                        b.log_max_size = max_size.clone();
                        b.log_max_file = max_file.clone();
                    }
                    other_drv => warn(&format!(
                        "service '{name}': 'logging: {other_drv}' has no kern equivalent - output is \
                         captured locally and read with `kern logs`, never shipped to a log server"
                    )),
                }
            }
            // `ipc:` AND `pid:` ARE NAMESPACE REQUESTS, and kern's answer to each is a MEASURED fact
            // about this runtime rather than a policy sentence.
            //
            // Measured on this tree, three ways: a box's `/proc/self/ns/ipc` and `/proc/self/ns/pid`
            // both differ from the host's, so every box already gets a private IPC and PID
            // namespace and there is no flag to turn either off; and two members of the SAME stack
            // have distinct `ipc` and `pid` namespaces while sharing one `net` namespace, so a pod
            // is a network unit and nothing else. That last measurement is what makes
            // `ipc: service:X` and `pid: service:X` unsatisfiable here rather than incidental: a
            // kern stack has no mechanism that puts two services in one IPC or PID namespace.
            //
            // `private` is therefore ALREADY ENFORCED and says so; `host` and the sharing forms are
            // named as not applied, with the boundary that is kept instead, because a workload that
            // asked to see the host's processes and cannot will otherwise fail with a message about
            // something else entirely.
            "ipc" | "pid" => {
                let v = node
                    .scalar
                    .as_deref()
                    .map(scalar_str)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let head = v.split(':').next().unwrap_or("").to_ascii_lowercase();
                let ns = if key == "ipc" { "IPC" } else { "PID" };
                // `ipc:` SHARING IS APPLIED (see `kern box --ipc`): a `shareable` service's IPC
                // namespace and `/dev/shm` can be joined by `service:<it>` in the same stack, which
                // starts after it, as Docker orders it. MEASURED against Docker on one file.
                if key == "ipc" && matches!(head.as_str(), "shareable" | "service" | "container") {
                    if let Some(t) = v.strip_prefix("service:").filter(|t| !t.is_empty()) {
                        if !b.depends_on.iter().any(|d| d == t) {
                            b.depends_on.push(t.to_string());
                        }
                    }
                    b.ipc = Some(v.clone());
                    continue;
                }
                match head.as_str() {
                    "private" | "" => warn(&format!(
                        "service '{name}': '{key}: {v}' is ALREADY ENFORCED - every kern box gets \
                         its own {ns} namespace and there is no way to switch it off"
                    )),
                    // `ipc: host` IS ALMOST ALWAYS ABOUT /dev/shm: vLLM's and PyTorch's own guides
                    // give it as the cure for docker's 64 MB default (field round 2, vllm-windows).
                    // A kern box's /dev/shm is already sized to its memory cap, so the sentence
                    // says that first, instead of sending the reader outside the box.
                    "host" if key == "ipc" => warn(&format!(
                        "service '{name}': 'ipc: host' is NOT applied - the box keeps its own IPC \
                         namespace, a kernel boundary kern does not hand back. If the point is a \
                         large /dev/shm (vLLM, PyTorch DataLoader workers), the box already has its \
                         own, sized to the service's memory cap, and `shm_size:` sets it"
                    )),
                    "host" => warn(&format!(
                        "service '{name}': '{key}: host' is NOT applied - the box keeps its own {ns} \
                         namespace, which is a real kernel boundary kern does not hand back. A \
                         workload that must see the host's {ns} objects has to run outside a box"
                    )),
                    _ => warn(&format!(
                        "service '{name}': '{key}: {v}' is NOT applied - every service in a kern \
                         stack has its own {ns} namespace (measured: two members of the same stack \
                         have distinct {ns} namespaces), so there is no way to put two of them in \
                         one {ns} namespace"
                    )),
                }
            }
            // `runtime:` NAMES THE RUNTIME, AND KERN IS ONE. It is the only key the whole neutral
            // corpus of 259 files reports as unimplemented, on two files, and BOTH write
            // `runtime: nvidia`. A generic "ignored (unsupported)" is the wrong answer twice: it
            // says nothing about what will happen, and the thing that WILL happen is a CUDA or
            // driver error inside the service that reads as a driver problem on the host.
            //
            // `nvidia` and `runc` are answered separately because they mean opposite things. `runc`
            // asks kern to be a different runtime, which is the one position this project refuses;
            // `nvidia` asks for hardware, which is a device grant and has a spelling in the file.
            "runtime" => {
                let v = node
                    .scalar
                    .as_deref()
                    .map(scalar_str)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let v = v.as_str();
                if v.eq_ignore_ascii_case("nvidia") {
                    runtime_nvidia = true;
                } else if v.is_empty() {
                    warn(&format!("service '{name}': '{key}:' ignored (unsupported)"));
                } else {
                    warn(&format!(
                        "service '{name}': `runtime: {v}` is NOT applied - kern IS the runtime and \
                         cannot hand the container to another one. There is no kern equivalent: a \
                         workload that needs {v} needs the engine that ships it"
                    ));
                }
            }
            // Docker's GPU request, which compose spells `gpus:` since docker compose v2.30. It is a
            // real key, so the near-miss path below must not reach it: MEASURED, it answered "did you
            // mean `cpus:`? ... the key as written does nothing here or under Docker", which is false
            // twice.
            "gpus" => {
                // APPLIED NOW, and the value travels as written: compose's `gpus: 2` and docker's
                // `--gpus 2` are the same request in the same grammar, so the only honest thing to
                // do with the string is hand it to the code that already reads it. A translation
                // here would be a second parser, and the two would disagree the first time one of
                // them learned a spelling.
                //
                // It still needs `--allow-device-grants`: a GPU is a device grant, and a policy a
                // downloaded file can defeat is not a policy. `device_grant_problem` refuses, so
                // this arm records the request and never decides it.
                // TWO SHAPES, BOTH DOCKER'S. `gpus: all` is a scalar, and `gpus:` followed by a
                // list of `- driver: nvidia / count: 1` is the long form compose also accepts.
                // The long form is the SAME shape as `deploy.resources.reservations.devices`, so
                // it is read by the same function: two readers for one shape would be two places
                // to teach a new key, and the one nobody updated would be the one a file used.
                let v = node
                    .scalar
                    .as_deref()
                    .map(scalar_str)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if !v.is_empty() {
                    b.gpus = Some(v);
                } else if !node.items.is_empty() {
                    match gpu_reservation_spec(name, node, true) {
                        Some(Ok(GpuAsk::Gpus(spec))) => b.gpus = Some(spec),
                        Some(Ok(GpuAsk::Cdi(names))) => add_cdi_names(&mut b.device, &names),
                        Some(Err(msg)) => warn(&msg),
                        // A LIST WITH NO GPU ENTRY under a key whose whole purpose is the GPU.
                        // Docker would read the entry and find no `capabilities: [gpu]` either,
                        // so this says what is missing rather than inventing the capability.
                        None => warn(&format!(
                            "service '{name}': `gpus:` lists no entry with \
                             `capabilities: [gpu]`, so nothing in it asks for a GPU and no card \
                             is granted"
                        )),
                    }
                } else {
                    warn(&format!(
                        "service '{name}': `gpus:` needs a value - a count like `gpus: 2`, \
                         `gpus: all`, or `gpus: device=0`. Written empty it grants nothing"
                    ));
                }
            }
            // `extends` IS IMPLEMENTED, and is here as a backstop only: `resolve_extends` folds the
            // base in and removes the key before this match runs, and an `extends` it cannot resolve
            // is a parse error about the name. So this arm is reached only if a future change leaves
            // the key behind, where "ignored" is the true answer and the unknown-key voice below
            // ("did you mean?") would be a false one. `surface_tests` has `extends` in the frozen
            // list of keys kern READS, which is where it belongs.
            "configs" | "extends" | "domainname" => {
                warn(&format!("service '{name}': '{key}:' ignored (unsupported)"));
            }
            // kern's own TOML config spells these `health_cmd:` / `depends_healthy:`; a
            // docker-compose.yml has DIRECT equivalents. Name them rather than fall through to a
            // dead-end "unsupported": a dropped health/ordering directive is not cosmetic, so a user
            // who mixed the two syntaxes would otherwise bring a stack up with no health gate and only
            // a vague warning to explain why.
            // REFUSED, as Docker refuses them (they are not compose keys), with the line to write.
            // `scale:` runs that many boxes, as `deploy.replicas` does (see `ComposeBox::replicas`).
            "scale" => match node
                .scalar
                .as_deref()
                .and_then(|v| scalar_str(v).trim().parse::<u32>().ok())
            {
                Some(n) => b.replicas = Some(n),
                None => {
                    return Err(format!(
                        "service '{name}': `scale:` must be a number of replicas"
                    ))
                }
            },
            "health_cmd" | "health_interval" | "health_retries" | "health_timeout"
            | "health_start_period" | "health_action" => return Err(format!(
                "service '{name}': '{key}:' is kern's TOML spelling, not a compose key (Docker \
                 refuses it too) - in a docker-compose.yml declare a `healthcheck:` block (test / \
                 interval / retries / timeout / start_period)"
            )),
            "depends_healthy" => return Err(format!(
                "service '{name}': 'depends_healthy:' is kern's TOML spelling, not a compose key \
                 (Docker refuses it too) - in a docker-compose.yml use `depends_on: {{ SERVICE: {{ \
                 condition: service_healthy }} }}`"
            )),
            "depends_completed" => return Err(format!(
                "service '{name}': 'depends_completed:' is kern's TOML spelling, not a compose key \
                 (Docker refuses it too) - in a docker-compose.yml use `depends_on: {{ SERVICE: {{ \
                 condition: service_completed_successfully }} }}`"
            )),
            // THREE EXTENSION FIELDS ARE READ, and the rest of the namespace is not.
            //
            // `x-` is the Compose Specification's own extension mechanism: a tool must ignore the
            // keys it does not understand, and Docker Compose v2 validates a file carrying these and
            // echoes them back unchanged (measured against 29.6.2), so one file still runs on both
            // runtimes. That is what makes reading them additive rather than a dialect.
            //
            // WHAT THEY BUY, checked field by field. A `vcpu` profile carries `numa`, `nice`,
            // `backend` and `extends`; a `vdisk` carries `size`, `persistent`, `backend`, `iops` and
            // `bandwidth`; a `vgpio` carries nineteen device classes. Compose expresses `cpus`,
            // `cpuset` and `mem_limit`, and nothing else on those lists.
            //
            // `vgpio` is the one with no equivalent anywhere: today a compose file reaches GPIO by
            // writing `devices: /dev/gpiochip0`, so the SERVICE FILE decides which hardware it may
            // touch. Here the service declares intent and `kern.toml` holds the grant, so the
            // operator decides what "leds" resolves to on this host - which matters precisely
            // because the grant is chip-granular rather than per-line.
            //
            // ALL THREE, NOT THE ONE WITH THE BEST STORY: a surface that reads one key and silently
            // drops its two obvious siblings teaches a pattern that then does nothing, which is the
            // same defect as a flag accepted and ignored.
            //
            // The value is pushed raw; `profile_tokens` adds the `kind:` prefix unless it is already
            // there, so `leds` and `vgpio:leds` name the same profile exactly as they do in the TOML
            // spelling. `x-kern-vgpu` is deliberately absent: there is no `vgpu` profile kind.
            // `--security-profile <untrusted>`: the opt-in bundle (seccomp allowlist + `--cap-drop
            // ALL` + `--read-only`). Compose has no way to say "this code is not trusted", and the
            // three flags it would take instead are easy to get half-right. The VALUE is not checked
            // here: `kern box` owns that vocabulary and already refuses an unknown one by name, and a
            // second copy of the list in this crate is how the two come to disagree. `kern compose
            // config` asks that same vocabulary, so a dry run refuses what the bring-up would.
            "x-kern-security-profile" => {
                b.security_profile = node.scalar.as_deref().map(scalar_str)
            }
            // ONE DOOR FOR THE WHOLE `x-kern-` NAMESPACE, so the set of keys we read is the set of
            // kinds we publish and cannot drift from it. `profile_list_mut` owns the kind → field
            // pairing; this function does not name a single field.
            //
            // AN UNRECOGNISED KEY IN OUR OWN NAMESPACE IS NAMED, not silently dropped. The spec says
            // a tool must ignore the `x-` fields it does not understand, and every other vendor's
            // prefix is left alone below - but `x-kern-` is ours, so silence here would mean a typo
            // does nothing at all and says nothing at all, which is the defect this whole mechanism
            // exists to avoid. A typo and a kind from a build kern does not have here are DIFFERENT
            // problems, so they get different sentences: see `unread_kern_key_note`.
            other if other.starts_with("x-kern-") => {
                // `strip_prefix`, not `trim_start_matches`: the latter strips the prefix REPEATEDLY,
                // so `x-kern-x-kern-vcpu` would be read as a `vcpu` key. The guard above already
                // proved the prefix is there, so the fallback is unreachable rather than a default.
                let kind = other.strip_prefix("x-kern-").unwrap_or(other);
                match b.profile_list_mut(kind) {
                    Some(list) => push_profile(list, node),
                    None => warn(&unread_kern_key_note(name, other, kind)),
                }
            }
            // A CASE VARIANT OF OUR OWN PREFIX IS NAMED, AND STILL NOT READ. YAML keys are
            // case-sensitive, so `X-KERN-VCPU` is genuinely a different key and reading it would be
            // kern claiming a namespace it does not own. But the person who typed it meant ours, and
            // silence would leave them with a key that does nothing and says nothing - which is the
            // whole reason the branch above exists. Warned, never honoured.
            other
                if other.len() > 7
                    && other[..7].eq_ignore_ascii_case("x-kern-")
                    && !other.starts_with("x-kern-") =>
            {
                warn(&format!(
                    "service '{name}': '{other}:' looks like a kern extension field but kern's keys \
                     are lower-case ('x-kern-...'), so this one is ignored"
                ))
            }
            // Every other vendor's service-level extension field: defined by the spec, ignored on
            // purpose, silently.
            other if other.starts_with("x-") => {}
            // KEYS DOCKER ITSELF IGNORES ON LINUX. `cpu_count`, `cpu_percent` and `isolation` are
            // Windows-container options: the Linux daemon does not act on them either, so kern
            // ignoring them is not a difference from Docker and reporting one is a false alarm. On
            // the corpus, `cpu_count` was the ONLY difference two files had.
            "cpu_count" | "cpu_percent" | "cpus_shares" | "isolation" => {}
            other if COMPOSE_SPEC_SERVICE_KEYS.contains(&other) => {
                warn(&unknown_service_key_note(name, other))
            }
            other => return Err(not_a_compose_key(&format!("service '{name}'"), other)),
        }
    }
    // `NVIDIA_VISIBLE_DEVICES` IS A GPU REQUEST, and it was the one spelling this parser said
    // NOTHING about.
    //
    // MEASURED 2026-11-12: a service carrying only `NVIDIA_VISIBLE_DEVICES=all` ran with 0 device
    // nodes and not one word of output. That is not an exotic file. It is the shape the Ollama and
    // vLLM compose examples all over the internet use, and on a host where `nvidia-ctk runtime
    // configure --set-as-default` has made nvidia the default runtime it needs no `runtime:` key at
    // all, so the `runtime: nvidia` warning above never fires for it. The toolkit's CDI form
    // (`NVIDIA_VISIBLE_DEVICES=nvidia.com/gpu=all`) was equally silent.
    //
    // AFTER THE LOOP, because the condition is the SERVICE's final state: a file that also writes
    // `gpus:` or a CDI device has already asked properly and must not be warned at for being
    // thorough. The keys are read in file order, so asking during the loop would answer differently
    // depending on where the author put the variable.
    // `runtime: nvidia` IS HONOURED WITH NVIDIA'S MEANING: the GPUs the box's own
    // `NVIDIA_VISIBLE_DEVICES` names, decided by `kern box --runtime nvidia` once the image is known.
    // MEASURED in the field on a WSL2 guest: devflowinc/trieve's TEI services carry `runtime: nvidia`
    // and no reservation, and docker gave them the GPU from the CUDA image's
    // `NVIDIA_VISIBLE_DEVICES=all`; kern warned and gave none. A reservation beside it is the explicit
    // request and wins (Jellyfin's own example writes both). The operator's gate reads it like every
    // other GPU request, so a file still cannot grant itself the card.
    if runtime_nvidia {
        b.runtime_nvidia = true;
    }
    // ⛔ NOT WITH `runtime: nvidia`, which IS the request this variable completes: the sentence
    // below said the service would get no card, and MEASURED 2026-11-14 with `runtime: nvidia`,
    // `NVIDIA_VISIBLE_DEVICES=1` and `--allow-device-grants` it got card 1, as under docker.
    if b.gpus.is_none() && b.device.is_none() && !b.runtime_nvidia {
        if let Some(raw) = b
            .env
            .iter()
            .find_map(|e| e.strip_prefix("NVIDIA_VISIBLE_DEVICES="))
        {
            if let Some(remedy) = visible_devices_remedy(raw) {
                warn(&format!(
                    "service '{name}': `NVIDIA_VISIBLE_DEVICES={raw}` is NOT a GPU request to kern \
                     - that variable is read by the NVIDIA container runtime, and kern IS the \
                     runtime. Write `{remedy}` and pass `--allow-device-grants` to \
                     `kern compose`, which is the operator's half that a file cannot give itself. \
                     {GPU_SILENT_FAILURE_TAIL}"
                ));
            }
        }
    }
    // Compose entrypoint + command AFTER the loop (order-independent). Docker's rule depends on the
    // entrypoint FORM:
    //  * EXEC-form entrypoint (a list) → final argv is `entrypoint ++ command`.
    //  * SHELL-form entrypoint (`entrypoint: /init here` → `sh -c "/init here"`) → the shell string IS
    //    the whole command; Docker IGNORES `command`. Appending it would put the args after
    //    `sh -c <string>`, where they become the shell's positional params ($0,$1…) - NOT arguments to
    //    the entrypoint - so the box would run `/init here` and silently discard `command` (a "runs and
    //    lies" mis-conversion the audit caught). We drop `command` with a warning instead.
    // THE PAIR BECOMES `cpus`, AND ONLY IF THE FILE DID NOT ALSO SAY `cpus`. A file that writes both
    // has said the same thing twice, and the explicit `cpus:` is the one a reader will believe.
    if let Some(q) = cpu_quota {
        // Docker's default period when only a quota is given.
        let p = cpu_period.unwrap_or(100_000.0);
        if b.cpus.is_none() && p > 0.0 {
            let cores = q / p;
            if cores > 0.0 {
                b.cpus = Some(format!("{cores}"));
            }
        }
    } else if cpu_period.is_some() {
        warn(&format!(
            "service '{name}': 'cpu_period:' without 'cpu_quota:' bounds nothing - ignored"
        ));
    }
    if !entrypoint.is_empty() {
        // FORWARDED AS AN OVERRIDE, not merged into `command`. The merge produced
        // `IMAGE_ENTRYPOINT ++ entrypoint ++ command` once the box prepended the image's own, which
        // is correct only for an image that has none - and an image with one is exactly when a file
        // writes `entrypoint:`. See `ComposeBox::entrypoint`.
        // A STRING `entrypoint` DOES NOT DROP `command`, and it used to.
        //
        // The rule that a shell-form entrypoint ignores the command is a DOCKERFILE rule, and it
        // holds there because `ENTRYPOINT some string` becomes `/bin/sh -c "some string"`, which has
        // no place to put arguments. The Compose Specification says explicitly that its own string
        // form does NOT run in a shell, so the premise is absent and so is the consequence: a string
        // entrypoint is an argv like any other, and `command` appends to it exactly as it does for a
        // list. kern dropped the command and warned about it, which silently discarded arguments a
        // file asked for.
        b.entrypoint = Some(entrypoint);
    }
    // `memswap_limit` IS A TOTAL, AND `memory.swap.max` IS NOT. This is the whole of the
    // translation, and it lives here because it needs BOTH keys, which the loop above collects
    // independently.
    //
    // Docker's `memswap_limit` is memory PLUS swap; cgroup v2's `memory.swap.max` is swap alone, so
    // the conversion is a subtraction. kern forwarded the value verbatim, which gave a box 256m of
    // memory and 512m of swap where the file asked for 512m in total: 50% more than it said.
    //
    // MEASURED on Docker 29.6.2, cgroup v2, six cases, and every rule below is one of them:
    //
    //      --memory 256m                    -> memory.max 268435456   swap.max 268435456
    //      --memory 256m --memory-swap 512m -> memory.max 268435456   swap.max 268435456
    //      --memory 256m --memory-swap 256m -> memory.max 268435456   swap.max 0
    //      --memory 256m --memory-swap -1   -> memory.max 268435456   swap.max max
    //      --memory-swap 512m (no --memory) -> refused: "You should always set the Memory limit
    //                                          when using Memoryswap limit"
    //      --memory 512m --memory-swap 256m -> refused: "Minimum memoryswap limit should be larger
    //                                          than memory limit"
    //
    // The two refusals are COPIED, because they are the two ways a file states something that has no
    // meaning, and a runtime that quietly picks an interpretation for either is inventing intent.
    //
    // THE DEFAULT IS DELIBERATELY NOT DOCKER'S. With no `memswap_limit`, Docker allows swap equal to
    // the memory limit, so `mem_limit` is really a 2x total; kern leaves `memory.swap.max` at 0, so
    // `mem_limit` is the total it appears to be. That is the stricter direction, it is what makes
    // the number in the file the number in force, and its failure mode is a loud early OOM rather
    // than a box quietly growing into host swap. It is recorded in docs/RUNTIME-PARITY.md.
    if let Some(raw) = b.swap_max.take() {
        let spec = raw.trim();
        let Some(mem) = b.memory.as_deref().and_then(parse_binary_size_str) else {
            return Err(format!(
                "service '{name}': `memswap_limit: {spec}` without a `mem_limit:`. Docker refuses \
                 the same pair (\"You should always set the Memory limit when using Memoryswap \
                 limit\") because the key is memory PLUS swap, so it says nothing on its own: set \
                 `mem_limit:` as well, or drop this key."
            ));
        };
        if spec == "-1" || spec.eq_ignore_ascii_case("max") {
            // Unlimited swap. `max` is what the cgroup file takes and what `--memory-swap-max`
            // accepts; there is no byte count that means "no cap".
            b.swap_max = Some("max".to_string());
        } else {
            let Some(total) = parse_binary_size_str(spec) else {
                return Err(format!(
                    "service '{name}': `memswap_limit: {spec}` is not a size (expected a form like \
                     512m, 2g, a byte count, or -1 for unlimited)."
                ));
            };
            if total < mem {
                return Err(format!(
                    "service '{name}': `memswap_limit: {spec}` is below `mem_limit`. Docker refuses \
                     this pair (\"Minimum memoryswap limit should be larger than memory limit\"): \
                     the key is memory PLUS swap, so a total under the memory limit describes \
                     nothing. Raise it above the memory limit, or use -1 for unlimited."
                ));
            }
            // The subtraction. Equal values mean no swap at all, which is Docker's own reading and
            // the reason the difference is taken rather than the total forwarded.
            b.swap_max = Some((total - mem).to_string());
        }
    }
    // ONE file repeats too: `ports: ["8001:80","8001:80"]` is one mapping at Docker's `config`, and
    // two sources on one target are one mount there. Applied here as well as after a merge, so the
    // two paths cannot disagree about what a repeat means. See `collapse_repeated_mappings`.
    b.collapse_repeated_mappings();
    Ok(b)
}

/// Parse a compose size (`512m`, `2g`, `268435456`) to bytes, or `None` if it is not one.
///
/// The SAME parser the CLI flags use, so a `mem_limit` and a `--memory` can never disagree about
/// what `512m` is. Compose sizes are binary units, like Docker's.
fn parse_binary_size_str(s: &str) -> Option<u64> {
    kern_common::parse_binary_size(s.trim())
}

/// The note for `deploy.resources.reservations`, which Docker treats as a scheduling request and kern
/// has no scheduler for.
///
/// FOUND BY A RELEASE CHECKLIST ROW, measured: a service asking for a GPU with
/// `deploy.resources.reservations.devices: [{capabilities: [gpu]}]` came up with **no output at all** and
/// ran without the device. [`apply_deploy`] returns early when `resources.limits` is absent, so the whole
/// `reservations` subtree was never looked at. Every neighbour in that function names what it drops
/// (`mode`, `placement`, ...) for the same reason: a stack that looks scaled and is not, or
/// looks accelerated and is not, is the "runs but lies" shape this parser exists to refuse.
///
/// The device half gets its own sentence because the remedy is different in kind: a device is granted by
/// an operator through an `x-kern-vgpio:` profile plus `--allow-device-grants`, never by a downloaded
/// file, and no wording of the compose key can change that.
/// The `--gpus` spec a `deploy.resources.reservations.devices` list asks for, if any.
///
/// COMPOSE'S OTHER SPELLING FOR THE SAME REQUEST. Docker reads this list and `gpus:` into one
/// thing, and so does kern: the entry is translated into the grammar `--gpus` already parses,
/// rather than into a second notion of what a GPU request is.
///
/// A BLOCK-MAPPING LIST ITEM ARRIVES AS AN INLINE STRING. `build_tree` folds
/// `- driver: nvidia\n  count: 2` into the one item `{driver: nvidia, count: 2}`, so the entries
/// are re-read with [`parse_inline_table`] rather than walked as children; an entry written in
/// flow style was already that shape and goes down the same path.
///
/// `None` means no entry asked for a GPU, and the caller keeps its note: the list can reserve
/// things kern grants nothing for, and silence about those would be the defect this note exists
/// to prevent. `Some(Err(..))` is an entry that asked for one in a shape with no translation, and
/// it is named rather than approximated: a count this function invented would be a number nobody
/// wrote.
/// What a GPU reservation asks for: a `--gpus` spec, or CDI names for `--device`.
#[derive(Debug, PartialEq, Eq)]
enum GpuAsk {
    Gpus(String),
    Cdi(String),
}

fn gpu_reservation_spec(
    service: &str,
    devices: &Node,
    gpu_is_implied: bool,
) -> Option<Result<GpuAsk, String>> {
    // The messages below name `deploy.resources.reservations.devices` because that is where this
    // shape is usually written; `gpus:`'s long form is the same shape and reaches the same text.
    // Naming both spellings in every message would be noise, and the shape in front of the reader
    // is the one they wrote.
    // A FLOW SEQUENCE (`devices: [ {driver: nvidia, ...} ]`, or a whole `deploy:` written in flow
    // style) arrives as one scalar rather than as items, and is split at its top-level commas here:
    // read as items only, it was a GPU reservation with no entries, and the service ran without one.
    let flow_items: Vec<String> = match devices.scalar.as_deref().map(str::trim) {
        Some(v) if devices.items.is_empty() && v.starts_with('[') && v.ends_with(']') => {
            split_top_commas(&v[1..v.len() - 1])
                .into_iter()
                .map(|e| e.trim().to_string())
                .filter(|e| !e.is_empty())
                .collect()
        }
        _ => Vec::new(),
    };
    let entries: Vec<Node> = devices
        .items
        .iter()
        .chain(flow_items.iter())
        .map(|i| parse_inline_table(i))
        .collect();
    for entry in &entries {
        // `capabilities: [gpu]` is what makes this entry a GPU and not some other reservation.
        // The list arrives as a scalar `[gpu]` or as items, so both are read.
        let caps = entry.child("capabilities");
        // UNDER `gpus:` THE KEY IS THE CAPABILITY. `deploy.resources.reservations.devices` can
        // reserve anything, so there an entry has to say `capabilities: [gpu]` to be one; under
        // `gpus:` every entry is a GPU request by virtue of the key it is written under, and
        // demanding the word there would refuse a file docker accepts.
        // `driver: nvidia` SAYS IT TOO. The spec's capability list is "generic and driver-specific
        // values", so `capabilities: [nvidia-compute]` is a legitimate GPU request that the word
        // test misses: MEASURED 2026-11-12, that file was accepted, the block was dropped, and the
        // service ran with no card. The `driver` field is the one that names the hardware, and a
        // reservation that names the nvidia driver is not asking for anything else.
        let driver_named = entry
            .child("driver")
            .and_then(|d| d.scalar.as_deref())
            .map(|v| scalar_str(v).trim().to_string())
            .filter(|v| !v.is_empty());
        let driver_is_nvidia = driver_named
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("nvidia"));
        // `driver: cdi` NAMES DEVICES BY THEIR CDI NAME in `device_ids`. MEASURED with docker
        // 29.1.3 on this host: `driver: cdi`, `device_ids: ["nvidia.com/gpu=all"]`,
        // `capabilities: [gpu]` gave the service both cards; kern read `cdi` as another vendor's
        // driver and granted nothing. The names go to `--device`, the flag whose grammar they are,
        // and the operator's gate reads them as it reads every other GPU request.
        if driver_named
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("cdi"))
            && caps.is_some()
        {
            let listed: Vec<String> = entry
                .child("device_ids")
                .map(|ids| {
                    let raw = ids.scalar.as_deref().unwrap_or_default();
                    if ids.items.is_empty() {
                        raw.trim()
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .split(',')
                            .map(|x| x.trim().trim_matches('"').trim_matches('\'').to_string())
                            .filter(|x| !x.is_empty())
                            .collect()
                    } else {
                        ids.items
                            .iter()
                            .map(|x| x.trim().trim_matches('"').trim_matches('\'').to_string())
                            .filter(|x| !x.is_empty())
                            .collect()
                    }
                })
                .unwrap_or_default();
            if listed.is_empty() || !listed.iter().all(|n| cdi_device_name(n)) {
                return Some(Err(format!(
                    "service '{service}': deploy.resources.reservations.devices has `driver: cdi` \
                     and its `device_ids` are not CDI names. Write them fully qualified: \
                     device_ids: [\"nvidia.com/gpu=all\"] or [\"nvidia.com/gpu=0\"]"
                )));
            }
            return Some(Ok(GpuAsk::Cdi(listed.join(","))));
        }
        // ⛔ THE DRIVER RULE NEEDS THE FIELD TO BE THERE, and that is not a detail. `capabilities`
        // is REQUIRED by the spec ("Otherwise, it returns an error on service deployment"), so an
        // entry without it is a file Docker refuses. Accepting it here would make kern the only
        // runtime that runs that file: the same dialect argument that took `mounts[].idmap` out of
        // the CDI reader. What the driver rule buys is the VALUE being driver-specific, which the
        // spec allows and the word test missed.
        let mentions_gpu = gpu_is_implied
            || caps.is_some_and(|c| {
                let inline = c.scalar.as_deref().unwrap_or_default().to_ascii_lowercase();
                driver_is_nvidia
                    || inline.contains("gpu")
                    || c.items.iter().any(|i| i.trim().eq_ignore_ascii_case("gpu"))
            });
        if !mentions_gpu {
            continue;
        }
        // THE CAPABILITIES BESIDE `gpu` TRAVEL TO `--gpus`, in docker's own spelling, so the box
        // says what it says for the flag: a grant binds the driver's whole library set, and a list
        // that would select a part of it in docker selects nothing here. MEASURED 2026-11-14, two
        // cards, `count: 1, capabilities: [utility]`: docker gave the service no `libcuda`, kern
        // gave it CUDA, and said nothing about the difference. `kern box` owns that sentence; this
        // hands it the request it answers.
        let extra_caps: Vec<String> = caps
            .map(|c| {
                let words: Vec<String> = if c.items.is_empty() {
                    c.scalar
                        .as_deref()
                        .unwrap_or_default()
                        .trim()
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .split(',')
                        .map(|x| x.trim().trim_matches('"').trim_matches('\'').to_string())
                        .collect()
                } else {
                    c.items
                        .iter()
                        .map(|x| x.trim().trim_matches('"').trim_matches('\'').to_string())
                        .collect()
                };
                words
                    .into_iter()
                    .filter(|w| !w.is_empty() && !w.eq_ignore_ascii_case("gpu"))
                    .collect()
            })
            .unwrap_or_default();
        let ask = |spec: String| {
            if extra_caps.is_empty() {
                GpuAsk::Gpus(spec)
            } else {
                GpuAsk::Gpus(format!("{spec},\"capabilities={}\"", extra_caps.join(",")))
            }
        };
        // ⛔ ANOTHER VENDOR'S DRIVER IS NOT AN NVIDIA CARD, and this granted one.
        //
        // MEASURED 2026-11-12: a reservation of `driver: amd` with `capabilities: [gpu]` handed the
        // service `/dev/nvidia0`. The file asked for hardware kern does not grant and received
        // different hardware, which is worse than a refusal: a workload built for ROCm meets an
        // NVIDIA node and fails inside its own stack. kern grants NVIDIA cards only, so the vendor
        // is named and nothing is handed over.
        //
        // AFTER THE GPU TEST ABOVE, and that order is the whole correctness of it: the first
        // version refused here first, which turned an `driver: some-fpga, capabilities: [fpga]`
        // reservation (not a GPU request at all) into a message about GPU vendors and took away the
        // note that says the service runs without the device. A test caught it.
        if let Some(driver) = driver_named.as_deref() {
            if !driver.eq_ignore_ascii_case("nvidia") {
                return Some(Err(format!(
                    "service '{service}': deploy.resources.reservations.devices asks for \
                     `driver: {driver}` with a gpu capability, and kern grants NVIDIA cards only. \
                     It will not hand an NVIDIA card to a service that asked for another vendor's: \
                     remove the driver key to take whatever this host has, or run that service \
                     where its driver is"
                )));
            }
        }
        // `device_ids` NAMES WHICH, and wins over a count: an entry carrying both has said which
        // cards it wants, and a count beside them adds nothing a reader could act on.
        if let Some(ids) = entry.child("device_ids") {
            let raw = ids.scalar.as_deref().unwrap_or_default();
            let listed: Vec<String> = if ids.items.is_empty() {
                raw.trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .split(',')
                    .map(|x| x.trim().trim_matches('"').trim_matches('\'').to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            } else {
                ids.items
                    .iter()
                    .map(|x| x.trim().trim_matches('"').trim_matches('\'').to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            };
            if listed.is_empty() {
                return Some(Err(format!(
                    "service '{service}': deploy.resources.reservations.devices names a GPU with \
                     an empty `device_ids`. Write the cards (device_ids: [\"0\", \"1\"]) or a \
                     count (count: 2)"
                )));
            }
            return Some(Ok(ask(format!("device={}", listed.join(",")))));
        }
        if let Some(count) = entry.child("count") {
            let v = count
                .scalar
                .as_deref()
                .unwrap_or_default()
                .trim()
                .trim_matches('"')
                .to_string();
            if v.is_empty() {
                return Some(Err(format!(
                    "service '{service}': deploy.resources.reservations.devices names a GPU with \
                     an empty `count`. Write a number (count: 2) or `count: all`"
                )));
            }
            // `count: 0` ASKS FOR NO GPU, and in THIS key that is unambiguous.
            //
            // MEASURED against docker compose v5.0.2, same block, two cards: `count: 0` gave the
            // container 0 cards and ran it, `count: 1` gave 1, `count: -1` gave both. kern passed
            // the string to the `--gpus` grammar, where a bare `0` is deliberately refused because
            // the FLAG has two readings (docker's "no gpus" and this project's examples' "card 0").
            // The compose key has only one: it is a count. So a file that says `count: 0` ran on
            // docker and died here, which is the dialect argument pointing at us.
            //
            // It is said out loud rather than dropped: a service that asked for zero cards and got
            // none is correct, and a reader who wrote it by accident has to see why nothing was
            // granted.
            // ⛔ `Some(Err(..))` AND NOT `None`, which is the difference between one sentence and
            // two contradicting each other. The caller WARNS an `Err` and skips the generic note;
            // a `None` means "no GPU request here" and adds it. With `None` the output read
            // "count: 0 is no GPU at all" followed by "nothing in it was read as a GPU request",
            // and the second is false: the entry WAS read as one, for zero cards.
            if v.trim() == "0" {
                return Some(Err(format!(
                    "service '{service}': deploy.resources.reservations.devices asks for \
                     `count: 0`, which is no GPU at all, as it is in docker. The service runs \
                     without one: write `count: 1`, `count: all` or `device_ids` to get a card"
                )));
            }
            return Some(Ok(ask(v)));
        }
        // NEITHER `count` NOR `device_ids` IS EVERY CARD. This read "Docker's own default here is
        // not something kern should reproduce from memory", and the entry was refused a card. It is
        // not from memory any more: MEASURED 2026-11-12, docker compose 5.0.2 normalises such an
        // entry to `count: -1` (all) in `config`, and the Specification's text says the same ("If
        // count is set to all or not specified, Compose reserves all devices"). Found on
        // LLMSystems/vLLMux, whose `backend` and `dcgm-exporter` write exactly this block: docker gave
        // them every card, kern gave them none. The operator still decides: a grant needs
        // `--allow-device-grants`, and that gate names the selection, `(all)`.
        return Some(Ok(ask("all".to_string())));
    }
    None
}

fn deploy_reservation_note(service: &str, key: &str) -> String {
    if key == "devices" {
        // ⛔ THE OLD WORDING WAS FALSE AND IT CONTRADICTED ITSELF IN THREE LINES: "kern grants NO
        // device from a compose file" followed by "a device comes from an operator ... plus
        // --allow-device-grants". The second sentence is the true one, and MEASURED on 2026-11-12
        // the canonical Docker block (`driver: nvidia`, `count: 1`, `capabilities: [gpu]`) with
        // that flag hands the service `/dev/nvidia0`. So the file DOES grant, with the operator.
        //
        // AND THIS NOTE IS NOT THE POLICY'S. It is printed when nothing under `devices:` was read
        // as a GPU request at all, which on that date was what a reader got for a block missing
        // `capabilities:` (which Docker refuses outright) and for one whose capability was the
        // driver-specific `nvidia-compute`. Naming the policy there sent them to a flag that would
        // not have helped, so the note names WHAT KERN LOOKED FOR.
        return format!(
            "service '{service}': deploy.resources.reservations.devices: nothing in it was read as \
             a GPU request, so this service runs WITHOUT the device it asks for. kern reads an \
             entry as a GPU when it HAS a `capabilities:` list and either names `gpu` in it or \
             sets `driver: nvidia`; that field is required by the compose spec, and Docker refuses \
             a devices reservation without it. With it present the entry still needs \
             `--allow-device-grants` from the operator, which no file can give itself; the other \
             ways to reach hardware are the nodes under `devices:` and an `x-kern-vgpio:` profile"
        );
    }
    format!(
        "service '{service}': deploy.resources.reservations.{key} ignored - it is a scheduling request \
         to an orchestrator, and kern has no scheduler. Write a CAP instead \
         (`mem_limit:`/`cpus:`, or deploy.resources.limits), which kern does enforce"
    )
}

/// The keys under `deploy:` this parser MAPS. Everything else present is named, because the alternative
/// is the defect this file exists to refuse: a stack that looks scaled, or accelerated, and is not.
///
/// EVERY KEY, not a list of the ones we thought of. `apply_deploy` used to warn from a hardcoded set of
/// six plus `restart_policy`, so `deploy.resources.reservations` went silent until a release checklist
/// asked a service for a GPU and got no output at all (2026-09-13). Four names were added to the list;
/// this arm is what makes the NEXT key a warning instead of another silence. The service-key match at the
/// top of this file ends the same way, which is where the shape came from.
const DEPLOY_KEYS_MAPPED: [&str; 2] = ["resources", "restart_policy"];

/// Map Docker Compose v3 `deploy.resources.limits.{memory,cpus,pids}` onto kern's hard caps - the
/// runtime enforces them via `--memory`/`--cpus`/`--pids-limit`.
///
/// EVERYTHING ELSE UNDER `deploy:` IS NAMED, which is the opposite of what this comment said until
/// 2026-09-13 ("reservations ... are left alone", "silently skipped here rather than warned per-key").
/// A release checklist asked a service for a GPU through `deploy.resources.reservations.devices` and got
/// no output at all: the service ran without the device, which is the "runs but lies" shape this parser
/// exists to refuse. `reservations` now warns per key through [`deploy_reservation_note`], the six
/// orchestration keys keep their own sentence, and the catch-all arm names anything left, so the NEXT key
/// a Compose release adds is a warning rather than another silence.
fn apply_deploy(b: &mut ComposeBox, node: &Node, name: &str) {
    // `deploy.replicas` IS APPLIED: compose runs that many boxes (see `ComposeBox::replicas`).
    // `deploy.mode` and the other orchestration keys are named below, so a stack does not look
    // scheduled the way Docker would schedule it while kern runs it otherwise.
    if let Some(n) = node
        .child("replicas")
        .and_then(|r| r.scalar.as_deref())
        .and_then(|v| scalar_str(v).trim().parse::<u32>().ok())
    {
        b.replicas = Some(n);
    }
    for k in [
        "mode",
        "placement",
        "update_config",
        "rollback_config",
        "endpoint_mode",
    ] {
        if node.child(k).is_some() {
            warn(&format!(
                "service '{name}': deploy.{k} ignored - kern has no orchestrator"
            ));
        }
    }
    // ANYTHING ELSE UNDER `deploy:`, including a key a future Compose release adds. The six above get
    // their own sentence because the remedy differs; this one only has to make sure nothing is silent.
    for (key, _) in &node.children {
        let known = DEPLOY_KEYS_MAPPED.contains(&key.as_str())
            || [
                "replicas",
                "mode",
                "placement",
                "update_config",
                "rollback_config",
                "endpoint_mode",
            ]
            .contains(&key.as_str());
        if !known {
            warn(&format!(
                "service '{name}': deploy.{key} ignored (kern maps deploy.resources and \
                 deploy.restart_policy; everything else under deploy: needs an orchestrator)"
            ));
        }
    }
    if let Some(rp) = node.child("restart_policy") {
        if rp.child("condition").is_some() {
            warn(&format!(
                "service '{name}': deploy.restart_policy ignored - use `restart:` (kern restarts on failure only)"
            ));
        }
    }
    // THE RESERVATIONS SUBTREE, BEFORE THE EARLY RETURN BELOW. It used to sit behind it: a file with
    // `reservations` and no `limits` produced not one word, and a service asking for a GPU ran without
    // one in silence. Checklist row G6.
    let resources = node.child("resources");
    if let Some(res) = resources.and_then(|r| r.child("reservations")) {
        for k in ["devices", "cpus", "memory", "generic_resources"] {
            let Some(child) = res.child(k) else { continue };
            // A GPU RESERVATION IS APPLIED; everything else in this subtree is still a scheduling
            // request kern has no scheduler for, and still says so. The note was the only honest
            // answer while nothing could be granted, and keeping it for a key that now works
            // would be the same defect pointing the other way.
            if k == "devices" {
                match gpu_reservation_spec(name, child, false) {
                    Some(Ok(GpuAsk::Cdi(names))) => {
                        add_cdi_names(&mut b.device, &names);
                        continue;
                    }
                    Some(Ok(GpuAsk::Gpus(spec))) => {
                        // `gpus:` WINS, and the file is told. Two keys asking for the same thing
                        // is the file's ambiguity, and resolving it in silence would leave a
                        // reader unable to tell which of their two lines took effect.
                        if b.gpus.is_some() {
                            warn(&format!(
                                "service '{name}': both `gpus:` and \
                                 deploy.resources.reservations.devices ask for a GPU. `gpus:` is \
                                 applied and the reservation is ignored; delete one of them"
                            ));
                        } else {
                            b.gpus = Some(spec);
                        }
                        continue;
                    }
                    Some(Err(msg)) => {
                        warn(&msg);
                        continue;
                    }
                    None => {}
                }
            }
            warn(&deploy_reservation_note(name, k));
        }
    }
    let Some(limits) = resources.and_then(|r| r.child("limits")) else {
        return;
    };
    let mut mapped = false;
    // A cap written BOTH ways (`mem_limit:` and `deploy.resources.limits.memory:`) is a real
    // ambiguity in the file, not in the runtime: the two values are usually different because the
    // author believed only one of them applied. `deploy` wins (Compose v2's rule), and the conflict
    // is NAMED - silently applying one of two conflicting numbers is exactly the "runs but lies"
    // this parser refuses elsewhere.
    let clash = |field: &str, old: &Option<String>, new: &str| {
        if let Some(prev) = old {
            if prev != new {
                warn(&format!(
                    "service '{name}': {field} is set twice with different values ('{prev}' and \
                     '{new}' under deploy.resources.limits) - the deploy value wins"
                ));
            }
        }
    };
    if let Some(m) = limits.child("memory").and_then(|n| n.scalar.as_deref()) {
        let v = scalar_str(m);
        clash("mem_limit", &b.memory, &v);
        b.memory = Some(v);
        mapped = true;
    }
    if let Some(c) = limits.child("cpus").and_then(|n| n.scalar.as_deref()) {
        let v = scalar_str(c);
        clash("cpus", &b.cpus, &v);
        b.cpus = Some(v);
        mapped = true;
    }
    if let Some(p) = limits.child("pids").and_then(|n| n.scalar.as_deref()) {
        let v = scalar_str(p);
        clash("pids_limit", &b.pids_limit, &v);
        b.pids_limit = Some(v);
        mapped = true;
    }
    // Honesty: a `limits:` block that maps NOTHING (a mistyped key like `mem:`/`cpu:`) would leave the
    // service silently UNCAPPED - a "runs but lies" the trust model forbids. Say so out loud rather than
    // pretend the cap took. (An empty/whitespace `limits:` - no children - is a no-op, not a typo.)
    // AND IF WHAT IS IN THERE IS A GPU REQUEST, SAY THAT TOO. Measured 2026-11-12: a file carrying
    // `limits: {nvidia.com/gpu: 1}` (the Kubernetes habit) and one carrying the whole
    // `devices: [{driver: nvidia, …}]` block under `limits:` instead of `reservations:` both got
    // only the UNCAPPED line above. Neither is a GPU request in Docker either, which is why this is
    // one sentence and not a grant: the reader wrote hardware in the wrong subtree, and "check the
    // key names" does not tell them which key, while this does.
    let gpu_in_limits = limits.children.iter().any(|(k, _)| {
        let lower = k.to_ascii_lowercase();
        lower.contains("nvidia.com/gpu") || lower == "devices" || lower == "gpus"
    });
    if !mapped && gpu_in_limits {
        warn(&format!(
            "service '{name}': deploy.resources.limits asks for a GPU, and a GPU is not a limit in \
             Docker or here: hardware goes under deploy.resources.reservations.devices (with \
             `capabilities: [gpu]`) or in the `gpus:` key, plus `--allow-device-grants` from the \
             operator. Nothing under `limits:` granted a card"
        ));
    }
    if !mapped && !limits.children.is_empty() {
        warn(&format!(
            "service '{name}': deploy.resources.limits set none of memory/cpus/pids - the service runs UNCAPPED (check the key names)"
        ));
    }
}

/// `command`: exec-form list → argv verbatim; shell-form string → `sh -c "<string>"` (Docker semantics).
fn command_value(node: &Node) -> Vec<String> {
    command_argv(node).0
}

/// Split a command STRING into an argv the way a shell would tokenise it, without running one.
///
/// Quotes GROUP and are removed; a backslash escapes, which is what lets
/// `sh -c "npm ci && npm run dev"` arrive as three arguments with the `&&` intact INSIDE the third.
/// Everything else is separated on whitespace. There is no expansion of any kind: `$VAR` was already
/// substituted by the compose interpolation pass long before this runs, and a `$` that survived it
/// is a literal the workload is meant to see.
///
/// THE BACKSLASH IS NOT THE SAME CHARACTER IN ALL THREE CONTEXTS, and treating it as one silently
/// TRUNCATED commands. POSIX 2.2.1-2.2.3 gives three different rules, and this function now gives
/// three:
///
///  * unquoted: `\<c>` is a literal `<c>`, and `\<newline>` is a line continuation (both vanish),
///  * single quotes: NOTHING is special, a backslash included, until the closing `'`,
///  * double quotes: the backslash escapes exactly `$`, `` ` ``, `"`, `\` and a newline. Before any
///    OTHER character it is a literal backslash and the character keeps its own meaning.
///
/// MEASURED, and this is what the rule costs when it is missing. The `\"` in
///
/// ```text
/// command: >
///   sh -c "echo A; echo \"B C\"; echo D; sleep 40"
/// ```
///
/// used to close the quote instead of escaping it, because INSIDE a quote there was no backslash
/// case at all: the backslash fell through to "copy this character", the `"` after it was then read
/// as the closing quote, and the escape became two separate tokens. The argv became
/// `["sh", "-c", "echo", "A;", "echo", "\\B", "C\";", …]`: `sh -c` received `echo` as its script and
/// everything after it as positional parameters, so the box printed `A`, printed `B`, and exited 0
/// without ever reaching `echo D` or the `sleep`. The real file this came from (a Hatchet dashboard)
/// ends its script with `nginx -g 'daemon off;'`, which therefore never ran: the service exited
/// clean, restarted on failure, and served nothing, with no warning at any layer.
///
/// An unterminated quote yields what it has rather than an error: the file is malformed, and the
/// workload's own argument parser gives a better message about it than this function could.
pub fn split_argv(s: &str) -> Vec<String> {
    // ONE scratch buffer, sized from the input and REUSED across arguments: an argument never holds
    // more bytes than the whole string, so the buffer never grows again after this. Each finished
    // argument is cloned out at its exact length (`clone` allocates `len`, not `capacity`), which is
    // the allocation the returned `Vec<String>` owns and cannot be avoided. `mem::take` was the
    // alternative and is worse on both counts: it hands the oversized buffer to the first argument
    // and makes every later one grow from zero.
    let (mut out, mut cur, mut has) = (Vec::new(), String::with_capacity(s.len()), false);
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            // DOUBLE QUOTES, BACKSLASH. THIS ARM DID NOT EXIST, which is the whole defect: the
            // backslash fell through to the copy-verbatim arm below and the `"` after it closed the
            // string. POSIX names four escapable characters plus the newline; any other backslash is
            // data, so `"C:\path"` and `"\n"` reach the workload unchanged.
            (Some('"'), '\\') => match chars.next() {
                Some(n @ ('$' | '`' | '"' | '\\')) => cur.push(n),
                // Line continuation: the backslash and the newline both vanish, and no word
                // boundary is created. `has` is already true, set by the opening quote.
                Some('\n') => {}
                Some(n) => {
                    cur.push('\\');
                    cur.push(n);
                }
                // A trailing backslash inside an unterminated quote is data, not an error.
                None => cur.push('\\'),
            },
            // Inside single quotes nothing is special, not even a backslash: shell rules.
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some(_), _) => cur.push(c),
            (None, '\'') | (None, '"') => {
                quote = Some(c);
                // An EMPTY quoted string is still an argument: `-c ""` passes one, and dropping it
                // would shift every argument after it by one position.
                has = true;
            }
            (None, '\\') => match chars.next() {
                // Unquoted line continuation: both characters vanish and no word is delimited, so
                // `has` is left exactly as it was rather than forced true.
                Some('\n') => {}
                Some(n) => {
                    cur.push(n);
                    has = true;
                }
                // A BACKSLASH WITH NOTHING AFTER IT IS A BACKSLASH. POSIX leaves the case
                // unspecified because a shell reading a terminal would ask for another line, and
                // this code used to drop it on that reading. There is no next line here: the string
                // is whole, and dash, bash and busybox ash all agree it is a literal, which is what
                // `command: myapp C:\dir\` means to the person who wrote it. Dropping it silently
                // shortened an argument, or deleted the last one entirely.
                None => {
                    cur.push('\\');
                    has = true;
                }
            },
            (None, c) if c.is_whitespace() => {
                if has {
                    out.push(cur.clone());
                    cur.clear();
                    has = false;
                }
            }
            (None, c) => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        out.push(cur);
    }
    out
}

/// The entrypoint argv. Shares one parser with `command`, so the two cannot drift.
fn entrypoint_value(node: &Node) -> (Vec<String>, bool) {
    command_argv(node)
}

/// Parse a `command`/`entrypoint` node into an argv. The second element of the pair is retained for
/// the callers' shape and is always `false`: see below for why there is no longer a shell form.
///
/// A BARE STRING IS SPLIT INTO AN ARGV, NOT WRAPPED IN A SHELL, and this is the one place where
/// Compose deliberately differs from a Dockerfile. The Compose Specification says it outright:
///
///   "Unlike the CMD instruction of an image, the shell-form syntax for `command` does not
///    implicitly run in the context of the SHELL instruction."
///
/// and tells the author to write the shell themselves when they want one:
///
///   "If you expect the command to rely on features of a shell environment such as environment
///    variables, then ensure the command is run within a shell: command: /bin/sh -c '...'"
///
/// MEASURED, AND THE WRAPPING BROKE A CANONICAL FILE. kern used to produce `sh -c "<string>"`, so
/// Docker's own `awesome-compose` WordPress sample - `command: '--default-authentication-plugin=…'`
/// on `mariadb` - ran `sh` with that string as an OPTION and the database died on every start with
/// `sh: 0: Illegal option --`. Two more files in the neutral corpus carry the same shape (a command
/// that begins with `-`), and they were broken in exactly the same way.
///
/// NOTHING THAT NEEDED A SHELL LOSES ONE. Of the 83 string commands in that corpus, 13 use shell
/// syntax and all but two of those already write `sh -c "…"` or `bash -c "…"` themselves, which is
/// what the specification asks for and which splitting preserves verbatim. The remaining two need no
/// shell at all: their metacharacters are inside quoted arguments.
fn command_argv(node: &Node) -> (Vec<String>, bool) {
    if let Some(sc) = &node.scalar {
        let sc = sc.trim();
        if sc.starts_with('[') {
            return (parse_inline_list(sc), false); // exec-form
        }
        if !sc.is_empty() {
            return (split_argv(&scalar_str(sc)), false);
        }
    }
    if !node.items.is_empty() {
        return (node.items.iter().map(|i| scalar_str(i)).collect(), false); // exec-form block list
    }
    (Vec::new(), false)
}

/// A `K=v` collection written in either compose shape - a list of `- K=v` and/or a map of `K: v` -
/// flattened to `["K=v", …]`. Shared by `environment` and `build.args`, which have the identical YAML
/// shape, so the two can't drift. `${VAR}` is already substituted in every value (see
/// [`interpolate_tree`]), so values are used verbatim here.
///
/// A list item with NO `=` (`- API_KEY`) is Docker's **host pass-through**: the value is taken from the
/// host environment. If the host has it, we emit `API_KEY=<host value>`; if not, we OMIT it (Docker
/// does too). Passing the bare `API_KEY` straight through was a bug - the box's `--env K=V` parser
/// rejected it and the whole service failed to start.
/// `environment:`/`build.args` as `K=V` strings, in every shape the Specification allows: a map, a
/// block list, a flow list, a list item that is itself a map, and a key with no value at all.
///
/// `dotenv` is the project `.env`, consulted for a BARE pass-through name after the process
/// environment.
///
/// `build.args` and `environment:` both pass one, and in both cases the reason is evidence rather
/// than symmetry. `args: [SENTRY_IMAGE]` against a `.env` that sets `SENTRY_IMAGE` is Sentry
/// self-hosted's own build - the image would otherwise be built `FROM` nothing. And its
/// `environment:` block says so in a comment, above the two keys it writes with no value:
///
/// ```yaml
///     # Leaving the value empty to just pass whatever is set
///     # on the host system (or in the .env file)
///     COMPOSE_PROFILES:
///     SENTRY_EVENT_RETENTION_DAYS:
/// ```
///
/// MEASURED before it was believed: with the shell alone, `SENTRY_EVENT_RETENTION_DAYS` reached the
/// box EMPTY and Sentry's own config died on `int("")` - `ValueError: invalid literal for int() with
/// base 10: ''` - on every start of the `web` service.
///
/// A variable the file never names still does not reach the box: this only resolves the two
/// spellings that ASK for a pass-through.
fn kv_pairs_from(node: &Node, dotenv: Option<&crate::DotEnv>) -> Vec<String> {
    let lookup = |name: &str| -> Option<String> {
        std::env::var(name)
            .ok()
            .or_else(|| dotenv.and_then(|d| d.get(name)).map(str::to_string))
    };
    let mut out = Vec::new();
    // A FLOW list (`environment: [A=1, B=2]`) arrives as one scalar, not as `items`: without this it
    // was dropped entirely, so a service silently ran with none of its environment. The block list
    // (`- A=1`) and the map form were already handled below.
    let flow: Vec<String> = node
        .scalar
        .as_deref()
        .filter(|sc| sc.trim_start().starts_with('['))
        .map(parse_inline_list)
        .unwrap_or_default();
    for it in node.items.iter().chain(flow.iter()) {
        let entry = scalar_str(it);
        let trimmed = entry.trim();
        if trimmed.starts_with('{') {
            // A list item written as `- KEY: value` (the map form leaked into the list form) was folded
            // into an inline-map item `{KEY: value}` by the tree builder. Docker PANICS on this mix
            // (`interface conversion: … not map`); we salvage each pair as `KEY=value` so the stack
            // still comes up.
            for (k, v) in parse_inline_table(trimmed).children {
                let raw = v.scalar.as_deref().map(scalar_str).unwrap_or_default();
                out.push(format!("{k}={raw}"));
            }
        } else if entry.contains('=') {
            out.push(entry);
        } else if let Some(val) = lookup(&entry) {
            // bare `- KEY` present in the environment → pass its value through.
            out.push(format!("{entry}={val}"));
        }
        // bare `- KEY` absent from the host env → omit (Docker semantics).
    }
    for (k, v) in &node.children {
        // `K:` with no value, or an explicit YAML null (`null` / `~`), means PASS THROUGH from the
        // host environment - Docker's rule, and the same thing the `- KEY` list form already did.
        // Emitting `K=null` instead handed the service the literal four-letter string, which is worse
        // than empty: it looks like a value. The check is on the RAW scalar, so a deliberate
        // `K: "null"` keeps its quotes and stays a real value.
        let literal_null = match v.scalar.as_deref() {
            // A value that is nothing but marks: a reference was written and resolved to nothing,
            // which Docker renders as the empty string.
            Some(sc) if !sc.is_empty() && sc.chars().all(|c| c == UNSET_MARK) => false,
            // A MISSING scalar asks for a PASSTHROUGH WHEN THERE IS SOMETHING TO PASS, and is an
            // empty value otherwise. The two spellings that reach here as `None` cannot be told
            // apart - MEASURED: a bare `K:` and `K: ${UNSET}` are both `scalar: None` after
            // interpolation, while `K: ""` is `Some("\"\"")` and `K: null` is `Some("null")` - and
            // Docker reads them differently: the first takes the value from the environment, the
            // second is the empty string.
            //
            // Told apart by [`UNSET_MARK`], which the interpolator leaves where a REFERENCE
            // resolved to nothing: a scalar of nothing but marks is the empty string Docker gives
            // `K: ${UNSET}`, and a truly absent scalar is the passthrough Docker gives `K:`. Sentry
            // self-hosted needs both in one file - `SENTRY_EVENT_RETENTION_DAYS:` picks up its
            // `.env` value, and a valueless key bound nowhere stays absent, because passed as empty
            // its config dies on `value[0]`.
            None => true,
            // NOT the empty string: interpolation runs over the whole document first, so
            // `X: ${UNSET}` arrives here as an empty scalar and Docker wants X set to EMPTY, not
            // omitted. Only an explicit YAML null (or no scalar at all) means passthrough.
            Some(sc) => matches!(sc.trim(), "null" | "Null" | "NULL" | "~"),
        };
        if literal_null {
            // Present in the host env → forward its value; absent → omit the variable entirely
            // (Docker semantics: an unresolved passthrough is not set, not set-to-empty).
            if let Some(val) = lookup(k) {
                out.push(format!("{k}={val}"));
            }
            continue;
        }
        let raw = v.scalar.as_deref().map(scalar_str).unwrap_or_default();
        out.push(format!("{k}={raw}"));
    }
    out
}

/// Interpolate every VALUE of a parsed tree, the way compose-go does: after the YAML is read, so a
/// substituted value is always the string it holds and never YAML.
///
/// WHAT THIS REPLACED, MEASURED 2026-11-18 on the box path (the one that builds what runs), with
/// `.env` values substituted into the TEXT before the parse: `V: ${V}` with `V="a #b"` gave the box
/// `V=a` (the rest read as a comment), `a: b #c` gave `V=a: b`, `&a b` gave `V=b` (an anchor),
/// `{abc-123}` became a mapping and `*ref` an unknown alias. A secret with ` #` in it reached the
/// service truncated, with nothing said, while `config`, which already interpolated per value,
/// printed it whole. Found on a real stack whose `.env` held a GUID in braces.
///
/// Keys are not interpolated, as in Compose. A flow collection written inline (`[...]`, `{...}`,
/// and the flow form a block item is rendered to) keeps the text substitution it had: its
/// structure is the author's, and its elements are split after.
fn interpolate_tree(node: &mut Node, dotenv: &crate::DotEnv) {
    if let Some(sc) = node.scalar.as_mut() {
        if sc.contains('$') {
            *sc = interpolate_scalar(sc, dotenv);
        }
    }
    for item in &mut node.items {
        if item.contains('$') {
            *item = interpolate_scalar(item, dotenv);
        }
    }
    for (_, child) in &mut node.children {
        interpolate_tree(child, dotenv);
    }
}

/// One raw scalar as the line parser keeps it (quotes, `!!str`, block markers included),
/// interpolated so that it still parses to exactly the text the substitution produced.
///
/// * double-quoted: each substituted value is escaped for double quotes (`\` and `"`);
/// * single-quoted: each substituted value has its `'` doubled;
/// * plain: the whole result is written single-quoted, so no character of a value can be read as a
///   comment, an anchor, an alias, a tag, a flow collection or a `key: value`. `!!str` is kept;
/// * a block scalar (`|`, `>`) is literal text already and is substituted as it is;
/// * a flow collection keeps the text substitution (see [`interpolate_tree`]).
fn interpolate_scalar(raw: &str, dotenv: &crate::DotEnv) -> String {
    let t = raw.trim();
    if t.contains(BLOCK_OPAQUE) || t.contains(BLOCK_NL) {
        return interpolate_fragment(raw, dotenv);
    }
    let (tag, body) = match t.strip_prefix("!!str") {
        Some(rest) if rest.is_empty() || rest.starts_with(char::is_whitespace) => {
            ("!!str ", rest.trim())
        }
        _ => ("", t),
    };
    let b = body.as_bytes();
    let quoted_by = |q: u8| b.len() >= 2 && b[0] == q && b[b.len() - 1] == q;
    if quoted_by(b'"') {
        let esc = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"");
        let inner = interpolate_depth(&body[1..body.len() - 1], 0, dotenv, Some(&esc));
        return format!("{tag}\"{inner}\"");
    }
    if quoted_by(b'\'') {
        let esc = |v: &str| v.replace('\'', "''");
        let inner = interpolate_depth(&body[1..body.len() - 1], 0, dotenv, Some(&esc));
        return format!("{tag}'{inner}'");
    }
    if body.starts_with('[') || body.starts_with('{') {
        return interpolate_fragment(raw, dotenv);
    }
    let out = interpolate_fragment(body, dotenv);
    if out == body {
        return raw.to_string();
    }
    format!("{tag}'{}'", out.replace('\'', "''"))
}

/// Split a line into `(code, comment)` at the first unquoted `#` (the `#` and everything after it is
/// the comment). Quote-aware, matching the lexer's comment rule so we agree on where a value ends.
fn split_at_comment(line: &str) -> (&str, &str) {
    let bytes = line.as_bytes();
    let mut q = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if q != 0 {
            if c == q {
                q = 0;
            }
        } else if c == b'"' || c == b'\'' {
            q = c;
        } else if c == b'#' && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return (&line[..i], &line[i..]);
        }
        i += 1;
    }
    (line, "")
}

/// Interpolate `${VAR}`/`${VAR:-default}`/`$$` in a single comment-free fragment. Slices are at
/// `${`/`}`/`$$` ASCII offsets, so multibyte values in the document are never sliced mid-char.
/// Erase [`UNSET_MARK`] from a string that is already a final value rather than a YAML scalar - the
/// `.env` reader, which has no absent-versus-empty distinction to make.
pub(crate) fn strip_unset_mark(s: &str) -> String {
    s.replace(UNSET_MARK, "")
}

pub(crate) fn interpolate_fragment(text: &str, dotenv: &crate::DotEnv) -> String {
    interpolate_depth(text, 0, dotenv, None)
}

/// Max nesting depth for `${A:-${B:-…}}` - a hard cap so an adversarial input can't drive unbounded
/// recursion. Real nesting is 1-2 deep; anything past this leaves the inner `${…}` un-substituted.
const MAX_INTERP_DEPTH: usize = 16;

/// The balanced-`}` index for a `${…}` body (the `inner` slice starts right after `${`). Counts nested
/// `${` so `${A:-${B}}` closes at the OUTER `}`, not the first. Returns `None` if unbalanced.
fn matching_brace_end(inner: &str) -> Option<usize> {
    let bytes = inner.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'}' if depth == 0 => return Some(i),
            b'}' => depth -= 1,
            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => {
                depth += 1;
                i += 1; // skip the '{'
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// `escape`, when given, is applied to each SUBSTITUTED value and never to the text around it: it is
/// how a value lands inside a quoted scalar as the characters it holds (a `"` in it closes nothing).
/// Nested defaults are resolved without it, so a value is escaped exactly once.
fn interpolate_depth(
    text: &str,
    depth: usize,
    dotenv: &crate::DotEnv,
    escape: Option<&dyn Fn(&str) -> String>,
) -> String {
    if !text.contains('$') {
        return text.to_string();
    }
    if depth >= MAX_INTERP_DEPTH {
        // Too deep - stop resolving and return the text as-is (bounded work, no leaked fragment).
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('$') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        if let Some(tail) = after.strip_prefix('$') {
            // `$$` → literal `$`.
            out.push('$');
            rest = tail;
            continue;
        }
        let Some(inner) = after.strip_prefix('{') else {
            // BARE `$NAME`, which Docker interpolates exactly like `${NAME}`. A name is
            // `[A-Za-z_][A-Za-z0-9_]*`; anything else after `$` (a digit, `(`, punctuation, end of
            // string) is NOT a reference and stays literal - so `$(date)` and `$1` in a shell command
            // are untouched, and `$$` above is still the escape for a literal `$`.
            let name_len = {
                let mut it = after.chars();
                match it.next() {
                    Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                        1 + it
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .map(char::len_utf8)
                            .sum::<usize>()
                    }
                    _ => 0,
                }
            };
            if name_len > 0 {
                let value = interpolate_expr(&after[..name_len], dotenv);
                match escape {
                    Some(e) => out.push_str(&e(&value)),
                    None => out.push_str(&value),
                }
                rest = &after[name_len..];
            } else {
                out.push('$');
                rest = after;
            }
            continue;
        };
        let Some(end) = matching_brace_end(inner) else {
            // Unterminated `${` - kept literal, and SAID. The previous comment here assumed "a
            // downstream parse error will surface if it matters", and MEASURED it does not:
            // `image: "${NONCHIUSA"` parsed clean and the image name became the literal
            // `${NONCHIUSA`, so the only error arrived much later, from a registry, about a tag
            // nobody wrote. Someone who types `${` means interpolation, and turning that into a
            // literal is a reinterpretation - silent is what makes it a defect.
            //
            // A warning rather than a refusal: the same text can legitimately appear inside a block
            // scalar carrying a shell script, and interpolation runs over the whole document, so
            // refusing would reject files that work today. Warned once per distinct fragment.
            warn_once(&format!(
                "unterminated '${{' in a value - kept literally as written, NOT interpolated \
                 (close the brace, or write '$$' for a literal dollar): {}",
                &inner[..inner.len().min(40)]
            ));
            out.push_str("${");
            rest = inner;
            continue;
        };
        let expr = &inner[..end];
        // Nested interpolation `${A:-${B:-c}}` (Docker supports it): resolve any inner `${…}` in the
        // expression FIRST (bounded recursion, depth-capped), then evaluate the outer expression on the
        // resolved text. `matching_brace_end` found the BALANCED `}`, so `expr` holds the whole inner.
        let resolved = if expr.contains("${") {
            interpolate_depth(expr, depth + 1, dotenv, None)
        } else {
            expr.to_string()
        };
        let value = interpolate_expr(&resolved, dotenv);
        match escape {
            Some(e) => out.push_str(&e(&value)),
            None => out.push_str(&value),
        }
        rest = &inner[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Evaluate the inside of a `${…}` against the host env, with Docker's full modifier set:
///   `${VAR}`            → the value, or empty + a warning if unset
///   `${VAR:-default}`   → default if VAR is unset OR empty; `${VAR-default}` → only if unset
///   `${VAR:+replace}`   → replace if VAR is set AND non-empty; `${VAR+replace}` → if set (even empty)
///   `${VAR:?message}`   → the value, else warn with message (VAR empty-or-unset); `${VAR?message}` → unset only
/// The `:` prefix means "treat empty like unset" (Docker semantics). Operators are matched longest-
/// first (`:-` before `-`) so the colon variant isn't shadowed.
fn interpolate_expr(expr: &str, dotenv: &crate::DotEnv) -> String {
    // Find the operator: the first of `:-`, `-`, `:+`, `+`, `:?`, `?` (a `:` binds to the following op).
    let ops: [(&str, char, bool); 6] = [
        (":-", '-', true),
        (":+", '+', true),
        (":?", '?', true),
        ("-", '-', false),
        ("+", '+', false),
        ("?", '?', false),
    ];
    let (var, op, arg, colon) = {
        let mut found = None;
        // Scan for the earliest operator position; among ops at the same position, the 2-char (colon)
        // form wins because we test it first in `ops`.
        for (tok, kind, is_colon) in ops {
            if let Some(pos) = expr.find(tok) {
                let better = match found {
                    None => true,
                    Some((_, p, _, _)) => pos < p || (pos == p && is_colon),
                };
                if better {
                    found = Some((kind, pos, is_colon, tok.len()));
                }
            }
        }
        match found {
            Some((kind, pos, is_colon, toklen)) => {
                (&expr[..pos], Some(kind), &expr[pos + toklen..], is_colon)
            }
            None => (expr, None, "", false),
        }
    };

    // Docker precedence: the process environment wins; a project `.env` is the fallback.
    let val = std::env::var(var)
        .ok()
        .or_else(|| dotenv.get(var).map(str::to_string));
    // "present" per the colon rule: with `:` an empty value counts as absent.
    let present = match &val {
        Some(v) => !(colon && v.is_empty()),
        None => false,
    };
    match op {
        Some('-') => {
            if present {
                val.unwrap_or_default()
            } else {
                arg.to_string()
            }
        }
        Some('+') => {
            if present {
                arg.to_string()
            } else {
                String::new()
            }
        }
        // `${VAR:?err}` / `${VAR?err}` IS A REFUSAL, and it was a warning.
        //
        // The whole point of the `?` form is that the file REFUSES to be rendered without the value:
        // it is what a compose file writes for a password or a token, and the Compose Specification
        // raises an error. kern warned and substituted the EMPTY STRING, so the stack came up with
        // `MYSQL_PASSWORD=` - a database initialised with a blank password, from a file whose author
        // wrote the one construct that exists to stop exactly that.
        //
        // MEASURED on the neutral corpus: five such files, all of them credentials.
        //
        // COLLECTED RATHER THAN RETURNED, which is deliberate. Interpolation runs over the whole
        // document through three recursive functions, and threading a `Result` through them would
        // stop at the FIRST missing variable; a reader with three unset secrets would then fix one,
        // rerun, and be told about the next. The whole list is worth more than the early exit, and
        // the collector is the same thread-local shape `warn_once` already uses in this file.
        Some('?') => val.filter(|_| present).unwrap_or_else(|| {
            let msg = if arg.is_empty() {
                "required but not set".to_string()
            } else {
                arg.to_string()
            };
            REQUIRED_UNSET.with(|r| r.borrow_mut().push(format!("{var} ({msg})")));
            String::new()
        }),
        _ => val.unwrap_or_else(|| {
            // ONCE PER VARIABLE, as Docker says it: a reference reached through a YAML anchor is
            // interpolated at every use of the anchor, and MEASURED on Airflow's official compose
            // the same sentence came out nine times for `${FERNET_KEY}`.
            warn_once(&format!(
                "${{{var}}} is not set (no default) - substituted empty (set it in your shell, like Docker)"
            ));
            // The empty string Docker substitutes, carrying the mark that says a REFERENCE was
            // written here - which is what tells a valueless key apart from one whose value
            // resolved to nothing. `scalar_str` erases it at the single place a scalar becomes a
            // value, so no consumer ever sees it.
            UNSET_MARK.to_string()
        }),
    }
}

/// `ports`: each entry → a `--publish` string, RAW (no numeric coercion → the sexagesimal trap can't
/// fire). Long-form (`{target,published,...}`) is reconstructed from fields, not passed verbatim.
/// `/udp` (and any non-TCP proto) is refused-with-warning - kern publishes TCP only, and silently
/// dropping the proto would mislead. A plain `host:box` (no host-IP) publishes on kern's loopback
/// default, which differs from Docker's all-interfaces default → warn so a Docker user isn't surprised
/// their service "doesn't answer from outside".
/// Published port specs, plus (out-param) the container-only ones, which are DECLARED rather than
/// published: see the comment at the detection site.
fn ports_value(node: &Node, svc: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_spec = |spec: String| {
        let (host_port, proto) = match spec.rsplit_once('/') {
            Some((p, proto)) => (p.to_string(), Some(proto.to_ascii_lowercase())),
            None => (spec.clone(), None),
        };
        // `/udp` is PUBLISHED, not dropped: `kern box -p host:box/udp` has a real UDP forwarder, and
        // silently skipping it here made the same mapping work through the CLI and vanish through
        // compose - two paths disagreeing about the same input. Any OTHER protocol has no forwarder,
        // so it is still refused, by name.
        let mut keep_proto = "";
        if let Some(pr) = &proto {
            match pr.as_str() {
                "tcp" => {}
                "udp" => keep_proto = "/udp",
                other => {
                    warn(&format!(
                        "service '{svc}': port '{spec}' uses /{other} - kern forwards TCP and UDP only, entry SKIPPED"
                    ));
                    return;
                }
            }
        }
        // host:box with no host-IP → kern binds loopback (secure default, unlike Docker's 0.0.0.0).
        let colons = host_port.matches(':').count();
        // CONTAINER-ONLY forms: `"8000"` and `":8000"`. Docker publishes them on a host port it picks
        // (measured: `docker run -p 80` answers `0.0.0.0:32768` and `[::]:32768`), which is how one
        // file runs as several stacks at once (one per pull request) without two of them fighting for
        // a number. kern does the same now: the spec becomes `0:<port>`, the box start picks the
        // number, and `compose port` reads it back. It used to become a DECLARED port only, with a
        // note that kern had no ephemeral allocator.
        let bare = host_port.strip_prefix(':').unwrap_or(&host_port);
        if colons == 0 || (colons == 1 && host_port.starts_with(':')) {
            let ok = match bare.split_once('-') {
                Some((x, y)) => {
                    x.parse::<u16>().is_ok_and(|n| n > 0) && y.parse::<u16>().is_ok_and(|n| n > 0)
                }
                None => bare.parse::<u16>().is_ok_and(|n| n > 0),
            };
            if ok {
                out.push(format!("0:{bare}{keep_proto}"));
            } else {
                warn(&format!(
                    "service '{svc}': port '{spec}' is not a port in 1..=65535, entry SKIPPED"
                ));
            }
            return;
        }
        // NO WARNING FOR A TWO-FIELD SPEC ANY MORE. It used to say the port was bound to 127.0.0.1
        // "unlike Docker", and that sentence stopped being true when the publish default became
        // `0.0.0.0`: a bare `8080:80` now binds what the file says it binds. It was also, by a wide
        // margin, the noisiest line this parser produced - MEASURED on a neutral corpus of 259
        // compose files, 203 of them (78%) triggered it, so it was both false and the first thing a
        // reader learned to skip. A host that configures the narrower posture is told once, by the
        // box that applies it, rather than once per port by a parser that cannot see the policy.
        out.push(format!("{host_port}{keep_proto}"));
    };

    // Block or inline list of entries.
    let entries: Vec<String> = if let Some(sc) = &node.scalar {
        let t = sc.trim();
        if let Some(inner) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            // AN INLINE LIST HOLDS LONG FORMS TOO (`[{target: 80, published: "8080"}, "81:81"]`),
            // rebuilt like a block item: passed as text, the mapping was refused as a port spec
            // (MEASURED 3 of 3; Docker publishes it).
            split_top_commas(inner)
                .into_iter()
                .filter(|it| !it.trim().is_empty())
                .map(|it| reconstruct_port_item(it, svc))
                .collect()
        } else {
            vec![scalar_str(sc)]
        }
    } else if !node.items.is_empty() {
        // Items may be scalars ("8080:80") or inline-table long-form ({target: 80, published: 8080}).
        node.items
            .iter()
            .map(|it| reconstruct_port_item(it, svc))
            .collect()
    } else {
        // A `ports:` whose entries are BLOCK mappings (a `- ` opening a nested mapping over several
        // lines, rather than an inline `{…}`) lands here with no scalar/items - a shape we don't
        // reconstruct. NEVER silently drop it: warn so the user knows a port wasn't published.
        if !node.children.is_empty() {
            warn(&format!(
                "service '{svc}': block-mapping long-form `ports` not supported - use inline `{{target: N, published: M}}` or a \"M:N\" string; entry SKIPPED"
            ));
        }
        Vec::new()
    };
    for e in entries {
        if !e.is_empty() {
            push_spec(e);
        }
    }
    out
}

/// Turn one `ports` list item into a `[ip:]host:box[/proto]` string. A plain scalar passes through; an
/// inline-table long-form (`{target: 80, published: 8080, protocol: udp}`) is REBUILT from its fields
/// (never passed verbatim - it's an object, not a string).
fn reconstruct_port_item(item: &str, svc: &str) -> String {
    let t = item.trim();
    if !t.starts_with('{') {
        return scalar_str(t);
    }
    let inner = t.trim_start_matches('{').trim_end_matches('}');
    let (mut target, mut published, mut proto, mut host_ip) =
        (String::new(), String::new(), String::new(), String::new());
    for field in split_top_commas(inner) {
        if let Some((k, v)) = field.split_once(':') {
            let (k, v) = (k.trim(), scalar_str(v));
            match k {
                "target" => target = v,
                "published" => published = v,
                "protocol" => proto = v,
                "host_ip" => host_ip = v,
                _ => {}
            }
        }
    }
    if target.is_empty() {
        warn(&format!(
            "service '{svc}': a long-form port has no `target` - skipped"
        ));
        return String::new();
    }
    let published = if published.is_empty() {
        target.clone()
    } else {
        published
    };
    let mut spec = if host_ip.is_empty() {
        format!("{published}:{target}")
    } else {
        format!("{host_ip}:{published}:{target}")
    };
    if !proto.is_empty() {
        spec.push('/');
        spec.push_str(&proto);
    }
    spec
}

/// `tmpfs`: FORWARDED UNTOUCHED, and that is the fix rather than laziness.
///
/// This used to pre-chew Docker's option list (`PATH:size=10M,mode=1770,uid=1000`) into kern's own
/// `PATH:size` spelling, which meant kern had TWO tmpfs grammars and this one had to guess which it
/// was looking at. It guessed by asking whether the suffix contained an `=` at all, so an option
/// list with none in it (`/run:rw`, `/run:exec`, `/run:noexec,nosuid`, all valid Docker) was handed
/// on as a SIZE and the service died with "bad size 'rw'". The same guess made `kern box --tmpfs
/// /run:size=64m` fail while the identical compose entry worked: one binary, two grammars,
/// disagreeing with itself.
///
/// `parse_tmpfs` now parses the option list itself, so there is one grammar and nothing to keep in
/// step. Found on 245 real compose files; `scripts/compose-corpus-gate.py` keeps it found.
fn tmpfs_value(node: &Node) -> Vec<String> {
    list_value(node)
}

/// Compose `devices:` - `HOST[:CONTAINER[:PERMS]]`, one entry per device node.
///
/// WHY THIS IS A BIND AND NOT A NEW GRANT. `-v` ALREADY passes a host device node into a box:
/// measured on this tree, `kern box --image alpine -v /dev/kvm:/dev/kvm` gives the workload
/// `crw-rw---- 10, 232 /dev/kvm`, a working character device, and the same for `/dev/net/tun`. So a
/// compose file could always reach a device by writing it under `volumes:`, and refusing the key
/// whose ONLY purpose is to say that was not withholding a privilege, it was withholding a spelling.
/// This routes `devices:` through the same mechanism, which is why it adds no attack surface: the
/// node arrives with the HOST's own owner and mode, and a caller who cannot open it on the host
/// cannot open it in the box either.
///
/// WHAT THAT CEILING IS, MEASURED, because "no new surface" is worth nothing unstated. Bound into a
/// box and read as the invoking user: `/dev/mem` (`root:kmem`, 0640) is denied, `/dev/kmsg` is
/// denied, and the raw disk `/dev/nvme0n1` is READABLE - on this host, because the invoking user is
/// in group `disk` and the node is `root:disk` 0660, so it is readable outside a box too. The
/// boundary a rootless kern box enforces is the INVOKING USER, never root: a `devices:` entry can
/// reach exactly what the person running `kern compose up` could already reach with `cat`. An
/// operator who does not want that reachable from a stack has to take it away from the user, which
/// is the same statement Docker's `--device` makes and the same one `-v` has always made here.
///
/// `/dev/net/tun` IS NOT ROUTED THERE. It is 37 of the 83 `devices:` values in a 240-file corpus,
/// and the node alone is not enough for it: creating the tunnel interface needs `CAP_NET_ADMIN`
/// inside the box's network namespace, which kern keeps only for `--tun` (see `cap_drop_mask`). A
/// bind would hand over the node and leave the workload unable to use it, which is the "runs and
/// lies" outcome this parser exists to prevent. Mapping it to `--tun` delivers the node AND the
/// capability. A file that renames the target (`/dev/net/tun:/dev/something`) falls through to the
/// bind, because `--tun` fixes the in-box path.
///
/// PERMS ARE HONOURED WHERE KERN HAS THEM AND NAMED WHERE IT DOES NOT. Docker's third field is a
/// cgroup device ACL of `r`/`w`/`m`; kern has read-only (`-v …:ro`) and nothing else, so a spec with
/// no `w` becomes `:ro` and one with `w` stays writable. `m` is mknod INSIDE the box, which a
/// rootless box cannot do at all; it is only named when the file asked for something other than
/// Docker's default `rwm`, since warning on the default would be noise on every entry.
///
/// A DEVICE THAT IS NOT ON THIS HOST IS NOT SILENTLY DROPPED. `kern box` refuses a `-v` whose source
/// does not exist, by name and without creating it (measured: `source /dev/vfio-inesistente: No such
/// file or directory`, and nothing appeared on the host). That is the same outcome Docker gives, and
/// it is the honest one: a stack that needs a device the host has not got has not started correctly
/// on either runtime.
/// Compose `links:` - `SERVICE[:ALIAS]` - normalised to `SERVICE:ALIAS`, with the ordering edge
/// pushed onto `depends_on`.
///
/// SHARED BY BOTH PARSERS for the same reason `normalise_devices` is: `links` must not come to mean
/// one thing in a `docker-compose.yml` and another in a `kern.toml`.
///
/// THE EDGE IS ADDED, NOT REPLACED, and duplicates are avoided: a file that writes both
/// `depends_on: [db]` and `links: [db]` must produce one edge, not two, or the level barrier waits
/// on a service twice and the topology report double-counts it.
/// This machine's `os/arch`, in Compose's spelling.
///
/// `std::env::consts` is the compiler's view of the target, which is exactly the right one: it is the
/// architecture the binary that will run the workload was built for, not what `uname` reports about a
/// kernel that may be running a 32-bit userland.
#[must_use]
fn host_platform() -> String {
    let arch = match std::env::consts::ARCH {
        // Compose spells these the way Docker does, which is not always Rust's spelling.
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{}/{arch}", std::env::consts::OS)
}

/// Does a compose `platform:` name this machine?
///
/// TOLERANT OF THE THREE SPELLINGS a file may use, because being wrong here means warning about a
/// platform that is in fact the one running: `amd64` alone (arch only), `linux/amd64`, and
/// `linux/amd64/v3` (the variant suffix, which kern neither selects nor refuses). An empty string is
/// not a platform and is handled by the caller.
#[must_use]
fn platform_matches_host(v: &str) -> bool {
    let host = host_platform();
    let (host_os, host_arch) = host.split_once('/').unwrap_or(("linux", ""));
    let parts: Vec<&str> = v.split('/').filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        [arch] => *arch == host_arch,
        [os, arch] | [os, arch, _] => *os == host_os && *arch == host_arch,
        _ => false,
    }
}

/// Docker's `cpu_shares` (2..=262144, **1024 = normal**) to cgroup v2's `cpu.weight` (1..=10000,
/// **100 = normal**).
///
/// THE PROPERTY THAT DEFINES THIS MAPPING IS THAT NORMAL MAPS TO NORMAL: a share is a RATIO against
/// the default, so `1024` means "an ordinary slice" and must come out as `100`, the weight that means
/// the same thing. `weight = shares * 100 / 1024` is the only proportional map with that property,
/// and the clamp then absorbs both ends of Docker's range (2 would be 0, and 262144 would be 25600).
///
/// A FIRST VERSION MAPPED THE ENDPOINTS INSTEAD (`1 + (shares - 2) * 9999 / 262142`) and was WRONG in
/// exactly the case every real file hits: MEASURED inside a box, `cpu_shares: 1024` produced
/// `cpu.weight = 39`, so a service asking for an ordinary slice was given well under half of one,
/// silently. Endpoints are not the invariant; the default is.
///
/// Saturating arithmetic on `u64` throughout: the caller has already bounded the input, and a
/// conversion that could overflow in a release build is a conversion that produces a share nobody
/// asked for.
#[must_use]
pub(crate) fn docker_shares_to_cpu_weight(shares: u64) -> u64 {
    // DOCKER'S OWN CURVE, IDENTIFIED FROM TEN MEASURED POINTS, not a linear scale on 1024 and not
    // the formula two later passes (and this codebase) remembered.
    //
    // Measured on Docker 29.6.2, cgroup v2, aarch64, one container per value:
    //
    //      shares       2     8   100   256   512  1024  2048   8192  65536  262144
    //      cpu.weight   1     3    17    35    59   100   174    532   3023   10000
    //
    // The linear map this replaced (`shares * 100 / 1024`) agrees only at the default: it gave 50
    // where Docker gives 59, 200 where Docker gives 174, and 6400 where Docker gives 3023. The
    // "runc formula" `1 + (shares - 2) * 9999 / 262142` proposed instead is worse still, giving 20
    // for 512 and 39 for 1024: it would have moved the DEFAULT off 100, which the measurement above
    // shows Docker does not do.
    //
    // The closed form is a quadratic in log2 fitting the three fixed points (2 -> 1, 1024 -> 100,
    // 262144 -> 10000): with `l = log2(shares)`,
    //
    //      weight = ceil( 100 ^ ( (l - 1)(l + 126) / 1224 ) )
    //
    // At `l = 10` the numerator is exactly 1224, so the default maps to 100 by construction rather
    // than by rounding; at `l = 1` it is 0 and at `l = 18` it is 2. It reproduces all ten measured
    // points exactly, which is the only reason it is here instead of a documented deviation.
    //
    // Float is acceptable: this runs once per service at PARSE time, never in a box's hot path.
    if shares <= 2 {
        return 1;
    }
    if shares >= 262_144 {
        return 10_000;
    }
    let l = (shares as f64).log2();
    let weight = 100f64.powf(((l - 1.0) * (l + 126.0)) / 1224.0).ceil();
    // A non-finite result cannot come from this domain, but the cast is only defined for finite
    // values, so it is checked rather than assumed.
    if !weight.is_finite() {
        return 1;
    }
    (weight as u64).clamp(1, 10_000)
}

pub(crate) fn normalise_links(entries: &[String], depends_on: &mut Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(entries.len());
    for raw in entries {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        let (service, alias) = match entry.split_once(':') {
            Some((s, a)) if !s.trim().is_empty() && !a.trim().is_empty() => (s.trim(), a.trim()),
            // `db` alone: Docker aliases it under its own name, which is what a kern stack already
            // resolves. It is kept in the list anyway so the ordering edge below is added for it.
            _ => (entry, entry),
        };
        if !depends_on.iter().any(|d| d == service) {
            depends_on.push(service.to_string());
        }
        out.push(format!("{service}:{alias}"));
    }
    out
}

/// WHAT A READER SEES WHEN A GPU REQUEST WAS DROPPED, written once because two keys drop one.
///
/// `runtime: nvidia` and `NVIDIA_VISIBLE_DEVICES` are the two spellings a file can use to ask the
/// NVIDIA container runtime for hardware, and kern honours neither: it IS the runtime. The sentence
/// matters more than the key, because the failure arrives minutes later from inside CUDA and looks
/// like a broken host.
const GPU_SILENT_FAILURE_TAIL: &str = "WHAT YOU WILL SEE without it: the service starts and then \
     fails inside with a CUDA or driver error, which reads as a broken driver on the host rather \
     than as this line";

/// The file line that asks kern for what `NVIDIA_VISIBLE_DEVICES=<value>` asks the NVIDIA runtime
/// for, or `None` when the value asks for no GPU at all.
///
/// THE VALUES ARE THE TOOLKIT'S, not invented here: NVIDIA documents the variable as taking `all`,
/// a comma list of indices, a comma list of UUIDs, a CDI device name (`nvidia.com/gpu=all`, from
/// toolkit 1.12), or `void`/empty to ask for nothing. Each maps onto a spelling this file already
/// has, so the warning can print the exact line to write instead of describing it.
fn visible_devices_remedy(value: &str) -> Option<String> {
    let v = value.trim().trim_matches('"').trim_matches('\'');
    if v.is_empty() || v.eq_ignore_ascii_case("void") || v.eq_ignore_ascii_case("none") {
        return None;
    }
    if v.eq_ignore_ascii_case("all") {
        return Some("gpus: all".to_string());
    }
    // THE CDI FORM, which the toolkit reads as a device name. `=all` has no `--device` spelling in
    // kern (that flag names one card), so it lands on the same `gpus: all` the other `all` does.
    if let Some(rest) = v.strip_prefix("nvidia.com/gpu=") {
        if rest.eq_ignore_ascii_case("all") {
            return Some("gpus: all".to_string());
        }
        return Some(format!("devices: [{v}]"));
    }
    Some(format!("gpus: device={v}"))
}

/// Append CDI names to a service's `--device` list.
fn add_cdi_names(device: &mut Option<String>, names: &str) {
    *device = Some(match device.take() {
        Some(prev) => format!("{prev},{names}"),
        None => names.to_string(),
    });
}

/// Is `entry` a CDI device name rather than a path?
///
/// THE SHAPE IS THE SPEC'S: `<vendor>/<class>=<name>`, where the vendor is a DNS-style name (so it
/// carries a dot) and the whole thing is not a path (so it does not start with `/`). That is what
/// `nvidia.com/gpu=all`, `nvidia.com/gpu=0` and `nvidia.com/gpu=GPU-<uuid>` have in common and
/// what no `devices:` bind entry has: a bind source is an absolute path on the host.
///
/// Deliberately NOT a vendor allowlist. `amd.com/gpu=0` is a CDI name too, and refusing it HERE
/// would report a shape problem for a vendor problem; it travels to `--device`, which reads the
/// specs on this host and says which kinds they offer.
fn cdi_device_name(entry: &str) -> bool {
    if entry.starts_with('/') {
        return false;
    }
    let Some((kind, device)) = entry.split_once('=') else {
        return false;
    };
    if device.trim().is_empty() {
        return false;
    }
    match kind.split_once('/') {
        Some((vendor, class)) => vendor.contains('.') && !vendor.is_empty() && !class.is_empty(),
        None => false,
    }
}

pub fn normalise_devices(
    entries: &[String],
    name: &str,
    tun: &mut bool,
    cdi: &mut Option<String>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(entries.len());
    for raw in entries {
        let entry = raw.trim().to_string();
        if entry.is_empty() {
            continue;
        }
        // BEFORE THE COLON SPLIT, because a CDI name has no colon and would otherwise be read as a
        // bind source whose target defaults to itself, which is how it reached the volume layer
        // and produced a message about absolute targets.
        if cdi_device_name(&entry) {
            // EVERY CDI NAME, `=all` INCLUDED, as docker and podman read them: `--device` takes
            // a list now (comma-separated, which a CDI name cannot contain), and `all` resolves
            // through the spec. Measured with both runtimes on this host: two names, two cards.
            add_cdi_names(cdi, &entry);
            continue;
        }
        let mut parts = entry.splitn(3, ':');
        let host = parts.next().unwrap_or("").trim().to_string();
        let target = parts.next().unwrap_or("").trim().to_string();
        let perms = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if host.is_empty() {
            warn(&format!(
                "service '{name}': 'devices: {entry}' names no host device - ignored"
            ));
            continue;
        }
        // Docker defaults the in-box path to the host path when the entry has one field.
        let target = if target.is_empty() {
            host.clone()
        } else {
            target
        };
        if host == "/dev/net/tun" && target == "/dev/net/tun" {
            *tun = true;
            continue;
        }
        // Empty perms is Docker's `rwm`. `m` is only mentioned when it was asked for explicitly,
        // because every default entry carries it and a warning on every entry is a warning nobody
        // reads.
        if !perms.is_empty() && perms.contains('m') && perms != "rwm" {
            warn(&format!(
                "service '{name}': 'devices: {entry}' asks for mknod ('m') in the box - a rootless \
                 box has no CAP_MKNOD, so the node is bound in and cannot be re-created there"
            ));
        }
        let read_only = !perms.is_empty() && !perms.contains('w');
        if read_only {
            out.push(format!("{host}:{target}:ro"));
        } else {
            out.push(format!("{host}:{target}"));
        }
    }
    out
}

/// `volumes`: a short-form `src:dst[:ro]` entry passes through (kern's `-v` grammar matches compose's
/// short form); a LONG-form entry (`{type:, source:, target:, read_only:}`, which `build_tree` folds to
/// an inline `{…}` scalar) is reconstructed into `source:target[:ro]`. Passing the raw `{…}` to `-v`
/// was a bug - the box rejected it and the whole service failed to start.
fn volumes_value(
    node: &Node,
    tmpfs: &mut Vec<String>,
    must_exist: &mut Vec<String>,
    service: &str,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in list_value(node) {
        if item.trim_start().starts_with('{') {
            if let Some(v) = reconstruct_volume_item(&item, tmpfs, must_exist, service)? {
                out.push(v);
            }
        } else {
            out.push(anonymous_volume(&item, service));
        }
    }
    Ok(out)
}

/// `~` and `~/...` at the start of a bind source are the caller's home directory, as compose-go
/// expands them. MEASURED with docker compose v5.0.2: `~/kern-measure-tilde:/data` and a long-form
/// `source: ~/kern-measure-tilde2` both became binds of `/home/alex/...`. kern took `~/invokeai` (what
/// InvokeAI's file resolves `${HOST_INVOKEAI_ROOT:-${INVOKEAI_ROOT:-~/invokeai}}` to) for a path
/// relative to the project and created a directory named `~` inside it. With no `HOME`, unchanged.
pub(crate) fn expand_home(source: &str) -> String {
    let home = || std::env::var("HOME").ok().filter(|h| !h.is_empty());
    if source == "~" {
        return home().unwrap_or_else(|| source.to_string());
    }
    match (source.strip_prefix("~/"), home()) {
        (Some(rest), Some(h)) => format!("{}/{rest}", h.trim_end_matches('/')),
        _ => source.to_string(),
    }
}

/// A short-form entry that is JUST A PATH is Compose's ANONYMOUS VOLUME, and it needs a name here.
///
/// `volumes: ["/app/node_modules"]` asks for a fresh volume mounted at that path, and it is the most
/// common idiom in the Node ecosystem: it exists to stop a bind mount of the project directory from
/// hiding the `node_modules` the image built. MEASURED on a real repository
/// (`alitarhinisv/Notes-FE`): the entry reached `kern box` unchanged and was refused with
/// `bad -v '/app/node_modules' (expected src:dst[:ro])`, so a project that builds and runs under
/// Docker could not start at all.
///
/// THE NAME IS DERIVED, NOT RANDOM. Docker gives an anonymous volume a random id and Compose then
/// reuses it for the same service and path across `up`; a name built from those two facts reproduces
/// that reuse exactly, and does it without a registry of ids to keep. Everything outside
/// `[a-z0-9_-]` becomes `-`, because the result is a volume name and a path is full of separators.
///
/// An entry that already names a source is returned untouched: this is the ONLY shape that has no
/// source, so it is the only one to synthesise for.
fn anonymous_volume(item: &str, service: &str) -> String {
    let expanded;
    let t = match item.trim().split_once(':') {
        Some((src, rest)) if src == "~" || src.starts_with("~/") => {
            expanded = format!("{}:{rest}", expand_home(src));
            expanded.as_str()
        }
        _ => item.trim(),
    };
    // `src:dst`, `src:dst:ro`, or a Windows-style path: anything with a separator already has a
    // source. A leading `/` with no colon is the anonymous form.
    if t.contains(':') || !t.starts_with('/') {
        return t.to_string();
    }
    let sanitise = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .to_string()
    };
    let name = format!("anon-{}-{}", sanitise(service), sanitise(t));
    format!("{name}:{t}")
}

/// A compose long-form volume `{type: bind|volume, source: S, target: T, read_only: true}` → kern's
/// `S:T[:ro]`. An anonymous volume (no `source`) or an unsupported shape is dropped with a warning
/// rather than forwarded as a malformed `-v`. `type: tmpfs` has no `source`; we don't map it here
/// (kern has `--tmpfs`), so it's warned-and-skipped.
fn reconstruct_volume_item(
    item: &str,
    tmpfs: &mut Vec<String>,
    must_exist: &mut Vec<String>,
    service: &str,
) -> Result<Option<String>, String> {
    let inner = item.trim().trim_start_matches('{').trim_end_matches('}');
    // `bind:` and `volume:` sub-options, in their block form (`bind: {k: v}` after the item fold) or
    // flattened (`bind.k: v`). READ, where they were all ignored: MEASURED (Grok's round 17, case
    // y08) `bind: {create_host_path: false}` on a missing source made kern create it, where Docker
    // refuses the service.
    let (mut no_create, mut propagation, mut subpath, mut nocopy) =
        (false, String::new(), String::new(), false);
    for field in split_top_commas(inner) {
        let Some((k, v)) = field.split_once(':') else {
            continue;
        };
        let mut sub = |key: &str, val: &str| match key {
            "create_host_path" => no_create = scalar_str(val) == "false",
            "propagation" => propagation = scalar_str(val),
            "subpath" => subpath = scalar_str(val),
            "nocopy" => nocopy = scalar_str(val) == "true",
            _ => {}
        };
        match k.trim() {
            "bind" | "volume" => {
                let body = v.trim().trim_start_matches('{').trim_end_matches('}');
                for f in split_top_commas(body) {
                    if let Some((sk, sv)) = f.split_once(':') {
                        sub(sk.trim(), sv);
                    }
                }
            }
            other => {
                if let Some(key) = other
                    .strip_prefix("bind.")
                    .or_else(|| other.strip_prefix("volume."))
                {
                    sub(key, v);
                }
            }
        }
    }
    if !subpath.is_empty() {
        return Err(format!(
            "service '{service}': a volume's `subpath: {subpath}` is not something kern mounts; \
             mounting the whole volume instead would show the service files it did not ask for. \
             Mount a volume of its own, or a bind of that directory"
        ));
    }
    if !propagation.is_empty() && !matches!(propagation.as_str(), "rprivate" | "private") {
        return Err(format!(
            "service '{service}': bind `propagation: {propagation}` is not something kern does \
             (a box's mounts are private, nothing propagates in or out); drop the key"
        ));
    }
    if nocopy {
        warn(&format!(
            "service '{service}': `volume: {{nocopy: true}}` is not read; an empty volume is filled \
             from the image as usual"
        ));
    }
    let (mut source, mut target, mut read_only, mut vtype) =
        (String::new(), String::new(), false, String::new());
    // `tmpfs: {size: …, mode: …}` folds to `tmpfs.size` / `tmpfs.mode` here, because the whole long
    // form arrives as one inline scalar.
    let (mut tsize, mut tmode) = (String::new(), String::new());
    for field in split_top_commas(inner) {
        if let Some((k, v)) = field.split_once(':') {
            let (k, v) = (k.trim(), scalar_str(v));
            match k {
                "source" => source = expand_home(&v),
                "target" => target = v,
                "type" => vtype = v,
                "read_only" => read_only = v == "true",
                "tmpfs.size" | "size" => tsize = v,
                "tmpfs.mode" | "mode" => tmode = v,
                // THE SUB-MAPPING ITSELF, in both of its spellings. The block form
                // (`tmpfs:` then `size: …` on a deeper line) used to arrive FLATTENED by the item
                // fold, which is why `size` above is read bare; that fold now keeps YAML's structure
                // and hands over `tmpfs: {size: …}`. The inline form written by hand had the same
                // shape all along and was ignored here, so a size given that way was dropped.
                "tmpfs" => {
                    let raw = field.split_once(':').map(|(_, r)| r.trim()).unwrap_or("");
                    let sub = raw.trim_start_matches('{').trim_end_matches('}');
                    for f in split_top_commas(sub) {
                        if let Some((tk, tv)) = f.split_once(':') {
                            match tk.trim() {
                                "size" => tsize = scalar_str(tv),
                                "mode" => tmode = scalar_str(tv),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {} // bind/volume sub-options (bind:, volume:, consistency:) - ignored
            }
        }
    }
    // A LONG-FORM `type: tmpfs` IS A `--tmpfs`, not a dropped entry.
    //
    // It has no `source` by definition, so the shared check below would have refused it and the
    // service would silently run without the scratch mount it asked for. It was previously
    // warned-and-skipped with a pointer to `--tmpfs`, which is the right flag and the wrong place
    // to make the reader go: kern now applies `size=` and `mode=`, so the whole of what this form
    // expresses can be delivered.
    if vtype == "tmpfs" && !target.is_empty() {
        let mut spec = target.clone();
        let mut opts: Vec<String> = Vec::new();
        if !tsize.is_empty() {
            opts.push(format!("size={tsize}"));
        }
        if !tmode.is_empty() {
            opts.push(format!("mode={tmode}"));
        }
        if read_only {
            opts.push("ro".to_string());
        }
        if !opts.is_empty() {
            spec.push(':');
            spec.push_str(&opts.join(","));
        }
        tmpfs.push(spec);
        return Ok(None);
    }
    // THE LONG FORM OF AN ANONYMOUS VOLUME, which the short form has handled since it was measured
    // breaking a real project. `{type: volume, target: /usr/src/app/node_modules}` with no source is
    // the SAME request as `- /usr/src/app/node_modules`: Docker makes a fresh volume, names it
    // itself, mounts it there, and reuses it for that service and path on the next `up`. It was
    // dropped here, which is the one outcome the file cannot mean - the mount exists to stop a bind
    // mount of the project directory from hiding what the image built, so dropping it hands the
    // service the empty directory it was written to avoid.
    //
    // THE SAME FUNCTION AS THE SHORT FORM, not a second naming scheme. Both spellings of one request
    // must land on one volume, or a file that switches between them silently gets two.
    if source.is_empty() && !target.is_empty() && (vtype.is_empty() || vtype == "volume") {
        let synthesised = anonymous_volume(&target, service);
        return Ok(Some(if read_only {
            format!("{synthesised}:ro")
        } else {
            synthesised
        }));
    }
    if target.is_empty() || source.is_empty() {
        warn(&format!(
            "service volume long-form {{{inner}}} has no usable source+target ({}) - skipped",
            if vtype == "tmpfs" {
                "tmpfs: use kern --tmpfs"
            } else {
                "anonymous/unsupported"
            }
        ));
        return Ok(None);
    }
    if no_create && vtype == "bind" {
        must_exist.push(target.clone());
    }
    Ok(Some(if read_only {
        format!("{source}:{target}:ro")
    } else {
        format!("{source}:{target}")
    }))
}

/// `depends_on`: short list → start-order; long-form map with `condition:` → healthy/completed buckets.
fn apply_depends(b: &mut ComposeBox, node: &Node) {
    // Route one (dep, condition) into the right bucket.
    fn route(b: &mut ComposeBox, dep: &str, cond: &str) {
        match cond {
            "service_healthy" => b.depends_healthy.push(dep.to_string()),
            "service_completed_successfully" => b.depends_completed.push(dep.to_string()),
            "service_started" => b.depends_on.push(dep.to_string()),
            other => {
                warn(&format!(
                    "service '{}': depends_on '{dep}' condition '{other}' unknown → treated as start-order",
                    b.name
                ));
                b.depends_on.push(dep.to_string());
            }
        }
    }
    // Inline / block short list (`[a, b]` scalar or `- a` items) → start-order.
    if node.items.is_empty() && node.children.is_empty() {
        if node.scalar.is_some() {
            b.depends_on = list_value(node);
        }
        return;
    }
    if !node.items.is_empty() {
        b.depends_on = list_value(node);
        return;
    }
    // Long-form (block OR inline `{db: {condition: …}}` - both now parsed into `children` by
    // `parse_inline_table`): each child is a service with an optional `condition:` mapping.
    for (dep, spec) in &node.children {
        let cond = spec
            .child("condition")
            .and_then(|c| c.scalar.as_deref())
            .map(scalar_str)
            .unwrap_or_else(|| "service_started".to_string());
        route(b, dep, &cond);
    }
}

/// `healthcheck`: map `test` fedele (CMD exec → argv; CMD-SHELL / bare-string → `sh -c`), else OMIT +
/// warn (a half-converted health lies and breaks a downstream `depends_healthy`; `compose()` degrades
/// that gate with a linked warning). `interval`/`timeout`/`retries`/`start_period` map 1:1.
fn apply_healthcheck(b: &mut ComposeBox, node: &Node, svc: &str) {
    // `disable: true` → no health.
    if node
        .child("disable")
        .and_then(|d| d.scalar.as_deref())
        .map(scalar_str)
        .as_deref()
        == Some("true")
    {
        return;
    }
    // ⛔ NO `test` HERE IS NOT "NO HEALTHCHECK": its numbers still apply, to a `test` another layer
    // or the image supplies. MEASURED 2026-11-12 on NVIDIA-Omniverse/usd-search: the base model
    // writes siglip2-triton's `test` and `retries: 5`, its override writes only `retries: 10` and
    // `start_period: 60s`, and docker resolves `test` from the base with `retries: 10`. kern returned
    // here, dropped the override's numbers, and warned "has no `test` - omitted" about a service that
    // has one. Whether ANY layer gave a test is a question about the merged stack, so it is asked
    // there (`settle_deferred_health_gates`), not about one file.
    let test = node.child("test");
    match test.map(healthcheck_test) {
        None => {}
        // The FORM travels with the command: `CMD` is an argv kern execs, `CMD-SHELL` (and a bare
        // string) a line kern hands to `/bin/sh -c`. Flattening the first into the second is what
        // made every image without a shell permanently unhealthy - see `ComposeBox::health_argv`.
        Some(Some(TestForm::Exec(argv))) => b.health_argv = argv,
        Some(Some(TestForm::Shell(c))) => b.health_cmd = Some(c),
        Some(None) => {
            // Omit the health entirely rather than half-convert it (a partial health lies). Any
            // `depends_healthy` edge toward this box is degraded to start-order later in
            // `degrade_orphan_health_gates`, which emits the linked, direction-correct warning.
            warn(&format!(
                "service '{svc}': healthcheck `test` not convertible - omitted"
            ));
            return;
        }
    }
    // THE CADENCE IN MILLISECONDS, as a duration the CLI reads (`500ms`): in whole seconds
    // `interval: 500ms` was not a value, it was dropped, and the box probed every 30 s (MEASURED: a
    // service healthy at 1.5 s held its dependent for 30.4 s, Docker 2.4 s).
    if let Some(v) = node.child("interval").and_then(|n| n.scalar.as_deref()) {
        b.health_interval = parse_duration_ms(&scalar_str(v)).map(|ms| format!("{ms}ms"));
    }
    if let Some(v) = node.child("retries").and_then(|n| n.scalar.as_deref()) {
        // `retries` is a plain count (`--health-retries <n>`), no duration suffix.
        b.health_retries = Some(scalar_str(v));
    }
    // `timeout`/`start_period` map to `--health-{timeout,start-period} <seconds>` - an INTEGER count of
    // seconds. Docker writes them as durations (`30s`, `1m30s`, `0s`), so we must convert, not pass the
    // raw string: `--health-timeout 30s` fails the CLI's `u64` parse. Route them through the same
    // `parse_duration_secs` as `interval`; an unparseable/overflowing value is dropped (box default)
    // rather than forwarded to fail the child. (Found by an extreme test: `start_period: 0s` / any
    // `timeout: 30s`, the standard Docker form, aborted the box.)
    if let Some(v) = node.child("timeout").and_then(|n| n.scalar.as_deref()) {
        b.health_timeout = parse_duration_secs(&scalar_str(v)).map(|s| s.to_string());
    }
    // `start_interval` (Docker 25+) was read by NOBODY and ignored in silence: a file declaring it got
    // the steady interval for its first probe, which on a 300s/300s/5s healthcheck is five minutes of
    // `starting` on a service that was ready in ten seconds.
    if let Some(v) = node
        .child("start_interval")
        .and_then(|n| n.scalar.as_deref())
    {
        b.health_start_interval = parse_duration_ms(&scalar_str(v)).map(|ms| format!("{ms}ms"));
    }
    if let Some(v) = node.child("start_period").and_then(|n| n.scalar.as_deref()) {
        // `start_period` reaches `--health-start-period <seconds>`, where 0 is MEANINGFUL ("no startup
        // grace") - so allow_zero=true, handling every zero spelling (`0s`, `0m`, `0h0m0s`) uniformly.
        b.health_start_period =
            parse_duration_secs_opt(&scalar_str(v), true).map(|s| s.to_string());
    }
}

/// A healthcheck `test`, with the form Docker wrote it in. The two are not interchangeable: the exec
/// form runs with NO shell, which is the only thing that works in an image that ships none.
#[derive(Debug, PartialEq, Eq)]
enum TestForm {
    /// `CMD-SHELL "…"`, or a bare string: run through `/bin/sh -c`.
    Shell(String),
    /// `CMD ["prog", "arg"]`: exec'd directly, argument boundaries intact.
    Exec(Vec<String>),
}

/// Convert a healthcheck `test` to a health command, or `None` if not faithfully convertible.
///  * `["CMD", "curl", "-f", "u"]`      → exec-form → the argv, KEPT as an argv (no shell, no join)
///  * `["CMD-SHELL", "curl -f u"]`      → shell-form → the shell string
///  * bare string `"curl -f u"`         → IMPLICIT CMD-SHELL (Docker) → the string (NEVER split-on-space)
///  * `["NONE"]`                        → no health → `None` (caller omits)
fn healthcheck_test(node: &Node) -> Option<TestForm> {
    // Inline / block list form.
    let list = if let Some(sc) = &node.scalar {
        let sc = sc.trim();
        if sc.starts_with('[') {
            Some(parse_inline_list(sc))
        } else if !sc.is_empty() {
            // Bare string = implicit CMD-SHELL. Return verbatim (the box wraps it in `sh -c`).
            return Some(TestForm::Shell(scalar_str(sc)));
        } else {
            None
        }
    } else if !node.items.is_empty() {
        Some(node.items.iter().map(|i| scalar_str(i)).collect())
    } else {
        None
    };
    let list = list?;
    let (head, rest) = list.split_first()?;
    match head.as_str() {
        "NONE" => None,
        "CMD-SHELL" => rest.first().cloned().map(TestForm::Shell),
        "CMD" => {
            if rest.is_empty() {
                None
            } else {
                // exec-form: the argv IS the check. It used to be joined with spaces and run through
                // `/bin/sh -c`, which fails outright in an image with no shell - and an image with
                // no shell is exactly the one that writes this form.
                Some(TestForm::Exec(rest.to_vec()))
            }
        }
        // A list whose first item isn't a known directive → treat the whole thing as a shell string
        // only if it's a single element; otherwise not faithfully convertible.
        _ if list.len() == 1 => Some(TestForm::Shell(list[0].clone())),
        _ => None,
    }
}

/// A compose duration (`30s`, `1m30s`, or a bare number of seconds) → whole seconds. Best-effort; a
/// form we don't understand - OR one that overflows - yields `None` (the box uses its default
/// interval).
///
/// The value is UNTRUSTED (a third-party `interval:`), so every step uses CHECKED arithmetic: a huge
/// digit-run like `6000000000000000h` must fall back to `None`, never panic (debug) or wrap to a
/// nonsense value (release). This is the parser's "never a panic, never a lie" contract on the one
/// compose field routed through here. (Found by the extreme audit; the older randomized fuzz never
/// emitted a long digit-run after `interval:`.)
/// A compose duration as MILLISECONDS, Go's grammar as Docker reads it: a bare number is seconds,
/// otherwise numbers (decimals allowed) each followed by `h`, `m`, `s`, `ms`, `us`/`µs` or `ns`
/// (`500ms`, `0.5s`, `1m30s`). Zero or anything else is `None`, the box default, as for `interval`.
fn parse_duration_ms(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Ok(n) = s.parse::<i64>() {
        return n.checked_mul(1000).filter(|ms| *ms > 0);
    }
    let mut rest = s;
    let mut total_ns: f64 = 0.0;
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let (num, tail) = rest.split_at(num_len);
        let n: f64 = num.parse().ok()?;
        let unit_len = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let (unit, next) = tail.split_at(unit_len);
        let ns_per = match unit {
            "h" => 3.6e12,
            "m" => 6.0e10,
            "s" => 1.0e9,
            "ms" => 1.0e6,
            "us" | "\u{b5}s" => 1.0e3,
            "ns" => 1.0,
            _ => return None,
        };
        total_ns += n * ns_per;
        rest = next;
    }
    let ms = (total_ns / 1.0e6).ceil();
    (ms.is_finite() && ms >= 1.0 && ms < i64::MAX as f64).then_some(ms as i64)
}

fn parse_duration_secs(s: &str) -> Option<i64> {
    // Default policy: 0 means "unset -> box default" (used by `interval`/`timeout`, where a zero value
    // is meaningless).
    parse_duration_secs_opt(s, false)
}

/// The one duration parser. `allow_zero` selects the zero-policy AT THE COMPUTED TOTAL - so EVERY zero
/// spelling (`0`, `0s`, `0m`, `0h`, `0m0s`, `00s`) is treated identically, instead of a whitelist of
/// literal strings. `false` -> 0 collapses to `None` (unset -> default), for `interval`/`timeout`.
/// `true` -> 0 is a real value, for `start_period: 0s` ("no startup grace"). Closing the policy by
/// construction here (not by a maintained list of zero spellings) mirrors the anchor-guard rewrite.
fn parse_duration_secs_opt(s: &str, allow_zero: bool) -> Option<i64> {
    let s = s.trim();
    let total = if let Ok(n) = s.parse::<i64>() {
        n
    } else {
        let mut total: i64 = 0;
        let mut num = String::new();
        for c in s.chars() {
            if c.is_ascii_digit() {
                num.push(c);
            } else {
                let n: i64 = num.parse().ok()?; // >19 digits -> parse Err -> None (no panic)
                num.clear();
                let secs = match c {
                    's' => n,
                    'm' => n.checked_mul(60)?,
                    'h' => n.checked_mul(3600)?,
                    _ => return None,
                };
                total = total.checked_add(secs)?;
            }
        }
        if !num.is_empty() {
            total = total.checked_add(num.parse::<i64>().ok()?)?;
        }
        total
    };
    if allow_zero || total > 0 {
        Some(total)
    } else {
        None
    }
}

/// `restart`: `no`→off; `on-failure`→on (retry on non-zero exit); `always`/`unless-stopped`→restart on
/// ANY exit (kern supervises a pod member in-process for the stack's lifetime, not degraded to on-failure).
fn apply_restart(b: &mut ComposeBox, node: &Node, svc: &str) {
    let v = node.scalar.as_deref().map(scalar_str).unwrap_or_default();
    match v.as_str() {
        "" | "no" => b.restart = false,
        "on-failure" => b.restart = true,
        // `on-failure:N` caps the retries. kern already stops after a fixed number; honouring the
        // number the file asks for is the difference between "gives up eventually" and "gives up when
        // you said", which is what the syntax exists for.
        other if other.starts_with("on-failure:") => {
            b.restart = true;
            // `strip_prefix`, never `trim_start_matches`: the trim family removes the prefix AS
            // MANY TIMES AS IT FINDS IT, so `on-failure:on-failure:3` parsed as a clean retry count
            // of 3 - a malformed value accepted as a valid one. Stripping ONCE leaves
            // `on-failure:3`, which fails to parse and falls onto the warning right below, which is
            // where a value we cannot read belongs.
            b.restart_max = other
                .strip_prefix("on-failure:")
                .unwrap_or(other)
                .trim()
                .parse::<u32>()
                .ok()
                .map(|n| n.to_string());
            if b.restart_max.is_none() {
                warn(&format!(
                    "service '{svc}': restart '{other}' has no valid retry count - using the default cap"
                ));
            }
        }
        "always" | "unless-stopped" => {
            b.restart = true;
            b.restart_always = true;
        }
        other => {
            warn(&format!(
                "service '{svc}': unknown restart '{other}' - treated as on-failure"
            ));
            b.restart = true;
        }
    }
}

/// `build`: resolve to a [`BuildDirective`]. `context`/`dockerfile` are kept RELATIVE (the caller in
/// `compose()` confines them under the compose file's dir - traversal guard). `args` values are
/// already `${VAR}`-substituted document-wide.
fn build_value(
    node: &Node,
    dotenv: &crate::DotEnv,
    secret_files: &std::collections::HashMap<String, String>,
    secret_envs: &std::collections::HashMap<String, String>,
) -> (BuildDirective, Vec<String>) {
    // Short form: `build: ./dir`
    if let Some(sc) = &node.scalar {
        let sc = scalar_str(sc);
        if !sc.is_empty() {
            return (
                BuildDirective {
                    context: sc,
                    ..Default::default()
                },
                Vec::new(),
            );
        }
    }
    // Long form: `build: {context:, dockerfile:, args:}`
    let context = node
        .child("context")
        .and_then(|n| n.scalar.as_deref())
        .map(scalar_str)
        .unwrap_or_else(|| ".".to_string());
    let dockerfile = node
        .child("dockerfile")
        .and_then(|n| n.scalar.as_deref())
        .map(scalar_str);
    // `args` is the same `- K=v` list / `K: v` map shape as `environment`.
    let args = node
        .child("args")
        .map(|n| kv_pairs_from(n, Some(dotenv)))
        .unwrap_or_default();
    let target = node
        .child("target")
        .and_then(|n| n.scalar.as_deref())
        .map(scalar_str)
        .filter(|t| !t.trim().is_empty());
    // `build.secrets:` - short (`- name`) or long (`- source: name` with `target:` the id the
    // Dockerfile names), resolved against the top-level definitions the service secrets use.
    let mut secrets = Vec::new();
    let mut missing = Vec::new();
    if let Some(n) = node.child("secrets") {
        for it in list_value(n) {
            let it = it.trim();
            let (source, id) = if it.starts_with('{') {
                let t = parse_inline_table(it);
                let get = |k: &str| t.child(k).and_then(|v| v.scalar.as_deref()).map(scalar_str);
                match get("source") {
                    Some(s) => (s.clone(), get("target").unwrap_or(s)),
                    None => continue,
                }
            } else if it.is_empty() {
                continue;
            } else {
                let s = scalar_str(it);
                (s.clone(), s)
            };
            match (secret_files.get(&source), secret_envs.get(&source)) {
                (Some(f), _) => secrets.push(crate::BuildSecret {
                    id,
                    file: Some(f.clone()),
                    env: None,
                }),
                (None, Some(v)) => secrets.push(crate::BuildSecret {
                    id,
                    file: None,
                    env: Some(v.clone()),
                }),
                (None, None) => missing.push(source),
            }
        }
    }
    // `build.ssh:` - a list (`- default`, `- id=path`) or a map (`id: path`).
    let mut ssh = Vec::new();
    if let Some(n) = node.child("ssh") {
        for it in list_value(n) {
            let it = scalar_str(it.trim());
            if !it.is_empty() {
                ssh.push(it);
            }
        }
        for (k, v) in &n.children {
            match v
                .scalar
                .as_deref()
                .map(scalar_str)
                .filter(|s| !s.is_empty())
            {
                Some(path) => ssh.push(format!("{k}={path}")),
                None => ssh.push(k.clone()),
            }
        }
    }
    let platforms = node
        .child("platforms")
        .map(list_value)
        .unwrap_or_default()
        .into_iter()
        .map(|p| scalar_str(p.trim()))
        .filter(|p| !p.is_empty())
        .collect();
    // `build.additional_contexts:` (a map or a `name=value` list), the named contexts
    // `COPY --from=<name>` reads. It reached `config` and was dropped before the build.
    let additional_contexts = node
        .child("additional_contexts")
        .map(|n| kv_pairs_from(n, Some(dotenv)))
        .unwrap_or_default();
    (
        BuildDirective {
            context,
            dockerfile,
            args,
            target,
            secrets,
            ssh,
            platforms,
            additional_contexts,
        },
        missing,
    )
}

/// What resolving every `network_mode: service:X` in a file comes to.
///
/// A RETURNED VALUE AND NOT A PAIR OF SIDE EFFECTS, because both halves are decisions a test has to
/// be able to interrogate. `warn` writes to stderr and returns nothing, so a resolution that warned
/// inline could be asserted by nothing at all: a cycle could stop being reported, or an inheritance
/// could start copying the wrong service's networks, and every test in this file would stay green.
#[derive(Debug, Default, PartialEq, Eq)]
struct SharedNamespaces {
    /// `(index into the boxes, the membership that box inherits)`, applied by the caller.
    inherit: Vec<(usize, Vec<String>)>,
    /// The sentences the file is owed, in the order the services appear in it.
    notes: Vec<String>,
}

/// Resolve `network_mode: service:X` into network membership, following the chain.
///
/// PURE, so the resolution can be asserted directly. The caller applies `inherit` and prints
/// `notes`; nothing here touches the boxes or stderr.
fn resolve_net_share(boxes: &[ComposeBox]) -> SharedNamespaces {
    let mut out = SharedNamespaces::default();
    for (i, b) in boxes.iter().enumerate() {
        let Some(first) = b.net_share.as_deref() else {
            continue;
        };
        let mut hops = 0usize;
        let mut cur = first.to_string();
        // The walk ends at the first service that does not itself name another, which is the
        // namespace everything in the chain lives in. Bounded by the service count so a file that
        // points a service at itself, or two at each other, is reported instead of spinning.
        let terminal = loop {
            match boxes.iter().position(|o| o.service == cur || o.name == cur) {
                None => {
                    out.notes.push(format!(
                        "service '{}': 'network_mode: service:{cur}' names no service in this file \
                         - ignored, and '{}' keeps its own network membership",
                        b.service_name(),
                        b.service_name()
                    ));
                    break None;
                }
                Some(j) => match boxes[j].net_share.as_deref() {
                    None => break Some(j),
                    Some(next) => {
                        hops += 1;
                        if hops > boxes.len() {
                            out.notes.push(format!(
                                "service '{}': 'network_mode: service:{first}' leads in a cycle - \
                                 ignored, and '{}' keeps its own network membership",
                                b.service_name(),
                                b.service_name()
                            ));
                            break None;
                        }
                        cur = next.to_string();
                    }
                },
            }
        };
        let Some(j) = terminal else { continue };
        let host = &boxes[j];
        // `network_mode:` AND `networks:` ARE MUTUALLY EXCLUSIVE in the specification, and Docker
        // refuses a service that writes both. kern reports instead of refusing, because refusing a
        // file the world already runs is the difference this work exists to remove, and it says
        // which of the two it kept: the one that describes where the service actually lives.
        if !b.networks.is_empty() && b.networks != host.networks {
            out.notes.push(format!(
                "service '{}': 'network_mode: service:{}' and 'networks:' are mutually exclusive \
                 (Docker refuses a service that writes both); kern keeps the namespace it names, so \
                 '{}' is on {}'s networks and not on the one it declares",
                b.service_name(),
                host.service_name(),
                b.service_name(),
                host.service_name()
            ));
        }
        // `host` AND `none` ARE NOT CARRIED ACROSS THE SHARE, they are named. Under Docker a
        // container in the namespace of one on the host network is itself on the host network, and
        // giving a box that posture because a downloaded file chained two keys is a widening kern
        // should not perform quietly. No corpus file chains them, so naming costs nothing here and
        // applying could surprise.
        if host.net || host.net_none {
            out.notes.push(format!(
                "service '{}': 'network_mode: service:{}' names a service that is itself on \
                 'network_mode: {}', and kern does not carry that across the share: '{}' stays an \
                 ordinary member of the stack's network",
                b.service_name(),
                host.service_name(),
                if host.net { "host" } else { "none" },
                b.service_name()
            ));
        }
        out.inherit.push((i, host.networks.clone()));
    }
    out
}

/// What to say about a service key kern does not know, naming a NEAR MISS when there is one.
///
/// MEASURED on the neutral corpus: after `runtime:` was answered by value, ONE file was left in the
/// generic bucket, and its key is `depend-on:`. That is a typo for `depends_on`, and "ignored
/// (unsupported)" is true and useless: the file loses an ordering constraint and the line that
/// reports it does not say the reader meant something real. Docker ignores it too, so nothing else
/// on either runtime will mention it again.
///
/// ONE EDIT AWAY, AND NO FURTHER. The distance is bounded at one insertion, deletion or substitution
/// so a suggestion is only made when it is nearly certain: `depend-on` to `depends_on` is two edits
/// by characters but one once the separators are folded, which is why that fold happens before the
/// comparison. Without it the one key this exists for would get no suggestion, and with a larger
/// radius `dns` would suggest `dns_search`, which is a different key and a worse answer.
fn unknown_service_key_note(service: &str, key: &str) -> String {
    match nearest_service_key(key) {
        Some(near) => format!(
            "service '{service}': '{key}:' ignored (unsupported) - did you mean `{near}:`? They \
             differ by one character, and the key as written does nothing here or under Docker"
        ),
        None => format!("service '{service}': '{key}:' ignored (unsupported)"),
    }
}

/// Test-visible wrapper for [`nearest_service_key`]: the suggester is the behaviour, and a decision
/// taken inside a private helper can be asserted by nothing.
#[cfg(test)]
pub(crate) fn nearest_service_key_pub(key: &str) -> Option<&'static str> {
    nearest_service_key(key)
}

/// The known service key one edit away from `key`, or `None`.
///
/// Hyphens and underscores are folded together first: the compose vocabulary uses the underscore
/// and people type the hyphen, so `depend-on` and `depends_on` are one deletion apart once the two
/// separators agree.
fn nearest_service_key(key: &str) -> Option<&'static str> {
    let fold = |s: &str| s.to_ascii_lowercase().replace('-', "_");
    let want = fold(key);
    KNOWN_SERVICE_KEYS
        .iter()
        .find(|k| edit_distance_at_most_one(&want, &fold(k)))
        .copied()
}

/// Is the edit distance between `a` and `b` at most one? No allocation, no matrix: the answer only
/// needs one pass, because a single edit means the strings agree on both sides of one position.
fn edit_distance_at_most_one(a: &str, b: &str) -> bool {
    if a == b {
        return false; // an exact match is not a near miss; it would have been handled already
    }
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (long, short) = if a.len() >= b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    if long.len() - short.len() > 1 {
        return false;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    let mut edits = 0usize;
    while i < long.len() && j < short.len() {
        if long[i] == short[j] {
            i += 1;
            j += 1;
            continue;
        }
        edits += 1;
        if edits > 1 {
            return false;
        }
        // A substitution advances both; an insertion advances only the longer one.
        if long.len() == short.len() {
            i += 1;
            j += 1;
        } else {
            i += 1;
        }
    }
    edits + (long.len() - i) + (short.len() - j) <= 1
}

/// EVERY SERVICE KEY DOCKER COMPOSE ACCEPTS, MEASURED rather than copied from a page: each candidate
/// was written alone under a service and given to `docker compose config` (Compose v5.0.2), which
/// answered either with a type error (the key exists) or with `additional properties '<key>' not
/// allowed` (it does not). 92 keys exist; every misspelling tried was refused. `x-*` extension
/// fields are accepted too and are handled before this list is asked.
///
/// A key OUTSIDE this list is refused, as Docker refuses it, and no longer run with a warning: a
/// typo like `enviroment:` or an invented key like `networks_advanced:` started a stack under kern
/// that Docker would not start at all (MEASURED on a file written for both). A key IN the list that
/// kern does not act on still warns, because the file is valid and runs under Docker.
const COMPOSE_SPEC_SERVICE_KEYS: [&str; 92] = [
    "annotations",
    "attach",
    "blkio_config",
    "build",
    "cap_add",
    "cap_drop",
    "cgroup",
    "cgroup_parent",
    "command",
    "configs",
    "container_name",
    "cpu_count",
    "cpu_percent",
    "cpu_period",
    "cpu_quota",
    "cpu_rt_period",
    "cpu_rt_runtime",
    "cpu_shares",
    "cpus",
    "cpuset",
    "credential_spec",
    "depends_on",
    "deploy",
    "develop",
    "device_cgroup_rules",
    "devices",
    "dns",
    "dns_opt",
    "dns_search",
    "domainname",
    "entrypoint",
    "env_file",
    "environment",
    "expose",
    "extends",
    "external_links",
    "extra_hosts",
    "gpus",
    "group_add",
    "healthcheck",
    "hostname",
    "image",
    "init",
    "ipc",
    "isolation",
    "label_file",
    "labels",
    "links",
    "logging",
    "mac_address",
    "mem_limit",
    "mem_reservation",
    "mem_swappiness",
    "memswap_limit",
    "models",
    "network_mode",
    "networks",
    "oom_kill_disable",
    "oom_score_adj",
    "pid",
    "pids_limit",
    "platform",
    "ports",
    "post_start",
    "pre_stop",
    "privileged",
    "profiles",
    "provider",
    "pull_policy",
    "pull_refresh_after",
    "read_only",
    "restart",
    "runtime",
    "scale",
    "secrets",
    "security_opt",
    "shm_size",
    "stdin_open",
    "stop_grace_period",
    "stop_signal",
    "storage_opt",
    "sysctls",
    "tmpfs",
    "tty",
    "ulimits",
    "use_api_socket",
    "user",
    "userns_mode",
    "uts",
    "volumes",
    "volumes_from",
    "working_dir",
];

/// The top-level keys Docker Compose accepts, measured the same way (v5.0.2), besides `x-*`.
const COMPOSE_SPEC_TOP_KEYS: [&str; 9] = [
    "version", "name", "services", "networks", "volumes", "secrets", "configs", "include", "models",
];

/// The refusal for a key Docker's schema does not have, in Docker's words, with kern's suggestion
/// when one known key is a single edit away.
fn not_a_compose_key(at: &str, key: &str) -> String {
    let hint = nearest_service_key(key)
        .map(|near| format!(" - did you mean `{near}:`?"))
        .unwrap_or_default();
    format!(
        "{at}: '{key}:' is not a compose key, and Docker refuses this file too (`additional \
         properties '{key}' not allowed`){hint}"
    )
}

/// The service keys a near miss is measured against: every key this parser acts on, plus the ones it
/// deliberately ignores, because a typo for an ignored key is still a typo worth naming.
const KNOWN_SERVICE_KEYS: [&str; 47] = [
    "image",
    "build",
    "command",
    "entrypoint",
    "environment",
    "env_file",
    "ports",
    "expose",
    "volumes",
    "volumes_from",
    "depends_on",
    "healthcheck",
    "restart",
    "networks",
    "network_mode",
    "user",
    "working_dir",
    "hostname",
    "container_name",
    "labels",
    "profiles",
    "secrets",
    "tmpfs",
    "cap_add",
    "cap_drop",
    "devices",
    "dns",
    "dns_search",
    "extra_hosts",
    "init",
    "ipc",
    "pid",
    "privileged",
    "read_only",
    "security_opt",
    "shm_size",
    "stdin_open",
    "stop_grace_period",
    "stop_signal",
    "sysctls",
    "tty",
    "ulimits",
    "mem_limit",
    "memswap_limit",
    "cpus",
    "gpus",
    "runtime",
];

/// The scalar a `!reset` value is rewritten to before the tree is built, and removed after it.
/// A control character, so no compose file can write it.
const RESET_SENTINEL: &str = "\u{2}kern-reset";
/// The scalar an `!override` value is rewritten to when only its KEY matters (`merge_tag_keys`).
const OVERRIDE_SENTINEL: &str = "\u{2}kern-override";

/// Compose's merge tags on a `key:` line, `!reset` and `!override`.
///
/// Docker reads them when it merges `-f` files: `!reset` removes the key from what the earlier
/// files built, `!override` replaces it instead of merging into it. kern read neither and took the
/// tag as part of the value, which turned `gpus: !reset []` (an override that REMOVES a GPU) into a
/// GPU request named `!reset []`: MEASURED on a Jetson, the service demanded the grant docker
/// drops. `!reset` becomes [`RESET_SENTINEL`]; `!override` loses its tag and keeps its value when
/// `keep_override` is set (the file being parsed), and becomes [`OVERRIDE_SENTINEL`] otherwise.
fn rewrite_merge_tags(lines: &mut [Line], keep_override: bool) {
    for ln in lines.iter_mut() {
        let Some(ci) = colon_index(&ln.content) else {
            continue;
        };
        let value = ln.content[ci + 1..].trim_start();
        let key = ln.content[..ci].to_string();
        let tag_end = |tag: &str| {
            value
                .strip_prefix(tag)
                .filter(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
                .map(str::trim)
        };
        if tag_end("!reset").is_some() {
            ln.content = format!("{key}: {RESET_SENTINEL}");
        } else if let Some(rest) = tag_end("!override") {
            ln.content = if keep_override {
                if rest.is_empty() {
                    format!("{key}:")
                } else {
                    format!("{key}: {rest}")
                }
            } else {
                format!("{key}: {OVERRIDE_SENTINEL}")
            };
        }
    }
}

thread_local! {
    /// `(service, key)` pairs a LATER `-f` file resets or overrides, removed from this document's
    /// services before they are interpreted. Set around one parse by [`with_dropped_keys`].
    static DROPPED_KEYS: std::cell::RefCell<Vec<(String, String)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Parse with `drop` removed from every service of the document (and of what it includes).
pub(crate) fn with_dropped_keys<T>(drop: &[(String, String)], f: impl FnOnce() -> T) -> T {
    DROPPED_KEYS.with(|d| *d.borrow_mut() = drop.to_vec());
    let out = f();
    DROPPED_KEYS.with(|d| d.borrow_mut().clear());
    out
}

/// Remove this file's own `!reset` keys and the keys a later file resets or overrides.
fn drop_reset_keys(root: &mut Node) {
    let dropped = DROPPED_KEYS.with(|d| d.borrow().clone());
    let Some(services) = root
        .children
        .iter_mut()
        .find(|(k, _)| k == "services")
        .map(|(_, n)| n)
    else {
        return;
    };
    for (svc, node) in services.children.iter_mut() {
        let had_keys = !node.children.is_empty();
        node.children.retain(|(key, value)| {
            value.scalar.as_deref() != Some(RESET_SENTINEL)
                && !dropped.iter().any(|(s, k)| s == svc && k == key)
        });
        // A SERVICE WHOSE ONLY KEYS WERE RESET IS AN EMPTY MAPPING, not a null: an override of
        // `web:` with `ports: !reset [...]` alone was refused as "services.web must be a mapping",
        // and Docker merges it (MEASURED, Compose 5.0.2).
        if had_keys && node.children.is_empty() && node.scalar.is_none() {
            node.scalar = Some("{}".to_string());
        }
    }
}

/// The `(service, key)` pairs a file marks `!reset` or `!override`, which the files BEFORE it in
/// a `-f` list must not contribute. Read from the tree, so only a service key counts.
pub(crate) fn merge_tag_keys(text: &str) -> Result<Vec<(String, String)>, String> {
    let folded = fold_multiline(text)?;
    let mut lines = lex(&folded)?;
    if !lines
        .iter()
        .any(|l| l.content.contains("!reset") || l.content.contains("!override"))
    {
        return Ok(Vec::new());
    }
    rewrite_merge_tags(&mut lines, false);
    let root = build_tree(&lines)?;
    let mut out = Vec::new();
    if let Some(services) = root.child("services") {
        for (svc, node) in &services.children {
            for (key, value) in &node.children {
                if matches!(
                    value.scalar.as_deref(),
                    Some(RESET_SENTINEL) | Some(OVERRIDE_SENTINEL)
                ) {
                    out.push((svc.clone(), key.clone()));
                }
            }
        }
    }
    Ok(out)
}

// Warnings this parser emits, collected UNDER TEST so they can be asserted.
//
// Every `warn` in this file is a decision ("kern does not do this, and here is what that costs you"),
// and until this existed not one of them was assertable: a test could only check the parsed RESULT, so a
// warning could be deleted, reworded into nonsense, or moved behind an early return with the suite
// green. That last one is not hypothetical - `deploy.resources.reservations` went silent exactly that
// way, and the test written for the fix asserted the SENTENCE while the placement that makes it fire
// stayed uncovered.
//
// THREAD-LOCAL, because cargo runs tests in threads and a shared Vec would have them reading each
// other's warnings. Zero cost outside `cfg(test)`.
#[cfg(test)]
thread_local! {
    static WARNINGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Drain what this thread has warned since the last call.
#[cfg(test)]
pub(crate) fn take_warnings() -> Vec<String> {
    WARNINGS.with(|w| w.borrow_mut().drain(..).collect())
}

/// The service keys kern reads that Docker's Compose schema does not have: kern's own (`rootfs`,
/// `bind_rootfs`, `port`), the spellings it takes beside Docker's (`memory` for `mem_limit`,
/// `workdir` for `working_dir`, ...), and `cpus_shares`, which it ignores. Docker's schema check
/// leaves them to kern's parser (see `schema`), so a file using them is not refused for them.
/// `depends_healthy`/`depends_completed` are not here: kern refuses those itself, with the spelling
/// to use instead.
pub(crate) const KERN_SERVICE_KEYS: &[&str] = &[
    "rootfs",
    "bind_rootfs",
    "port",
    "memory",
    "mem_swap_limit",
    "memory_reservation",
    "workdir",
    "dns_options",
    "cpus_shares",
];

/// The top-level `name:` of a compose YAML, interpolated, read by a scan of its lines and not by a
/// parse: the project name is asked by every verb, and a whole parse for one key cost the read-only
/// verbs ~12 us per line of the file (MEASURED on the VPS). Only a `name:` at column 0 with a scalar
/// on the same line counts, which is how a top-level key is written.
pub(crate) fn top_level_name(text: &str, dotenv: &crate::DotEnv) -> Option<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("name:") else {
            continue;
        };
        let raw = split_at_comment(rest).0.trim();
        if raw.is_empty() {
            return None;
        }
        let value = scalar_str(&interpolate_fragment(raw, dotenv));
        let value = strip_unset_mark(&value);
        return Some(value).filter(|v| !v.trim().is_empty());
    }
    None
}

thread_local! {
    /// Set while [`document_val`] reads a file the parse has already read (and warned about).
    ///
    /// PER THREAD, because the read it silences is on this thread and no other. A process-wide flag
    /// let one thread's `document_val` swallow another thread's warning: MEASURED in the crate's own
    /// tests, where the schema tests read documents in parallel with a test asserting that a parse
    /// warns.
    static SILENT_WARNINGS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Emit a compat warning to stderr. Prefixed so it's clearly kern's compose-import voice, and so the
/// user sees exactly which part of their compose didn't map 1:1.
fn warn(msg: &str) {
    if SILENT_WARNINGS.with(std::cell::Cell::get) {
        return;
    }
    #[cfg(test)]
    WARNINGS.with(|w| w.borrow_mut().push(msg.to_string()));
    eprintln!("kern: warning: compose: {}", sanitize_for_terminal(msg));
}

/// The note for `stdin_open: true`, which is the only half of Docker's `-it` pair that changes
/// anything here.
///
/// A function rather than a fixed sentence, for the same reason as
/// [`container_only_port_note`]: it names the SERVICE, and the remedy it offers is a command the
/// reader can paste. MEASURED on a detached box, which is what every compose service is: stdin is
/// non-tty and at EOF, stdout is non-tty.
///
/// `tty:` gets no note at all. It changes nothing kern can act on for a detached service, a
/// terminal is available on demand through `kern exec -it`, and it sits in thousands of compose
/// files out of habit on daemons that never read one. Both keys used to produce
/// "ignored (unsupported)" off the KEY rather than the value, so `tty: false` warned about nothing
/// and a working daemon was told a feature was missing.
///
/// TWO SENTENCES, TWO REMEDIES, and the first version had one of each pointing at different
/// things. It told the reader what kern does about stdin and then offered `exec -it`, which
/// answers `tty:`. Somebody who wrote `stdin_open: true` ALONE was handed a PTY they never asked
/// for and nothing at all about the thing they did write. The remedy for a program that needs
/// input is to give it that input another way; the `exec -it` pointer stays because a reader who
/// typed `-it` is heading there, but as its own sentence.
///
/// NOT IMPLEMENTED, and that is a decision rather than a gap. Holding stdin open for a detached
/// box means leaking a pipe write end into the box, since kern exits and cannot hold it. That
/// turns "the program exits at once, in front of the person who just typed `compose up`, with the
/// reason one line away" into "the program blocks forever on a read that never returns, `kern ps`
/// says up, and nothing ever fires". A loud immediate failure traded for a silent permanent one.
/// It would also change shutdown: a program that exits cleanly on EOF would then have to be
/// killed, so `compose down` becomes SIGTERM-and-wait for that service.
fn stdin_open_note(service: &str) -> String {
    format!(
        "service '{service}': 'stdin_open: true' - a compose service runs detached, so its stdin is \
         at EOF rather than held open. A program that blocks on stdin will exit immediately; give \
         it its input as a file, an argument, or an environment variable instead. For an \
         interactive shell in the running service, `kern exec -it {service}`"
    )
}

/// `warn`, but the same text is printed once per run.
///
/// For facts that belong to the FILE rather than to a service: `networks:` is dropped for the whole
/// stack, so a seven-service file was getting eight lines saying it. Repeating one fact per service
/// trains the reader to skim past warnings, which is how the one that mattered gets missed.
/// What to say about an `x-kern-…` key this build does not read.
///
/// TWO PROBLEMS, TWO SENTENCES. `x-kern-vgpi` is a typo: the fix is to correct the key, so the note
/// lists what kern does read. `x-kern-vgpu` is not a typo at all - it names a real profile kind that
/// this build has no `classify` token for - so telling its author about the spelling of `vdisk` sends
/// them looking for a mistake they did not make. Both are ignored either way; the difference is
/// entirely in what the reader is told to do next, which is the whole value of not being silent.
fn unread_kern_key_note(service: &str, key: &str, kind: &str) -> String {
    // THE PROFILE KEYS ARE READ AND NOT ADVERTISED (owner 25/11): a file that has them keeps working,
    // and neither sentence names them; the typo's names the one `x-kern-` key kern documents.
    let _ = PROFILE_KINDS;
    if ABSENT_PROFILE_KINDS.contains(&kind) {
        return format!(
            "service '{service}': '{key}:' is a key this build of kern does not have - it is \
             ignored, and the service runs without it"
        );
    }
    format!(
        "service '{service}': '{key}:' is not read by this build - the key is ignored; the \
         `x-kern-` key kern reads is x-kern-security-profile"
    )
}

/// Record a `x-kern-<kind>` profile reference, ignoring an empty or non-scalar value.
///
/// A list or a mapping under one of these keys is not a profile name, and a blank string names
/// nothing: both are dropped rather than turned into a token that would then fail to resolve
/// against `kern.toml` with a confusing message about a profile nobody wrote.
fn push_profile(into: &mut Vec<String>, node: &Node) {
    if let Some(v) = node.scalar.as_deref().map(scalar_str) {
        if !v.trim().is_empty() {
            into.push(v);
        }
    }
}

thread_local! {
    /// Variables a document required with `${VAR:?err}` and did not get. Filled during
    /// interpolation, drained by `parse_with_env` into one refusal naming all of them.
    ///
    /// Thread-local for `warn_once`'s reason: kern is one process per invocation, and a test that
    /// parses several documents on its own thread must not see another test's leftovers.
    static REQUIRED_UNSET: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Take (and clear) the variables the document required and did not get.
fn take_required_unset() -> Vec<String> {
    REQUIRED_UNSET.with(|r| std::mem::take(&mut *r.borrow_mut()))
}

fn warn_once(msg: &str) {
    use std::cell::RefCell;
    use std::collections::HashSet;
    thread_local! {
        static SEEN: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
    }
    // Thread-local rather than global: kern is one process per invocation, and a test that parses
    // several documents on its own thread still sees each first occurrence.
    //
    // A SILENT PASS SAYS NOTHING AND MARKS NOTHING. `config` and the service hash parse the file a
    // second time with warnings off (see `document_val_uncached`); when that pass came FIRST it
    // marked the sentence as said, and the pass that speaks then skipped it, so no warning came out
    // at all. MEASURED (Grok's round 7, case 7): `${n}` unset in a command, Docker "The "n" variable
    // is not set", kern nothing, in `config` and in `up`.
    if SILENT_WARNINGS.with(std::cell::Cell::get) {
        return;
    }
    let fresh = SEEN.with(|s| s.borrow_mut().insert(msg.to_string()));
    if fresh {
        warn(msg);
    }
}

/// Neutralize control characters in a string bound for the user's terminal. `warn` interpolates
/// UNTRUSTED compose text (service names, keys, values, paths from a third-party file); without this a
/// hostile compose could inject ANSI escapes / cursor moves / carriage returns into a warning to spoof
/// or hide terminal output. Printable chars + space/tab pass; every other control char (incl. ESC
/// `\x1b`, CR, and other C0/C1) becomes its literal `\xNN` form. Centralized so EVERY `warn` is covered
/// by construction, not by escaping at each call site.
fn sanitize_for_terminal(msg: &str) -> String {
    msg.chars()
        .flat_map(|c| {
            if c == ' ' || c == '\t' || !c.is_control() {
                vec![c]
            } else {
                format!("\\x{:02x}", c as u32).chars().collect()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One inactive profile gets its exact value; several are offered as CHOICES, because setting
    /// them all at once was the printed remedy and it failed on nemotron-voice-agent.
    #[test]
    fn several_inactive_profiles_are_offered_as_choices_and_one_gets_its_exact_value() {
        let many = parse(concat!(
            "services:\n",
            "  a:\n    image: alpine\n    profiles: [kern-test-alpha]\n",
            "  b:\n    image: alpine\n    profiles: [kern-test-beta]\n",
        ))
        .expect_err("nothing runs");
        assert!(many.contains("kern-test-alpha, kern-test-beta"), "{many}");
        assert!(
            !many.contains("COMPOSE_PROFILES=kern-test-alpha,kern-test-beta"),
            "the profiles are not one value to set together: {many}"
        );
        let one = parse("services:\n  a:\n    image: alpine\n    profiles: [kern-test-only]\n")
            .expect_err("nothing runs");
        assert!(one.contains("COMPOSE_PROFILES=kern-test-only"), "{one}");
    }

    /// ONE VARIABLE IS ONE LINE, and the author's own words win. Measured on usd-search: three
    /// `${LOCAL_FS_DATA_DIR:?...}` occurrences were three entries, two of them generic.
    #[test]
    fn a_required_variable_written_several_times_is_listed_once_with_its_authors_message() {
        let got = one_entry_per_variable(vec![
            "X (required but not set)".to_string(),
            "X (Set X to your assets directory)".to_string(),
            "Y (required but not set)".to_string(),
            "X (required but not set)".to_string(),
        ]);
        assert_eq!(
            got,
            vec![
                "X (Set X to your assets directory)".to_string(),
                "Y (required but not set)".to_string()
            ]
        );
        // End to end, through the parser: the refusal names the variable once and in the singular.
        let v = "KERN_TEST_REQUIRED_ONCE_7f3a";
        assert!(
            std::env::var_os(v).is_none(),
            "the fixture variable must be unset"
        );
        let doc = format!(
            "services:\n  s:\n    image: alpine\n    environment:\n      A: ${{{v}:?}}\n      B: ${{{v}:?set it please}}\n      C: ${{{v}:?}}\n"
        );
        let err = parse(&doc).expect_err("an unset required variable refuses the file");
        assert_eq!(
            err.matches(v).count(),
            1,
            "the variable must appear once: {err}"
        );
        assert!(
            err.contains("set it please") && err.starts_with("a variable"),
            "{err}"
        );
    }

    /// ⛔ `devices:` HAS A LONG FORM, and it was read as a path.
    ///
    /// MEASURED 2026-11-12 with Docker Compose v5.0.2: `{source, target, permissions}` under
    /// `devices:` is accepted and the container sees the node. kern split the folded mapping on `:`,
    /// previewed it clean and failed `up` with `invalid volume name '{source'`. The assertion is an
    /// EQUALITY with the short spelling, so whatever `normalise_devices` does to one it must do to
    /// the other, and this test does not have to know what that is.
    #[test]
    fn the_long_devices_form_means_what_the_short_one_means_and_a_reservation_there_is_refused() {
        let one = |devs: &str| {
            parse(&format!(
                "services:\n  s:\n    image: alpine\n    devices:\n{devs}"
            ))
            .map(|mut v| v.remove(0).devices)
        };
        let short = one("      - /dev/nvidia0:/dev/nvidia0:rwm\n").expect("short form parses");
        let long = one(
            "      - source: /dev/nvidia0\n        target: /dev/nvidia0\n        permissions: rwm\n",
        )
        .expect("long form parses");
        assert_eq!(long, short, "the long form must mean the short one");
        assert!(
            !short.is_empty(),
            "the fixture must produce an entry, or equality proves nothing"
        );
        // Without `permissions`, the two-part short form.
        assert_eq!(
            one("      - source: /dev/null\n        target: /dev/x\n").expect("parses"),
            one("      - /dev/null:/dev/x\n").expect("parses")
        );
        // ⛔ THE RESERVATION GRAMMAR IN THE WRONG PLACE, which generated examples write and Docker
        // refuses. It must name where the keys belong, not complain about a target or a volume.
        let err = one("      - driver: nvidia\n        count: 1\n        capabilities: [gpu]\n")
            .expect_err("a reservation under devices: is refused");
        assert!(
            err.contains("deploy.resources.reservations.devices"),
            "the refusal names where the keys belong: {err}"
        );
        assert!(!err.contains("volume name"), "not the old symptom: {err}");
        // Docker refuses a missing target, so kern does.
        let err = one("      - source: /dev/null\n").expect_err("a target is required");
        assert!(err.contains("source") && err.contains("target"), "{err}");
        // An unknown key is named, not split on `:`.
        let err = one("      - source: /dev/null\n        target: /x\n        mode: rw\n")
            .expect_err("an unknown key is refused");
        assert!(err.contains("mode"), "the unknown key is named: {err}");
    }

    /// A DIFFERENCE NOBODY IS TOLD ABOUT IS THE WORST DEFECT THIS PARSER CAN HAVE, AND IT HAD ONE.
    ///
    /// A service pinned to a fixed address inside a declared subnet used to produce NO output at
    /// all: MEASURED, the stack came up, the service's name and alias resolved, and a peer
    /// connecting to the literal `172.28.1.10` got nothing. Under Docker that address answers.
    ///
    /// WORSE, IT WAS INVISIBLE TO THE MEASUREMENT USED TO CLAIM COMPATIBILITY. That measurement
    /// counts a file as clean when kern says nothing about it, so a gap kern did not know it had
    /// could not appear in it: 7 of 259 corpus files carried this key, all 7 were counted as
    /// perfect, and closing the silence moved the measured rate from 95% to 93%. The number went
    /// DOWN because it had been wrong, which is the only direction an honest correction can go.
    ///
    /// `aliases` is deliberately NOT in the list: it IS honoured, and naming it would report a loss
    /// that does not happen.
    #[test]
    fn a_fixed_address_under_networks_is_named_and_an_alias_is_not() {
        let out = std::panic::catch_unwind(|| {
            let src = "services:\n  a:\n    image: alpine\n    networks:\n      front:\n        ipv4_address: 172.28.1.10\n        aliases: [alfa]\n";
            parse(src).expect("parses").remove(0)
        })
        .expect("no panic");
        // The alias is applied, so the service really is reachable by that name.
        assert_eq!(out.net_aliases, vec!["alfa".to_string()]);
        // And the network membership is recorded, which is what segregation reads.
        assert_eq!(out.networks, vec!["front".to_string()]);

        // WHAT THE NOTE NAMES IS A PURE FUNCTION OF THE NODE, so it is asserted directly instead of
        // through stderr - the same reason `internal_note` and `networks_note` are functions.
        let keys_for = |yaml: &str| -> Vec<&'static str> {
            let src =
                format!("services:\n  a:\n    image: alpine\n    networks:\n      front:\n{yaml}");
            let doc = fold_multiline(&src).expect("folds");
            let lines = lex(&doc).expect("lexes");
            let tree = build_tree(&lines).expect("tree");
            let svc = tree
                .child("services")
                .and_then(|s| s.child("a"))
                .and_then(|a| a.child("networks"))
                .expect("the networks node");
            unhonoured_net_keys(svc)
        };
        // `ipv4_address` LEFT THIS TABLE, ON PURPOSE. It is no longer unhonoured: the address is
        // claimed as a /32 on the box's loopback, so the literal address exists and, in one shared
        // namespace, a peer that hard-codes it reaches the service (measured: `web` read back what
        // `db` was serving at `172.28.1.10:6000`, three runs out of three). What it is worth depends
        // on the wiring, so the sentence moved to `net_ipv4_note` where the wiring is known.
        assert!(
            keys_for("        ipv4_address: 1.2.3.4\n").is_empty(),
            "an applied key must not be reported as unhonoured"
        );
        assert_eq!(
            keys_for("        ipv6_address: ::1\n"),
            vec!["ipv6_address"]
        );
        assert_eq!(keys_for("        priority: 10\n"), vec!["priority"]);
        assert_eq!(
            keys_for("        link_local_ips: [169.254.1.1]\n"),
            vec!["link_local_ips"]
        );
        // Several at once are reported together, in the table's order, so one line covers a service.
        assert_eq!(
            keys_for("        priority: 10\n        ipv4_address: 1.2.3.4\n"),
            vec!["priority"],
            "the applied key drops out and the unhonoured one still reports"
        );
        // THE SHAPES KERN DOES HONOUR MUST STAY SILENT, or the note becomes noise on every file that
        // uses an alias - which is most of them - and a noisy note is one nobody reads.
        assert!(keys_for("        aliases: [x]\n").is_empty());
        assert!(keys_for("").is_empty());
    }

    /// `network_mode:` IS APPLIED PER SERVICE, WHICH IT COULD NOT BE WHILE A STACK WAS ONE NAMESPACE.
    ///
    /// `host` means the service leaves the stack's network and takes the machine's, which is exactly
    /// what kern's `net` field already does: the box does not join the pod, gets no relay and no
    /// hosts entry, and its peers stop resolving it by name - the same consequences Docker's
    /// `network_mode: host` has. `none` is the opposite request and kern answers it by ALSO staying
    /// out of the pod and attaching no NAT, so the namespace holds loopback and nothing else.
    ///
    /// MEASURED end to end on one stack: the `host` service reported the machine's interfaces, the
    /// `none` service reported `lo` alone and its outbound connect was refused, and an ordinary
    /// service in the same file still reached the internet. Three services, one file, one run.
    ///
    /// `service:X` IS A FIELD TOO NOW, and it was the last one still answered with a sentence. It
    /// names a namespace, which is a fact about this file that survives the parse; what kern can do
    /// about it depends on a wiring the parser cannot see. `container:`/`bridge`/`default` stay
    /// notes: the first names something outside the file, the other two describe what kern provides.
    #[test]
    fn a_one_line_ulimits_mapping_means_the_same_as_the_block_form() {
        // DOCKER SPELLS THIS TWO WAYS and only one of them worked. The flow form is a SCALAR to this
        // parser, so `nofile: {soft: 1024, hard: 1024}` was passed through as the value and the box
        // refused the whole invocation with `usage: kern --ulimit NAME=SOFT[:HARD]` - under `up -d`
        // the reader saw "failed to start" and nothing else. Sentry writes the block form, which is
        // why it survived a stack of 57 services.
        let block = parse(
            "services:\n  a:\n    image: alpine\n    ulimits:\n      nofile:\n        soft: 1024\n        hard: 2048\n",
        )
        .expect("parses");
        let flow = parse(
            "services:\n  a:\n    image: alpine\n    ulimits:\n      nofile: {soft: 1024, hard: 2048}\n",
        )
        .expect("parses");
        assert_eq!(block[0].ulimits, vec!["nofile=1024:2048".to_string()]);
        assert_eq!(
            flow[0].ulimits, block[0].ulimits,
            "the two spellings must agree"
        );
        // The plain scalar keeps working, and so does a mapping that names one bound.
        let scalar =
            parse("services:\n  a:\n    image: alpine\n    ulimits:\n      nofile: 4321\n")
                .expect("parses");
        assert_eq!(scalar[0].ulimits, vec!["nofile=4321".to_string()]);
        let one =
            parse("services:\n  a:\n    image: alpine\n    ulimits:\n      nofile: {soft: 99}\n")
                .expect("parses");
        assert_eq!(one[0].ulimits, vec!["nofile=99".to_string()]);
    }

    /// `platform:` of another Linux architecture is run, `kern box --platform`; this machine's adds
    /// nothing, and another OS is not a flag. MEASURED before: a warning, and the host's image ran.
    #[test]
    fn a_service_platform_becomes_the_boxs_platform() {
        let svc = |p: &str| {
            let src = format!("services:\n  a:\n    image: alpine\n    platform: {p}\n");
            parse(&src).expect("parses").remove(0)
        };
        let other = if cfg!(target_arch = "x86_64") {
            "arm64"
        } else {
            "amd64"
        };
        assert_eq!(svc(other).platform, Some(format!("linux/{other}")));
        assert_eq!(
            svc(&format!("linux/{other}")).platform,
            Some(format!("linux/{other}"))
        );
        assert_eq!(
            svc(&format!("linux/{other}/v8")).platform,
            Some(format!("linux/{other}"))
        );
        assert_eq!(
            svc(&host_platform()).platform,
            None,
            "this machine's adds nothing"
        );
        assert_eq!(
            svc("windows/amd64").platform,
            None,
            "another OS is not a flag"
        );
        let mut cmd = std::process::Command::new("kern");
        svc(other).push_box_flags(&mut cmd);
        let argv: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "--platform" && w[1] == format!("linux/{other}")),
            "{argv:?}"
        );
    }

    #[test]
    fn network_mode_host_and_none_become_fields_and_the_rest_stay_notes() {
        let svc = |mode: &str| {
            let src = format!("services:\n  a:\n    image: alpine\n    network_mode: {mode}\n");
            parse(&src).expect("parses").remove(0)
        };

        let host = svc("host");
        assert!(host.net, "`host` must set the field that leaves the pod");
        assert!(!host.net_none);

        let none = svc("none");
        assert!(none.net_none, "`none` must set its own field");
        assert!(
            !none.net,
            "and must NOT be confused with sharing the host's"
        );

        let shared = svc("service:db");
        assert_eq!(
            shared.net_share.as_deref(),
            Some("db"),
            "`service:X` must record the service it names, not answer with a sentence"
        );
        assert!(
            !shared.net && !shared.net_none,
            "and must not be confused with either of the postures that leave the stack"
        );

        // A value with nothing after the colon names no service: recording an empty target would
        // silently match nothing later, so it is reported and no field is set.
        let empty = svc("service:");
        assert_eq!(empty.net_share, None);

        // The wirings kern already provides, and the one that names a container outside this file.
        for inert in ["bridge", "default", "container:x"] {
            let b = svc(inert);
            assert!(
                !b.net && !b.net_none && b.net_share.is_none(),
                "'{inert}' must set no field"
            );
        }
    }

    /// `network_mode: service:X` MUST PUT THE SERVICE WHERE X LIVES, and before this it put it in
    /// the one place X provably was not.
    ///
    /// A service with `network_mode:` has no `networks:` key, so it landed on the implicit `default`
    /// network while the service it named sat on a declared one. kern then read the pair as
    /// SEGREGATED and gave it no relay, no hosts entry and no name resolution - for the one key in
    /// the whole file that asks two services to be a single host.
    ///
    /// MEASURED end to end, both directions, on the file this test encodes: with the fix, `sidecar`
    /// reached `db` by name and read back the string `db` was serving; the control in the same run,
    /// a service on another network, could not resolve the name at all (`nc: bad address 'db'`).
    /// Before the fix `sidecar` was in the control's position.
    #[test]
    fn network_mode_service_inherits_the_membership_of_the_service_it_names() {
        let src = "services:\n  \
                   web:\n    image: alpine\n    networks: [front]\n  \
                   db:\n    image: alpine\n    networks: [back]\n  \
                   sidecar:\n    image: alpine\n    network_mode: service:db\n";
        let boxes = parse(src).expect("parses");
        let by = |n: &str| {
            boxes
                .iter()
                .find(|b| b.service_name() == n)
                .unwrap_or_else(|| panic!("service '{n}' parsed"))
        };
        assert_eq!(
            by("sidecar").networks,
            vec!["back".to_string()],
            "the sharer must be on the networks of the service it names"
        );
        assert_eq!(
            by("sidecar").net_share.as_deref(),
            Some("db"),
            "and must keep the record of why, so the driver can say what the wiring gives"
        );
        // And it starts AFTER the service it names, as Docker compose orders it: a box joins a
        // namespace that has to exist.
        assert!(
            by("sidecar").depends_on.contains(&"db".to_string()),
            "the named service is an implicit dependency: {:?}",
            by("sidecar").depends_on
        );
        // THE CONTROL, and it is what makes the assertion above mean anything: the inheritance is
        // targeted, not a blanket "put everyone together". `web` named no share and must be left
        // exactly where the file put it.
        assert_eq!(by("web").networks, vec!["front".to_string()]);
        assert_eq!(by("db").networks, vec!["back".to_string()]);
        // And the pair the file asked to be one host must now share a network, which is the whole
        // difference between a relay and silence.
        assert_eq!(by("sidecar").networks, by("db").networks);
    }

    /// A CHAIN TERMINATES IN ONE NAMESPACE, so the walk follows it instead of copying a copy.
    ///
    /// `a` inside `b` inside `c` is one namespace, `c`'s. Stopping at `b` would hand `a` whatever
    /// `b`'s membership happened to be at that moment, which is itself inherited: the resolution
    /// would depend on the order the services are written in. `volumes_from` stops at one level and
    /// says so, because a mount list can be truncated and still be a mount list; a namespace cannot.
    #[test]
    fn a_network_mode_chain_resolves_to_the_terminal_namespace() {
        let src = "services:\n  \
                   c:\n    image: alpine\n    networks: [deep]\n  \
                   b:\n    image: alpine\n    network_mode: service:c\n  \
                   a:\n    image: alpine\n    network_mode: service:b\n";
        let boxes = parse(src).expect("parses");
        for name in ["a", "b", "c"] {
            let b = boxes
                .iter()
                .find(|x| x.service_name() == name)
                .expect("service parsed");
            assert_eq!(
                b.networks,
                vec!["deep".to_string()],
                "'{name}' must end up on the terminal namespace's networks"
            );
        }
    }

    /// A CYCLE IS REPORTED AND CHANGES NOTHING, and the bound is what stops the walk.
    ///
    /// Two services naming each other have no terminal namespace to inherit, and a walk that
    /// followed the chain without a bound would not return. The count of services is the bound
    /// because a chain longer than that must repeat a service.
    #[test]
    fn a_network_mode_cycle_is_reported_and_changes_nothing() {
        let src = "services:\n  \
                   a:\n    image: alpine\n    network_mode: service:b\n  \
                   b:\n    image: alpine\n    network_mode: service:a\n";
        let boxes = parse(src).expect("parses");
        let shared = resolve_net_share(&boxes);
        assert!(
            shared.inherit.is_empty(),
            "a cycle must give nobody a membership: {:?}",
            shared.inherit
        );
        assert_eq!(shared.notes.len(), 2, "both services are owed a sentence");
        for n in &shared.notes {
            assert!(n.contains("cycle"), "the sentence must name the shape: {n}");
        }
        // A service naming ITSELF is the same defect with one service, and the same bound catches it.
        let self_ref = parse("services:\n  a:\n    image: alpine\n    network_mode: service:a\n")
            .expect("parses");
        let shared = resolve_net_share(&self_ref);
        assert!(shared.inherit.is_empty());
        assert_eq!(shared.notes.len(), 1);
    }

    /// A TARGET THAT IS NOT A SERVICE IS REPORTED, not silently treated as the implicit network.
    ///
    /// Zero of the 240 corpus files do this, which is exactly why it needs a test: the arm has no
    /// real file keeping it honest.
    #[test]
    fn a_network_mode_target_that_is_not_a_service_is_reported() {
        let src = "services:\n  \
                   a:\n    image: alpine\n    networks: [mine]\n    network_mode: service:ghost\n";
        let boxes = parse(src).expect("parses");
        let shared = resolve_net_share(&boxes);
        assert!(shared.inherit.is_empty(), "nothing to inherit from nothing");
        assert_eq!(shared.notes.len(), 1);
        assert!(
            shared.notes[0].contains("names no service in this file"),
            "{}",
            shared.notes[0]
        );
        // And the membership the file DID declare is left alone, so the service keeps working.
        assert_eq!(boxes[0].networks, vec!["mine".to_string()]);
    }

    /// THE REFUSAL MUST NOT NAME A FEATURE THIS PARSER SUPPORTS.
    ///
    /// Reported by a later pass against the released binary: a malformed file of theirs was
    /// refused with "YAML anchors/aliases not supported (rewrite the value inline)", and anchors,
    /// aliases and merge keys all work - `DOCKER-COMPAT.md` lists them as supported and they verify
    /// four ways. The message sent the reader to rewrite the one construct that was never the
    /// problem. Only the FLOW form is unexpanded, and that is what the message says now.
    ///
    /// I could not reproduce the exact input in five attempts, so this test pins what IS
    /// verifiable: which forms parse, which one refuses, and that the refusal describes itself.
    #[test]
    fn the_anchor_refusal_names_the_flow_form_and_not_anchors_in_general() {
        // Block-level: a merge key, a sequence alias and a scalar alias all resolve.
        let ok = parse(
            "x-base: &base\n  image: alpine\nx-env: &envs\n  - FOO=1\nservices:\n  \
             a:\n    <<: *base\n    environment: *envs\n  b:\n    <<: *base\n",
        )
        .expect("block anchors, aliases and merge keys parse");
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0].image.as_deref(), Some("alpine"));
        assert_eq!(ok[1].image.as_deref(), Some("alpine"));

        // The flow form is the one that is refused, and the message says so instead of blaming
        // anchors as a whole.
        // An alias as a whole flow item IS expanded now, as docker compose v5 expands it.
        let expanded =
            parse("x-a: &a alpine\nservices:\n  s:\n    image: alpine\n    command: [*a]\n")
                .expect("a whole-item alias in a flow list expands");
        assert_eq!(expanded[0].command, vec!["alpine".to_string()]);
        // An ANCHOR inside a flow collection is still the refused form.
        let err = parse("services:\n  s:\n    image: alpine\n    command: [&b x]\n")
            .expect_err("an anchor inside a flow collection is refused");
        assert!(err.contains("flow collection"), "{err}");
        assert!(
            !err.contains("anchors/aliases not supported"),
            "the message must not deny a feature this parser has: {err}"
        );
        // And it points a reader whose file is malformed for another reason at the real suspect.
        assert!(err.contains("unclosed"), "{err}");
    }

    /// `security_opt` IS ANSWERED BY VALUE, AND ANSWERING IT BY KEY SAID FALSE THINGS.
    ///
    /// MEASURED inside a box: `/proc/self/attr/current` reads the caller's own AppArmor context,
    /// because kern applies no profile of its own, and SELinux is not even mounted on the host this
    /// was written on. So `apparmor=unconfined` and `label=disable` ask for exactly what kern does,
    /// and the parser answered both with "not honoured", on 11 corpus files.
    ///
    /// A NAMED PROFILE IS FORWARDED, which it never was: `kern box --apparmor` has existed all
    /// along. `seccomp=unconfined` stays a difference on purpose - the file asks for NO filter, and
    /// a filter a downloaded file can switch off is not a filter.
    #[test]
    fn security_opt_is_answered_by_value_and_a_named_apparmor_profile_travels() {
        let one = |v: &str| {
            parse(&format!(
                "services:\n  a:\n    image: alpine\n    security_opt:\n      - {v}\n"
            ))
            .expect("parses")
            .remove(0)
        };
        // A named profile becomes a field, so `push_box_flags` can send `--apparmor`.
        assert_eq!(
            one("apparmor=docker-default").apparmor.as_deref(),
            Some("docker-default")
        );
        assert_eq!(
            one("apparmor:my-profile").apparmor.as_deref(),
            Some("my-profile")
        );
        // `unconfined` is NOT a profile name: asking the LSM to transition to a profile called
        // "unconfined" is a different request from applying none, which is what kern does.
        assert_eq!(one("apparmor=unconfined").apparmor, None);
        assert_eq!(one("apparmor:unconfined").apparmor, None);
        // Real files carry punctuation on the value; the word is what decides.
        assert_eq!(one("apparmor:unconfined;").apparmor, None);
        // Nothing else sets it.
        assert_eq!(one("label=disable").apparmor, None);
        assert_eq!(one("seccomp=unconfined").apparmor, None);
        assert_eq!(one("no-new-privileges=true").apparmor, None);
    }

    /// `privileged: true` IS A FIELD, AND THE PARSER DOES NOT DECIDE IT.
    ///
    /// Whether kern gives it depends on something the parser cannot see: whether the OPERATOR
    /// granted it. The sentence this replaces claimed there was "no kern equivalent (rootless)",
    /// which is wrong twice - `kern box --privileged --cap-add ALL` is the equivalent a rootless
    /// runtime can give, and it is not the file's to take.
    #[test]
    fn privileged_is_recorded_for_the_operator_to_decide() {
        let b = |v: &str| {
            parse(&format!(
                "services:\n  a:\n    image: alpine\n    privileged: {v}\n"
            ))
            .expect("parses")
            .remove(0)
        };
        assert!(b("true").privileged);
        assert!(!b("false").privileged);
        // Absent means absent, which is the control that makes the two above mean something.
        let none = parse("services:\n  a:\n    image: alpine\n")
            .expect("parses")
            .remove(0);
        assert!(!none.privileged);

        // THE FLAGS IT BECOMES, and both are needed: Docker's one key is two things here, every
        // capability the box's own user namespace can hold and the relaxed seccomp a nested runtime
        // needs. MEASURED end to end: `CapEff` goes from 00000110bd84efff to 000001ffffffffff, and
        // `Seccomp` stays 2 in both, because kern never runs a box without a filter.
        let mut cmd = std::process::Command::new("kern");
        b("true").push_box_flags(&mut cmd);
        let argv: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(argv.iter().any(|a| a == "--privileged"), "{argv:?}");
        assert!(
            argv.windows(2).any(|w| w == ["--cap-add", "ALL"]),
            "{argv:?}"
        );
        // And a service that never asked sends neither.
        let mut cmd = std::process::Command::new("kern");
        b("false").push_box_flags(&mut cmd);
        let argv: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!argv.iter().any(|a| a == "--privileged"), "{argv:?}");
    }

    /// `ipv4_address:` IS READ, ONE PER NETWORK, AND ONLY IF IT IS AN ADDRESS.
    ///
    /// A service on two networks has two addresses and keeping the first would drop a peer's route
    /// with nothing said. A value that is not an IPv4 literal is not carried at all: it would reach
    /// `kern box --ip` and fail there, where nothing can point back at the key it came from.
    #[test]
    fn ipv4_address_is_collected_per_network_and_validated() {
        let one = parse(
            "services:\n  a:\n    image: alpine\n    networks:\n      net:\n        \
             ipv4_address: 172.28.1.10\n",
        )
        .expect("parses");
        assert_eq!(one[0].net_ipv4, vec!["172.28.1.10".to_string()]);

        let two = parse(
            "services:\n  a:\n    image: alpine\n    networks:\n      front:\n        \
             ipv4_address: 172.28.1.10\n      back:\n        ipv4_address: 10.5.0.7\n",
        )
        .expect("parses");
        assert_eq!(
            two[0].net_ipv4,
            vec!["172.28.1.10".to_string(), "10.5.0.7".to_string()],
            "a service on two networks keeps both addresses, in file order"
        );

        // Not an address: dropped here rather than carried to a flag that cannot name the key.
        for bad in ["172.28.1.999", "not-an-ip", "", "2001:db8::1"] {
            let b = parse(&format!(
                "services:\n  a:\n    image: alpine\n    networks:\n      net:\n        \
                 ipv4_address: {bad}\n"
            ))
            .expect("parses");
            assert!(b[0].net_ipv4.is_empty(), "{bad:?} must not be carried");
        }
        // THE CONTROL: a service with no such key carries nothing, so the assertions above are
        // about the key and not about the parser filling something in.
        let none =
            parse("services:\n  a:\n    image: alpine\n    networks: [net]\n").expect("parses");
        assert!(none[0].net_ipv4.is_empty());
    }

    /// THE `ipv4_address:` SENTENCE IS HONOURED IN ONE WIRING AND HALF-HONOURED IN THE OTHER.
    ///
    /// In one namespace every address lands on the one loopback and a peer that hard-codes it
    /// reaches the service. With a namespace per service a box claims only its own, so the service
    /// answers there and a PEER does not reach it. Calling both "applied" would put the file back in
    /// the position this work exists to remove.
    #[test]
    fn the_ipv4_sentence_promises_a_peer_route_only_where_there_is_one() {
        let pairs = vec![("db".to_string(), "172.28.1.10".to_string())];
        let pod = net_ipv4_note(crate::StackNet::Pod, &pairs).expect("owed");
        let per = net_ipv4_note(crate::StackNet::PerService, &pairs).expect("owed");
        assert!(pod.contains("is applied here"), "{pod}");
        assert!(
            pod.contains("reaches the service"),
            "the pod sentence must promise the peer route it delivers: {pod}"
        );
        assert!(per.contains("is claimed only where"), "{per}");
        assert!(
            per.contains("still has no route to it"),
            "the per-service sentence must say the peer route is NOT there: {per}"
        );
        assert!(
            !per.contains("is applied here"),
            "and must not claim the key is applied: {per}"
        );
        for s in [&pod, &per] {
            assert!(s.contains("db at 172.28.1.10"), "{s}");
        }
        assert_eq!(net_ipv4_note(crate::StackNet::Pod, &[]), None);
        assert_eq!(net_ipv4_note(crate::StackNet::Undecided, &pairs), None);
    }

    /// THE SENTENCE SAYS WHAT EACH WIRING GIVES, and both now give the key.
    ///
    /// It used to say opposite things, because a per-service wiring did not honour the key: the
    /// client of a VPN container got a namespace and a route of its own. A box now JOINS the named
    /// service's namespace in every wiring, so the per-service sentence must say the traffic DOES go
    /// through the service it names, and must not keep the old warning that it does not.
    #[test]
    fn the_net_share_sentence_says_what_each_wiring_gives() {
        let pairs = vec![("client".to_string(), "vpn".to_string())];
        let pod = net_share_note(crate::StackNet::Pod, &pairs).expect("a pod stack is owed one");
        let per = net_share_note(crate::StackNet::PerService, &pairs)
            .expect("a per-service stack is owed one");
        for s in [&pod, &per] {
            assert!(s.contains("is satisfied here"), "the key is honoured: {s}");
            assert!(
                !s.contains("does NOT pass through"),
                "the old warning is gone: {s}"
            );
        }
        assert!(
            per.contains("JOINS the network namespace") && per.contains("stays behind it"),
            "the per-service sentence says the service joins, and where the traffic goes: {per}"
        );
        // Both name the pair, so a reader knows which services the sentence is about.
        for s in [&pod, &per] {
            assert!(s.contains("client -> vpn"), "{s}");
        }
        // Nothing to say when nothing asked, and nothing to say before the wiring is settled.
        assert_eq!(net_share_note(crate::StackNet::Pod, &[]), None);
        assert_eq!(net_share_note(crate::StackNet::Undecided, &pairs), None);
    }

    /// `shm_size:` IS FORWARDED NOW, AND THE OLD REASONING WAS RIGHT ABOUT THE WRONG DIRECTION.
    ///
    /// kern mounts `/dev/shm` unsized and charges it to the box's memory cgroup, so for a file
    /// asking for LESS than that bound a fixed size would be moot - and reintroducing Docker's 64 MB
    /// default is the footgun that breaks Postgres under load. Real files ask for MORE: measured on a
    /// neutral corpus of 259 compose files, the two that set the key ask for `1g` and `8GB`, both
    /// above kern's 512 MiB default memory cap, so the file asked for more shared memory than the box
    /// had and silently got less. Verified inside a box after the change: `shm_size: 1g` gives
    /// `/dev/shm` 1.0G.
    #[test]
    fn shm_size_reaches_the_box_instead_of_being_dropped() {
        let src = "services:\n  a:\n    image: alpine\n    shm_size: 1g\n";
        let b = parse(src).expect("parses").remove(0);
        assert_eq!(b.shm_size.as_deref(), Some("1g"));

        // A file that says nothing keeps kern's own behaviour: `/dev/shm` bounded by the memory
        // cgroup, with no fixed default to be surprised by.
        let plain = parse("services:\n  a:\n    image: alpine\n")
            .expect("parses")
            .remove(0);
        assert_eq!(plain.shm_size, None);
    }

    /// `${VAR:?err}` EXISTS TO STOP THE FILE BEING RENDERED, and kern substituted the empty string.
    ///
    /// MEASURED on the neutral corpus: five files use it and every one of them is a credential, so
    /// the old behaviour started a database with a blank password from a file whose author wrote the
    /// one construct that prevents exactly that.
    /// A STRING `command:` IS AN ARGV, NOT A SHELL LINE, and this is where Compose deliberately
    /// differs from a Dockerfile. The specification says the shell-form syntax "does not implicitly
    /// run in the context of the SHELL instruction" and tells the author to write `/bin/sh -c` when
    /// they want one.
    ///
    /// MEASURED: kern wrapped the string as `sh -c "<string>"`, so Docker's own `awesome-compose`
    /// WordPress sample (`command: '--default-authentication-plugin=…'` on `mariadb`) started `sh`
    /// with that string as an OPTION and the database died every time with
    /// `sh: 0: Illegal option --`. After the change the box runs
    /// `docker-entrypoint.sh --default-authentication-plugin=…` and MariaDB reports ready.
    /// A SECRET ONLY ROOT CAN READ IS UNREADABLE TO MOST DATABASE IMAGES.
    ///
    /// The Compose Specification says a service secret has "world-readable permissions (mode
    /// `0444`)"; kern wrote every secret `0400` into a `0700` directory. MEASURED on Docker's own
    /// `nginx-golang-postgres` sample, whose `db` declares `user: postgres`: the entrypoint died with
    /// `/run/secrets/db-password: Permission denied` on every start, the database never came up, and
    /// the `service_healthy` gate its backend waits on timed out after 120 s. With the mode fixed the
    /// same file comes up and the proxy answers 200 with rows from the database.
    /// A KEY KERN READS AND DOES NOT APPLY MUST BE NAMED.
    ///
    /// `target:`, `uid:` and `gid:` each change where the secret lands or who may read it, and kern
    /// honours none of them: it delivers every secret at `/run/secrets/<source>` owned by box root.
    /// Left silent, a service that opens the path `target:` names fails inside its own code with an
    /// error pointing nowhere near the mount - the exact shape this branch exists to remove.
    ///
    /// NAMED RATHER THAN IMPLEMENTED because none of the three appears once in 259 real compose
    /// files nor in Docker's own samples; see `UNHONOURED_SECRET_KEYS`.
    #[test]
    fn the_secret_keys_kern_does_not_apply_are_named_and_the_rest_stay_quiet() {
        let note = |y: &str| {
            let (_, _, un) = secret_refs(
                super::build_tree(&super::lex(y).unwrap())
                    .unwrap()
                    .child("x")
                    .unwrap(),
            );
            unhonoured_secret_note(&un)
        };
        // Short form and a long form using only what kern honours: nothing to say.
        assert_eq!(note("x:\n  - pw\n"), None);
        assert_eq!(note("x:\n  - source: pw\n    mode: 0400\n"), None);

        // Each unhonoured key on its own is named, and only itself.
        for (yaml, key, quiet) in [
            (
                "x:\n  - source: pw\n    target: /etc/pw\n",
                "`target`",
                "`uid`",
            ),
            (
                "x:\n  - source: pw\n    uid: \"1500\"\n",
                "`uid`",
                "`target`",
            ),
            (
                "x:\n  - source: pw\n    gid: \"1500\"\n",
                "`gid`",
                "`target`",
            ),
        ] {
            let n = note(yaml).unwrap_or_else(|| panic!("must be named: {yaml}"));
            assert!(n.contains(key), "must name {key}: {n}");
            assert!(!n.contains(quiet), "must NOT name {quiet}: {n}");
        }

        // All three at once: named in the specification's order, once each even across entries.
        let n = note("x:\n  - source: pw\n    target: /etc/pw\n    uid: \"1\"\n    gid: \"2\"\n  - source: other\n    uid: \"3\"\n")
            .expect("three keys must be named");
        assert!(
            n.contains("`target`, `uid`, `gid`"),
            "the specification's order, no repeats: {n}"
        );
    }

    #[test]
    fn a_service_secret_carries_the_specifications_mode_and_a_declared_one_wins() {
        let mode = |y: &str| parse(y).unwrap().into_iter().next().unwrap().secret_mode;
        let base = "services:\n  db:\n    image: alpine\n    secrets:";
        let tail = "\nsecrets:\n  pw:\n    file: ./p.txt\n  other:\n    file: ./o.txt\n";

        // Short form: the file declares no mode, so the SPEC's default applies. `None` here, and the
        // driver turns it into `SPEC_SECRET_MODE` at the one place that builds the command line.
        assert_eq!(mode(&format!("{base} [\"pw\"]{tail}")), None);
        // Long form with a mode: honoured VERBATIM. A leading `0` is kept because the value is read
        // back with `from_str_radix(.., 8)`, where `0440` and `440` are the same number - stripping
        // it would be a rewrite with no reader.
        assert_eq!(
            mode(&format!("{base} [{{source: pw, mode: 0440}}]{tail}")),
            Some("0440".to_string())
        );
        assert_eq!(
            mode(&format!("{base} [{{source: pw, mode: 0o400}}]{tail}")),
            Some("400".to_string())
        );
        // Two secrets asking for the SAME mode is not a conflict.
        assert_eq!(
            mode(&format!(
                "{base} [{{source: pw, mode: 0440}}, {{source: other, mode: 0440}}]{tail}"
            )),
            Some("0440".to_string())
        );

        // TWO DIFFERENT MODES ARE REFUSED, not silently resolved. kern carries one mode per box, and
        // picking one of two would give a secret a permission the file did not ask for.
        let err = parse(&format!(
            "{base} [{{source: pw, mode: 0400}}, {{source: other, mode: 0444}}]{tail}"
        ))
        .expect_err("two different modes for one service must be refused");
        assert!(
            err.contains("different"),
            "must say what the conflict is: {err}"
        );
        assert!(
            err.contains("400") && err.contains("444"),
            "and name both: {err}"
        );
    }

    #[test]
    fn a_string_command_is_split_into_an_argv_and_never_wrapped_in_a_shell() {
        let cmd = |y: &str| parse(y).unwrap().into_iter().next().unwrap().command;
        let svc = |c: &str| format!("services:\n  a:\n    image: alpine\n    command: {c}\n");

        // THE CASE THAT WAS BROKEN: an argument that begins with `-`.
        assert_eq!(
            cmd(&svc(
                "'--default-authentication-plugin=mysql_native_password'"
            )),
            ["--default-authentication-plugin=mysql_native_password"]
        );
        // No shell anywhere in the result: that is the whole claim.
        assert!(!cmd(&svc("'mysqld --skip-name-resolve'")).contains(&"sh".to_string()));
        assert_eq!(
            cmd(&svc("'mysqld --skip-name-resolve'")),
            ["mysqld", "--skip-name-resolve"]
        );

        // A FILE THAT ASKS FOR A SHELL STILL GETS ONE, because it writes the shell itself - which is
        // what the specification tells the author to do, and what most real files already do. The
        // quoted string must arrive as ONE argument with its `&&` intact.
        assert_eq!(
            cmd(&svc("'sh -c \"npm ci && npm run dev\"'")),
            ["sh", "-c", "npm ci && npm run dev"]
        );
        // Single quotes group too, and a quoted empty string is still an argument: dropping it would
        // shift every argument after it by one position.
        assert_eq!(cmd(&svc("\"a 'b c' '' d\"")), ["a", "b c", "", "d"]);
        // A backslash escapes outside quotes.
        assert_eq!(cmd(&svc("'a b\\ c'")), ["a", "b c"]);
        // Runs of whitespace separate, and never produce empty arguments.
        assert_eq!(cmd(&svc("'  a   b  '")), ["a", "b"]);

        // The list forms are untouched: they were always an argv.
        assert_eq!(
            cmd("services:\n  a:\n    image: alpine\n    command: [\"a\", \"b c\"]\n"),
            ["a", "b c"]
        );
        assert_eq!(
            cmd("services:\n  a:\n    image: alpine\n    command:\n      - a\n      - b c\n"),
            ["a", "b c"]
        );
    }

    /// THE BACKSLASH MEANS THREE DIFFERENT THINGS, and collapsing them to one TRUNCATED commands.
    ///
    /// Reproduced from a Hatchet dashboard service whose script ends `nginx -g 'daemon off;'` after
    /// an `echo \"…\"`. Inside a quoted string there was no backslash case at all, so `\"` ENDED the
    /// string instead of escaping a quote inside it: everything from there on was split on
    /// whitespace and arrived as positional parameters of `sh` rather than as part of its `-c`
    /// script. MEASURED on a real box before the fix - the service printed `A`, printed `B`, exited
    /// 0, and never reached the `nginx` that is the point of the service.
    ///
    /// Each case below is one line of POSIX 2.2.1-2.2.3, and every one of them is a case a compose
    /// file in the wild actually writes.
    #[test]
    fn a_backslash_follows_posix_in_each_quoting_context() {
        // THE REPORTED SHAPE, written the way the file writes it: a folded scalar carrying `\"`.
        // The whole script must arrive as ONE argument, quotes restored.
        let cmd = |y: &str| parse(y).unwrap().into_iter().next().unwrap().command;
        assert_eq!(
            cmd("services:\n  a:\n    image: alpine\n    command: >\n      sh -c \"echo A; echo \\\"B C\\\"; echo D\"\n"),
            ["sh", "-c", "echo A; echo \"B C\"; echo D"]
        );

        // DOUBLE QUOTES: the four escapable characters, and nothing else.
        assert_eq!(split_argv(r#""a \"b\" c""#), [r#"a "b" c"#]);
        assert_eq!(split_argv(r#""a \\ b""#), [r"a \ b"]);
        assert_eq!(split_argv(r#""a \$b""#), ["a $b"]);
        assert_eq!(split_argv("\"a \\`b\""), ["a `b"]);
        // A BACKSLASH BEFORE ANYTHING ELSE IS DATA, and this is the half that a "backslash always
        // escapes" rule gets wrong in the other direction: a Windows path and a literal `\n` must
        // survive a double-quoted argument intact.
        assert_eq!(split_argv(r#""C:\path\to\file""#), [r"C:\path\to\file"]);
        assert_eq!(split_argv(r#""line\nfeed""#), [r"line\nfeed"]);
        // A backslash at the very end of an unterminated quote is data, not a panic and not a drop.
        assert_eq!(split_argv("\"a \\"), ["a \\"]);
        // Line continuation inside double quotes: both characters vanish, no word is delimited.
        assert_eq!(split_argv("\"a \\\nb\""), ["a b"]);

        // SINGLE QUOTES: nothing is special, the backslash included. `'daemon off;'` is the shape
        // that matters, and `'a\"b'` must keep both the backslash and the quote.
        assert_eq!(
            split_argv(r#"nginx -g 'daemon off;'"#),
            ["nginx", "-g", "daemon off;"]
        );
        assert_eq!(split_argv(r#"'a\"b'"#), [r#"a\"b"#]);
        assert_eq!(split_argv(r"'a\b'"), [r"a\b"]);

        // UNQUOTED: the backslash escapes the next character, whatever it is, and a backslash
        // before a newline is a line continuation that joins the two halves into ONE word.
        assert_eq!(split_argv(r"a\ b"), ["a b"]);
        assert_eq!(split_argv(r#"a\"b"#), [r#"a"b"#]);
        assert_eq!(split_argv("ab\\\ncd"), ["abcd"]);
        // A continuation that starts a word must not fabricate an empty argument.
        assert_eq!(split_argv("\\\n"), Vec::<String>::new());
        // A trailing unquoted backslash is a literal backslash, and its own word if it stands
        // alone. This assertion said the opposite until /bin/sh was asked.
        assert_eq!(split_argv("a \\"), ["a", "\\"]);
        assert_eq!(split_argv(r"C:\dir\"), [r"C:dir\"]);

        // THE THREE CONTEXTS IN ONE STRING, which is what the reported file is.
        assert_eq!(
            split_argv(r#"sh -c "echo \"x\"; nginx -g 'daemon off;'""#),
            ["sh", "-c", r#"echo "x"; nginx -g 'daemon off;'"#]
        );
    }

    /// TOTALITY AND A ROUND TRIP, because a hand-written table only proves the cases someone thought
    /// of, and the case nobody thought of is the one that shipped.
    ///
    /// Two properties, neither of which any single assertion above implies:
    ///
    ///  * the splitter TERMINATES AND NEVER PANICS on every string of length 6 over the alphabet
    ///    that decides its control flow (`\`, `"`, `'`, space, newline, a letter) - 46656 inputs,
    ///  * anything POSIX quoting can express SURVIVES A ROUND TRIP, for the cases listed here.
    ///
    /// WHAT THIS DOES NOT DO, because the loop's assertion is weaker than its input space and a
    /// reader counting 46656 will over-read it: the exhaustive part checks totality, not meaning. A
    /// splitter that answered with one giant argument for every input would pass it. The round trip
    /// is a real oracle but only over the cases written below. The whole space is put to an oracle
    /// in [`split_argv_agrees_with_the_real_shell`], which is where a wrong SPLIT is caught.
    #[test]
    fn split_argv_is_total_and_round_trips_posix_quoting() {
        let alphabet = ['\\', '"', '\'', ' ', '\n', 'a'];
        let n = alphabet.len();
        let mut buf = String::with_capacity(6);
        for i in 0..n.pow(6) {
            buf.clear();
            let mut x = i;
            for _ in 0..6 {
                buf.push(alphabet[x % n]);
                x /= n;
            }
            // No panic, and no argument can outnumber the characters that could have separated them.
            let out = split_argv(&buf);
            assert!(out.len() <= buf.len(), "impossible argv width for {buf:?}");
        }

        // POSIX single-quoting: `'` ends the literal, so an embedded `'` is written `'\''`. Nothing
        // else inside is special, which is exactly the rule the splitter implements for that context.
        let quote = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
        let cases: Vec<Vec<String>> = vec![
            vec!["sh".into(), "-c".into(), "echo \"B C\"; sleep 1".into()],
            vec![r"C:\path\to\file".into(), r"back\slash".into()],
            vec!["it's".into(), "\"quoted\"".into(), "both'\"mixed".into()],
            vec!["".into(), "after an empty one".into()],
            vec!["multi\nline".into(), "tab\there".into()],
            vec!["accentata è".into(), "日本語 argument".into()],
            vec![r#"nginx -g 'daemon off;'"#.into()],
            vec![r"$HOME".into(), "`cmd`".into(), r"\$escaped".into()],
        ];
        // POSIX double-quoting: the backslash escapes exactly these four, and the order matters -
        // backslashes are doubled FIRST, or the escapes added after would be escaped in turn. This
        // is the context the defect lived in, so the round trip here exercises the fixed path
        // against a rule written independently of it.
        let quote_dq = |s: &str| {
            let mut out = String::with_capacity(s.len() + 2);
            out.push('"');
            for c in s.chars() {
                if matches!(c, '\\' | '"' | '$' | '`') {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push('"');
            out
        };
        for args in cases {
            for q in [&quote as &dyn Fn(&str) -> String, &quote_dq] {
                let line = args.iter().map(|a| q(a)).collect::<Vec<_>>().join(" ");
                assert_eq!(
                    split_argv(&line),
                    args,
                    "round trip lost something for {line:?}"
                );
            }
        }
    }

    /// THE WHOLE SHORT-INPUT SPACE, PUT TO `/bin/sh` ITSELF.
    ///
    /// The exhaustive loop above asserts totality, and totality is not meaning: it cannot tell a
    /// correct split from a wrong one. This asks the only authority there is. For every string of
    /// length 6 over the alphabet that drives the scanner, the shell is made to print the words IT
    /// would produce, and `split_argv` must produce the same ones.
    ///
    /// THE ALPHABET IS WHY THE SHELL IS AN EXACT ORACLE HERE. It holds no `$` and no backtick, so
    /// `printf '%s\0' <input>` performs quote removal and field splitting and NOTHING ELSE: no
    /// parameter expansion, no command substitution, no globbing (the alphabet has no `*?[`). What
    /// comes back is the split, not the split plus an expansion kern deliberately does not do.
    ///
    /// AND WHY IT CARRIES A TAB WHERE THE SCANNER SEES A NEWLINE. A bare newline TERMINATES the
    /// command inside `eval`, so the shell answers about two commands while kern is being asked
    /// about one argument list: the disagreement that produces is the oracle's, not the splitter's.
    /// The difference is real and deliberate - a newline separates COMMANDS for a shell and WORDS
    /// for kern, which does not run one - so it is stated here rather than measured wrongly. Tab
    /// drives the same whitespace branch. The two newline rules that are genuinely kern's, the
    /// `\<newline>` continuations inside and outside double quotes, keep their own assertions
    /// above, where the expected value is written out instead of being asked of a shell that would
    /// answer a different question.
    ///
    /// EACH CASE RUNS IN A SUBSHELL because an unterminated quote is a SYNTAX error, and a syntax
    /// error inside `eval` terminates a non-interactive shell: without the subshell the first
    /// malformed input of 46656 kills the run and the remaining 46000 report nothing. Those inputs
    /// are counted and skipped rather than compared - a compose file with an unterminated quote is
    /// malformed, and what kern does with one is a separate decision from how it splits a valid one.
    ///
    /// THE COUNT IS ASSERTED, so an oracle that silently degrades cannot pass. If the marker
    /// protocol broke, or the shell rejected everything, the comparison count would collapse and
    /// this would go red rather than green-and-empty, which is the failure this test exists to
    /// avoid in the first place.
    #[test]
    fn split_argv_agrees_with_the_real_shell() {
        const N: usize = 6;
        let alphabet = ['\\', '"', '\'', ' ', '\t', 'a'];
        let mut inputs: Vec<String> = Vec::with_capacity(alphabet.len().pow(N as u32));
        for i in 0..alphabet.len().pow(N as u32) {
            let mut x = i;
            let mut s = String::with_capacity(N);
            for _ in 0..N {
                s.push(alphabet[x % alphabet.len()]);
                x /= alphabet.len();
            }
            inputs.push(s);
        }

        // `E` cannot collide with a word the shell emits: the alphabet has no `E`.
        // `set --` AND A LOOP, NOT A BARE `printf`. `printf '%s\0'` with no arguments still applies
        // its format once and emits one empty word, so an input of pure whitespace came back as one
        // argument where the shell in fact produced none. The shell does the splitting into its own
        // positional parameters and the loop reports them, which is silent when there are none.
        let script = r#"for s in "$@"; do ( eval "set -- $s" 2>/dev/null && for a in "$@"; do printf '%s\000' "$a"; done ) 2>/dev/null || printf E; printf '\036'; done"#;
        let out = match std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .arg("sh")
            .args(&inputs)
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                // A host without /bin/sh says so, instead of reporting a green it did not earn.
                println!("skipped: cannot run /bin/sh as an oracle: {e}");
                return;
            }
        };
        let records: Vec<&[u8]> = out.stdout.split(|b| *b == 0x1e).collect();
        assert_eq!(
            records.len() - 1,
            inputs.len(),
            "the oracle answered for {} inputs, not {}: the record protocol is broken, and a \
             comparison that cannot see its subject must not report a pass",
            records.len() - 1,
            inputs.len()
        );

        let (mut compared, mut refused) = (0usize, 0usize);
        for (input, rec) in inputs.iter().zip(records) {
            if rec == b"E" {
                refused += 1;
                // Still must not panic, which is the totality property, here on the same space.
                let _ = split_argv(input);
                continue;
            }
            // Every word is NUL-TERMINATED, not NUL-separated, so the split always ends in one
            // empty element that is punctuation rather than a word. Dropping exactly that last
            // element is what keeps a genuinely EMPTY argument (`''` is one word, not none)
            // distinguishable from a record carrying no words at all.
            let mut want: Vec<&[u8]> = rec.split(|b| *b == 0).collect();
            want.pop();
            // COMPARED AS BYTES. Decoding the shell's words with `from_utf8_lossy` first would let
            // two DIFFERENT byte sequences meet at the same replacement character and agree, which
            // is unreachable while this alphabet is ASCII and would stop being unreachable the
            // moment somebody widened it - a green earned by the comparison rather than by the
            // splitter. The alphabet is the only thing keeping that latent, so the comparison does
            // not lean on it.
            let got = split_argv(input);
            let got_bytes: Vec<&[u8]> = got.iter().map(|w| w.as_bytes()).collect();
            assert_eq!(
                got_bytes, want,
                "kern and /bin/sh disagree about {input:?} (kern said {got:?})"
            );
            compared += 1;
        }
        // Measured on this alphabet: the shell accepts 16222 of the 46656 and rejects the rest as
        // unterminated quotes. The floor is deliberately below that and deliberately not zero.
        assert!(
            compared > 15000,
            "only {compared} inputs reached a comparison ({refused} refused by the shell): the \
             oracle degraded, and a test that compares nothing passes for the wrong reason"
        );
    }

    /// A STRING `entrypoint:` DOES NOT DROP `command`, and it used to.
    ///
    /// That rule belongs to Dockerfiles, where `ENTRYPOINT some string` becomes `/bin/sh -c "…"` and
    /// has nowhere to put arguments. The Compose Specification says its own string form does not run
    /// in a shell, so the premise is absent and so is the consequence. kern cleared the command and
    /// warned, which silently discarded arguments the file asked for.
    #[test]
    fn a_string_entrypoint_keeps_the_command_and_appends_to_it() {
        let b = parse(
            "services:\n  a:\n    image: alpine\n    entrypoint: /entry.sh --flag\n    command: run --fast\n",
        )
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
        assert_eq!(
            b.entrypoint.as_deref(),
            Some(&["/entry.sh".to_string(), "--flag".to_string()][..])
        );
        assert_eq!(b.command, ["run", "--fast"]);

        // A list entrypoint behaves identically, which is the point: there is now ONE rule.
        let b = parse(
            "services:\n  a:\n    image: alpine\n    entrypoint: [\"/entry.sh\"]\n    command: run\n",
        )
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
        assert_eq!(
            b.entrypoint.as_deref(),
            Some(&["/entry.sh".to_string()][..])
        );
        assert_eq!(b.command, ["run"]);
    }

    #[test]
    fn a_required_variable_with_no_value_refuses_the_file() {
        let y = "services:\n  db:\n    image: alpine\n    environment:\n      - PW=${KERN_T_PW:?set KERN_T_PW}\n";
        let err = parse(y).expect_err("a required variable with no value must refuse");
        assert!(err.contains("KERN_T_PW"), "must name the variable: {err}");
        assert!(
            err.contains("set KERN_T_PW"),
            "and the file's own message: {err}"
        );

        // POSITIVE CONTROL: with a value the same file parses. Without this the assertion above
        // would hold for a build that refuses every file.
        // SAFETY: single-threaded test, and the variable is namespaced to this test.
        unsafe { std::env::set_var("KERN_T_PW", "s3cret") };
        assert!(
            parse(y).is_ok(),
            "the same file must parse once the value exists"
        );
        unsafe { std::env::remove_var("KERN_T_PW") };

        // EVERY missing variable, not just the first: a reader with three unset secrets should not
        // have to rerun three times to learn their names.
        let two = "services:\n  db:\n    image: alpine\n    environment:\n      - A=${KERN_T_A:?need A}\n      - B=${KERN_T_B:?need B}\n";
        let err = parse(two).expect_err("both are missing");
        assert!(
            err.contains("KERN_T_A") && err.contains("KERN_T_B"),
            "both names: {err}"
        );

        // THE COLLECTOR MUST NOT BLEED INTO THE NEXT DOCUMENT. A parse that fails leaves entries
        // behind unless they are cleared on entry, and the next file would be refused for a variable
        // it never mentions.
        let clean = "services:\n  db:\n    image: alpine\n";
        assert!(
            parse(clean).is_ok(),
            "a file mentioning no variable must parse after one that failed"
        );

        // `${VAR-default}` and `${VAR:-default}` are NOT this form and must keep working: only `?`
        // is a refusal.
        let dflt = "services:\n  db:\n    image: alpine\n    environment:\n      - A=${KERN_T_UNSET:-fallback}\n";
        assert!(parse(dflt).is_ok(), "a defaulted variable is not required");
    }

    /// The long form's `bind:`/`volume:` sub-options are read: `create_host_path: false` marks the
    /// target for the existence check, a `subpath` and a propagation kern does not do are refused
    /// by name, and `rprivate` (what a box has) passes.
    #[test]
    fn long_form_bind_and_volume_options_are_read_not_ignored() {
        let svc = |opt: &str| {
            format!("services:\n  s:\n    image: alpine\n    volumes:\n      - type: bind\n        source: /srv/x\n        target: /d\n        {opt}\n")
        };
        let boxes = parse(&svc("bind:\n          create_host_path: false")).unwrap();
        assert_eq!(boxes[0].binds_must_exist, ["/d"]);
        assert!(
            parse(&svc("bind:\n          create_host_path: true")).unwrap()[0]
                .binds_must_exist
                .is_empty()
        );
        assert!(parse(&svc("bind:\n          propagation: rshared")).is_err());
        assert!(parse(&svc("bind:\n          propagation: rprivate")).is_ok());
        let sub = "services:\n  s:\n    image: alpine\n    volumes:\n      - type: volume\n        source: v\n        target: /d\n        volume:\n          subpath: a\nvolumes:\n  v: {}\n";
        assert!(
            parse(sub).is_err(),
            "a subpath is refused, not mounted as the whole volume"
        );
    }

    /// A volume the file names (`name:`, not external) is mounted by that name and is the project's
    /// own; one without keeps the key (scoped later by the driver). Docker: `app-explicit`.
    #[test]
    fn a_named_volume_is_mounted_by_its_name() {
        let y = "services:\n  s:\n    image: alpine\n    volumes: [\"data:/d\", \"plain:/p\"]\nvolumes:\n  data:\n    name: app-explicit\n  plain: {}\n";
        let boxes = parse(y).unwrap();
        assert!(
            boxes[0].volumes.contains(&"app-explicit:/d".to_string()),
            "{:?}",
            boxes[0].volumes
        );
        assert!(boxes[0].volumes.contains(&"plain:/p".to_string()));
        assert_eq!(boxes[0].named_volumes, ["app-explicit"]);
        assert!(boxes[0].external_volumes.is_empty());
        let bad = "services:\n  s:\n    image: alpine\n    volumes: [\"data:/d\"]\nvolumes:\n  data:\n    name: ../x\n";
        assert!(
            parse(bad).is_err(),
            "a name that is not a volume name is refused"
        );
    }

    #[test]
    fn an_external_volume_is_marked_on_every_service_that_mounts_it() {
        let y = "services:\n  db:\n    image: alpine\n    volumes: [\"pgdata:/var/lib/pg\", \"scratch:/tmp/s\"]\n  web:\n    image: alpine\n    volumes: [\"scratch:/tmp/s\"]\nvolumes:\n  pgdata:\n    external: true\n  scratch: {}\n";
        let boxes = parse(y).unwrap();
        // Only the one the file declared external. `scratch:` is kern's to create, and marking it
        // would turn an ordinary named volume into a refusal.
        assert_eq!(boxes[0].external_volumes, ["pgdata"]);
        assert!(boxes[1].external_volumes.is_empty());
        // The mount itself is untouched: it is an ordinary `-v` by the time the box sees it.
        assert!(boxes[0].volumes.contains(&"pgdata:/var/lib/pg".to_string()));
    }

    #[test]
    fn external_false_is_the_default_written_out_and_declares_nothing() {
        // `external: false` is what a generator emits for a volume it DOES own. Reading it as a
        // declaration would refuse a stack Docker starts, which is the opposite of this work.
        let y = "services:\n  db:\n    image: alpine\n    volumes: [\"d:/d\"]\nvolumes:\n  d:\n    external: false\n";
        let boxes = parse(y).unwrap();
        assert!(boxes[0].external_volumes.is_empty());
    }

    #[test]
    fn an_external_name_override_renames_the_mount_and_the_name_that_must_exist() {
        // `name:` points at a volume whose real name differs from the key services write. The check
        // and the mount have to be about the SAME string or kern verifies one volume and mounts
        // another. Both spellings: the modern sibling `name:` and the deprecated nested one.
        for y in [
            "services:\n  db:\n    image: alpine\n    volumes: [\"pgdata:/d\"]\nvolumes:\n  pgdata:\n    external: true\n    name: prod_pgdata\n",
            "services:\n  db:\n    image: alpine\n    volumes: [\"pgdata:/d\"]\nvolumes:\n  pgdata:\n    external:\n      name: prod_pgdata\n",
        ] {
            let boxes = parse(y).unwrap();
            assert_eq!(boxes[0].external_volumes, ["prod_pgdata"], "{y}");
            assert_eq!(boxes[0].volumes, ["prod_pgdata:/d"], "{y}");
        }
    }

    /// MEASURED HOLE, FOUND IN THIS SPRINT'S OWN SECURITY PASS: with `name: /var/tmp/x` the rewrite
    /// produced the `-v` source `/var/tmp/x`, kern's `-v` classifier read it as a HOST PATH, and the
    /// box bind-mounted that directory and read a file out of it. No capability was granted that the
    /// service's own `volumes:` list does not already have, but the request moved out of the line a
    /// reader looks at, and Docker refuses it outright (`name:` names a volume, never a path).
    #[test]
    fn an_external_name_that_is_not_a_volume_name_is_refused() {
        let file = |name: &str| {
            format!(
                "services:\n  db:\n    image: alpine\n    volumes: [\"v:/d\"]\nvolumes:\n  v:\n    external: true\n    name: {name}\n"
            )
        };
        // Absolute, relative and multi-component: each is a shape kern's `-v` classifier would read
        // as a path rather than a name, plus the two leading characters `valid_resource_name` bars.
        for bad in [
            "/var/tmp/x",
            "../../etc",
            "./x",
            "a/b",
            "..",
            "-lead",
            ".lead",
        ] {
            let err = parse(&file(bad)).expect_err(&format!("must be refused: {bad}"));
            assert!(
                err.contains("is not a volume name"),
                "and refused as a NAME problem, not something else: {bad} -> {err}"
            );
        }

        // POSITIVE CONTROL: an ordinary rename still works, and still renames. Without it the
        // assertions above would hold for a build that refuses every `name:`.
        let boxes = parse(&file("prod_pgdata")).expect("a real volume name is fine");
        assert_eq!(boxes[0].volumes, ["prod_pgdata:/d"]);
        assert_eq!(boxes[0].external_volumes, ["prod_pgdata"]);
    }

    #[test]
    fn a_top_level_volumes_block_below_services_is_still_read() {
        // The blocks are unordered in YAML, and collecting during the services loop would mark a
        // file written one way and miss the same file written the other.
        let below = "services:\n  db:\n    image: alpine\n    volumes: [\"v:/d\"]\nvolumes:\n  v:\n    external: true\n";
        let above = "volumes:\n  v:\n    external: true\nservices:\n  db:\n    image: alpine\n    volumes: [\"v:/d\"]\n";
        for y in [below, above] {
            assert_eq!(parse(y).unwrap()[0].external_volumes, ["v"], "{y}");
        }
    }

    #[test]
    fn a_volume_inherited_through_volumes_from_is_marked_too() {
        // `volumes_from` copies mounts into a box AFTER its own conversion, so a pass that ran
        // earlier would mark the source service and let the inheriting one through unchecked.
        let y = "services:\n  data:\n    image: alpine\n    volumes: [\"v:/d\"]\n  app:\n    image: alpine\n    volumes_from: [\"data\"]\nvolumes:\n  v:\n    external: true\n";
        let boxes = parse(y).unwrap();
        let app = boxes.iter().find(|b| b.name == "app").unwrap();
        assert_eq!(app.external_volumes, ["v"]);
    }

    /// A BARE PATH IS COMPOSE'S ANONYMOUS VOLUME, AND IT USED TO BE REFUSED OUTRIGHT.
    ///
    /// `volumes: ["/app/node_modules"]` is the commonest idiom in the Node ecosystem: it stops a bind
    /// mount of the project directory from hiding the `node_modules` the image built. MEASURED on a
    /// real repository (`alitarhinisv/Notes-FE`): the entry reached `kern box` unchanged and the box
    /// refused it with `bad -v '/app/node_modules' (expected src:dst[:ro])`, so a project that runs
    /// under Docker could not start at all.
    ///
    /// The name is DERIVED from the service and the path, not random, so the same service and path
    /// reuse the same volume across `up` - which is what Compose does with the id it remembers.
    #[test]
    fn a_bare_path_becomes_a_named_volume_and_every_other_shape_is_untouched() {
        // The anonymous form: a source is synthesised, the target is what the file wrote.
        let v = anonymous_volume("/app/node_modules", "web");
        let (src, dst) = v.split_once(':').expect("src:dst");
        assert_eq!(dst, "/app/node_modules");
        assert!(
            src.starts_with("anon-web-") && !src.contains('/'),
            "the synthesised source must be a volume NAME, not a path: {src}"
        );
        // Deterministic: the same service and path give the same volume, which is what makes it
        // survive a `down`/`up` the way Compose's remembered id does.
        assert_eq!(v, anonymous_volume("/app/node_modules", "web"));
        // And distinct per service and per path, or two services would share one volume.
        assert_ne!(v, anonymous_volume("/app/node_modules", "api"));
        assert_ne!(v, anonymous_volume("/app/.next", "web"));

        // Every shape that already names a source is returned byte-identical.
        for already in [
            ".:/app",
            "/h:/c",
            "/h:/c:ro",
            "named_vol:/data",
            "named_vol:/data:ro",
        ] {
            assert_eq!(anonymous_volume(already, "web"), already);
        }
        // A relative path with no colon is not the anonymous form (Compose requires an absolute
        // target), so it is left alone for the box to refuse with its own message.
        assert_eq!(anonymous_volume("data", "web"), "data");
    }

    /// `volumes_from:` COPIES, AND A COPY IS NEVER MORE PERMISSIVE THAN ITS SOURCE.
    ///
    /// Resolved after the whole file is parsed, because the named service may be defined BELOW the
    /// one that names it and a single-pass copy would inherit nothing while looking applied. The
    /// `:ro` suffix narrows every inherited entry, and an entry that was already read-only stays so:
    /// a copy that widened a mount would hand a service write access its source did not have.
    ///
    /// MEASURED end to end: the inheriting service saw both of its source's mounts and could write
    /// `/out`; the `:ro` one saw the same two and could not.
    #[test]
    fn volumes_from_copies_after_the_whole_file_and_never_widens_a_mount() {
        let svc = |src: &str| parse(src).expect("parses");

        // The source is defined BELOW the service that inherits it.
        let set = svc(
            "services:\n  user:\n    image: alpine\n    volumes_from: [data]\n  data:\n    image: alpine\n    volumes: [\"/h:/c\", \"/r:/ro:ro\"]\n",
        );
        let user = set.iter().find(|b| b.name == "user").expect("user");
        assert_eq!(
            user.volumes,
            vec!["/h:/c".to_string(), "/r:/ro:ro".to_string()]
        );

        // `:ro` narrows every entry, and does not double a suffix that is already there.
        let set = svc(
            "services:\n  data:\n    image: alpine\n    volumes: [\"/h:/c\", \"/r:/ro:ro\"]\n  user:\n    image: alpine\n    volumes_from: [\"data:ro\"]\n",
        );
        let user = set.iter().find(|b| b.name == "user").expect("user");
        assert_eq!(
            user.volumes,
            vec!["/h:/c:ro".to_string(), "/r:/ro:ro".to_string()]
        );

        // An entry the service already declares is not duplicated.
        let set = svc(
            "services:\n  data:\n    image: alpine\n    volumes: [\"/h:/c\"]\n  user:\n    image: alpine\n    volumes: [\"/h:/c\"]\n    volumes_from: [data]\n",
        );
        let user = set.iter().find(|b| b.name == "user").expect("user");
        assert_eq!(user.volumes, vec!["/h:/c".to_string()]);

        // A name that is not in the file inherits nothing rather than something arbitrary.
        let set = svc("services:\n  user:\n    image: alpine\n    volumes_from: [nosuch]\n");
        assert!(set[0].volumes.is_empty());
    }

    /// `platform:` IS EITHER ALREADY TRUE OR IMPOSSIBLE, and only the second is worth a sentence.
    ///
    /// kern runs the host's architecture and emulates nothing. A platform naming that architecture
    /// is what the box will be anyway, so warning about it would be noise on every ARM-targeted file
    /// running on ARM. One naming a different architecture cannot be honoured at all, and the failure
    /// it produces (the image pulls, then the workload will not exec) points nowhere near the line
    /// that caused it.
    #[test]
    fn a_platform_is_matched_against_this_machine_in_every_spelling() {
        let host = host_platform();
        let (os, arch) = host.split_once('/').expect("os/arch");

        // The three spellings a file may use, all of them this machine.
        assert!(platform_matches_host(arch), "bare arch: {arch}");
        assert!(platform_matches_host(&host), "os/arch: {host}");
        assert!(
            platform_matches_host(&format!("{host}/v8")),
            "a variant suffix is not a different platform"
        );

        // A different architecture, and a different OS with the right architecture.
        assert!(!platform_matches_host("s390x"));
        assert!(!platform_matches_host(&format!("{os}/s390x")));
        assert!(!platform_matches_host(&format!("windows/{arch}")));
        // Garbage is not this machine either.
        assert!(!platform_matches_host("a/b/c/d"));

        // And the spelling is Docker's, not Rust's: this is the whole reason for the mapping.
        if std::env::consts::ARCH == "x86_64" {
            assert_eq!(arch, "amd64");
        }
        if std::env::consts::ARCH == "aarch64" {
            assert_eq!(arch, "arm64");
        }
    }

    /// `memswap_limit` IS A TOTAL AND `memory.swap.max` IS NOT, so the translation is a subtraction.
    ///
    /// kern forwarded the value verbatim: a file asking for 256m of memory and 512m of memory-plus-
    /// swap got 256m of memory and 512m of SWAP, which is 768m in total, half again what it wrote.
    ///
    /// Every row below is a measurement on Docker 29.6.2, cgroup v2, not a reading of the docs:
    ///
    ///     --memory 256m                    -> swap.max 268435456   (kern deviates: 0, on purpose)
    ///     --memory 256m --memory-swap 512m -> swap.max 268435456
    ///     --memory 256m --memory-swap 256m -> swap.max 0
    ///     --memory 256m --memory-swap -1   -> swap.max max
    ///     --memory-swap without --memory   -> refused
    ///     --memory 512m --memory-swap 256m -> refused
    #[test]
    fn memswap_limit_is_converted_to_a_swap_allowance_and_its_two_nonsense_forms_are_refused() {
        let swap_of = |keys: &str| -> Option<String> {
            let y = format!("services:\n  a:\n    image: alpine\n{keys}");
            parse(&y).ok().and_then(|b| b.first()?.swap_max.clone())
        };
        // The subtraction: total minus memory is the allowance.
        assert_eq!(
            swap_of("    mem_limit: 256m\n    memswap_limit: 512m\n").as_deref(),
            Some("268435456")
        );
        // Equal means no swap at all, which is Docker's reading of the same pair.
        assert_eq!(
            swap_of("    mem_limit: 256m\n    memswap_limit: 256m\n").as_deref(),
            Some("0")
        );
        // `-1` is unlimited, and no byte count can say that.
        assert_eq!(
            swap_of("    mem_limit: 256m\n    memswap_limit: -1\n").as_deref(),
            Some("max")
        );
        // Without the key, kern leaves the allowance unset: the DELIBERATE deviation, so `mem_limit`
        // is the total it appears to be. Docker would allow swap equal to the memory limit.
        assert_eq!(swap_of("    mem_limit: 256m\n"), None);

        // THE TWO REFUSALS, each naming the Docker message it copies. A runtime that picks an
        // interpretation for either is inventing intent the file did not state.
        let err = |keys: &str| -> String {
            let y = format!("services:\n  a:\n    image: alpine\n{keys}");
            parse(&y).err().unwrap_or_default()
        };
        let no_mem = err("    memswap_limit: 512m\n");
        assert!(
            no_mem.contains("without a `mem_limit:`"),
            "a total with nothing to subtract from must be refused: {no_mem:?}"
        );
        let below = err("    mem_limit: 512m\n    memswap_limit: 256m\n");
        assert!(
            below.contains("below `mem_limit`"),
            "a total under the memory limit describes nothing: {below:?}"
        );
        // A value that is not a size at all is refused rather than read as zero.
        assert!(!err("    mem_limit: 256m\n    memswap_limit: banana\n").is_empty());
    }

    /// THE TABLE IS DOCKER'S, MEASURED, AND THE ONLY AUTHORITY HERE.
    ///
    /// `cpu_shares` is 2..=262144 with 1024 normal; `cpu.weight` is 1..=10000 with 100 normal. Two
    /// mappings looked obviously right and were both wrong, which is why this asserts ten points
    /// read off a real daemon instead of an invariant somebody reasoned to:
    ///
    /// * the ENDPOINT map (2 -> 1, 262144 -> 10000, linear between) put the DEFAULT at 39. Caught
    ///   inside a box: an ordinary service had well under half an ordinary slice.
    /// * the LINEAR map on 1024 fixed the default and missed everything else: 50 where Docker gives
    ///   59, 200 where it gives 174, 6400 where it gives 3023.
    /// * `1 + (shares - 2) * 9999 / 262142`, offered as "runc's formula" by two independent
    ///   later passes and remembered as such here, gives 20 for 512 and 39 for 1024. It was about to be
    ///   shipped on that recollection; the measurement below stopped it.
    ///
    /// Measured on Docker 29.6.2, cgroup v2, aarch64: one container per value, `cat cpu.weight`.
    #[test]
    fn docker_shares_reproduce_the_measured_docker_curve() {
        for (shares, weight) in [
            (2_u64, 1_u64),
            (8, 3),
            (100, 17),
            (256, 35),
            (512, 59),
            (1024, 100),
            (2048, 174),
            (8192, 532),
            (65536, 3023),
            (262_144, 10_000),
        ] {
            assert_eq!(
                docker_shares_to_cpu_weight(shares),
                weight,
                "cpu_shares {shares} must map to the weight Docker writes"
            );
        }
        // THE MIXED CASE IS THE ONE THAT BITES, because it is what real files do: one service sets
        // shares and its peer sets nothing. The ratio against the default 100 is what the kernel
        // arbitrates with, and the linear map made it 1:2 where Docker makes it nearly 1:5.
        assert_eq!(docker_shares_to_cpu_weight(512), 59);
        // Out-of-range input cannot produce an out-of-range weight, in either direction.
        for s in [0_u64, 1, u64::MAX, 999_999_999] {
            let w = docker_shares_to_cpu_weight(s);
            assert!((1..=10_000).contains(&w), "shares {s} gave weight {w}");
        }
    }

    /// `cpu_quota` + `cpu_period` ARE `--cpus` WRITTEN THE LONG WAY, and the two keys may appear in
    /// either order.
    ///
    /// cgroup v2 spells both as one `cpu.max` line, which kern already computes from `cpus`, so the
    /// pair is divided rather than given a second mechanism. A lone quota means Docker's default
    /// period (100000us); a lone period bounds nothing and is named instead of being applied to a
    /// quota that does not exist.
    #[test]
    fn the_cpu_quota_period_pair_becomes_cpus_in_either_order() {
        let cpus = |body: &str| {
            let src = format!("services:\n  a:\n    image: alpine\n{body}");
            parse(&src).expect("parses").remove(0).cpus
        };
        // Half a core, written both ways round.
        assert_eq!(
            cpus("    cpu_quota: 50000\n    cpu_period: 100000\n").as_deref(),
            Some("0.5")
        );
        assert_eq!(
            cpus("    cpu_period: 100000\n    cpu_quota: 50000\n").as_deref(),
            Some("0.5")
        );
        // A lone quota takes Docker's default period.
        assert_eq!(cpus("    cpu_quota: 200000\n").as_deref(), Some("2"));
        // A lone period bounds nothing.
        assert_eq!(cpus("    cpu_period: 100000\n"), None);
        // An explicit `cpus:` wins: a file that said the same thing twice gets the one a reader
        // believes.
        assert_eq!(
            cpus("    cpus: 1.5\n    cpu_quota: 50000\n").as_deref(),
            Some("1.5")
        );
    }

    /// THE `networks:` SENTENCE MUST MATCH WHAT THE RUN ACTUALLY DOES, AND THE TWO WIRINGS DO
    /// OPPOSITE THINGS.
    ///
    /// In a pod every service shares one namespace, so services on separate networks CAN reach each
    /// other and the key is dropped. Without a pod the relay graph follows the memberships, so they
    /// CANNOT. One sentence cannot be true in both, and a parser that guessed would be wrong half
    /// the time - which is the reason the mode is a parameter rather than an assumption.
    ///
    /// The `--no-pod` sentence has to carry the `default` rule too: an absent `networks:` key is the
    /// implicit network, so a service without one is separated FROM the services that name one, and
    /// that is the half people get wrong.
    #[test]
    fn the_networks_sentence_states_what_the_chosen_wiring_does() {
        assert!(
            NETWORKS_IGNORED.contains("CAN reach each other"),
            "in a pod the key is dropped: {NETWORKS_IGNORED}"
        );
        assert!(
            NETWORKS_SEGREGATED.contains("ENFORCED") && NETWORKS_SEGREGATED.contains("default"),
            "without a pod it is applied, and the default rule must be stated: {NETWORKS_SEGREGATED}"
        );
        // The two must never be the same string, and the pod one must not claim enforcement.
        assert_ne!(NETWORKS_IGNORED, NETWORKS_SEGREGATED);
        assert!(!NETWORKS_IGNORED.contains("ENFORCED"));
        assert!(!NETWORKS_SEGREGATED.contains("CAN reach each other"));

        // And the selector hands out the one that matches the wiring.
        assert_eq!(networks_note(crate::StackNet::Pod), Some(NETWORKS_IGNORED));
        assert_eq!(
            networks_note(crate::StackNet::PerService),
            Some(NETWORKS_SEGREGATED)
        );
        // The driver says it when the wiring is chosen from the file, so the parser must not.
        assert_eq!(networks_note(crate::StackNet::Undecided), None);
        assert_eq!(internal_note(crate::StackNet::Undecided, false), None);
        assert_eq!(internal_note(crate::StackNet::Undecided, true), None);
    }

    /// `internal: true` IS SATISFIED WITHOUT A POD, AND OVER-APPLIED, AND BOTH HALVES ARE SAID.
    ///
    /// MEASURED in both wirings with a TCP connect rather than a route table: a pod member reaches
    /// `1.1.1.1:443`, a `--no-pod` box holds only `lo` and the same connect is refused. So the key is
    /// honoured for the services that asked - and for the ones that did not, which the Compose
    /// Specification would not. A note that stated only the first half would leave a stack calling an
    /// external API
    /// failing with nothing pointing at the network.
    ///
    /// The service membership itself is parsed identically in both modes: only what kern SAYS about
    /// it changes, and this asserts that the parsed fact does not move with the sentence.
    #[test]
    fn the_internal_sentence_matches_the_wiring_and_the_membership_does_not_move() {
        assert!(
            INTERNAL_NOT_APPLIED.contains("stay open for every service"),
            "the pod sentence: {INTERNAL_NOT_APPLIED}"
        );
        assert!(
            INTERNAL_SATISFIED_BY_NO_POD.contains("ENFORCES it")
                && INTERNAL_SATISFIED_BY_NO_POD.contains("keep their egress"),
            "the per-service sentence must say the boundary is real AND that other services still \
             reach out, or it repeats the claim that was true only before per-box NATs existed: \
             {INTERNAL_SATISFIED_BY_NO_POD}"
        );
        assert!(
            INTERNAL_SATISFIED_BY_NO_POD.contains("restart:"),
            "and it must name the one service kern cannot give a NAT to: {INTERNAL_SATISFIED_BY_NO_POD}"
        );
        assert_ne!(INTERNAL_NOT_APPLIED, INTERNAL_SATISFIED_BY_NO_POD);

        // THE WHOLE TRUTH TABLE, because asserting the two strings said nothing about which one is
        // chosen: a mutation that emitted the pod sentence outside a pod left this test green until
        // the decision was pulled out of the `warn_once` call.
        assert_eq!(
            internal_note(crate::StackNet::Pod, true),
            None,
            "in a pod with every service confined the key is HONOURED, so there is nothing to say"
        );
        assert_eq!(
            internal_note(crate::StackNet::Pod, false),
            Some(INTERNAL_NOT_APPLIED)
        );
        assert_eq!(
            internal_note(crate::StackNet::PerService, false),
            Some(INTERNAL_SATISFIED_BY_NO_POD)
        );
        assert_eq!(
            internal_note(crate::StackNet::PerService, true),
            Some(INTERNAL_SATISFIED_BY_NO_POD),
            "without a pod the sentence does not depend on whether the file confined everything"
        );

        let src = "networks:\n  back:\n    internal: true\n  front: {}\nservices:\n  db:\n    image: alpine\n    networks: [back]\n  web:\n    image: alpine\n    networks: [front, back]\n";
        let pod = parse(src).expect("parses in a pod");
        let nopod = parse_no_pod(src).expect("parses without one");
        for set in [&pod, &nopod] {
            assert_eq!(set[0].networks, vec!["back".to_string()]);
            assert_eq!(
                set[1].networks,
                vec!["front".to_string(), "back".to_string()]
            );
        }
        // `db` is only on internal networks, `web` is not - so the stack is not internal-only, in
        // either wiring. The mode changes the sentence, never the fact.
        assert!(pod[0].only_internal_networks && !pod[1].only_internal_networks);
        assert_eq!(
            nopod[0].only_internal_networks,
            pod[0].only_internal_networks
        );
    }

    /// `devices:` REACHES THE WORKLOAD, AND `/dev/net/tun` TAKES A DIFFERENT ROUTE THAN THE REST.
    ///
    /// The tun node is 37 of the 83 `devices:` values in a 240-file corpus and is the one entry a
    /// plain bind cannot serve: creating the tunnel interface needs `CAP_NET_ADMIN` inside the box's
    /// network namespace, which kern keeps for `--tun` and for nothing else. A bind would hand over
    /// the node and leave the workload unable to use it.
    ///
    /// Docker's third field is a cgroup ACL kern does not have, so the only part of it with a kern
    /// equivalent is honoured: no `w` means a read-only bind. `rwm` and an absent field are the same
    /// request and must produce the same entry.
    /// THE THREE COUNTS DOCKER HAS, and kern refused two of them.
    ///
    /// MEASURED against `docker compose` v5.0.2 on a two-card host, the same reservation block:
    /// `count: -1` gave the container 2 cards, `count: 1` gave 1, `count: 0` gave 0 and ran. kern
    /// refused `-1` ("not a number of cards") and refused `0` through the FLAG's ambiguity rule, so
    /// two files that docker runs died here.
    ///
    /// `-1` is read by the grammar, where every other count is read; `0` is answered HERE, because
    /// the ambiguity that makes the flag refuse a bare `0` (docker's "no gpus" against this
    /// project's "card 0") does not exist in a key called `count`.
    /// THE WARNING FOR AN UNSET VARIABLE SURVIVES A SILENT PASS. `config` reads the tree with
    /// warnings off before the parse that speaks; the silent pass used to mark the sentence as said,
    /// so `${G13_NEVER_SET}` produced no warning at all, where Docker says "variable is not set".
    #[test]
    fn an_unset_variable_is_warned_after_a_silent_pass() {
        let text = "services:\n  a:\n    image: alpine\n    command: [\"sh\", \"-c\", \"echo ${G13_NEVER_SET_K7}\"]\n";
        let _ = take_warnings();
        let _ = document_val(text, &crate::DotEnv::default(), None, true);
        let _ = parse(text);
        let w = take_warnings();
        assert!(
            w.iter()
                .any(|m| m.contains("G13_NEVER_SET_K7") && m.contains("not set")),
            "no warning for the unset variable: {w:?}"
        );
    }

    #[test]
    fn the_counts_docker_accepts_are_the_counts_this_reads() {
        let res = |count: &str| {
            let _ = take_warnings();
            let text = format!(
                "services:\n  a:\n    image: alpine\n    deploy:\n      resources:\n        \
                 reservations:\n          devices:\n            - driver: nvidia\n              \
                 count: {count}\n              capabilities: [gpu]\n"
            );
            let spec = parse(&text)
                .ok()
                .and_then(|b| b.first().and_then(|x| x.gpus.clone()));
            (spec, take_warnings())
        };

        assert_eq!(
            res("-1").0.as_deref(),
            Some("-1"),
            "-1 must reach the grammar"
        );
        assert_eq!(res("1").0.as_deref(), Some("1"));
        assert_eq!(res("all").0.as_deref(), Some("all"));

        // ZERO IS NO CARD AND SAYS SO, in ONE sentence: returning "no GPU request here" instead
        // added the generic note on top, and that note claims nothing was read as a GPU request,
        // which is false for an entry that asked for zero of them.
        let (spec, w) = res("0");
        assert_eq!(spec, None, "count: 0 must not become a grant");
        assert_eq!(
            w.iter().filter(|x| x.contains("count: 0")).count(),
            1,
            "exactly one sentence about the zero: {w:?}"
        );
        assert!(
            !w.iter().any(|x| x.contains("nothing in it was read")),
            "the generic note contradicts the specific one: {w:?}"
        );
    }

    /// ANOTHER VENDOR'S DRIVER DOES NOT GET AN NVIDIA CARD, and a non-GPU reservation is still a
    /// non-GPU reservation.
    ///
    /// MEASURED 2026-11-12: `driver: amd` with `capabilities: [gpu]` handed the service
    /// `/dev/nvidia0`. A file that asked for ROCm hardware received NVIDIA hardware, which fails
    /// deeper inside the workload than a refusal ever would.
    ///
    /// BOTH DIRECTIONS, because the first fix broke the other one: refusing the vendor BEFORE the
    /// GPU test turned `driver: some-fpga, capabilities: [fpga]`, which is not a GPU request at
    /// all, into a message about GPU vendors and took away the note that says the service runs
    /// without its device.
    #[test]
    fn a_non_nvidia_driver_is_refused_and_a_non_gpu_reservation_keeps_its_note() {
        let res = |entry: &str| {
            let _ = take_warnings();
            let text = format!(
                "services:\n  a:\n    image: alpine\n    deploy:\n      resources:\n        \
                 reservations:\n          devices:\n{entry}"
            );
            let boxes = parse(&text);
            let spec = boxes
                .ok()
                .and_then(|b| b.first().and_then(|x| x.gpus.clone()));
            (spec, take_warnings())
        };

        // A GPU request naming another vendor: refused, with the vendor in the message.
        let (spec, w) = res(
            "            - driver: amd\n              count: 1\n              capabilities: [gpu]\n",
        );
        assert_eq!(
            spec, None,
            "an AMD request must not become a card: {spec:?}"
        );
        assert!(
            w.iter()
                .any(|x| x.contains("driver: amd") && x.contains("NVIDIA cards only")),
            "the refusal must name the vendor: {w:?}"
        );

        // NOT A GPU AT ALL: the old note, unchanged, and no vendor sentence.
        let (spec, w) = res(
            "            - driver: some-fpga\n              count: 1\n              \
             capabilities: [fpga]\n",
        );
        assert_eq!(spec, None);
        assert!(
            w.iter()
                .any(|x| x.contains("reservations.devices") && x.contains("runs WITHOUT")),
            "a non-GPU reservation lost its note: {w:?}"
        );
        assert!(
            !w.iter().any(|x| x.contains("NVIDIA cards only")),
            "a non-GPU reservation was answered as a GPU vendor problem: {w:?}"
        );

        // AND NVIDIA STILL WORKS, or the fix would have closed the whole key.
        let (spec, _) = res(
            "            - driver: nvidia\n              count: 1\n              \
             capabilities: [gpu]\n",
        );
        assert_eq!(spec.as_deref(), Some("1"));
    }

    /// A GPU WRITTEN IN THE WRONG SUBTREE IS NAMED, not answered with a sentence about caps.
    ///
    /// MEASURED 2026-11-12: `deploy.resources.limits: {nvidia.com/gpu: 1}`, the Kubernetes habit,
    /// and the whole `devices:` block written under `limits:` instead of `reservations:` both got
    /// only "set none of memory/cpus/pids - the service runs UNCAPPED (check the key names)". True,
    /// and it does not say which key or that hardware was asked for. Neither shape is a GPU request
    /// in Docker either, so this is one sentence and not a grant.
    #[test]
    fn a_gpu_under_limits_is_named_rather_than_read_as_a_mistyped_cap() {
        let one = |body: &str| {
            let _ = take_warnings();
            let text = format!("services:\n  a:\n    image: alpine\n{body}");
            let _ = parse(&text);
            take_warnings()
        };

        for body in [
            "    deploy:\n      resources:\n        limits:\n          nvidia.com/gpu: 1\n",
            "    deploy:\n      resources:\n        limits:\n          devices:\n            - driver: nvidia\n              count: 1\n              capabilities: [gpu]\n",
        ] {
            let w = one(body);
            assert!(
                w.iter().any(|x| x.contains("not a limit in Docker or here")
                    && x.contains("reservations.devices")),
                "a GPU under limits: was not named: {w:?}"
            );
        }

        // AND NOT ON AN ORDINARY BLOCK, in either direction: a real cap must not draw the GPU
        // sentence, and a mistyped cap must still draw the UNCAPPED one and only that.
        let good = one("    deploy:\n      resources:\n        limits:\n          memory: 1g\n");
        assert!(
            !good.iter().any(|x| x.contains("not a limit in Docker")),
            "a plain memory limit drew the GPU sentence: {good:?}"
        );
        let typo = one("    deploy:\n      resources:\n        limits:\n          mem: 1g\n");
        assert!(
            typo.iter().any(|x| x.contains("runs UNCAPPED")),
            "the mistyped cap lost its own warning: {typo:?}"
        );
        assert!(
            !typo.iter().any(|x| x.contains("not a limit in Docker")),
            "a mistyped cap drew the GPU sentence: {typo:?}"
        );
    }

    /// `NVIDIA_VISIBLE_DEVICES` IS A GPU REQUEST AND IS NOT ANSWERED WITH SILENCE.
    ///
    /// MEASURED 2026-11-12: a service carrying only that variable ran with 0 device nodes and no
    /// output. It is the shape every Ollama and vLLM compose example uses, and on a host where
    /// nvidia is the default runtime it needs no `runtime:` key, so the warning for that key never
    /// fired for it.
    ///
    /// THE REMEDY IS THE FILE LINE TO WRITE, derived from the value the way the toolkit reads it.
    #[test]
    fn the_nvidia_visible_devices_variable_maps_onto_a_line_this_file_understands() {
        for (value, want) in [
            ("all", Some("gpus: all")),
            ("ALL", Some("gpus: all")),
            ("0", Some("gpus: device=0")),
            ("0,1", Some("gpus: device=0,1")),
            (
                "GPU-1950be8a-cbd3-acfa-d43f-a7398d020f25",
                Some("gpus: device=GPU-1950be8a-cbd3-acfa-d43f-a7398d020f25"),
            ),
            // The toolkit's CDI form, from 1.12. `=all` has no `--device` spelling here, so it
            // lands on the same `gpus: all`.
            ("nvidia.com/gpu=all", Some("gpus: all")),
            ("nvidia.com/gpu=0", Some("devices: [nvidia.com/gpu=0]")),
            // AND THE VALUES THAT ASK FOR NOTHING, which must not produce a warning at all: NVIDIA
            // documents void and empty as "no GPU", and warning there would fire on every service
            // that deliberately turns it off.
            ("void", None),
            ("", None),
            ("   ", None),
        ] {
            assert_eq!(
                visible_devices_remedy(value).as_deref(),
                want,
                "NVIDIA_VISIBLE_DEVICES={value:?}"
            );
        }
    }

    /// AND IT ONLY FIRES WHEN THE FILE ASKED FOR NOTHING ELSE. A service that also writes `gpus:`
    /// has asked properly and must not be warned at for being thorough, which is the half that
    /// keeps this off the Ollama files that carry BOTH the variable and a deploy block.
    /// `runtime: nvidia` IS HONOURED, AND AN EXPLICIT REQUEST BESIDE IT WINS. Jellyfin's example writes
    /// `runtime: nvidia` above a reservation; devflowinc/trieve's writes it alone. Neither is warned
    /// about any more: the first gets its reservation, the second the GPUs its image's
    /// `NVIDIA_VISIBLE_DEVICES` names, through `kern box --runtime nvidia`, as under docker.
    /// `security_opt: [no-new-privileges:true]` reaches the box as docker applies it; `:false` and no key
    /// leave docker's default (off). It used to be warned about as "already enforced", which stopped
    /// being true when a box stopped setting it by default.
    #[test]
    fn no_new_privileges_in_a_file_reaches_the_box() {
        let flags = |body: &str| -> Vec<String> {
            let boxes =
                parse(&format!("services:\n  s:\n    image: alpine\n{body}")).expect("parses");
            let mut argv = std::process::Command::new("kern");
            boxes[0].push_box_flags(&mut argv);
            argv.get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
        };
        let asks = |args: &[String]| {
            args.windows(2)
                .any(|w| w[0] == "--security-opt" && w[1] == "no-new-privileges")
        };
        assert!(asks(&flags(
            "    security_opt:\n      - no-new-privileges:true\n"
        )));
        assert!(asks(&flags(
            "    security_opt:\n      - no-new-privileges\n"
        )));
        assert!(!asks(&flags(
            "    security_opt:\n      - no-new-privileges:false\n"
        )));
        assert!(!asks(&flags("")));
    }

    /// A GPU RESERVATION WRITTEN AS A FLOW MAPPING ITEM IS A GPU RESERVATION. Measured on a Jetson:
    /// `- {driver: nvidia, count: all, capabilities: [gpu]}` ran without the GPU because the item
    /// was wrapped a second time as a block mapping and its keys were lost. Every order of the keys,
    /// with and without spaces inside the braces, and the whole `deploy:` in flow style.
    #[test]
    fn a_flow_mapping_gpu_reservation_is_read() {
        let svc = |devices: &str| {
            format!(
                "services:\n  j:\n    image: alpine\n    deploy:\n      resources:\n        reservations:\n          devices:\n            {devices}\n"
            )
        };
        for item in [
            "- {driver: nvidia, count: all, capabilities: [gpu]}",
            "- { driver: nvidia, count: all, capabilities: [gpu] }",
            "- {count: all, capabilities: [gpu]}",
            "- {capabilities: [gpu], driver: nvidia, count: all}",
        ] {
            let _ = take_warnings();
            let b = parse(&svc(item)).expect("parses");
            assert_eq!(
                b[0].gpus.as_deref(),
                Some("all"),
                "{item}: {:?}",
                take_warnings()
            );
        }
        let _ = take_warnings();
        let flow = parse(
            "services:\n  j:\n    image: alpine\n    deploy: { resources: { reservations: { devices: [ { driver: nvidia, count: 1, capabilities: [gpu] } ] } } }\n",
        )
        .expect("parses");
        assert_eq!(flow[0].gpus.as_deref(), Some("1"), "{:?}", take_warnings());
        // THE CONTROL: a flow item that is NOT a GPU stays not one.
        let _ = take_warnings();
        let other = parse(&svc("- {driver: other, capabilities: [tpu]}")).expect("parses");
        assert_eq!(other[0].gpus, None);
    }

    /// A MERGE KEY INSIDE A SEQUENCE ITEM, the usual way to share a GPU reservation's driver and
    /// capability lines. MEASURED on this desktop's two-GPU stack: the block form ran WITHOUT the
    /// GPU and the flow form was refused, where docker compose v5 merges both and gives card 1.
    #[test]
    fn a_merge_key_inside_a_reservation_item_is_expanded_in_both_forms() {
        let head = "x-gpu: &gpu\n  driver: nvidia\n  capabilities: [gpu]\nservices:\n  a:\n    image: alpine\n";
        let block = format!(
            "{head}    deploy:\n      resources:\n        reservations:\n          devices:\n            - <<: *gpu\n              device_ids: [\"1\"]\n"
        );
        let flow = format!(
            "{head}    deploy: {{ resources: {{ reservations: {{ devices: [ {{ <<: *gpu, device_ids: [\"1\"] }} ] }} }} }}\n"
        );
        for (what, src) in [("block", block), ("flow", flow)] {
            let _ = take_warnings();
            let b = parse(&src).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(
                b[0].gpus.as_deref(),
                Some("device=1"),
                "{what}: {:?}",
                take_warnings()
            );
        }
        // THE CONTROL: the same item with no merge has no capability, so it is no GPU request.
        let _ = take_warnings();
        let none = parse(
            "services:\n  a:\n    image: alpine\n    deploy:\n      resources:\n        reservations:\n          devices:\n            - device_ids: [\"1\"]\n",
        )
        .expect("parses");
        assert_eq!(none[0].gpus, None);
    }

    /// A SERVICE STAMPED FROM A TEMPLATE IN FLOW STYLE, `g1: { <<: *gpu }`, is the template. kern
    /// refused the whole file (measured on a Jetson, 30 services); the values must arrive expanded,
    /// an explicit key beside the merge must win, an alias as a whole value must expand, and an
    /// alias inside a flow LIST must still be refused because nothing expands it there.
    #[test]
    fn whole_value_aliases_in_a_flow_mapping_expand() {
        let _ = take_warnings();
        let b = parse(concat!(
            "x-gpu: &gpu\n  image: alpine\n  gpus: all\n  command: [\"true\"]\n",
            "x-env: &env\n  A: \"1\"\n",
            "services:\n",
            "  g1: { <<: *gpu }\n",
            "  g2: { <<: *gpu, command: [\"echo\", \"hi\"] }\n",
            "  c1: { image: alpine, environment: *env }\n",
        ))
        .expect("parses");
        let by = |n: &str| b.iter().find(|x| x.name == n).expect("service");
        assert_eq!(by("g1").gpus.as_deref(), Some("all"));
        assert_eq!(by("g1").command, vec!["true".to_string()]);
        assert_eq!(by("g2").gpus.as_deref(), Some("all"));
        assert_eq!(by("g2").command, vec!["echo".to_string(), "hi".to_string()]);
        assert!(
            by("c1").env.iter().any(|e| e == "A=1"),
            "{:?}",
            by("c1").env
        );
        let refused =
            parse("x-n: &n\n  a: 1\nservices:\n  s:\n    image: alpine\n    networks: [*n]\n");
        assert!(
            refused.is_err(),
            "an alias inside a flow list is not expanded: {refused:?}"
        );
    }

    #[test]
    fn runtime_nvidia_is_honoured_and_an_explicit_request_beside_it_wins() {
        let svc = |body: &str| format!("services:\n  j:\n    image: alpine\n{body}");
        let _ = take_warnings();
        let both = parse(&svc(
            "    runtime: nvidia\n    deploy:\n      resources:\n        reservations:\n          devices:\n            - driver: nvidia\n              count: all\n              capabilities: [gpu]\n",
        ))
        .expect("parses");
        let warns = take_warnings();
        assert_eq!(both[0].gpus.as_deref(), Some("all"));
        assert!(
            !warns.iter().any(|w| w.contains("runtime")),
            "a reserved GPU is not a missing one: {warns:?}"
        );
        let mut argv = std::process::Command::new("kern");
        both[0].push_box_flags(&mut argv);
        let args: Vec<String> = argv
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            !args.iter().any(|a| a == "--runtime"),
            "the explicit request wins: {args:?}"
        );
        let alone = parse(&svc("    runtime: nvidia\n")).expect("parses");
        assert!(alone[0].runtime_nvidia);
        let mut argv = std::process::Command::new("kern");
        alone[0].push_box_flags(&mut argv);
        let args: Vec<String> = argv
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--runtime" && w[1] == "nvidia"),
            "{args:?}"
        );
    }

    /// `ipc:`/`pid:` naming another service is said to be refused for the reason that is true today:
    /// each service has its own namespace. It said the stack shared "ONE network namespace and nothing
    /// else", which stopped being so when each service got its own on a bridge.
    #[test]
    fn a_shared_ipc_or_pid_request_names_the_reason_that_holds() {
        // `pid: service:b` is not applied, and says why.
        let _ = take_warnings();
        let _ = parse(
            "services:\n  a:\n    image: alpine\n    pid: \"service:b\"\n  b:\n    image: alpine\n",
        );
        let warns = take_warnings();
        let w = warns
            .iter()
            .find(|w| w.contains("'pid: service:b' is NOT applied"))
            .unwrap_or_else(|| panic!("pid: no warning in {warns:?}"));
        assert!(w.contains("has its own"), "{w}");
        assert!(!w.contains("network namespace"), "{w}");
        // `ipc: service:b` IS applied now: carried to the box, and `b` starts first, as Docker
        // orders it.
        let _ = take_warnings();
        let boxes = parse(
            "services:\n  a:\n    image: alpine\n    ipc: \"service:b\"\n  b:\n    image: alpine\n    ipc: shareable\n",
        )
        .expect("parses");
        let warns = take_warnings();
        assert!(
            !warns.iter().any(|w| w.contains("ipc")),
            "a shared IPC request is applied, not warned about: {warns:?}"
        );
        let a = boxes.iter().find(|b| b.name == "a").expect("a");
        let b = boxes.iter().find(|b| b.name == "b").expect("b");
        assert_eq!(a.ipc.as_deref(), Some("service:b"));
        assert!(a.depends_on.iter().any(|d| d == "b"), "{:?}", a.depends_on);
        assert_eq!(b.ipc.as_deref(), Some("shareable"));
    }

    /// `runtime: nvidia` is the request `NVIDIA_VISIBLE_DEVICES` completes, so the file is not told
    /// its service gets no card: it gets the card the variable names (MEASURED, card 1 of two).
    #[test]
    fn runtime_nvidia_with_the_variable_is_not_warned_as_no_request() {
        let _ = take_warnings();
        let b = parse(
            "services:\n  s:\n    image: alpine\n    runtime: nvidia\n    environment:\n      - NVIDIA_VISIBLE_DEVICES=1\n",
        )
        .expect("parses");
        let warns = take_warnings();
        assert!(b[0].runtime_nvidia);
        assert!(
            !warns.iter().any(|w| w.contains("is NOT a GPU request")),
            "{warns:?}"
        );
    }

    /// The capabilities beside `gpu` reach `--gpus` in docker's spelling, where the box says that a
    /// grant selects nothing by them; `gpu` alone, or the `gpus:` key, adds nothing.
    #[test]
    fn gpu_capabilities_beside_gpu_travel_to_the_gpus_flag() {
        let spec = |entry: &str| {
            let text = format!(
                "services:\n  s:\n    image: alpine\n    deploy:\n      resources:\n        reservations:\n          devices: [{entry}]\n"
            );
            parse(&text).expect("parses")[0].gpus.clone()
        };
        assert_eq!(
            spec("{driver: nvidia, count: 1, capabilities: [utility]}").as_deref(),
            Some("1,\"capabilities=utility\"")
        );
        assert_eq!(
            spec("{driver: nvidia, device_ids: [\"1\"], capabilities: [gpu, compute, utility]}")
                .as_deref(),
            Some("device=1,\"capabilities=compute,utility\"")
        );
        assert_eq!(
            spec("{driver: nvidia, capabilities: [gpu]}").as_deref(),
            Some("all")
        );
        assert_eq!(
            spec("{driver: nvidia, device_ids: [\"0\"], capabilities: [gpu]}").as_deref(),
            Some("device=0")
        );
    }

    #[test]
    fn the_visible_devices_warning_is_silent_when_the_file_also_asks_properly() {
        let one = |body: &str| {
            let _ = take_warnings();
            let text = format!("services:\n  a:\n    image: alpine\n{body}");
            let _ = parse(&text);
            take_warnings()
        };

        let bare = one("    environment:\n      - NVIDIA_VISIBLE_DEVICES=all\n");
        assert!(
            bare.iter()
                .any(|w| w.contains("NVIDIA_VISIBLE_DEVICES=all") && w.contains("gpus: all")),
            "the bare variable was answered with silence: {bare:?}"
        );

        let asked = one("    gpus: all\n    environment:\n      - NVIDIA_VISIBLE_DEVICES=all\n");
        assert!(
            !asked.iter().any(|w| w.contains("NVIDIA_VISIBLE_DEVICES")),
            "a file that already asks properly was warned at: {asked:?}"
        );

        // ORDER-INDEPENDENT, which is why the check runs after the key loop: the same file with the
        // variable written FIRST must behave identically.
        let reordered =
            one("    environment:\n      - NVIDIA_VISIBLE_DEVICES=all\n    gpus: all\n");
        assert!(
            !reordered
                .iter()
                .any(|w| w.contains("NVIDIA_VISIBLE_DEVICES")),
            "the answer depended on where in the file the variable was written: {reordered:?}"
        );

        let off = one("    environment:\n      - NVIDIA_VISIBLE_DEVICES=void\n");
        assert!(
            !off.iter().any(|w| w.contains("NVIDIA_VISIBLE_DEVICES")),
            "a service that turns the variable OFF was warned at: {off:?}"
        );
    }

    /// A CDI DEVICE NAME UNDER `devices:` IS NOT A BIND, which is the spelling the podman guides
    /// call the recommended one for NVIDIA.
    ///
    /// MEASURED 2026-11-12 before this: `devices: [nvidia.com/gpu=all]` was read as a bind source
    /// whose target defaults to itself, and the stack died with
    /// `sandbox: -v 'nvidia.com/gpu=all:nvidia.com/gpu=all': target must be absolute`, a message
    /// about volumes that mentions neither a GPU nor CDI.
    ///
    /// BOTH DIRECTIONS: a path must NOT be mistaken for a CDI name, or every `devices:` entry
    /// would stop being a bind.
    #[test]
    fn a_cdi_device_name_is_not_read_as_a_bind() {
        let take = |v: &[&str]| {
            let owned: Vec<String> = v.iter().map(|s| (*s).to_string()).collect();
            let mut tun = false;
            let mut cdi = None;
            let out = normalise_devices(&owned, "svc", &mut tun, &mut cdi);
            (out, cdi)
        };

        for name in [
            "nvidia.com/gpu=all",
            "nvidia.com/gpu=0",
            "nvidia.com/gpu=GPU-1950be8a-cbd3-acfa-d43f-a7398d020f25",
            // NOT A VENDOR ALLOWLIST: another vendor's name is still a CDI name, and which kinds
            // this host offers is a question for the resolver, not for a shape check.
            "amd.com/gpu=0",
        ] {
            let (out, cdi) = take(&[name]);
            assert_eq!(cdi.as_deref(), Some(name), "{name} must travel as a device");
            assert!(out.is_empty(), "{name} must not also be bound: {out:?}");
        }

        // AND A PATH IS STILL A PATH, including the shapes that have an `=` or a dot in them.
        for path in [
            "/dev/nvidia0",
            "/dev/nvidia0:/dev/nvidia0",
            "/dev/dri/by-path/pci-0000:01:00.0-card",
            "/dev/disk/by-id/wwn-0x5000=weird",
        ] {
            let (_, cdi) = take(&[path]);
            assert_eq!(cdi, None, "{path} must stay a bind");
        }
        // ⛔ AND THE SHAPE RULE ITSELF IS MEASURED, not only the leading slash. Every negative case
        // above is an ABSOLUTE path, so they are all refused by the first line of the predicate and
        // say nothing about the rest of it: loosening the vendor rule to "anything with an =" left
        // this test GREEN. These are not paths and not CDI names either.
        for not_cdi in [
            "tun=1",             // no slash at all
            "relative/dev=0",    // a slash, but the vendor carries no dot
            "nvidia.com/gpu=",   // a vendor and a class, and no device named
            "nvidia.com/=0",     // no class
            "/nvidia.com/gpu=0", // a path that happens to spell one
        ] {
            let (_, cdi) = take(&[not_cdi]);
            assert_eq!(cdi, None, "{not_cdi} is not a CDI device name");
        }

        // ⛔ EVERY NAME TRAVELS, as docker and podman read them (measured: two names, two cards).
        // It kept the first and warned, while `--device` named one card.
        let (_, cdi) = take(&["nvidia.com/gpu=0", "nvidia.com/gpu=1"]);
        assert_eq!(cdi.as_deref(), Some("nvidia.com/gpu=0,nvidia.com/gpu=1"));
    }

    /// ⛔ `driver: cdi` NAMES CDI DEVICES, it is not another vendor. MEASURED with docker 29.1.3:
    /// `driver: cdi`, `device_ids: ["nvidia.com/gpu=all"]`, `capabilities: [gpu]` gave the service
    /// both cards, and kern granted none ("kern grants NVIDIA cards only").
    #[test]
    fn a_cdi_reservation_names_cdi_devices_for_the_device_flag() {
        let one = |devices: &str| {
            let yaml = format!(
                "services:\n  g:\n    image: alpine\n    deploy:\n      resources:\n        \
                 reservations:\n          devices:\n{devices}"
            );
            let b = crate::parse(&yaml).expect("parses");
            (b[0].gpus.clone(), b[0].device.clone())
        };
        assert_eq!(
            one("            - driver: cdi\n              device_ids: [\"nvidia.com/gpu=all\"]\n              capabilities: [gpu]\n"),
            (None, Some("nvidia.com/gpu=all".to_string()))
        );
        assert_eq!(
            one("            - driver: cdi\n              device_ids:\n                - nvidia.com/gpu=0\n                - nvidia.com/gpu=1\n              capabilities: [gpu]\n"),
            (None, Some("nvidia.com/gpu=0,nvidia.com/gpu=1".to_string()))
        );
        // Not CDI names under `driver: cdi`: named, nothing granted.
        assert_eq!(
            one("            - driver: cdi\n              device_ids: [\"0\"]\n              capabilities: [gpu]\n"),
            (None, None)
        );
        // And another vendor is still another vendor.
        assert_eq!(
            one("            - driver: amd\n              count: 1\n              capabilities: [gpu]\n"),
            (None, None)
        );
    }

    #[test]
    fn a_device_becomes_a_bind_except_the_tun_node_which_becomes_a_capability() {
        let norm = |v: &[&str]| {
            let owned: Vec<String> = v.iter().map(|s| (*s).to_string()).collect();
            let mut tun = false;
            let mut cdi = None;
            let out = normalise_devices(&owned, "svc", &mut tun, &mut cdi);
            assert_eq!(cdi, None, "a path entry must not be read as a CDI name");
            (out, tun)
        };

        let (out, tun) = norm(&["/dev/net/tun:/dev/net/tun"]);
        assert!(tun, "the tun node must set --tun, not a bind");
        assert!(out.is_empty(), "and must not ALSO be bound: {out:?}");

        // Renamed target: `--tun` fixes the in-box path, so this one has to fall through to a bind.
        let (out, tun) = norm(&["/dev/net/tun:/dev/other"]);
        assert!(!tun, "a renamed tun target cannot be served by --tun");
        assert_eq!(out, vec!["/dev/net/tun:/dev/other".to_string()]);

        // One field: Docker defaults the in-box path to the host path.
        let (out, _) = norm(&["/dev/kvm"]);
        assert_eq!(out, vec!["/dev/kvm:/dev/kvm".to_string()]);

        // Permissions: no `w` is read-only, `rwm` and an absent field are both read-write.
        let (ro, _) = norm(&["/dev/kvm:/dev/kvm:r"]);
        assert_eq!(ro, vec!["/dev/kvm:/dev/kvm:ro".to_string()]);
        let (rw, _) = norm(&["/dev/kvm:/dev/kvm:rwm"]);
        assert_eq!(rw, vec!["/dev/kvm:/dev/kvm".to_string()]);
        assert_eq!(rw, norm(&["/dev/kvm:/dev/kvm"]).0);

        // An entry naming nothing is dropped rather than forwarded as a malformed `-v`.
        assert!(norm(&[""]).0.is_empty());
    }

    /// `devices:` MUST NOT DEPEND ON WHERE IT SITS IN THE SERVICE BLOCK.
    ///
    /// Its entries used to be pushed onto `volumes`, whose own key ASSIGNS the field, and the service
    /// keys are read in file order - so a `volumes:` written below a `devices:` erased it. MEASURED
    /// before the dedicated field existed: the identical string under `volumes:` gave the workload
    /// `crw-rw---- 10, 232 /dev/kvm` and under `devices:` gave `No such file or directory`, from the
    /// same binary in the same second. This asserts the property, in both orders, on the parser.
    #[test]
    fn devices_survive_a_volumes_key_written_after_them() {
        let both = |src: &str| -> Vec<String> {
            let s = parse(src).expect("parses");
            s[0].devices.clone()
        };
        let after = both(
            "services:\n  a:\n    image: alpine\n    devices: [\"/dev/kvm:/dev/kvm\"]\n    volumes: [\"/tmp:/tmp\"]\n",
        );
        let before = both(
            "services:\n  a:\n    image: alpine\n    volumes: [\"/tmp:/tmp\"]\n    devices: [\"/dev/kvm:/dev/kvm\"]\n",
        );
        assert_eq!(
            after,
            vec!["/dev/kvm:/dev/kvm".to_string()],
            "a devices: entry must survive a volumes: key written after it"
        );
        assert_eq!(after, before, "and the two orders must agree");
    }

    /// A LINK IS AN ALIAS AND AN ORDERING EDGE, and the edge must not be added twice.
    ///
    /// Docker's `links` predates user-defined networks and did both jobs. A file that writes both
    /// `depends_on: [db]` and `links: [db]` means one dependency, and two would make the level
    /// barrier wait on the same service twice and the topology report double-count it.
    #[test]
    fn a_link_adds_one_alias_and_one_ordering_edge() {
        let run = |entries: &[&str], mut deps: Vec<String>| {
            let owned: Vec<String> = entries.iter().map(|s| (*s).to_string()).collect();
            let links = normalise_links(&owned, &mut deps);
            (links, deps)
        };

        let (links, deps) = run(&["db:database"], Vec::new());
        assert_eq!(links, vec!["db:database".to_string()]);
        assert_eq!(deps, vec!["db".to_string()], "a link orders its target");

        // No alias: Docker aliases it under its own name, which the stack already resolves - but the
        // ordering edge is still owed.
        let (links, deps) = run(&["redis"], Vec::new());
        assert_eq!(links, vec!["redis:redis".to_string()]);
        assert_eq!(deps, vec!["redis".to_string()]);

        // Already a dependency: one edge, not two.
        let (_, deps) = run(&["db:database"], vec!["db".to_string()]);
        assert_eq!(deps, vec!["db".to_string()], "the edge must not duplicate");
    }

    /// AN `options:` BLOCK KERN FULLY HONOURS MUST NOT PRODUCE A WARNING.
    ///
    /// `max-size` and `max-file` are applied now; a line saying otherwise would be false, and a line
    /// printed on every `logging:` block is how a reader learns to skip the one that reports a real
    /// gap. What must still be named is the option kern has no equivalent for.
    #[test]
    fn logging_options_are_applied_and_only_the_unsupported_ones_are_named() {
        let svc = |body: &str| {
            let src = format!("services:\n  a:\n    image: alpine\n{body}");
            parse(&src).expect("parses").remove(0)
        };
        let b = svc("    logging:\n      driver: json-file\n      options:\n        max-size: \"10m\"\n        max-file: \"3\"\n");
        assert_eq!(b.log_max_size.as_deref(), Some("10m"));
        assert_eq!(b.log_max_file.as_deref(), Some("3"));

        // A driver kern does not have leaves both unset: rotating a capture that is not the one the
        // file asked for would be a different claim.
        let net =
            svc("    logging:\n      driver: gelf\n      options:\n        max-size: \"10m\"\n");
        assert_eq!(net.log_max_size, None);
    }

    /// `logging: {driver: none}` IS DOCKER'S "KEEP NOTHING", and it reaches the box as
    /// `--log-driver none`. It used to fall under the "no kern equivalent" warning with the output
    /// captured anyway, the opposite of what the file asked.
    #[test]
    fn a_none_logging_driver_keeps_nothing_and_a_file_driver_keeps_the_log() {
        let svc = |body: &str| {
            let src = format!("services:\n  a:\n    image: alpine\n{body}");
            parse(&src).expect("parses").remove(0)
        };
        assert!(svc("    logging:\n      driver: none\n").log_driver_none);
        // With sizes they are DROPPED, as Docker Compose drops them (measured: the service starts),
        // so the box is not handed a pair `kern box` would refuse.
        let none_sized = svc("    logging:\n      driver: none\n      options:\n        max-size: 256k\n        max-file: \"3\"\n");
        assert!(none_sized.log_driver_none);
        assert_eq!(none_sized.log_max_size, None);
        assert_eq!(none_sized.log_max_file, None);
        assert!(!svc("    logging:\n      driver: json-file\n").log_driver_none);
        assert!(!svc("").log_driver_none);
    }

    /// A LONG-FORM `type: tmpfs` VOLUME IS A MOUNT, NOT A DROPPED ENTRY.
    ///
    /// It has no `source` by definition, so the shared long-form path refused it and the service ran
    /// without the scratch mount it asked for. It is kept in its OWN field rather than appended to
    /// `tmpfs`, because the `tmpfs:` key assigns that field and would erase it depending on key
    /// order - the same defect `devices` had.
    /// A TOP-LEVEL VOLUME'S `driver_opts` SAY WHERE ITS FILES ARE, as Docker's local driver reads
    /// them, and were ignored: the data went to a kern volume while the `device:` stayed empty.
    #[test]
    fn local_driver_options_put_a_volume_where_they_say_or_are_refused() {
        let file = |vols: &str| {
            format!(
                "services:\n  a:\n    image: alpine\n    volumes: [b:/b, t:/t, e:/e]\nvolumes:\n{vols}"
            )
        };
        let ok = file(concat!(
            "  b: {driver: local, driver_opts: {type: none, o: bind, device: /srv/data}}\n",
            "  t: {driver_opts: {type: tmpfs, device: tmpfs, o: size=16m}}\n",
            "  e: {external: true}\n",
        ));
        let b = parse(&ok).expect("parses").remove(0);
        assert_eq!(
            b.volume_paths,
            vec![("b".to_string(), "/srv/data".to_string())]
        );
        assert!(
            b.volumes.contains(&"b:/b".to_string()),
            "a bind volume stays a named mount"
        );
        assert!(
            !b.volumes.iter().any(|v| v.ends_with(":/t")),
            "tmpfs leaves the volumes"
        );
        assert_eq!(b.tmpfs_from_volumes, vec!["/t:size=16m".to_string()]);
        assert!(
            b.volumes.contains(&"e:/e".to_string()),
            "an external volume is untouched"
        );
        for (bad, why) in [
            ("  b: {driver: rexray}\n", "driver"),
            (
                "  b: {driver_opts: {type: none, o: bind, device: rel/dir}}\n",
                "absolute",
            ),
            (
                "  b: {driver_opts: {type: ext4, device: /dev/sdb1}}\n",
                "type 'ext4'",
            ),
            (
                "  b: {driver_opts: {type: nfs, o: addr=h, device: \":/x\"}}\n",
                "foreground box",
            ),
            (
                "  b: {driver_opts: {type: cifs, device: //h/s}}\n",
                "Mount the share on the host",
            ),
        ] {
            let src =
                format!("services:\n  a:\n    image: alpine\n    volumes: [b:/b]\nvolumes:\n{bad}");
            let e = parse(&src).expect_err(bad);
            assert!(e.to_string().contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn a_long_form_tmpfs_volume_becomes_a_tmpfs_mount_whatever_the_key_order() {
        let svc = |body: &str| {
            let src = format!("services:\n  a:\n    image: alpine\n{body}");
            parse(&src).expect("parses").remove(0)
        };
        let vol = "    volumes:\n      - type: tmpfs\n        target: /scratch\n        tmpfs:\n          size: 8388608\n";
        let key = "    tmpfs:\n      - /tmp:size=32m\n";

        let b = svc(&format!("{vol}{key}"));
        assert_eq!(
            b.tmpfs_from_volumes,
            vec!["/scratch:size=8388608".to_string()]
        );
        assert_eq!(b.tmpfs, vec!["/tmp:size=32m".to_string()]);
        // The other order must give the same two lists: neither may erase the other.
        let b2 = svc(&format!("{key}{vol}"));
        assert_eq!(b2.tmpfs_from_volumes, b.tmpfs_from_volumes);
        assert_eq!(b2.tmpfs, b.tmpfs);
        // And the long-form entry must NOT have become a bind, which is what would happen if it fell
        // through to the shared path with an empty source.
        assert!(
            b.volumes.is_empty(),
            "a tmpfs volume is not a bind: {:?}",
            b.volumes
        );
    }

    /// A BLOCK SCALAR OPENING A LIST ITEM IS TEXT, whatever `: ` it holds. The three shapes measured
    /// against Docker Compose: a later line with `key: value`, a comment line with a colon (both used
    /// to drop the lines above them), and a one-line `|-` (no line break for a mark to sit on).
    #[test]
    fn a_block_scalar_list_item_is_text_even_with_a_colon_inside() {
        let src = "services:\n  t:\n    image: alpine\n    command:\n      - sh\n      - -c\n      - |\n        echo A\n        # note: with a colon\n        echo key: value\n  u:\n    image: alpine\n    command:\n      - sh\n      - -c\n      - |-\n        echo only: one\n";
        let boxes = parse(src).expect("parses");
        let by = |n: &str| {
            boxes
                .iter()
                .find(|b| b.service_name() == n)
                .expect("service")
        };
        assert_eq!(
            by("t").command,
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "echo A\n# note: with a colon\necho key: value\n".to_string()
            ]
        );
        assert_eq!(
            by("u").command,
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "echo only: one".to_string()
            ]
        );
    }

    /// A CONTAINER-ONLY PORT IS PUBLISHED ON A HOST PORT THE KERNEL PICKS, as Docker publishes it.
    /// `"8000"`, `":8000"` and a range become `0:<port>`; anything that is not a port is skipped by
    /// name. It used to become a declared port only, with a note that kern assigned no random port.
    #[test]
    fn a_container_only_port_is_published_on_a_picked_host_port() {
        let src = "services:\n  web:\n    image: alpine\n    ports: [\"8000\", \":9000\", \"7000-7001\", \"53/udp\"]\n";
        let boxes = parse(src).expect("parses");
        let web = boxes
            .iter()
            .find(|b| b.service_name() == "web")
            .expect("web");
        assert_eq!(
            web.ports,
            vec![
                "0:8000".to_string(),
                "0:9000".to_string(),
                "0:7000-7001".to_string(),
                "0:53/udp".to_string()
            ]
        );
    }

    /// A NUL BYTE IS REFUSED BY THE FILE, NOT BY WHATEVER SYSCALL TRIPS OVER IT LATER.
    ///
    /// U+0001 was already barred, but only because it is this module's private newline sentinel, so a
    /// reader could conclude control bytes in general were handled. They were not: measured, a U+0000
    /// travelled intact into an image name and printed raw to the operator's terminal. Everything that
    /// consumes a compose value downstream is a C string or a path, so a NUL is either truncated in
    /// silence or refused a long way from the file that carries it.
    ///
    /// The positive control is the same document without the byte: it must still parse, otherwise this
    /// would pass against a check that refused the shape rather than the NUL.
    #[test]
    fn a_nul_byte_is_refused_and_the_same_file_without_it_parses() {
        let clean = "services:\n  a:\n    image: alpine\n";
        let err = parse("services:\n  a:\n    image: alp\0ine\n")
            .expect_err("a NUL inside a value must be refused");
        assert!(
            err.contains("NUL") && err.contains("U+0000"),
            "the refusal must name the byte: {err}"
        );
        assert_eq!(
            parse(clean)
                .expect("the same file without the NUL must parse")
                .len(),
            1,
            "the check must bar the byte, not the document shape"
        );
    }

    /// A SERVICE MAY NAME A RESOURCE PROFILE THROUGH THE SPEC'S OWN EXTENSION FIELD.
    ///
    /// `x-kern-vcpu`, `x-kern-vdisk` and `x-kern-vgpio` resolve to the `vcpu:`/`vdisk:`/`vgpio:`
    /// tokens `kern box` already takes positionally, so the whole chain downstream - normalisation,
    /// argv, `kern.toml` lookup, `--config` - is the one the TOML spelling has always used.
    ///
    /// WHAT COMPOSE CANNOT SAY, which is the reason to read these at all and was checked field by
    /// field rather than assumed. A `vcpu` profile carries `numa`, `nice`, `backend` and `extends`; a
    /// `vdisk` carries `size`, `persistent`, `backend`, `iops` and `bandwidth`; a `vgpio` carries
    /// nineteen device classes. Compose expresses `cpus`, `cpuset` and `mem_limit`, and nothing else
    /// on that list. An earlier draft of this test asserted that only `vgpio` was read, on the
    /// grounds that `cpus`/`cpuset` were already honoured inline - that was two fields out of seven,
    /// and reading the other five is the difference between repetition and capability.
    ///
    /// ALL THREE OR NONE, and that is a correctness argument rather than tidiness: a surface that
    /// reads one key and silently drops its two obvious siblings teaches the reader a pattern that
    /// then does nothing, which is the same defect as a flag that is accepted and ignored.
    ///
    /// `x-` IS THE SPEC'S EXTENSION MECHANISM, not a private dialect: Docker Compose v2 validates a
    /// file carrying these keys and echoes them back unchanged, measured against 29.6.2, so one file
    /// still runs on both runtimes.
    #[test]
    fn a_service_names_a_resource_profile_through_the_extension_field() {
        for (key, want) in [
            ("x-kern-vcpu", "vcpu:ml"),
            ("x-kern-vdisk", "vdisk:scratch"),
            ("x-kern-vgpio", "vgpio:leds"),
        ] {
            let name = want.split_once(':').map(|(_, n)| n).unwrap_or_default();
            let y = format!("services:\n  app:\n    image: alpine\n    {key}: {name}\n");
            assert_eq!(
                boxes(&y)[0].profile_tokens(),
                vec![want.to_string()],
                "{key} must reach the positional profile token `kern box` already understands"
            );

            // A value that already carries its prefix means the same profile, which is the rule
            // `profile_tokens` documents for the TOML spelling; the YAML door must not differ.
            let y = format!("services:\n  app:\n    image: alpine\n    {key}: {want}\n");
            assert_eq!(boxes(&y)[0].profile_tokens(), vec![want.to_string()]);
        }

        // All three together, in the order the tokens are emitted rather than the order they appear.
        let b = &boxes(
            "services:\n  app:\n    image: alpine\n    x-kern-vgpio: leds\n    x-kern-vcpu: ml\n    x-kern-vdisk: scratch\n",
        )[0];
        assert_eq!(
            b.profile_tokens(),
            vec!["vcpu:ml", "vdisk:scratch", "vgpio:leds"]
        );
        // Reading a new key may not cost the rest of the service.
        assert_eq!(b.image.as_deref(), Some("alpine"));

        // NEGATIVE CONTROL: every OTHER extension field stays out of the profile list, so this is a
        // decision about three keys and not a door opened to the whole `x-` namespace.
        for key in ["x-kern-note", "x-kern-vgpu", "x-anything", "x-kern"] {
            let y = format!("services:\n  app:\n    image: alpine\n    {key}: v\n");
            assert!(
                boxes(&y)[0].profile_tokens().is_empty(),
                "{key} must not become a profile token"
            );
        }

        // `--security-profile` comes through as itself, not as a profile token: it is a bundle of
        // flags, not a `kern.toml` entry, so it must not end up in the positional list.
        let b = &boxes(
            "services:\n  app:\n    image: alpine\n    x-kern-security-profile: untrusted\n",
        )[0];
        assert_eq!(b.security_profile.as_deref(), Some("untrusted"));
        assert!(b.profile_tokens().is_empty());

        // THE KIND LIST IS THE ONE PLACE. `vgpu` is deliberately absent from it, because
        // `classify` does not know a `vgpu:` token in this build and the CLI would answer
        // `unexpected argument` on a token this crate had happily built. When it lands, it is one
        // entry here and one field - and this assertion is what makes that a decision rather than
        // something a future edit does by accident.
        assert_eq!(PROFILE_KINDS, ["vcpu", "vdisk", "vgpio"]);
    }

    /// EVERY PUBLISHED KIND HAS A FIELD, AND THEY ARE DIFFERENT FIELDS.
    ///
    /// `PROFILE_KINDS` says which `x-kern-<kind>` keys are read; `profile_list` says which list each
    /// one fills. Nothing in the type system ties them together, so a kind added to the array with no
    /// arm in that match would parse, resolve to nothing and say nothing - the accepted-and-ignored
    /// defect, arriving through the very mechanism built to prevent it. This is the tie.
    ///
    /// The DISTINCTNESS half matters just as much as the existence half: an arm that returns the
    /// wrong list (`"vdisk" => &self.vcpu`, one word wrong) still resolves for every kind, and would
    /// silently file every `x-kern-vdisk` under `vcpu:`. Filling one list at a time and reading all
    /// three back is what tells those two apart.
    #[test]
    fn every_published_profile_kind_has_its_own_field() {
        for kind in PROFILE_KINDS {
            let y = format!("services:\n  app:\n    image: alpine\n    x-kern-{kind}: only\n");
            assert_eq!(
                boxes(&y)[0].profile_tokens(),
                vec![format!("{kind}:only")],
                "x-kern-{kind} is published but does not reach its own list"
            );
        }
        // And a kind kern does NOT publish must resolve to no list at all, or the door above would
        // open on whatever the match's fallthrough happened to be.
        let mut b = ComposeBox::default();
        for kind in ABSENT_PROFILE_KINDS {
            assert!(
                b.profile_list_mut(kind).is_none(),
                "'{kind}' is not a kind this build has, so it must not resolve to a field"
            );
        }
    }

    /// A TYPO AND A KIND FROM ANOTHER BUILD GET DIFFERENT SENTENCES.
    ///
    /// Both are ignored, so the runtime behaviour is identical and only the words differ - which is
    /// the entire point: telling the author of `x-kern-vgpu` that kern reads `x-kern-vdisk` sends them
    /// hunting for a spelling mistake they did not make, while telling the author of `x-kern-vgpi`
    /// that their key belongs to a build kern does not have here is simply false.
    #[test]
    fn an_unread_extension_key_is_told_which_of_the_two_problems_it_is() {
        let typo = unread_kern_key_note("app", "x-kern-vgpi", "vgpi");
        let absent = unread_kern_key_note("app", "x-kern-vgpu", "vgpu");
        assert_ne!(typo, absent, "one sentence for two different problems");
        assert!(
            typo.contains("x-kern-security-profile") && !typo.contains("x-kern-vdisk"),
            "a typo is told what kern does read: {typo}"
        );
        assert!(
            absent.contains("this build") && !absent.contains("x-kern-vdisk"),
            "a real kind kern lacks is told exactly that, and not to check its spelling: {absent}"
        );
        for note in [&typo, &absent] {
            assert!(note.contains("app"), "the service must be named: {note}");
        }
    }

    /// THE CHOMPING INDICATOR DECIDES THE TRAILING BREAKS, and it used to decide nothing.
    ///
    /// `|`, `|-` and `|+` all produced the same value: the parser dropped every trailing blank line
    /// and added nothing back. MEASURED on an `environment` value of `ab` delivered into a running
    /// box, all three arrived as 2 bytes where YAML says 3, 2 and 4. An indicator an author writes on
    /// purpose that changes nothing is the accepted-and-ignored shape, on a character whose only job
    /// is to say what the trailing breaks should be.
    ///
    /// All three in one test, because the bug was that they were indistinguishable: any two of them
    /// agreeing is the failure.
    #[test]
    fn the_chomping_indicator_decides_the_trailing_breaks() {
        let v = |ind: &str, body: &str| -> String {
            boxes(&format!(
                "services:\n  app:\n    image: alpine\n    hostname: {ind}\n{body}"
            ))[0]
                .hostname
                .clone()
                .unwrap_or_default()
        };
        assert_eq!(v("|", "      ab\n"), "ab\n", "clip keeps exactly one break");
        assert_eq!(v("|-", "      ab\n"), "ab", "strip keeps none");
        assert_eq!(
            v("|+", "      ab\n\n"),
            "ab\n\n",
            "keep keeps every break that was there"
        );
        // An empty body gets no trailing break whatever the indicator says: there is no content for a
        // break to follow, and inventing one would make `|+` on nothing produce a newline.
        assert_eq!(
            v("|+", "    command: [true]\n"),
            "",
            "nothing in, nothing out"
        );
    }

    /// A FOLDED SCALAR FOLDS ONLY THE BREAKS IT MAY FOLD.
    ///
    /// In `>` a line break becomes a space only between two lines that are both at the block's own
    /// indentation and both non-empty. A break next to a MORE-INDENTED line is kept, which is how a
    /// shell snippet or a formatted paragraph is embedded in a folded scalar.
    ///
    /// MEASURED before this: every break became a space, so `alp / <2 spaces>ine / fine` came out as
    /// the single line `alp   ine fine`. The service still ran; the text it emitted was a different
    /// text, which is the "runs and lies" shape rather than the "refuses" one.
    ///
    /// `|` is the control: it keeps every break, so a bug that collapsed both would pass a test that
    /// only looked at the folded case.
    #[test]
    fn a_folded_scalar_keeps_the_breaks_around_a_more_indented_line() {
        // The value a consumer sees carries REAL newlines: the sentinel is internal to the fold and
        // `scalar_str` decodes it on the way out. Asserting on the sentinel would pin the encoding
        // rather than the behaviour, and would pass a build that never decoded it.
        let folded_flat = boxes("services:\n  app:\n    image: >\n      alp\n      ine\n")[0]
            .image
            .clone()
            .unwrap_or_default();
        assert_eq!(
            folded_flat, "alp ine\n",
            "two lines at the block indent fold to one space"
        );

        let folded_deep =
            boxes("services:\n  app:\n    image: >\n      alp\n        ine\n      fine\n")[0]
                .image
                .clone()
                .unwrap_or_default();
        assert_eq!(
            folded_deep, "alp\n  ine\nfine\n",
            "a more-indented line keeps the breaks around it, and its own indentation"
        );

        let literal = boxes("services:\n  app:\n    image: |\n      alp\n      ine\n")[0]
            .image
            .clone()
            .unwrap_or_default();
        assert_eq!(
            literal,
            "alp\nine\n",
            "control: a literal block keeps every break, so a fix that collapsed both would fail here"
        );
    }

    /// A KEY WRITTEN TWICE IN ONE SERVICE IS REFUSED, and a MERGED key overridden locally is not.
    ///
    /// The two look identical after a merge is resolved and they are opposites. `image: a` twice is a
    /// file whose author cannot have meant both, and MEASURED before this the second one silently won:
    /// the cheapest way to make a downloaded file run an image other than the one a reader sees at the
    /// top. A local key that also exists in a merged base is the whole point of `<<:`.
    ///
    /// Both halves asserted here, because a check that refused the second case would break every file
    /// that uses a template, and a check that allowed the first is where this started.
    #[test]
    fn a_duplicate_key_is_refused_and_a_merge_override_is_not() {
        let dup = "services:\n  app:\n    image: alpine\n    command: [true]\n    image: adminer\n";
        let err = parse(dup).expect_err("a service with two `image` keys must be refused");
        assert!(
            err.contains("appears twice") && err.contains("image"),
            "the refusal must name the key: {err}"
        );

        // The override, which must NOT read as a duplicate: `command` is written once in the service
        // and once in the base it merges.
        let merged = concat!(
            "x-base: &base\n",
            "  image: alpine\n",
            "  command: [echo, DALBASE]\n",
            "services:\n",
            "  app:\n",
            "    <<: *base\n",
            "    command: [echo, LOCALE]\n",
        );
        let boxes = parse(merged).expect("a merge override is not a duplicate");
        assert_eq!(
            boxes[0].command,
            vec!["echo".to_string(), "LOCALE".to_string()],
            "the local key must win over the merged one"
        );
    }

    /// THE PREFIX IS STRIPPED ONCE.
    ///
    /// `trim_start_matches` strips a prefix REPEATEDLY, so with it `x-kern-x-kern-vcpu` resolved to
    /// the `vcpu` field: a key nobody defined, quietly setting a profile. `strip_prefix` removes one.
    #[test]
    fn a_doubled_extension_prefix_is_not_a_profile_key() {
        let b = &boxes(
            "services:\n  app:\n    image: alpine\n    x-kern-x-kern-vcpu: ml\n    x-kern-vcpu: real\n",
        )[0];
        assert_eq!(
            b.profile_tokens(),
            vec!["vcpu:real"],
            "only the single-prefix key may name a profile"
        );
    }

    fn boxes(y: &str) -> Vec<ComposeBox> {
        parse(y).unwrap()
    }

    #[test]
    fn minimal_services_map_to_boxes() {
        let y = "services:\n  web:\n    image: nginx:alpine\n    command: [\"nginx\", \"-g\", \"daemon off;\"]\n";
        let b = boxes(y);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].name, "web");
        assert_eq!(b[0].image.as_deref(), Some("nginx:alpine"));
        assert_eq!(b[0].command, ["nginx", "-g", "daemon off;"]);
    }

    /// RENAMED FROM `command_shell_form_wraps_in_sh_c`, because the behaviour it pinned was wrong.
    ///
    /// A string `command:` is an ARGV under the Compose Specification, which says the shell-form
    /// syntax "does not implicitly run in the context of the SHELL instruction". The wrapping this
    /// test used to require is what broke Docker's own WordPress sample; the full reasoning and the
    /// measurement are on `a_string_command_is_split_into_an_argv_and_never_wrapped_in_a_shell`.
    #[test]
    fn command_shell_form_is_an_argv_not_a_shell_line() {
        let y = "services:\n  a:\n    image: alpine\n    command: echo hello world\n";
        assert_eq!(boxes(y)[0].command, ["echo", "hello", "world"]);
    }

    #[test]
    fn environment_map_and_list_and_interpolation() {
        std::env::set_var("KERN_TEST_IMPORT_VAR", "resolved");
        let y = "services:\n  a:\n    image: alpine\n    environment:\n      FOO: bar\n      BAZ: ${KERN_TEST_IMPORT_VAR}\n      MISS: ${KERN_TEST_UNSET_XYZ:-fallback}\n";
        let env = &boxes(y)[0].env;
        assert!(env.contains(&"FOO=bar".to_string()));
        assert!(env.contains(&"BAZ=resolved".to_string()));
        assert!(env.contains(&"MISS=fallback".to_string()));
        std::env::remove_var("KERN_TEST_IMPORT_VAR");
    }

    #[test]
    fn unresolvable_var_substitutes_empty_never_literal() {
        // Docker semantics: an unset `${VAR}` with no default → EMPTY string, never a literal `${VAR}`
        // reaching the box (which would make an app fail three levels down with a confusing config).
        let y = "services:\n  a:\n    image: alpine\n    environment:\n      X: ${KERN_DEFINITELY_UNSET_ABC}\n";
        let env = &boxes(y)[0].env;
        assert!(
            !env.iter().any(|e| e.contains("${")),
            "literal ${{}} must never reach the box: {env:?}"
        );
        assert!(
            env.contains(&"X=".to_string()),
            "unresolvable var → empty value: {env:?}"
        );
    }

    #[test]
    fn interpolation_is_document_wide_not_just_env() {
        // The bug the field-test found: `${VAR}` in `ports` (not just environment) must interpolate,
        // like Docker's pre-parse substitution.
        std::env::set_var("KERN_TEST_PORT", "9099");
        let y = "services:\n  a:\n    image: alpine\n    command: [\"true\"]\n    ports:\n      - \"${KERN_TEST_PORT}:80\"\n";
        assert_eq!(boxes(y)[0].ports, ["9099:80"]);
        std::env::remove_var("KERN_TEST_PORT");
    }

    #[test]
    fn depends_on_conditions_route_to_buckets() {
        let y = "services:\n  db:\n    image: postgres\n    healthcheck:\n      test: [\"CMD\", \"pg_isready\"]\n  app:\n    image: alpine\n    depends_on:\n      db:\n        condition: service_healthy\n      migrate:\n        condition: service_completed_successfully\n  migrate:\n    image: alpine\n";
        let app = boxes(y).into_iter().find(|b| b.name == "app").unwrap();
        assert_eq!(app.depends_healthy, ["db"]);
        assert_eq!(app.depends_completed, ["migrate"]);
    }

    #[test]
    fn inline_table_depends_on_routes_conditions() {
        // The copy-pasted one-liner form `depends_on: {x: {condition: ...}}` lands in `scalar`, not
        // `children` - it MUST still route to the right bucket. The bug: it was dropped, so a
        // `service_completed_successfully` gate silently became no-dependency and the dependent
        // started regardless of the init's exit.
        let y = "services:\n  db:\n    image: r\n    healthcheck:\n      test: [\"CMD\",\"redis-cli\",\"ping\"]\n  m:\n    image: a\n  app:\n    image: a\n    depends_on: {db: {condition: service_healthy}, m: {condition: service_completed_successfully}}\n";
        let app = boxes(y).into_iter().find(|b| b.name == "app").unwrap();
        assert_eq!(app.depends_healthy, ["db"]);
        assert_eq!(app.depends_completed, ["m"]);
        assert!(app.depends_on.is_empty());
        // Bare inline `{x: {}}` (no condition) → start-order.
        let y2 = "services:\n  x:\n    image: a\n  app:\n    image: a\n    depends_on: {x: {}}\n";
        let app2 = boxes(y2).into_iter().find(|b| b.name == "app").unwrap();
        assert_eq!(app2.depends_on, ["x"]);
    }

    #[test]
    fn entrypoint_and_command_compose_order_independent() {
        // THE TWO ARE NO LONGER MERGED, and the expected outcome changed with that.
        //
        // They used to be concatenated into `command`, which the box then prepended the IMAGE's own
        // entrypoint to: `IMAGE_ENTRYPOINT ++ entrypoint ++ command`, correct only for an image
        // that has no entrypoint. `entrypoint:` is forwarded as `--entrypoint` now, so it REPLACES
        // the image's, and `command` stays its argument list.
        //
        // What this case guarded is unchanged and still guarded: the assignment must happen AFTER
        // the whole service is parsed, or a later `command:` key overwrites what the earlier
        // `entrypoint:` key set. Both key orders are asserted for exactly that.
        let ep_first = "services:\n  a:\n    image: alpine\n    entrypoint: [\"echo\", \"P\"]\n    command: [\"x\", \"y\"]\n";
        let cmd_first = "services:\n  a:\n    image: alpine\n    command: [\"x\", \"y\"]\n    entrypoint: [\"echo\", \"P\"]\n";
        for y in [ep_first, cmd_first] {
            let b = &boxes(y)[0];
            assert_eq!(
                b.entrypoint.as_deref(),
                Some(&["echo".to_string(), "P".to_string()][..]),
                "for:\n{y}"
            );
            assert_eq!(b.command, ["x", "y"], "for:\n{y}");
        }
    }

    /// REWRITTEN, because the rule it pinned was a DOCKERFILE rule and Compose says it does not
    /// apply. `ENTRYPOINT some string` in a Dockerfile becomes `/bin/sh -c "…"`, which has nowhere to
    /// put arguments, so `CMD` is dropped there. The Compose Specification says its own string form
    /// does NOT run in a shell, so a string entrypoint is an argv and `command` appends to it exactly
    /// as it does for a list. kern used to clear the command and warn, silently discarding arguments
    /// the file asked for. See `a_string_entrypoint_keeps_the_command_and_appends_to_it`.
    #[test]
    fn a_string_entrypoint_is_an_argv_and_keeps_its_command() {
        let y = "services:\n  a:\n    image: x\n    entrypoint: /init here\n    command: run now\n";
        let b = &boxes(y)[0];
        assert_eq!(
            b.entrypoint.as_deref(),
            Some(&["/init".to_string(), "here".to_string()][..])
        );
        assert_eq!(
            b.command,
            ["run", "now"],
            "`command` appends to a string entrypoint, as it does to a list one"
        );
        // EXEC-form (list): the entrypoint overrides and `command` remains its arguments.
        let y2 = "services:\n  a:\n    image: x\n    entrypoint: [\"/bin/entry\"]\n    command: [\"arg1\"]\n";
        let b2 = &boxes(y2)[0];
        assert_eq!(
            b2.entrypoint.as_deref(),
            Some(&["/bin/entry".to_string()][..])
        );
        assert_eq!(b2.command, ["arg1"]);
        // A string entrypoint with no command: still an argv, and still no shell.
        let y3 = "services:\n  a:\n    image: x\n    entrypoint: /init here\n";
        assert_eq!(
            boxes(y3)[0].entrypoint.as_deref(),
            Some(&["/init".to_string(), "here".to_string()][..]),
            "a string entrypoint is tokenised, never handed to a shell"
        );
    }

    #[test]
    fn interpolation_nested_resolves_like_docker() {
        std::env::remove_var("KERN_NX_A");
        std::env::remove_var("KERN_NX_B");
        // Nested default `${A:-${B:-c}}` resolves the inner first, then the outer (Docker parity).
        assert_eq!(
            interpolate_fragment(
                "x=${KERN_NX_A:-${KERN_NX_B:-deep}}",
                &crate::DotEnv::default()
            ),
            "x=deep"
        );
        // `${A${B}}`: the inner `${B}` resolves (unset -> empty), leaving `${A}` -> empty. No stray `}`
        // leaks (the balanced-brace scan closes at the OUTER `}`).
        // `${A${B}}`: the inner `${B}` resolves (unset -> empty), leaving `${A}` -> empty. The
        // result carries `UNSET_MARK`, the private character that records "a reference resolved to
        // nothing" so a valueless key can be told from a value that vanished; `scalar_str` erases it
        // before anything reads the value.
        assert_eq!(
            interpolate_fragment("x=${A${B}}", &crate::DotEnv::default()),
            format!("x={UNSET_MARK}")
        );
        assert_eq!(
            scalar_str(&interpolate_fragment("${A${B}}", &crate::DotEnv::default())),
            "",
            "the mark never survives into a value"
        );
        // A normal `${VAR:-def}` still works.
        assert_eq!(
            interpolate_fragment("x=${UNSET_XYZ_KERN:-def}", &crate::DotEnv::default()),
            "x=def"
        );
        // Adversarial deep nesting terminates (depth cap), never hangs.
        let deep = "${".repeat(100) + "X" + &"}".repeat(100);
        let _ = interpolate_fragment(&deep, &crate::DotEnv::default());
    }

    #[test]
    fn interpolation_full_modifier_set_matches_docker() {
        // Docker's modifier set (found missing by an extreme vs-Docker test): `:-`/`-` default,
        // `:+`/`+` replacement, `:?`/`?` required, with the `:` meaning "treat empty like unset".
        // Use process-unique var names so the test is deterministic regardless of the ambient env.
        std::env::set_var("KERN_T_SET", "val");
        std::env::set_var("KERN_T_EMPTY", "");
        std::env::remove_var("KERN_T_UNSET");
        let i = |e: &str| interpolate_expr(e, &crate::DotEnv::default());
        // default `:-` : applies on unset OR empty
        assert_eq!(i("KERN_T_SET:-def"), "val");
        assert_eq!(i("KERN_T_EMPTY:-def"), "def"); // empty → default (the `:` rule)
        assert_eq!(i("KERN_T_UNSET:-def"), "def");
        // default `-` : applies only on unset (empty is kept)
        assert_eq!(i("KERN_T_EMPTY-def"), ""); // empty is "set" → kept
        assert_eq!(i("KERN_T_UNSET-def"), "def");
        // replace `:+` : replaces when set AND non-empty
        assert_eq!(i("KERN_T_SET:+rep"), "rep");
        assert_eq!(i("KERN_T_EMPTY:+rep"), ""); // empty → not replaced
        assert_eq!(i("KERN_T_UNSET:+rep"), "");
        // replace `+` : replaces when set (even empty)
        assert_eq!(i("KERN_T_EMPTY+rep"), "rep");
        assert_eq!(i("KERN_T_UNSET+rep"), "");
        // required `:?` : value if present, else empty (+warning)
        assert_eq!(i("KERN_T_SET:?needed"), "val");
        assert_eq!(i("KERN_T_UNSET:?needed"), "");
        // plain `${VAR}` unchanged
        assert_eq!(i("KERN_T_SET"), "val");
        std::env::remove_var("KERN_T_SET");
        std::env::remove_var("KERN_T_EMPTY");
    }

    #[test]
    fn a_substituted_value_reaches_the_box_as_the_string_it_holds() {
        // MEASURED 2026-11-18 before this, on the path that builds the boxes: `a #b` arrived as `a`,
        // `a: b #c` as `a: b`, `&a b` as `b`, `{abc-123}` and `*ref` were refused, and `config` printed
        // the right value meanwhile. Found on a real stack whose `.env` held a GUID in braces. Each
        // value, in each way a file writes it, must reach the box exactly, and `config` must agree.
        let values = [
            "{abc-123}",
            "[1,2]",
            "*ref",
            "a #b",
            "a: b #c",
            "&a b",
            "x: y",
            "yes",
            "0123",
            "plain",
            "\"dq\"",
            "it's",
            "back\\slash",
            "!tag v",
            "- x",
            "%x",
            "|",
            "",
        ];
        type Form = (&'static str, fn(&str) -> String);
        let forms: [Form; 6] = [
            ("V: ${V}", |v| format!("V={v}")),
            ("V: \"${V}\"", |v| format!("V={v}")),
            ("V: '${V}'", |v| format!("V={v}")),
            ("V: pre-${V}", |v| format!("V=pre-{v}")),
            ("- V=${V}", |v| format!("V={v}")),
            ("- \"V=${V}\"", |v| format!("V={v}")),
        ];
        for v in values {
            let de = crate::DotEnv(vec![("V".to_string(), v.to_string())]);
            for (line, want) in forms {
                let y =
                    format!("services:\n  app:\n    image: x\n    environment:\n      {line}\n");
                let boxes = parse_with_env(&y, &de, false, crate::StackNet::Pod, None, false)
                    .unwrap_or_else(|e| panic!("{v:?} in `{line}` refused: {e}"));
                let got: Vec<&String> = boxes[0]
                    .env
                    .iter()
                    .filter(|e| e.starts_with("V="))
                    .collect();
                assert_eq!(got, [&want(v)], "{v:?} in `{line}`");
                let val = document_val(&y, &de, None, true)
                    .unwrap_or_else(|e| panic!("config: {v:?} in `{line}` refused: {e}"));
                let shown = format!("{val:?}");
                let expect = want(v);
                let inner = expect.trim_start_matches("V=");
                assert!(
                    shown.contains(&format!("{inner:?}")) || shown.contains(&format!("{expect:?}")),
                    "config disagrees for {v:?} in `{line}`: {shown}"
                );
            }
        }
    }

    #[test]
    fn interpolation_skips_comments() {
        // Audit regression: a `${VAR}` inside a trailing comment must not be interpolated (no spurious
        // unset-var warning, comment text left out). Values are interpolated on the parsed tree, so a
        // comment never reaches the interpolator: a `:?` in one would otherwise refuse the file.
        let y = "services:\n  app:\n    image: x  # see ${KERN_UNSET_IN_COMMENT:?boom}\n";
        let boxes = parse_with_env(
            y,
            &crate::DotEnv::default(),
            false,
            crate::StackNet::Pod,
            None,
            false,
        );
        assert!(boxes.is_ok(), "a comment was interpolated: {boxes:?}");
        // A `#` inside quotes is NOT a comment - interpolation applies across it.
        assert_eq!(
            interpolate_scalar("\"${UNSET_XYZ_KERN:-a#b}\"", &crate::DotEnv::default()),
            "\"a#b\""
        );
    }

    #[test]
    fn compose_secrets_map_to_run_secrets() {
        // A service `secrets: [s]` + top-level `secrets: {s: {file: ./f}}` → `--secret ./f:s`.
        let y = "services:\n  a:\n    image: alpine\n    secrets: [\"s\"]\nsecrets:\n  s:\n    file: ./mysecret.txt\n";
        assert_eq!(boxes(y)[0].secrets, ["./mysecret.txt:s"]);
        // A referenced secret with no top-level `file:` def → skipped (warned), not a bogus entry.
        let y2 = "services:\n  a:\n    image: alpine\n    secrets: [\"ghost\"]\n";
        assert!(boxes(y2)[0].secrets.is_empty());
    }

    #[test]
    fn duplicate_service_key_is_rejected() {
        // Two service blocks with the same name is an authoring mistake - reject, don't launch two
        // boxes with a colliding name (opaque "already running" later) or silently shadow.
        let y = "services:\n  a:\n    image: alpine\n  a:\n    image: nginx\n";
        let err = match parse(y) {
            Err(e) => e,
            Ok(_) => panic!("expected duplicate-service error"),
        };
        assert!(err.contains("duplicate service"), "got: {err}");
    }

    #[test]
    fn inline_table_environment_and_healthcheck_parse() {
        // Systemic inline-table fix: `environment: {K: v}` and `healthcheck: {test: […]}` in the
        // one-liner form must parse (they used to sit unparsed in `scalar` and get dropped).
        let y = "services:\n  a:\n    image: alpine\n    environment: {FOO: bar, BAZ: qux}\n    healthcheck: {test: [\"CMD\", \"true\"], interval: 2s, retries: 3}\n";
        let b = &boxes(y)[0];
        assert!(b.env.contains(&"FOO=bar".to_string()));
        assert!(b.env.contains(&"BAZ=qux".to_string()));
        // `["CMD", "true"]` is the EXEC form: an argv, not a shell string.
        assert_eq!(b.health_argv, vec!["true".to_string()]);
        assert_eq!(b.health_cmd, None);
        assert_eq!(b.health_interval.as_deref(), Some("2000ms"));
    }

    #[test]
    fn kern_toml_health_keys_in_yaml_are_ignored_not_applied() {
        // A user who copies kern's TOML spelling (`health_cmd:` / `depends_healthy:`) into a
        // docker-compose.yml gets a GUIDED warning pointing at the docker equivalent - and, critically,
        // the key stays IGNORED, not applied: the box gets no health gate or ordering edge from it (the
        // docker spellings `healthcheck:` / `depends_on: {condition: service_healthy}` are the supported
        // ones). Locks that the guidance arm never starts honoring the TOML key on the YAML path.
        let y = concat!(
            "services:\n",
            "  cache:\n",
            "    image: alpine\n",
            "    health_cmd: \"true\"\n",
            "    health_interval: 2\n",
            "  web:\n",
            "    image: alpine\n",
            "    depends_healthy: [\"cache\"]\n",
            "    depends_completed: [\"cache\"]\n",
        );
        // REFUSED NOW, as Docker refuses them (they are not compose keys), so the file cannot start
        // a stack whose health gate or ordering edge silently is not there. The refusal is the
        // guidance: it names the YAML spelling to use.
        match parse(y) {
            Err(e) => assert!(
                e.contains("TOML spelling") && e.contains("healthcheck:"),
                "the refusal names what to write: {e}"
            ),
            Ok(bs) => panic!(
                "kern's TOML keys in a docker-compose.yml must be refused: {} boxes",
                bs.len()
            ),
        }
    }

    /// `build.additional_contexts:` reaches the build, map or list, as `name=value` (it reached
    /// `config` only); the build-arg parse beside it is the control.
    #[test]
    fn additional_contexts_reach_the_build() {
        let b = parse(
            "services:\n  app:\n    build:\n      context: .\n      additional_contexts:\n        extra: ./extra\n        base: docker-image://alpine:3.19\n      args: [A=1]\n",
        )
        .expect("parses");
        let bd = b[0].build.as_ref().expect("a build");
        assert_eq!(
            bd.additional_contexts,
            ["extra=./extra", "base=docker-image://alpine:3.19"]
        );
        assert_eq!(bd.args, ["A=1"]);
    }

    /// AN ALIAS BEFORE ITS ANCHOR is refused with go-yaml's sentence, as a value, a merge and an
    /// item of an inline list (MEASURED 3 of 3, Compose 5.0.2); the same file with the anchor
    /// moved first parses, the control that the ORDER is what is refused.
    #[test]
    fn an_alias_before_its_anchor_is_refused() {
        for (text, name) in [
            ("services:\n  web:\n    image: alpine\n    environment: *env\nx-env: &env\n  A: \"1\"\n", "env"),
            ("services:\n  web:\n    <<: *base\nx-base: &base\n  image: alpine\n", "base"),
            ("services:\n  web:\n    image: alpine\n    command: [*c, \"x\"]\nx-c: &c echo\n", "c"),
        ] {
            let err = parse(text).expect_err("refused");
            assert_eq!(err, format!("yaml: unknown anchor '{name}' referenced"));
        }
        parse("x-c: &c echo\nservices:\n  web:\n    image: alpine\n    command: [*c, \"x\"]\n")
            .expect("the anchor first parses");
    }

    /// A LONG FORM INSIDE AN INLINE LIST is a port like the block form's (MEASURED: refused 3 of 3,
    /// Docker publishes it), the string beside it still reads, and the same mapping as a block
    /// item gives the same spec, the control that only the inline list was the gap.
    #[test]
    fn a_long_form_port_inside_an_inline_list_is_published() {
        let inline = parse(
            "services:\n  web:\n    image: alpine\n    ports: [{target: 80, published: \"18092\", protocol: udp}, \"18093:81\"]\n",
        )
        .expect("parses");
        let block = parse(
            "services:\n  web:\n    image: alpine\n    ports:\n      - {target: 80, published: \"18092\", protocol: udp}\n      - \"18093:81\"\n",
        )
        .expect("parses");
        assert_eq!(inline[0].ports, block[0].ports);
        assert_eq!(inline[0].ports.len(), 2, "{:?}", inline[0].ports);
        assert!(
            inline[0].ports[0].contains("18092:80"),
            "{:?}",
            inline[0].ports
        );
    }

    #[test]
    fn a_sub_second_healthcheck_cadence_reaches_the_box() {
        // `interval: 500ms` was dropped (whole seconds had no value for it) and the box probed every
        // 30 s: MEASURED, a service healthy at 1.5 s held its dependent for 30.4 s, Docker 2.4 s.
        let y = "services:\n  a:\n    image: x\n    healthcheck:\n      test: t\n      interval: 500ms\n      start_interval: 0.2s\n";
        let b = &boxes(y)[0];
        assert_eq!(b.health_interval.as_deref(), Some("500ms"));
        assert_eq!(b.health_start_interval.as_deref(), Some("200ms"));
        for (v, want) in [
            ("500ms", Some(500)),
            ("0.5s", Some(500)),
            ("1m30s", Some(90_000)),
            ("1s500ms", Some(1_500)),
            ("30", Some(30_000)),
            ("0s", None),
            ("x", None),
            ("5y", None),
        ] {
            assert_eq!(parse_duration_ms(v), want, "{v:?}");
        }
    }

    #[test]
    fn healthcheck_durations_convert_to_bare_seconds() {
        // Extreme-test regression: `--health-timeout`/`--health-start-period` are integer SECONDS in
        // the CLI, but Docker writes them as durations (`30s`, `1m`, `0s`). Passing the raw `"30s"`
        // aborted the box ("usage: --health-start-period <seconds>"). They must convert like `interval`.
        let y = "services:\n  a:\n    image: x\n    healthcheck:\n      test: t\n      interval: 2s\n      timeout: 30s\n      start_period: 1m30s\n      retries: 4\n";
        let b = &boxes(y)[0];
        assert_eq!(b.health_interval.as_deref(), Some("2000ms"));
        assert_eq!(b.health_timeout.as_deref(), Some("30")); // 30s → "30", not "30s"
        assert_eq!(b.health_start_period.as_deref(), Some("90")); // 1m30s → 90
        assert_eq!(b.health_retries.as_deref(), Some("4")); // a plain count, unchanged
                                                            // `start_interval` (Docker 25+) used to be read by nobody and dropped in SILENCE, so a file
                                                            // that asked to be probed every 5s while booting got its first probe a whole interval in.
                                                            // MEASURED on Immich's postgres (300s/300s/5s): five minutes of `starting` on a database that
                                                            // answered in ten seconds, and every `depends_on: service_healthy` waiting behind it.
        let si = "services:\n  a:\n    image: x\n    healthcheck:\n      test: t\n      interval: 300s\n      start_period: 300s\n      start_interval: 5s\n";
        let b2 = &boxes(si)[0];
        assert_eq!(b2.health_start_interval.as_deref(), Some("5000ms"));
        assert_eq!(b2.health_interval.as_deref(), Some("300000ms")); // e il suo gemello resta quello che era
                                                                     // THE CONTROL: a file that does not ask for it leaves it unset, and the steady interval
                                                                     // governs from the first probe exactly as before.
        assert_eq!(b.health_start_interval, None);
        // `start_period` 0 (no grace) is legitimate and must reach the box as `0`, not be dropped -
        // for EVERY zero spelling, not just `0s` (the old literal whitelist dropped `0m`/`0h`).
        for zero in ["0s", "0m", "0h", "0", "0h0m0s"] {
            let y0 = format!("services:\n  a:\n    image: x\n    healthcheck:\n      test: t\n      start_period: {zero}\n");
            assert_eq!(
                boxes(&y0)[0].health_start_period.as_deref(),
                Some("0"),
                "start_period: {zero}"
            );
        }
        // interval/timeout keep the opposite policy: a zero duration is "unset -> default" (dropped).
        let yt =
            "services:\n  a:\n    image: x\n    healthcheck:\n      test: t\n      timeout: 0m\n";
        assert_eq!(boxes(yt)[0].health_timeout, None);
    }

    #[test]
    fn env_value_with_braces_is_not_over_parsed() {
        // The DUAL of the inline-table fix (pass P1): a `{`-containing value in `environment` (a JSON
        // config, very common) must stay a verbatim STRING, not be structured into a table (which made
        // the env var come out empty). Both quoted and raw forms keep the value.
        let y = "services:\n  a:\n    image: alpine\n    environment:\n      CFG: {key: val}\n      JSON: \"{\\\"k\\\":\\\"v\\\"}\"\n";
        let env = &boxes(y)[0].env;
        assert!(
            env.iter()
                .any(|e| e.starts_with("CFG=") && e.contains("key")),
            "CFG lost: {env:?}"
        );
        assert!(
            env.iter()
                .any(|e| e.starts_with("JSON=") && e.contains("k")),
            "JSON lost: {env:?}"
        );
        // And the structural inline forms STILL parse (depends/healthcheck read children).
        let y2 = "services:\n  db:\n    image: r\n    healthcheck:\n      test: [\"CMD\",\"true\"]\n  app:\n    image: a\n    depends_on: {db: {condition: service_healthy}}\n";
        let app = boxes(y2).into_iter().find(|b| b.name == "app").unwrap();
        assert_eq!(app.depends_healthy, ["db"]);
    }

    #[test]
    fn env_list_form_host_passthrough() {
        // Extreme vs-Docker regression: a list-form env with a bare `- KEY` (no `=`) is Docker's host
        // pass-through. Passing the bare `KEY` to `--env K=V` aborted the whole box. Now: present in
        // the host → `KEY=<value>`; absent → omitted (never a malformed `--env`).
        std::env::set_var("KERN_T_PASS", "host_val");
        std::env::remove_var("KERN_T_ABSENT");
        let y = "services:\n  a:\n    image: x\n    environment:\n      - PLAIN=v\n      - EQ=a=b=c\n      - KERN_T_PASS\n      - KERN_T_ABSENT\n";
        let env = &boxes(y)[0].env;
        assert!(env.contains(&"PLAIN=v".to_string()), "{env:?}");
        assert!(env.contains(&"EQ=a=b=c".to_string()), "{env:?}"); // only the FIRST `=` splits K/V
        assert!(env.contains(&"KERN_T_PASS=host_val".to_string()), "{env:?}");
        assert!(
            !env.iter().any(|e| e.starts_with("KERN_T_ABSENT")),
            "absent passthrough must be omitted, not a bare/malformed entry: {env:?}"
        );
        std::env::remove_var("KERN_T_PASS");
    }

    #[test]
    fn volume_long_form_reconstructs_to_src_dst() {
        // Extreme vs-Docker regression: a long-form volume (`{type,source,target,read_only}`) was
        // passed to the box's `-v` verbatim as `{…}`, which was rejected → the whole service failed.
        // Now reconstructed to `source:target[:ro]`.
        let y = "services:\n  a:\n    image: x\n    volumes:\n      - type: bind\n        source: ./data\n        target: /data\n        read_only: true\n";
        assert_eq!(boxes(y)[0].volumes, ["./data:/data:ro"]);
        // Without read_only → no :ro suffix.
        let y2 = "services:\n  a:\n    image: x\n    volumes:\n      - type: volume\n        source: myvol\n        target: /store\n";
        assert_eq!(boxes(y2)[0].volumes, ["myvol:/store"]);
        // Short form still passes through untouched.
        let y3 = "services:\n  a:\n    image: x\n    volumes:\n      - ./h:/c:ro\n";
        assert_eq!(boxes(y3)[0].volumes, ["./h:/c:ro"]);
        // A long-form with no source (anonymous/tmpfs) is dropped, not forwarded as a bad `-v`.
        let y4 =
            "services:\n  a:\n    image: x\n    volumes:\n      - {type: tmpfs, target: /tmp}\n";
        assert!(boxes(y4)[0].volumes.is_empty());
    }

    /// `tmpfs:` entries reach the box VERBATIM, and that is the contract now.
    ///
    /// This test used to assert the opposite: that this layer rewrote Docker's option list into
    /// kern's `PATH:size` spelling. That rewriting is gone, and its removal is the fix. It decided
    /// which of the two grammars it was holding by asking whether the suffix contained an `=` at
    /// all, so a list with none in it (`/run:rw`, `/run:exec`, `/run:noexec,nosuid`, every one of
    /// them valid Docker) was forwarded as a SIZE and the service died with "bad size 'rw'". The
    /// same guess made `kern box --tmpfs /run:size=64m` fail while the identical compose entry
    /// worked, which is one binary disagreeing with itself.
    ///
    /// `parse_tmpfs` in kern-cli parses the option list, once, for both. The only thing left to
    /// assert here is that nothing is touched on the way, because anything this layer "helpfully"
    /// normalises is a second grammar growing back.
    #[test]
    fn tmpfs_entries_are_forwarded_verbatim() {
        let t = |y: &str| boxes(y)[0].tmpfs.clone();
        for entry in [
            "/scratch:size=10M,mode=1770,uid=1000",
            "/run",
            "/t:64m",
            "/t:mode=1777",
            "/run:rw,noexec,nosuid,size=64m",
            "/run:exec",
            "/run:ro",
        ] {
            let y = format!("services:\n  a:\n    image: x\n    tmpfs:\n      - {entry}\n");
            assert_eq!(
                t(&y),
                [entry],
                "tmpfs entries must reach --tmpfs unmodified; rewriting one here recreates the \
                 second grammar this removed"
            );
        }
        // The scalar (non-list) spelling reaches it the same way.
        assert_eq!(
            t("services:\n  a:\n    image: x\n    tmpfs: /run\n"),
            ["/run"]
        );
    }

    #[test]
    fn warn_sanitizes_terminal_control_chars() {
        // Hacker-mode regression: a hostile compose key/value must not inject ANSI escapes into a
        // warning. ESC, CR, and other control chars are neutralized to `\xNN`; printable text passes.
        assert_eq!(sanitize_for_terminal("evil\x1b[31mKEY"), "evil\\x1b[31mKEY");
        assert_eq!(sanitize_for_terminal("a\rb\nc"), "a\\x0db\\x0ac");
        assert_eq!(
            sanitize_for_terminal("normal service 'x': ok"),
            "normal service 'x': ok"
        );
        // A unicode value passes through (only CONTROL chars are escaped, not multibyte text).
        assert_eq!(sanitize_for_terminal("café→🦀"), "café→🦀");
    }

    /// TWO ALARMING WARNINGS FOR A STACK THAT HAD NOTHING WRONG WITH IT.
    ///
    /// `stdin_open:` and `tty:` both produced "ignored (unsupported)", matched on the KEY, so
    /// `tty: false` warned about nothing and a working daemon was told a feature was missing.
    /// Reported as getkern#7 against a service that, measured, serves HTTP 200 and stays up with
    /// both keys ignored.
    #[test]
    fn tty_is_silent_and_stdin_open_speaks_only_when_it_is_true() {
        // Both keys parse, in both boolean spellings, and neither breaks the service.
        for v in ["true", "false", "yes", "no"] {
            let y = format!("services:\n  s:\n    image: x\n    tty: {v}\n    stdin_open: {v}\n");
            let boxes = parse(&y).unwrap_or_else(|e| panic!("tty/stdin_open {v} broke parse: {e}"));
            assert_eq!(boxes.len(), 1, "the service must survive {v}");
            assert_eq!(boxes[0].name, "s");
        }

        // The note names the service in both places, and offers a command rather than a verdict.
        let n = stdin_open_note("paseo");
        assert!(
            n.contains("'paseo'") && n.contains("kern exec -it paseo"),
            "{n}"
        );
        assert!(n.contains("EOF"), "it must say what actually differs: {n}");
        // AND IT ANSWERS THE KEY THE READER WROTE. The first version's only remedy was `exec -it`,
        // which answers `tty:`, so somebody who wrote `stdin_open: true` alone was handed a PTY
        // they had not asked for and nothing at all about stdin. A program that needs input needs
        // another way in, and that is the sentence this asserts exists.
        assert!(
            n.contains("as a file, an argument, or an environment variable"),
            "the stdin half needs its own remedy, not the tty one: {n}"
        );
        // NOT "unsupported": nothing is missing, the behaviour is different and that is the point.
        assert!(!n.contains("unsupported"), "{n}");
        assert!(!n.contains("ignored"), "{n}");
        // It is per-service, which a fixed sentence could not be.
        assert_ne!(stdin_open_note("a"), stdin_open_note("b"));

        // `tty` HAS NO NOTE TO GET WRONG: the arm is empty on purpose, so there is no `tty_note`
        // to assert against here. Nor does the loop above prove silence, only that parsing
        // survives: `warn` writes to stderr, which a unit test in this crate cannot capture. The
        // silence is asserted where stderr is readable, in `scripts/acceptance-matrix.sh`.
    }

    #[test]
    fn profiled_service_is_inactive_unless_enabled() {
        // Extreme vs-Docker regression: a `profiles:`-tagged service was warn-and-ignored but STILL
        // STARTED - a service that should be OFF ran. Now it is dropped from the run unless one of its
        // profiles is active via COMPOSE_PROFILES (Docker semantics: a plain `up` = profile-less only).
        let y = "services:\n  always:\n    image: x\n  dbg:\n    image: x\n    profiles: [debug]\n";
        // Ensure no ambient profile leaks in.
        std::env::remove_var("COMPOSE_PROFILES");
        let names: Vec<String> = parse(y).unwrap().into_iter().map(|b| b.name).collect();
        assert_eq!(names, ["always"], "profiled 'dbg' must be dropped");
        // Enable it.
        std::env::set_var("COMPOSE_PROFILES", "debug");
        let names2: Vec<String> = parse(y).unwrap().into_iter().map(|b| b.name).collect();
        assert!(
            names2.contains(&"dbg".to_string()),
            "profile active → dbg present"
        );
        // A depends_on toward a dropped profiled service must NOT fail the topo - the edge is pruned.
        std::env::remove_var("COMPOSE_PROFILES");
        let y2 = "services:\n  app:\n    image: x\n    depends_on: [dbg]\n  dbg:\n    image: x\n    profiles: [debug]\n";
        let parsed = parse(y2).expect("dangling profiled dependency must be pruned, not error");
        let app = parsed.iter().find(|b| b.name == "app").unwrap();
        assert!(app.depends_on.is_empty(), "edge to dropped 'dbg' pruned");
        std::env::remove_var("COMPOSE_PROFILES");
    }

    #[test]
    fn partial_stack_failure_honors_depends_chain() {
        // Pass P3 (the untested angle): a failed service must not start its dependents, but the
        // parser-level guarantee is that the dependency edge exists. (Runtime behaviour - independent
        // services start, dependents don't - is verified live; here we assert the edge is recorded so
        // `validate`/`wait` can enforce it.)
        let y = "services:\n  bad:\n    image: a\n    command: [\"false\"]\n  dep:\n    image: a\n    depends_on: {bad: {condition: service_completed_successfully}}\n";
        let dep = boxes(y).into_iter().find(|b| b.name == "dep").unwrap();
        assert_eq!(dep.depends_completed, ["bad"]);
    }

    #[test]
    fn healthcheck_cmd_exec_vs_shell_vs_bare() {
        // THE EXEC FORM STAYS AN ARGV. It used to be joined into "pg_isready -U app" and run through
        // `/bin/sh -c`, which is a check no shell-less image can ever pass - and `CMD` is the form
        // such an image writes. Measured on Supabase: PostgREST answers `postgrest --ready` every
        // time through `kern exec`, and reported `unhealthy` for as long as the wrapper was there.
        let y = "services:\n  a:\n    image: alpine\n    healthcheck:\n      test: [\"CMD\", \"pg_isready\", \"-U\", \"app\"]\n";
        let b = &boxes(y)[0];
        assert_eq!(b.health_argv, ["pg_isready", "-U", "app"]);
        assert_eq!(b.health_cmd, None, "the exec form is not a shell string");
        // An argument WITH A SPACE keeps its boundary; joining made it two arguments.
        let ys = "services:\n  a:\n    image: alpine\n    healthcheck:\n      test: [\"CMD\", \"probe\", \"a b\"]\n";
        assert_eq!(boxes(ys)[0].health_argv, ["probe", "a b"]);
        let y2 = "services:\n  a:\n    image: alpine\n    healthcheck:\n      test: [\"CMD-SHELL\", \"pg_isready || exit 1\"]\n";
        assert_eq!(
            boxes(y2)[0].health_cmd.as_deref(),
            Some("pg_isready || exit 1")
        );
        assert!(
            boxes(y2)[0].health_argv.is_empty(),
            "the shell form is not an argv"
        );
        let y3 =
            "services:\n  a:\n    image: alpine\n    healthcheck:\n      test: curl -f localhost\n";
        // bare string = implicit CMD-SHELL → verbatim, NEVER split on spaces
        assert_eq!(
            boxes(y3)[0].health_cmd.as_deref(),
            Some("curl -f localhost")
        );
    }

    #[test]
    fn healthcheck_test_reads_present_representation_not_expected() {
        // Pass P1 "third state": `healthcheck.test` is SOMETIMES a string (CMD-SHELL) and SOMETIMES a
        // list (exec). With the dual scalar+children representation, the converter must read whichever
        // is PRESENT for the value's form, not blindly the same one - else the block/inline × list/bare
        // matrix drops or mis-parses a cell. All four cells must resolve to the same command.
        //
        // The command is the same in all four; the FORM is not, and both halves are asserted: a
        // list cell must land in `health_argv` (exec, no shell) and a string cell in `health_cmd`.
        let cases = [
            // (yaml, argv, shell)
            ("services:\n  a:\n    image: r\n    healthcheck:\n      test: [\"CMD\",\"redis-cli\",\"ping\"]\n", true), // block list
            ("services:\n  a:\n    image: r\n    healthcheck: {test: [\"CMD\",\"redis-cli\",\"ping\"]}\n", true), // inline list
            ("services:\n  a:\n    image: r\n    healthcheck:\n      test: \"redis-cli ping\"\n", false), // block bare-string
            ("services:\n  a:\n    image: r\n    healthcheck: {test: \"redis-cli ping\"}\n", false), // inline bare-string
        ];
        for (y, exec) in cases {
            let b = &boxes(y)[0];
            if exec {
                assert_eq!(b.health_argv, ["redis-cli", "ping"], "for:\n{y}");
                assert_eq!(b.health_cmd, None, "for:\n{y}");
            } else {
                assert_eq!(b.health_cmd.as_deref(), Some("redis-cli ping"), "for:\n{y}");
                assert!(b.health_argv.is_empty(), "for:\n{y}");
            }
            // Whichever form, the box HAS a check: this is the question every `service_healthy`
            // gate asks, and answering it from `health_cmd` alone degraded a real gate.
            assert!(b.has_health(), "for:\n{y}");
        }
    }

    /// A COMMA INSIDE AN ESCAPED QUOTE MUST NOT SPLIT, and it did.
    ///
    /// The scanner tracked quotes and not escapes, so `\"` read as the closing quote and the next
    /// comma cut the value in half. The cases below are the shapes that reach it from a real file.
    #[test]
    fn a_comma_inside_a_quoted_scalar_never_splits_it() {
        // The exact defect: an escaped quote, then a comma.
        assert_eq!(
            split_top_commas(r#""CMD-SHELL", "echo \"hi, there\"""#),
            vec![r#""CMD-SHELL""#, r#" "echo \"hi, there\"""#]
        );
        // An ODD number of escaped quotes was the case that broke; an even number used to
        // self-correct, which is why this went unnoticed for so long. Both must hold.
        assert_eq!(
            split_top_commas(r#""a", "x \" y, z""#),
            vec![r#""a""#, r#" "x \" y, z""#]
        );
        assert_eq!(
            split_top_commas(r#""a", "x \" y \" z, w""#),
            vec![r#""a""#, r#" "x \" y \" z, w""#]
        );
        // `\\` is a literal backslash, so the `"` after it DOES close the scalar and the comma
        // after that DOES split. Getting this wrong in the other direction merges two items.
        assert_eq!(
            split_top_commas(r#""a\\", "b""#),
            vec![r#""a\\""#, r#" "b""#]
        );
        // A plain comma inside quotes, no escapes involved.
        assert_eq!(
            split_top_commas(r#""a,b", "c""#),
            vec![r#""a,b""#, r#" "c""#]
        );
    }

    /// SINGLE QUOTES TAKE NO BACKSLASH ESCAPE, and treating them like double quotes would be a
    /// second defect wearing the first one's clothes.
    ///
    /// YAML 1.2 gives `'…'` exactly one escape, `''`, meaning a literal quote. A backslash inside is
    /// an ordinary character, so a Windows path ending in one must not swallow the closing quote.
    #[test]
    fn single_quotes_follow_yamls_rule_and_not_the_double_quoted_one() {
        // `''` is a literal quote and does NOT close: the comma stays inside.
        assert_eq!(
            split_top_commas("'a''b, c', 'd'"),
            vec!["'a''b, c'", " 'd'"]
        );
        // A backslash is ORDINARY here. If it were treated as an escape, the closing quote would be
        // consumed and the following comma would stop splitting.
        assert_eq!(
            split_top_commas(r"'C:\path\', 'next'"),
            vec![r"'C:\path\'", " 'next'"]
        );
        // And a double quote inside single quotes is just a character.
        assert_eq!(
            split_top_commas(r#"'say "hi, x"', 'b'"#),
            vec![r#"'say "hi, x"'"#, " 'b'"]
        );
    }

    /// THE SCANNER MUST NOT PANIC OR RUN PAST THE END ON MALFORMED INPUT.
    ///
    /// A compose file is third-party text. Every shape here is one a hostile or merely broken file
    /// can contain, and none of them may abort the parse or lose the rest of the line.
    #[test]
    fn the_scanner_is_total_on_malformed_input() {
        // A trailing lone backslash inside a string: the escape has nothing to consume.
        assert_eq!(split_top_commas(r#""a\"#), vec![r#""a\"#]);
        assert_eq!(split_top_commas(r#""a", "b\"#), vec![r#""a""#, r#" "b\"#]);
        // An unterminated string swallows the rest, which is what a quote means.
        assert_eq!(split_top_commas(r#""a, b"#), vec![r#""a, b"#]);
        assert_eq!(split_top_commas("'a, b"), vec!["'a, b"]);
        // AN UNMATCHED CLOSER MUST NOT POISON THE REST OF THE LINE. Without the clamp the depth
        // goes negative and every later comma stops splitting: one stray character silently
        // swallowing everything after it.
        assert_eq!(split_top_commas("a], b, c"), vec!["a]", " b", " c"]);
        assert_eq!(split_top_commas("a}, b"), vec!["a}", " b"]);
        // Nesting still suppresses splitting at depth.
        assert_eq!(split_top_commas("a, [b, c], d"), vec!["a", " [b, c]", " d"]);
        assert_eq!(
            split_top_commas("{k: 1, j: 2}, x"),
            vec!["{k: 1, j: 2}", " x"]
        );
        // Degenerate inputs.
        assert_eq!(split_top_commas(""), vec![""]);
        assert_eq!(split_top_commas(","), vec!["", ""]);
        assert_eq!(split_top_commas("a,"), vec!["a", ""]);
        // Multi-byte characters on both sides of a separator: the byte offsets must land on
        // character boundaries or the slicing panics.
        assert_eq!(split_top_commas("caffè, però"), vec!["caffè", " però"]);
        assert_eq!(
            split_top_commas(r#""caffè \" x, y", "però""#),
            vec![r#""caffè \" x, y""#, r#" "però""#]
        );
    }

    /// A DETERMINISTIC SWEEP WHOSE GROUND TRUTH COMES FROM CONSTRUCTION.
    ///
    /// `split_top_commas` is a hand-written parser over a format with quotes and escapes, and the
    /// defect it shipped with - `\"` read as a closing quote - is the same family as a size parser
    /// accepting a value it then mis-reads: output that does not correspond to input. The cases
    /// above cover the shapes somebody thought of; this covers the combinations nobody did.
    ///
    /// ## The property this does NOT use, and why
    ///
    /// The first version of this asserted that the pieces rejoined with commas reproduce the input.
    /// It passed. It also passed with the depth counter removed, with the escape handling removed,
    /// and with the scanner advancing by one byte instead of one character - THREE injected defects,
    /// three greens. The property is a tautology for a comma splitter: rejoining with commas
    /// rebuilds the input wherever you split, so it constrains nothing about the decision being
    /// made. A sweep of 2801 inputs that cannot fail is worth less than one case that can.
    ///
    /// ## What replaces it
    ///
    /// The inputs are BUILT from atoms whose answer is known by construction: each atom is a string
    /// that contains no top-level comma, so joining N of them with commas must return exactly those
    /// N atoms. No oracle to write, nothing circular, and the assertion is about WHICH commas split
    /// rather than about the bytes surviving. Every atom below carries the feature that decides the
    /// scanner's state, and a comma hidden behind it.
    #[test]
    fn only_top_level_commas_split_over_every_combination_of_atoms() {
        // Each atom contains a comma that must NOT split, behind a different mechanism.
        const ATOMS: &[&str] = &[
            "\"a,b\"",        // a comma inside double quotes
            "'c,d'",          // a comma inside single quotes
            "[1, 2]",         // a comma inside brackets
            "{k: 1, j: 2}",   // a comma inside braces
            r#""x\", y""#,    // a comma after an ESCAPED quote: the defect that shipped
            "'p''q, r'",      // a comma after `''`, the only escape single quotes have
            r"'C:\path\, x'", // a backslash inside single quotes is ORDINARY, not an escape
            "plain",          // no mechanism at all
            "caffè, però",    // multi-byte on both sides of a comma... which DOES split
        ];
        // The last atom is the exception and is handled apart: it has a top-level comma on purpose,
        // to prove the sweep is not simply refusing to split anything.
        let safe = &ATOMS[..ATOMS.len() - 1];

        let mut checked = 0usize;
        for len in 1..=3usize {
            let total = safe.len().pow(len as u32);
            for n in 0..total {
                let mut chosen: Vec<&str> = Vec::with_capacity(len);
                let mut rest = n;
                for _ in 0..len {
                    chosen.push(safe[rest % safe.len()]);
                    rest /= safe.len();
                }
                let input = chosen.join(",");
                let got = split_top_commas(&input);
                assert_eq!(
                    got, chosen,
                    "input {input:?} split at a comma that is not top-level"
                );
                checked += 1;
            }
        }
        assert_eq!(
            checked,
            8 + 64 + 512,
            "the sweep did not cover what it claims to: a sweep that shrinks silently stops finding things"
        );

        // THE CONTROL IN THE OTHER DIRECTION. Without this the whole case would pass against a
        // scanner that never splits at all, which is the mirror of the tautology it replaced.
        assert_eq!(split_top_commas("caffè, però"), vec!["caffè", " però"]);
        assert_eq!(split_top_commas("a,b,c"), vec!["a", "b", "c"]);
        assert_eq!(
            split_top_commas(r#""a,b",plain,[1, 2]"#),
            vec!["\"a,b\"", "plain", "[1, 2]"]
        );
    }

    /// THE DEFECT AS A USER MEETS IT: through `healthcheck.test`.
    ///
    /// `CMD-SHELL` takes `rest.first()`, so a split in the wrong place hands the health-checker a
    /// FRAGMENT. The service then reads `unhealthy` forever while answering correctly, and
    /// `depends_on: condition: service_healthy` never opens. This asserts the whole command
    /// survives, which is the property that matters rather than the splitting itself.
    #[test]
    fn a_healthcheck_command_survives_its_own_quoting() {
        let cases = [
            (
                "services:\n  a:\n    image: r\n    healthcheck:\n      test: [\"CMD-SHELL\", \"sh -c \\\"echo hi, there\\\" >/dev/null; exit 0\"]\n",
                "sh -c \"echo hi, there\" >/dev/null; exit 0",
            ),
            // The reporter's shape: a Python one-liner, which carries both an escaped quote and the
            // comma of an `import a,b`.
            (
                "services:\n  a:\n    image: r\n    healthcheck:\n      test: [\"CMD-SHELL\", \"python -c \\\"import sys,os; sys.exit(0)\\\"\"]\n",
                "python -c \"import sys,os; sys.exit(0)\"",
            ),
            // And the simple form that already worked, so a fix that broke it would show here.
            (
                "services:\n  a:\n    image: r\n    healthcheck:\n      test: [\"CMD-SHELL\", \"pg_isready -U postgres\"]\n",
                "pg_isready -U postgres",
            ),
        ];
        for (y, expected) in cases {
            assert_eq!(
                boxes(y)[0].health_cmd.as_deref(),
                Some(expected),
                "the health command was truncated for:\n{y}"
            );
        }
        // EXEC FORM WITH A COMMA IN AN ARGUMENT, and it stays ONE argument. The joined version read
        // `sh -c echo a,b`, which - run through a second shell - executes `echo` with no operand and
        // `a,b` as `$0`: the check silently stopped being the check that was written.
        let y = "services:\n  a:\n    image: r\n    healthcheck:\n      test: [\"CMD\", \"sh\", \"-c\", \"echo a,b\"]\n";
        assert_eq!(boxes(y)[0].health_argv, ["sh", "-c", "echo a,b"]);
    }

    #[test]
    fn ports_reconstructs_and_warns() {
        let y = "services:\n  a:\n    image: alpine\n    ports:\n      - \"8080:80\"\n";
        assert_eq!(boxes(y)[0].ports, ["8080:80"]);
    }

    /// A BLOCK SEQUENCE AT ITS KEY'S OWN INDENTATION IS THE SAME SEQUENCE, and kern used to drop it
    /// entirely, in silence.
    ///
    /// YAML lets the `-` sit at the key's column (the dash is itself an indentation indicator), and
    /// that is not a curiosity: it is what `docker compose config` prints, what every YAML dumper
    /// emits, and how a large share of hand-written files look. kern's dedent rule popped the key's
    /// level when it saw an item at the same column, so the items landed on the parent mapping,
    /// where nothing reads them. The key parsed, the value vanished, nothing was warned, exit 0.
    ///
    /// MEASURED: 16 files of a 240-file corpus write at least one sequence this way - `volumes` 20
    /// times, `cap_add` 14, `security_opt` 12, `devices` 11, `ports` 10, `depends_on` 4. Every one
    /// of them was counted COMPATIBLE by the compat-rate script, because a rate that reads kern's
    /// own silence cannot see what kern never noticed.
    ///
    /// Found by running Zabbix, where the only visible symptom was `healthcheck test not
    /// convertible` on five services.
    #[test]
    fn a_sequence_at_its_keys_own_indentation_is_not_dropped() {
        let y = concat!(
            "services:\n",
            "  web:\n",
            "    image: nginx\n",
            "    ports:\n",
            "    - \"8080:80\"\n",
            "    - \"8443:443\"\n",
            "    environment:\n",
            "    - K=V\n",
            "    depends_on:\n",
            "    - db\n",
            "    command:\n",
            "    - nginx\n",
            "    - -g\n",
            "    - daemon off;\n",
            "    healthcheck:\n",
            "      test:\n",
            "      - CMD-SHELL\n",
            "      - curl -f localhost || exit 1\n",
            "  db:\n",
            "    image: alpine\n",
        );
        let bs = boxes(y);
        let web = bs.iter().find(|b| b.name == "web").expect("web");
        assert_eq!(web.ports, ["8080:80", "8443:443"]);
        assert_eq!(web.env, ["K=V"]);
        assert_eq!(web.depends_on, ["db"]);
        assert_eq!(web.command, ["nginx", "-g", "daemon off;"]);
        assert_eq!(
            web.health_cmd.as_deref(),
            Some("curl -f localhost || exit 1")
        );
        // The service AFTER the compact block is still its own service: the dedent must still end
        // the sequence when a key at a smaller column arrives.
        assert_eq!(bs.len(), 2);
        assert_eq!(bs[1].image.as_deref(), Some("alpine"));

        // THE DEEPER STYLE MUST NOT HAVE MOVED. It is the same file with two more spaces, and a fix
        // that traded one spelling for the other would be no fix at all.
        let deep = concat!(
            "services:\n",
            "  web:\n",
            "    image: nginx\n",
            "    ports:\n",
            "      - \"8080:80\"\n",
            "    depends_on:\n",
            "      - db\n",
            "  db:\n",
            "    image: alpine\n",
        );
        let bs = boxes(deep);
        assert_eq!(bs[0].ports, ["8080:80"]);
        assert_eq!(bs[0].depends_on, ["db"]);
        assert_eq!(bs.len(), 2);

        // A list of MAPPINGS in the compact style (the long-form port) folds the same way.
        let maps = concat!(
            "services:\n",
            "  web:\n",
            "    image: nginx\n",
            "    ports:\n",
            "    - target: 80\n",
            "      published: 8080\n",
            "    - target: 443\n",
            "      published: 8443\n",
        );
        assert_eq!(boxes(maps)[0].ports, ["8080:80", "8443:443"]);

        // COLUMN ZERO is the boundary the rule has to survive, because there the pop-at-equal has
        // nothing left to pop: a top-level key whose items sit at its own indentation (`include:`
        // is written this way in the spec's own examples) is followed by `services:` at the same
        // column 0. Asked for by a later pass as the case a dedent rule is most likely to get wrong.
        // The key is an `x-` extension and not `include:` itself, because `include:` is READ now and
        // needs its files on disk; the tree builder sees the identical shape either way, and
        // `include:` has its own tests beside `parse_stack_file_at`.
        let top = concat!(
            "x-items:\n",
            "- ./other.yml\n",
            "services:\n",
            "  web:\n",
            "    image: nginx\n",
            "volumes:\n",
            "- data\n",
            "networks:\n",
            "  default:\n",
            "    driver: bridge\n",
        );
        let bs = boxes(top);
        assert_eq!(bs.len(), 1, "services after a column-0 sequence");
        assert_eq!(bs[0].name, "web");
        assert_eq!(bs[0].image.as_deref(), Some("nginx"));
    }

    #[test]
    fn ports_long_form_rebuilt_from_fields() {
        let y = "services:\n  a:\n    image: alpine\n    ports:\n      - {target: 80, published: 8080}\n";
        assert_eq!(boxes(y)[0].ports, ["8080:80"]);
    }

    #[test]
    fn ports_udp_is_published_not_silently_tcp() {
        // `kern box -p host:box/udp` has a real UDP forwarder, so compose must PUBLISH udp rather
        // than drop it: the same mapping working through the CLI and vanishing through compose was
        // two paths disagreeing about one input. What it must never do is convert it to TCP.
        let y = "services:\n  a:\n    image: alpine\n    ports:\n      - \"5353:5353/udp\"\n";
        assert_eq!(boxes(y)[0].ports, ["5353:5353/udp"]);
        // A protocol with no forwarder is still refused rather than silently treated as TCP.
        let sctp = "services:\n  a:\n    image: alpine\n    ports:\n      - \"5353:5353/sctp\"\n";
        assert!(
            boxes(sctp)[0].ports.is_empty(),
            "sctp has no forwarder: skipped, never tcp"
        );
    }

    #[test]
    fn restart_always_is_honored_on_any_exit() {
        let y = "services:\n  a:\n    image: alpine\n    restart: always\n";
        let b = &boxes(y)[0];
        assert!(
            b.restart && b.restart_always,
            "`always` restarts on ANY exit (not degraded to on-failure)"
        );
    }

    #[test]
    fn build_short_and_long_form() {
        let y = "services:\n  a:\n    build: ./svc\n";
        let bd = boxes(y)[0].build.clone().unwrap();
        assert_eq!(bd.context, "./svc");
        let y2 =
            "services:\n  a:\n    build:\n      context: ./svc\n      dockerfile: Custom.file\n";
        let bd2 = boxes(y2)[0].build.clone().unwrap();
        assert_eq!(bd2.context, "./svc");
        assert_eq!(bd2.dockerfile.as_deref(), Some("Custom.file"));
    }

    /// A KEY WITH NO VALUE TAKES ITS VALUE FROM THE ENVIRONMENT, WHICH INCLUDES THE PROJECT `.env`.
    ///
    /// Sentry self-hosted writes it with the reason in a comment above the keys - "Leaving the value
    /// empty to just pass whatever is set on the host system (or in the .env file)" - and its `.env`
    /// sets both. Read as an empty value instead, `SENTRY_EVENT_RETENTION_DAYS=` reached the box and
    /// Sentry's own config died on `int("")` at every start of the `web` service.
    ///
    /// The other half is pinned by `unresolvable_var_substitutes_empty_never_literal`: an unset
    /// `${VAR}` is indistinguishable from a bare key here (both `scalar: None`) and must stay the
    /// empty string Docker gives it. Deciding by whether the name is BOUND is what satisfies both.
    #[test]
    fn a_valueless_key_passes_the_environment_through_including_the_dotenv() {
        let de = crate::parse_dotenv("SENTRY_EVENT_RETENTION_DAYS=90\n");
        let y = concat!(
            "services:\n",
            "  web:\n",
            "    image: x\n",
            "    environment:\n",
            "      SENTRY_EVENT_RETENTION_DAYS:\n",
            "      NON_LEGATO_DA_NESSUNA_PARTE:\n",
        );
        let boxes =
            parse_with_env(y, &de, false, crate::StackNet::Pod, None, false).expect("parses");
        let env = &boxes[0].env;
        assert!(
            env.contains(&"SENTRY_EVENT_RETENTION_DAYS=90".to_string()),
            "the .env value must be passed through: {env:?}"
        );
        // Bound NOWHERE: Docker does not pass the variable at all, and neither does kern. Passed as
        // an empty string it is worse than absent - Sentry's own config reads `value[0]` on it and
        // dies with `IndexError: string index out of range`.
        assert!(
            !env.iter()
                .any(|e| e.starts_with("NON_LEGATO_DA_NESSUNA_PARTE")),
            "a valueless key bound nowhere is omitted, not passed empty: {env:?}"
        );
        // ...while a value that RESOLVED to nothing is the empty string, which is the other half of
        // the same distinction.
        let y2 =
            "services:\n  web:\n    image: x\n    environment:\n      K: ${KERN_UNSET_ABC_XYZ}\n";
        let b2 = parse_with_env(y2, &de, false, crate::StackNet::Pod, None, false).expect("parses");
        assert!(
            b2[0].env.contains(&"K=".to_string()),
            "an unset reference is Docker's empty string: {:?}",
            b2[0].env
        );
    }

    /// A BARE BUILD ARG TAKES ITS VALUE FROM THE PROJECT `.env` TOO, not from the shell alone.
    ///
    /// `args: [SENTRY_IMAGE]` against a `.env` that sets `SENTRY_IMAGE` is Sentry self-hosted's own
    /// build, and its Dockerfile is `ARG SENTRY_IMAGE` / `FROM ${SENTRY_IMAGE}`: with the value
    /// unresolved the image is built `FROM` nothing. MEASURED - kern stopped with `Dockerfile line
    /// 2: FROM needs an image reference` while `docker compose build` builds it.
    ///
    /// The shell still wins, and `environment:` is deliberately NOT changed: no measurement says a
    /// bare name there reads the `.env`, and putting a value into a container that Docker may not
    /// put there is the kind of guess this parser does not make.
    #[test]
    fn a_bare_build_arg_resolves_from_the_project_env() {
        let de = crate::parse_dotenv("SENTRY_IMAGE=ghcr.io/getsentry/sentry:nightly\n");
        let y = concat!(
            "services:\n",
            "  web:\n",
            "    build:\n",
            "      context: ./sentry\n",
            "      args:\n",
            "      - SENTRY_IMAGE\n",
            "      - EXPLICIT=1\n",
            "      - ASSENTE_OVUNQUE\n",
        );
        let boxes = parse_with_env(y, &de, false, crate::StackNet::Pod, None, false)
            .expect("parses with .env");
        let args = boxes[0].build.clone().expect("build directive").args;
        assert!(
            args.contains(&"SENTRY_IMAGE=ghcr.io/getsentry/sentry:nightly".to_string()),
            "the bare name must resolve from the .env: {args:?}"
        );
        assert!(args.contains(&"EXPLICIT=1".to_string()));
        // Unresolvable anywhere: Docker leaves such an arg UNSET rather than setting it empty, so
        // the Dockerfile's own `ARG x=default` still applies.
        assert!(
            !args.iter().any(|a| a.starts_with("ASSENTE_OVUNQUE")),
            "an unresolved passthrough must not be forwarded at all: {args:?}"
        );
        // Without a `.env` the same file resolves nothing, which is what made this visible.
        let bare = parse_with_env(
            y,
            &crate::DotEnv::default(),
            false,
            crate::StackNet::Pod,
            None,
            false,
        )
        .expect("parses");
        let args = bare[0].build.clone().expect("build directive").args;
        assert!(
            !args.iter().any(|a| a.starts_with("SENTRY_IMAGE")),
            "no .env and no shell value: nothing to pass through ({args:?})"
        );
    }

    #[test]
    fn rejects_anchors_aliases_tabs_multidoc_blockscalar() {
        // Block-level anchors are SUPPORTED now (see yaml_anchors_and_merge_keys_expand_with_override):
        // an anchored service with no alias just parses.
        assert!(parse("services:\n  a: &anchor\n    image: alpine\n").is_ok());
        // A block-level alias to an UNDEFINED anchor is still an error - a clear "unknown anchor", never
        // the literal `*alias` reaching the box.
        assert!(parse("services:\n  a:\n    image: *alias\n").is_err());
        assert!(parse("services:\n\timage: alpine\n").is_err()); // tab
        assert!(
            parse("services:\n  a:\n    image: alpine\n---\nservices:\n  b:\n    image: x\n")
                .is_err()
        );
        assert!(parse("services:\n  a:\n    command: |\n      echo hi\n").is_err());
        // block scalar
        // Audit regression: an anchor/alias in LIST-ITEM position must be refused too - it used to
        // slip past both the `t`-prefix check (line starts with `- `) and `value_after_colon` (a list
        // item has no `:`), reaching the box as the literal `*boom`. `after_seq_markers` closes it.
        assert!(
            parse("services:\n  a:\n    image: alpine\n    command:\n      - *boom\n").is_err()
        );
        // An anchor on a scalar item is YAML docker accepts (see
        // `an_anchor_on_a_list_item_is_registered_and_its_alias_reads_the_same_value`); one with no
        // value on its line (a mapping item) is still refused, never left as a literal `&x`.
        assert!(parse("services:\n  a:\n    image: alpine\n    command:\n      - &x\n").is_err());
        // A hyphen that is NOT a sequence marker (a value that begins with '-', e.g. a flag) must NOT
        // be mistaken for one and must still parse.
        assert!(
            parse("services:\n  a:\n    image: alpine\n    command:\n      - --version\n").is_ok()
        );
        // An anchor/alias as a structural token must be refused in EVERY inline position - the two
        // positional checks only see line-start / after-`:`. `line_has_inline_anchor` closes this by
        // construction (a token-opening `&`/`*` outside quotes), not by an opener list, so a value
        // (`[*x]`), a nested value (`{test: [*x]}`), AND a KEY (`{&a k: v}`) are all caught.
        assert!(parse("services:\n  a:\n    image: alpine\n    command: [*boom, x]\n").is_err());
        assert!(
            parse("services:\n  a:\n    image: alpine\n    healthcheck: {test: *boom}\n").is_err()
        );
        assert!(parse("services:\n  a:\n    image: alpine\n    environment: {K: &a v}\n").is_err());
        // Anchor as a MAP KEY, and alias NESTED inside a `{…}`-wrapped `[…]` - the cases an opener
        // list ("preceded by `[{,:`") had to reason about; the token-start definition covers them.
        assert!(parse("services:\n  a:\n    image: x\n    environment: {&a k: v}\n").is_err());
        assert!(parse("services:\n  a:\n    image: x\n    healthcheck: {test: [*a]}\n").is_err());
        // No FALSE POSITIVES: a `*`/`&` preceded by scalar content (a glob, arithmetic, an `&` in a
        // value, or anything inside quotes) is NOT a token-opening anchor and must still parse.
        assert!(parse("services:\n  a:\n    image: my*repo/x\n").is_ok());
        assert!(parse("services:\n  a:\n    image: x\n    command: [\"echo\", \"2*2\"]\n").is_ok());
        assert!(parse("services:\n  a:\n    image: x\n    environment: {K: \"v*v\"}\n").is_ok());
        assert!(
            parse("services:\n  a:\n    image: x\n    environment: {URL: \"a&b=c\"}\n").is_ok()
        );
    }

    #[test]
    fn inline_anchor_detection_matches_an_independent_oracle() {
        // Completeness PROOF (not enumeration): generate lines with `&`/`*` in every position among a
        // small alphabet, and check `line_has_inline_anchor` against an INDEPENDENT oracle written a
        // different way - a right-to-left scan that, for each unquoted `&`/`*`, walks back over spaces
        // and asks "is the previous significant char scalar content?". If the two ever disagree, either
        // the guard misses a token-opening anchor (a hole) or over-flags a scalar (a false positive).
        fn oracle(line: &str) -> bool {
            let b = line.as_bytes();
            // Mark which byte offsets are inside quotes (single OR double, no escapes in YAML flow).
            let mut inq = vec![false; b.len()];
            let (mut q, mut i) = (0u8, 0usize);
            while i < b.len() {
                if q != 0 {
                    inq[i] = true; // the closing quote itself counts as "in quote" for this mark
                    if b[i] == q {
                        q = 0;
                    }
                } else if b[i] == b'"' || b[i] == b'\'' {
                    q = b[i];
                    inq[i] = true;
                }
                i += 1;
            }
            // Flow-collection depth entering each byte (outside quotes). A token-opening `&`/`*` is only
            // refused when it sits INSIDE a `[…]`/`{…}` - block-level anchors/aliases are supported.
            let mut depth_at = vec![0i32; b.len()];
            let mut d = 0i32;
            for (idx, &c) in b.iter().enumerate() {
                depth_at[idx] = d;
                if inq[idx] {
                    continue;
                }
                match c {
                    b'[' | b'{' => d += 1,
                    b']' | b'}' => d = (d - 1).max(0),
                    _ => {}
                }
            }
            let is_content = |c: u8| {
                c.is_ascii_alphanumeric()
                    || matches!(c, b'_' | b'-' | b'.' | b'/' | b'%' | b'@' | b'+' | b'~')
            };
            for (idx, &c) in b.iter().enumerate() {
                if (c == b'&' || c == b'*') && !inq[idx] {
                    // Walk left over spaces to the previous significant, non-quoted byte. A `&`/`*` is
                    // itself "already inside a value" if IT was preceded by content, so we treat a
                    // preceding `&`/`*` as content too (skip past it and keep looking) - a `b&*` run is
                    // one plain scalar, not two anchors. This mirrors the guard's forward `prev_content`
                    // latch; writing the walk L→R-independently (here R→L) is what makes it a check.
                    let mut j = idx;
                    let prev_is_content = loop {
                        if j == 0 {
                            break false; // line start → opens a token
                        }
                        j -= 1;
                        if b[j] == b' ' || b[j] == b'\t' {
                            continue;
                        }
                        if inq[j] && (b[j] == b'"' || b[j] == b'\'') {
                            break false; // a quote is a scalar boundary, not content
                        }
                        if b[j] == b'&' || b[j] == b'*' {
                            continue; // part of the same scalar run - keep walking back
                        }
                        if !inq[j] && (b[j] == b']' || b[j] == b'}') {
                            break true; // a CLOSED flow collection is content-like (the guard latches
                                        // prev_content=true on `]`/`}`), so a following `&`/`*` is not
                                        // a token opener
                        }
                        break !inq[j] && is_content(b[j]);
                    };
                    if !prev_is_content && depth_at[idx] > 0 {
                        return true;
                    }
                }
            }
            false
        }
        let alphabet: [u8; 14] = *b"&* \t[]{}:,\"'ab";
        let mut state: u64 = 0xDEAD_BEEF_CAFE_1234;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for _ in 0..50_000 {
            let len = next() % 14;
            let mut line = String::new();
            for _ in 0..len {
                line.push(alphabet[next() % alphabet.len()] as char);
            }
            assert_eq!(
                line_has_inline_anchor(&line),
                oracle(&line),
                "guard vs oracle disagree on {line:?}"
            );
        }
    }

    #[test]
    fn no_services_is_an_error() {
        assert!(parse("version: \"3\"\nvolumes:\n  data:\n").is_err());
    }

    #[test]
    fn yaml_anchors_and_merge_keys_expand_with_override() {
        // The DRY pattern real compose files use: an `x-*` template anchored with `&`, merged into
        // services with `<<: *name`, plus a per-service key that OVERRIDES a merged one.
        let y = r#"x-common: &common
  restart: always
  environment:
    - SHARED=yes

services:
  a:
    <<: *common
    image: alpine
    command: echo a
  b:
    <<: *common
    image: nginx
    restart: "no"
"#;
        let b = boxes(y);
        assert_eq!(b.len(), 2);
        let a = b.iter().find(|x| x.name == "a").unwrap();
        assert_eq!(a.image.as_deref(), Some("alpine"));
        assert!(a.restart, "a inherits `restart: always` from the merge");
        assert_eq!(a.env, ["SHARED=yes"]);
        let bb = b.iter().find(|x| x.name == "b").unwrap();
        assert_eq!(bb.image.as_deref(), Some("nginx"));
        assert!(
            !bb.restart,
            "b's own `restart: no` WINS over the merged `always`"
        );
        assert_eq!(bb.env, ["SHARED=yes"], "b still inherits the merged env");
    }

    #[test]
    fn an_anchor_on_a_list_item_is_registered_and_its_alias_reads_the_same_value() {
        // stable-diffusion-webui-docker's shape, MEASURED refused by kern ("YAML anchors in a sequence
        // item are not supported") and accepted by docker compose: each volume of the template is
        // anchored on its list item, one service merges the template, another reuses one volume.
        let y = r#"x-base_service: &base_service
    volumes:
      - &v1 ./data:/data
      - &v2 ./output:/output
    command:
      - &flag "--listen"

services:
  download:
    image: alpine
    volumes:
      - *v1
    command:
      - *flag
      - *v2
  auto:
    <<: *base_service
    image: alpine
"#;
        let b = boxes(y);
        let auto = b.iter().find(|x| x.name == "auto").unwrap();
        assert_eq!(
            auto.volumes.len(),
            2,
            "the merged template's volumes: {:?}",
            auto.volumes
        );
        assert!(
            auto.volumes.iter().all(|v| !v.contains('&')),
            "the anchor marker reached a volume: {:?}",
            auto.volumes
        );
        assert!(auto.volumes[0].ends_with(":/data") && auto.volumes[1].ends_with(":/output"));
        let dl = b.iter().find(|x| x.name == "download").unwrap();
        assert_eq!(dl.volumes.len(), 1);
        assert_eq!(
            dl.volumes[0], auto.volumes[0],
            "`- *v1` is the anchored volume"
        );
        assert_eq!(
            dl.command,
            ["--listen", "./output:/output"],
            "aliases of scalar items"
        );
    }

    #[test]
    fn yaml_value_alias_expands() {
        let y =
            "x-img: &img alpine:3.19\nservices:\n  a:\n    image: *img\n    command: \"true\"\n";
        assert_eq!(boxes(y)[0].image.as_deref(), Some("alpine:3.19"));
    }

    #[test]
    fn unknown_alias_is_a_clear_error_not_a_silent_literal() {
        assert!(parse("services:\n  a:\n    image: alpine\n    command: *nope\n").is_err());
    }

    #[test]
    fn a_flow_collection_past_the_reader_depth_is_refused_by_name() {
        // MEASURED before: `labels:` with 70 nested `[` on one line, or one per line, grew
        // `kern compose config` past 4 GiB in 0.8 s and aborted.
        let deep = |n: usize| "[".repeat(n) + &"]".repeat(n);
        let one_line = format!(
            "services:\n  a:\n    image: alpine\n    labels: {}\n",
            deep(70)
        );
        let e = parse(&one_line).expect_err("70 levels parsed");
        assert!(e.contains("nested deeper than 64"), "{e}");
        let mut split = String::from("services:\n  a:\n    image: alpine\n    labels:\n");
        split.push_str(&"      [\n".repeat(70));
        split.push_str(&"      ]\n".repeat(70));
        let e = parse(&split).expect_err("70 split levels parsed");
        assert!(e.contains("nested deeper than 64"), "{e}");
        // At the limit, and with brackets inside quotes, nothing is refused for depth.
        let at = format!(
            "services:\n  a:\n    image: alpine\n    command: {}\n",
            deep(64)
        );
        assert!(!parse(&at)
            .err()
            .unwrap_or_default()
            .contains("nested deeper"));
        let quoted = format!(
            "services:\n  a:\n    image: alpine\n    command: [\"{}\"]\n",
            deep(70)
        );
        assert!(parse(&quoted).is_ok());
    }

    #[test]
    fn billion_laughs_bomb_is_refused_by_the_budget_not_followed() {
        // A block-level alias-of-alias chain that would expand to 10^4 nodes: each level references the
        // previous anchor ten times. The node budget must REFUSE it (bounded time/memory), not
        // materialize the bomb. (Flow-collection aliases like `&b [*a,*a]` are refused earlier still.)
        let mut y = String::from("x-a0: &a0\n  k: v\n");
        for lvl in 1..=4 {
            y.push_str(&format!("x-a{lvl}: &a{lvl}\n"));
            for k in 0..10 {
                y.push_str(&format!("  k{k}: *a{}\n", lvl - 1));
            }
        }
        y.push_str("services:\n  boom:\n    image: alpine\n    command: *a4\n");
        assert!(
            parse(&y).is_err(),
            "billion-laughs must be refused by the node budget"
        );
    }

    #[test]
    fn block_scalar_literal_list_form_keeps_newlines() {
        // Apache Airflow's form: a `- |` list-item block scalar carrying a multi-line shell script,
        // whose `#` comments are LITERAL and whose line breaks are preserved.
        let y = "services:\n  a:\n    image: alpine\n    command:\n      - -c\n      - |\n        echo one   # not a yaml comment\n        echo two\n";
        let c = &boxes(y)[0].command;
        assert_eq!(c[0], "-c");
        assert_eq!(
            // The trailing newline is YAML's default ("clip") chomping: a block scalar keeps
            // exactly one. This expectation used to omit it, pinning a deviation the parser has
            // since stopped making - `|`, `|-` and `|+` all produced the same value, so an
            // indicator an author wrote on purpose did nothing.
            c[1],
            "echo one   # not a yaml comment\necho two\n",
            "literal | keeps newlines, the inline #, and one trailing break"
        );
    }

    #[test]
    fn block_scalar_folded_joins_with_spaces() {
        let y = "services:\n  a:\n    image: alpine\n    command: >\n      echo\n      hello\n      world\n";
        // Folded `>` gives one line, which is then tokenised like any other string command. The
        // trailing newline is clip chomping and is whitespace, so it separates rather than
        // surviving inside the last argument: the shell wrapper that used to keep it is gone.
        assert_eq!(boxes(y)[0].command, ["echo", "hello", "world"]);
    }

    #[test]
    fn multi_line_flow_and_following_line_flow_value() {
        // Sentry's forms: a `[ … ]` split across lines, and a flow value on the line AFTER the key.
        let a = "services:\n  a:\n    image: alpine\n    command: [\n      \"postgres\",\n      \"-c\",\n    ]\n";
        assert_eq!(boxes(a)[0].command, ["postgres", "-c"]);
        let b = "services:\n  a:\n    image: alpine\n    command:\n      [\"postgres\"]\n";
        assert_eq!(boxes(b)[0].command, ["postgres"]);
    }

    #[test]
    fn a_value_may_start_on_the_line_after_its_key() {
        // YAML lets a mapping value begin on the next, more-indented line. Three real shapes from a
        // 240-compose corpus arrived here as `expected key: value`: a quoted scalar spanning two
        // lines (`dteslya/libvirt-in-docker`, a QEMU argument list), a bare alias
        // (`anyenvs/dotfiles`), and a plain scalar after a BLANK line
        // (`DanielMabbett/terraform-provider-jenkinsci`).
        let y = "services:\n  a:\n    image: alpine\n    environment:\n      ARGS:\n        \"-drive file=/seed.iso\n        -netdev tap\"\n";
        let e = &boxes(y)[0].env;
        assert!(
            e.iter()
                .any(|kv| kv == "ARGS=-drive file=/seed.iso -netdev tap"),
            "the two lines fold to one scalar with a single space, as PyYAML reads them: {e:?}"
        );
    }

    #[test]
    fn a_nested_sequence_is_not_folded_up_into_its_key() {
        // THE GUARD ON THE RULE ABOVE, and it is not hypothetical: `colon_index` is quote-aware, so
        // `- "80:80"` carries no top-level colon and would have satisfied every other condition. Fold
        // it and `ports:` becomes the plain scalar `- "80:80"`, i.e. the stack loses its port and
        // says nothing. A dash entry stops the fold.
        // A COLON-FREE SEQUENCE IS THE CASE THAT DISCRIMINATES. `- "8080:80"` is stopped by the
        // `colon_index` guard anyway, so a test written on `ports:` stays green with the dash check
        // removed and proves nothing - measured by mutation before this line was rewritten. `command:`
        // followed by `- echo` has no colon anywhere, so the dash check is the only thing between a
        // two-element argv and the plain scalar `- echo`.
        let y = "services:\n  a:\n    image: alpine\n    command:\n      - echo\n      - ciao\n";
        let c = &boxes(y)[0].command;
        assert_eq!(c.len(), 2, "the sequence stays a sequence: {c:?}");
        assert_eq!(c[0], "echo");
        assert_eq!(c[1], "ciao");
    }

    #[test]
    fn a_sequence_entry_folds_its_continuation_line() {
        // `flow_intro` already handled a `- ` entry whose value OPENS with a quote. This one opens the
        // quote in the middle (`KEY="text`), which YAML reads as a plain scalar where the quote is an
        // ordinary character - and plain scalars fold. From `emysliwietz/latex-email-daemon`.
        let y = "services:\n  a:\n    image: alpine\n    environment:\n      - BODY=\"Riga uno.\n        Riga due.\"\n";
        let e = &boxes(y)[0].env;
        assert!(
            e.iter().any(|kv| kv == "BODY=\"Riga uno. Riga due.\""),
            "the continuation folds with one space: {e:?}"
        );
    }

    #[test]
    fn an_empty_list_item_is_skipped_not_refused() {
        // A bare `-` is a NULL entry in YAML (PyYAML: `{'a': [None, 'x']}`), and in compose it is what
        // an unset `${VAR}` leaves behind. Seven corpus files died on it, all of them `networks:`/
        // `dns:`/`security_opt:` written against a `.env` the reader does not have. Refusing the file
        // was refusing what every real parser accepts; the entry is dropped rather than kept as "",
        // because nothing is named by the empty string.
        let y = "services:\n  a:\n    image: alpine\n    environment:\n      - \n      - REALE=1\n";
        let e = &boxes(y)[0].env;
        assert_eq!(
            e.len(),
            1,
            "the empty entry is gone, the real one stays: {e:?}"
        );
        assert_eq!(e[0], "REALE=1");
    }

    #[test]
    fn multi_line_quoted_scalar_folds_to_a_space() {
        // Appwrite's form: a single-quoted list item whose closing quote is on the NEXT line - YAML
        // folds the line break to a space.
        let y = "services:\n  a:\n    image: alpine\n    command:\n      - -c\n      - 'curl http://x/health\n          >/dev/null'\n";
        let c = &boxes(y)[0].command;
        assert_eq!(c[0], "-c");
        assert_eq!(c[1], "curl http://x/health >/dev/null");
    }

    #[test]
    fn multi_alias_merge_and_bare_anchor_line_the_airflow_sentry_forms() {
        // Real files (Apache Airflow, Sentry, Penpot) put the anchor on its OWN line and merge SEVERAL
        // templates at once: `<<: [*a, *b]`. A per-service key still wins over every merged one.
        let y = "\
x-a:
  &a
  restart: always
  environment:
    - A=1
x-b: &b
  environment:
    - B=2
services:
  web:
    <<: [*a, *b]
    image: nginx
    environment:
      - C=3
";
        let w = &boxes(y)[0];
        assert!(w.restart, "web inherits `restart: always` from *a");
        assert_eq!(
            w.env,
            ["C=3"],
            "web's own `environment` wins over both merges"
        );
    }

    #[test]
    fn leading_document_marker_after_comments_is_ok_but_a_second_doc_is_not() {
        // Airflow's file opens with a licensed comment header, then a `---` document-start - fine.
        let y = "# a licensed header\n#\n---\nservices:\n  a:\n    image: alpine\n";
        assert_eq!(boxes(y)[0].name, "a");
        // A `---` AFTER real content still begins a second document, which we don't read.
        assert!(
            parse("services:\n  a:\n    image: alpine\n---\nservices:\n  b:\n    image: x\n")
                .is_err()
        );
    }

    #[test]
    fn service_without_image_or_build_is_rejected_at_parse() {
        // Field-test edge: a service with neither image nor build must fail at parse with a precise
        // message, not later as an opaque "need --rootfs or --image" from the box.
        let err = parse("services:\n  a:\n    command: [\"echo\", \"hi\"]\n").unwrap_err();
        assert!(err.contains("no `image:`"), "got: {err}");
        // An empty image string counts as absent.
        assert!(parse("services:\n  a:\n    image: \"\"\n").is_err());
    }

    #[test]
    fn unbalanced_inline_collection_is_rejected() {
        // `command: [unterminated` must NOT be silently accepted as the element `[unterminated`.
        assert!(parse("services:\n  a:\n    image: x\n    command: [unterminated\n").is_err());
        assert!(parse("services:\n  a:\n    image: x\n    environment: {K: v\n").is_err());
        // A balanced inline list is fine.
        assert!(parse("services:\n  a:\n    image: x\n    command: [a, b]\n").is_ok());
    }

    #[test]
    fn double_dash_key_is_a_name_not_a_list_item() {
        // `--net:` starts with `-` but is a (bad) KEY, not the list item `-net:`. It must be validated
        // as a service name (→ invalid), not mis-parsed as a sequence element.
        let err = parse("services:\n  --net:\n    image: alpine\n").unwrap_err();
        assert!(
            err.contains("invalid name") || err.contains("--net"),
            "got: {err}"
        );
        // A real list item (`- x`) still parses.
        let b = parse("services:\n  a:\n    image: x\n    command:\n      - echo\n      - hi\n")
            .unwrap();
        assert_eq!(b[0].command, ["echo", "hi"]);
    }

    #[test]
    fn orphan_health_gate_degrades_to_start_order() {
        // db's healthcheck is NONE → omitted → no health_cmd. app's `service_healthy` gate toward db
        // must DEGRADE to depends_on (start-order), NOT leave an unsatisfiable depends_healthy that
        // aborts the up (the test's D1: no promise of a degrade that doesn't happen).
        let y = "services:\n  db:\n    image: alpine\n    healthcheck:\n      test: [\"NONE\"]\n  app:\n    image: alpine\n    depends_on:\n      db:\n        condition: service_healthy\n";
        let app = parse(y)
            .unwrap()
            .into_iter()
            .find(|b| b.name == "app")
            .unwrap();
        assert!(
            app.depends_healthy.is_empty(),
            "orphan gate must not remain in depends_healthy"
        );
        assert_eq!(
            app.depends_on,
            ["db"],
            "gate must be degraded to start-order"
        );
    }

    #[test]
    fn deploy_resources_limits_map_to_hard_caps() {
        // Docker Compose v3 puts hard caps under `deploy.resources.limits` - kern must CONVERT them to
        // its own enforced caps (Docker rootless ignores them). `reservations` are soft → left alone.
        let y = "services:\n  app:\n    image: alpine\n    deploy:\n      resources:\n        limits:\n          memory: 128M\n          cpus: \"0.5\"\n          pids: 100\n        reservations:\n          memory: 64M\n";
        let app = parse(y)
            .unwrap()
            .into_iter()
            .find(|b| b.name == "app")
            .unwrap();
        assert_eq!(app.memory.as_deref(), Some("128M"));
        assert_eq!(app.cpus.as_deref(), Some("0.5"));
        assert_eq!(app.pids_limit.as_deref(), Some("100"));
    }

    #[test]
    fn unterminated_quote_errors_bare_apostrophe_ok() {
        // An opening quote with no close is a CLEAR parse error, not a confusing downstream failure.
        let bad = "services:\n  a:\n    image: \"alpine\n    command: [\"true\"]\n";
        let e = parse(bad).unwrap_err();
        assert!(
            e.contains("unterminated quoted"),
            "want a clear error, got: {e}"
        );
        // But a bare apostrophe in an UNQUOTED scalar (`it's-fine`) is valid and must parse.
        let ok = "services:\n  a:\n    image: alpine\n    hostname: it's-fine\n";
        assert!(
            parse(ok).is_ok(),
            "a bare apostrophe in an unquoted scalar must parse"
        );
    }

    /// YAML 1.2 gives the two quote styles different escape rules, and a compose file relies on it:
    /// `"a\\nb"` is two lines, `'a\\nb'` is five characters. kern used to strip the quotes and hand
    /// the program the backslash, so a command written the way Docker's docs write it ran as one
    /// line and failed for a reason nothing in the file explained. Asserted on the DECODED scalar,
    /// because the file parses either way: only the value distinguishes the two behaviours.
    #[test]
    fn double_quoted_scalars_decode_escapes_and_single_quoted_do_not() {
        assert_eq!(scalar_str(r#""a\nb""#), "a\nb");
        assert_eq!(scalar_str(r#""a\tb""#), "a\tb");
        assert_eq!(scalar_str(r#""a\\b""#), "a\\b");
        assert_eq!(scalar_str(r#""say \"hi\"""#), "say \"hi\"");
        assert_eq!(scalar_str(r#""\u00e9""#), "\u{e9}");
        assert_eq!(scalar_str(r#""\x41""#), "A");

        // Single quotes take NO backslash escapes; `''` is the only one and it means `'`.
        assert_eq!(scalar_str("'a\\nb'"), "a\\nb");
        assert_eq!(scalar_str("'it''s'"), "it's");

        // Unquoted is untouched.
        assert_eq!(scalar_str("a\\nb"), "a\\nb");

        // An unknown or malformed escape is kept verbatim and consumes nothing after it.
        assert_eq!(scalar_str(r#""a\qb""#), "a\\qb");
        assert_eq!(scalar_str(r#""\uZZ12""#), "\\uZZ12");
    }

    #[test]
    fn deploy_limits_typo_maps_no_cap_and_does_not_lie() {
        // A mistyped limits key (`mem:` not `memory:`) must NOT silently apply a cap - it maps nothing
        // (and apply_deploy warns the service runs uncapped). Better a visible gap than a runs-but-lies.
        let y = "services:\n  app:\n    image: alpine\n    deploy:\n      resources:\n        limits:\n          mem: 64m\n";
        let app = parse(y)
            .unwrap()
            .into_iter()
            .find(|b| b.name == "app")
            .unwrap();
        assert!(
            app.memory.is_none(),
            "a mistyped limits key must not silently map a cap"
        );
    }

    #[test]
    fn container_name_is_captured_and_empty_falls_back() {
        // Docker's `container_name:` is captured (compose() then names the box this exactly, so
        // `docker exec <name>` ports 1:1); an empty value falls back to the default project name.
        let y = "services:\n  db:\n    image: alpine\n    container_name: app-postgres\n  bare:\n    image: alpine\n    container_name: \"\"\n";
        let boxes = parse(y).unwrap();
        assert_eq!(
            boxes
                .iter()
                .find(|b| b.name == "db")
                .unwrap()
                .container_name
                .as_deref(),
            Some("app-postgres")
        );
        assert!(
            boxes
                .iter()
                .find(|b| b.name == "bare")
                .unwrap()
                .container_name
                .is_none(),
            "an empty container_name must fall back to the default <project>-<service> name"
        );
    }

    #[test]
    fn healthy_gate_kept_when_dep_has_health() {
        // The degrade must NOT fire when the dep DOES have a usable healthcheck.
        let y = "services:\n  db:\n    image: alpine\n    healthcheck:\n      test: [\"CMD\", \"true\"]\n  app:\n    image: alpine\n    depends_on:\n      db:\n        condition: service_healthy\n";
        let app = parse(y)
            .unwrap()
            .into_iter()
            .find(|b| b.name == "app")
            .unwrap();
        assert_eq!(app.depends_healthy, ["db"]);
        assert!(app.depends_on.is_empty());
    }

    #[test]
    fn randomized_fuzz_never_panics_incl_multibyte_and_deep() {
        // Property: parse() NEVER panics on ANY input - Err or Ok only. Covers the two classes plain
        // examples miss: MULTIBYTE at a slice boundary (byte-safe slicing / char_indices) and DEEP
        // NESTING (iterative + MAX_DEPTH → no stack overflow). Deterministic LCG, reproducible.
        let alphabet: [&str; 18] = [
            ":",
            " ",
            "-",
            "[",
            "]",
            "{",
            "}",
            "\"",
            "'",
            "\n",
            "services",
            "image",
            "a",
            "é",
            "→",
            "🦀",
            // A long digit-run + a duration suffix - the class the audit found `parse_duration_secs`
            // could overflow-panic on (e.g. reaching `interval: 9999999999999999h`).
            "9999999999999999",
            "h",
        ];
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for _ in 0..20_000 {
            let len = next() % 60;
            let mut s = String::new();
            for _ in 0..len {
                s.push_str(alphabet[next() % alphabet.len()]);
            }
            let _ = parse(&s); // must not panic for any input
        }
        // Explicit deep nesting (2000 levels of `  key:`) - must be refused (MAX_DEPTH) or parsed, no
        // stack overflow.
        let mut deep = String::from("services:\n");
        for i in 0..2000 {
            deep.push_str(&" ".repeat(2 + i % 40));
            deep.push_str("k:\n");
        }
        let _ = parse(&deep);
        // Billion-laughs shape - must be refused by the anchor prescreen, not expanded.
        assert!(parse("services:\n  a: &x [*x, *x]\n").is_err());
    }

    #[test]
    fn duration_overflow_falls_back_to_none_not_panic() {
        // Audit regression: an unbounded untrusted `interval:` must never overflow-panic (debug) nor
        // wrap to a nonsense value (release) - a form that overflows falls back to None (box default).
        assert_eq!(parse_duration_secs("30s"), Some(30));
        assert_eq!(parse_duration_secs("1m30s"), Some(90));
        assert_eq!(parse_duration_secs("2h"), Some(7200));
        assert_eq!(parse_duration_secs("6000000000000000h"), None); // n*3600 overflows → None
        assert_eq!(parse_duration_secs("200000000000000000m"), None); // n*60 overflows → None
        assert_eq!(parse_duration_secs("9223372036854775807s5s"), None); // total add overflows → None
        assert_eq!(parse_duration_secs("99999999999999999999"), None); // >i64 bare number → None
                                                                       // And through the real public entry point, as a healthcheck.interval - parse must not panic.
        let y = "services:\n  a:\n    image: x\n    healthcheck:\n      test: t\n      interval: 6000000000000000h\n";
        let _ = parse(y); // Ok or Err, never a panic
    }

    #[test]
    fn extends_same_file_short_and_map_form() {
        // `extends: base` (short) and `extends: {service: base}` (map) both inherit the base's fields;
        // the extending service wins on a key conflict.
        let short = parse(
            "services:\n  base:\n    image: alpine\n    read_only: true\n  w:\n    extends: base\n",
        )
        .unwrap();
        let w = short.iter().find(|b| b.name == "w").unwrap();
        assert_eq!(w.image.as_deref(), Some("alpine"));
        assert!(w.read_only);
        // Map form + child override: child keeps its own read_only=false, inherits image.
        let mapf = parse("services:\n  base:\n    image: alpine\n    read_only: true\n  w:\n    extends:\n      service: base\n    read_only: false\n").unwrap();
        let w = mapf.iter().find(|b| b.name == "w").unwrap();
        assert_eq!(w.image.as_deref(), Some("alpine"));
        assert!(!w.read_only);
        // Transitive chain a<-b<-c.
        assert!(parse(
            "services:\n  a:\n    image: alpine\n  b:\n    extends: a\n  c:\n    extends: b\n"
        )
        .is_ok());
        // Cycle, unknown target, and cross-file each give a clear error (never an opaque "no image").
        assert!(parse(
            "services:\n  a:\n    extends: b\n    image: x\n  b:\n    extends: a\n    image: y\n"
        )
        .unwrap_err()
        .contains("circular"));
        assert!(parse("services:\n  w:\n    extends: ghost\n    image: x\n")
            .unwrap_err()
            .contains("unknown service"));
        // A cross-file extends with NO directory to resolve against says exactly that, instead of
        // guessing a working directory. (With a directory it works: the test below.)
        let err = parse("services:\n  w:\n    extends:\n      file: base.yml\n      service: b\n")
            .unwrap_err();
        assert!(err.contains("no directory to resolve"), "{err}");
    }

    /// `extends: {file: other.yaml, service: base}` - the Specification's cross-file form, which
    /// used to be a refusal ("inline the base service").
    ///
    /// MEASURED on Zabbix's own stack: 17 services, every one of them extending into
    /// `compose_zabbix_components.yaml`, so the file its maintainers publish and run did not start
    /// at all. The cases below are that file's shape reduced: a base in a sibling file, a local
    /// override on top, a chain that leaves the file and comes back, and the relationship keys the
    /// Specification does NOT inherit.
    #[test]
    fn extends_reaches_into_another_file_and_stops_at_relationships() {
        let dir = std::env::temp_dir().join(format!("kern-extends-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let at = |text: &str| {
            parse_with_env(
                text,
                &crate::DotEnv::default(),
                true,
                crate::StackNet::Pod,
                Some(dir.as_path()),
                false,
            )
        };

        std::fs::write(
            dir.join("components.yaml"),
            concat!(
                "services:\n",
                "  server-base:\n",
                "    image: base-image\n",
                "    read_only: true\n",
                "    environment:\n",
                "    - FROM_BASE=1\n",
                // Never inherited: it names a service that need not exist in the other file.
                "    depends_on:\n",
                "    - a-service-only-this-file-has\n",
            ),
        )
        .expect("write base");

        let boxes = at(concat!(
            "services:\n",
            "  zabbix-server:\n",
            "    extends:\n",
            "      file: components.yaml\n",
            "      service: server-base\n",
            "    image: my-own-image\n",
        ))
        .expect("cross-file extends resolves");
        let b = &boxes[0];
        assert_eq!(
            b.image.as_deref(),
            Some("my-own-image"),
            "the extending service wins"
        );
        assert!(b.read_only, "a key only the base sets is inherited");
        assert_eq!(b.env, ["FROM_BASE=1"]);
        assert!(
            b.depends_on.is_empty(),
            "`depends_on` is a relationship: it names services of the OTHER file and is not \
             inherited (got {:?})",
            b.depends_on
        );

        // A CHAIN THAT LEAVES THE FILE AND COMES BACK is a cycle, and must be named as one rather
        // than followed until something else breaks.
        std::fs::write(
            dir.join("loop.yaml"),
            concat!(
                "services:\n",
                "  there:\n",
                "    extends:\n",
                "      file: loop.yaml\n",
                "      service: there\n",
                "    image: x\n",
            ),
        )
        .expect("write loop");
        let err = at(concat!(
            "services:\n",
            "  here:\n",
            "    extends:\n",
            "      file: loop.yaml\n",
            "      service: there\n",
        ))
        .unwrap_err();
        assert!(err.contains("circular"), "{err}");

        // A file that is not there names itself in the error, with the path it looked at.
        let err = at("services:\n  w:\n    extends:\n      file: nope.yaml\n      service: b\n")
            .unwrap_err();
        assert!(err.contains("nope.yaml"), "{err}");

        // A service the base file does not define is named too, rather than reported as "no image".
        let err = at(concat!(
            "services:\n",
            "  w:\n",
            "    extends:\n",
            "      file: components.yaml\n",
            "      service: ghost\n",
        ))
        .unwrap_err();
        assert!(err.contains("no such service"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mixed_list_map_environment_is_salvaged_not_a_panic() {
        // Docker PANICS on `- KEY: value` (list/map mix); kern reads the intent as `KEY=value` and the
        // stack still comes up. A normal `- K=v` alongside it is unaffected.
        let b = parse("services:\n  w:\n    image: alpine\n    environment:\n      - MYSQL_DATABASE: nextcloud\n      - NORMAL=ok\n").unwrap();
        assert_eq!(b[0].env, vec!["MYSQL_DATABASE=nextcloud", "NORMAL=ok"]);
    }

    #[test]
    fn network_aliases_are_collected_map_form_only() {
        // The map form `networks: {net: {aliases: [db]}}` yields the aliases; the list form has none.
        // (kern ignores the network itself - shared-netns pod - but honours the alias names so a peer
        // can reach the service by alias too.)
        let y = "services:\n  postgres:\n    image: x\n    networks:\n      backend:\n        aliases:\n          - db\n          - primary\n  rest:\n    image: y\n    networks:\n      - backend\n";
        let b = parse(y).unwrap();
        assert_eq!(
            b.iter().find(|x| x.name == "postgres").unwrap().net_aliases,
            vec!["db", "primary"]
        );
        assert!(b
            .iter()
            .find(|x| x.name == "rest")
            .unwrap()
            .net_aliases
            .is_empty());
    }

    #[test]
    fn utf8_bom_is_stripped() {
        // A leading BOM (Windows editors) must not hide the `services:` block.
        let b = super::super::parse("\u{feff}services:\n  w:\n    image: alpine\n").unwrap();
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].image.as_deref(), Some("alpine"));
    }

    /// A continuation line that begins with `-` is a plain scalar, not a sequence entry.
    ///
    /// The predicate used to break on the first `-` character, which refused exactly the
    /// continuations that carry command-line flags: `--source`, `-drive`, `-netdev`. Six files of a
    /// 240-compose corpus died on it, and the case is the ordinary long `command:`.
    ///
    /// THE COMMENT ABOVE THE PREDICATE ALREADY SAID `- `, WITH THE SPACE. Prose and code disagreed,
    /// and prose is what a reader checks, which is why re-reading the function never found it. The
    /// assertions below pin both directions so they cannot drift apart again.
    #[test]
    fn a_continuation_starting_with_a_dash_folds_and_a_real_sequence_entry_does_not() {
        // Cross-checked against PyYAML, which reads this as one scalar:
        // 'python3 /a/b.py --source /c/d.json --output /c/e.ndjson'
        let folded = fold_multiline(
            "services:\n  a:\n    image: alpine\n    command: python3 /a/b.py\n               \
             --source /c/d.json\n               --output /c/e.ndjson\n",
        )
        .expect("a plain multi-line scalar must parse");
        assert!(
            folded.contains("command: python3 /a/b.py --source /c/d.json --output /c/e.ndjson"),
            "the flag continuations must fold into one scalar, got:\n{folded}"
        );

        // A REAL sequence entry still stops the fold: `- ` and a bare `-`. Without this the fix
        // would swallow a list into the previous value, which is the opposite defect.
        let seq = fold_multiline(
            "services:\n  a:\n    image: alpine\n    command: echo uno\n      - due\n",
        )
        .expect("parse");
        assert!(
            !seq.contains("echo uno - due"),
            "`- due` is a sequence entry and must not fold, got:\n{seq}"
        );

        // And the guard that predates this fix is untouched: a `key: value` continuation still stops
        // the fold, so an over-indented key cannot be swallowed into the value above it.
        let keyed = fold_multiline(
            "services:\n  a:\n    image: alpine\n    command: echo uno\n      chiave: valore\n",
        )
        .expect("parse");
        assert!(
            !keyed.contains("echo uno chiave: valore"),
            "an over-indented key must not fold, got:\n{keyed}"
        );
    }

    /// `internal: true` is honoured only on positive evidence for EVERY service, and never guessed.
    ///
    /// kern gives a stack ONE network namespace, so the key is all-or-nothing: it maps onto the pod's
    /// `--no-outbound` when every service is confined to internal networks, and is dropped otherwise.
    /// Both directions are pinned because the wrong one is costly in opposite ways: honouring it too
    /// eagerly takes the internet away from a stack that needs it, and never honouring it accepts a
    /// declaration people use to keep a database off the internet and does nothing with it.
    ///
    /// The list spelling is tested alongside the mapping one because reading only `children` would
    /// make the decision depend on how the author wrote the file, and the list form is the common one.
    #[test]
    fn internal_networks_are_recognised_only_on_positive_evidence() {
        let all_internal = "services:\n  a:\n    image: alpine\n    networks: [priv]\n  \
             b:\n    image: alpine\n    networks:\n      priv:\n        aliases: [x]\n\
             networks:\n  priv:\n    internal: true\n";
        let boxes = parse(all_internal).expect("parse");
        assert_eq!(boxes.len(), 2);
        assert!(
            super::super::stack_is_internal_only(&boxes),
            "both spellings of `networks:` must count as confined"
        );

        // One service on an ordinary network: the whole stack keeps its egress.
        let mixed = "services:\n  a:\n    image: alpine\n    networks: [priv]\n  \
             b:\n    image: alpine\n    networks: [pub]\n\
             networks:\n  priv:\n    internal: true\n  pub:\n    driver: bridge\n";
        let boxes = parse(mixed).expect("parse");
        assert!(!super::super::stack_is_internal_only(&boxes));

        // A service with NO `networks:` key is not confined, whatever the file declares elsewhere.
        let bare = "services:\n  a:\n    image: alpine\n\
             networks:\n  priv:\n    internal: true\n";
        let boxes = parse(bare).expect("parse");
        assert!(!boxes[0].only_internal_networks);

        // A network the file does NOT mark internal never counts, even if another one is.
        let unmarked = "services:\n  a:\n    image: alpine\n    networks: [pub]\n\
             networks:\n  priv:\n    internal: true\n  pub:\n    driver: bridge\n";
        let boxes = parse(unmarked).expect("parse");
        assert!(!boxes[0].only_internal_networks);

        // And `internal: false` is not `internal:` present - the value decides, not the key.
        let explicit_false = "services:\n  a:\n    image: alpine\n    networks: [priv]\n\
             networks:\n  priv:\n    internal: false\n";
        let boxes = parse(explicit_false).expect("parse");
        assert!(!boxes[0].only_internal_networks);
    }

    /// `!!str` is honoured; every other explicit tag is still refused.
    ///
    /// Accepting it is not laxity: this parser carries every value as a raw string and lets the
    /// consumer coerce, so `!!str` asks for what already happens and refusing it rejected a file
    /// whose semantics kern implements. The other direction is the half that matters - `!!float`
    /// asks for a conversion nothing here performs, and accepting it would mean taking the file and
    /// doing something else with it.
    #[test]
    fn only_the_str_tag_is_honoured_and_it_is_matched_as_a_whole_token() {
        let boxes =
            parse("services:\n  a:\n    image: alpine\n    environment:\n      X: !!str 123\n")
                .expect("`!!str` must parse");
        assert!(
            boxes[0].env.iter().any(|e| e == "X=123"),
            "the tag must be stripped and the value kept, got {:?}",
            boxes[0].env
        );

        for tag in ["!!float 1.5", "!!int 3", "!!binary aGk=", "!!strange 1"] {
            let text =
                format!("services:\n  a:\n    image: alpine\n    environment:\n      X: {tag}\n");
            assert!(
                parse(&text).is_err(),
                "`{tag}` must still be refused: nothing here performs that conversion"
            );
        }
    }

    /// `!!str` over a LIST or a MAP is refused, and over every shape of scalar it is still honoured.
    ///
    /// Accepting the tag opened this, and the reason it is a defect and not a curiosity is the third
    /// refusal below: `command: !!str` over a block sequence was accepted, the tag silently dropped,
    /// the sequence read as a list, and THE BOX STARTED. A file was taken and something else was done
    /// with it, with nothing anywhere saying so - the exact outcome `is_str_tag`'s own comment claims
    /// to refuse. The two flow forms did fail, but late and mutely: the box died 150 ms in and the
    /// message named no cause the file could explain. They also slipped past the unbalanced-`[` guard,
    /// which asks whether a value STARTS with `[` and after a tag it starts with `!`.
    ///
    /// Measured against PyYAML 6.0.1: all four refusals below are `ConstructorError`/`ParserError`
    /// there, and all three acceptances load.
    ///
    /// The `pending` case is the one that fixes the rule's shape. `key: !!str` with nothing after it
    /// is an EMPTY STRING and legal, so "nothing follows the tag" cannot be the test; only the next
    /// content line separates the empty scalar from the block collection. A guard that refused on the
    /// bare tag alone would reject the last case here, which is why it is asserted.
    /// `gpus:` IS A COMPOSE KEY, IS APPLIED, AND IS NOT A TYPO FOR `cpus:`.
    ///
    /// MEASURED with kern 0.30.0: `gpus: all` reached the unknown-key path, which answered "did you
    /// mean `cpus:`? ... the key as written does nothing here or under Docker". Under Docker it is
    /// the GPU request (docker compose v2.30+), so the suggestion pointed at the wrong key and the
    /// explanation was false. It then became an honest refusal, and is now applied; the two
    /// sentences this test forbids are the same two in all three worlds.
    ///
    /// BOTH SHAPES DOCKER COMPOSE ACCEPTS. The scalar is the spec as written; the long form is a
    /// list of mappings, where the capability is IMPLIED by the key, so an entry carrying only a
    /// count is a complete request there and would not be one under `reservations.devices`.
    #[test]
    fn gpus_is_applied_in_both_shapes_and_is_not_a_typo_for_cpus() {
        for (value, want) in [
            ("all", "all"),
            ("2", "2"),
            ("device=0,1", "device=0,1"),
            ("\n      - driver: nvidia\n        count: 1", "1"),
            (
                "\n      - driver: nvidia\n        device_ids: [\"1\"]",
                "device=1",
            ),
        ] {
            let _ = take_warnings();
            let src = format!("services:\n  a:\n    image: alpine\n    gpus: {value}\n");
            let boxes = parse(&src).expect("parses");
            assert_eq!(
                boxes.first().and_then(|b| b.gpus.clone()),
                Some(want.to_string()),
                "gpus: {value:?}"
            );
            // APPLIED MEANS SILENT. The two sentences below were both wrong about this key and
            // neither may come back by way of the unknown-key path.
            for w in take_warnings() {
                assert!(!w.contains("did you mean"), "not a typo: {w}");
                assert!(
                    !w.contains("does nothing here or under Docker"),
                    "false under Docker: {w}"
                );
                assert!(!w.contains("NOT applied"), "it is applied now: {w}");
            }
        }
    }

    /// BOTH COMPOSE SPELLINGS LAND IN ONE FIELD, so a file cannot reach the hardware by picking
    /// the other one and a gate written once covers both.
    ///
    /// `gpus:` is docker's own key since compose v2.30 and carries the same grammar as the flag,
    /// so the value travels as written. `deploy.resources.reservations.devices` is the older
    /// spelling and is TRANSLATED, because its shape is a list of mappings rather than a spec:
    /// `count` becomes the count, `device_ids` becomes `device=`, and an entry with neither is
    /// named rather than guessed at.
    #[test]
    fn both_compose_spellings_of_a_gpu_request_become_one_gpus_spec() {
        let _ = take_warnings();
        let one = |yaml: &str| -> Option<String> {
            let boxes = parse(yaml).expect("parses");
            boxes.first().and_then(|b| b.gpus.clone())
        };
        // `gpus:` verbatim, every form the flag takes.
        for spec in ["all", "2", "device=0", "device=0,1", "count=all"] {
            assert_eq!(
                one(&format!(
                    "services:\n  a:\n    image: alpine\n    gpus: {spec}\n"
                )),
                Some(spec.to_string()),
                "gpus: {spec}"
            );
        }
        let _ = take_warnings();
        // The reservations list, translated.
        let res = |body: &str| {
            one(&format!(
                "services:\n  a:\n    image: alpine\n    deploy:\n      resources:\n        \
                 reservations:\n          devices:\n{body}"
            ))
        };
        assert_eq!(
            res("            - driver: nvidia\n              count: 2\n              capabilities: [gpu]\n"),
            Some("2".to_string())
        );
        assert_eq!(
            res("            - driver: nvidia\n              count: all\n              capabilities: [gpu]\n"),
            Some("all".to_string())
        );
        assert_eq!(
            res("            - driver: nvidia\n              device_ids: [\"0\", \"1\"]\n              capabilities: [gpu]\n"),
            Some("device=0,1".to_string())
        );
        let _ = take_warnings();
        // AN ENTRY THAT IS NOT A GPU IS NOT A GRANT, and still gets the note it always got: the
        // list can reserve things kern hands over nothing for, and silence about those is the
        // defect that note exists to prevent.
        assert_eq!(
            res("            - driver: some-fpga\n              count: 1\n              capabilities: [fpga]\n"),
            None
        );
        assert!(
            // THE KEY AND THE CONSEQUENCE, not one word of the sentence. This read
            // `reservations.devices ignored` until 2026-11-12, when the note was rewritten: its
            // old text claimed "kern grants NO device from a compose file", which the canonical
            // Docker block plus `--allow-device-grants` disproves on this host. The assertion's
            // intent is that a non-GPU reservation still gets a note, and that is what it pins.
            take_warnings()
                .iter()
                .any(|w| w.contains("reservations.devices") && w.contains("runs WITHOUT")),
            "a non-GPU reservation lost its note"
        );
        // A GPU ENTRY THAT SAYS NEITHER HOW MANY NOR WHICH IS EVERY CARD, as docker reads it.
        // MEASURED on docker compose 5.0.2: `config` normalises it to `count: -1`. It used to be
        // refused a card here on the grounds that the default was not known; it is known now.
        assert_eq!(
            res("            - driver: nvidia\n              capabilities: [gpu]\n"),
            Some("all".to_string())
        );
        assert!(
            !take_warnings()
                .iter()
                .any(|w| w.contains("neither how many nor which")),
            "an entry docker reads as every card is not a mistake to report"
        );
        // BOTH KEYS AT ONCE is the file's ambiguity, and the file is told which one won.
        let both = one(
            "services:\n  a:\n    image: alpine\n    gpus: device=0\n    deploy:\n      \
             resources:\n        reservations:\n          devices:\n            - driver: nvidia\n\
             \x20             count: 2\n              capabilities: [gpu]\n",
        );
        assert_eq!(both, Some("device=0".to_string()), "gpus: must win");
        assert!(
            take_warnings()
                .iter()
                .any(|w| w.contains("both `gpus:` and")),
            "the ambiguity was resolved in silence"
        );
    }

    #[test]
    fn a_reservation_is_named_and_a_device_request_says_it_gets_nothing() {
        // MEASURED with a release checklist: a service asking for a GPU through
        // `deploy.resources.reservations.devices` came up with NO output and ran without the device,
        // because `apply_deploy` returned early when `resources.limits` was absent and never looked at
        // the reservations subtree. Every other key that function drops is named; these were not.
        let dev = deploy_reservation_note("app", "devices");
        assert!(dev.contains("runs WITHOUT the device"), "{dev}");
        assert!(dev.contains("GPU"), "the word a reader searches for: {dev}");
        assert!(
            dev.contains("devices:")
                && dev.contains("x-kern-vgpio")
                && dev.contains("--allow-device-grants"),
            "a warning without a remedy is read once and skipped after that: {dev}"
        );
        // The scheduling half says something DIFFERENT, because the remedy is a cap and not a grant.
        for k in ["cpus", "memory", "generic_resources"] {
            let n = deploy_reservation_note("app", k);
            assert!(n.contains(k), "{n}");
            assert!(n.contains("no scheduler"), "{n}");
            assert!(
                n.contains("limits"),
                "it must name what kern DOES enforce: {n}"
            );
            assert!(
                !n.contains("WITHOUT the device"),
                "the device sentence is for devices only: {n}"
            );
        }
    }

    #[test]
    fn network_mode_host_is_applied_and_said_out_loud() {
        // FOUND BY A RELEASE PASS: `network_mode: host` was honoured in silence. It is the largest
        // posture change a compose file can ask for, and every smaller one here is named. MEASURED
        // before the warning, on a box brought up from such a file: the service saw the HOST's three
        // interfaces (a box of its own sees two) and the host's `net.core.somaxconn`, so the key was
        // applied and the reader was told nothing.
        //
        // The same pass reported `ulimits` and `sysctls` as silent too. They are APPLIED, which is
        // why they say nothing: measured in a box, `ulimits: {nofile: 4321}` gives `ulimit -n` 4321
        // against a 1048576 default, and `sysctls: {net.core.somaxconn: 1234}` reads 1234 inside
        // against the host's 4096. A key that works needs no warning; silence is only a defect when
        // the file asked for something that does not happen, or happens and changes the posture.
        let _ = take_warnings();
        let b =
            parse("services:\n  a:\n    image: alpine\n    network_mode: host\n").expect("parses");
        assert!(b[0].net, "the key must still be APPLIED, not refused");
        let warned = take_warnings();
        let w = warned
            .iter()
            .find(|w| w.contains("network_mode: host"))
            .unwrap_or_else(|| panic!("no warning for network_mode: host, got {warned:?}"));
        assert!(
            w.contains("removes this service's network isolation"),
            "{w}"
        );
        assert!(
            w.contains("peers stop resolving it by name"),
            "the consequence a reader cannot infer: {w}"
        );
        assert!(
            w.contains("no-op"),
            "and that its `ports:` does nothing: {w}"
        );
        // CONTROLS, or this passes on a parser that warns about every network_mode: `none` is the
        // default posture and `service:` is wired, and neither is a posture change to announce.
        let _ = take_warnings();
        parse("services:\n  a:\n    image: alpine\n    network_mode: none\n").expect("parses");
        assert!(!take_warnings()
            .iter()
            .any(|w| w.contains("removes this service's network isolation")));
        let _ = take_warnings();
        parse("services:\n  a:\n    image: alpine\n  b:\n    image: alpine\n    network_mode: service:a\n")
            .expect("parses");
        assert!(!take_warnings()
            .iter()
            .any(|w| w.contains("removes this service's network isolation")));
    }

    #[test]
    fn apply_deploy_warns_even_when_there_are_no_limits_to_map() {
        // THE PLACEMENT, not the sentence. `apply_deploy` returns early when `resources.limits` is
        // absent, and the reservations check had to go BEFORE that return; the test written with the fix
        // called `deploy_reservation_note` directly, so moving the check back below the return would have
        // re-opened the defect with the suite green. This drives the parser and reads what it WARNED.
        let file = "services:\n  a:\n    image: alpine\n    deploy:\n      resources:\n        \
                    reservations:\n          devices:\n            - capabilities: [gpu]\n";
        let _ = take_warnings(); // start from a clean slate on this thread
        let parsed = parse(file).expect("a reservations-only deploy block still parses");
        // The PLACEMENT is what this test holds. An entry with neither `count` nor `device_ids` is
        // every card (docker's reading, measured), so the request is visible in the RESULT: if the
        // check ran after the early return, `gpus` would be `None`.
        assert_eq!(
            parsed[0].gpus.as_deref(),
            Some("all"),
            "a GPU request with no `limits:` must still be read"
        );
        // AND THE CATCH-ALL ARM: a key kern does not map at all is named too, which is what stops the
        // next silence instead of adding one more name to a list.
        let _ = take_warnings();
        parse("services:\n  a:\n    image: alpine\n    deploy:\n      labels:\n        t: infra\n")
            .expect("parses");
        let warned = take_warnings();
        assert!(
            warned.iter().any(|w| w.contains("deploy.labels ignored")),
            "an unmapped deploy key must be named, got {warned:?}"
        );
        // A CONTROL, or this passes on a parser that warns about everything: a deploy block kern DOES
        // map produces no `deploy.` warning at all.
        let _ = take_warnings();
        parse("services:\n  a:\n    image: alpine\n    deploy:\n      resources:\n        limits:\n          memory: 64m\n")
            .expect("parses");
        let warned = take_warnings();
        assert!(
            !warned.iter().any(|w| w.contains("deploy.")),
            "a mapped deploy block must be silent, got {warned:?}"
        );
    }

    #[test]
    fn the_str_tag_is_refused_over_a_collection_and_kept_over_every_scalar() {
        let svc = |v: &str| format!("services:\n  a:\n    image: alpine\n{v}");

        for (what, body) in [
            ("flow sequence", "    command: !!str [sh, -c, echo]\n"),
            ("flow map", "    command: !!str {a: b}\n"),
            (
                "block sequence",
                "    command: !!str\n      - sh\n      - -c\n",
            ),
            ("block map", "    labels: !!str\n      a: b\n"),
        ] {
            let err = parse(&svc(body)).err().unwrap_or_else(|| {
                panic!("`!!str` over a {what} must be refused, it was accepted")
            });
            assert!(
                err.contains("list/map"),
                "the {what} refusal must name the node kind, not just the tag, got {err:?}"
            );
        }

        // Plain scalar: the case the tag was accepted for. The tag being stripped shows up as the
        // argv being `echo hi` and not `!!str echo hi`.
        let b = parse(&svc("    command: !!str echo hi\n")).expect("`!!str` over a scalar parses");
        assert_eq!(
            b[0].command,
            vec!["echo", "hi"],
            "the tag must be stripped before the value is tokenised"
        );

        // A TAG BEFORE A BLOCK INDICATOR, which is the case that was broken.
        //
        // The fold scan required the value to BEGIN with `|`, so `!!str |` was not folded at all: the
        // literal `|` survived into the value and the service tried to execute a program called `|`
        // (measured: `kern: cannot start '|' in box`). It was invisible while a string command was
        // wrapped in `sh -c`, where it was merely a shell syntax error at run time, and the previous
        // assertion here - "some argument contains the body" - passed on that wrapped form.
        //
        // Asserted as the WHOLE argv now, because "contains" is what let the `|` through.
        let b = parse(&svc("    command: !!str |\n      echo hi\n")).expect("`!!str |` parses");
        assert_eq!(
            b[0].command,
            vec!["echo", "hi"],
            "a tagged block scalar must fold, and its indicator must never reach the argv"
        );
        // The untagged form must keep behaving identically: one rule, two spellings.
        let plain = parse(&svc("    command: |\n      echo hi\n")).expect("`|` parses");
        assert_eq!(plain[0].command, b[0].command);
        // And the folded indicator too, tagged.
        let folded =
            parse(&svc("    command: !!str >\n      echo hi\n")).expect("`!!str >` parses");
        assert_eq!(folded[0].command, vec!["echo", "hi"]);

        // Bare tag, then a SIBLING key: an empty scalar, not a collection. This is the positive
        // control for the lookahead - refusing every bare `!!str` would fail here.
        parse(&svc("    command: !!str\n    entrypoint: /bin/sh\n"))
            .expect("`!!str` with nothing after it is an empty string, not a collection");
    }
}

#[cfg(test)]
mod services_shape_tests {
    use super::super::parse;

    /// A `services:` BLOCK OF THE WRONG SHAPE IS NAMED FOR WHAT IT IS, not called empty.
    ///
    /// MEASURED before this was fixed: `services:` written as a list of names produced no service
    /// children, fell through to the emptiness check and answered "`services:` is empty" about a
    /// file holding two entries. Writing the block as a list is one of the commonest ways a compose
    /// file is mistyped by hand, and the reader was sent to look for a block that was right there.
    ///
    /// THE REFERENCE SAYS `services must be a mapping` for a list, a scalar AND an empty block
    /// alike (measured on Docker 29.6.2, compose plugin v5.3.1). kern keeps a more specific sentence
    /// for the genuinely empty case, because that one names a different repair, and adopts the
    /// reference's meaning for the two mis-shaped ones while adding the shape it actually found.
    ///
    /// THE CONTROL IS THE EMPTY CASE, which must NOT be reported as mis-shaped: without it this
    /// test would pass on a parser that called every `services:` block a list.

    #[test]
    fn a_services_block_of_the_wrong_shape_is_named_for_what_it_is() {
        let list = parse("services:\n  - web\n  - db\n");
        let Err(msg) = list else {
            panic!("a list-shaped `services:` must be refused")
        };
        assert!(
            msg.contains("must be a mapping") && msg.contains("LIST of 2"),
            "the refusal must name the shape found and how many entries it holds: {msg}"
        );
        assert!(
            !msg.contains("is empty"),
            "the CONTROL failed: a block with two entries must never be called empty: {msg}"
        );

        let scalar = parse("services: hello\n");
        let Err(msg) = scalar else {
            panic!("a scalar `services:` must be refused")
        };
        assert!(
            msg.contains("must be a mapping") && msg.contains("'hello'"),
            "a scalar must be quoted back so the reader sees what was read: {msg}"
        );

        // THE OTHER CONTROL: a genuinely empty block keeps its own, different sentence. A file with
        // no services at all is a different mistake from a file whose services are mis-shaped.
        let empty = parse("services:\n");
        let Err(msg) = empty else {
            panic!("an empty `services:` must be refused")
        };
        assert!(
            !msg.contains("LIST"),
            "an empty block is not a list, and saying so would be the same wrong noun in reverse: \
             {msg}"
        );
    }
}

#[cfg(test)]
mod surface_tests {
    use super::{parse, take_warnings};

    /// THE COMPOSE SURFACE, FROZEN: every key a file can rely on kern READING, with a document that
    /// uses it.
    ///
    /// This is the compose half of `cli_surface_is_frozen`, and it holds the policy CHANGELOG.md
    /// states: a key kern honours keeps its meaning, so DROPPING one is a breaking change that has
    /// to be deliberate. Delete an arm from the service-key match, or rename the key it matches, and
    /// that key falls through to the unknown-key voice - which is what this reads.
    ///
    /// The entries are whole documents rather than key fragments because several keys are only valid
    /// in context: `depends_on`, `links` and `volumes_from` need a second service, `secrets` needs a
    /// top-level block, and `bind_rootfs` needs a `rootfs`. A table of fragments would report those
    /// as broken keys.
    const HONOURED: &[(&str, &str)] = &[
        ("image", "services:\n  s:\n    image: alpine\n"),
        ("rootfs", "services:\n  s:\n    rootfs: /tmp\n"),
        (
            "bind_rootfs",
            "services:\n  s:\n    rootfs: /tmp\n    bind_rootfs: true\n",
        ),
        (
            "container_name",
            "services:\n  s:\n    image: alpine\n    container_name: named\n",
        ),
        (
            "command",
            "services:\n  s:\n    image: alpine\n    command: true\n",
        ),
        (
            "entrypoint",
            "services:\n  s:\n    image: alpine\n    entrypoint: /bin/sh\n",
        ),
        (
            "environment",
            "services:\n  s:\n    image: alpine\n    environment:\n      - A=1\n",
        ),
        (
            "ports",
            "services:\n  s:\n    image: alpine\n    ports:\n      - 18080:80\n",
        ),
        (
            "expose",
            "services:\n  s:\n    image: alpine\n    expose:\n      - 8080\n",
        ),
        ("port", "services:\n  s:\n    image: alpine\n    port: 8080\n"),
        (
            "volumes",
            "services:\n  s:\n    image: alpine\n    volumes:\n      - /tmp:/data\n",
        ),
        (
            "devices",
            "services:\n  s:\n    image: alpine\n    devices:\n      - /dev/null:/dev/null\n",
        ),
        (
            "links",
            "services:\n  s:\n    image: alpine\n    links:\n      - other\n  other:\n    image: alpine\n",
        ),
        (
            "dns",
            "services:\n  s:\n    image: alpine\n    dns: 1.1.1.1\n",
        ),
        (
            "dns_search",
            "services:\n  s:\n    image: alpine\n    dns_search: example.com\n",
        ),
        (
            "dns_opt",
            "services:\n  s:\n    image: alpine\n    dns_opt:\n      - ndots:2\n",
        ),
        (
            "dns_options",
            "services:\n  s:\n    image: alpine\n    dns_options:\n      - ndots:2\n",
        ),
        (
            "depends_on",
            "services:\n  s:\n    image: alpine\n    depends_on:\n      - other\n  other:\n    image: alpine\n",
        ),
        (
            "healthcheck",
            "services:\n  s:\n    image: alpine\n    healthcheck:\n      test: true\n",
        ),
        (
            "restart",
            "services:\n  s:\n    image: alpine\n    restart: always\n",
        ),
        ("user", "services:\n  s:\n    image: alpine\n    user: \"1000\"\n"),
        (
            "working_dir",
            "services:\n  s:\n    image: alpine\n    working_dir: /tmp\n",
        ),
        (
            "workdir",
            "services:\n  s:\n    image: alpine\n    workdir: /tmp\n",
        ),
        (
            "build",
            "services:\n  s:\n    build: .\n",
        ),
        (
            "mem_limit",
            "services:\n  s:\n    image: alpine\n    mem_limit: 128m\n",
        ),
        (
            "memory",
            "services:\n  s:\n    image: alpine\n    memory: 128m\n",
        ),
        (
            "memswap_limit",
            "services:\n  s:\n    image: alpine\n    mem_limit: 128m\n    memswap_limit: 128m\n",
        ),
        (
            "mem_swap_limit",
            "services:\n  s:\n    image: alpine\n    mem_limit: 128m\n    mem_swap_limit: 128m\n",
        ),
        ("cpus", "services:\n  s:\n    image: alpine\n    cpus: \"1.0\"\n"),
        ("cpuset", "services:\n  s:\n    image: alpine\n    cpuset: \"0\"\n"),
        (
            "pids_limit",
            "services:\n  s:\n    image: alpine\n    pids_limit: 100\n",
        ),
        (
            "mem_reservation",
            "services:\n  s:\n    image: alpine\n    mem_reservation: 64m\n",
        ),
        (
            "memory_reservation",
            "services:\n  s:\n    image: alpine\n    memory_reservation: 64m\n",
        ),
        (
            "cpu_shares",
            "services:\n  s:\n    image: alpine\n    cpu_shares: 1024\n",
        ),
        (
            "cpu_quota",
            "services:\n  s:\n    image: alpine\n    cpu_quota: 50000\n",
        ),
        (
            "cpu_period",
            "services:\n  s:\n    image: alpine\n    cpu_quota: 50000\n    cpu_period: 100000\n",
        ),
        (
            "platform",
            "services:\n  s:\n    image: alpine\n    platform: linux/amd64\n",
        ),
        (
            "volumes_from",
            "services:\n  s:\n    image: alpine\n    volumes_from:\n      - other\n  other:\n    image: alpine\n",
        ),
        (
            "pull_policy",
            "services:\n  s:\n    image: alpine\n    pull_policy: always\n",
        ),
        (
            "hostname",
            "services:\n  s:\n    image: alpine\n    hostname: h\n",
        ),
        (
            "cap_add",
            "services:\n  s:\n    image: alpine\n    cap_add:\n      - NET_ADMIN\n",
        ),
        (
            "cap_drop",
            "services:\n  s:\n    image: alpine\n    cap_drop:\n      - ALL\n",
        ),
        ("tmpfs", "services:\n  s:\n    image: alpine\n    tmpfs: /run\n"),
        (
            "read_only",
            "services:\n  s:\n    image: alpine\n    read_only: true\n",
        ),
        (
            "privileged",
            "services:\n  s:\n    image: alpine\n    privileged: true\n",
        ),
        (
            "profiles",
            "services:\n  s:\n    image: alpine\n    profiles:\n      - dev\n  other:\n    image: alpine\n",
        ),
        (
            "deploy",
            "services:\n  s:\n    image: alpine\n    deploy:\n      replicas: 1\n",
        ),
        (
            "networks",
            "services:\n  s:\n    image: alpine\n    networks:\n      - default\n",
        ),
        ("init", "services:\n  s:\n    image: alpine\n    init: true\n"),
        (
            "extra_hosts",
            "services:\n  s:\n    image: alpine\n    extra_hosts:\n      - h:1.2.3.4\n",
        ),
        (
            "labels",
            "services:\n  s:\n    image: alpine\n    labels:\n      - a=b\n",
        ),
        (
            "stop_signal",
            "services:\n  s:\n    image: alpine\n    stop_signal: SIGTERM\n",
        ),
        (
            "stop_grace_period",
            "services:\n  s:\n    image: alpine\n    stop_grace_period: 10s\n",
        ),
        (
            "ulimits",
            "services:\n  s:\n    image: alpine\n    ulimits:\n      nofile: 1024\n",
        ),
        (
            "sysctls",
            "services:\n  s:\n    image: alpine\n    sysctls:\n      - net.ipv4.ip_forward=1\n",
        ),
        (
            "shm_size",
            "services:\n  s:\n    image: alpine\n    shm_size: 64m\n",
        ),
        (
            "security_opt",
            "services:\n  s:\n    image: alpine\n    security_opt:\n      - no-new-privileges:true\n",
        ),
        (
            "network_mode",
            "services:\n  s:\n    image: alpine\n    network_mode: bridge\n",
        ),
        (
            "logging",
            "services:\n  s:\n    image: alpine\n    logging:\n      driver: json-file\n",
        ),
        (
            "stdin_open",
            "services:\n  s:\n    image: alpine\n    stdin_open: true\n",
        ),
        (
            // ITS OWN POSITIVE CONTROL: `s` declares no image, so this file parses only if the base
            // was folded into it. `resolve_extends` does that before the service-key match runs,
            // which is why the arm listing `extends` as unsupported is unreachable - and why this
            // key was in the "says so" table below until the test showed the file coming out
            // silent and correct.
            "extends",
            "services:\n  base:\n    image: alpine\n  s:\n    extends: base\n",
        ),
        (
            "x-kern-security-profile",
            "services:\n  s:\n    image: alpine\n    x-kern-security-profile: strict\n",
        ),
    ];

    /// The voices that say "kern did not read this key". A key in [`HONOURED`] must never be spoken
    /// of in one of them, and a key kern does NOT apply must always be.
    fn is_unread_voice(w: &str) -> bool {
        // `"is NOT read"` WAS IN THIS LIST AND MATCHED NOTHING kern emits - dead the day it was
        // written, found by a pass over this branch. The four that remain are each grepped for in
        // the parser, and a fifth voice added later would make this test pass while the surface it
        // freezes has broken; the honest bound on that is the `assert` at the end of
        // `every_key_kern_does_not_apply_says_so`, which proves each of these voices is REACHABLE.
        w.contains("ignored (unsupported)")
            || w.contains("did you mean")
            || w.contains("is NOT applied")
            || w.contains("does not read")
            // "is kern's TOML spelling": the voice for `health_cmd:` and `depends_healthy:`, which
            // kern reads in its own TOML and NOT in a docker-compose.yml. It was missing, and the
            // assertion below is what found it: without it, a key reported only in this voice would
            // have passed the frozen-surface test as if kern read it.
            || w.contains("is kern's TOML spelling")
    }

    /// Does `w` speak about `key` ITSELF, rather than mentioning it inside another key's name?
    ///
    /// The warnings name a key quoted (`'gpus:'`) or in backticks (`` `runtime: nvidia` ``), and a
    /// bare `w.contains(key)` made `key = "pid"` match a warning about `pids_limit:` - so a test
    /// could pass on the wrong warning entirely.
    fn names_key(w: &str, key: &str) -> bool {
        w.contains(&format!("'{key}:'"))
            || w.contains(&format!("`{key}:"))
            || w.contains(&format!("'{key}: "))
    }

    #[test]
    fn every_honoured_compose_key_is_still_read() {
        for (key, doc) in HONOURED {
            let _ = take_warnings();
            let parsed = parse(doc);
            assert!(
                parsed.is_ok(),
                "the frozen surface document for '{key}:' no longer parses: {:?}\n{doc}",
                parsed.err()
            );
            for w in take_warnings() {
                assert!(
                    !(is_unread_voice(&w) && names_key(&w, key)),
                    "'{key}:' is in the frozen compose surface and kern now says it does not read \
                     it: {w}"
                );
            }
        }
    }

    /// NO KEY IS SILENT UNLESS ITS SILENCE IS THE DELIBERATE ANSWER.
    ///
    /// The other half of the policy: a key kern does not apply says so, with what to do instead. A
    /// future change that drops one of these warnings would leave a file asking for something and
    /// getting nothing, which is the defect class this parser's whole compat layer exists to avoid.
    #[test]
    fn every_key_kern_does_not_apply_says_so() {
        // (key, the document, the word the warning must carry beyond the key itself)
        let cases: &[(&str, &str)] = &[
            (
                "configs",
                "services:\n  s:\n    image: alpine\n    configs:\n      - c\n",
            ),
            (
                "domainname",
                "services:\n  s:\n    image: alpine\n    domainname: d\n",
            ),
            // `runtime: nvidia` is APPLIED now (NVIDIA's meaning, `kern box --runtime nvidia`), so
            // the not-applied case is another runtime, which kern cannot be.
            (
                "runtime",
                "services:\n  s:\n    image: alpine\n    runtime: runc\n",
            ),
            ("ipc", "services:\n  s:\n    image: alpine\n    ipc: host\n"),
            ("pid", "services:\n  s:\n    image: alpine\n    pid: host\n"),
        ];
        // kern's TOML spellings are not compose keys: refused, as Docker refuses them, with the
        // YAML to write instead.
        for (key, doc) in [
            ("health_cmd", "services:\n  s:\n    image: alpine\n    health_cmd: true\n"),
            ("depends_healthy", "services:\n  s:\n    image: alpine\n    depends_healthy:\n      - other\n  other:\n    image: alpine\n"),
            ("depends_completed", "services:\n  s:\n    image: alpine\n    depends_completed:\n      - other\n  other:\n    image: alpine\n"),
        ] {
            match parse(doc) {
                Err(e) => assert!(
                    e.contains(key) && e.contains("TOML spelling") && e.contains("depends_on")
                        || e.contains(key) && e.contains("healthcheck:"),
                    "'{key}:' is refused with what to write: {e}"
                ),
                Ok(_) => panic!("'{key}:' is not a compose key and must be refused"),
            }
        }
        for (key, doc) in cases {
            let _ = take_warnings();
            let parsed = parse(doc);
            assert!(
                parsed.is_ok(),
                "'{key}:' must not break the file, only be reported: {:?}",
                parsed.err()
            );
            let said = take_warnings();
            assert!(
                said.iter().any(|w| names_key(w, key)),
                "'{key}:' is not applied and kern said nothing about it. Said: {said:?}"
            );
            // AND IT SAID IT IN ONE OF THE VOICES `is_unread_voice` KNOWS, which is what keeps that
            // predicate honest: a warning reworded out of all four would fail here instead of
            // silently passing the frozen-surface test above.
            assert!(
                said.iter().any(|w| names_key(w, key) && is_unread_voice(w)),
                "'{key}:' is reported in a voice `is_unread_voice` does not know, so the frozen \
                 surface test can no longer tell read from unread. Said: {said:?}"
            );
        }
    }

    /// A key nobody has heard of is REFUSED and named, at both levels, as Docker refuses it; a key
    /// Docker accepts and kern does not apply still parses with a warning; the extension mechanism is
    /// silent.
    #[test]
    fn an_unknown_key_is_named_and_an_extension_field_is_not() {
        for (doc, needle) in [
            (
                "services:\n  s:\n    image: alpine\n    frobnicate: 1\n",
                "frobnicate",
            ),
            (
                "frobnicate: 1\nservices:\n  s:\n    image: alpine\n",
                "frobnicate",
            ),
        ] {
            let _ = take_warnings();
            match parse(doc) {
                Err(e) => assert!(
                    e.contains(needle) && e.contains("not a compose key"),
                    "an unknown key is refused by name: {e}"
                ),
                Ok(_) => panic!("a key Docker's schema does not have must be refused: {doc}"),
            }
        }
        // `enviroment:` is one edit from `environment:`, and the refusal says so.
        match parse("services:\n  s:\n    image: alpine\n    enviroment:\n      A: b\n") {
            Err(e) => assert!(e.contains("`environment:`"), "the near key is named: {e}"),
            Ok(_) => panic!("a misspelt key must be refused"),
        }
        // A key Docker accepts and kern does not act on is still a warning, not a refusal.
        for doc in [
            "services:\n  s:\n    image: alpine\n    blkio_config:\n      weight: 300\n",
            "models:\n  m:\n    model: x\nservices:\n  s:\n    image: alpine\n",
        ] {
            let _ = take_warnings();
            parse(doc).expect("a compose key kern does not apply parses");
            assert!(!take_warnings().is_empty(), "and is reported: {doc}");
        }
        // `x-…` is the Compose Specification's extension mechanism: the `x-common:` + anchors idiom
        // is the commonest pattern in the ecosystem, so warning about it is a false alarm on every
        // file that uses it.
        for doc in [
            "services:\n  s:\n    image: alpine\n    x-vendor: 1\n",
            "x-common: 1\nservices:\n  s:\n    image: alpine\n",
        ] {
            let _ = take_warnings();
            parse(doc).expect("an extension field parses");
            let said = take_warnings();
            assert!(
                !said.iter().any(|w| w.contains("x-")),
                "an `x-` extension field must be silent: {said:?}"
            );
        }
        // The keys Docker itself does not act on, on Linux: kern ignoring them is not a difference
        // from Docker, so reporting one would be a false alarm.
        for key in [
            "cpu_count",
            "cpu_percent",
            "cpus_shares",
            "isolation",
            "tty",
        ] {
            let doc = format!("services:\n  s:\n    image: alpine\n    {key}: 1\n");
            let _ = take_warnings();
            parse(&doc).expect("a Docker-on-Linux no-op key parses");
            let said = take_warnings();
            assert!(
                !said.iter().any(|w| w.contains(key)),
                "'{key}:' is a no-op under Docker on Linux too, so kern must not report a \
                 difference: {said:?}"
            );
        }
    }

    /// The top level of the file has the same two halves.
    #[test]
    fn every_honoured_top_level_key_is_still_read() {
        for key in [
            "volumes", "networks", "version", "name", "configs", "secrets",
        ] {
            let doc = format!("{key}:\nservices:\n  s:\n    image: alpine\n");
            let _ = take_warnings();
            let parsed = parse(&doc);
            assert!(
                parsed.is_ok(),
                "top-level '{key}:' no longer parses: {:?}",
                parsed.err()
            );
            for w in take_warnings() {
                assert!(
                    !(is_unread_voice(&w) && w.contains(key)),
                    "top-level '{key}:' is in the frozen surface and kern now says it does not \
                     read it: {w}"
                );
            }
        }
    }
}

#[cfg(test)]
mod home_expansion_tests {
    use super::*;

    /// `~` in a bind source is the home directory, in both syntaxes, as docker compose expands it
    /// (measured); a `~` anywhere else is an ordinary character.
    #[test]
    fn a_tilde_bind_source_is_the_home_directory() {
        let home = std::env::var("HOME").unwrap_or_default();
        if home.is_empty() {
            return;
        }
        assert_eq!(expand_home("~/invokeai"), format!("{home}/invokeai"));
        assert_eq!(expand_home("~"), home);
        assert_eq!(expand_home("./~/x"), "./~/x");
        assert_eq!(expand_home("~user/x"), "~user/x");
        assert_eq!(
            anonymous_volume("~/data:/data:ro", "s"),
            format!("{home}/data:/data:ro")
        );
        let long = reconstruct_volume_item(
            "{type: bind, source: ~/cache, target: /c}",
            &mut Vec::new(),
            &mut Vec::new(),
            "s",
        )
        .expect("a plain long form");
        assert!(
            long.as_deref()
                .is_some_and(|v| v.starts_with(&format!("{home}/cache:"))),
            "{long:?}"
        );
    }
}
