//! Named volumes + the `kern volume` CLI.
//!
//! A *named* volume is persistent storage referenced by name instead of a host path: `-v
//! data:/work` mounts the volume `data` at `/work` in the box, and (like Docker) auto-creates it on
//! first use. Volumes live under `$XDG_DATA_HOME/kern/volumes/<name>/data/` (or
//! `~/.local/share/kern/volumes`), with a small `meta.json` sidecar. Fully rootless - a volume is a
//! directory that gets bind-mounted, so it needs no privilege.
//!
//! Network volumes (`nfs://` / `smb://` / `sshfs://`) and per-volume quota are separate slices.

use crate::error::Error;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

/// Root directory holding all named volumes.
pub fn volumes_dir() -> PathBuf {
    // `[kern] volumes_dir` puts them on a disk of their own; refused as a mount source wherever it is
    // (see `registry::trusted_state_overlap`), as the data root they otherwise live in is.
    if let Some(dir) = crate::config::dir_setting("volumes_dir") {
        return dir;
    }
    crate::keepbox::data_root().map_or_else(
        || PathBuf::from(format!("/tmp/kern-volumes-{}", unsafe { libc::getuid() })),
        |r| r.join("volumes"),
    )
}

/// What a `-v` source names.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SourceKind {
    /// A bare name: persistent storage under the volumes dir, auto-created on first use.
    Named,
    /// A host path, absolute (`/srv/x`) or relative to the current directory (`.`, `./src`, `../x`).
    Path,
    /// Neither: empty, or a `scheme://` URL, which a different code path handles.
    Neither,
}

/// Classify a `-v` source. **The single place this decision is made**, so no two call sites can
/// derive it differently and drift apart.
///
/// The conventional rule, verified against a reference implementation rather than assumed: a source
/// is a PATH when it is absolute or starts with `./` / `../` (or is exactly `.` / `..`), and a NAME
/// otherwise. So `sub:/app` stays a named volume and `foo/bar:/app` stays a (doomed) name whose
/// error still points at the real problem. Those two negatives are as load-bearing as the positive
/// and are pinned by test: if `sub` ever started reading as a path, an existing named volume would
/// silently become a new empty directory.
///
/// Before this existed, `-v .:/app` (mount the project you are standing in) reached the volume-name
/// validator and came back as "invalid volume name '.'". The compose layer already resolved its own
/// `./` binds (`resolve_relative_binds`, against the compose file's dir); this is the same rule for
/// the CLI flag, where the base is the current directory instead.
pub fn classify(source: &str) -> SourceKind {
    if source.is_empty() || source.contains("://") {
        return SourceKind::Neither;
    }
    if source.starts_with('/') || is_relative_path(source) {
        return SourceKind::Path;
    }
    SourceKind::Named
}

/// Is this `-v` source a path written relative to the current directory (`.`, `..`, `./…`, `../…`)?
fn is_relative_path(source: &str) -> bool {
    source == "." || source == ".." || source.starts_with("./") || source.starts_with("../")
}

/// The volume NAME behind a resolved data directory under `root`, or `None` when the path is not one.
///
/// The inverse of [`resolve_named`], and it exists so the two cannot disagree. A caller that has
/// already resolved a `-v` spec holds `<volumes_dir>/<name>/data` and no longer knows the name or
/// even that the mount is a named volume at all; deriving that with an ad-hoc `starts_with` at the
/// call site would be a second, drifting definition of the same layout.
///
///
/// THE ROOT IS A PARAMETER BECAUSE A TEST OF A PURE RULE MUST NOT REACH INTO SHARED STATE.
/// `volumes_dir()` is one directory for the whole user: every kern on the machine writes there, and
/// a test that creates a directory under it, asserts the directory is EMPTY, and then reads it again
/// is asserting something no test owns. MEASURED: the seeding predicate's test went red twice while
/// the predicate was untouched, both times with other kern processes running, and the specific
/// writer was never identified - which is the point. A test that can be perturbed by an unidentified
/// third party proves nothing when it is green either.
///
/// Production passes `volumes_dir()` from one call site, and the seeding test asserts that wiring by
/// checking the production predicate REJECTS a fixture that this one accepts under a private root.
pub fn name_of_data_dir_under(root: &std::path::Path, path: &std::path::Path) -> Option<String> {
    let rest = path.strip_prefix(root).ok()?;
    let mut it = rest.components();
    let name = it.next()?.as_os_str().to_str()?.to_string();
    // Exactly `<name>/data`: a deeper path is a bind into a volume's contents, not the volume.
    if it.next()?.as_os_str() != "data" || it.next().is_some() {
        return None;
    }
    kern_common::valid_resource_name(&name).then_some(name)
}

/// Is a volume's data directory EMPTY, i.e. has nothing ever been written to it?
///
/// The question Docker asks before it seeds a named volume from the image, and it must be asked of
/// the DIRECTORY rather than of a `meta.json` or a first-use marker: a volume can be created ahead
/// of time (`kern volume create`) and still be empty, and one whose data was deleted by hand is
/// empty again. An unreadable directory answers `false` - refusing to seed is the safe answer, since
/// the alternative is writing image content over data that might be there.
pub fn data_dir_is_empty(path: &std::path::Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_none())
}

/// Is this `-v` source a *named* volume (a bare name) rather than a host path or a `scheme://` URL?
pub fn is_named(source: &str) -> bool {
    classify(source) == SourceKind::Named
}

/// A valid volume name: non-empty, `[A-Za-z0-9_.-]` only, no leading `-`/`.`, not `.`/`..`, ≤ 64.
/// Guarantees the name is a single path component that can't climb out of the volumes dir.
fn validate(name: &str) -> Result<(), Error> {
    if kern_common::valid_resource_name(name) {
        Ok(())
    } else {
        Err(Error::Volume(format!(
            "invalid volume name '{name}' (letters/digits/_/./- only, no leading '-' or '.', ≤200)"
        )))
    }
}

/// Let no other user of this computer into the place of the volume `vol`, one an earlier kern made included.
///
/// What a box sees is unchanged: its mount starts at `data`, below this. A volume at a path of the user's (`--path`) keeps
/// the modes that folder has.
fn closed_to_others(vol: &std::path::Path) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(vol)?;
    // SAFETY: getuid has no preconditions.
    if m.is_dir() && m.uid() == unsafe { libc::getuid() } && m.mode() & 0o077 != 0 {
        std::fs::set_permissions(vol, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Resolve a named volume to its `data` directory, **auto-creating** it (with a `meta.json`) on
/// first use - Docker's behaviour. Returns the absolute data path for the caller to bind-mount.
pub fn resolve_named(name: &str) -> Result<String, Error> {
    validate(name)?;
    let base_dir = volumes_dir();
    let vol = base_dir.join(name);
    // A VOLUME AT A PATH OF THE USER'S (`kern volume create <n> --path <dir>`): its files are there,
    // checked at every mount as a `-v <dir>` is, because the file naming it could have been edited.
    if let Some(dev) = device_of(&vol) {
        return checked_device(name, &dev).map(|d| d.to_string_lossy().into_owned());
    }
    let data = vol.join("data");
    if !data.exists() {
        crate::storemode::mkdir(&vol)
            .and_then(|()| std::fs::create_dir_all(&data))
            .map_err(|e| Error::Volume(format!("cannot create volume '{name}': {e}")))?;
        // DECLARED best-effort, unlike the `create` path above, and the difference is the content:
        // this sidecar carries only a creation timestamp, never a `size_limit` - a volume auto-created
        // by `-v name:/path` asked for no quota, so there is no enforcement to lose. Failing a box
        // start because a cosmetic timestamp could not be written would cost more than the timestamp
        // is worth. The volume itself is the `data` directory created (and checked) just above.
        let _ = std::fs::write(
            vol.join("meta.json"),
            format!("{{\"created\":{}}}", crate::registry::now_unix()),
        );
    }
    // Return a canonical, symlink-free source (parity with the host-path `-v` branch) AND confine it:
    // if `<name>` was pre-planted as a symlink pointing outside the volumes dir, the real path won't
    // stay under the (canonical) base - refuse it rather than bind an attacker-chosen host dir.
    let base =
        std::fs::canonicalize(&base_dir).map_err(|e| Error::Volume(format!("volumes dir: {e}")))?;
    let real =
        std::fs::canonicalize(&data).map_err(|e| Error::Volume(format!("volume '{name}': {e}")))?;
    if !real.starts_with(&base) {
        return Err(Error::Volume(format!(
            "volume '{name}' resolves outside the volumes directory (symlink?)"
        )));
    }
    closed_to_others(&vol).map_err(|e| {
        Error::Volume(format!(
            "volume '{name}': closing it to this computer's other users: {e}"
        ))
    })?;
    Ok(real.to_string_lossy().into_owned())
}

/// `<name>/<sub>` (`--mount type=volume,src=<name>,volume-subpath=<sub>`): the directory `<sub>`
/// inside the named volume, which must exist. Resolved with every link followed and REFUSED unless
/// the result is still inside the volume's own directory: a box writes its volumes, and a link it
/// planted there (`data -> /home/u/.ssh`) must not carry the bind out to the host.
pub fn resolve_named_subpath(spec: &str) -> Result<String, Error> {
    let Some((name, sub)) = spec.split_once('/') else {
        return resolve_named(spec);
    };
    if sub.is_empty()
        || sub
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(Error::Volume(format!(
            "volume '{name}': the sub-path {sub:?} must be a relative path without '.' or '..'"
        )));
    }
    let root = resolve_named(name)?;
    let root = std::path::PathBuf::from(root);
    let real = std::fs::canonicalize(root.join(sub))
        .map_err(|e| Error::Volume(format!("volume '{name}': sub-path {sub:?}: {e}")))?;
    if !real.starts_with(&root) || real == root {
        return Err(Error::Volume(format!(
            "volume '{name}': sub-path {sub:?} leads outside the volume"
        )));
    }
    if !real.is_dir() {
        return Err(Error::Volume(format!(
            "volume '{name}': sub-path {sub:?} is not a directory"
        )));
    }
    Ok(real.to_string_lossy().into_owned())
}

/// The file that names where a volume's files are, for a volume made with `--path`.
const DEVICE_FILE: &str = "device";

/// Where the volume in `vol` keeps its files when it was made with `--path`; `None` otherwise.
pub(crate) fn device_of(vol: &std::path::Path) -> Option<PathBuf> {
    let raw = std::fs::read_to_string(vol.join(DEVICE_FILE)).ok()?;
    let p = PathBuf::from(raw.trim_end_matches('\n'));
    p.is_absolute().then_some(p)
}

/// The directory a volume's files are in: its `--path`, or its `data/`.
pub(crate) fn files_of(vol: &std::path::Path) -> PathBuf {
    device_of(vol).unwrap_or_else(|| vol.join("data"))
}

/// A `--path` volume's directory, canonical, refused for what a `-v <dir>` is refused for: kern's
/// own state (another box's record, every volume, the history) and the host's IPC sockets.
fn checked_device(name: &str, dev: &std::path::Path) -> Result<PathBuf, Error> {
    let canon = std::fs::canonicalize(dev).map_err(|e| {
        Error::Volume(format!(
            "volume '{name}': its directory {} is not reachable: {e} (a disk not mounted?)",
            dev.display()
        ))
    })?;
    if !canon.is_dir() {
        return Err(Error::Volume(format!(
            "volume '{name}': {} is not a directory",
            canon.display()
        )));
    }
    if canon.parent().is_none() {
        return Err(Error::Volume(format!(
            "volume '{name}': not the root directory itself"
        )));
    }
    if let Some(state) = crate::registry::trusted_state_overlap(&canon)
        .or_else(|| crate::registry::image_cache_overlap(&canon))
    {
        return Err(Error::Volume(format!(
            "volume '{name}': {} overlaps kern's own state ({}); a box mounting it could reach \
             other boxes' records or volumes. Choose a directory outside it",
            canon.display(),
            state.display()
        )));
    }
    if let Some(msg) = crate::commands::host_ipc_source_refusal(&format!("volume '{name}'"), &canon)
    {
        return Err(Error::Volume(msg));
    }
    Ok(canon)
}

// ─────────────────────────── anonymous volumes (an image's VOLUME) ───────────────────────────

/// What every anonymous volume's name starts with.
const ANON_PREFIX: &str = "kern-anon-";

/// The anonymous volume box `box_name` gets at `dest`, an image's `VOLUME`, as a docker container
/// gets one: `kern-anon-<box>-<16 hex of dest>`. The SAME name at every start of that box, so a box
/// restarted, or recreated by `compose up` under its name, finds its data as a docker container's
/// anonymous volume survives both; a new box of another name gets a fresh one. The hash is FNV-1a
/// over the path: a name, not a secret.
pub(crate) fn anon_name(box_name: &str, dest: &str) -> String {
    format!(
        "{ANON_PREFIX}{}-{:016x}",
        anon_box_part(box_name),
        fnv1a(dest)
    )
}

/// The box's part of an anonymous volume's name: the name itself, or `h<16 hex>` of it when it is
/// long enough to take the whole name past a volume name's limit.
fn anon_box_part(box_name: &str) -> String {
    if box_name.len() <= 120 {
        box_name.to_string()
    } else {
        format!("h{:016x}", fnv1a(box_name))
    }
}

fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The mount point of a `-v` spec: the second field of `src:dst[:opts]`, or, for a network URL
/// (`nfs://host/path:/dst[:ro]`), the field before an optional `ro`/`rw`.
pub(crate) fn spec_target(spec: &str) -> Option<&str> {
    if is_network(spec) {
        let s = spec
            .strip_suffix(":ro")
            .or_else(|| spec.strip_suffix(":rw"))
            .unwrap_or(spec);
        return s.rsplit_once(':').map(|(_, d)| d);
    }
    spec.split(':').nth(1)
}

/// Is `volume` one of box `box_name`'s anonymous volumes ([`anon_name`])? Exactly `<prefix><box>-`
/// then 16 hex digits, so box `a` never claims box `a-b`'s.
pub(crate) fn is_anon_of(volume: &str, box_name: &str) -> bool {
    let part = anon_box_part(box_name);
    volume
        .strip_prefix(ANON_PREFIX)
        .and_then(|r| r.strip_prefix(part.as_str()))
        .and_then(|r| r.strip_prefix('-'))
        .is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Remove box `box_name`'s anonymous volumes, as `docker rm -v` and `--rm` remove a container's:
/// when the box goes, so does what only it could reach. Called by whoever ends the box, so the box
/// itself may still be listed (a `--rm` box's supervisor removes its own as it exits): a volume
/// ANOTHER running box mounts is left, as `kern volume rm` leaves it. Best-effort; the names removed
/// are returned.
pub(crate) fn remove_anon_of(box_name: &str) -> Vec<String> {
    let dir = volumes_dir();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mine: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| is_anon_of(n, box_name))
        .collect();
    if mine.is_empty() {
        return Vec::new();
    }
    let in_use: std::collections::HashSet<String> = crate::registry::list()
        .iter()
        .filter(|b| b.name != box_name)
        .flat_map(|b| b.volume_names().map(str::to_string))
        .collect();
    mine.into_iter()
        .filter(|n| !in_use.contains(n))
        .filter(|n| crate::commands::remove_tree_mapped(&dir.join(n)).is_ok())
        .collect()
}

// ─────────────────────────── network volumes (nfs/smb/sshfs) ───────────────────────────

/// A network filesystem scheme.
#[derive(Clone, Copy, PartialEq)]
enum NetScheme {
    Nfs,
    Smb,
    Sshfs,
}

/// Is this `-v` source a network URL (`nfs://` / `smb://` / `sshfs://`)?
pub fn is_network(source: &str) -> bool {
    source.starts_with("nfs://") || source.starts_with("smb://") || source.starts_with("sshfs://")
}

/// A mounted network volume, unmounted on drop/`teardown`.
pub struct NetVolume {
    staging: String,
    /// `Some(url)` for a GVFS (`gio`) mount that is unmounted by URL; `None` for a FUSE mount
    /// (sshfs / mount.nfs) unmounted by path.
    gio_url: Option<String>,
}

/// Split a network `-v` spec `scheme://…:/container[:ro|:rw]` into (url, container, read_only).
/// The container mount point is the final `:`-segment (an absolute path); the URL keeps its own
/// internal colons (e.g. `sshfs://user@host:/remote`).
fn split_net_spec(spec: &str) -> Result<(&str, &str, bool), Error> {
    let (body, ro) = match spec.strip_suffix(":ro") {
        Some(b) => (b, true),
        None => (spec.strip_suffix(":rw").unwrap_or(spec), false),
    };
    let (url, container) = body
        .rsplit_once(':')
        .ok_or_else(|| Error::Sandbox(format!("-v '{spec}': network volume needs :/container")))?;
    // The container is the bind TARGET inside the box: absolute, no `.`/`..`/NUL - same rules the
    // local `-v` path enforces (the in-box `open_in_root` re-checks per-component; this is fail-fast).
    if !container.starts_with('/') {
        return Err(Error::Sandbox(format!(
            "-v '{spec}': container mount point must be an absolute path"
        )));
    }
    if container.contains('\0') || container.split('/').any(|c| c == "." || c == "..") {
        return Err(Error::Sandbox(format!(
            "-v '{spec}': container path must not contain '.', '..' or NUL"
        )));
    }
    Ok((url, container, ro))
}

/// Parse a network URL into (scheme, host, path). `sshfs://user@host:/path` keeps `user@host`.
fn parse_network_url(url: &str) -> Option<(NetScheme, &str, &str)> {
    let (scheme_str, rest) = url.split_once("://")?;
    let scheme = match scheme_str {
        "nfs" => NetScheme::Nfs,
        "smb" => NetScheme::Smb,
        "sshfs" => NetScheme::Sshfs,
        _ => return None,
    };
    let (host, path) = if scheme == NetScheme::Sshfs {
        if let Some(c) = rest.find(":/") {
            (&rest[..c], &rest[c + 1..])
        } else if let Some(s) = rest.find('/') {
            (&rest[..s], &rest[s..])
        } else {
            (rest, "/")
        }
    } else if let Some(s) = rest.find('/') {
        (&rest[..s], &rest[s..])
    } else {
        (rest, "/")
    };
    Some((scheme, host, path))
}

/// Reject control chars, whitespace and shell metacharacters in the host/path - these strings become
/// subprocess arguments (`sshfs`/`mount.nfs` via argv, no shell, but stay strict as defense-in-depth
/// and to keep a hostile URL out of a GVFS scan).
fn validate_net(host: &str, path: &str) -> Result<(), Error> {
    for (label, val) in [("host", host), ("path", path)] {
        if val.is_empty() {
            return Err(Error::Sandbox(format!("network volume {label} is empty")));
        }
        // A leading `-` would be parsed by `sshfs`/`mount.nfs` as an OPTION, not a positional arg -
        // e.g. host `-oProxyCommand=…` = command injection. Refuse it (the path always starts `/`).
        if val.starts_with('-') {
            return Err(Error::Sandbox(format!(
                "network volume {label} must not start with '-'"
            )));
        }
        for &b in val.as_bytes() {
            let forbidden = b < 0x20 || b == 0x7f || b" `;|&$(){}[]'\"\\!*?<>\n\t".contains(&b);
            if forbidden {
                return Err(Error::Sandbox(format!(
                    "network volume {label} has a forbidden character 0x{b:02x}"
                )));
            }
        }
    }
    if !path.starts_with('/') {
        return Err(Error::Sandbox(
            "network volume path must start with '/'".into(),
        ));
    }
    Ok(())
}

/// The staging mountpoint for one network volume.
///
/// DIVERGENT RESOLVER, and it is named as one. Every other registry child is resolved by
/// `registry::runtime_subdir`; this one interpolates its own path because it needs a per-process,
/// per-index leaf under `mounts/` rather than the directory itself. The chokepoint below is on the
/// NAME and not on the resolution, which is exactly why it can be called from a function that
/// resolves differently.
fn net_staging(idx: usize) -> String {
    crate::registry::assert_registry_child("mounts"); // classification chokepoint (see registry.rs)
    let uid = unsafe { libc::getuid() };
    let base = crate::xdg_var("XDG_RUNTIME_DIR")
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("/run/user/{uid}"));
    format!("{base}/kern/mounts/net-{}-{idx}", std::process::id())
}

/// How long to wait for a network mount before giving up. `gio`/`sshfs` can hang indefinitely on an
/// unreachable server, so a mount that hasn't completed by now is killed and reported as failed.
const MOUNT_TIMEOUT_SECS: u64 = 25;

/// Run a mount command with a timeout: spawn, poll, and `kill` it if it hasn't finished in
/// `MOUNT_TIMEOUT_SECS` (so an unreachable server can't hang the box launch forever). Returns
/// whether it exited successfully in time.
fn run_mount(cmd: &mut std::process::Command) -> bool {
    // Silence the helper's own stdout/stderr: on failure kern prints one clean, actionable error
    // (e.g. "install gvfs-backends …"), so a raw `mount.nfs: failed to apply fstab options` leaking
    // to the terminal in front of it is just noise. kern owns the messaging.
    cmd.stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(MOUNT_TIMEOUT_SECS);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(_) => return false,
        }
    }
}

/// Is `tool` on `PATH` and executable? `access(X_OK)`, no subprocess.
fn tool_exists(tool: &str) -> bool {
    crate::global_env("PATH")
        .map(|p| {
            std::env::split_paths(&p).any(|d| {
                let f = d.join(tool);
                std::ffi::CString::new(f.as_os_str().as_encoded_bytes())
                    .map(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// Mount a network `-v` spec to a staging dir and return (source, container, read_only, handle) so
/// the caller can bind it into the box and tear it down after. Rootless via FUSE (sshfs) / GVFS
/// (gio); `mount.nfs` is a root fallback for NFS. Honest errors when the required tool is absent.
pub fn setup_network(spec: &str, idx: usize) -> Result<(String, String, bool, NetVolume), Error> {
    let (url, container, ro) = split_net_spec(spec)?;
    let (scheme, host, path) =
        parse_network_url(url).ok_or_else(|| Error::Sandbox(format!("-v '{spec}': bad URL")))?;
    validate_net(host, path)?;
    let staging = net_staging(idx);
    std::fs::create_dir_all(&staging)
        .map_err(|e| Error::Sandbox(format!("network staging dir: {e}")))?;

    let cleanup = |s: &str| {
        let _ = std::fs::remove_dir(s);
    };
    match scheme {
        NetScheme::Sshfs => {
            if !tool_exists("sshfs") {
                cleanup(&staging);
                return Err(Error::Sandbox(
                    "sshfs not installed (apt install sshfs / dnf install fuse-sshfs)".into(),
                ));
            }
            let ok = run_mount(
                std::process::Command::new("sshfs")
                    .args([
                        "-o",
                        "StrictHostKeyChecking=accept-new,reconnect,ServerAliveInterval=15",
                    ])
                    .arg(format!("{host}:{path}"))
                    .arg(&staging),
            );
            if !ok {
                cleanup(&staging);
                return Err(Error::Sandbox(format!("sshfs mount of {url} failed")));
            }
            Ok((
                staging.clone(),
                container.to_string(),
                ro,
                NetVolume {
                    staging,
                    gio_url: None,
                },
            ))
        }
        NetScheme::Nfs | NetScheme::Smb => {
            // Rootless via GVFS: `gio mount` then find the mount under $XDG_RUNTIME_DIR/gvfs.
            if tool_exists("gio")
                && run_mount(std::process::Command::new("gio").args(["mount", url]))
            {
                if let Some(gvfs) = find_gvfs_mount(scheme, host) {
                    cleanup(&staging);
                    return Ok((
                        gvfs,
                        container.to_string(),
                        ro,
                        NetVolume {
                            staging: String::new(),
                            gio_url: Some(url.to_string()),
                        },
                    ));
                }
                let _ = std::process::Command::new("gio")
                    .args(["mount", "-u", url])
                    .status();
            }
            // NFS root fallback: mount.nfs (needs privilege).
            if scheme == NetScheme::Nfs
                && tool_exists("mount.nfs")
                && run_mount(std::process::Command::new("mount.nfs").args([
                    &format!("{host}:{path}"),
                    &staging,
                    "-o",
                    "vers=4.2,tcp,nolock",
                ]))
            {
                return Ok((
                    staging.clone(),
                    container.to_string(),
                    ro,
                    NetVolume {
                        staging,
                        gio_url: None,
                    },
                ));
            }
            cleanup(&staging);
            Err(Error::Sandbox(format!(
                "{} mount of {url} failed - install gvfs-backends (gio){}",
                if scheme == NetScheme::Nfs {
                    "NFS"
                } else {
                    "SMB"
                },
                if scheme == NetScheme::Nfs {
                    " or ensure mount.nfs works"
                } else {
                    ""
                }
            )))
        }
    }
}

/// Locate a just-created GVFS mount for (scheme, host) under `$XDG_RUNTIME_DIR/gvfs`.
fn find_gvfs_mount(scheme: NetScheme, host: &str) -> Option<String> {
    let uid = unsafe { libc::getuid() };
    let base = crate::xdg_var("XDG_RUNTIME_DIR")
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("/run/user/{uid}"));
    let (prefix, key) = match scheme {
        NetScheme::Nfs => ("nfs:", format!("host={host}")),
        NetScheme::Smb => ("smb-share:", format!("server={host}")),
        NetScheme::Sshfs => return None,
    };
    std::fs::read_dir(format!("{base}/gvfs"))
        .ok()?
        .flatten()
        .find_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            // GVFS names are `nfs:host=X,export=Y` - match `host=X` as a whole comma-delimited field
            // so `host=server` can't spuriously match `host=server.example`.
            let hit = n
                .strip_prefix(prefix)
                .is_some_and(|fields| fields.split(',').any(|f| f == key));
            hit.then(|| e.path().to_string_lossy().into_owned())
        })
}

/// Safety net for an error path (a `?` after the mount) that doesn't `exit` - the success path
/// unmounts explicitly before `std::process::exit` (which skips destructors), and `teardown` is
/// idempotent, so both are needed and safe together.
impl Drop for NetVolume {
    fn drop(&mut self) {
        self.teardown();
    }
}

impl NetVolume {
    /// Unmount the network volume and remove its staging dir. Idempotent, best-effort.
    pub fn teardown(&self) {
        if let Some(url) = &self.gio_url {
            let _ = std::process::Command::new("gio")
                .args(["mount", "-u", url])
                .status();
        } else if !self.staging.is_empty() {
            // FUSE (sshfs) → fusermount3 -u; falls back to fusermount.
            let unmounted = std::process::Command::new("fusermount3")
                .args(["-u", &self.staging])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !unmounted {
                let _ = std::process::Command::new("fusermount")
                    .args(["-u", &self.staging])
                    .status();
            }
            let _ = std::fs::remove_dir(&self.staging);
        }
    }
}

/// `kern volume <create|ls|rm|inspect|prune> …`.
pub fn run(args: &[String]) -> Result<(), Error> {
    // `ls`, `prune` and `inspect` take no flags, and used to exit 0 with any flag silently dropped:
    // `volume ls --json` printed the human table and reported success, so a script parsing it got
    // prose and no way to tell. Routed through the SAME rule the top-level verbs use rather than a
    // second copy of it, and applied here (not in the parser) because `volume` hands its arguments
    // through verbatim, so this is the first place the subcommand is known.
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.first().map(String::as_str) {
        Some("create" | "c") => create(&args[1..]).map(|name| {
            println!("{name}");
            say_quota(size_limit(&name));
        }),
        Some("ls" | "list") => {
            // `--format json` IS DOCKER'S SPELLING of what `--json` asks for here, and a script
            // ported across carries it. Mapped onto the one renderer; any other template is refused
            // by name rather than silently printing the human table to a caller expecting fields.
            crate::cli::reject_unknown_flags(
                "volume ls",
                &refs,
                &["--json", "-q", "--quiet", "--filter", "--format"],
            )?;
            let fmt = refs.iter().enumerate().find_map(|(i, a)| {
                a.strip_prefix("--format=").map(str::to_string).or_else(|| {
                    (*a == "--format").then(|| refs.get(i + 1).map(|v| (*v).to_string()))?
                })
            });
            if let Some(f) = fmt.as_deref() {
                if !f.eq_ignore_ascii_case("json") {
                    return Err(crate::error::Error::Cli(format!(
                        "volume ls --format '{f}': only `json` is supported here (a kern volume carries a name, a size and a quota, and no template fields beyond them)"
                    )));
                }
            }
            let as_json = refs.contains(&"--json") || fmt.is_some();
            // `--filter name=<substring>`: Docker's, and the only filter a script actually writes
            // here - Sentry's `install.sh` asks `volume ls -q --filter name=sentry-postgres` to decide
            // whether a database volume from an older release exists. A filter kern cannot answer is
            // refused BY NAME rather than ignored, because ignoring it answers a DIFFERENT question:
            // the unfiltered list is never empty, so the caller would read "it exists" for everything.
            // The value after `--filter`, or the `--filter=x` form.
            let filter = refs.iter().enumerate().find_map(|(i, a)| {
                a.strip_prefix("--filter=").map(str::to_string).or_else(|| {
                    (*a == "--filter").then(|| refs.get(i + 1).map(|v| (*v).to_string()))?
                })
            });
            let name_like = match filter.as_deref() {
                None => None,
                Some(f) => match f.split_once('=') {
                    Some(("name", v)) => Some(v.to_string()),
                    _ => {
                        return Err(Error::Volume(format!(
                            "volume ls --filter {f}: kern answers `name=<substring>` and refuses the rest rather than listing everything"
                        )))
                    }
                },
            };
            if as_json {
                list_json()
            } else if refs.contains(&"-q") || refs.contains(&"--quiet") {
                // `-q`: THE NAMES, ONE PER LINE, AND NOTHING ELSE - Docker's spelling, and the form a
                // shell loop reads. Sentry's `install.sh` pipes `docker volume ls -q` into a `grep`
                // to decide whether its Postgres volume exists.
                list_quiet(name_like.as_deref())
            } else {
                list()
            }
        }
        Some("rm" | "remove" | "delete") => remove(&args[1..]),
        Some("inspect" | "show") => {
            crate::cli::reject_unknown_flags("volume inspect", &refs, &["--json"])?;
            // The NAME is the first non-flag argument, so `--json` may sit on either side of it:
            // `volume inspect --json v1` and `volume inspect v1 --json` are the same command, and a
            // reader who has to remember which order works has been handed a trap.
            let json = refs.contains(&"--json");
            inspect(args[1..].iter().find(|a| !a.starts_with("--")), json)
        }
        Some("edit") => edit_cmd(&args[1..]),
        Some("prune") => {
            crate::cli::reject_unknown_flags("volume prune", &refs, &[])?;
            prune()
        }
        None | Some("-h" | "--help" | "help") => {
            usage();
            Ok(())
        }
        Some(other) => Err(Error::Volume(format!(
            "unknown `volume` subcommand '{other}' (create/ls/rm/inspect/edit/prune)"
        ))),
    }
}

/// `volume create`: the volume made, its name returned for the caller to print (the CLI does, as
/// Docker does; `compose up` does not, its own output says what it brought up).
fn create(args: &[String]) -> Result<String, Error> {
    if let Some(why) = crate::config::unread_data_place() {
        return Err(Error::Volume(why));
    }
    let (mut name, mut size): (Option<&str>, Option<u64>) = (None, None);
    let mut path: Option<String> = None;
    // The `--name=` form owns its string (it is a slice of one argument, not an argument), so it is
    // kept separately and resolved after the loop.
    let mut named: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        // `--flag=value` is the same flag, and for `--name` it is the ONLY spelling Docker's own
        // scripts use: `docker volume create --name=<vol>` is the legacy form, which Sentry's
        // `install.sh` writes for every one of its six volumes. kern took a positional name only, so
        // the installer created none of them and the stack then refused to start on `external:`
        // volumes that did not exist.
        let (key, inline) = match args[i].split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (args[i].as_str(), None),
        };
        match key {
            "--size" | "-s" => {
                let v = match inline {
                    Some(v) => v.to_string(),
                    None => {
                        i += 1;
                        args.get(i)
                            .ok_or(Error::Usage("volume create <name> --size <N>"))?
                            .to_string()
                    }
                };
                size = Some(parse_size(&v)?);
            }
            // `--path <dir>`: the volume's files live in a directory of the user's choosing, on any
            // disk. `--opt device=<dir>` (with `type=none`, `o=bind`) is Docker's spelling of it.
            "--path" | "--opt" | "-o" | "--driver" | "-d" => {
                let v = match inline {
                    Some(v) => v.to_string(),
                    None => {
                        i += 1;
                        args.get(i)
                            .ok_or(Error::Usage("volume create <name> --path <dir>"))?
                            .to_string()
                    }
                };
                match key {
                    "--path" => path = Some(v),
                    "--driver" | "-d" if v == "local" => {}
                    "--driver" | "-d" => {
                        return Err(Error::Volume(format!(
                            "volume driver '{v}': kern has the local one; for a NAS, mount it with \
                             -v nfs://host/path:/dst (or smb://, sshfs://), or mount it on the host \
                             and use --path"
                        )))
                    }
                    _ => match v.split_once('=') {
                        Some(("device", d)) => path = Some(d.to_string()),
                        Some(("type", "none" | "bind")) | Some(("o", "bind" | "rbind")) => {}
                        Some(("type", t)) => {
                            return Err(Error::Volume(format!(
                                "volume option type={t}: for a network share use -v {t}://host/path:/dst \
                                 (nfs, smb, sshfs), or mount it on the host and use --path"
                            )))
                        }
                        _ => {
                            return Err(Error::Volume(format!(
                                "volume option '{v}': kern takes device=<dir> (with type=none, o=bind)"
                            )))
                        }
                    },
                }
            }
            // `--name <n>` / `--name=<n>`: Docker's legacy spelling of the positional.
            "--name" => {
                let v = match inline {
                    Some(v) => v.to_string(),
                    None => {
                        i += 1;
                        args.get(i)
                            .ok_or(Error::Usage("volume create --name <name>"))?
                            .to_string()
                    }
                };
                // The borrow has to outlive this loop, and `args` is what owns the other spelling:
                // leak-free by storing the index instead of the string.
                if name.is_none() {
                    named = Some(v);
                }
            }
            s if !s.starts_with('-') && name.is_none() => name = Some(s),
            _ => {
                return Err(Error::Usage(
                    "volume create <name> [--size <N> | --path <dir>]",
                ))
            }
        }
        i += 1;
    }
    let owned;
    let name = match (name, named) {
        (Some(n), _) => n,
        (None, Some(n)) => {
            owned = n;
            owned.as_str()
        }
        (None, None) => return Err(Error::Usage("volume create <name> [--size <N>]")),
    };
    validate(name)?;
    let vol = volumes_dir().join(name);
    // The directory chosen, made when missing (as a `-v` source is) and checked before anything of
    // the volume exists. No quota there: kern's quota is a disk image of its own, not a directory.
    let device = match &path {
        Some(p) => {
            if size.is_some() {
                return Err(Error::Volume(format!(
                    "volume '{name}': --size and --path together: a volume at a directory of yours \
                     has no kern quota (the disk's own size bounds it)"
                )));
            }
            let dir = crate::config::check_data_dir(p)
                .map_err(|e| Error::Volume(format!("volume '{name}': --path {e}")))?;
            if vol.exists() {
                return Err(Error::Volume(format!("volume '{name}' already exists")));
            }
            // CHECKED BEFORE IT IS MADE: creating first left an empty directory inside kern's own
            // state for a refused path (MEASURED: `--path /run/user/1000/kern/x`).
            if let Some(open) = crate::registry::open_ancestor(&dir) {
                return Err(Error::Volume(format!(
                    "volume '{name}': {} can be written by any user and has no sticky bit, so anyone \
                     could replace the directory under it; choose a place under one only you can \
                     write (or `chmod o-w` it)",
                    open.display()
                )));
            }
            if let Some(state) = crate::commands::planned_bind_source(&dir.to_string_lossy())
                .and_then(|planned| {
                    crate::registry::trusted_state_overlap(&planned)
                        .or_else(|| crate::registry::image_cache_overlap(&planned))
                })
            {
                return Err(Error::Volume(format!(
                    "volume '{name}': {} overlaps kern's own state ({}); a box mounting it could \
                     reach other boxes' records or volumes. Choose a directory outside it",
                    dir.display(),
                    state.display()
                )));
            }
            std::fs::create_dir_all(&dir).map_err(|e| {
                Error::Volume(format!(
                    "volume '{name}': cannot create {}: {e}",
                    dir.display()
                ))
            })?;
            Some(checked_device(name, &dir)?)
        }
        None => None,
    };
    crate::storemode::mkdir(&vol)
        .and_then(|()| std::fs::create_dir_all(vol.join("data")))
        .and_then(|()| closed_to_others(&vol))
        .map_err(|e| Error::Volume(format!("cannot create volume '{name}': {e}")))?;
    if let Some(dev) = &device {
        std::fs::write(vol.join(DEVICE_FILE), format!("{}\n", dev.display())).map_err(|e| {
            Error::Volume(format!("cannot write volume metadata for '{name}': {e}"))
        })?;
    }
    let created = crate::registry::now_unix();
    let meta = match size {
        Some(n) => format!("{{\"created\":{created},\"size_limit\":{n}}}"),
        None => format!("{{\"created\":{created}}}"),
    };
    // NOT best-effort: `meta.json` is the ONLY place the quota lives. `size_limit()` reads this file
    // and returns `None` when it cannot, and `None` means "no cap" everywhere downstream - so a
    // discarded failure here produced a volume that exists, printed its name, and had no quota. The
    // realistic trigger is a full disk, where `create_dir_all` costs a few inodes and succeeds while
    // the file write hits `ENOSPC`: the cap is lost at the moment it would have mattered. `edit_cmd`
    // has always propagated the identical write; this is the same operation and now has the same
    // disposition.
    std::fs::write(vol.join("meta.json"), meta)
        .map_err(|e| Error::Volume(format!("cannot write volume metadata for '{name}': {e}")))?;
    Ok(name.to_string())
}

/// The volume `name` at the directory `dir`, made when missing (`compose up` for a volume declared
/// `driver_opts: {type: none, o: bind, device: <dir>}`). An existing volume must already be at that
/// directory: one elsewhere, or in kern's volumes directory, is refused with how to fix it, because
/// mounting it would put the stack's data somewhere the file does not say.
pub(crate) fn ensure_at_path(name: &str, dir: &str) -> Result<(), Error> {
    validate(name)?;
    let vol = volumes_dir().join(name);
    if !vol.join("data").is_dir() {
        return create(&[name.to_string(), "--path".to_string(), dir.to_string()]).map(|_| ());
    }
    let want = std::fs::canonicalize(dir).unwrap_or_else(|_| PathBuf::from(dir));
    match device_of(&vol) {
        Some(d) if std::fs::canonicalize(&d).map_or(d == want, |c| c == want) => Ok(()),
        now => Err(Error::Volume(format!(
            "volume '{name}' already exists {}, and the compose file puts it at {dir}. Remove it \
             (`kern compose down -v`, or `kern volume rm {name}`, which takes the data in kern's \
             volumes directory with it) and bring the stack up again",
            now.map_or_else(
                || "in kern's volumes directory".to_string(),
                |d| format!("at {}", d.display())
            )
        ))),
    }
}

/// Which box uses a named volume: a running one (from the registry, which records a box's volumes
/// before it mounts them), else a KEPT one, stopped, whose recorded command line mounts it. The
/// answer is the rest of "volume 'v' is in use by ...", saying what frees it.
///
/// THE KEPT ONES TOO, as Docker refuses `volume rm` for a stopped container ("volume is in use").
/// MEASURED (Grok's round 17, case e10): a kept box's volume was removed, and its next `kern start`
/// would have mounted an empty new volume of that name where its data had been.
fn volume_user_finder() -> impl Fn(&str) -> Option<String> {
    let running = crate::registry::list();
    let kept: Vec<(String, Vec<String>)> = crate::keepbox::list_matching(|_| true)
        .into_iter()
        .filter_map(|k| {
            let dir = crate::keepbox::dir_of(&k.name)?;
            let (argv, _) = crate::keepbox::read(&dir)?;
            Some((k.name, crate::keepbox::volume_names_of(&argv)))
        })
        .collect();
    move |name: &str| {
        running
            .iter()
            .find(|b| b.volume_names().any(|v| v == name))
            .map(|b| format!("box '{}' - stop it first", b.name))
            .or_else(|| {
                kept.iter()
                    .find(|(b, vols)| {
                        vols.iter().any(|v| v == name) && !running.iter().any(|r| &r.name == b)
                    })
                    .map(|(b, _)| {
                        format!(
                            "box '{b}', kept and stopped - `kern rm {b}` first, or keep the volume"
                        )
                    })
            })
    }
}

/// Rename and/or re-quota an existing volume. `new_name == orig` keeps the name; `size = None` clears
/// the quota, `Some(0)` is rejected upstream (a 0-byte quota is meaningless). Shared by the TUI's
/// Storage-tab edit and `kern volume edit`. A rename refuses an in-use volume (its bind mount would
/// break) and won't clobber an existing name; the data dir is preserved (only the folder is moved and
/// `meta.json` rewritten). Race-free vs. a starting box the same way `remove` is (register-before-mount).
pub fn edit(orig: &str, new_name: &str, size: Option<u64>) -> Result<(), Error> {
    validate(orig)?;
    validate(new_name)?;
    let dir = volumes_dir();
    if !dir.join(orig).join("data").is_dir() {
        return Err(Error::Volume(format!("no volume named '{orig}'")));
    }
    if new_name != orig {
        if let Some(why) = volume_user_finder()(orig) {
            return Err(Error::AlreadyRunning(format!(
                "volume '{orig}' is in use by {why}"
            )));
        }
        if dir.join(new_name).join("data").is_dir() {
            return Err(Error::Volume(format!(
                "a volume named '{new_name}' already exists"
            )));
        }
        std::fs::rename(dir.join(orig), dir.join(new_name))
            .map_err(|e| Error::Volume(format!("cannot rename volume '{orig}': {e}")))?;
    }
    // Rewrite meta.json, preserving `created`; set/clear the quota.
    let vol = dir.join(new_name);
    let created = std::fs::read_to_string(vol.join("meta.json"))
        .ok()
        .and_then(|m| json_u64(&m, "created"))
        .unwrap_or_else(crate::registry::now_unix);
    let meta = match size {
        Some(n) => format!("{{\"created\":{created},\"size_limit\":{n}}}"),
        None => format!("{{\"created\":{created}}}"),
    };
    std::fs::write(vol.join("meta.json"), meta)
        .map_err(|e| Error::Volume(format!("cannot write volume metadata: {e}")))?;
    Ok(())
}

/// `kern volume edit <name> [--name NEW] [--size SIZE|--size 0=clear]` - CLI twin of the TUI edit.
fn edit_cmd(args: &[String]) -> Result<(), Error> {
    const U: &str = "volume edit <name> [--name NEW] [--size N|0=clear]";
    let orig = args
        .first()
        .filter(|s| !s.starts_with('-'))
        .ok_or(Error::Usage(U))?;
    let (mut new_name, mut size, mut size_set) = (orig.clone(), None, false);
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--name" | "-n" => {
                i += 1;
                new_name = args.get(i).ok_or(Error::Usage(U))?.clone();
            }
            "--size" | "-s" => {
                i += 1;
                let v = args.get(i).ok_or(Error::Usage(U))?;
                size_set = true;
                // `--size 0` clears the quota; anything else parses as a size.
                size = if v == "0" { None } else { Some(parse_size(v)?) };
            }
            _ => return Err(Error::Usage(U)),
        }
        i += 1;
    }
    if new_name == *orig && !size_set {
        return Err(Error::Volume(
            "nothing to change (pass --name and/or --size)".into(),
        ));
    }
    // If `--size` wasn't given, KEEP the current quota - a rename must never silently drop it.
    let final_size = if size_set { size } else { size_limit(orig) };
    edit(orig, &new_name, final_size)?;
    let p = crate::ui::Palette::detect();
    println!("{}updated{} {new_name}", p.g, p.z);
    if size_set {
        say_quota(final_size);
    }
    Ok(())
}

/// [`QUOTA_WHEN`] after a quota is set, on stderr: stdout is the volume's name, which scripts read.
fn say_quota(size: Option<u64>) {
    if size.is_some() {
        eprintln!("kern: note: {QUOTA_WHEN}");
    }
}

/// Parse a named-volume `-v` spec `name:/dest[:ro|:rw]` → (name, dest, read_only). The dest is an
/// absolute, `.`/`..`-free path (the in-box `open_in_root` re-checks; this is fail-fast).
pub fn parse_named_spec(spec: &str) -> Result<(&str, String, bool), Error> {
    let parts: Vec<&str> = spec.split(':').collect();
    let (name, dest, ro) = match parts.as_slice() {
        [n, d] => (*n, *d, false),
        [n, d, "ro"] => (*n, *d, true),
        [n, d, "rw"] => (*n, *d, false),
        _ => {
            return Err(Error::Sandbox(format!(
                "bad -v '{spec}' (expected name:/dest[:ro])"
            )))
        }
    };
    validate(name)?;
    if !dest.starts_with('/')
        || dest.split('/').any(|c| c == "." || c == "..")
        || dest.contains('\0')
    {
        return Err(Error::Sandbox(format!(
            "-v '{spec}': target must be an absolute path without '.'/'..'/NUL"
        )));
    }
    Ok((name, dest.to_string(), ro))
}

/// Upper bound on a vdisk/quota image, to reject an absurd (or hand-edited) size before it reaches
/// `File::set_len` + `mkfs.ext4` - a multi-EB sparse image would churn `mkfs` writing fs metadata.
/// 64 TiB is far above any legitimate rootless volume yet fences off the pathological values.
pub const MAX_VDISK_BYTES: u64 = 64 << 40;

/// The `size_limit` (bytes) recorded for a named volume, or `None` if unset. A quota'd volume is
/// backed by an ext4-loop image (real disk quota) when mounted privileged; otherwise the plain data
/// dir is used and the quota is not enforced (kern says so). The name is validated first (so this
/// can't probe outside the volumes dir), and the recorded value is re-clamped to `MAX_VDISK_BYTES`
/// in case `meta.json` was hand-edited past the `create`-time check.
pub fn size_limit(name: &str) -> Option<u64> {
    validate(name).ok()?;
    let meta = std::fs::read_to_string(volumes_dir().join(name).join("meta.json")).ok()?;
    let n = json_u64(&meta, "size_limit")?;
    (n > 0 && n <= MAX_VDISK_BYTES).then_some(n)
}

/// Read an unsigned-integer value for `key` out of our small hand-written `meta.json`. Matches the
/// key only at a JSON structural boundary (`{`/`,`/whitespace before the opening quote), so a stray
/// `"size_limit":…` sitting inside some *other* string value can't be misread as the quota.
fn json_u64(s: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let bytes = s.as_bytes();
    let mut from = 0;
    while let Some(rel) = s[from..].find(&needle) {
        let at = from + rel;
        let boundary =
            at == 0 || matches!(bytes[at - 1], b'{' | b',' | b' ' | b'\t' | b'\n' | b'\r');
        if boundary {
            let digits: String = s[at + needle.len()..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !digits.is_empty() {
                return digits.parse().ok();
            }
        }
        from = at + needle.len();
    }
    None
}

/// Parse a binary size (`512m`, `2g`, `1048576`) into bytes, capped at [`MAX_VDISK_BYTES`]. Shares
/// the parse with the rest of kern ([`kern_common::parse_binary_size`]); this layers the volume cap
/// and the `--size` usage error on top.
fn parse_size(s: &str) -> Result<u64, Error> {
    kern_common::parse_binary_size(s)
        .filter(|b| *b <= MAX_VDISK_BYTES)
        .ok_or_else(|| {
            Error::Volume(format!(
                "'{s}' is not a size: `--size` takes a number with k, m, g or t (512m, 2g), up to 64t"
            ))
        })
}

/// A named volume for the `kern top` Volumes tab.
///
/// TWO names, because they answer two different questions and the same string cannot do both.
/// `name` is safe to PRINT and `raw` is safe to ACT ON, and neither is safe as the other.
///
/// This carried only the scrubbed form, and both halves were wrong in the same way. `kern volume ls
/// --json` reported 3 of 38 names that do not exist on disk, so a script doing `kern volume rm
/// "$name"` either fails or, when the scrubbed form happens to be another volume's real name,
/// deletes the WRONG volume. `kern top`'s remove prompt fed the same scrubbed string to
/// `Pending::RemoveVolume`, so the destructive path had it too.
///
/// A name with a control byte cannot be created THROUGH kern, since `validate` refuses one, so this
/// needs a directory planted under `volumes/` by something other than kern. That bounds the
/// exposure; it does not make a delete that hits a different volume acceptable.
pub(crate) struct VolInfo {
    /// Scrubbed of control characters: for a terminal, a table, a prompt. Never for a syscall.
    pub name: String,
    /// Exactly the directory name on disk: for JSON, for `rm`, for building a path. Never printed
    /// raw to a terminal, which is what `name` is for.
    pub raw: String,
    /// Bytes used by the volume's `data/` dir, or `None` when the caller asked not to measure.
    ///
    /// AN OPTION AND NOT A ZERO, because the two are different facts and a `0` is a lie a reader
    /// cannot detect: an empty volume and an unmeasured one would print the same. Measuring means
    /// a recursive walk of the whole tree (see [`dir_size`]), which on a 1.2 GB `node_modules`
    /// volume measured 263537 `lstat` calls, so callers that only need names must be able to say
    /// so and the type must force every consumer to handle the case.
    pub size: Option<u64>,
    /// Quota (bytes) from `meta.json`, if one was set at create time.
    pub quota: Option<u64>,
    /// The directory of a volume made with `--path`; `None` for one in kern's volumes directory.
    pub device: Option<PathBuf>,
}

/// Whether [`entries_with`] pays for the recursive size walk.
///
/// MEASURED COST, which is why this is a parameter and not a constant: on a host with 1.2 GB of
/// named volumes, `Measure` issued 46085 `lstat` and 12684 `getdents64` before the TUI could draw
/// its first frame, 69 ms of the 75 it took. `Skip` costs one `read_dir` of the volumes directory
/// plus one `meta.json` read per volume, which is what a caller needs when it wants names or a
/// count and nothing else.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Sizes {
    /// Walk each volume's `data/` tree and total it.
    Measure,
    /// Leave [`VolInfo::size`] as `None`.
    Skip,
}

/// The named volumes on disk, sorted by name - same `meta.json`-sidecar detection as `volume ls`.
/// Used by the TUI, which needs the data structured rather than printed.
///
/// Always measures. Callers that do not need sizes take [`entries_with`] with [`Sizes::Skip`].
pub(crate) fn entries() -> Vec<VolInfo> {
    entries_with(Sizes::Measure)
}

/// [`entries`], with the size walk under the caller's control.
pub(crate) fn entries_with(sizes: Sizes) -> Vec<VolInfo> {
    let dir = volumes_dir();
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            // A single read of meta.json both identifies a real volume (its presence) AND yields the
            // quota - no separate `is_file()` stat before the read.
            let Ok(meta) = std::fs::read_to_string(p.join("meta.json")) else {
                continue;
            };
            let Some(raw) = e.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let quota = json_u64(&meta, "size_limit").filter(|n| *n > 0 && *n <= MAX_VDISK_BYTES);
            out.push(VolInfo {
                name: crate::ui::scrub(&raw),
                raw,
                size: match sizes {
                    Sizes::Measure => Some(dir_size(&files_of(&p))),
                    Sizes::Skip => None,
                },
                quota,
                device: device_of(&p),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// `kern __volume-sizes`: every volume's raw directory name and size in bytes, NUL-separated
/// (`<raw>\0<bytes>\0` each), for `kern top`'s Storage tab.
///
/// NUL, because a raw name is a directory name and NUL is the one byte it cannot hold: a tab or a
/// newline in a planted name would otherwise split a record. The same scanner as `volume ls`, so
/// the two cannot disagree on what a volume is.
pub(crate) fn print_sizes() -> Result<(), Error> {
    use std::io::Write as _;
    let mut out = Vec::new();
    for v in entries_with(Sizes::Measure) {
        out.extend_from_slice(v.raw.as_bytes());
        out.push(0);
        out.extend_from_slice(v.size.unwrap_or(0).to_string().as_bytes());
        out.push(0);
    }
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&out)
        .and_then(|()| stdout.flush())
        .map_err(|e| Error::Volume(format!("volume sizes: {e}")))
}

/// `kern volume ls --json`: the same scan `list()` prints, as one array on one line.
///
/// `quota` is `null` and not a string when no ceiling is set. The human table writes `∞` and the
/// key/value view writes `unlimited`; a machine reader gets the absence itself, so it never has to
/// recognise a glyph or a word. `size` and `quota` are numbers in BYTES, unformatted: `2.0G` is for
/// eyes, and a consumer that has to parse "2.0G" back into an integer is being handed prose.
/// `volume ls -q [--filter name=<substring>]`: one name per line, for a caller that is going to grep
/// or loop over them.
fn list_quiet(name_like: Option<&str>) -> Result<(), Error> {
    // THE SAME SCANNER the table and the TUI use, so a name cannot appear in one listing and not
    // the other. `Skip`, because this verb prints names and nothing else: measuring here walked
    // every volume's tree to throw the total away.
    for e in entries_with(Sizes::Skip) {
        // SUBSTRING, as Docker's `name=` filter is - not a prefix and not an exact match.
        if name_like.is_some_and(|want| !e.name.contains(want)) {
            continue;
        }
        println!("{}", e.name);
    }
    Ok(())
}

fn list_json() -> Result<(), Error> {
    let out = kern_common::json_array(&entries(), |v| {
        // `json_str` on the NAME: it comes off the filesystem, so it is attacker-influenced wherever
        // an untrusted workload can create a directory under `volumes/`, and a raw control byte in
        // it would otherwise reach whatever terminal cats this.
        // `usable` closes a contradiction this listing would otherwise state. A directory planted
        // under `volumes/` by something other than kern is a real volume by every test `ls` applies,
        // and `inspect`/`rm`/`-v` all refuse it, because `validate` enforces the CREATION charset.
        // Loosening `validate` is the wrong direction: it is also what keeps a name from being
        // anything other than a single path component. So the listing states which entries the other
        // verbs will refuse instead of presenting them as ordinary.
        format!(
            "{{\"name\":{},\"size\":{},\"quota\":{},\"usable\":{},\"path\":{}}}",
            kern_common::json_str(&v.raw),
            // `entries()` measures, so `None` is unreachable here. `null` rather than `0` if it
            // ever becomes reachable: a consumer must not read "not measured" as "empty".
            v.size.map_or_else(|| "null".to_string(), |b| b.to_string()),
            v.quota
                .map_or_else(|| "null".to_string(), |q| q.to_string()),
            kern_common::valid_resource_name(&v.raw),
            // WHERE ITS DATA IS when that is not under kern's volumes (`--path`, `--opt device=`),
            // as the table says it with `at <dir>`; `null` for one kern keeps itself.
            v.device.as_ref().map_or_else(
                || "null".to_string(),
                |d| kern_common::json_str(&d.to_string_lossy())
            ),
        )
    });
    println!("{out}");
    Ok(())
}

/// When a volume's size is a limit. Said wherever the number is shown or set: it was said only by the
/// container that mounted the volume without it.
pub(crate) const QUOTA_WHEN: &str =
    "a volume's quota is a limit only in a container in the foreground, without -t, that root or \
     the `disk` group starts";

fn list() -> Result<(), Error> {
    let p = crate::ui::Palette::detect();
    // Same `meta.json`-sidecar detection, scrubbing and sort as the TUI - one scanner, `entries()`.
    // SIZE is the data actually stored; QUOTA is the cap set at create (`--size`), shown so an empty
    // volume with a quota reads as `0 B / 2.0G` instead of a bare, confusing `0 B`.
    // MEASURED on this host, which is why it is not hypothetical: a compose stack had already left
    // `CEIJ-GPSDEGoTracker-49cf4a99_postgres_data` here, 42 characters, and the fixed 28 pushed SIZE
    // and QUOTA out of line for every row of the table. `entries()` is scanned once and reused, since
    // the width has to be known before the header prints.
    let vols: Vec<_> = entries();
    let nw = crate::ui::name_col_width(vols.iter().map(|v| v.name.as_str()), 28, 22);
    let limited = vols.iter().any(|v| v.quota.is_some());
    println!(
        "{d}{:<nw$} {:>10} {:>10}{z}",
        "NAME",
        "SIZE",
        "QUOTA",
        d = p.d,
        z = p.z
    );
    for v in vols {
        // No quota = UNLIMITED → `∞` (not a bare `-`, which reads as unset/error). `∞` is 1 char and
        // 3 bytes, and `kern_common::pad_visible` right-pads it to 10. Kept because it is the same
        // helper the `kern top` Storage tab uses, so the two cannot drift - NOT because `{:>10}`
        // would misalign, which is what the note here used to claim. MEASURED: Rust's width counts
        // CHARS, so `{:<10}` on a 4-char 8-byte string emits 6 spaces, exactly as `pad_visible` does.
        // The two agree on everything but a glyph that is wider than one column, which neither
        // handles and no value in this cell is.
        let quota = v.quota.map_or_else(|| "∞".to_string(), human_bytes);
        // Same fact as `usable` in the JSON.
        let flag = if kern_common::valid_resource_name(&v.raw) {
            ""
        } else {
            "  (unusable: not a kern-created name)"
        };
        // WHERE a volume made with `--path` keeps its files: the one column that says it is not in
        // kern's volumes directory.
        let at = v
            .device
            .as_ref()
            .map(|d| format!("  at {}", crate::ui::scrub(&d.to_string_lossy())))
            .unwrap_or_default();
        println!(
            "{b}{c}{:<nw$}{z} {:>10} {d}{}{flag}{at}{z}",
            v.name,
            v.size.map_or_else(|| "-".to_string(), human_bytes),
            kern_common::pad_visible(&quota, 10),
            b = p.b,
            c = p.c,
            d = p.d,
            z = p.z
        );
    }
    if limited {
        println!("{d}{QUOTA_WHEN}{z}", d = p.d, z = p.z);
    }
    Ok(())
}

fn remove(names: &[String]) -> Result<(), Error> {
    if names.is_empty() {
        return Err(Error::Usage("volume rm <name>..."));
    }
    // Snapshot the running boxes once. Each box records the named volumes it mounts in the registry
    // BEFORE mounting them, so this in-use scan is race-free. Refusing an in-use volume is Docker's
    // behaviour - deleting it would pull the box's bind mount out from under it.
    let user_of = volume_user_finder();
    let dir = volumes_dir();
    // Process every requested name independently (like `docker volume rm a b c`): remove what we can,
    // collect the rest, and exit non-zero if any failed - never stop at the first problem. Removed
    // names go to stdout; the failures become one error (a single clean line for a single volume, a
    // bulleted list for several), with a hint chosen by cause - boxes only when something is in use.
    let mut fails: Vec<String> = Vec::new();
    let mut any_in_use = false;
    for name in names {
        if let Err(e) = validate(name) {
            fails.push(e.to_string()); // reuse validate's exact wording (parity with create/inspect)
        } else if !dir.join(name).join("data").is_dir() {
            fails.push(format!("no volume named '{name}'"));
        } else if let Some(why) = user_of(name) {
            any_in_use = true;
            fails.push(format!("volume '{name}' is in use by {why}"));
        // `remove_tree_mapped`, not `remove_dir_all`: a volume SEEDED FROM AN IMAGE carries the
        // image's ownership on its root and its contents (that is what lets a service running as a
        // non-root user write there), and an unprivileged caller cannot unlink inside a directory a
        // subuid owns. The same reason `kern rmi` needs it.
        } else if let Err(e) = crate::commands::remove_tree_mapped(&dir.join(name)) {
            // EACCES here has exactly one cause worth naming, and it is the common one: a box that
            // used the uid RANGE (every OCI image box by default, so every database image) wrote
            // files owned by a uid that exists only inside that box's user namespace. The host user
            // cannot traverse or unlink them, and no amount of retrying from the host will change
            // that. Measured with `postgres:16-alpine`: `pgdata/` inside the volume comes out owned
            // by a mapped uid and `kern volume rm` dies with "Permission denied (os error 13)".
            //
            // The remedy is not obvious and the old hint ("run `kern volume ls`") pointed nowhere:
            // empty it from INSIDE a box, which holds the mapping, and then remove the husk. Both
            // commands are printed ready to paste, because a user who hits this is stuck otherwise.
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                fails.push(format!(
                    "cannot remove volume '{name}': {e} - it holds files owned by a uid that only \
                     exists inside a box (an image running as its own user, e.g. a database). Empty \
                     it from inside a box, which has that mapping, then remove it:\n    kern box \
                     tmp --image alpine -v {name}:/v -- sh -c 'rm -rf /v/* /v/.[!.]*'\n    kern \
                     volume rm {name}"
                ));
            } else {
                fails.push(format!("cannot remove volume '{name}': {e}"));
            }
        } else {
            println!("{name}");
        }
    }
    match fails.len() {
        0 => Ok(()),
        1 if any_in_use => Err(Error::AlreadyRunning(fails.remove(0))),
        1 => Err(Error::Volume(fails.remove(0))),
        n => {
            let msg = format!("{n} volume(s) not removed:\n  {}", fails.join("\n  "));
            Err(if any_in_use {
                Error::AlreadyRunning(msg)
            } else {
                Error::Volume(msg)
            })
        }
    }
}

fn inspect(name: Option<&String>, json: bool) -> Result<(), Error> {
    let name = name.ok_or(Error::Usage("volume inspect <name>"))?;
    validate(name)?;
    let vol = volumes_dir().join(name);
    if !vol.join("data").is_dir() {
        return Err(Error::Volume(format!("no volume named '{name}'")));
    }
    let data = files_of(&vol);
    if json {
        // Same three facts as the human view and the same units as `volume ls --json`: bytes as
        // numbers, absence as `null`. `path` is escaped because a volume directory is a filesystem
        // name, and the ext4-loop note is NOT carried over: it is guidance for a reader, not a
        // property of the volume, and a consumer that has to strip English out of a value field is
        // parsing prose again.
        println!(
            "{{\"name\":{},\"path\":{},\"size\":{},\"quota\":{}}}",
            kern_common::json_str(name),
            kern_common::json_str(&data.to_string_lossy()),
            dir_size(&data),
            size_limit(name).map_or_else(|| "null".to_string(), |n| n.to_string()),
        );
        return Ok(());
    }
    let p = crate::ui::Palette::detect();
    let row = |k: &str, v: &str| println!("{d}{k:<8}{z} {v}", d = p.d, z = p.z);
    println!("{}{}{}{}", p.b, p.c, name, p.z);
    row("path", &data.to_string_lossy());
    row("size", &human_bytes(dir_size(&data)));
    match size_limit(name) {
        Some(n) => {
            row("quota", &human_bytes(n));
            println!("{}{QUOTA_WHEN}{}", p.d, p.z);
        }
        // "unlimited", not "none". The table two functions up already refuses a bare `-` because it
        // "reads as unset/error", and `none` carries exactly that ambiguity: a reader cannot tell
        // "no ceiling" from "nothing allowed", which are opposite facts about the same volume. The
        // table keeps `∞` because a column is one glyph wide; this is a key/value line with room for
        // the word, and the word greps. Pinned by `the_two_read_verbs_agree_about_an_unlimited_quota`.
        None => row("quota", "unlimited"),
    }
    Ok(())
}

/// The anonymous volumes no box can reach any more: their box is not running, has no exit record,
/// is not kept and has no `--restart` unit. A detached box's record lives in the runtime dir and is
/// read for an hour, so after that, or after a reboot, its anonymous volumes would otherwise stay on
/// disk for ever; `docker volume prune` removes the unused anonymous volumes the same way.
fn orphan_anon_volumes() -> Vec<String> {
    let dir = volumes_dir();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let anon: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(ANON_PREFIX))
        .collect();
    if anon.is_empty() {
        return Vec::new();
    }
    let running = crate::registry::list();
    let mut boxes: Vec<String> = running.iter().map(|b| b.name.clone()).collect();
    boxes.extend(
        crate::registry::list_exited_among(&running)
            .into_iter()
            .map(|b| b.name),
    );
    boxes.extend(
        crate::keepbox::list_matching(|_| true)
            .into_iter()
            .map(|k| k.name),
    );
    boxes.extend(crate::commands::managed_unit_names());
    anon.into_iter()
        .filter(|v| !boxes.iter().any(|b| is_anon_of(v, b)))
        .collect()
}

fn prune() -> Result<(), Error> {
    // Remove EMPTY volumes (nothing written) - conservative; a non-empty volume is never deleted
    // implicitly, EXCEPT an anonymous one whose box is gone (see `orphan_anon_volumes`).
    let dir = volumes_dir();
    let mut orphans = 0usize;
    for v in orphan_anon_volumes() {
        if crate::commands::remove_tree_mapped(&dir.join(&v)).is_ok() {
            orphans += 1;
        }
    }
    // Named volumes a running box still mounts - never prune these out from under a box.
    let in_use = crate::registry::volumes_in_use();
    let mut removed = 0usize;
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let data = e.path().join("data");
            if data.is_dir()
                && dir_size(&data) == 0
                && !in_use.contains(&name)
                && std::fs::remove_dir_all(e.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    let p = crate::ui::Palette::detect();
    if removed == 0 && orphans == 0 {
        println!("{}no empty volumes to prune{}", p.d, p.z);
    }
    if removed > 0 {
        let s = if removed == 1 { "volume" } else { "volumes" };
        println!("{}pruned{} {removed} empty {s}", p.g, p.z);
    }
    if orphans > 0 {
        let s = if orphans == 1 { "volume" } else { "volumes" };
        println!(
            "{}pruned{} {orphans} anonymous {s} of boxes that are gone",
            p.g, p.z
        );
    }
    Ok(())
}

fn usage() {
    let p = crate::ui::Palette::detect();
    let c = p.c;
    let z = p.z;
    println!(
        "\
{b}kern volume{z} - named persistent volumes

    {c}create{z} <name|--name N> [--size N | --path DIR | --driver local --opt device=DIR]   Create a volume, its files in DIR on any disk when given (also auto-created by `-v name:/dest`)
    {c}ls{z} [-q] [--filter name=S]   List volumes with sizes; `-q` names only
    {c}inspect{z} <name>      Show a volume's path, size and metadata
    {c}edit{z} <name> [--name NEW] [--size N|0]   Rename and/or re-quota a volume
    {c}rm{z} <name>...        Remove volume(s)
    {c}prune{z}               Remove empty volumes

Use a volume:  kern box web --image alpine -v data:/var/lib/app",
        b = p.b,
        c = c,
        z = z
    );
}

/// The bytes under a volume's data, a hardlinked file once: the image cache's own measure.
fn dir_size(path: &std::path::Path) -> u64 {
    crate::commands::dir_size(path)
}

/// Human-readable byte size - the shared [`kern_common::fmt_bytes`] convention (one for the whole CLI).
fn human_bytes(b: u64) -> String {
    kern_common::fmt_bytes(b)
}

/// Rename volume `old` to `new` when `old` exists, `new` does not, and no running box mounts `old`:
/// `Ok(true)` when it was renamed, `Ok(false)` when there was nothing to do.
pub fn rename_if_absent(old: &str, new: &str) -> Result<bool, Error> {
    validate(old)?;
    validate(new)?;
    let dir = volumes_dir();
    if !dir.join(old).join("data").is_dir() || dir.join(new).exists() {
        return Ok(false);
    }
    if let Some(b) = crate::registry::list()
        .iter()
        .find(|b| b.volume_names().any(|v| v == old))
    {
        return Err(Error::AlreadyRunning(format!(
            "volume '{old}' is in use by box '{}'",
            b.name
        )));
    }
    std::fs::rename(dir.join(old), dir.join(new))
        .map_err(|e| Error::Volume(format!("cannot rename volume '{old}': {e}")))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{anon_name, is_anon_of, spec_target};

    /// An anonymous volume's name is the box's and the path's, the same at every start; box `a`
    /// never claims box `a-b`'s; a box name too long for the limit is hashed, and still recognised.
    #[test]
    fn an_anonymous_volume_is_named_by_its_box_and_path_and_claimed_by_that_box_only() {
        let a = anon_name("a", "/data");
        assert_eq!(a, anon_name("a", "/data"), "the same name at every start");
        assert_ne!(a, anon_name("a", "/var/lib/docker"));
        assert!(is_anon_of(&a, "a"));
        assert!(
            !is_anon_of(&anon_name("a-b", "/data"), "a"),
            "box a must not claim a-b's"
        );
        assert!(!is_anon_of(&a, "a-b"));
        assert!(
            !is_anon_of("kern-anon-a-xyz", "a"),
            "16 hex digits, nothing else"
        );
        assert!(!is_anon_of("data", "a"));
        let long = "x".repeat(150);
        let l = anon_name(&long, "/data");
        assert!(kern_common::valid_resource_name(&l), "{l}");
        assert!(is_anon_of(&l, &long));
        assert!(kern_common::valid_resource_name(&a));
    }

    /// The mount point of a `-v` spec, for a host path, a name and a network URL.
    #[test]
    fn a_specs_mount_point_is_read_for_every_kind_of_source() {
        assert_eq!(spec_target("/srv:/data:ro"), Some("/data"));
        assert_eq!(
            spec_target("pg:/var/lib/postgresql/data"),
            Some("/var/lib/postgresql/data")
        );
        assert_eq!(spec_target("nfs://host/export:/mnt:ro"), Some("/mnt"));
        assert_eq!(spec_target("sshfs://u@h/p:/mnt"), Some("/mnt"));
        assert_eq!(spec_target("lonely"), None);
    }

    /// THE INVERSE OF `resolve_named` MUST AGREE WITH IT, and nothing else may claim to be a volume.
    ///
    /// The seeding path holds a RESOLVED `-v` source - `<volumes_dir>/<name>/data` - and has to
    /// decide from that alone whether the mount is a named volume it may write into. Getting this
    /// wrong in the permissive direction means copying image content into somebody's BIND MOUNT,
    /// which is their own directory and never kern's to fill.
    #[test]
    fn only_a_volumes_own_data_dir_is_recognised_as_one() {
        let _g = crate::env_guard();
        let base = super::volumes_dir();
        assert_eq!(
            super::name_of_data_dir_under(&base, &base.join("pgdata/data")),
            Some("pgdata".to_string())
        );
        // A path INSIDE a volume is a bind into its contents, not the volume itself: seeding it
        // would write image content into a subdirectory of live data.
        assert_eq!(
            super::name_of_data_dir_under(&base, &base.join("pgdata/data/sub")),
            None
        );
        // The volume directory without its `data` child is the metadata dir, not the mount source.
        assert_eq!(
            super::name_of_data_dir_under(&base, &base.join("pgdata")),
            None
        );
        // Anywhere else on the filesystem is a bind mount and must never be touched.
        assert_eq!(
            super::name_of_data_dir_under(&base, std::path::Path::new("/etc/data")),
            None
        );
        assert_eq!(
            super::name_of_data_dir_under(&base, std::path::Path::new("/")),
            None
        );
        // A traversal never reaches the name check at all: `../escape/data` has `escape` where
        // `data` must be. Kept because it is the shape an attacker writes.
        assert_eq!(
            super::name_of_data_dir_under(&base, &base.join("../escape/data")),
            None
        );
        // THE NAME RULE ITSELF, reached only by a path of the RIGHT SHAPE carrying a name the volume
        // layer would refuse. Without these the rule could be deleted and every assertion above would
        // still pass, because they are all stopped by the shape check one line earlier.
        for bad in ["-lead", ".lead", "has space", "has!bang", ".."] {
            assert_eq!(
                super::name_of_data_dir_under(&base, &base.join(bad).join("data")),
                None,
                "'{bad}' is not a name `resolve_named` would accept, so it is not one here either"
            );
        }
    }

    /// EMPTY IS THE ONLY CONDITION UNDER WHICH SEEDING MAY HAPPEN, so this predicate is the guard
    /// standing between image content and somebody's data. An unreadable directory answers `false`:
    /// refusing to seed leaves the volume exactly as it was, which is the safe wrong answer.
    #[test]
    fn a_volume_counts_as_empty_only_when_it_really_holds_nothing() {
        let dir = std::env::temp_dir().join(format!("kern-vol-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        assert!(super::data_dir_is_empty(&dir));
        // One file is enough to stop it: Docker seeds only a volume that has never been written to.
        std::fs::write(dir.join("x"), b"1").expect("write");
        assert!(!super::data_dir_is_empty(&dir));
        // A directory (not just a file) also counts as content.
        std::fs::remove_file(dir.join("x")).expect("rm");
        std::fs::create_dir(dir.join("d")).expect("mkdir d");
        assert!(!super::data_dir_is_empty(&dir));
        // A path that does not exist, or is not a directory, is NOT empty: it is unreadable, and
        // reading that as "empty, go ahead and copy" is the permissive direction.
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!super::data_dir_is_empty(&dir));
        assert!(!super::data_dir_is_empty(std::path::Path::new(
            "/etc/hostname"
        )));
    }

    /// The three read paths must agree that a volume with no quota has NO CEILING.
    ///
    /// They did not. `volume ls` printed `∞`, `volume inspect` printed `none`, and an outside
    /// tester reported one of them as a limitation while this repo's own notes recorded the other.
    /// `none` is the ambiguous one: it reads equally as "no ceiling" and as "nothing allowed",
    /// which are opposite facts, and the table two functions above already refuses a bare `-` for
    /// exactly that reason. JSON carries the absence itself, so it needs no word at all.
    #[test]
    fn the_read_verbs_agree_about_an_unlimited_quota() {
        // The rendering rule of each path, pinned at its source rather than by running the binary,
        // so this fails when someone edits the spelling and not when a volume happens to exist.
        let src = include_str!("volume.rs");
        assert!(
            src.contains(concat!("row(\"quota\", \"un", "limited\")")),
            "`volume inspect` no longer spells an absent quota as an unambiguous word"
        );
        assert!(
            !src.contains(concat!("row(\"quota\", \"no", "ne\")")),
            "`volume inspect` is back to `none`, which reads as \"nothing allowed\" as easily as \
             it reads as \"no ceiling\""
        );
        assert!(
            src.contains(concat!(
                "v.quota.map_or_else(|| \"",
                "\u{221e}",
                "\".to_string()"
            )),
            "`volume ls` no longer renders an absent quota as the infinity glyph"
        );
        assert!(
            src.contains("\"quota\\\":{}") && src.contains("|| \"null\".to_string()"),
            "the JSON path no longer emits an absent quota as null"
        );
    }

    use super::*;

    // `XDG_DATA_HOME` is process-global; the CRATE-WIDE lock serializes this against every other
    // module's env-mutating tests (e.g. `builds`), which also repoint XDG_DATA_HOME - a per-module lock
    // wouldn't (they'd race across modules).

    /// Every flag a `volume` subcommand ACCEPTS must appear in the text `usage()` prints.
    ///
    /// `kern volume create --size 32m` has worked for as long as the quota has existed, two examples
    /// in `examples/` use it, and `usage()` never mentioned it: the line read `create <name>` while
    /// `edit` right below it advertised `[--size N|0]`. So the only way to find the flag was to read
    /// the source or to already know. That is the same rule written twice drifting apart, the class
    /// `help_and_parser_agree` guards for the top-level verbs, and the subcommands had no guard at
    /// all.
    ///
    /// Reads THIS file rather than a hand-kept list, so a flag added to a parser and not to the help
    /// fails here instead of shipping undocumented. The negative control is built in: if the slicing
    /// ever stops finding the parsers, `flags` is empty and the assertion below fails on the count
    /// rather than passing vacuously.
    #[test]
    fn every_flag_a_volume_subcommand_accepts_is_in_its_help() {
        let src = include_str!("volume.rs");
        let body = |name: &str| -> &str {
            let start = src
                .find(&format!("\nfn {name}("))
                .unwrap_or_else(|| panic!("cannot locate `fn {name}` in volume.rs"));
            let rest = &src[start + 1..];
            let end = rest.find("\nfn ").unwrap_or(rest.len());
            &rest[..end]
        };

        // Per SUBCOMMAND, not per file. The first version of this test looked for each flag anywhere
        // in `usage()` and passed against the very help it was written to reject: `edit` advertised
        // `--size` two lines below `create`, so the flag was "documented" while the line a reader of
        // `create` actually reads said nothing. A check that cannot fail on the defect it was written
        // for is worse than no check, because it reads as coverage.
        let help = body("usage");
        let help_line = |verb: &str| -> &str {
            let needle = format!("{{c}}{verb}{{z}}");
            help.lines()
                .find(|l| l.contains(&needle))
                .unwrap_or_else(|| panic!("no `{verb}` line in the volume help"))
        };

        let mut checked = 0usize;
        for (func, verb) in [("create", "create"), ("edit_cmd", "edit")] {
            let line = help_line(verb);
            for piece in body(func).split("\"--").skip(1) {
                let flag = piece.split('"').next().unwrap_or_default();
                if flag.is_empty() || !flag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    continue;
                }
                checked += 1;
                assert!(
                    line.contains(&format!("--{flag}")),
                    "`volume {verb}` accepts --{flag}, and its help line does not mention it: {line}"
                );
            }
        }
        assert!(
            checked >= 3,
            "the parsers were not found, so this test proves nothing: {checked} flags checked"
        );
    }

    #[test]
    fn is_named_distinguishes_names_from_paths_and_urls() {
        assert!(is_named("data"));
        assert!(is_named("my-vol_1"));
        assert!(!is_named("/host/path")); // absolute path
        assert!(!is_named("sshfs://h/p")); // network URL
        assert!(!is_named("nfs://h/x"));
        assert!(!is_named("")); // empty
    }

    #[test]
    fn validate_rejects_traversal_and_bad_names() {
        assert!(validate("data").is_ok());
        assert!(validate("a.b-c_1").is_ok());
        for bad in [
            "", ".", "..", "-x", ".hidden", "a/b", "a/../b", "a b", "a\0b",
        ] {
            assert!(validate(bad).is_err(), "'{bad}' must be rejected");
        }
        // one byte over the shared bound is too long.
        assert!(validate(&"a".repeat(kern_common::RESOURCE_NAME_MAX + 1)).is_err());
        assert!(
            validate(&"a".repeat(72)).is_ok(),
            "a 72-byte compose project name is valid"
        );
    }

    /// A VOLUME AT A PATH OF THE USER'S: its files are there, at every mount, and a path inside
    /// kern's own state is refused before anything is made there.
    #[test]
    fn a_volume_at_a_path_is_mounted_from_there_and_refused_inside_kerns_state() {
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-volpath-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        crate::set_global_env("XDG_DATA_HOME", tmp.join("data"));
        crate::set_global_env("KERN_CONFIG", tmp.join("absent.toml"));
        crate::config::forget_cached();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let ext = tmp.join("ext/pv");
        create(&s(&["pv", "--path", &ext.to_string_lossy()])).expect("create --path");
        let got = resolve_named("pv").expect("resolve");
        assert_eq!(
            std::path::PathBuf::from(&got),
            std::fs::canonicalize(&ext).expect("canon"),
            "the box mounts the directory chosen"
        );
        // Docker's spelling of the same thing.
        let dk = tmp.join("ext/dk");
        let dev = format!("device={}", dk.display());
        create(&s(&[
            "dk",
            "--driver",
            "local",
            "--opt",
            "type=none",
            "--opt",
            "o=bind",
            "--opt",
            &dev,
        ]))
        .expect("create --opt device");
        assert_eq!(
            std::path::PathBuf::from(resolve_named("dk").expect("resolve dk")),
            std::fs::canonicalize(&dk).expect("canon dk")
        );
        // No kern quota on a directory of the user's, and no network driver by this route.
        assert!(create(&s(&[
            "q",
            "--size",
            "1m",
            "--path",
            &tmp.join("ext/q").to_string_lossy()
        ]))
        .is_err());
        assert!(create(&s(&["n", "--opt", "type=nfs"])).is_err());
        // Inside kern's volumes directory: refused, and NOT created first.
        let inside = volumes_dir().join("sub");
        assert!(create(&s(&["x", "--path", &inside.to_string_lossy()])).is_err());
        assert!(!inside.exists(), "a refused path must not be made");
        let _ = std::fs::remove_dir_all(&tmp);
        crate::unset_global_env("XDG_DATA_HOME");
        crate::unset_global_env("KERN_CONFIG");
        crate::config::forget_cached();
    }

    #[test]
    fn resolve_named_auto_creates_under_the_data_home() {
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-voltest-{}", std::process::id()));
        crate::set_global_env("XDG_DATA_HOME", &tmp);
        let path = resolve_named("unit_vol").unwrap();
        assert!(path.ends_with("kern/volumes/unit_vol/data"));
        assert!(
            std::path::Path::new(&path).is_dir(),
            "data dir auto-created"
        );
        assert!(tmp.join("kern/volumes/unit_vol/meta.json").exists());
        // a traversal name never resolves.
        assert!(resolve_named("../evil").is_err());
        let _ = std::fs::remove_dir_all(&tmp);
        crate::unset_global_env("XDG_DATA_HOME");
    }

    /// `volume create --size N` must not report success when the quota it was asked for was not
    /// written.
    ///
    /// The quota lives ONLY in `meta.json`: `size_limit()` reads that file and returns `None` if it
    /// cannot, and `None` means "no quota" everywhere downstream. `create` wrote it with `let _ =`,
    /// then printed the name and returned `Ok`, so a failed write produced a volume that exists,
    /// reports success, and has no cap. `edit_cmd` propagates the same write, which is how the
    /// inconsistency was found: one operation, two dispositions.
    ///
    /// The realistic trigger is a full disk. `create_dir_all` costs a few inodes and succeeds where
    /// the subsequent file write hits `ENOSPC`, so the quota is lost at exactly the moment it would
    /// have mattered. This test forces the same class of failure deterministically by pre-planting
    /// `meta.json` as a DIRECTORY, which makes `fs::write` fail `EISDIR` on every filesystem.
    #[test]
    fn volume_create_refuses_when_the_quota_cannot_be_written() {
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-volmeta-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        crate::set_global_env("XDG_DATA_HOME", &tmp);

        // Pre-plant `meta.json` as a directory: `create_dir_all(vol/data)` still succeeds, and the
        // metadata write that carries `size_limit` cannot.
        let vol = tmp.join("kern/volumes/capped");
        std::fs::create_dir_all(vol.join("meta.json")).expect("plant meta.json as a directory");

        let r = create(&["capped".to_string(), "--size".to_string(), "1g".to_string()]);
        let quota = size_limit("capped");

        let _ = std::fs::remove_dir_all(&tmp);
        crate::unset_global_env("XDG_DATA_HOME");

        assert!(
            r.is_err(),
            "the quota could not be written and create still reported success; \
             size_limit() then reads {quota:?}, so the volume has no cap at all"
        );
        assert_eq!(
            quota, None,
            "sanity: with an unwritable meta.json there is no quota to read back"
        );
    }

    #[test]
    fn is_network_detects_schemes() {
        assert!(is_network("nfs://h/x"));
        assert!(is_network("smb://h/s"));
        assert!(is_network("sshfs://u@h:/p"));
        assert!(!is_network("data")); // named
        assert!(!is_network("/host/path")); // host path
    }

    #[test]
    fn parse_and_split_network_specs() {
        // nfs://host/export:/container
        let (url, cont, ro) = split_net_spec("nfs://server/export:/data").unwrap();
        assert_eq!((url, cont, ro), ("nfs://server/export", "/data", false));
        let (s, h, p) = parse_network_url(url).unwrap();
        assert!(s == NetScheme::Nfs && h == "server" && p == "/export");

        // sshfs keeps its internal `user@host:/remote`, container is the final segment.
        let (url, cont, ro) = split_net_spec("sshfs://me@host:/remote:/mnt:ro").unwrap();
        assert_eq!((url, cont, ro), ("sshfs://me@host:/remote", "/mnt", true));
        let (s, h, p) = parse_network_url(url).unwrap();
        assert!(s == NetScheme::Sshfs && h == "me@host" && p == "/remote");

        // a non-absolute or traversal container is refused (fail-fast; box re-checks too).
        assert!(split_net_spec("nfs://h/x:relative").is_err());
        assert!(split_net_spec("nfs://h/x:/../etc").is_err());
    }

    #[test]
    fn validate_net_blocks_injection() {
        assert!(validate_net("host.example", "/export").is_ok());
        assert!(validate_net("user@host", "/p").is_ok());
        for bad in [
            "h;rm",
            "h|x",
            "h`x`",
            "h$(x)",
            "h&x",
            "h x",
            "h\nx",
            "h'x",
            "-oProxyCommand=evil",
        ] {
            assert!(
                validate_net(bad, "/p").is_err(),
                "host '{bad}' must be rejected"
            );
        }
        assert!(validate_net("h", "relative").is_err()); // path must be absolute
        assert!(validate_net("", "/p").is_err()); // empty host
    }

    #[test]
    fn parse_size_binary_units() {
        assert_eq!(parse_size("512m").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_size("2g").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("1048576").unwrap(), 1048576);
        assert!(parse_size("huge").is_err());
        assert!(parse_size("0").is_err());
        // Upper bound (F2): the max is accepted, one past it and an absurd EB value are rejected.
        assert_eq!(parse_size("64t").unwrap(), MAX_VDISK_BYTES);
        assert!(parse_size("65t").is_err());
        assert!(parse_size("18000000000000000000").is_err());
    }

    #[test]
    fn json_u64_matches_key_only_at_a_boundary() {
        // Real top-level key.
        assert_eq!(
            json_u64("{\"created\":1,\"size_limit\":2048}", "size_limit"),
            Some(2048)
        );
        // Absent key.
        assert_eq!(json_u64("{\"created\":1}", "size_limit"), None);
        // The literal sitting inside another string value must NOT be picked up (no leading delimiter).
        assert_eq!(
            json_u64("{\"note\":\"x\\\"size_limit\\\":999\"}", "size_limit"),
            None
        );
    }

    #[test]
    fn size_limit_rejects_bad_name_and_out_of_range() {
        // A traversing name never reaches the filesystem read.
        assert_eq!(size_limit("../etc"), None);
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-qclamp-{}", std::process::id()));
        crate::set_global_env("XDG_DATA_HOME", &tmp);
        // A hand-edited meta.json past the ceiling is re-clamped away (treated as unset).
        let vol = volumes_dir().join("huge");
        std::fs::create_dir_all(vol.join("data")).unwrap();
        std::fs::write(
            vol.join("meta.json"),
            "{\"created\":1,\"size_limit\":99999999999999999}",
        )
        .unwrap();
        assert_eq!(size_limit("huge"), None);
        let _ = std::fs::remove_dir_all(&tmp);
        crate::unset_global_env("XDG_DATA_HOME");
    }

    #[test]
    fn edit_renames_requotas_and_guards() {
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-edittest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        crate::set_global_env("XDG_DATA_HOME", &tmp);
        let g2 = 2 * 1024 * 1024 * 1024;
        resolve_named("v1").unwrap();
        // Set a quota (no rename).
        edit("v1", "v1", Some(g2)).unwrap();
        assert_eq!(size_limit("v1"), Some(g2));
        // Rename v1 → v2, keeping the quota; old name gone, data preserved.
        edit("v1", "v2", Some(g2)).unwrap();
        assert!(volumes_dir().join("v2").join("data").is_dir());
        assert!(
            !volumes_dir().join("v1").exists(),
            "old name gone after rename"
        );
        assert_eq!(size_limit("v2"), Some(g2));
        // Clear the quota.
        edit("v2", "v2", None).unwrap();
        assert_eq!(size_limit("v2"), None);
        // Rename onto an existing name is refused; editing a nonexistent volume errors.
        resolve_named("taken").unwrap();
        assert!(edit("v2", "taken", None).is_err());
        assert!(edit("ghost", "ghost", None).is_err());
        // Regression: a CLI rename WITHOUT --size must KEEP the quota (not silently drop it).
        resolve_named("q").unwrap();
        edit("q", "q", Some(g2)).unwrap();
        run(&["edit".into(), "q".into(), "--name".into(), "qq".into()]).unwrap();
        assert_eq!(size_limit("qq"), Some(g2), "rename-only kept the quota");
        let _ = std::fs::remove_dir_all(&tmp);
        crate::unset_global_env("XDG_DATA_HOME");
    }

    #[test]
    fn parse_named_spec_and_size_limit_roundtrip() {
        assert_eq!(
            parse_named_spec("data:/work").unwrap(),
            ("data", "/work".to_string(), false)
        );
        assert_eq!(
            parse_named_spec("data:/work:ro").unwrap(),
            ("data", "/work".to_string(), true)
        );
        assert!(parse_named_spec("data:relative").is_err());
        assert!(parse_named_spec("data:/a/../b").is_err());
        assert!(parse_named_spec("../evil:/w").is_err());

        // create --size records a quota that size_limit reads back.
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-qtest-{}", std::process::id()));
        crate::set_global_env("XDG_DATA_HOME", &tmp);
        create(&[
            "quotavol".to_string(),
            "--size".to_string(),
            "2g".to_string(),
        ])
        .unwrap();
        assert_eq!(size_limit("quotavol"), Some(2 * 1024 * 1024 * 1024));
        create(&["plainvol".to_string()]).unwrap();
        assert_eq!(size_limit("plainvol"), None);
        let _ = std::fs::remove_dir_all(&tmp);
        crate::unset_global_env("XDG_DATA_HOME");
    }

    /// The line that sent us here: `-v .:/app` (mount the project you are standing in) answered
    /// "invalid volume name '.'", because every source without a leading `/` was treated as a name.
    /// Each case below was checked against a reference implementation first, so this pins the
    /// conventional behaviour rather than a preference. The negative half matters as much as the
    /// positive one: if `sub` ever started being read as a path, an existing named volume would
    /// silently become a new empty directory, which is the kind of change nobody notices until the
    /// data is gone.
    #[test]
    fn a_dot_source_is_a_path_and_a_bare_word_is_still_a_volume_name() {
        use SourceKind::*;
        for (source, want) in [
            // Relative paths: the whole point of the change.
            (".", Path),
            ("..", Path),
            ("./", Path),
            ("./src", Path),
            ("../shared", Path),
            ("../../x", Path),
            ("./a/b", Path),
            // Absolute paths and bare names are untouched by it.
            ("/tmp/x", Path),
            ("data", Named),
            ("sub", Named),
            ("my-vol", Named),
            ("v1.2", Named),
            ("_cache", Named),
            // `foo/bar` stays a (doomed) NAME, so the error keeps naming the real problem instead
            // of quietly inventing a directory tree.
            ("foo/bar", Named),
            // Handled by another path, or nothing at all.
            ("nfs://h/e", Neither),
            ("", Neither),
        ] {
            assert_eq!(classify(source), want, "classify({source:?})");
            assert_eq!(is_named(source), want == Named, "is_named({source:?})");
        }
        assert!(validate("foo/bar").is_err(), "a name with a '/' is invalid");
    }
}
