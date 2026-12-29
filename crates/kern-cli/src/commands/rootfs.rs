//! The box's filesystem: staging a rootfs, the overlay under it, and the scratch that holds both.
//!
//! A SUPPORT module. Every verb that materialises a filesystem uses these - `build` for its stage
//! chain and COPY globs, `start` for the box's own root, `system` for the sweepers - so they sit
//! here and the parent re-exports them, rather than next to one verb with the others reaching
//! sideways.
//!
//! Contents: the confined copiers (`openat2`-rooted, depth-bounded), the merged-view extractor and
//! its whiteout handling, the COPY glob expansion, the overlay capability probes, and the scratch
//! lifecycle including the orphan sweep.

use super::*;

/// Remove a box's writable scratch tree (best-effort), with a ranged fallback for subuid-owned files.
pub(crate) fn cleanup_scratch(scratch: Option<&std::path::Path>) {
    if let Some(s) = scratch {
        if std::fs::remove_dir_all(s).is_ok() || !s.exists() {
            return;
        }
        // remove_dir_all failed and the dir is still there: a `--uid-range` box (or a pod member) can
        // leave files owned by SUBORDINATE uids (an image that dropped to e.g. uid 472 → host subuid
        // 100471) that we - as the plain host user, outside any userns - can't unlink (they sit under
        // subuid-owned dirs). Retry inside a `newuidmap`-mapped user namespace where those subuids map
        // back to ns-root, so the remove succeeds. This is what `podman unshare rm` does for the same
        // reason. Best-effort: if the range isn't available, we've already tried the plain remove.
        //
        // TOCTOU (the ranged remove is PRIVILEGED - subuids map to ns-root - and descends a tree a box
        // wrote): a box process surviving teardown could plant a symlink mid-descent to steer the
        // recursive remove outside the scratch tree. Two layers close it: (1) `remove_dir_all` is
        // no-follow at every level (openat+O_NOFOLLOW since Rust 1.26; our MSRV is 1.82, so guaranteed,
        // not toolchain-luck); (2) BEFORE removing, we re-open the target under kern's scratch-root with
        // `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` - a kernel-level check that no component is a
        // symlink or escapes the root. If that open is refused, we do NOT run the ranged remove.
        if !scratch_path_is_confined(s) {
            return;
        }
        remove_dir_all_ranged(s);
    }
}

/// True iff `dir` opens cleanly under kern's scratch-root with `openat2(RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS)` - i.e. every path component stays beneath the root and none is a symlink.
/// Kernel-enforced (Linux 5.6+ for openat2 / 5.3 for the resolve flags); if openat2 is unavailable the
/// no-follow `remove_dir_all` + the canonicalized parent check are the fallback confinement.
pub(crate) fn scratch_path_is_confined(dir: &std::path::Path) -> bool {
    const SYS_OPENAT2: libc::c_long = 437;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let root = scratch_dir();
    let Ok(root_c) = std::ffi::CString::new(root.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return false;
    }
    // The path RELATIVE to the scratch root (RESOLVE_BENEATH interprets it from root_fd).
    let rel = dir.strip_prefix(&root).unwrap_or(dir);
    let Ok(rel_c) = std::ffi::CString::new(rel.as_os_str().as_encoded_bytes()) else {
        unsafe { libc::close(root_fd) };
        return false;
    };
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            SYS_OPENAT2,
            root_fd,
            rel_c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    unsafe { libc::close(root_fd) };
    if fd >= 0 {
        unsafe { libc::close(fd as libc::c_int) };
        true // confined: no symlink component, stays beneath the scratch root
    } else {
        // ENOSYS (no openat2) → fall back to the no-follow remove + canonical-parent check (still safe
        // on our MSRV); any other error (ELOOP/EXDEV = a symlink/escape component) → refuse.
        std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOSYS)
    }
}

/// Remove `dir` as root of an id-mapped user namespace, so files owned by subordinate uids (left by
/// a `--uid-range` / pod box, or by the layer extractor) are unlinkable: under that map they belong
/// to ids this process owns. Best effort, like every other cleanup path - a directory that cannot be
/// removed is reported by the caller that notices it is still there.
///
/// ONE MECHANISM FOR THE WHOLE TREE. This used to carry its own fork + `unshare` + `newuidmap`
/// sequence, which was the THIRD copy of it in the repo; `kern_isolation::with_id_mapped_userns` is
/// the one the rest of kern uses and it is strictly the better one - it refuses to fork a
/// multi-threaded process, and it degrades to a single-uid map where the helpers are unusable
/// instead of giving up.
pub(crate) fn remove_dir_all_ranged(dir: &std::path::Path) {
    let owned = dir.to_path_buf();
    let _ = kern_isolation::with_id_mapped_userns(move |_| {
        i32::from(std::fs::remove_dir_all(&owned).is_err())
    });
}

/// Sweep orphaned overlay scratch: `<scratch>/<name>-<pid>/` dirs whose box is no longer live.
/// Returns `(dirs_removed, bytes_freed)`. Shared by `recover` (its whole job) and `gc` (folded in so
/// `gc` is the ONE full local cleanup - previously only `recover` reclaimed scratch, and it was easy
/// to miss, so crashed-box overlay dirs quietly piled up).
///
/// A BOX BEING BUILT IS NOT AN ORPHAN, and the registry cannot say so. A box creates its scratch
/// (`upper`, `work`, `merged`) before it mounts the overlay and well before it writes its registry
/// entry, so for that whole window it is a directory no live entry names - which is exactly what this
/// sweep used to remove. The other `kern` then mounted an overlay over directories that had just been
/// deleted and died with `mount(overlay) failed: No such file or directory`. MEASURED on 0.30.2 with
/// four workers starting boxes back to back: 0 of 160 failed alone, 42 of 160 with a `kern recover`
/// loop beside them, every one of them that message. It reached users through the Python SDK, which
/// runs `recover` when a prewarmed session closes: N MCP servers on one machine, each closing
/// sessions, swept each other's boxes mid-build (reported at about 0.2% of calls with 4 to 16
/// servers, and twice at the same instant, which is one sweep catching two builds).
///
/// So a directory is kept while the process that CREATED it is alive. Its pid is the name's last
/// `-` field, written by the creator itself (`std::process::id()`); the registry check still covers a
/// detached box whose creator has exited. A recycled pid keeps an orphan until that process exits,
/// which is a bounded leak and the safe direction - the alternative is deleting a live box's root.
pub(crate) fn sweep_orphan_scratch() -> (u32, u64) {
    // `registry::list()` already prunes entries whose process is dead on read; call it to get the
    // set of *live* boxes and to trigger that cleanup.
    let live = registry::list();
    let live_scratch: std::collections::HashSet<String> =
        live.iter().map(|b| b.rootfs.clone()).collect();
    let mut recovered = 0u32;
    let mut freed = 0u64;
    let scratch = scratch_dir();
    if let Ok(entries) = std::fs::read_dir(&scratch) {
        for e in entries.flatten() {
            let path = e.path();
            let merged = path.join("merged");
            if creator_is_alive(&e.file_name()) {
                continue; // still being built, or still owned by the process that built it
            }
            // A live box's `rootfs` is its `.../merged` dir; if none matches, this scratch is orphaned.
            if !live_scratch.contains(&merged.to_string_lossy().into_owned()) && path.is_dir() {
                freed += dir_size(&path);
                // Use the chmod-then-remove force cleaner: an overlay leaves a mode-000 `work/work`
                // dir that plain `remove_dir_all` can't traverse (Permission denied) - the bug that made
                // recover a silent no-op while orphans piled up. `gc`/`prune` already use this helper.
                remove_build_tree(&path);
                if !path.exists() {
                    recovered += 1;
                }
            }
        }
    }
    (recovered, freed)
}

/// Whether the process that created a scratch directory named `<name>-<pid>` still exists. A name
/// with no numeric last field (written by something else) answers `false`, which leaves the decision
/// to the registry check exactly as before.
fn creator_is_alive(dir_name: &std::ffi::OsStr) -> bool {
    dir_name
        .to_str()
        .and_then(|n| n.rsplit_once('-'))
        .and_then(|(_, pid)| pid.parse::<i32>().ok())
        .is_some_and(|pid| crate::registry::pid_is_still(pid, 0))
}

/// The mount points inside a box's mount namespace, box-root-relative (e.g. `/proc`, `/dev`, `/dev/shm`,
/// `/sys/fs/cgroup`, and every `-v` volume / workspace / secret), EXCLUDING the root `/` itself. Read
/// from `/proc/<pid1>/mountinfo` (field 5 is the mount point). Used by `commit` to skip everything that
/// is not the image's own filesystem. `mountinfo` octal-escapes space/tab/newline/backslash in the path.
pub(crate) fn box_mount_points(pid1: i32) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    let Ok(body) = std::fs::read_to_string(format!("/proc/{pid1}/mountinfo")) else {
        return set;
    };
    for line in body.lines() {
        // Fields up to the optional-fields marker are fixed; the mount point is field 5 (index 4).
        if let Some(mp) = line.split_whitespace().nth(4) {
            let unescaped = unescape_mountinfo(mp);
            if unescaped != "/" {
                set.insert(unescaped);
            }
        }
    }
    set
}

/// Decode `mountinfo`'s octal escapes (`\040` space, `\011` tab, `\012` newline, `\134` backslash).
pub(crate) fn unescape_mountinfo(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let code = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(code as char);
            i += 4;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

/// Copy a running box's merged rootfs, the directory `root` holds open (`/proc/<pid1>/root`), into
/// `dst_root`, skipping the box-root-relative paths in `skip` (its nested mounts: pseudo-fs, bind
/// volumes, secrets). The kernel has already resolved whiteouts and opaque dirs in that view, so a
/// plain recursive copy captures the merged tree. Symlinks are copied verbatim, directories are
/// recreated with their mode, regular files are copied with their permission bits; devices, FIFOs and
/// sockets are skipped (not image content).
///
/// BY DESCRIPTOR, BECAUSE THE BOX IS RUNNING WHILE THIS READS IT. Every entry is opened relative to
/// its parent directory's descriptor with `O_NOFOLLOW`, so a directory or file the box swaps for a
/// symlink after it was listed is refused rather than followed. By path, `/proc/<pid1>/root/a/b`
/// resolves a symlink at `a` against THIS process's root, which put host files within reach of a
/// box that won the race; the freeze that closes it is a no-op on a host without cgroup delegation.
///
/// ONE DESCRIPTOR PER DEPTH LEVEL. A directory is opened when it is taken off the stack, not when it
/// is listed, and a pending entry holds only its parent; a wide tree costs no more descriptors than a
/// narrow one. An entry that vanished meanwhile, or that this user may not read, is skipped as it
/// always was; any other error stops the commit, because an image missing files without a word is
/// worse than no image.
pub(crate) fn copy_rootfs_snapshot(
    root: std::os::fd::BorrowedFd<'_>,
    dst_root: &std::path::Path,
    skip: &std::collections::HashSet<String>,
) -> Result<(), Error> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::rc::Rc;
    let fail = |what: &str, rel: &str, e: std::io::Error| {
        Error::Sandbox(format!("commit: {what} {rel}: {e}"))
    };
    let skippable = |e: &std::io::Error| {
        matches!(
            e.raw_os_error(),
            Some(libc::ENOENT | libc::EACCES | libc::EPERM | libc::ELOOP | libc::ENOTDIR)
        )
    };
    let openat = |dir: &OwnedFd, name: &std::ffi::OsStr, flags: i32| -> std::io::Result<OwnedFd> {
        let c = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            // SAFETY: `fd` was just returned by `openat` and nothing else holds it.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    };
    std::fs::create_dir_all(dst_root).map_err(|e| Error::Sandbox(format!("commit mkdir: {e}")))?;
    let top = root
        .try_clone_to_owned()
        .map_err(|e| fail("open", "/", e))?;
    // A frame: (parent dir, entry name in it, destination dir, box-root-relative path). The root
    // frame has no name: it is the directory `top` itself.
    let mut stack: Vec<(
        Rc<OwnedFd>,
        Option<std::ffi::OsString>,
        std::path::PathBuf,
        String,
    )> = vec![(Rc::new(top), None, dst_root.to_path_buf(), "/".to_string())];
    while let Some((parent, name, ddir, rel)) = stack.pop() {
        let dir = match &name {
            None => parent,
            Some(n) => match openat(&parent, n, libc::O_RDONLY | libc::O_DIRECTORY) {
                Ok(fd) => Rc::new(fd),
                Err(e) if skippable(&e) => continue,
                Err(e) => return Err(fail("open", &rel, e)),
            },
        };
        let listing = match std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) {
            Ok(it) => it,
            Err(e) if skippable(&e) => continue,
            Err(e) => return Err(fail("list", &rel, e)),
        };
        for ent in listing {
            let ent = ent.map_err(|e| fail("list", &rel, e))?;
            let child = ent.file_name();
            let child_rel = if rel == "/" {
                format!("/{}", child.to_string_lossy())
            } else {
                format!("{rel}/{}", child.to_string_lossy())
            };
            if skip.contains(&child_rel) {
                continue; // a nested mount: proc/sys/dev/shm, a -v volume, workspace, or a secret
            }
            let dp = ddir.join(&child);
            // The listing came through `/proc/self/fd/<n>`, which names the directory `dir` holds,
            // so this lstat is of the entry in that directory, never through a swapped parent.
            let md = match std::fs::symlink_metadata(ent.path()) {
                Ok(m) => m,
                Err(e) if skippable(&e) => continue,
                Err(e) => return Err(fail("stat", &child_rel, e)),
            };
            let ft = md.file_type();
            let mode = md.mode() & 0o7777;
            if ft.is_symlink() {
                if let Ok(target) = std::fs::read_link(ent.path()) {
                    let _ = symlink(&target, &dp);
                }
            } else if ft.is_dir() {
                let _ = std::fs::create_dir(&dp);
                let _ = std::fs::set_permissions(&dp, std::fs::Permissions::from_mode(mode));
                stack.push((Rc::clone(&dir), Some(child), dp, child_rel));
            } else if ft.is_file() {
                let src = match openat(
                    &dir,
                    &child,
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY,
                ) {
                    Ok(fd) => std::fs::File::from(fd),
                    Err(e) if skippable(&e) || e.raw_os_error() == Some(libc::ENXIO) => continue,
                    Err(e) => return Err(fail("open", &child_rel, e)),
                };
                // Swapped for something else between the lstat and the open: not this entry.
                if !src
                    .metadata()
                    .map_err(|e| fail("stat", &child_rel, e))?
                    .file_type()
                    .is_file()
                {
                    continue;
                }
                let mut out =
                    std::fs::File::create(&dp).map_err(|e| fail("create", &child_rel, e))?;
                std::io::copy(&mut &src, &mut out).map_err(|e| fail("copy", &child_rel, e))?;
                let _ = std::fs::set_permissions(&dp, std::fs::Permissions::from_mode(mode));
            }
        }
    }
    Ok(())
}

/// Copy from an image's KERNEL-MERGED overlay view into `out_dir`, honouring overlay opaque/whiteout
/// semantics so a file DELETED in an upper layer (`rm -rf dir && mkdir dir` → an OPAQUE directory, or a
/// per-file `.wh.` whiteout) can never resurface. This is the ONE correct reader for a ≥2-layer image:
/// a hand-rolled top-first / bottom-up `cp -a` of the RAW layer dirs ignores the opaque xattr and leaks
/// the deleted file (a real confidentiality bug - a secret `rm`'d in a build step reappearing in a
/// `COPY --from` or a pushed image). Letting the KERNEL present the merged view is the only way that
/// honours opaque + whiteout + redirect_dir + metacopy - the kernel is the authority, not our code.
///
/// HOW (no box, no `newuidmap`, no pseudo-fs, no external `cp`/`tar`): open an fd on `out_dir` (the copy
/// DESTINATION) FIRST - on the host, before any namespace work - then fork a child that
///   1. `unshare(CLONE_NEWUSER | CLONE_NEWNS)` and writes a SINGLE-UID self map (`0 <euid> 1`) - this
///      alone grants CAP_SYS_ADMIN *inside the new userns*, enough to mount an overlay, WITHOUT the
///      setuid `newuidmap` helper (that's only needed to map a *range* of subuids). No `/etc/subuid`.
///   2. mounts the `chain` as a READ-ONLY overlay (`MS_RDONLY|MS_NODEV|MS_NOSUID`) on a private temp
///      mountpoint. No `/proc`, `/dev`, `/sys` is mounted - so the merged view contains ONLY the image's
///      files (the disk-filling `/proc/<pid>` copy of a box-based approach is not even representable).
///   3. resolves every source path with `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` rooted at the
///      mount - so the untrusted `src_rel` is confined BY CONSTRUCTION: a `..` is kernel-clamped to the
///      mount root, and an in-image symlink with an absolute target (`/app -> /etc`) resolves inside the
///      IMAGE's `/etc`, never the host's. (Both `..`-escape and in-image-absolute-symlink-escape were
///      verified to read host files with a naive `cp`; `RESOLVE_IN_ROOT` closes both - `cp`'s
///      `--no-dereference` only guards the FINAL component, not parent components, so it is NOT enough.)
///   4. copies with an in-process recursive copier (regular files via `copy_file_range` + read/write
///      fallback, directories recursively, symlinks verbatim) into the pre-opened `out_fd` - no external
///      binary, so it works even on a `scratch`/distroless image. `src_rel = None` copies the whole
///      rootfs (push squash); `Some(p)` copies that one path by basename (a `COPY --from`).
///
/// On `_exit` the child's mount+user namespaces die, unmounting the overlay BY CONSTRUCTION (no umount
/// bookkeeping, no leaked mount holding deleted lower files). Only called for a ≥2-layer chain (where
/// cross-layer opaque is possible); a single-layer/flat image is already merged and copied directly.
/// WHAT to take out of the merged image view. Three callers want three different things and two of
/// them differ only in whether the directory itself comes along, which a `bool` argument at the call
/// site cannot say out loud.
///
/// MEASURED WHY THIS IS AN ENUM: the volume seeding was written first as `Entry`, and a named volume
/// mounted at `/app/conf` came up holding `conf/top.txt` instead of `top.txt`. Both spellings are one
/// `Option<&str>`, so nothing at the call site could have caught it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Extract<'a> {
    /// The whole rootfs, contents-first: the push squash.
    Whole,
    /// One path, placed under its own BASENAME: `COPY --from=stage /a/b .` produces `./b`.
    Entry(&'a str),
    /// The CONTENTS of one directory, without the directory: seeding a named volume mounted at that
    /// path, where the volume IS the directory.
    Contents(&'a str),
    /// No file: the names that match a pattern, `**` any depth if the second is true. See [`names_in_image`].
    Names(&'a str, bool),
}

impl<'a> Extract<'a> {
    /// The path inside the image this asks for, or `None` for the whole rootfs.
    fn path(self) -> Option<&'a str> {
        match self {
            Extract::Whole => None,
            Extract::Entry(p) | Extract::Contents(p) | Extract::Names(p, _) => Some(p),
        }
    }
}

/// [`merged_view_extract_once`] as this user, and, when a directory of the image could not be READ,
/// once more as root of the subordinate uid range, where a directory a subordinate id owns is
/// readable. `kern save` and `kern push` reached that namespace for the same reason (they now run
/// there first, `as_box_root_first`); a `FROM <stage>` and a `COPY --from` did not. MEASURED on 2026-11-18: any multi-stage build on a
/// `python:*-slim` base (`/var/lib/apt/lists/partial`, `drwx------ _apt`) failed rootless, and passed
/// as root.
/// What a `COPY --from` extract answers when its path is not in the stage: ONE value, produced here
/// (exit 108 of the merged-view child, `NotFound` of the single-layer copy) and compared for equality
/// by the caller that names the path and the stage, so rewording it cannot silently undo that.
pub(crate) const COPY_FROM_MISSING: &str =
    "COPY --from source does not exist in the stage's final filesystem";

/// The start of the message a `COPY --from` with a missing path ends with, which `error.rs` reads to
/// leave the FROM hint off (the FROM line was right).
pub(crate) const COPY_FROM_PREFIX: &str = "COPY --from: ";

pub(crate) fn merged_view_extract(
    chain: &[String],
    src_rel: Extract<'_>,
    out_dir: &std::path::Path,
) -> Result<(), Error> {
    merged_view_extract_for(chain, src_rel, out_dir, false)
}

/// [`merged_view_extract`], and with `mine` all that is taken is this user's: a private directory of another user of the image
/// could be neither copied nor hashed, and a change in it was not seen. Who owned it is read by [`owners_in_image`].
pub(crate) fn merged_view_extract_for(
    chain: &[String],
    src_rel: Extract<'_>,
    out_dir: &std::path::Path,
    mine: bool,
) -> Result<(), Error> {
    let first = match merged_view_extract_once(chain, src_rel, out_dir) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    let unreadable = matches!(&first, Error::Oci(m) if m.starts_with(UNREADABLE_DIR_PREFIX));
    if !unreadable
        || kern_isolation::is_root_of_ranged_userns()
        || !kern_isolation::id_range_available()
    {
        return Err(first);
    }
    // A clean destination for the second attempt: the first one may have copied part of the tree. What another source of the
    // same COPY left beside it stays.
    let only = match src_rel {
        Extract::Entry(p) => std::path::Path::new(p).file_name(),
        _ => None,
    };
    if let Ok(rd) = std::fs::read_dir(out_dir) {
        for e in rd.flatten() {
            if only.is_some_and(|n| n != e.file_name()) {
                continue;
            }
            let p = e.path();
            if p.is_dir() && !p.is_symlink() {
                let _ = std::fs::remove_dir_all(&p);
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    match kern_isolation::with_id_mapped_userns(|ranged| {
        if !ranged {
            return 2;
        }
        if merged_view_extract_once(chain, src_rel, out_dir).is_err() {
            return 1;
        }
        i32::from(
            mine && !std::fs::read_dir(out_dir)
                .is_ok_and(|d| d.flatten().all(|e| lchown_tree(&e.path(), 0, 0))),
        )
    }) {
        Ok(0) => Ok(()),
        _ => Err(first),
    }
}

/// The start of the error a directory the copier could not open produces (exit 113-115), which is
/// the one a retry as root of the subordinate range can fix.
const UNREADABLE_DIR_PREFIX: &str = "a directory in the image could not be opened";

fn merged_view_extract_once(
    chain: &[String],
    src_rel: Extract<'_>,
    out_dir: &std::path::Path,
) -> Result<(), Error> {
    // `chain` is ALREADY top-first (the caller passed `resolve_image`'s layer list), and
    // overlayfs `lowerdir=` shadows left-to-right (leftmost wins) - so we join it AS-IS (no reverse).
    // Getting this order wrong silently defeats the opaque (base would shadow top), re-leaking the
    // deleted file. The RO mount needs only lowerdir. The opts CString outlives the fork.
    // SHORT NAMES, NOT THE ABSOLUTE PATHS, because the mount-options buffer is ONE KERNEL PAGE.
    //
    // Every layer contributes its full path to `lowerdir=`, and kern's layer paths live under the
    // image cache with content-addressed directory names, so a deep chain overflows 4 KiB and the
    // `mount(2)` returns EINVAL. The child then `_exit`ed 104 and the caller printed "extract stage
    // 104", which tells a reader nothing at all.
    //
    // MEASURED on a real repository (`aloshai/aequi-monorepo`, a four-stage bun/turbo Dockerfile):
    // `bun install` completed, the next stage's `COPY --from=deps /app/node_modules` failed with that
    // message, and the same Dockerfile builds under Docker. A multi-stage `COPY --from` is one of the
    // most common shapes in modern Dockerfiles, so this was not an edge.
    //
    // The fix is the one moby uses for the same kernel limit: a directory of SYMLINKS with tiny names
    // (`0`, `1`, `2`, …), each pointing at one layer, and a `lowerdir=` of those names resolved
    // relative to the child's working directory. A chain of any depth this project can produce then
    // fits in a few hundred bytes. Overlayfs resolves each entry as an ordinary path, so a symlink to
    // a directory is exactly equivalent to naming it - and ORDER IS PRESERVED, which is the one thing
    // that must not change: `lowerdir` shadows left-to-right, and reversing it would silently defeat
    // every opaque-directory marker in the image.
    //
    // ALWAYS, not only for long chains. One code path is one path that gets tested; a threshold would
    // leave the rare branch to be exercised for the first time by whoever has the deepest image.
    // OUTSIDE `out_dir`, AND THIS IS NOT A DETAIL. The child copies the merged view INTO `out_dir`,
    // so a link directory placed there would become part of the extracted image - and when the
    // extraction IS the image (`src_rel = None`, the whole-rootfs materialisation a final stage
    // resting on an earlier stage needs), the result is an image carrying a directory of symlinks
    // into the layer cache. MEASURED the moment it was written that way: `FROM base AS runner`, the
    // commonest multi-stage shape there is, produced "cached without a usable rootfs" and kern then
    // tried to PULL the local build tag from Docker Hub. `main` built the same file correctly, which
    // is how the regression was attributed rather than argued about.
    //
    // A sibling of `out_dir`, named after this process, and removed as soon as the child is reaped.
    let farm = out_dir.with_file_name(format!(
        ".kern-lower-{}-{}",
        std::process::id(),
        out_dir
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    let _ = std::fs::remove_dir_all(&farm);
    std::fs::create_dir_all(&farm)
        .map_err(|e| Error::Oci(format!("merged-view: layer link dir: {e}")))?;
    for (i, layer) in chain.iter().enumerate() {
        std::os::unix::fs::symlink(layer, farm.join(i.to_string()))
            .map_err(|e| Error::Oci(format!("merged-view: link layer {i}: {e}")))?;
    }
    // Through the shared joiner even though these names are digits with nothing to escape: ONE
    // function builds every `lowerdir=` in this codebase, so a later change to the escaping rule
    // cannot reach some of them and miss others.
    let names: Vec<String> = (0..chain.len()).map(|i| i.to_string()).collect();
    let lower = kern_isolation::overlay_lowerdir(&names); // top:…:base, order-preserving
                                                          // Read-only: no upper, so nothing is written and the option only decides which markers are READ.
    let opts = kern_isolation::OverlayOpts::new(&format!("lowerdir={lower}"), None)
        .map_err(|e| Error::Oci(format!("merged-view: overlay options: {e}")))?;
    // The child resolves those names, and its mountpoint, relative to this directory.
    let farm_c = cstring(&farm.to_string_lossy())?;
    // Defence-in-depth (the kernel `openat2(RESOLVE_IN_ROOT)` already confines every component): reject a
    // `..` path COMPONENT up front with a clear error. `None` = whole-rootfs push.
    if let Some(p) = src_rel.path() {
        if p.trim_start_matches('/').split('/').any(|c| c == "..") {
            return Err(Error::Build(format!(
                "COPY --from source '{p}' contains a '..' component (refused)"
            )));
        }
    }
    // Open the DESTINATION as an fd on the host, BEFORE any namespace work. It stays valid in the child
    // (an fd isn't re-resolved), giving it a handle to the out dir to copy INTO without ever naming a
    // host path - the only host object reachable from the confined child.
    let out_fd = {
        use std::os::unix::io::IntoRawFd;
        std::fs::File::open(out_dir)
            .map_err(|e| Error::Oci(format!("merged-view: open out dir: {e}")))?
            .into_raw_fd()
    };
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    // Already root of a namespace that maps the image's ids (the retry `save`/`push` make, or a real
    // root): a one-uid namespace of our own would map only uid 0 and lose the rest. See
    // `kern_isolation::is_root_of_ranged_userns`.
    let nest_userns = !kern_isolation::is_root_of_ranged_userns();

    // FORK SAFETY: the child allocates (the copier uses `format!`/`CString`), which is only safe after
    // `fork()` when no OTHER thread could hold the allocator lock - i.e. the process is single-threaded.
    // `kern build`/`push` run on a synchronous single-threaded `main` (background threads live only in the
    // run/box paths), so this holds today. Enforce it as a HARD runtime check (not a debug_assert, which
    // vanishes in release - the fork-safety it guards would then be unprotected exactly in production): a
    // future worker-pool/pre-fork thread gets a clean error here instead of a rare malloc deadlock.
    if !single_threaded() {
        unsafe { libc::close(out_fd) };
        return Err(Error::Oci(
            "merged-view: refusing to fork in a multi-threaded process (fork-safety)".into(),
        ));
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe { libc::close(out_fd) };
        return Err(Error::Oci("merged-view: fork failed".into()));
    }
    if pid == 0 {
        // ---- CHILD: sets up the ns/mount and copies; never returns (always `_exit`). ----
        merged_view_child(&opts, &farm_c, out_fd, src_rel, euid, egid, nest_userns);
    }
    // ---- PARENT: close our copy of the out fd, reap the child, map its exit code to a precise error. ----
    unsafe { libc::close(out_fd) };
    let mut status = 0i32;
    let reaped = crate::eintr::waitpid(pid, &mut status, 0);
    // The links have done their job the instant the child has exited: its mount namespace is gone
    // with it, so nothing still resolves through them. Removed here rather than at each `return`
    // below, because there are six of those and one forgotten path is a directory left behind on
    // every failed build.
    let _ = std::fs::remove_dir_all(&farm);
    if reaped < 0 {
        return Err(Error::Oci("merged-view: waitpid failed".into()));
    }
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        return Ok(());
    }
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -1
    };
    // 107 = openat2 ENOSYS (kernel < 5.6); 108 = the source path doesn't exist in the MERGED view (e.g.
    // an opaque dir correctly hid it); 120 = the tree is nested past MERGED_COPY_MAX_DEPTH. Each gets a
    // precise message; everything else is a generic extract failure with the stage code for diagnosis.
    match code {
        107 => Err(Error::Oci(
            "reading the image's merged view needs openat2 (Linux 5.6+); this kernel is older"
                .into(),
        )),
        108 => Err(Error::Build(COPY_FROM_MISSING.into())),
        120 => Err(Error::Build(
            "COPY --from source tree is nested too deeply (refused)".into(),
        )),
        104 => Err(Error::Oci(format!(
            "the image's layers could not be overlaid for a COPY --from ({} layers). The mount \
             options are bounded by one kernel page, which is why the layers are named through short \
             links; a chain this deep is past what overlayfs accepts",
            chain.len()
        ))),
        106 => Err(Error::Oci(
            "merged-view: could not enter the layer-link directory".into(),
        )),
        // The copier could not open a directory of the image (113: its copy, 114: the source, 115:
        // reading it). MEASURED as 114 for `drwx------ _apt` in a Debian base, owned on disk by a
        // subordinate uid this user has no rights over.
        113..=115 => Err(Error::Oci(format!(
            "a directory in the image could not be opened while reading its layers (extract stage \
             {code}). A directory owned by one of your subordinate uids is readable only as root of \
             that range, which needs newuidmap/newgidmap and an allocation in /etc/subuid"
        ))),
        _ => Err(Error::Oci(format!(
            "reading the image's merged overlay view failed (extract stage {code})"
        ))),
    }
}

/// The forked child of [`merged_view_extract`]. Sets up the namespaces + RO overlay mount, opens the
/// merged view as a dirfd, resolves the source path CONFINED to it via `openat2(RESOLVE_IN_ROOT)`, then
/// copies it into the pre-opened `out_fd` with an in-process recursive copier - NO chroot, NO `/proc`,
/// NO external `cp`/`tar` (so it works even on a `scratch`/distroless image with no binaries). Each
/// failure `_exit`s a distinct code so the parent can pinpoint the stage.
///
/// The child is the only thread in this process after fork (a `kern build` is single-threaded here), so
/// the copier may allocate; the map-writing that precedes it stays allocation-free out of habit and to
/// keep it robust if that ever changes.
pub(crate) fn merged_view_child(
    opts: &kern_isolation::OverlayOpts,
    farm: &std::ffi::CStr,
    out_fd: libc::c_int,
    src_rel: Extract<'_>,
    euid: libc::uid_t,
    egid: libc::gid_t,
    nest_userns: bool,
) -> ! {
    unsafe {
        // 0. Into the layer-link directory: `lowerdir=` names and the mountpoint below are BOTH
        // resolved from here, which is what keeps the mount options inside one kernel page. Done
        // before the namespaces so a failure here is distinguishable from a namespace failure.
        if libc::chdir(farm.as_ptr()) != 0 {
            libc::_exit(106);
        }
        // 1. New mount namespace, and a user namespace of our own unless this process is already root
        // of one that maps the image's ids (then the existing one already grants the mount).
        let flags = if nest_userns {
            libc::CLONE_NEWUSER | libc::CLONE_NEWNS
        } else {
            libc::CLONE_NEWNS
        };
        if libc::unshare(flags) != 0 {
            libc::_exit(101);
        }
        // Single-uid self map: `deny` setgroups (required before writing gid_map unprivileged), then
        // `0 <euid> 1` / `0 <egid> 1`. Grants CAP_SYS_ADMIN in the new userns with no `newuidmap` helper.
        if nest_userns
            && (!write_proc_self(b"/proc/self/setgroups\0", b"deny")
                || !write_proc_self_map(b"/proc/self/uid_map\0", euid)
                || !write_proc_self_map(b"/proc/self/gid_map\0", egid))
        {
            libc::_exit(102);
        }
        // Make our mount namespace private so the overlay mount can't propagate back to the host.
        if libc::mount(
            c"none".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            libc::_exit(103);
        }
        // 2. Mount the merged view RO on a private mountpoint (relative to CWD at fork time).
        let mnt = c".kern-merged";
        libc::mkdir(mnt.as_ptr(), 0o700);
        if !kern_isolation::mount_overlay_c(
            mnt.as_ptr(),
            (libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID) as libc::c_ulong,
            opts,
        )
        .ok()
        {
            libc::_exit(104);
        }
        // 3. Open the merged view as a dirfd - the ROOT for all confined source resolution.
        let root_fd = libc::open(mnt.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
        if root_fd < 0 {
            libc::_exit(105);
        }
        // 4. Copy. `None` = whole rootfs (push): copy the root dir itself INTO out_fd. `Some(p)` = a
        // single COPY --from path, resolved confined and copied by basename into out_fd.
        let code = match src_rel {
            Extract::Whole => {
                let mut links = HardLinks::new(out_fd, ".", None);
                copy_confined_tree(root_fd, ".", out_fd, None, 0, &mut links)
            }
            Extract::Entry(p) => {
                let rel = p.trim_start_matches('/');
                // The basename becomes the destination entry name (Docker's `COPY --from x/y .` → `./y`).
                let name = std::path::Path::new(rel)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned());
                let mut links = HardLinks::new(out_fd, rel, name.as_deref());
                copy_confined_tree(root_fd, rel, out_fd, name.as_deref(), 0, &mut links)
            }
            // `dst_name = None` is the copier's own spelling of "the CONTENTS of this directory",
            // which is exactly what `Whole` uses for `.`.
            Extract::Contents(p) => {
                let rel = p.trim_start_matches('/');
                let mut links = HardLinks::new(out_fd, rel, None);
                let code = copy_confined_tree(root_fd, rel, out_fd, None, 0, &mut links);
                own_like_source_dir(root_fd, rel, out_fd);
                code
            }
            Extract::Names(p, deep) => names_confined(root_fd, p, deep, out_fd),
        };
        libc::_exit(code);
    }
}

/// Give `dst_fd` the owner and mode of the directory `src_rel` in the merged view, as Docker gives a
/// new named volume the owner and mode of the image directory it is mounted over.
///
/// ⛔ WHY IN THE MERGED VIEW: the caller used to read the owner from the TOP layer only. speaches'
/// image makes `/home/ubuntu/.cache/huggingface/hub` as `ubuntu` in a layer that is not the top one,
/// so the read failed, the volume stayed `0:0`, and the server died on its first model download with
/// "Permission denied: '/home/ubuntu/.cache/huggingface/hub'". MEASURED in the field on a WSL2 guest;
/// the Dockerfile carries that very error in a comment, because docker gives the volume `ubuntu`.
/// Read here, a directory deleted or made opaque by a higher layer lends no owner either.
///
/// Best effort, as every owner the copier sets: a failure leaves the volume as it was.
unsafe fn own_like_source_dir(root_fd: libc::c_int, src_rel: &str, dst_fd: libc::c_int) {
    let sfd = openat2_in_root(root_fd, src_rel, libc::O_PATH | libc::O_NOFOLLOW);
    if sfd < 0 {
        return;
    }
    let mut st: libc::stat = std::mem::zeroed();
    let ok = libc::fstatat(sfd, c"".as_ptr(), &mut st, libc::AT_EMPTY_PATH) == 0;
    libc::close(sfd);
    if ok && st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        libc::fchown(dst_fd, st.st_uid, st.st_gid);
        // AFTER the chown, which clears setgid.
        libc::fchmod(dst_fd, st.st_mode & 0o7777);
    }
}

/// Recursively copy `src_rel` (resolved CONFINED under `root_fd` via `openat2(RESOLVE_IN_ROOT)`) into
/// `dst_fd`. `dst_name` is the destination entry name (COPY --from: the source's basename); `None` means
/// copy the CONTENTS of a directory `src_rel` into `dst_fd` (the whole-rootfs push case, `src_rel="."`).
/// Returns 0 on success or a small non-zero code identifying the failing operation. Preserves regular
/// files (via `copy_file_range` with a read/write fallback), directories (recursive), and symlinks
/// (verbatim, never dereferenced - matching `cp -a`); best-effort mode/owner/mtime; device/fifo are
/// skipped gracefully (rootless can't `mknod`, and they don't appear in a COPY --from binary/tree).
/// Maximum directory nesting the copier will descend. A hostile ≥2-layer image can author an arbitrarily
/// deep tree (`a/a/a/…`); without a cap the recursion would overflow the child's native stack (SIGSEGV,
/// an uncontrolled abort). This bound is far above any real image's depth, so it only ever trips on an
/// adversarial tree, where it returns a clean error code instead of crashing.
pub(crate) const MERGED_COPY_MAX_DEPTH: u32 = 256;

/// The files with more than one name that a copy has met, so their other names are links to the one copy
/// and not files of their own. MEASURED: `kern save` of a 4 MB busybox, one program with 400 names, wrote
/// 414 MB.
pub(crate) struct HardLinks {
    out_fd: libc::c_int,
    /// How much of a source path is the copy's own top, and the name the top has in the copy.
    top_len: usize,
    top_name: String,
    /// `(st_dev, st_ino)` of the source, and where its first name is in the copy.
    seen: std::collections::HashMap<(u64, u64), std::ffi::CString>,
}

impl HardLinks {
    pub(crate) fn new(out_fd: libc::c_int, src_top: &str, dst_name: Option<&str>) -> HardLinks {
        HardLinks {
            out_fd,
            top_len: if src_top == "." { 0 } else { src_top.len() },
            top_name: dst_name.unwrap_or("").to_string(),
            seen: std::collections::HashMap::new(),
        }
    }

    /// Make `name` in `dst_fd` a link to the copy already made of the file `st`. `false` when there is none
    /// or it cannot be linked: the caller copies it.
    unsafe fn link(&self, st: &libc::stat, dst_fd: libc::c_int, name: &std::ffi::CStr) -> bool {
        st.st_nlink > 1
            && self.seen.get(&(st.st_dev, st.st_ino)).is_some_and(|first| {
                libc::linkat(self.out_fd, first.as_ptr(), dst_fd, name.as_ptr(), 0) == 0
            })
    }

    /// The file `st`, `src_rel` in the source, is in the copy now.
    fn copied(&mut self, st: &libc::stat, src_rel: &str) {
        if st.st_nlink < 2 {
            return;
        }
        let below = src_rel.get(self.top_len..).unwrap_or("");
        let at = format!("{}{below}", self.top_name);
        if let Ok(at) = std::ffi::CString::new(at.trim_start_matches('/')) {
            self.seen.insert((st.st_dev, st.st_ino), at);
        }
    }
}

pub(crate) unsafe fn copy_confined_tree(
    root_fd: libc::c_int,
    src_rel: &str,
    dst_fd: libc::c_int,
    dst_name: Option<&str>,
    depth: u32,
    links: &mut HardLinks,
) -> i32 {
    if depth > MERGED_COPY_MAX_DEPTH {
        return 120; // too deep - refuse rather than overflow the stack (parent surfaces a clean error)
    }
    // Resolve the source CONFINED to root_fd: `openat2(RESOLVE_IN_ROOT)` clamps `..` to root_fd and
    // reinterprets absolute in-image symlinks relative to it; `RESOLVE_NO_MAGICLINKS` blocks /proc-style
    // magic-link escapes. First open O_PATH|O_NOFOLLOW to classify the entry WITHOUT following a final
    // symlink; then reopen readable with a SECOND openat2 (files/dirs) - reopening an O_PATH fd readable
    // needs /proc (absent here), so a fresh confined openat2 is the clean way.
    let sfd = openat2_in_root(root_fd, src_rel, libc::O_PATH | libc::O_NOFOLLOW);
    if sfd < 0 {
        // The adapter returns `-errno`. ENOSYS → kernel < 5.6 (no openat2): 107 (parent maps to a precise
        // hint). ENOENT / RESOLVE refusal → 108 (a confined "no such file" - e.g. an opaque dir correctly
        // hid the source).
        // A path this namespace may not traverse is NOT a missing one: EACCES/EPERM go to 114, so the
        // caller retries as root of the subordinate range instead of reporting "does not exist"
        // (MEASURED: a `FROM <stage>` over a `drwx------ _apt` directory said "COPY --from source
        // does not exist" in a Dockerfile with no COPY --from).
        return match -sfd {
            libc::ENOSYS => 107,
            libc::EACCES | libc::EPERM => 114,
            _ => 108,
        };
    }
    let mut st: libc::stat = std::mem::zeroed();
    if libc::fstatat(sfd, c"".as_ptr(), &mut st, libc::AT_EMPTY_PATH) != 0 {
        libc::close(sfd);
        return 109;
    }
    match st.st_mode & libc::S_IFMT {
        // Read the symlink target straight off the O_PATH classify fd (AT_EMPTY_PATH) - confined by the
        // same openat2 that opened it, so no bare `readlinkat(root_fd, path)` re-resolution is needed.
        libc::S_IFLNK => {
            let rc = copy_one_symlink(sfd, dst_fd, dst_name, &st);
            libc::close(sfd);
            rc
        }
        libc::S_IFDIR => {
            libc::close(sfd); // reopened readable inside copy_one_dir via a fresh confined openat2
            copy_one_dir(root_fd, src_rel, dst_fd, dst_name, &st, depth, links)
        }
        libc::S_IFREG => {
            libc::close(sfd);
            copy_one_file(root_fd, src_rel, dst_fd, dst_name, &st, links)
        }
        _ => {
            libc::close(sfd);
            0 // device/fifo/socket: skip (rootless can't recreate; absent in a COPY --from tree)
        }
    }
}

/// Thin `c_int`-returning adapter over the shared [`crate::openat2::openat2_in_root`] confinement
/// primitive, for the post-fork copier which speaks raw fds + numeric exit codes (not `io::Result`).
/// Returns the fd, or `-errno` so the caller can distinguish `ENOSYS` (pre-5.6 kernel) from `ENOENT`.
pub(crate) fn openat2_in_root(root_fd: libc::c_int, path: &str, flags: libc::c_int) -> libc::c_int {
    match crate::openat2::openat2_in_root(root_fd, path, flags, 0) {
        Ok(fd) => fd,
        Err(e) => -e.raw_os_error().unwrap_or(libc::EINVAL),
    }
}

/// Copy a symlink SOURCE verbatim (read its target off the already-confined O_PATH `src_fd`, recreate
/// with `symlinkat`). Never dereferenced - identical to `cp -a`, and reads nothing at the target. Reading
/// via `readlinkat(src_fd, "", AT_EMPTY_PATH)` keeps confinement BY CONSTRUCTION: `src_fd` came from
/// `openat2(RESOLVE_IN_ROOT)`, so there is no bare path re-resolution that could follow a symlinked parent.
pub(crate) unsafe fn copy_one_symlink(
    src_fd: libc::c_int,
    dst_fd: libc::c_int,
    dst_name: Option<&str>,
    st: &libc::stat,
) -> i32 {
    let Some(name) = dst_name else { return 0 }; // a symlink has no "contents" to splat into a dir
    let mut buf = [0u8; libc::PATH_MAX as usize];
    let n = libc::readlinkat(
        src_fd,
        c"".as_ptr(),
        buf.as_mut_ptr() as *mut libc::c_char,
        buf.len() - 1,
    );
    if n < 0 {
        return 110;
    }
    buf[n as usize] = 0;
    let Ok(name_c) = std::ffi::CString::new(name) else {
        return 111;
    };
    if libc::symlinkat(buf.as_ptr() as *const libc::c_char, dst_fd, name_c.as_ptr()) != 0 {
        return 112;
    }
    // Its own owner and time, best effort as a file's: `COPY --chown` and `chown -h` give a link one.
    libc::fchownat(
        dst_fd,
        name_c.as_ptr(),
        st.st_uid,
        st.st_gid,
        libc::AT_SYMLINK_NOFOLLOW,
    );
    same_times(dst_fd, &name_c, st);
    0
}

/// Give the entry `name` of `dst_fd`, not what a link points at, the times of `st`. Best effort.
unsafe fn same_times(dst_fd: libc::c_int, name: &std::ffi::CStr, st: &libc::stat) {
    let times = [
        libc::timespec {
            tv_sec: st.st_atime,
            tv_nsec: st.st_atime_nsec,
        },
        libc::timespec {
            tv_sec: st.st_mtime,
            tv_nsec: st.st_mtime_nsec,
        },
    ];
    libc::utimensat(
        dst_fd,
        name.as_ptr(),
        times.as_ptr(),
        libc::AT_SYMLINK_NOFOLLOW,
    );
}

/// Copy a directory: create it in `dst_fd` (or reuse `dst_fd` when `dst_name` is `None` - the whole-
/// rootfs push copies contents in place), then recurse. The source is reopened readable via a fresh
/// confined `openat2` (O_DIRECTORY); each child recurses via its path under the merged root, so every
/// component stays confined by `RESOLVE_IN_ROOT`.
pub(crate) unsafe fn copy_one_dir(
    root_fd: libc::c_int,
    src_rel: &str,
    dst_fd: libc::c_int,
    dst_name: Option<&str>,
    st: &libc::stat,
    depth: u32,
    links: &mut HardLinks,
) -> i32 {
    // Destination dir fd: a freshly-created subdir, or `dst_fd` itself (contents-in-place).
    let child_dst = match dst_name {
        Some(name) => {
            let Ok(name_c) = std::ffi::CString::new(name) else {
                return 111;
            };
            libc::mkdirat(dst_fd, name_c.as_ptr(), st.st_mode & 0o7777);
            let fd = libc::openat(
                dst_fd,
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            );
            if fd < 0 {
                return 113;
            }
            fd
        }
        None => libc::dup(dst_fd),
    };
    // Reopen the source dir readable (confined). `.` resolves to the merged root itself for the push case.
    let src_read = openat2_in_root(root_fd, src_rel, libc::O_RDONLY | libc::O_DIRECTORY);
    if src_read < 0 {
        libc::close(child_dst);
        return 114;
    }
    let dirp = libc::fdopendir(src_read);
    if dirp.is_null() {
        libc::close(src_read);
        libc::close(child_dst);
        return 115;
    }
    let mut rc = 0;
    loop {
        let ent = libc::readdir(dirp);
        if ent.is_null() {
            break;
        }
        let name_ptr = (*ent).d_name.as_ptr();
        // Skip "." and "..".
        let b0 = *name_ptr as u8;
        let b1 = *name_ptr.add(1) as u8;
        if b0 == b'.' && (b1 == 0 || (b1 == b'.' && *name_ptr.add(2) as u8 == 0)) {
            continue;
        }
        let name_bytes = std::ffi::CStr::from_ptr(name_ptr).to_bytes();
        let Ok(child_name) = std::str::from_utf8(name_bytes) else {
            rc = 116;
            break;
        };
        // Child path under the merged root: `src_rel/child` (or just `child` when src_rel is ".").
        let child_rel = if src_rel == "." {
            child_name.to_string()
        } else {
            format!("{src_rel}/{child_name}")
        };
        let child_rc = copy_confined_tree(
            root_fd,
            &child_rel,
            child_dst,
            Some(child_name),
            depth + 1,
            links,
        );
        if child_rc != 0 {
            rc = child_rc;
            break;
        }
    }
    libc::closedir(dirp); // also closes src_read
                          // Best-effort preserve dir mode/owner AFTER populating, so it isn't undone.
    if let Some(name) = dst_name {
        if let Ok(name_c) = std::ffi::CString::new(name) {
            libc::fchmodat(dst_fd, name_c.as_ptr(), st.st_mode & 0o7777, 0);
            libc::fchownat(
                dst_fd,
                name_c.as_ptr(),
                st.st_uid,
                st.st_gid,
                libc::AT_SYMLINK_NOFOLLOW,
            );
            same_times(dst_fd, &name_c, st);
        }
    }
    libc::close(child_dst);
    rc
}

/// Copy a regular file: reopen the source readable (confined), create the dest, copy bytes with
/// `copy_file_range` (reflink/fast path) falling back to read/write, then preserve owner/mtime.
pub(crate) unsafe fn copy_one_file(
    root_fd: libc::c_int,
    src_rel: &str,
    dst_fd: libc::c_int,
    dst_name: Option<&str>,
    st: &libc::stat,
    links: &mut HardLinks,
) -> i32 {
    let Some(name) = dst_name else { return 0 };
    let Ok(name_c) = std::ffi::CString::new(name) else {
        return 111;
    };
    if links.link(st, dst_fd, &name_c) {
        return 0;
    }
    let rfd = openat2_in_root(root_fd, src_rel, libc::O_RDONLY | libc::O_NOFOLLOW);
    if rfd < 0 {
        return 117;
    }
    let dfd = libc::openat(
        dst_fd,
        name_c.as_ptr(),
        libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW,
        (st.st_mode & 0o7777) as libc::c_uint,
    );
    if dfd < 0 {
        libc::close(rfd);
        return 118;
    }
    // copy_file_range (kernel reflink/fast copy); fall back to read/write on ENOSYS/EXDEV/short copy.
    let mut remaining = st.st_size as usize;
    let mut ok = true;
    while remaining > 0 {
        let n = libc::copy_file_range(
            rfd,
            std::ptr::null_mut(),
            dfd,
            std::ptr::null_mut(),
            remaining,
            0,
        );
        if n > 0 {
            remaining -= n as usize;
        } else if n == 0 {
            break; // EOF
        } else {
            ok = false;
            break;
        }
    }
    if !ok {
        // read/write fallback from the start.
        libc::lseek(rfd, 0, libc::SEEK_SET);
        libc::ftruncate(dfd, 0);
        let mut buf = [0u8; 1 << 16];
        loop {
            let r = libc::read(rfd, buf.as_mut_ptr() as *mut libc::c_void, buf.len());
            if r < 0 {
                libc::close(rfd);
                libc::close(dfd);
                return 119;
            }
            if r == 0 {
                break;
            }
            let mut off = 0isize;
            while off < r {
                let w = libc::write(
                    dfd,
                    buf.as_ptr().offset(off) as *const libc::c_void,
                    (r - off) as usize,
                );
                if w <= 0 {
                    libc::close(rfd);
                    libc::close(dfd);
                    return 119;
                }
                off += w;
            }
        }
    }
    // Carry `user.*` xattrs - best-effort, BEFORE owner/mtime; the file capability goes after the
    // owner (`copy_capability`). `system.*`/`trusted.*` are skipped (need privilege, not ours to
    // propagate).
    copy_xattrs(rfd, dfd);
    // Preserve owner, then the MODE AGAIN, then mtime, best-effort. The mode given at create time is
    // not enough: the chown CLEARS setuid and setgid, so it went in first and the bits came off.
    // MEASURED on 2026-11-18: `FROM base` on `python:3.11-slim` left `/usr/bin/su` at 755 (4755 in
    // the base), and kern then tried to re-pull the LOCAL image to get the bits back. The directory
    // path (`own_like_source_dir`) already did chown, then chmod.
    libc::fchown(dfd, st.st_uid, st.st_gid);
    libc::fchmod(dfd, st.st_mode & 0o7777);
    super::copy_capability(rfd, dfd);
    let times = [
        libc::timespec {
            tv_sec: st.st_atime,
            tv_nsec: st.st_atime_nsec,
        },
        libc::timespec {
            tv_sec: st.st_mtime,
            tv_nsec: st.st_mtime_nsec,
        },
    ];
    libc::futimens(dfd, times.as_ptr());
    libc::close(rfd);
    libc::close(dfd);
    links.copied(st, src_rel);
    0
}

/// `CString` from a `&str`, mapping interior-NUL to an OCI error (a path/opt with a NUL is invalid).
pub(crate) fn cstring(s: &str) -> Result<std::ffi::CString, Error> {
    std::ffi::CString::new(s).map_err(|_| Error::Oci("merged-view: NUL in path".into()))
}

/// `true` if this process has exactly one thread - read from `/proc/self/stat`'s `num_threads` field.
/// Guards the fork-safety invariant of [`merged_view_extract`] via a HARD runtime check (it returns an
/// error if false - NOT a debug_assert, which would vanish in release where the guard matters most).
/// Best effort: if `/proc` is unreadable we assume single-threaded (don't refuse a legitimate run).
pub(crate) fn single_threaded() -> bool {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return true;
    };
    // Fields after the (possibly space/paren-bearing) comm are space-separated; num_threads is field 20
    // (1-indexed), i.e. the 18th field AFTER the closing ')'. Parse from the last ')' to avoid comm spaces.
    let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r.trim_start()) else {
        return true;
    };
    rest.split_whitespace()
        .nth(17) // state(1) … num_threads is the 18th token after comm
        .and_then(|n| n.parse::<i64>().ok())
        .map(|n| n <= 1)
        .unwrap_or(true)
}

/// Rewrite each service's RELATIVE bind-mount source to an absolute path under the compose file's
/// directory (Docker's rule), so kern's `-v` - which wants an absolute path or a named volume -
/// accepts the common `./dir:/dst` / `.:/app` compose form. A source that is already absolute (`/…`),
/// or a bare NAME (a named volume, no `/` and no leading `.`), is left untouched. The resolved path is
/// CONFINED under the compose dir (canonicalize + starts_with, same traversal guard as a build
/// context) so a `../../../etc:/x` can't escape the project tree.
pub(crate) fn resolve_relative_binds(
    boxes: &mut [crate::compose::ComposeBox],
    file: &str,
    root: &std::path::Path,
) -> Result<(), Error> {
    let base = std::fs::canonicalize(compose_dir(file))
        .map_err(|e| Error::Compose(format!("resolving compose dir: {e}")))?;
    // `root` IS THE BOUNDARY, which `--project-root` may have widened (the caller asks
    // `compose_root`); `base` stays where paths resolve from. EVERY check below compares against
    // `root`: the first version widened the lexical check and left the two canonical ones on `base`,
    // so `config` accepted the file and `up` still refused it.

    for b in boxes.iter_mut() {
        for v in b.volumes.iter_mut() {
            // Split `src:dst[:opts]`. The source is the first segment; dst/opts follow.
            let (src, rest) = match v.split_once(':') {
                Some((s, r)) => (s, r),
                None => continue, // malformed spec - let `kern box` report it precisely
            };
            // Classify the source. A leading `/` is absolute (left as-is). A bare NAME with no `/` is a
            // named volume (left as-is; the box validates it). ANYTHING ELSE containing `/` is a
            // relative PATH and must be confined - not just the `./`/`../` forms: a source like
            // `foo/../../../etc` is relative but doesn't start with `./`, and the old check let it skip
            // the guard (the box's name-validator caught it as a backstop, but defense-in-depth wants
            // the compose layer to confine every relative path itself). (Hacker-mode audit, MEDIUM.)
            // `.` and `..` are relative PATHS with no slash in them, so the "no slash means named
            // volume" rule sent the single most common bind in existence (`.:/app`, mount the project
            // root) to the volume-name validator, which refused it. Docker resolves both against the
            // project directory. Anything else without a slash really is a named volume.
            // THE CLASSIFICATION AND THE GUARD ARE kern-compose's, shared with the reader of an
            // `include:` model, so "relative path" and "inside the project" mean one thing in both.
            if !crate::compose::is_relative_bind_source(src) {
                continue;
            }
            // Docker CREATES a missing relative bind source. Refusing broke the most ordinary
            // workflow there is: clone a repo whose compose file says `./data:/var/lib/mysql`, and
            // `up` failed because `./data` does not exist yet. We create it too, but SAY SO - Docker
            // creating directories silently is how a typo'd path becomes an empty mount nobody
            // notices. Only under the compose directory, and only for a path that is relative, so the
            // guard decides what is allowed BEFORE anything is created: it is lexical first, so a
            // `../x` source is refused without its directory ever being made outside the project.
            let target = crate::compose::path_under_root(root, &base, src).map_err(|e| {
                Error::Compose(format!(
                    "service '{}': bind source {e} (refused){}",
                    b.name,
                    crate::commands::WIDEN_HINT
                ))
            })?;
            // `create_host_path: false` IS NOT CREATED, it is checked below: creating it first made
            // the check pass on the directory just made (MEASURED: a relative source, or one an
            // override marked, was created 4 of 4 times where Docker refuses the service).
            let dst = rest.split(':').next().unwrap_or_default();
            let keep_missing = b
                .binds_must_exist
                .iter()
                .any(|t| std::path::Path::new(t) == std::path::Path::new(dst));
            if !target.exists() && keep_missing {
                *v = format!("{}:{rest}", target.to_string_lossy());
                continue;
            }
            if !target.exists() {
                // 0755, the mode Docker's daemon creates a missing bind source with (MEASURED:
                // `root:root 755` under Docker, `775` here with the user's umask 002).
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().recursive(true).mode(0o755).create(&target).map_err(|e| {
                    Error::Compose(format!(
                        "service '{}': bind source '{src}' does not exist and could not be created: {e}",
                        b.name
                    ))
                })?;
                eprintln!(
                    "kern: note: compose: service '{}': created missing bind source '{src}'",
                    b.name
                );
            }
            let abs = std::fs::canonicalize(&target).map_err(|e| {
                Error::Compose(format!("service '{}': bind source '{src}': {e}", b.name))
            })?;
            if !abs.starts_with(root) {
                return Err(Error::Compose(format!(
                    "service '{}': bind source '{src}' escapes the project directory (refused){}",
                    b.name,
                    crate::commands::WIDEN_HINT
                )));
            }
            *v = format!("{}:{rest}", abs.to_string_lossy());
        }
        // Compose `secrets:` map to `--secret <file>:<name>`; `<file>` came from a top-level `file: ./x`
        // and is relative → resolve against the compose dir, same traversal guard as a bind.
        for s in b.secrets.iter_mut() {
            let Some((file, nm)) = s.split_once(':') else {
                continue;
            };
            if file.starts_with('/') {
                continue; // already absolute
            }
            let abs = std::fs::canonicalize(base.join(file)).map_err(|e| {
                Error::Compose(format!("service '{}': secret file '{file}': {e}", b.name))
            })?;
            if !abs.starts_with(root) {
                return Err(Error::Compose(format!(
                    "service '{}': secret file '{file}' escapes the project directory (refused){}",
                    b.name,
                    crate::commands::WIDEN_HINT
                )));
            }
            *s = format!("{}:{nm}", abs.to_string_lossy());
        }
    }
    // A BIND THAT SAYS `create_host_path: false` needs its source to exist, as Docker refuses the
    // service otherwise ("bind source path does not exist"); kern creates a missing bind source
    // for every other bind, as Docker's short form does. Checked here, where relative sources have
    // just become the paths the box will mount.
    for b in boxes.iter() {
        for target in &b.binds_must_exist {
            let src = b.volumes.iter().find_map(|v| {
                let (src, rest) = v.split_once(':')?;
                let dst = rest.split(':').next()?;
                (std::path::Path::new(dst) == std::path::Path::new(target)).then_some(src)
            });
            if let Some(src) = src {
                if std::fs::symlink_metadata(src).is_err() {
                    return Err(Error::Compose(format!(
                        "service '{}': bind source {src} does not exist, and the file says \
                         `create_host_path: false`",
                        b.name
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Walk a squashed rootfs and honour any OCI whiteout marker that survived the merge: `.wh.<name>`
/// deletes its sibling `<name>` (and itself), `.wh..wh..opq` clears its directory's contents. In
/// kern's model the chain has none (see the invariant at the call site), so this is a no-op belt -
/// but if a future layer format leaves whiteouts, this keeps a deleted file from being republished.
/// Best-effort, non-following (never descends a symlink), depth-first.
pub(crate) fn strip_whiteout_markers(root: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        let ft = match e.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if name == ".wh..wh..opq" {
            // Opaque dir marker: drop it (its "hide everything below" is already reflected in the
            // merged view we squashed; the marker itself must not ship).
            let _ = std::fs::remove_file(e.path());
            continue;
        }
        if let Some(victim) = name.strip_prefix(".wh.") {
            // Whiteout: remove the shadowed sibling (if it somehow got copied) and the marker.
            if !victim.is_empty() && !victim.contains('/') {
                let sib = root.join(victim);
                if sib.is_dir() {
                    let _ = std::fs::remove_dir_all(&sib);
                } else {
                    let _ = std::fs::remove_file(&sib);
                }
            }
            let _ = std::fs::remove_file(e.path());
            continue;
        }
        // Recurse into real subdirectories (not symlinks - no-follow).
        if ft.is_dir() {
            strip_whiteout_markers(&e.path());
        }
    }
}

pub(crate) fn own_only_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// What a Dockerfile's `--chmod` says: `755`, or `u=rwX,go=rX` as `chmod` reads it.
enum Chmod {
    Bits(u32),
    /// Whose bits (a mask), `+`, `-` or `=`, and which: `rwxXst`, or `u`, `g` or `o` for those one of them has.
    Steps(Vec<(u32, u8, Vec<u8>)>),
}

impl Chmod {
    fn read(mode: &str) -> Result<Self, Error> {
        let text = mode.trim();
        // `strip_prefix`, not `trim_start_matches`: the trim family strips REPEATEDLY, so `0o0o755`
        // read as 755 - a mode nobody wrote, accepted in place of the error it should have been.
        let digits = text.strip_prefix("0o").unwrap_or(text);
        if digits.starts_with(|c: char| c.is_ascii_digit()) {
            if let Ok(bits @ 0..=0o7777) = u32::from_str_radix(digits, 8) {
                return Ok(Chmod::Bits(bits));
            }
        } else if let Some(steps) = Self::steps(text.as_bytes()) {
            return Ok(Chmod::Steps(steps));
        }
        Err(Error::Sandbox(format!(
            "--chmod: invalid mode '{mode}' (use 755, 0644 or u=rwX,go=rX)"
        )))
    }

    fn steps(text: &[u8]) -> Option<Vec<(u32, u8, Vec<u8>)>> {
        let mut steps = Vec::new();
        for clause in text.split(|c| *c == b',') {
            let ops = clause.iter().position(|c| b"+-=".contains(c))?;
            let (who, mut rest) = clause.split_at(ops);
            let mut mask = if who.is_empty() { 0o7777 } else { 0 };
            for w in who {
                mask |= match w {
                    b'u' => 0o4700,
                    b'g' => 0o2070,
                    b'o' => 0o1007,
                    b'a' => 0o7777,
                    _ => return None,
                };
            }
            while let Some((op, after)) = rest.split_first() {
                let n = after.iter().position(|c| b"+-=".contains(c));
                let (which, next) = after.split_at(n.unwrap_or(after.len()));
                let one_of_them = matches!(which, [b'u' | b'g' | b'o']);
                if !one_of_them && !which.iter().all(|c| b"rwxXst".contains(c)) {
                    return None;
                }
                steps.push((mask, *op, which.to_vec()));
                rest = next;
            }
        }
        Some(steps)
    }

    /// The mode of a file or directory that has `was`.
    fn of(&self, was: u32, is_dir: bool) -> u32 {
        let steps = match self {
            Chmod::Bits(bits) => return *bits,
            Chmod::Steps(steps) => steps,
        };
        steps.iter().fold(was, |is, (mask, op, which)| {
            let bits = which.iter().fold(0, |bits, c| {
                bits | match c {
                    b'r' => 0o444,
                    b'w' => 0o222,
                    b'x' => 0o111,
                    b'X' if is_dir || is & 0o111 != 0 => 0o111,
                    b's' => 0o6000,
                    b't' => 0o1000,
                    b'u' => (is >> 6 & 7) * 0o111,
                    b'g' => (is >> 3 & 7) * 0o111,
                    b'o' => (is & 7) * 0o111,
                    _ => 0,
                }
            }) & mask;
            match op {
                b'+' => is | bits,
                b'-' => is & !bits,
                _ => is & !mask | bits,
            }
        })
    }
}

/// Apply a Dockerfile's `--chmod` to a file the build just CREATED (an ADD-url download or a COPY-heredoc body), so
/// `ADD --chmod=755 <url> /bin/tool` lands executable. `None` = no flag, leave the mode as-is.
pub(crate) fn apply_chmod(path: &std::path::Path, mode: Option<&str>) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let Some(mode) = mode else { return Ok(()) };
    let failed = |e: std::io::Error| Error::Sandbox(format!("--chmod {mode}: {e}"));
    let was = std::fs::metadata(path)
        .map_err(failed)?
        .permissions()
        .mode()
        & 0o7777;
    let bits = Chmod::read(mode)?.of(was, false);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).map_err(failed)
}

/// Apply a COPY's `--chmod` to what it `copied`, each with its whole subtree as docker does, and to the directories it `made`
/// to put them in, the outer first: those as docker's `mkdir` makes them, 755 at most, and 755 when the mode is not a number. One
/// the image already had keeps its mode. Symlinks are SKIPPED (never chmod THROUGH a symlink, so a `leak -> /host` in the context can't be used to chmod a host file).
fn apply_chmod_tree(
    copied: &[std::path::PathBuf],
    made: &[std::path::PathBuf],
    mode: Option<&str>,
) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let Some(mode) = mode else { return Ok(()) };
    let failed = |e: std::io::Error| Error::Sandbox(format!("--chmod {mode}: {e}"));
    let mode = Chmod::read(mode)?;
    for p in copied {
        chmod_tree(p, &mode).map_err(failed)?;
    }
    if let Chmod::Bits(bits) = mode {
        for dir in made.iter().rev() {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(bits & 0o755))
                .map_err(failed)?;
        }
    }
    Ok(())
}

/// A directory AFTER what is in it, so that a mode such as 0644 does not stop the way down.
fn chmod_tree(path: &std::path::Path, mode: &Chmod) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let md = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()), // --exclude
        md => md?,
    };
    if md.file_type().is_symlink() {
        return Ok(()); // never follow/chmod a symlink
    }
    if md.is_dir() {
        for e in std::fs::read_dir(path)? {
            chmod_tree(&e?.path(), mode)?;
        }
    }
    let bits = mode.of(md.permissions().mode() & 0o7777, md.is_dir());
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits))
}

/// Max bytes of the overlay `lowerdir=` chain - the mount-options buffer is ~one page (4 KiB); this
/// leaves headroom for `upperdir=`/`workdir=` so a long build/image chain fails with our clear error
/// instead of a cryptic kernel `EINVAL`.
pub(crate) const MAX_LOWERDIR_BYTES: usize = 3500;

/// The persistent overlay upper dir under a `kern build` work/`--overlay-upper` root - the ONE place
/// this layout convention lives, shared by [`build_run`] (writes COPY/WORKDIR here) and [`build_spec`]
/// (mounts it as the RUN box's overlay upperdir) so the two can't silently desync.
pub(crate) fn build_upper_dir(overlay_root: &std::path::Path) -> PathBuf {
    overlay_root.join("upper")
}

/// Remove a build work tree. overlayfs leaves its workdir's inner `work/` at mode `000`, which a
/// plain `remove_dir_all` can't traverse (→ a leaked `.build-*` dir on disk). We own every entry, so
/// chmod each directory back to `0700` before recursing, then remove.
pub(crate) fn remove_build_tree(path: &std::path::Path) {
    fn chmod_dirs(p: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    chmod_dirs(&e.path());
                }
            }
        }
    }
    chmod_dirs(path);
    if std::fs::remove_dir_all(path).is_err() {
        // A BUILD TREE HOLDS AN UNPACKED IMAGE, so it holds whatever ownership that image carries:
        // a `RUN` step's overlay upper contains files the image gave to a non-root user, and
        // `chmod_dirs` above cannot touch a directory this process does not own. MEASURED as the
        // same failure `kern gc --images` hit: "owned by uid 100041, not you". Retried as root of the
        // mapped namespace, where those ids are ours.
        let _ = crate::commands::remove_tree_mapped(path);
    }
}

/// Probe whether an unprivileged overlay with a persistent upper actually mounts on this kernel (a
/// tiny `true`-box over `base_lower`). Decides layered-vs-flat build up front. Best-effort; any
/// failure → `false` → the flat copy path.
/// `true` if this kernel HONOURS an overlay opaque directory in a rootless (single-uid userns) mount -
/// i.e. after `rm -rf dir && mkdir dir` on a dir that lives in a lower layer, the lower's files are
/// hidden from the merged view. Tested once, in-process (fork + `unshare(CLONE_NEWUSER|NEWNS)` +
/// single-uid self-map + a throwaway 2-dir overlay), so it needs no `newuidmap` and mirrors exactly what
/// a build layer does. Returns `true` on a modern kernel (a sub-ms check); `false` on a kernel that
/// silently omits the opaque (measured: tegra 5.15) - where the caller must NOT build layered, or a
/// deleted file would leak into a `COPY --from`/push. Best-effort: if the probe itself can't run
/// (no unpriv userns at all - but then `probe_overlay` already said no), we return `false` (fail-closed).
pub(crate) enum OpaqueProbe {
    /// The opaque marker survived a re-mount: a layered build cannot resurrect a deleted file.
    Honoured,
    /// The probe ran to the end and the secret CAME BACK. This is the kernel defect the flat
    /// fallback exists for, and the only outcome that may be reported as one.
    NotHonoured,
    /// The probe could not finish, so it learned nothing. Fail-closed like `NotHonoured`, but it must
    /// not be REPORTED as a kernel that omits opaque markers: on WSL's 9p the delete itself is
    /// refused with an I/O error, and telling that user their kernel does not record markers sends
    /// them to look at the wrong thing.
    Inconclusive(i32),
}

/// Whether this kernel HONOURS an overlay opaque directory in a rootless (single-uid userns) mount -
/// i.e. after `rm -rf dir && mkdir dir` on a dir that lives in a lower layer, the lower's files stay
/// hidden across a RE-MOUNT. Tested once, in-process (fork + `unshare(CLONE_NEWUSER|NEWNS)` +
/// single-uid self-map + a throwaway 2-dir overlay), so it needs no `newuidmap` and mirrors exactly
/// what a build layer does. `Honoured` on a modern kernel (a sub-ms check); `NotHonoured` on a kernel
/// that silently omits the opaque (measured: tegra 5.15) - where the caller must NOT build layered, or
/// a deleted file would leak into a `COPY --from`/push.
///
/// EVERYTHING THE CHILD TOUCHES IS BUILT HERE, before the fork, and the child gets `CString`s: after
/// `fork()` in a process with threads only async-signal-safe calls are legal, and an allocation whose
/// lock another thread held at the instant of the fork deadlocks the child forever. `kern build` is
/// single-threaded where this runs (verified with `strace`: no `CLONE_THREAD` in the build process,
/// with a cached base and with a live pull), and the guard below keeps that true if it ever stops
/// being: a probe that cannot prove it is alone declines instead of forking.
pub(crate) fn probe_opaque_honored() -> OpaqueProbe {
    let tmp = cache_dir().join(format!(".opaque-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    // lower/dir/secret + empty upper/work + a merge target. If mkdir fails we can't probe → fail-closed.
    let mk = |p: &std::path::Path| std::fs::create_dir_all(p).is_ok();
    if !(mk(&tmp.join("lower/dir"))
        && mk(&tmp.join("up"))
        && mk(&tmp.join("wk"))
        && mk(&tmp.join("mg")))
    {
        remove_build_tree(&tmp);
        return OpaqueProbe::Inconclusive(21);
    }
    // THE SECRET, and a WITNESS beside it that nothing hides. `NotFound` on the secret is read as
    // "the opaque was honoured", so a re-mounted view that is empty for an unrelated reason would
    // answer the same and send the build down the layered path - the exact leak this probe exists to
    // prevent. The witness lives OUTSIDE the opaque directory and must be VISIBLE after the re-mount,
    // which is what makes the secret's absence mean something.
    if std::fs::write(tmp.join("lower/dir/secret"), b"x").is_err()
        || std::fs::write(tmp.join("lower/witness"), b"w").is_err()
    {
        remove_build_tree(&tmp);
        return OpaqueProbe::Inconclusive(22);
    }
    let Some(plan) = crate::commands::OpaquePlan::build(&tmp) else {
        remove_build_tree(&tmp);
        return OpaqueProbe::Inconclusive(19); // a path this process built holds an interior NUL
    };
    if !kern_isolation::single_threaded() {
        remove_build_tree(&tmp);
        return OpaqueProbe::Inconclusive(23);
    }
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    // The child does the ns/mount/rm and `_exit`s 0 iff the opaque IS honoured (secret hidden). Any
    // other code is fail-closed; only 14 means the secret came back.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        remove_build_tree(&tmp);
        return OpaqueProbe::Inconclusive(24);
    }
    if pid == 0 {
        unsafe { probe_opaque_child(&plan, euid, egid) };
    }
    let mut status = 0i32;
    let waited = crate::eintr::waitpid(pid, &mut status, 0);
    remove_build_tree(&tmp);
    if waited != pid || !libc::WIFEXITED(status) {
        return OpaqueProbe::Inconclusive(25);
    }
    match libc::WEXITSTATUS(status) {
        0 => OpaqueProbe::Honoured,
        14 => OpaqueProbe::NotHonoured,
        other => OpaqueProbe::Inconclusive(other),
    }
}

pub(crate) fn probe_overlay(
    self_exe: &std::path::Path,
    base_lower: &[String],
    work: &std::path::Path,
) -> bool {
    let probe = work.join(".probe");
    let mut cmd = std::process::Command::new(self_exe);
    cmd.env("KERN_BUILD_STEP", "1") // no transient scope for the throwaway probe box
        .arg("box")
        .arg(format!("_probe-{}", std::process::id()));
    // One flag per layer, TOP first: the child must see the same layers the build will use, and a
    // `:`-joined value split on a `:` inside a path - which made this probe fail and the build blame
    // the kernel.
    for layer in base_lower {
        cmd.arg("--overlay-lower").arg(layer);
    }
    let ok = cmd
        .arg("--overlay-upper")
        .arg(&probe)
        .arg("--quiet")
        .arg("--")
        .arg("true")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        // 127 IS A PASS: the box was built over the overlay and only the command was missing. The
        // question is whether the overlay mounts, and `true` is just something to run in it. MEASURED:
        // a base with no `/bin/true` (busybox without the applet link, distroless) exits 127 here,
        // and the build went flat saying "unprivileged overlay unavailable", blaming the kernel for
        // a file the image does not have. A refused mount exits 1, the same as before.
        .map(|s| s.success() || s.code() == Some(127))
        .unwrap_or(false);
    remove_build_tree(&probe); // the probe leaves a mode-000 overlay workdir too
    ok
}

/// Does the filesystem holding `dir` support copy-on-write clones?
///
/// `Some(true)` a clone succeeded, `Some(false)` the filesystem refused it, `None` the probe could
/// not run and nothing may be concluded from that.
///
/// ## Why this is worth knowing
///
/// [`copy_tree`] passes `--reflink=auto`, which makes the flat build's base copy nearly free on
/// btrfs, xfs and bcachefs and a FULL BYTE COPY everywhere else - silently, because `auto` is
/// defined to fall back without complaining. That single property decides whether a flat build of a
/// 2 GB base costs milliseconds or minutes, and nothing anywhere said which one the operator was
/// getting. A field report measured 2m49s and 1.9 GB re-copied per build and could not tell whether
/// it was a property of kern or of their host; it is neither, it is the filesystem.
///
/// ## Why `cp` and not the `FICLONE` ioctl
///
/// The ioctl would avoid a process spawn, and its request number would have to be written out here
/// as a literal because it is not exposed by every version of the `libc` crate. Probing with the
/// SAME tool `copy_tree` actually uses answers the question that matters - "will the copy this code
/// is about to run be cheap" - instead of a related one, and it cannot drift from it. The cost is
/// one spawn on a path that is either `doctor` or a build already measured in seconds.
pub(crate) fn supports_reflink(dir: &std::path::Path) -> Option<bool> {
    let stamp = format!(".kern-reflink-{}", std::process::id());
    let src = dir.join(format!("{stamp}.src"));
    let dst = dir.join(format!("{stamp}.dst"));
    // A one-byte file: a clone is a metadata operation, so the size decides nothing, and the smaller
    // the file the less a fallback copy could cost if `cp` ignored `always`.
    if std::fs::write(&src, b"k").is_err() {
        return None; // cannot write here at all: the probe measured nothing
    }
    let _ = std::fs::remove_file(&dst); // a leftover would make `cp` refuse for the wrong reason
    let out = std::process::Command::new("cp")
        .arg("--reflink=always")
        .arg("--")
        .arg(&src)
        .arg(&dst)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&dst);
    match out {
        Ok(st) => Some(st.success()),
        // `cp` is missing or could not be spawned. `copy_tree` would fail for the same reason and
        // says so; here there is simply no answer.
        Err(_) => None,
    }
}

/// `cp -a src/. dst` - copy the CONTENTS of `src` into the existing `dst`, preserving symlinks,
/// modes and timestamps (used to make a mutable copy of the pulled base rootfs).
///
/// TWO ATTEMPTS, because the plain user cannot read every base image. A Debian or Ubuntu base ships
/// directories like `/var/cache/apt/archives/partial` at mode 0700, and after extraction they are
/// owned by a SUBORDINATE uid, which the user running `cp` cannot traverse. MEASURED by an external
/// later pass on Sentry's official compose file: every `build:` on a Debian base died here, 21 of 57
/// services, before anything started. `FROM alpine` built fine, which is what named the cause.
///
/// So a failed copy is retried as ns-root over the subordinate range, where those directories are
/// readable and `cp -a` can reproduce their ownership on the other side. Same map the extractor used
/// to create them, and the same one `remove_dir_all_ranged` uses to delete them.
pub(crate) fn copy_tree(src: &std::path::Path, dst: &std::path::Path) -> Result<(), Error> {
    std::fs::create_dir_all(dst).map_err(|e| Error::Sandbox(format!("build rootfs: {e}")))?;
    // `cp -a` CARRIES `user.*` ATTRIBUTES, and overlayfs's own markers live there (see
    // `kern_isolation::mount_overlay_c`): a directory in a build context carrying
    // `user.overlay.opaque` becomes a live marker in the layer this copies into, hiding the lower
    // layer's version of it. The attributes are kept deliberately (application metadata, the same
    // choice the merged-view copier makes), and the shape is the author's own context hiding files
    // from their own image, not a boundary crossing; `security.capability` goes with them where the
    // copy runs as a namespace's root, as the merged-view copier carries it (see `copy_xattrs`). Stated
    // here because the markers are read on every host since kern began asking for `userxattr`, where
    // before they were ignored on a kernel that did not imply it.
    let run = || {
        std::process::Command::new("cp")
            .arg("-a")
            .arg("--reflink=auto") // copy-on-write clone on btrfs/xfs (near-free); plain copy elsewhere
            .arg("--") // paths are absolute, but stop cp treating any of them as a flag
            .arg(format!("{}/.", src.display()))
            .arg(dst)
            .output()
    };
    let out = match run() {
        Ok(o) => o,
        // THE ONE CASE THE OLD MESSAGE GUESSED AT. `cp` really is missing or unspawnable here, and
        // nothing else in this function can say that.
        Err(e) => {
            return Err(Error::Sandbox(format!(
                "copying the base rootfs needs `cp`, which could not be run: {e}"
            )))
        }
    };
    if out.status.success() {
        return Ok(());
    }
    // `cp` already printed its own lines; keep the first for a message that names what happened
    // instead of asking the reader to look for a binary that is present.
    let said = String::from_utf8_lossy(&out.stderr)
        .lines()
        .next()
        .unwrap_or("no output")
        .trim()
        .to_string();
    match kern_isolation::with_id_mapped_userns(|_| {
        i32::from(!run().map(|o| o.status.success()).unwrap_or(false))
    }) {
        Ok(0) => Ok(()),
        Ok(_) => Err(Error::Sandbox(format!(
            "copying the base rootfs failed, as this user and again as root over your subordinate \
             uid range: {said}"
        ))),
        // No namespace to retry in, so the first failure is the whole story, and the remedy is the
        // one the rest of kern names for this class: a uid allocation.
        Err(_) => Err(Error::Sandbox(format!(
            "copying the base rootfs failed: {said}. A base image's directories can be owned by \
             subordinate uids, which needs newuidmap/newgidmap and an allocation in /etc/subuid to \
             read"
        ))),
    }
}

/// Whether a COPY/ADD source token carries a glob metacharacter Docker expands (`*`, `?`, `[`).
pub(crate) fn has_glob_meta(s: &str) -> bool {
    s.bytes().any(|b| b == b'*' || b == b'?' || b == b'[')
}

/// `filepath.Match`-style match of ONE path component (never spans `/`, like Docker's COPY glob):
/// `*` = any run, `?` = one char, `[set]`/`[!set]` = a class (with `a-z` ranges). Patterns are short.
pub(crate) fn glob_match_component(pat: &[u8], name: &[u8]) -> bool {
    if pat.is_empty() {
        return name.is_empty();
    }
    match pat[0] {
        b'*' => {
            glob_match_component(&pat[1..], name)
                || (!name.is_empty() && glob_match_component(pat, &name[1..]))
        }
        b'?' => !name.is_empty() && glob_match_component(&pat[1..], &name[1..]),
        b'[' => {
            if name.is_empty() {
                return false;
            }
            let neg = matches!(pat.get(1), Some(b'!' | b'^'));
            let mut i = if neg { 2 } else { 1 };
            let start = i;
            let mut hit = false;
            while i < pat.len() && (pat[i] != b']' || i == start) {
                if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
                    if name[0] >= pat[i] && name[0] <= pat[i + 2] {
                        hit = true;
                    }
                    i += 3;
                } else {
                    if pat[i] == name[0] {
                        hit = true;
                    }
                    i += 1;
                }
            }
            if i >= pat.len() {
                return false; // unterminated class → no match
            }
            (hit != neg) && glob_match_component(&pat[i + 1..], &name[1..])
        }
        c => !name.is_empty() && name[0] == c && glob_match_component(&pat[1..], &name[1..]),
    }
}

/// Expand a COPY source pattern (context-relative, `/`-separated) into matching relative paths, one
/// component at a time (Docker matches `filepath.Match` per component). A component with no glob meta
/// is taken literally. Sorted; empty if nothing matched.
/// `deep`, for `--parents`: `**` is any number of directories, none included.
pub(crate) fn glob_expand_ctx(ctx: &std::path::Path, pattern: &str, deep: bool) -> Vec<String> {
    let meta = |p: &str| ctx.join(p).symlink_metadata();
    glob_expand(
        pattern,
        deep,
        &mut |base| {
            std::fs::read_dir(ctx.join(base))
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        },
        &|p| meta(p).is_ok(),
        &|p| meta(p).is_ok_and(|m| m.is_dir()),
    )
}

/// The paths `pattern` matches in the tree that `list` (the names in a directory), `there` and `is_dir` (no link followed)
/// tell of, sorted. `deep`: a `**` is any number of directories.
fn glob_expand(
    pattern: &str,
    deep: bool,
    list: &mut dyn FnMut(&str) -> Vec<String>,
    there: &dyn Fn(&str) -> bool,
    is_dir: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let under = |base: &str, name: &str| match base {
        "" => name.to_string(),
        _ => format!("{base}/{name}"),
    };
    let mut cur = vec![String::new()];
    let mut matched = false;
    for comp in pattern.split('/').filter(|c| !c.is_empty() && *c != ".") {
        let mut next = Vec::new();
        // A link the pattern names is gone through; one it only matched is not, as docker does.
        if matched {
            cur.retain(|p| is_dir(p));
        }
        matched |= has_glob_meta(comp);
        for base in &cur {
            if deep && comp == "**" {
                // `base` and every directory under it.
                let mut left = vec![base.clone()];
                while let Some(d) = left.pop() {
                    let inside = list(&d).into_iter().map(|n| under(&d, &n));
                    left.extend(inside.filter(|p| is_dir(p)));
                    next.push(d);
                }
            } else if has_glob_meta(comp) {
                let found = list(base).into_iter();
                next.extend(
                    found
                        .filter(|n| glob_match_component(comp.as_bytes(), n.as_bytes()))
                        .map(|n| under(base, &n)),
                );
            } else {
                next.extend(Some(under(base, comp)).filter(|p| there(p)));
            }
        }
        cur = next;
    }
    cur.retain(|c| !c.is_empty());
    cur.sort();
    cur.dedup();
    cur
}

/// The paths `pattern` matches in the image whose layers are `chain`, top first, as its files are seen: what a layer deleted
/// is not there, and a link leads nowhere outside the image. `scratch` is a new directory's name.
pub(crate) fn names_in_image(
    chain: &[String],
    pattern: &str,
    deep: bool,
    scratch: &std::path::Path,
) -> Result<Vec<String>, Error> {
    let failed = |e: std::io::Error| Error::Build(format!("COPY --from '{pattern}': {e}"));
    let (none, out) = (scratch.join("none"), scratch.join("out"));
    std::fs::create_dir_all(&none).map_err(failed)?;
    std::fs::create_dir_all(&out).map_err(failed)?;
    let mut chain = chain.to_vec();
    if chain.len() == 1 {
        chain.push(none.to_string_lossy().into_owned()); // an overlay to read is of two at least
    }
    merged_view_extract_for(&chain, Extract::Names(pattern, deep), &out, false)?;
    let names = std::fs::read(out.join(NAMES)).map_err(failed)?;
    std::fs::remove_dir_all(scratch).map_err(failed)?;
    Ok(names
        .split(|b| *b == 0)
        .filter(|n| !n.is_empty())
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect())
}

/// The file [`names_in_image`] gets its answer in.
const NAMES: &str = "names";

/// Write to `out_fd`, in [`NAMES`], what `pattern` matches under `root_fd`. Returns 0 or the stage that failed, as the copier.
unsafe fn names_confined(
    root_fd: libc::c_int,
    pattern: &str,
    deep: bool,
    out_fd: libc::c_int,
) -> i32 {
    let failed = std::cell::Cell::new(0);
    // A path that is not there, a file or a link to nothing has no names in it; one that may not be looked at is a failure.
    let open = |p: &str, flags: libc::c_int| {
        let fd = openat2_in_root(root_fd, if p.is_empty() { "." } else { p }, flags);
        match -fd {
            libc::ENOSYS => failed.set(107),
            libc::EACCES | libc::EPERM => failed.set(114),
            _ => {}
        }
        (fd >= 0).then_some(fd)
    };
    let opens = |p: &str, flags| open(p, flags).is_some_and(|fd| libc::close(fd) == 0);
    let found = glob_expand(
        pattern,
        deep,
        &mut |base| {
            let mut names = Vec::new();
            let Some(fd) = open(base, libc::O_RDONLY | libc::O_DIRECTORY) else {
                return names;
            };
            let dir = libc::fdopendir(fd);
            if dir.is_null() {
                libc::close(fd);
                failed.set(115);
                return names;
            }
            loop {
                let e = libc::readdir(dir);
                if e.is_null() {
                    break;
                }
                let name = std::ffi::CStr::from_ptr((*e).d_name.as_ptr()).to_string_lossy();
                if name != "." && name != ".." {
                    names.push(name.into_owned());
                }
            }
            libc::closedir(dir);
            names
        },
        &|p| opens(p, libc::O_PATH | libc::O_NOFOLLOW),
        &|p| opens(p, libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY),
    );
    if failed.get() != 0 {
        return failed.get();
    }
    let Ok(name) = std::ffi::CString::new(NAMES) else {
        return 111;
    };
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
    let fd = libc::openat(out_fd, name.as_ptr(), flags, 0o600);
    if fd < 0 {
        return 113;
    }
    use std::os::unix::io::FromRawFd;
    let mut f = std::fs::File::from_raw_fd(fd);
    match std::io::Write::write_all(&mut f, found.join("\0").as_bytes()) {
        Ok(()) => 0,
        Err(_) => 113,
    }
}

/// The sources of one COPY as they are in `ctx`: patterns expanded, and without what the ignore file `ig` or `--exclude` leaves
/// out. A source WRITTEN there that the ignore file leaves out is an error, as for docker: the build does not have it.
pub(crate) fn copy_sources(
    ctx: &std::path::Path,
    srcs: &[String],
    pick: &crate::dockerfile::Pick,
    ig: Option<&crate::dockerignore::DockerIgnore>,
) -> Result<Vec<String>, Error> {
    use crate::dockerignore::DockerIgnore;
    let exclude = DockerIgnore::from_str(&pick.exclude.join("\n"));
    let root = std::fs::canonicalize(ctx).unwrap_or_else(|_| ctx.to_path_buf());
    // As it is written and as what it leads to: a link is no way round the ignore file.
    let ignored = |s: &str| {
        let Some(ig) = ig else { return false };
        let real = std::fs::canonicalize(context_path(ctx, s)).ok();
        let is_dir = real.as_ref().is_some_and(|r| r.is_dir());
        let real =
            real.and_then(|r| Some(r.strip_prefix(&root).ok()?.to_string_lossy().into_owned()));
        let written = s
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect::<Vec<_>>()
            .join("/");
        let out = |p: &str| {
            if is_dir {
                ig.can_prune_dir(p)
            } else {
                ig.excluded(p)
            }
        };
        out(&written) || real.is_some_and(|r| out(&r))
    };
    let mut all = Vec::new();
    let mut nothing = None;
    for s in srcs {
        let pattern = has_glob_meta(s);
        let mut found = if pattern {
            glob_expand_ctx(ctx, s, pick.parents)
        } else {
            vec![s.clone()]
        };
        let n = found.len();
        found.retain(|f| !ignored(f));
        if found.is_empty() {
            let why = Error::Build(match n {
                0 => format!("COPY: no source files match '{s}'"),
                _ => format!("COPY '{s}': the .dockerignore of the build context leaves it out"),
            });
            if !pattern {
                return Err(why);
            }
            nothing.get_or_insert(why);
        }
        all.extend(found);
    }
    // `COPY package.json yarn.lock* ./` is right without a yarn.lock. A COPY that finds nothing at all is not.
    if let Some(why) = nothing.filter(|_| all.is_empty()) {
        return Err(why);
    }
    if !pick.exclude.is_empty() {
        all.retain(|f| {
            let name = std::path::Path::new(f)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned());
            context_path(ctx, f).is_dir() || !name.is_some_and(|n| exclude.excluded(&n))
        });
    }
    Ok(all)
}

/// What is left out of the directory `source` of `ctx` by the ignore file `ig` and by `--exclude`; `None` when nothing is.
pub(crate) fn left_out(
    ctx: &std::path::Path,
    source: &str,
    exclude: &[String],
    ig: Option<&crate::dockerignore::DockerIgnore>,
) -> Option<crate::dockerignore::DockerIgnore> {
    if exclude.is_empty() {
        return ig.cloned();
    }
    let root = std::fs::canonicalize(ctx).unwrap_or_else(|_| ctx.to_path_buf());
    let real = std::fs::canonicalize(context_path(ctx, source)).ok();
    let under = real.and_then(|r| Some(r.strip_prefix(&root).ok()?.to_string_lossy().into_owned()));
    let under = under.unwrap_or_else(|| source.to_string());
    Some(crate::dockerignore::DockerIgnore::and_exclude(
        ig, &under, exclude,
    ))
}

/// Copy the sources of one COPY or ADD, as [`copy_sources`] gave them, into the layer `rootfs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn copy_all(
    ctx: &std::path::Path,
    srcs: &[String],
    pick: &crate::dockerfile::Pick,
    ig: Option<&crate::dockerignore::DockerIgnore>,
    rootfs: &std::path::Path,
    dst: &str,
    workdir: Option<&str>,
    chain: &[String],
    meta: CopyMeta<'_>,
) -> Result<(), Error> {
    for s in srcs {
        let out = left_out(ctx, s, &pick.exclude, ig);
        let meta = CopyMeta {
            left_out: out.as_ref(),
            ..meta
        };
        if !pick.parents {
            copy_into_rootfs(ctx, s, rootfs, dst, workdir, chain, meta)?;
            continue;
        }
        let kept = crate::dockerfile::Pick::kept(s);
        let is_dir = context_path(ctx, s).is_dir();
        let dirs = if is_dir {
            kept.as_str()
        } else {
            kept.rsplit_once('/').map_or("", |(d, _)| d)
        };
        let at = format!("{}/{dirs}/", dst.trim_end_matches('/'));
        copy_into_rootfs(ctx, s, rootfs, &at, workdir, chain, meta)?;
        keep_parents(ctx, s, dirs, rootfs, dst, workdir, chain, meta)?;
    }
    Ok(())
}

/// The directories `dirs` that `--parents` made for the source `s` under `dst`: with the mode and the owner they have in `ctx`,
/// or `--chown`'s.
#[allow(clippy::too_many_arguments)]
fn keep_parents(
    ctx: &std::path::Path,
    s: &str,
    dirs: &str,
    rootfs: &std::path::Path,
    dst: &str,
    workdir: Option<&str>,
    chain: &[String],
    meta: CopyMeta<'_>,
) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let chown = meta.chown.map(|c| resolve_chown(c, rootfs, chain));
    let chown = chown.transpose()?;
    let before = s.split_once("/./").map_or("", |(before, _)| before);
    let before = before.trim_start_matches('/');
    let from = ctx.join(before);
    let to = sanitize_rootfs_rel(dst, &dst_in_image(rootfs, chain, dst, workdir))?;
    let (mut at, mut items) = (String::new(), Vec::new());
    for part in dirs.split('/').filter(|p| !p.is_empty()) {
        at = if at.is_empty() {
            part.to_string()
        } else {
            format!("{at}/{part}")
        };
        if let Ok(m) = std::fs::metadata(from.join(&at)) {
            let rel = format!("{}/{at}", to.trim_end_matches('/'));
            let kept = || meta.owners?.get(&std::path::Path::new(before).join(&at));
            let (uid, gid) = chown.or(kept().copied()).unwrap_or((0, 0));
            items.push((
                rel.trim_start_matches('/').to_string(),
                DirOwner::Made(uid, gid, m.permissions().mode() & 0o7777),
            ));
        }
    }
    own_created_dirs(rootfs, &items);
    Ok(())
}

/// Copy `src_rel` (relative to the build context) into the build `rootfs` at `dst`, refusing to
/// escape the context (source) or traverse a symlinked component of the image (destination). A
/// relative `dst` (e.g. `COPY x .`) resolves against the current `workdir` (Docker semantics).
/// Drop the `.` and empty segments a path join creates, leaving `..` ALONE.
///
/// `..` is deliberately kept: `sanitize_rootfs_rel` refuses it, and resolving it here would quietly
/// turn a rejected escape into an accepted write.
pub(crate) fn collapse_dot_segments(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Create every directory of `rel` inside THIS layer, giving each component the mode the merged view
/// below already has for it, and `0o755` for a component that is genuinely new.
///
/// WHY THIS IS NOT `create_dir_all`. A `COPY` writes into a FRESH overlay layer, so the whole
/// destination path is created here even when it already exists in the base image - and an upper
/// layer's directory entry SHADOWS the lower one, mode included. `create_dir_all` creates at
/// `0o777 & ~umask`, so a single COPY silently rewrote the image's modes. Measured on
/// `mcr.microsoft.com/dotnet/aspnet:9.0` with the builder's umask at 002: `COPY x /tmp/y` took `/tmp`
/// from 1777 to 0775, dropping the sticky bit AND world write. That is not cosmetic - it broke a real
/// build: `apt` lowers its privileges to `_apt` for signature checking, could no longer create
/// `/tmp/apt.conf.XXXXXX`, reported every repository as unsigned, and `apt-get update` failed the
/// stage with exit 100. It cut the other way too, `/usr/share` going 0755 -> 0775, shipping
/// group-writable system directories nobody asked for. Docker leaves an existing destination
/// directory alone.
///
/// The `0o755` for a NEW directory is the second half of the same defect. At `0o777 & ~umask` the
/// modes baked into a layer depended on the umask of whoever ran the build, so the same Dockerfile
/// produced different images on two machines. Docker creates COPY parents at 0755; pinning it makes
/// the layer reproducible.
///
/// A component that already exists IN THIS LAYER is left untouched: an earlier COPY in the same unit
/// created it and set its mode, and re-deciding it here would let the last COPY win over the first.
fn materialize_dst_dirs(rootfs: &std::path::Path, chain: &[String], rel: &str) {
    let mut acc = String::new();
    for part in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(part);
        let here = rootfs.join(&acc);
        match std::fs::create_dir(&here) {
            Ok(()) => {
                // `chain_dir_mode` carries the full `0o7777`, so `/tmp`'s sticky bit survives.
                //
                // THE `None` HAS TWO MEANINGS AND ONLY ONE OF THEM IS `0o755`. `dir_mode` answers
                // `None` for "no layer has this name as a real directory" AND for "a layer has it
                // but the descriptor would not open" - EACCES on a layer directory owned by a mapped
                // subuid, EMFILE down a deep chain, a transient I/O error. Collapsing both onto the
                // default would give an EXISTING `/tmp` the mode of a new one: 0755, sticky and
                // world-write gone, which is the defect this function exists to fix, reached by
                // another road and with the same `apt` exit 100 at the end of it.
                //
                // `chain_has_dir` is the discriminant and it is already here: it `stat`s where
                // `dir_mode` `open`s, and a `stat` succeeds in exactly the cases where the open does
                // not. So the two disagree precisely on "exists but unreadable", and that case must
                // not be guessed.
                let mode = match crate::commands::imagecache::chain_dir_mode(chain, &acc) {
                    Some(m) => m,
                    // Nothing below holds the name: genuinely new, and Docker creates COPY parents
                    // at 0755. Pinned rather than umask-derived, so the layer is reproducible.
                    None if !crate::commands::imagecache::chain_has_dir(chain, &acc) => 0o755,
                    // Below and unreadable. FAIL CLOSED: undo the component and stop, so the copy
                    // that follows fails on a missing parent instead of the build shipping a
                    // directory whose mode was invented. A wrong mode is invisible until something
                    // downstream breaks for a reason that names nothing; a failed copy is not.
                    None => {
                        let _ = std::fs::remove_dir(&here);
                        return;
                    }
                };
                // The chmod is checked for the same reason. It runs on a directory this process just
                // created, so a failure is close to unreachable - but if it does fail the component
                // keeps `create_dir`'s `0o777 & ~umask`, which IS the original defect, silently.
                if !kern_oci::set_dir_mode(&here, mode) {
                    let _ = std::fs::remove_dir(&here);
                    return;
                }
            }
            // Already there: ours from an earlier COPY, or - in the flat (chainless) build, where
            // `rootfs` IS the real rootfs - the image's own directory. Either way its mode is already
            // the right one and must not be re-decided here. This is why the flat build is unchanged.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            // Anything else (a symlink in the way, a permission problem): stop and let the copy that
            // follows fail with the real error, which says more than anything we could invent here.
            Err(_) => return,
        }
    }
}

/// Does `src_rel` resolve to a real path INSIDE `ctx`? The context-escape rule, on its own.
///
/// EXTRACTED SO THE DRY RUN CAN ASK IT. `kern build --check` reported "this Dockerfile builds here"
/// for a file whose first `COPY ../../etc/passwd` the build then refused - a gate answering yes to
/// something that does not build, which is the one answer a gate must never give. The rule lived
/// inside the copier, so the only way to ask it was to perform the copy.
///
/// Returns the reason as a sentence, or `None` when the source is fine. Callers word their own error
/// around it: the copier says "COPY source", the check says which instruction and which line.
/// Where a Dockerfile source names a path of the build CONTEXT. A leading `/` is the context's root,
/// as Docker reads it (`COPY /app.py .` is the context's `app.py`), never the host's: joined as is,
/// `Path::join` replaced the context with the host root, and `COPY /` hashed the host's whole
/// filesystem for the cache key (MEASURED: the build opened every file under the user's home).
pub(crate) fn context_path(ctx: &std::path::Path, src_rel: &str) -> std::path::PathBuf {
    ctx.join(src_rel.trim_start_matches('/'))
}

pub(crate) fn context_escape_reason(ctx: &std::path::Path, src_rel: &str) -> Option<String> {
    // A glob is resolved by the copier against the context at build time and cannot be checked by
    // path alone: `*.json` names no file until the directory is read. Left to the build rather than
    // guessed at here, which is the direction that never refuses something that works.
    if src_rel.contains(['*', '?', '[']) {
        return None;
    }
    match std::fs::canonicalize(context_path(ctx, src_rel)) {
        Err(e) => Some(format!("{src_rel}: {e}")),
        Ok(src) if !src.starts_with(ctx) => Some(format!("{src_rel} escapes the build context")),
        Ok(_) => None,
    }
}

/// What a COPY sets on the files it creates: `--chmod` (the mode) and `--chown` (the owner).
#[derive(Clone, Copy, Default)]
pub(crate) struct CopyMeta<'a> {
    pub(crate) chmod: Option<&'a str>,
    pub(crate) chown: Option<&'a str>,
    /// For an `ADD`: a source that is a tar is opened, with this directory of the build's own to work in.
    pub(crate) unpack: Option<&'a std::path::Path>,
    /// What of a directory is not copied: the context's ignore file and `--exclude`.
    pub(crate) left_out: Option<&'a crate::dockerignore::DockerIgnore>,
    /// The owners of what comes from a stage or an image, by path under the copy's context.
    pub(crate) owners: Option<&'a crate::dockerfile::Owners>,
}

/// Copy `src`, of a layer of an image, to `target`: links as links, modes kept. All of it is this user's, also when done as
/// root of the subordinate ids.
pub(crate) fn take_from_layer(src: &std::path::Path, target: &std::path::Path) -> bool {
    let mut cp = std::process::Command::new("cp");
    cp.arg("-a").arg("--reflink=auto").arg("--"); // CoW clone on btrfs/xfs (near-free); plain copy elsewhere
    if !kern_isolation::is_box_root() {
        // Said by the second attempt, if that fails too.
        cp.stderr(std::process::Stdio::null());
    }
    cp.arg(src).arg(target).status().is_ok_and(|s| s.success())
        && (!kern_isolation::is_box_root() || lchown_tree(target, 0, 0))
}

/// Add to `owners` what the source `s` of the image whose layers are `chain`, top first, has that is not root's. `at` is where
/// `s` was taken to under `own`. As this user, and as root of the subordinate ids where a directory of the image does not
/// let this user in.
pub(crate) fn owners_in_image(
    chain: &[String],
    s: &str,
    own: &std::path::Path,
    at: &str,
    owners: &mut crate::dockerfile::Owners,
) -> Result<(), Error> {
    let Some(ids) = kern_isolation::BoxIds::of_this_user() else {
        return Ok(()); // with one id, all there is on disk is root's
    };
    let base_first: Vec<String> = chain.iter().rev().cloned().collect();
    let real = crate::commands::imagecache::chain_resolve(&base_first, s);
    let from: Vec<std::path::PathBuf> = chain
        .iter()
        .map(|l| std::path::Path::new(l).join(&real))
        .collect();
    let taken = own.join(at);
    if find_owners(
        &from,
        &taken,
        std::path::Path::new(at),
        &|u, g| ids.in_box(u, g),
        owners,
    )
    .is_ok()
    {
        return Ok(());
    }
    // Its answer comes back through a file: the child is a fork.
    let list = own.with_extension("owners");
    let code = kern_isolation::with_id_mapped_userns(|_| {
        let mut found = crate::dockerfile::Owners::new();
        let looked = find_owners(
            &from,
            &taken,
            std::path::Path::new(at),
            &|u, g| (u, g),
            &mut found,
        );
        let mut text = Vec::new();
        for (p, (u, g)) in &found {
            text.extend_from_slice(format!("{u} {g} ").as_bytes());
            text.extend_from_slice(std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str()));
            text.push(0);
        }
        i32::from(looked.is_err() || std::fs::write(&list, text).is_err())
    });
    let text = std::fs::read(&list).unwrap_or_default();
    let _ = std::fs::remove_file(&list);
    if !matches!(code, Ok(0)) {
        return Err(Error::Build(format!(
            "COPY --from: the owners of '{s}' could not be read"
        )));
    }
    for line in text.split(|b| *b == 0) {
        let mut part = line.splitn(3, |b| *b == b' ');
        let mut id = || std::str::from_utf8(part.next()?).ok()?.parse::<u32>().ok();
        if let (Some(u), Some(g), Some(p)) = (id(), id(), part.next()) {
            let p: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(p);
            owners.insert(p.into(), (u, g));
        }
    }
    Ok(())
}

/// The owner of `taken`, and of all under it, is that of the highest layer that has it, of the paths `from`, top first.
fn find_owners(
    from: &[std::path::PathBuf],
    taken: &std::path::Path,
    at: &std::path::Path,
    ids: &dyn Fn(u32, u32) -> (u32, u32),
    owners: &mut crate::dockerfile::Owners,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let is_dir = std::fs::symlink_metadata(taken)?.is_dir();
    let mut under = Vec::new();
    let mut first = true;
    for p in from {
        let m = match std::fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(e),
            Err(_) => continue,
        };
        if std::mem::take(&mut first) {
            let who = ids(m.uid(), m.gid());
            if who != (0, 0) {
                owners.insert(at.to_path_buf(), who);
            }
        }
        if !is_dir || !m.is_dir() {
            break;
        }
        under.push(p);
    }
    if is_dir {
        for e in std::fs::read_dir(taken)? {
            let name = e?.file_name();
            let from: Vec<_> = under.iter().map(|p| p.join(&name)).collect();
            find_owners(&from, &taken.join(&name), &at.join(&name), ids, owners)?;
        }
    }
    Ok(())
}

/// Give what a COPY took of `src`, a path of its context `ctx`, and put at `target`, the owners it had. A directory that is
/// copied is not in the image, only what is in it.
fn keep_owners(
    owners: &crate::dockerfile::Owners,
    ctx: &std::path::Path,
    src: &std::path::Path,
    target: &std::path::Path,
    src_rel: &str,
) -> Result<(), Error> {
    let Ok(rel) = src.strip_prefix(ctx) else {
        return Ok(());
    };
    let is_dir = src.is_dir();
    let mine: Vec<_> = owners
        .iter()
        .filter_map(|(p, who)| {
            let rest = p.strip_prefix(rel).ok()?;
            match rest.as_os_str().is_empty() {
                true if is_dir => None,
                true => Some((target.to_path_buf(), *who)),
                false => Some((target.join(rest), *who)),
            }
        })
        .collect();
    if mine.is_empty() {
        return Ok(());
    }
    let give = |p: &std::path::Path, (u, g): (u32, u32)| -> std::io::Result<()> {
        let m = match std::fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()), // --exclude
            m => m?,
        };
        lchown_whole(p, &m, u, g)
    };
    let done = kern_isolation::with_id_mapped_userns(|ranged| {
        i32::from(!ranged || !mine.iter().all(|(p, who)| give(p, *who).is_ok()))
    });
    match done {
        Ok(0) => Ok(()),
        _ => Err(Error::Build(format!(
            "COPY --from '{src_rel}': its files could not be given the owners they have there"
        ))),
    }
}

/// Where in the image `dst` is: from the WORKDIR when it is relative, and THROUGH THE IMAGE'S SYMLINKS, as docker resolves a
/// destination: `/bin/uv` on a usr-merged image is `/usr/bin/uv`, and writing a real `bin/` would hide the image's `/bin`
/// (see `chain_resolve`). A trailing `/` is the caller's statement that the destination is a directory and is kept.
fn dst_in_image(
    rootfs: &std::path::Path,
    chain: &[String],
    dst: &str,
    workdir: Option<&str>,
) -> String {
    // A relative destination is taken against the current WORKDIR (default `/`).
    let dst_abs = if dst.starts_with('/') {
        dst.to_string()
    } else {
        format!("{}/{}", workdir.unwrap_or("/").trim_end_matches('/'), dst)
    };
    // Then the `.` segments that join just created are dropped. `WORKDIR /app` + `COPY . .` builds
    // `/app/.`, and `cp` fails trying to create a directory literally named `.` - which broke the
    // single most common shape an application Dockerfile has. `COPY . /app` and `COPY main.py .`
    // both worked, which is why it survived: only a DIRECTORY source with a relative dot
    // destination under a non-root WORKDIR hits it.
    // A `..` takes back the name before it, and stops at the image's root, as docker reads it.
    let mut names: Vec<&str> = Vec::new();
    for name in dst_abs.split('/') {
        match name {
            "" | "." => {}
            ".." => drop(names.pop()),
            _ => names.push(name),
        }
    }
    let dst_abs = format!("/{}", names.join("/"));
    // `rootfs` IS THE TOP LAYER: the flat build passes the whole image there and an empty `chain`.
    let mut seen: Vec<String> = chain.to_vec();
    seen.push(rootfs.to_string_lossy().into_owned());
    let resolved = crate::commands::imagecache::chain_resolve(&seen, &dst_abs);
    if dst.ends_with('/') && !resolved.is_empty() {
        format!("/{resolved}/")
    } else {
        format!("/{resolved}")
    }
}

/// `ADD` of `src`, a tar: what it holds goes into the directory `dst`, made when it is not there. A name that is taken is
/// taken over, a directory that is there is filled. The owners are the archive's, or `--chown`'s; `--chmod` is not for it.
/// All as docker, but for a link of the image to a directory (`/bin`): it is gone through, where docker hides what is behind.
fn add_archive(
    src: &std::path::Path,
    work: &std::path::Path,
    rootfs: &std::path::Path,
    dst: &str,
    workdir: Option<&str>,
    chain: &[String],
    chown: Option<&str>,
) -> Result<(), String> {
    let to = dst_in_image(rootfs, chain, dst, workdir);
    let to = sanitize_rootfs_rel(dst, &to).map_err(|e| e.to_string())?;
    let owner = chown
        .map(|c| resolve_chown(c, rootfs, chain))
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut seen = chain.to_vec();
    seen.push(rootfs.to_string_lossy().into_owned());
    let place = |open: &std::path::Path,
                 said: &std::collections::HashSet<std::path::PathBuf>,
                 ranged: bool| {
        if let Some((u, g)) = owner.filter(|&o| o != (0, 0)) {
            if !ranged || !lchown_tree(open, u, g) {
                return Err(format!(
                    "--chown={u}:{g}: owning files as a user of the image that is not root needs a range of subordinate ids; \
                     `kern doctor` says whether this computer gives one"
                ));
            }
        }
        let p = Placing {
            rootfs,
            seen: &seen,
            said,
            ranged,
            owner: owner.unwrap_or((0, 0)),
        };
        p.dir_here(std::path::Path::new(&to))
            .and_then(|()| p.fill(open, std::path::Path::new(""), std::path::Path::new(&to)))
            .map_err(|e| e.to_string())
    };
    kern_oci::unpack_added(src, work, owner.is_none(), place).map_err(|e| e.to_string())
}

/// An opened archive on its way into the layer `rootfs`. `seen` is the image so far, that layer last.
struct Placing<'a> {
    rootfs: &'a std::path::Path,
    seen: &'a [String],
    said: &'a std::collections::HashSet<std::path::PathBuf>,
    ranged: bool,
    owner: (u32, u32),
}

impl Placing<'_> {
    /// Move what is in `from`, which is `inside` of the archive, into `to`, a directory of the layer.
    fn fill(
        &self,
        from: &std::path::Path,
        inside: &std::path::Path,
        to: &std::path::Path,
    ) -> std::io::Result<()> {
        for e in std::fs::read_dir(from)? {
            let e = e?;
            let (inside, want) = (inside.join(e.file_name()), to.join(e.file_name()));
            if !e.file_type()?.is_dir() {
                let target = self.rootfs.join(&want);
                match std::fs::symlink_metadata(&target) {
                    Ok(m) if m.is_dir() => std::fs::remove_dir_all(&target)?,
                    Ok(_) => std::fs::remove_file(&target)?,
                    Err(_) => {}
                }
                std::fs::rename(e.path(), &target)?;
                continue;
            }
            let behind = want
                .to_str()
                .map(|w| crate::commands::imagecache::chain_resolve(self.seen, w))
                .map(std::path::PathBuf::from)
                .filter(|b| *b != want && self.has_dir(b));
            let at = behind.as_ref().unwrap_or(&want);
            self.dir_here(at)?;
            if behind.is_none() && self.said.contains(&inside) {
                self.like(&self.rootfs.join(at), &std::fs::symlink_metadata(e.path())?)?;
            }
            self.fill(&e.path(), &inside, at)?;
        }
        Ok(())
    }

    /// What the image has at `rel` is a directory?
    fn has_dir(&self, rel: &std::path::Path) -> bool {
        self.top(rel).is_some_and(|m| m.is_dir())
    }

    /// What the image shows at `rel`: the highest layer that has it.
    fn top(&self, rel: &std::path::Path) -> Option<std::fs::Metadata> {
        let layers = self.seen.iter().rev();
        layers
            .map(std::path::Path::new)
            .find_map(|l| std::fs::symlink_metadata(l.join(rel)).ok())
    }

    /// Make `rel` a directory of the layer with all above it: one the image has is as it is there, a new one is `owner`'s, 0755.
    fn dir_here(&self, rel: &std::path::Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let mut at = std::path::PathBuf::new();
        for part in rel.components() {
            at.push(part);
            let here = self.rootfs.join(&at);
            let was = self.top(&at);
            match std::fs::symlink_metadata(&here) {
                Ok(m) if m.is_dir() => continue,
                Ok(_) => std::fs::remove_file(&here)?,
                Err(_) => {}
            }
            std::fs::create_dir(&here)?;
            match was.filter(|m| m.is_dir()) {
                Some(m) => self.like(&here, &m)?,
                None => {
                    self.own(&here, self.owner.0, self.owner.1)?;
                    std::fs::set_permissions(&here, std::fs::Permissions::from_mode(0o755))?;
                }
            }
        }
        Ok(())
    }

    /// Give `here`, a directory, the owner and then the mode of `m`: a change of owner clears bits of the mode.
    fn like(&self, here: &std::path::Path, m: &std::fs::Metadata) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        self.own(here, m.uid(), m.gid())?;
        std::fs::set_permissions(here, m.permissions())
    }

    /// With one id only everything is its own already.
    fn own(&self, here: &std::path::Path, uid: u32, gid: u32) -> std::io::Result<()> {
        if !self.ranged {
            return Ok(());
        }
        std::os::unix::fs::lchown(here, Some(uid), Some(gid))
    }
}

/// Copy one source of a COPY or ADD into the layer `rootfs`. Where a directory on the way to `dst` lets only another user of the
/// image in, all of it is done as root of the subordinate ids: this user would take what is behind for not there.
pub(crate) fn copy_into_rootfs(
    ctx: &std::path::Path,
    src_rel: &str,
    rootfs: &std::path::Path,
    dst: &str,
    workdir: Option<&str>,
    chain: &[String],
    meta: CopyMeta<'_>,
) -> Result<(), Error> {
    let copy = || copy_into_layer(ctx, src_rel, rootfs, dst, workdir, chain, meta);
    let at = dst_in_image(rootfs, chain, dst, workdir);
    let shut = |layer: &std::path::Path| {
        let here = layer.join(at.trim_matches('/')).join("."); // into it: 0640 is seen, and not entered
        std::fs::symlink_metadata(here)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
    };
    if kern_isolation::is_box_root()
        || !(shut(rootfs) || chain.iter().any(|l| shut(std::path::Path::new(l))))
    {
        return copy();
    }
    // The child is a fork: its error comes back through a file.
    let said = rootfs.with_extension("said");
    let done = kern_isolation::as_box_root(|| match copy() {
        Ok(()) => 0,
        Err(e) => {
            let _ = std::fs::write(&said, e.to_string());
            1
        }
    });
    let message = std::fs::read_to_string(&said).ok();
    let _ = std::fs::remove_file(&said);
    match (done, message) {
        (Ok(0), _) => Ok(()),
        (_, Some(m)) => Err(Error::Build(m)),
        _ => Err(Error::Build(format!(
            "COPY '{src_rel}' → '{dst}': a directory there is private to another user of the image, and entering it needs a range \
             of subordinate ids; `kern doctor` says whether this computer gives one"
        ))),
    }
}

fn copy_into_layer(
    ctx: &std::path::Path,
    src_rel: &str,
    rootfs: &std::path::Path,
    dst: &str,
    workdir: Option<&str>,
    chain: &[String],
    meta: CopyMeta<'_>,
) -> Result<(), Error> {
    let CopyMeta {
        chmod,
        chown,
        unpack,
        left_out,
        owners,
    } = meta;
    // Source must resolve to a real path INSIDE the context (no `../`, no symlink pointing out).
    // The rule itself is [`context_escape_reason`], so `build --check` asks the same question
    // without performing the copy; this call site keeps its own wording.
    let src = std::fs::canonicalize(context_path(ctx, src_rel))
        .map_err(|e| Error::Sandbox(format!("COPY source '{src_rel}': {e}")))?;
    if !src.starts_with(ctx) {
        return Err(Error::Sandbox(format!(
            "COPY source '{src_rel}' escapes the build context"
        )));
    }
    if let Some(work) = unpack.filter(|_| src.is_file()) {
        let named = |e: String| Error::Build(format!("ADD '{src_rel}': {e}"));
        if kern_oci::is_tar(&src).map_err(|e| named(e.to_string()))? {
            return add_archive(&src, work, rootfs, dst, workdir, chain, chown).map_err(named);
        }
    }
    // Destination resolution (Docker semantics, verified against `docker build`):
    //   - a FILE into a directory dest keeps its basename → `dst/<file>`.
    //   - a DIRECTORY source has its CONTENTS copied into dest (`COPY dir /d/` → `/d/<contents>`,
    //     NEVER `/d/dir`); the `cp -a src/.` below fills `dst` directly, so a dir targets `dst` itself.
    //   - a FILE to a non-dir dest is a rename → `dst`.
    // `rootfs` is this unit's fresh (empty) layer, so a dir that exists only in a LOWER layer is found
    // via `chain` (the cached-layer build); the flat build passes an empty chain.
    let dst_abs = dst_in_image(rootfs, chain, dst, workdir);
    let dst_clean = dst_abs.trim_start_matches('/');
    let dst_is_dir =
        dst.ends_with('/') || rootfs.join(dst_clean).is_dir() || chain_has_dir(chain, dst_clean);
    let target_rel = if dst_is_dir && !src.is_dir() {
        // The name it was asked by: a link's own, not that of the file it leads to.
        let base = std::path::Path::new(src_rel)
            .file_name()
            .or(src.file_name())
            .ok_or(Error::Sandbox("COPY source has no file name".into()))?;
        format!(
            "{}/{}",
            dst_clean.trim_end_matches('/'),
            base.to_string_lossy()
        )
    } else {
        dst_clean.trim_end_matches('/').to_string()
    };
    // Reject `..` (and re-strip any leading `/` the dir-branch reintroduced): a `..` component is a
    // real directory, so `whiteout_dir_symlink_free` (symlinks only) waves it through, and
    // `rootfs.join(..)` / `cp` would then escape the rootfs to write anywhere on the host.
    let target_rel = sanitize_rootfs_rel(dst, &target_rel)?;
    // No symlinked component in the target's parent may lead out of the rootfs (image could plant
    // `dst -> /host`). Then create the parents as REAL dirs and copy.
    let parent_rel = std::path::Path::new(&target_rel)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !kern_oci::whiteout_dir_symlink_free(&rootfs.to_string_lossy(), &parent_rel) {
        return Err(Error::Sandbox(format!(
            "COPY dest '{dst}' crosses a symlink in the image"
        )));
    }
    let target = rootfs.join(&target_rel);
    let chown_ids = chown.map(|c| resolve_chown(c, rootfs, chain)).transpose()?;
    // THE DIRECTORIES THIS COPY MAKES IN THE LAYER, the destination too when one is copied: those the image already has keep
    // their owner (see `own_created_dirs`), a new one is `--chown`'s, as docker does.
    let dirs = if src.is_dir() {
        &target_rel
    } else {
        &parent_rel
    };
    let (new, kept): (Vec<_>, Vec<_>) = dir_owners(chain, dirs, chown_ids)
        .into_iter()
        .filter(|(rel, _)| !rootfs.join(rel).is_dir())
        .partition(|(_, owner)| matches!(owner, DirOwner::Ids(..)));
    let made: Vec<_> = new.iter().map(|(rel, _)| rootfs.join(rel)).collect();
    let mode = match chmod.map(Chmod::read).transpose()? {
        Some(Chmod::Bits(bits)) => bits & 0o755,
        _ => 0o755,
    };
    let new: Vec<_> = new
        .into_iter()
        .filter_map(|(rel, _)| chown_ids.map(|(u, g)| (rel, DirOwner::Made(u, g, mode))))
        .collect();
    materialize_dst_dirs(rootfs, chain, dirs);
    own_created_dirs(rootfs, &kept);
    // If the target itself is an existing symlink, unlink it so we don't copy THROUGH it out of the
    // rootfs (COPY overwrites the name, following Docker).
    if let Ok(m) = std::fs::symlink_metadata(&target) {
        if m.file_type().is_symlink() {
            let _ = std::fs::remove_file(&target);
        }
    }
    // WHAT THIS COPY CREATES, for `--chown`: a file's own path, or a directory's copied entries. The directories it was put
    // in are in `new` when this copy made them; one that was already there keeps its owner, as under Docker.
    let copied: Vec<std::path::PathBuf> = if src.is_dir() {
        std::fs::read_dir(&src)
            .map(|rd| rd.flatten().map(|e| target.join(e.file_name())).collect())
            .unwrap_or_default()
    } else {
        vec![target.clone()]
    };
    let finish = |res: Result<(), Error>| -> Result<(), Error> {
        res?;
        match chown_ids {
            Some((uid, gid)) => {
                chown_copied(&copied, uid, gid, src_rel)?;
                own_created_dirs(rootfs, &new);
                Ok(())
            }
            None => owners.map_or(Ok(()), |o| keep_owners(o, ctx, &src, &target, src_rel)),
        }
    };
    // When the build context carries a `.dockerignore`/`.kernignore`, a directory COPY must skip the
    // excluded paths (so `COPY . /app` doesn't bake `.git`/secrets). The filter needs re-include
    // (`!`) and last-match-wins semantics that `cp`/`tar --exclude` can't express, so a directory copy
    // with an ignore file present goes through a no-follow Rust walk instead of `cp -a`. With NO ignore
    // file (the common case) the fast `cp -a` path below is unchanged.
    if src.is_dir() {
        if let Some(ig) = left_out {
            // The destination itself is a directory here, so it gets the same treatment as its
            // parents: the image's mode when the chain below already has it, 0755 when it is new.
            materialize_dst_dirs(rootfs, chain, &target_rel);
            // Match ignore paths relative to the CANONICAL context root: `src` is already canonicalized,
            // so a symlinked context path (e.g. `/tmp` -> `/private/tmp`, or a symlinked project dir)
            // would otherwise make `strip_prefix` fail and silently disable filtering - a fail-OPEN
            // that would leak the very secrets the ignore file exists to keep out. Falls back to raw
            // `ctx` only if canonicalize fails (then the walk fails CLOSED on any un-strippable entry).
            let ctx_root = std::fs::canonicalize(ctx).unwrap_or_else(|_| ctx.to_path_buf());
            // As the box's root only the second way, which gives what it copied to that root.
            let first = if kern_isolation::is_box_root() {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                copy_dir_filtered(&src, &target, &ctx_root, ig)
            };
            if let Err(e) = first {
                if !retried_as_ranged_root(&copied, || {
                    // The destination too: as the builder it could not be made under a directory
                    // a box user owns.
                    materialize_dst_dirs(rootfs, chain, &target_rel);
                    copy_dir_filtered(&src, &target, &ctx_root, ig).is_ok()
                }) {
                    return Err(Error::Sandbox(format!("COPY '{src_rel}' → '{dst}': {e}")));
                }
            }
            return finish(apply_chmod_tree(&copied, &made, chmod));
        }
    }
    let arg = if src.is_dir() {
        materialize_dst_dirs(rootfs, chain, &target_rel);
        format!("{}/.", src.display())
    } else {
        src.to_string_lossy().into_owned()
    };
    // SECURITY INVARIANT (do not break): `cp -a` implies `--no-dereference` - it PRESERVES symlinks in
    // the copied tree rather than following them. This is load-bearing for the build-context confinement
    // (the "duale-di-Z2" note in `resolve_builds`): the COPY source root is confined by canonicalize +
    // starts_with, and because the recursive descent here does NOT follow inner symlinks, a symlink
    // buried in the context lands in the image verbatim (dangling in the pivoted rootfs) and its host
    // target is never read at build time. If this `cp -a` is ever replaced (e.g. a Rust `walkdir` copy
    // for portability), that replacement MUST be no-follow too, or a `leak -> /host/secret` inside a
    // build context would leak the host file into the image. Verified live: it does not, today.
    // THE DESTINATION KEEPS ITS OWN MODE AND OWNER, as docker leaves it: `cp -a dir/.` gives it the source's, so `COPY . /` of a
    // folder that is 0775 made the image's root 0775.
    // Its mode is read before the first attempt: a `cp` that fails halfway has given it the source's already.
    let mode = std::fs::symlink_metadata(&target)
        .ok()
        .map(|m| m.permissions());
    let run = || {
        use std::os::unix::fs::MetadataExt;
        let was = std::fs::symlink_metadata(&target).ok();
        let out = std::process::Command::new("cp")
            .arg("-a")
            .arg("--") // src/target are absolute, but never let cp parse them as flags
            .arg(&arg)
            .arg(&target)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()?;
        if let Some(was) = was.filter(|m| m.is_dir() && src.is_dir() && out.status.success()) {
            let is = std::fs::symlink_metadata(&target)?;
            if (is.uid(), is.gid()) != (was.uid(), was.gid()) {
                std::os::unix::fs::lchown(&target, Some(was.uid()), Some(was.gid()))?;
            }
            let mode = mode.clone().unwrap_or(was.permissions());
            if is.permissions() != mode {
                std::fs::set_permissions(&target, mode)?;
            }
        }
        Ok::<_, std::io::Error>(out)
    };
    let out = if kern_isolation::is_box_root() {
        Err(std::io::ErrorKind::PermissionDenied.into())
    } else {
        run()
    };
    // `cp -a` TRIES TO KEEP THE SOURCE'S OWNER, and the builder is not root: a context whose files
    // belong to someone else (every file under WSL's `/mnt/c` shows uid 0) makes BusyBox's `cp` say
    // "can't preserve ownership" for each one. MEASURED on a real build from kern.exe on 2026-11-18,
    // one line per COPY. The copy is right regardless (a COPY's files belong to the box's root, as
    // under Docker, unless `--chown` says otherwise), so those lines are dropped and every other line
    // `cp` writes is passed on.
    let (first_ok, said) = match &out {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(_) => (false, String::new()),
    };
    // A DESTINATION A BOX USER OWNS: `RUN adduser -D app` then `COPY f /home/app/` (MEASURED
    // 2026-11-18: "cannot create regular file '.../home/app/f': Permission denied"). The layer's
    // `/home/app` belongs to a subordinate uid, which the builder cannot write as; root of the range
    // can. What the first attempt printed is shown only when the second one fails too.
    let ok = first_ok
        || retried_as_ranged_root(&copied, || {
            materialize_dst_dirs(rootfs, chain, dirs);
            run().map(|o| o.status.success()).unwrap_or(false)
        });
    if first_ok || !ok {
        for line in said.lines() {
            if !is_ownership_notice(line) {
                eprintln!("{line}");
            }
        }
    }
    if ok {
        finish(apply_chmod_tree(&copied, &made, chmod))
    } else {
        Err(Error::Sandbox(format!("COPY '{src_rel}' → '{dst}' failed")))
    }
}

/// Run `attempt` again as root of the subordinate uid range, then give what it `copied` to the box's
/// root (`0:0`): `cp -a` there keeps the owner it sees, and a context file of another host user is
/// seen as `nobody`, where the first attempt, as the builder, makes every file the box root's, as a
/// COPY without `--chown` is under Docker. `false` when there is no range or the attempt fails again.
fn retried_as_ranged_root(copied: &[std::path::PathBuf], attempt: impl FnOnce() -> bool) -> bool {
    matches!(
        kern_isolation::with_id_mapped_userns(|ranged| {
            if !ranged || !attempt() {
                return 1;
            }
            i32::from(!copied.iter().all(|p| lchown_tree(p, 0, 0)))
        }),
        Ok(0)
    )
}

/// `lchown` `p` and, for a directory, everything under it, never following a symlink. `true` when
/// every entry took the owner (a path that is not there counts as done: excluded by an ignore file).
fn lchown_tree(p: &std::path::Path, uid: u32, gid: u32) -> bool {
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return true;
    };
    let mut ok = lchown_whole(p, &m, uid, gid).is_ok();
    if m.file_type().is_dir() {
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                ok &= lchown_tree(&e.path(), uid, gid);
            }
        }
    }
    ok
}

/// `lchown` of `p`, which is `m`, with its set-id bits: a change of owner clears them.
fn lchown_whole(
    p: &std::path::Path,
    m: &std::fs::Metadata,
    uid: u32,
    gid: u32,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::os::unix::fs::lchown(p, Some(uid), Some(gid))?;
    if !m.is_symlink() && m.permissions().mode() & 0o6000 != 0 {
        std::fs::set_permissions(p, m.permissions())?;
    }
    Ok(())
}

/// A `cp` line that only says it could not keep a source file's owner (BusyBox: "can't preserve
/// ownership of"; GNU: "failed to preserve ownership for").
fn is_ownership_notice(line: &str) -> bool {
    line.contains("preserve ownership")
}

/// `COPY --chown=<user>[:<group>]` as Docker resolves it: a number is taken as it is, a name is looked
/// up in the IMAGE's `/etc/passwd` / `/etc/group` (this layer first, then the layers below), and a
/// missing group takes the user's NUMERIC id, as Docker documents ("a username without groupname ...
/// will use the same numeric UID as the GID"). A name the image does not have is an error, as it is
/// under Docker.
pub(crate) fn resolve_chown(
    spec: &str,
    rootfs: &std::path::Path,
    chain: &[String],
) -> Result<(u32, u32), Error> {
    let (user, group) = match spec.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (spec, None),
    };
    // THROUGH THE ONE READER OF AN IMAGE'S ACCOUNTS (`imagecache::Accounts`), which confines a
    // hostile layer's symlink to the layer, refuses a FIFO and bounds the size. Its layers are TOP
    // first; `chain` here is BASE first, so it is reversed under this layer.
    let layers: Vec<String> = std::iter::once(rootfs.to_string_lossy().into_owned())
        .chain(chain.iter().rev().cloned())
        .collect();
    let accounts = crate::commands::imagecache::Accounts::Layers(&layers);
    let uid = id_of(user, &accounts, "etc/passwd", "user")?;
    let gid = match group {
        None | Some("") => uid,
        Some(g) => id_of(g, &accounts, "etc/group", "group")?,
    };
    Ok((uid, gid))
}

/// A numeric id, or the third field of the line naming `name` in the image's `file`.
fn id_of(
    name: &str,
    accounts: &crate::commands::imagecache::Accounts<'_>,
    file: &str,
    what: &str,
) -> Result<u32, Error> {
    if let Ok(n) = name.parse::<u32>() {
        return Ok(n);
    }
    accounts
        .entry(file, name, 0)
        .and_then(|f| f.get(2).and_then(|v| v.parse::<u32>().ok()))
        .ok_or_else(|| {
            Error::Build(format!(
                "COPY --chown: unable to find {what} {name}: no matching entries in the image's /{file}"
            ))
        })
}

/// Give what a COPY created to box ids `uid:gid`, inside the namespace that maps them (box uid N is a
/// subordinate id on the host, which the builder cannot assign from outside). Symlinks are owned, not
/// followed. Box root (`0:0`) is what the copy already produced, so it needs no namespace.
pub(crate) fn chown_copied(
    paths: &[std::path::PathBuf],
    uid: u32,
    gid: u32,
    src_rel: &str,
) -> Result<(), Error> {
    if paths.is_empty() || (uid == 0 && gid == 0) {
        return Ok(());
    }
    let code = kern_isolation::with_id_mapped_userns(|ranged| {
        if !ranged {
            return 2;
        }
        i32::from(!paths.iter().all(|p| lchown_tree(p, uid, gid)))
    });
    match code {
        Ok(0) => Ok(()),
        Ok(2) | Err(_) => Err(Error::Build(format!(
            "COPY --chown={uid}:{gid} '{src_rel}': owning files as a non-root box user needs a \
             subordinate uid range (newuidmap/newgidmap and an /etc/subuid allocation); `kern doctor` \
             says whether this host has one"
        ))),
        Ok(_) => Err(Error::Build(format!(
            "COPY --chown={uid}:{gid} '{src_rel}': some files could not be given that owner"
        ))),
    }
}

/// Recursively copy directory `src` into `target`, SKIPPING paths the context's ignore rules exclude
/// (matched relative to `ctx`, the context root). NO-FOLLOW - the same confinement invariant as the
/// `cp -a` path: a symlink is recreated as a symlink, never traversed, so a `leak -> /host/secret` in
/// the context lands dangling in the image and its host target is never read. File MODE is preserved
/// (an executable script stays executable). Non-regular entries (fifo/socket/device - which don't
/// belong in a build context) are skipped.
pub(crate) fn copy_dir_filtered(
    src: &std::path::Path,
    target: &std::path::Path,
    ctx: &std::path::Path,
    ig: &crate::dockerignore::DockerIgnore,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let md = std::fs::symlink_metadata(&path)?;
        let ft = md.file_type();
        // The path RELATIVE TO THE CONTEXT ROOT drives ignore matching (dockerignore is context-
        // relative). If it can't be made relative (shouldn't happen - `src` and `ctx` are both
        // canonical), fail CLOSED (skip) rather than copy an un-vetted file.
        let Ok(rel) = path.strip_prefix(ctx) else {
            continue;
        };
        let rel = rel.to_string_lossy().replace('\\', "/");
        let dest = target.join(entry.file_name());
        if ft.is_dir() {
            // Prune a wholly-excluded subtree only when no `!` rule could re-include a descendant.
            if ig.can_prune_dir(&rel) {
                continue;
            }
            let made = !dest.is_dir();
            std::fs::create_dir_all(&dest)?;
            copy_dir_filtered(&path, &dest, ctx, ig)?;
            // Left out itself, it was gone through for a `!` rule: it is in the image only for what is in it.
            if made && ig.excluded(&rel) && std::fs::remove_dir(&dest).is_ok() {
                continue;
            }
            // Last, and with the mode it has in the source, as `cp -a` does: it can be one nobody may write in.
            std::fs::set_permissions(
                &dest,
                std::fs::Permissions::from_mode(md.permissions().mode()),
            )?;
        } else if ig.excluded(&rel) {
            continue;
        } else if ft.is_symlink() {
            // Recreate the symlink verbatim - NEVER follow it (a `leak -> /host/secret` in the context
            // must land dangling, its target never read at build time).
            let link = std::fs::read_link(&path)?;
            let _ = std::fs::remove_file(&dest);
            std::os::unix::fs::symlink(&link, &dest)?;
        } else if ft.is_file() {
            // Unlink any pre-existing dest first, so a symlink planted at that path (e.g. by the base
            // image) can't make `fs::copy` write THROUGH it out of the rootfs - stricter than `cp -a`.
            let _ = std::fs::remove_file(&dest);
            std::fs::copy(&path, &dest)?;
            std::fs::set_permissions(
                &dest,
                std::fs::Permissions::from_mode(md.permissions().mode()),
            )?;
        }
    }
    Ok(())
}

/// Turn an in-image path into a rootfs-relative one that CANNOT escape: strip leading `/`, then
/// reject any `..` component. `..` is a real directory, so the symlink-only
/// [`kern_oci::whiteout_dir_symlink_free`] guard doesn't catch it; without this a `COPY`/`WORKDIR`
/// dest of `../../etc/…` would let `cp`/`create_dir_all` write outside the rootfs onto the host.
pub(crate) fn sanitize_rootfs_rel(orig: &str, rel: &str) -> Result<String, Error> {
    let rel = rel.trim_start_matches('/');
    if std::path::Path::new(rel)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(Error::Build(format!(
            "'{orig}' escapes the image rootfs (`..`)"
        )));
    }
    Ok(rel.to_string())
}

/// Who owns a directory a build step created in its own layer.
pub(crate) enum DirOwner {
    /// The same directory in a layer below, whose owner the new entry must carry: in an overlay the
    /// upper directory's owner is the one the image shows.
    Below(std::path::PathBuf),
    /// Ids in the box's map (the build `USER`'s, for a directory `WORKDIR` creates), mode 0755 as
    /// docker gives a directory it creates.
    Ids(u32, u32),
    /// Ids in the box's map, and the mode.
    Made(u32, u32, u32),
}

/// The owner every component of `rel` should have in a layer stacked on `chain`: the component's own
/// owner below when it exists there, else `new` (or none).
pub(crate) fn dir_owners(
    chain: &[String],
    rel: &str,
    new: Option<(u32, u32)>,
) -> Vec<(String, DirOwner)> {
    let mut out = Vec::new();
    let mut acc = String::new();
    for part in rel.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(part);
        let below = chain.iter().rev().find_map(|d| {
            let p = std::path::Path::new(d).join(&acc);
            std::fs::symlink_metadata(&p).ok().map(|_| p)
        });
        match (below, new) {
            (Some(p), _) => out.push((acc.clone(), DirOwner::Below(p))),
            (None, Some((u, g))) => out.push((acc.clone(), DirOwner::Ids(u, g))),
            (None, None) => out.push((acc.clone(), DirOwner::Ids(0, 0))),
        }
    }
    out
}

/// Give the directories a build step created in `layer` their owners, in the namespace that carries
/// the box's own uid map: there the ids a box sees can be assigned, as a normal user and as root.
///
/// ⛔ WHY: `WORKDIR $HOME/speaches` after `USER ubuntu` created `home/ubuntu/speaches` in a new layer,
/// and with it `home/ubuntu`, owned by the builder. In an overlay the upper directory's owner is the
/// one the image shows, so `/home/ubuntu` became root's and `ubuntu` could no longer write its own
/// home: speaches' `uv sync` died with "failed to create directory `/home/ubuntu/.cache/uv`:
/// Permission denied". MEASURED in the field on a WSL2 guest. Docker creates the missing component
/// only, owned by the build `USER` (BuildKit), and leaves the existing ones as they are.
///
/// Best effort: where no mapped namespace can be made the directories keep the builder's owner, which
/// is what every build did before.
pub(crate) fn own_created_dirs(layer: &std::path::Path, items: &[(String, DirOwner)]) {
    if items.is_empty() {
        return;
    }
    let _ = kern_isolation::with_id_mapped_userns(|_| {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        for (rel, owner) in items {
            // THE MODE TOO: the layer's directory is made with the builder's umask (0775 measured
            // here), so an image's `drwxr-x--- /home/ubuntu` came out group-writable and world-
            // readable. Below: the image's own mode; new: 0755, as docker creates one.
            let (uid, gid, mode) = match owner {
                DirOwner::Below(p) => match std::fs::symlink_metadata(p) {
                    Ok(m) => (m.uid(), m.gid(), m.mode() & 0o7777),
                    Err(_) => continue,
                },
                DirOwner::Ids(u, g) => (*u, *g, 0o755),
                DirOwner::Made(u, g, mode) => (*u, *g, *mode),
            };
            let here = layer.join(rel);
            if !std::fs::symlink_metadata(&here).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            if let Ok(c) = std::ffi::CString::new(here.as_os_str().as_bytes()) {
                // SAFETY: a NUL-terminated path that outlives both calls.
                unsafe {
                    libc::lchown(c.as_ptr(), uid, gid);
                    libc::chmod(c.as_ptr(), mode as libc::mode_t);
                }
            }
        }
        0
    });
}

/// `mkdir -p` a workdir inside the rootfs, refusing a `..` escape or a symlinked component that
/// leads out.
pub(crate) fn mkdir_in_rootfs(rootfs: &std::path::Path, dir: &str) -> Result<(), Error> {
    let rel = sanitize_rootfs_rel(dir, dir)?;
    if !kern_oci::whiteout_dir_symlink_free(&rootfs.to_string_lossy(), &rel) {
        return Err(Error::Sandbox(format!(
            "WORKDIR '{dir}' crosses a symlink in the image"
        )));
    }
    let _ = std::fs::create_dir_all(rootfs.join(&rel));
    Ok(())
}

/// What [`seed_resolv_conf`] did, and therefore what [`restore_resolv_conf`] has to undo.
///
/// PRESENCE WAS THE WHOLE ANSWER, AND PRESENCE IS NOT THE QUESTION. This used to be a `bool`: true
/// when the file had been created, false otherwise, and false also meant "the base had one, leave
/// it". Two different situations behind one value is what made the defect below possible.
pub(crate) enum SeededResolv {
    /// Nothing was written: the base already names a server, or the host had nothing to copy.
    Untouched,
    /// Created where the base had no file at all: delete it before the image is finalized, but only
    /// if it still holds `written`.
    Created { written: Vec<u8> },
    /// Overwrote a file that named no server: put `original` back, but only if the file still holds
    /// `written`.
    ///
    /// The bytes and not "truncate to empty": an empty file and a file of comments are both
    /// serverless and neither may be turned into the other. The image keeps what it shipped.
    Replaced { written: Vec<u8>, original: Vec<u8> },
}

/// Does this `resolv.conf` name a server a resolver could actually use?
///
/// A `nameserver` line with a value. Comments, `search`, `options`, blank lines and an empty file all
/// answer no, because none of them tells a resolver where to ask.
fn names_a_server(content: &[u8]) -> bool {
    content.split(|b| *b == b'\n').any(|line| {
        let line = std::str::from_utf8(line).unwrap_or("");
        let line = line.trim();
        // `;` is a comment in resolv.conf as well as `#`.
        if line.starts_with('#') || line.starts_with(';') {
            return false;
        }
        let mut parts = line.split_whitespace();
        parts.next() == Some("nameserver") && parts.next().is_some_and(|v| !v.is_empty())
    })
}

/// Seed `/etc/resolv.conf` in the build rootfs from the host so RUN steps can resolve DNS over the
/// shared network namespace.
///
/// ## The defect this replaced
///
/// The test was `dst.exists()`, and Debian- and Ubuntu-based images SHIP AN EMPTY
/// `/etc/resolv.conf`. An empty file exists, so kern left it alone, and the build sandbox got a
/// resolver with nowhere to ask. Alpine ships no such file, so Alpine was created and worked - which
/// made the failure look like a network fault instead of a file-contents one.
///
/// Measured on this host, one Dockerfile, one variable:
///
/// ```text
/// FROM ubuntu:24.04, flat path  ->  wc -c < /etc/resolv.conf = 0, DNS KO
/// FROM alpine:latest, same host ->  943 bytes, DNS OK
/// ```
///
/// It bites only on the FLAT build path, which is why it took a field report to surface: where
/// unprivileged overlay works, the RUN step is a box whose overlay UPPER gets a resolv.conf written
/// into it, shadowing the base's empty one. WSL2 has no unprivileged overlay, so every build there
/// takes the flat path and every Debian-based build loses DNS. `apt-get`, `pip` and `dotnet restore`
/// all die, which is most real-world images.
///
/// ## Why it does not simply overwrite
///
/// Docker bind-mounts the daemon's resolv.conf over the image's for the duration of a build, so it
/// always wins. kern seeds only where the base names NO server, which fixes the broken case and
/// leaves a base that ships a working resolver saying what its author meant. Stated because it is a
/// deliberate divergence and not an oversight.
///
/// The host's own file is copied as-is: the build box shares the host network namespace, so a
/// loopback stub resolver (`nameserver 127.0.0.53`, systemd-resolved) is the same loopback in there.
pub(crate) fn seed_resolv_conf(rootfs: &std::path::Path) -> SeededResolv {
    let dst = rootfs.join("etc/resolv.conf");
    let existing = std::fs::read(&dst).ok();
    if existing.as_deref().is_some_and(names_a_server) {
        return SeededResolv::Untouched; // the base names a server: its author's choice stands
    }
    let Ok(host) = std::fs::read("/etc/resolv.conf") else {
        return SeededResolv::Untouched; // nothing to copy from
    };
    // A host file that names no server either would replace one useless file with another, and the
    // restore afterwards would then be pure churn. Say nothing happened, because nothing useful can.
    if !names_a_server(&host) {
        return SeededResolv::Untouched;
    }
    if std::fs::create_dir_all(rootfs.join("etc")).is_err() || std::fs::write(&dst, &host).is_err()
    {
        return SeededResolv::Untouched;
    }
    match existing {
        Some(original) => SeededResolv::Replaced {
            written: host,
            original,
        },
        None => SeededResolv::Created { written: host },
    }
}

/// Undo [`seed_resolv_conf`], so the host's DNS servers are not baked into the image.
///
/// The restore is EXACT and not a delete. The code this replaced only ever deleted, which was right
/// for the one case it handled (a file it had created) and would silently drop a base image's own
/// file in the case it did not handle. An image that shipped an empty `/etc/resolv.conf` gets an
/// empty `/etc/resolv.conf` back, byte for byte.
///
/// ## It only undoes what is still ITS OWN
///
/// A build step may write `/etc/resolv.conf` deliberately - `RUN echo 'nameserver 1.1.1.1' >
/// /etc/resolv.conf` is the workaround a field report used to get DNS at all, and it is a legitimate
/// thing for a Dockerfile to do on its own account. Undoing unconditionally deleted that file from
/// the finished image: the step ran, the write succeeded, and the result was silently discarded.
/// Measured: a base built with `nameserver 203.0.113.9` came back with no file, and a build FROM it
/// then saw the host's resolver.
///
/// So the seed is undone only while the file still holds the bytes the seed put there. It is the
/// same rule the VRAM reaper uses on a slot it means to reclaim: read, then act only if the value is
/// still the one that was read. Anything else in the file belongs to the image.
pub(crate) fn restore_resolv_conf(rootfs: &std::path::Path, seeded: &SeededResolv) {
    let dst = rootfs.join("etc/resolv.conf");
    let (written, original) = match seeded {
        SeededResolv::Untouched => return,
        SeededResolv::Created { written } => (written, None),
        SeededResolv::Replaced { written, original } => (written, Some(original)),
    };
    // A read failure means the file is gone or unreadable, and either way there is nothing of ours
    // left to take back.
    let Ok(now) = std::fs::read(&dst) else {
        return;
    };
    if now != *written {
        return; // a build step owns this file now
    }
    match original {
        Some(bytes) => {
            let _ = std::fs::write(&dst, bytes);
        }
        None => {
            let _ = std::fs::remove_file(&dst);
        }
    }
}

/// Per-box writable overlay scratch (upper/work) - placed on **tmpfs** where possible
/// (`$XDG_RUNTIME_DIR` → `/run/user/<uid>`, both tmpfs), else `/tmp`. tmpfs makes the create /
/// overlay-mount / cleanup RAM-fast and keeps the writable layer ephemeral; its pages count
/// against the box's memory cap. Created mode 0700 by the caller.
pub(crate) fn scratch_dir() -> PathBuf {
    crate::registry::assert_registry_child("scratch"); // classification chokepoint (see registry.rs)
    let uid = unsafe { libc::getuid() };
    // The scratch holds each box's overlay upper/work - and the kernel refuses an overlay UPPER
    // that itself lives on overlayfs. On a normal host `/run/user/<uid>` (tmpfs) or `/tmp` is fine;
    // when kern runs INSIDE a Docker/CI container BOTH sit on the container's overlay rootfs, so
    // probe the candidates and take the first non-overlay one. `/dev/shm` is a real tmpfs even
    // inside Docker (size-capped - last resort, announced on stderr so an ENOSPC later isn't a
    // mystery). If everything is overlayfs, fall through to /tmp and let the mount fail with the
    // actionable nested-overlay error from kern-isolation.
    //
    // `$XDG_RUNTIME_DIR` still wins when it works - it is the documented override - but it is now a
    // CANDIDATE rather than an unconditional answer, the same shape `registry::runtime_subdir` has
    // always had. The reason is measured, on WSL2 (2026-08-29): a distro with WSLg exports
    // `XDG_RUNTIME_DIR=/mnt/wslg/runtime-dir`, the SAME path for every uid, and `kern/scratch` under
    // it is created 0700 by whichever user starts a box first. The other user then gets
    // `overlay scratch: Permission denied` - and root, who passes every permission check, gets
    // something worse: it writes into a dir owned by a uid that is not mapped inside the box's user
    // namespace and the failure surfaces later as `mount(overlay) failed: Permission denied`. Both
    // directions were reproduced by simply changing which user ran first. So a candidate must be
    // ours, not merely writable, and refusing a foreign-owned `kern-<uid>` dir also closes the
    // pre-created-directory trap on world-writable `/tmp` and `/dev/shm`.
    let mut cands: Vec<(PathBuf, PathBuf, &str)> = Vec::new();
    if let Some(base) = crate::xdg_var("XDG_RUNTIME_DIR") {
        cands.push((base.join("kern/scratch"), base, "xdg"));
    }
    let run = PathBuf::from(format!("/run/user/{uid}"));
    if run.is_dir() {
        cands.push((run.join("kern/scratch"), run, "run"));
    }
    let tmp = PathBuf::from(format!("/tmp/kern-{uid}/scratch"));
    cands.push((tmp.clone(), PathBuf::from("/tmp"), "tmp"));
    cands.push((
        PathBuf::from(format!("/dev/shm/kern-{uid}/scratch")),
        PathBuf::from("/dev/shm"),
        "shm",
    ));
    for (cand, base, kind) in &cands {
        if fs_magic_of(cand) == Some(OVERLAYFS_SUPER_MAGIC) {
            continue;
        }
        // THE BASE TOO, for `$XDG_RUNTIME_DIR`. `scratch_base_usable` checks every directory below
        // the base and lets the base itself through, which is right for `/tmp` and `/dev/shm` (root's,
        // world-writable, meant to be shared) and wrong for a runtime directory: WSLg's
        // `/mnt/wslg/runtime-dir` is ONE directory for every uid, owned by 1000, and root (or any other
        // uid) putting a box's overlay upper there is the failure described above, `mount(overlay)
        // failed: Permission denied`, because 1000 is not mapped in that box's namespace. MEASURED in
        // the field on 2026-11-18, kern as root in a WSL distro, 4 of 4. A runtime directory that is
        // not this user's is not used for scratch; `/run/user/<uid>` or `/tmp/kern-<uid>` is, quietly,
        // since nothing is wrong with the host.
        if *kind == "xdg" && !owned_by_caller(base) {
            continue;
        }
        if !scratch_base_usable(base, cand) {
            if *kind == "xdg" && !kern_common::env_flag("KERN_QUIET") {
                static ONCE: std::sync::Once = std::sync::Once::new();
                ONCE.call_once(|| {
                    eprintln!(
                        "kern: note: $XDG_RUNTIME_DIR ({}) holds a `kern` dir this user does not \
                         own - putting box scratch under /run/user/<uid> or /tmp instead",
                        base.display()
                    );
                });
            }
            continue;
        }
        if *kind == "shm" && !kern_common::env_flag("KERN_QUIET") {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                eprintln!(
                    "kern: note: /run and /tmp are on overlayfs (container?) - using the \
                     size-capped /dev/shm for box scratch; set XDG_RUNTIME_DIR to a tmpfs/disk \
                     path for full capacity"
                );
            });
        }
        return cand.clone();
    }
    tmp
}

/// Is `dir` a directory owned by the calling user? A runtime directory shared between users is not
/// one a box's scratch may live in (see `scratch_dir`).
pub(crate) fn owned_by_caller(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: getuid takes no arguments.
    let uid = unsafe { libc::getuid() };
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.uid() == uid)
}

/// Can this user put a box's writable layer at `cand`? The leaf is created on demand, so the
/// question is asked of the deepest ancestor that EXISTS: it must be writable, and - unless it is
/// `base`, the system directory kern did not create - it must be OURS. Ownership is the half that
/// permissions alone cannot answer, because root passes `access(2)` on every directory and then the
/// overlay mount fails inside the box's user namespace instead. Read-only, so probing leaves nothing
/// behind.
pub(crate) fn scratch_base_usable(base: &std::path::Path, cand: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe { libc::getuid() };
    let mut p = cand;
    loop {
        if let Ok(md) = std::fs::symlink_metadata(p) {
            if !md.is_dir() {
                return false; // a file (or a symlink) where a directory belongs is not ours to use
            }
            if p != base && md.uid() != uid {
                return false;
            }
            let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
                return false;
            };
            // SAFETY: `c` is a live NUL-terminated path and `access` only reads it.
            return unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) == 0 };
        }
        match p.parent() {
            Some(up) => p = up,
            None => return false,
        }
    }
}

pub(crate) const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c7630;

/// Remove the overlay scratch behind a box, derived from its merge path
/// (`<cache>/scratch/<name>-<pid>/merged`).
pub(crate) fn cleanup_box_scratch(rootfs: &str) {
    let p = std::path::Path::new(rootfs);
    if p.file_name().is_none_or(|n| n != "merged") {
        return;
    }
    let Some(scratch) = p.parent() else { return };
    // CONFINEMENT (the ranged fallback below runs a privileged newuidmap'd remove_dir_all, so the path
    // must be provably ours): require `scratch`'s parent to be kern's own scratch root - not a weak
    // `.contains("/scratch/")` (which `/tmp/scratch/../../etc` would pass). Canonicalize both sides so
    // no `..`/symlink in the registry-derived rootfs can steer the remove outside kern's scratch tree.
    let root = scratch_dir();
    let canon_root = std::fs::canonicalize(&root).unwrap_or(root);
    let parent_ok = scratch.parent().is_some_and(|par| {
        std::fs::canonicalize(par)
            .map(|c| c == canon_root)
            .unwrap_or(false)
    });
    if !parent_ok {
        return;
    }
    // Route through cleanup_scratch's ranged fallback: a `--uid-range`/pod box whose image dropped
    // privilege leaves subordinate-uid-owned files (e.g. grafana's /var/lib/grafana owned by subuid
    // 100471) that a plain remove_dir_all can't unlink from the host - the fallback retries inside a
    // newuidmap'd user ns where they're removable.
    cleanup_scratch(Some(scratch));
}

#[cfg(test)]
mod resolv_tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "kern-resolv-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::create_dir_all(d.join("etc"));
        d
    }

    /// AN EMPTY FILE NAMES NO SERVER, and that was the whole defect.
    ///
    /// Every Debian and Ubuntu image ships an empty `/etc/resolv.conf`. The old test was
    /// `dst.exists()`, so kern read presence as configuration and left the build sandbox with a
    /// resolver that had nowhere to ask. The forms below are the ones a real file takes.
    #[test]
    fn only_a_nameserver_line_counts_as_naming_a_server() {
        assert!(names_a_server(b"nameserver 1.1.1.1\n"));
        assert!(names_a_server(b"search example.com\nnameserver 8.8.8.8\n"));
        assert!(names_a_server(b"  nameserver   127.0.0.53  \n"));
        assert!(names_a_server(b"nameserver 1.1.1.1")); // no trailing newline

        // The shapes that look configured and are not.
        assert!(!names_a_server(b""), "an empty file is what Debian ships");
        assert!(!names_a_server(b"\n\n  \n"));
        assert!(
            !names_a_server(b"# nameserver 1.1.1.1\n"),
            "a comment is not a server"
        );
        assert!(
            !names_a_server(b"; nameserver 1.1.1.1\n"),
            "`;` comments too"
        );
        assert!(!names_a_server(b"search example.com\noptions edns0\n"));
        assert!(
            !names_a_server(b"nameserver\n"),
            "the directive with no value"
        );
        assert!(!names_a_server(b"nameserver   \n"));
        assert!(
            !names_a_server(b"nameservers 1.1.1.1\n"),
            "a different directive"
        );
        // Not UTF-8: must answer no rather than panic. A layer can contain anything.
        assert!(!names_a_server(&[0xff, 0xfe, 0x00, 0x01]));
    }

    /// THE THREE OUTCOMES, AND THE RESTORE IS EXACT.
    ///
    /// The old code returned a bool and only ever deleted. Deleting is right for a file it created
    /// and wrong for one it overwrote: an image that shipped an empty `/etc/resolv.conf` would have
    /// come out without the file at all.
    #[test]
    fn seeding_is_undone_exactly_and_never_bakes_host_dns_into_the_image() {
        // The host must name a server for any seeding to happen at all; where it does not, this
        // whole case is inapplicable and says so rather than asserting the wrong thing.
        let host = std::fs::read("/etc/resolv.conf").unwrap_or_default();
        if !names_a_server(&host) {
            eprintln!(
                "SKIP: this host's /etc/resolv.conf names no server, so nothing can be seeded"
            );
            return;
        }

        // 1. The base ships no file: created, then removed.
        let d = scratch("created");
        let seeded = seed_resolv_conf(&d);
        assert!(
            matches!(seeded, SeededResolv::Created { .. }),
            "an absent file must be created"
        );
        assert!(names_a_server(
            &std::fs::read(d.join("etc/resolv.conf")).unwrap_or_default()
        ));
        restore_resolv_conf(&d, &seeded);
        assert!(
            !d.join("etc/resolv.conf").exists(),
            "a file kern created must not survive into the image"
        );

        // 2. The base ships an EMPTY file: replaced, then restored to empty. The reported case.
        let d = scratch("empty");
        let _ = std::fs::write(d.join("etc/resolv.conf"), b"");
        let seeded = seed_resolv_conf(&d);
        assert!(
            matches!(seeded, SeededResolv::Replaced { .. }),
            "an empty file must be seeded over"
        );
        assert!(
            names_a_server(&std::fs::read(d.join("etc/resolv.conf")).unwrap_or_default()),
            "the build sandbox must have a resolver during RUN"
        );
        restore_resolv_conf(&d, &seeded);
        assert_eq!(
            std::fs::read(d.join("etc/resolv.conf")).unwrap_or_else(|_| b"MISSING".to_vec()),
            b"".to_vec(),
            "the image gets its empty file back, not a deletion and not the host's servers"
        );

        // 3. A file of comments only: same treatment, restored byte for byte.
        let d = scratch("comments");
        let original = b"# nothing here\n; nor here\n".to_vec();
        let _ = std::fs::write(d.join("etc/resolv.conf"), &original);
        let seeded = seed_resolv_conf(&d);
        assert!(matches!(seeded, SeededResolv::Replaced { .. }));
        restore_resolv_conf(&d, &seeded);
        assert_eq!(
            std::fs::read(d.join("etc/resolv.conf")).unwrap_or_default(),
            original,
            "an empty file and a file of comments are both serverless and are not interchangeable"
        );

        // 3b. A BUILD STEP OVERWROTE IT. The undo must not fire: `RUN echo 'nameserver 1.1.1.1' >
        //     /etc/resolv.conf` is a legitimate thing for a Dockerfile to do, and it is the exact
        //     workaround a field report used to get DNS at all. Deleting it afterwards discarded a
        //     write that had already succeeded. Measured before this was fixed: a base built with
        //     `nameserver 203.0.113.9` came out with no file, and a build FROM it saw the host's
        //     resolver instead.
        let d = scratch("stepwrote");
        let _ = std::fs::write(d.join("etc/resolv.conf"), b"");
        let seeded = seed_resolv_conf(&d);
        assert!(matches!(seeded, SeededResolv::Replaced { .. }));
        let theirs = b"nameserver 203.0.113.9\n".to_vec();
        let _ = std::fs::write(d.join("etc/resolv.conf"), &theirs);
        restore_resolv_conf(&d, &seeded);
        assert_eq!(
            std::fs::read(d.join("etc/resolv.conf")).unwrap_or_default(),
            theirs,
            "a file a build step wrote belongs to the image, not to the seed"
        );

        // 3c. The same on a file kern CREATED: the delete must not fire either.
        let d = scratch("createdthenwritten");
        let seeded = seed_resolv_conf(&d);
        assert!(matches!(seeded, SeededResolv::Created { .. }));
        let _ = std::fs::write(d.join("etc/resolv.conf"), &theirs);
        restore_resolv_conf(&d, &seeded);
        assert_eq!(
            std::fs::read(d.join("etc/resolv.conf")).unwrap_or_default(),
            theirs,
            "the undo deletes only a file that still holds what the seed put there"
        );

        // 4. The base names a server: untouched, and still untouched after the restore.
        let d = scratch("own");
        let own = b"nameserver 203.0.113.9\n".to_vec();
        let _ = std::fs::write(d.join("etc/resolv.conf"), &own);
        let seeded = seed_resolv_conf(&d);
        assert!(
            matches!(seeded, SeededResolv::Untouched),
            "a base that names a server keeps what its author meant"
        );
        restore_resolv_conf(&d, &seeded);
        assert_eq!(
            std::fs::read(d.join("etc/resolv.conf")).unwrap_or_default(),
            own
        );

        for t in [
            "created",
            "empty",
            "comments",
            "own",
            "stepwrote",
            "createdthenwritten",
        ] {
            let _ = std::fs::remove_dir_all(
                std::env::temp_dir().join(format!("kern-resolv-{t}-{}", std::process::id())),
            );
        }
    }
}

#[cfg(test)]
mod reflink_tests {
    use super::*;

    /// THE PROBE ANSWERS ABOUT A REAL FILESYSTEM, AND CLEANS UP AFTER ITSELF.
    ///
    /// It decides whether the flat build's base copy is a clone or a full re-read of the whole base
    /// image, which on a 2 GB base is the difference between milliseconds and minutes. A probe that
    /// left files behind would litter the image cache it runs in, and one that answered from the
    /// filesystem's NAME rather than from an attempted clone would be wrong on the cases that
    /// matter: a filesystem can be btrfs and still refuse a clone across subvolumes.
    #[test]
    fn the_reflink_probe_answers_and_leaves_nothing_behind() {
        let dir = std::env::temp_dir().join(format!("kern-reflink-t-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let before: Vec<_> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name())
            .collect();

        // The answer is a property of THIS host and cannot be asserted either way; that it IS an
        // answer, and not a crash or a hang, is what this checks. Both values are legitimate.
        let answer = supports_reflink(&dir);
        assert!(
            matches!(answer, Some(true) | Some(false) | None),
            "the probe must return a verdict or an honest None"
        );

        let after: Vec<_> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(
            before.len(),
            after.len(),
            "the probe left files behind: {after:?}"
        );

        // A directory that cannot be written to yields None, never a verdict invented from a failed
        // measurement - the same rule the overlay probe follows.
        let missing = dir.join("no-such-subdir");
        assert_eq!(
            supports_reflink(&missing),
            None,
            "an unwritable location measured nothing, so it must not claim an answer"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod commit_snapshot_tests {
    use super::copy_rootfs_snapshot;
    use std::os::fd::{AsFd, FromRawFd, OwnedFd};

    /// A directory, as the box root is held: `O_PATH` on `/proc/<pid1>/root`.
    fn dirfd(dir: &std::path::Path) -> OwnedFd {
        let c = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).unwrap();
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0, "open {dir:?}");
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    /// `kern commit` READS A RUNNING BOX, so every name in it may be something else by the time the
    /// copier gets there.
    ///
    /// The copy walks by DESCRIPTOR: a directory is opened relative to its parent's descriptor with
    /// `O_NOFOLLOW`, so a directory the box replaced with a symlink is refused rather than followed.
    /// By path - `/proc/<pid1>/root/a/b` handed to `open(2)` - the symlink at `a` resolves against the
    /// HOST's root, and the committed image would hold host files; the cgroup freeze that narrows that
    /// window is a no-op on a host without cgroup delegation, which is an ordinary ssh session on most
    /// distributions.
    ///
    /// Three shapes in one tree, since the walk has one branch per file type: a symlinked directory
    /// (copied as a link, never descended), a symlinked file (same), and a real directory under it
    /// whose contents must still arrive. A symlink that was ALREADY there when the walk listed it was
    /// handled by the by-path walk too (it classified with `symlink_metadata` and never descended);
    /// the case that needs the descriptor is the one in
    /// [`a_directory_swapped_mid_walk_cannot_steer_the_commit_onto_host_files`].
    #[test]
    fn the_commit_copy_does_not_follow_a_directory_swapped_for_a_symlink() {
        let base = std::env::temp_dir().join(format!("kern-commitw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (root, outside, out) = (base.join("root"), base.join("outside"), base.join("out"));
        std::fs::create_dir_all(root.join("real/deep")).unwrap();
        std::fs::create_dir_all(outside.join("secrets")).unwrap();
        std::fs::write(outside.join("secrets/key"), "HOST SECRET").unwrap();
        std::fs::write(outside.join("file"), "HOST FILE").unwrap();
        std::fs::write(root.join("real/deep/own"), "mine").unwrap();
        // What the box plants: a directory name and a file name that are links out of the tree.
        std::os::unix::fs::symlink(outside.join("secrets"), root.join("etc")).unwrap();
        std::os::unix::fs::symlink(outside.join("file"), root.join("hosts")).unwrap();

        let fd = dirfd(&root);
        copy_rootfs_snapshot(fd.as_fd(), &out, &std::collections::HashSet::new())
            .expect("the copy runs");

        assert_eq!(
            std::fs::read_to_string(out.join("real/deep/own")).unwrap(),
            "mine",
            "the box's own files must still be committed"
        );
        // The links are recreated AS LINKS, and nothing was read through them.
        for name in ["etc", "hosts"] {
            let md = std::fs::symlink_metadata(out.join(name)).unwrap();
            assert!(
                md.file_type().is_symlink(),
                "{name} came out as a {:?}, so the copier followed it",
                md.file_type()
            );
        }
        // The target is kept VERBATIM, as `cp -a` keeps it: the link is image content, what it
        // points at is not. (`out.join("etc").exists()` would resolve THROUGH this link and say
        // yes about the host's directory, which is why the assertion below walks instead.)
        assert_eq!(
            std::fs::read_link(out.join("etc")).unwrap(),
            outside.join("secrets"),
            "the link target was rewritten"
        );
        // And the copy holds no host content under any name.
        let mut found = Vec::new();
        let mut stack = vec![out.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let md = std::fs::symlink_metadata(e.path()).unwrap();
                if md.file_type().is_dir() {
                    stack.push(e.path());
                } else if md.file_type().is_file() {
                    let body = std::fs::read_to_string(e.path()).unwrap_or_default();
                    if body.starts_with("HOST") {
                        found.push(e.path());
                    }
                }
            }
        }
        assert!(found.is_empty(), "host content in the image: {found:?}");

        // A SKIP IS STILL A SKIP: the nested-mount set is box-root-relative and must be honoured.
        let out2 = base.join("out2");
        let skip: std::collections::HashSet<String> = ["/real".to_string()].into_iter().collect();
        copy_rootfs_snapshot(fd.as_fd(), &out2, &skip).expect("the copy runs");
        assert!(!out2.join("real").exists(), "a skipped path was copied");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A DIRECTORY THE BOX REPLACES WHILE THE COMMIT IS WALKING IT.
    ///
    /// This is the race the descriptors are for, and the only shape where the two walks differ. The
    /// by-path walk classified a REAL directory with `symlink_metadata`, pushed its PATH, and later
    /// handed that path back to `read_dir`: a box that turned the directory into a symlink in between
    /// made the second resolution follow it, and an absolute target resolves against the HOST's root,
    /// so host files were read with the committing user's own credentials and baked into the image.
    /// The cgroup freeze that narrows the window is a no-op wherever the box has no delegated cgroup,
    /// which is an ordinary ssh session on most distributions.
    ///
    /// THE WINDOW IS MADE WIDE ON PURPOSE, and this is what the first version of this test got wrong:
    /// with ONE candidate directory the gap between its stat and its own listing is a few
    /// microseconds and the by-path walk passed 3 runs out of 3, which would have recorded a defect
    /// as fixed without ever having reproduced it. A directory's children are all classified while
    /// its own listing runs and then visited one at a time, so with many siblings the ones seen first
    /// are visited LAST: the gap for those is the whole walk. That is not a contrivance, it is what a
    /// commit of a real `/usr/lib` does.
    ///
    /// WHAT WAS AND WAS NOT REPRODUCED, because the difference decides what this test is for. With
    /// the detector below PROVEN to fire (a walker changed to follow the link leaks at a measurable
    /// rate in this same harness, 1 host file in 12 commits), the by-path walk itself leaked NOTHING
    /// across 3600 candidate visits: its window is the few instructions between the stat and the
    /// listing, and the swapper holds the symlink for about a microsecond per cycle. So this is not a
    /// reproduced escape being closed - it is a race removed BY CONSTRUCTION, and the test's job is
    /// to keep it removed.
    ///
    /// The verdict is a RATE over several commits, with a swapper thread running throughout.
    #[test]
    fn a_directory_swapped_mid_walk_cannot_steer_the_commit_onto_host_files() {
        let base = std::env::temp_dir().join(format!("kern-commitrace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (root, outside) = (base.join("root"), base.join("outside"));
        std::fs::create_dir_all(outside.join("secrets")).unwrap();
        std::fs::write(outside.join("secrets/key"), "HOST SECRET").unwrap();
        const CANDIDATES: usize = 300;
        for i in 0..CANDIDATES {
            let d = root.join(format!("d{i}"));
            std::fs::create_dir_all(&d).unwrap();
            // Contents, so a round that copies the real directory has work to do.
            for f in 0..4 {
                std::fs::write(d.join(format!("own{f}")), "mine").unwrap();
            }
        }

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let swapper = {
            let (stop, root, link_to) = (
                std::sync::Arc::clone(&stop),
                root.clone(),
                outside.join("secrets"),
            );
            std::thread::spawn(move || {
                let mut i = 0usize;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let target = root.join(format!("d{}", i % CANDIDATES));
                    let real = root.join(format!("d{}.real", i % CANDIDATES));
                    // directory -> symlink -> directory, as fast as the kernel will take it
                    if std::fs::rename(&target, &real).is_ok() {
                        let _ = std::os::unix::fs::symlink(&link_to, &target);
                        let _ = std::fs::remove_file(&target);
                        let _ = std::fs::rename(&real, &target);
                    }
                    i += 1;
                }
            })
        };

        let fd = dirfd(&root);
        let mut leaked = 0usize;
        let rounds = 12;
        for i in 0..rounds {
            let out = base.join(format!("out{i}"));
            // A failed round is not a leak: the point is what the copy CONTAINS when it runs.
            let _ = copy_rootfs_snapshot(fd.as_fd(), &out, &std::collections::HashSet::new());
            let mut stack = vec![out.clone()];
            while let Some(d) = stack.pop() {
                for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                    let md = match std::fs::symlink_metadata(e.path()) {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    if md.file_type().is_dir() {
                        stack.push(e.path());
                    } else if md.file_type().is_file()
                        && std::fs::read_to_string(e.path())
                            .unwrap_or_default()
                            .starts_with("HOST")
                    {
                        leaked += 1;
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&out);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = swapper.join();
        assert_eq!(
            leaked, 0,
            "{leaked} host file(s) reached the image across {rounds} commits of a box that was \
             swapping directories for symlinks"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// WIDTH COSTS ONE DESCRIPTOR, NOT ONE PER ENTRY. The walk used to open every subdirectory of a
    /// directory as it listed it and hold them all until each was visited, so a wide tree ran the
    /// process out of descriptors - and the old copier's own error handling dropped those subtrees
    /// silently, which is an image missing files without a word. A directory is opened when it is
    /// taken off the stack instead, so only the ancestors of the current one are held.
    ///
    /// The bound is measured against this process's own limit, lowered for the test so a pass does
    /// not depend on the host's being generous.
    #[test]
    fn a_wide_tree_is_committed_whole_under_a_low_descriptor_limit() {
        let base = std::env::temp_dir().join(format!("kern-commitwide-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (root, out) = (base.join("root"), base.join("out"));
        const WIDTH: usize = 600;
        for i in 0..WIDTH {
            let d = root.join(format!("d{i}"));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("f"), format!("{i}")).unwrap();
        }
        let fd = dirfd(&root);

        // Lower this process's own soft limit to well under the width, and put it back afterwards.
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) },
            0,
            "getrlimit"
        );
        let restore = lim;
        let tight = libc::rlimit {
            rlim_cur: 256.min(lim.rlim_max),
            rlim_max: lim.rlim_max,
        };
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &tight) },
            0,
            "setrlimit"
        );
        let copied = copy_rootfs_snapshot(fd.as_fd(), &out, &std::collections::HashSet::new());
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &restore) };
        copied.expect("the copy runs under a low descriptor limit");

        let mut missing = Vec::new();
        for i in 0..WIDTH {
            let f = out.join(format!("d{i}/f"));
            if std::fs::read_to_string(&f).ok().as_deref() != Some(&i.to_string()) {
                missing.push(f);
            }
        }
        assert!(
            missing.is_empty(),
            "{} of {WIDTH} subtrees are missing from the image, first: {:?}",
            missing.len(),
            missing.first()
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod chown_tests {
    use super::*;

    #[test]
    fn chown_ids_resolve_as_docker_resolves_them() {
        let dir = std::env::temp_dir().join(format!("kern-chown-{}", std::process::id()));
        let base = dir.join("base");
        let top = dir.join("top");
        for d in [&base, &top] {
            assert!(std::fs::create_dir_all(d.join("etc")).is_ok());
        }
        // The base has `nobody`; a later layer (a RUN adduser) has `node` too. The chain is BASE
        // FIRST, so the later layer's file must win.
        let _ = std::fs::write(
            base.join("etc/passwd"),
            "root:x:0:0::/root:/bin/sh\nnobody:x:65534:65534::/:/sbin/nologin\n",
        );
        let _ = std::fs::write(base.join("etc/group"), "root:x:0:\nnogroup:x:65533:\n");
        let _ = std::fs::write(top.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\nnobody:x:65534:65534::/:/sbin/nologin\nnode:x:1500:1500::/home/node:/bin/sh\n");
        let fresh = dir.join("fresh");
        let _ = std::fs::create_dir_all(&fresh);
        let chain = vec![
            base.to_string_lossy().into_owned(),
            top.to_string_lossy().into_owned(),
        ];
        let r = |spec: &str| resolve_chown(spec, &fresh, &chain).ok();
        assert_eq!(r("1000:1000"), Some((1000, 1000)));
        assert_eq!(r("1000"), Some((1000, 1000)), "no group: the uid's number");
        assert_eq!(
            r("nobody"),
            Some((65534, 65534)),
            "no group: the uid's number, not a lookup"
        );
        assert_eq!(r("nobody:nogroup"), Some((65534, 65533)));
        assert_eq!(r("node:1500"), Some((1500, 1500)), "a later layer's user");
        assert_eq!(r("0:0"), Some((0, 0)));
        assert_eq!(r("nosuchuser"), None);
        assert_eq!(r("node:nosuchgroup"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_the_ownership_notices_of_cp_are_dropped() {
        assert!(is_ownership_notice(
            "cp: can't preserve ownership of '/x/package.json': Operation not permitted"
        ));
        assert!(is_ownership_notice(
            "cp: failed to preserve ownership for '/x': Operation not permitted"
        ));
        assert!(!is_ownership_notice(
            "cp: can't create '/x/y': No space left on device"
        ));
        assert!(!is_ownership_notice(
            "cp: cannot stat 'a': No such file or directory"
        ));
    }
}

#[cfg(test)]
mod scratch_owner_tests {
    use super::owned_by_caller;

    #[test]
    fn a_runtime_dir_is_ours_only_when_this_user_owns_it() {
        let mine = std::env::temp_dir().join(format!("kern-own-{}", std::process::id()));
        assert!(std::fs::create_dir_all(&mine).is_ok());
        assert!(owned_by_caller(&mine));
        let _ = std::fs::remove_dir_all(&mine);
        // `/` is root's: for anyone else it is the shared-directory case WSLg's runtime dir is.
        // SAFETY: getuid takes no arguments.
        if unsafe { libc::getuid() } != 0 {
            assert!(!owned_by_caller(std::path::Path::new("/")));
        }
        assert!(!owned_by_caller(std::path::Path::new(
            "/no/such/dir/at/all"
        )));
    }
}
