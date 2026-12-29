//! OCI image handling for kern: pull, layer extraction, whiteout application, and Hub search.

// NOT AUDITED for the process-global environment race that `clippy.toml` guards against, and
// exempted EXPLICITLY rather than by the lint quietly not applying. The reasoning, and the list of
// every exemption, is in `scripts/test-env-lock.py`. Remove this when this crate's tests are audited.
#![allow(clippy::disallowed_methods)]
mod archive;
mod json;
mod net;
mod pull;
mod push;
mod search;
pub use archive::{is_tar, load, save, save_many, unpack_added, Loaded, SaveItem};
pub use pull::{
    dir_mode, fetch_image_config, normalize_ref, pull, remote_config_digest,
    remote_config_digest_for, remote_digests_for, remote_record_for, salvage_layer_blobs,
    set_dir_mode, split_tag, valid_reference, verify_credentials, volume_path_is_valid, ExportIds,
    HealthTest, HistoryEntry, IdShift, ImageConfig, ImageHealthcheck, OciError, Platform,
    RemoteDigests, SetuidBits, DEFAULT_TAG, MAX_IMAGE_VOLUMES,
};
pub use push::{push, push_by_digest, push_index, sha256_file, PushedManifest};
pub use search::{search, SearchResult};

/// Fuzzing surface - **not** part of the public API (hidden from docs, no stability guarantee). It
/// exposes the pure functions that parse untrusted registry input so the `crates/fuzz/` harness can drive
/// them. See `crates/fuzz/README.md`.
#[doc(hidden)]
pub mod __fuzz {
    /// `parse_ref` for the reference fuzzer: normalizing a reference must never change the
    /// `(registry, repo, tag)` it resolves to, or kern would cache under one identity and download
    /// another.
    pub fn parse_ref_pub(image: &str) -> Result<(String, String, String), crate::OciError> {
        crate::pull::parse_ref(image)
    }

    /// Drive the registry-JSON string scanner over arbitrary input - it must never panic (e.g. on a
    /// non-UTF-8-boundary slice) no matter how malformed the bytes are.
    pub fn json_walk(s: &str) {
        use crate::json::*;
        let _ = matching_bracket(s, 0, b'{', b'}');
        let _ = array_after(s, "layers");
        let _ = object_after(s, "config");
        let _ = str_array_after(s, "diff_ids");
        let _ = split_objects(s);
        let _ = value_after_colon(s);
        let _ = first_str(s, "digest");
        let _ = all_str_values(s, "digest");
        let _ = u64_field(s, "size");
        let _ = bool_field(s, "ok");
    }

    /// The tar-member-path escape check: would extracting `p` escape the rootfs?
    pub fn unsafe_member_path(p: &str) -> bool {
        crate::pull::unsafe_member_path(p)
    }

    /// Drive the in-process tar-header vetter over arbitrary bytes - it parses untrusted, decompressed
    /// layer bytes at fixed offsets and must never panic (no OOB slice, no unbounded read) however
    /// malformed the input.
    pub fn tar_vet(data: &[u8]) {
        // The vetter is tar-flavour-INDEPENDENT (its verdict must not hinge on which `tar` the host
        // has - a security boundary can't trust an external tool's version), so one pass covers it.
        let _ = crate::pull::vet_tar_stream(&mut std::io::Cursor::new(data));
        // The device-stripping re-emitter shares the SAME untrusted corpus: it parses at the same fixed
        // offsets and must equally never panic (no OOB slice, no unbounded read / write). Its output is
        // re-vetted by the unchanged vetter before extraction, so a parsing slip fails closed downstream.
        let _ = crate::pull::directories_said(&mut std::io::Cursor::new(data));
        if let Some(first) = data.first_chunk() {
            let _ = crate::pull::is_tar_header(first);
        }
        let mut out: Vec<u8> = Vec::new();
        let _ = crate::pull::strip_device_members(&mut std::io::Cursor::new(data), &mut out);
    }
}

use std::path::PathBuf;

/// Returns `true` if every component of `dir` under `rootfs_dir` is a REAL directory (none is
/// a symlink).
///
/// A layer can plant `dir -> /host/path`; without this guard a merge or whiteout under `dir`
/// would resolve THROUGH the symlink and touch a host file (rootfs escape). A non-existent
/// component is safe (nothing to traverse).
///
/// This lexical (check-then-use) guard is sound because there is no concurrent writer to race
/// it: extraction is single-threaded (so an image's own layers can't race each other), and the
/// caller's cache/scratch dirs are created mode 0700 owned by the user, so no *other* local user
/// can swap a component for a symlink between the check and the operation.
pub fn whiteout_dir_symlink_free(rootfs_dir: &str, dir: &str) -> bool {
    if dir.is_empty() {
        return true;
    }
    let mut cur = PathBuf::from(rootfs_dir);
    for comp in dir.split('/').filter(|c| !c.is_empty()) {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return false,
            Ok(_) => {}
            Err(_) => return true, // doesn't exist yet - nothing to traverse/delete
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_dir_is_safe() {
        let base = format!("/tmp/.kern-oci-plain-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(format!("{base}/a/b")).unwrap();
        assert!(whiteout_dir_symlink_free(&base, "a/b"));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// SECURITY regression: a whiteout under a symlinked parent must NOT be followed.
    /// Fixture is synthetic, minimal, self-contained - no private paths, no real exploit
    /// payload (the audit gate from the launch standard).
    #[test]
    fn refuses_to_traverse_a_symlinked_parent() {
        let base = format!("/tmp/.kern-oci-sym-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&base);
        let victim = format!("{base}/victim");
        let rootfs = format!("{base}/rootfs");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(format!("{victim}/secret"), b"HOST-DO-NOT-DELETE").unwrap();
        std::fs::create_dir_all(&rootfs).unwrap();
        std::os::unix::fs::symlink(&victim, format!("{rootfs}/pwned")).unwrap();

        // The guard must report "unsafe" for a whiteout whose dir crosses the planted symlink.
        assert!(!whiteout_dir_symlink_free(&rootfs, "pwned"));
        assert!(
            std::path::Path::new(&format!("{victim}/secret")).exists(),
            "guard is the precondition for not deleting through the symlink"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
