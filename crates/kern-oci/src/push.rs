//! OCI image push (registry v2) - the dual of [`crate::pull`]. Takes a local rootfs directory + its
//! image config and publishes it to a registry as a single-layer OCI image.
//!
//! The flow (standard registry-v2 blob upload + manifest PUT):
//!  1. `tar` the rootfs → gzip → the layer blob; sha256 of the compressed blob = its digest, sha256 of
//!     the uncompressed tar = the `diff_id` for the config's `rootfs.diff_ids`.
//!  2. Build the OCI image config JSON (entrypoint/cmd/env/… from the local `.image` sidecar) → its
//!     sha256 is the config digest.
//!  3. For each blob: `POST /v2/<repo>/blobs/uploads/` → follow the `Location` → `PUT ?digest=…` the
//!     bytes. Skip the upload if the registry already has the blob (`HEAD /blobs/<digest>` = 200).
//!  4. `PUT /v2/<repo>/manifests/<tag>` with the manifest JSON.
//!
//! Auth is the same challenge dance as pull but with a WRITE scope
//! (`repository:<repo>:push,pull`) - see [`crate::pull::discover_auth_scoped`]. Credentials travel
//! off-argv (via curl `-K` STDIN) exactly as on the pull path; a push to a private repo needs `kern
//! login` first. All requests are HTTPS-pinned (`TLS_PIN`).

use crate::pull::{
    curl_authed, discover_auth_scoped, is_loopback_registry, parse_ref, reg_base, Auth, TLS_PIN,
};
use crate::OciError;
use std::path::Path;
use std::process::Command;

/// The gzip'd-tar media type for an OCI/Docker layer, and the config media type. We publish a v2
/// schema-2 (Docker) manifest - the format every registry accepts and `docker pull` understands.
const LAYER_MT: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";
const CONFIG_MT: &str = "application/vnd.docker.container.image.v1+json";
const MANIFEST_MT: &str = "application/vnd.docker.distribution.manifest.v2+json";
/// The list of a multi-platform image's manifests, in the schema its manifests are written in.
const INDEX_MT: &str = "application/vnd.docker.distribution.manifest.list.v2+json";

/// Publish the rootfs at `rootfs` (with runtime `config`) to `image` (`[registry/]repo[:tag]`).
/// `work` is a scratch dir for the layer blob (caller creates + cleans it); `ids` maps the tree's
/// owners to the box's (see [`crate::ExportIds`]).
pub fn push(
    image: &str,
    rootfs: &Path,
    config: &crate::ImageConfig,
    work: &Path,
    ids: &crate::ExportIds,
) -> Result<(), OciError> {
    push_inner(image, rootfs, config, work, ids, false).map(|_| ())
}

/// Push one image's blobs and manifest WITHOUT moving its tag: the manifest is put under its own
/// digest. One variant of a multi-platform image, which [`push_index`] then names under the tag.
pub fn push_by_digest(
    image: &str,
    rootfs: &Path,
    config: &crate::ImageConfig,
    work: &Path,
    ids: &crate::ExportIds,
) -> Result<PushedManifest, OciError> {
    push_inner(image, rootfs, config, work, ids, true)
}

/// Put a manifest list under `image`'s tag, naming the variants already pushed by digest: what
/// `docker buildx build --platform a,b --push` publishes, so a pull on either machine gets its own.
pub fn push_index(image: &str, manifests: &[PushedManifest]) -> Result<(), OciError> {
    let (registry, repo, reference) = parse_ref(image)?;
    let ep = Endpoint::for_registry(&registry);
    let auth = discover_auth_scoped(&registry, &repo, "push,pull")?;
    let index = build_index(manifests);
    kern_common::progress!(
        "→ pushing index {reference} ({} platforms)…",
        manifests.len()
    );
    put_manifest(&ep, &repo, &reference, &index, INDEX_MT, &auth)?;
    kern_common::progress!("✓ pushed {image}");
    Ok(())
}

/// The manifest list naming each pushed variant with its platform.
fn build_index(manifests: &[PushedManifest]) -> String {
    let entries: Vec<String> = manifests
        .iter()
        .map(|m| {
            format!(
                "{{\"mediaType\":{},\"size\":{},\"digest\":{},\"platform\":{{\"architecture\":{},\"os\":\"linux\"}}}}",
                json_str(MANIFEST_MT),
                m.size,
                json_str(&m.digest),
                json_str(&m.architecture)
            )
        })
        .collect();
    format!(
        "{{\"schemaVersion\":2,\"mediaType\":{},\"manifests\":[{}]}}",
        json_str(INDEX_MT),
        entries.join(",")
    )
}

fn push_inner(
    image: &str,
    rootfs: &Path,
    config: &crate::ImageConfig,
    work: &Path,
    ids: &crate::ExportIds,
    by_digest: bool,
) -> Result<PushedManifest, OciError> {
    let (registry, repo, reference) = parse_ref(image)?;
    // Loopback registries (localhost / 127.* / ::1) speak plain HTTP and are the common local-dev /
    // `registry:2` case - Docker treats loopback as insecure-OK by default, and so do we: over the
    // loopback interface there's no MITM to pin against. Everything else stays HTTPS-pinned.
    let ep = Endpoint::for_registry(&registry);
    // WRITE-scoped auth. A push to a private repo needs `kern login`; anonymous push is refused by the
    // registry with a clear 401/403 that we surface. (Loopback dev registries are usually open.)
    let auth = discover_auth_scoped(&registry, &repo, "push,pull")?;

    kern_common::progress!("→ packing rootfs into a layer…");
    let (layer_path, layer_digest, diff_id, layer_size) = pack_layer(rootfs, work, ids)?;

    // Build the config JSON and its digest.
    let config_json = build_config_json(config, &diff_id);
    let config_path = work.join("config.json");
    std::fs::write(&config_path, &config_json)
        .map_err(|e| OciError::Extract(format!("write config: {e}")))?;
    let config_digest = sha256_file(&config_path)?;
    let config_size = config_json.len() as u64;

    // Upload the two blobs (layer, config) - skip any the registry already has.
    kern_common::progress!(
        "→ uploading layer ({})…",
        kern_common::fmt_bytes(layer_size)
    );
    upload_blob(&ep, &repo, &layer_digest, &layer_path, &auth)?;
    kern_common::progress!("→ uploading config…");
    upload_blob(&ep, &repo, &config_digest, &config_path, &auth)?;

    // Build + PUT the manifest: under the tag, or under its own digest for one variant of an index.
    let manifest = build_manifest(&config_digest, config_size, &layer_digest, layer_size);
    let manifest_path = work.join("manifest.json");
    std::fs::write(&manifest_path, &manifest)
        .map_err(|e| OciError::Extract(format!("write manifest: {e}")))?;
    let manifest_digest = sha256_file(&manifest_path)?;
    let put_ref = if by_digest {
        manifest_digest.clone()
    } else {
        reference
    };
    kern_common::progress!("→ pushing manifest {put_ref}…");
    put_manifest(&ep, &repo, &put_ref, &manifest, MANIFEST_MT, &auth)?;

    if !by_digest {
        kern_common::progress!("✓ pushed {image}");
    }
    Ok(PushedManifest {
        digest: manifest_digest,
        size: manifest.len() as u64,
        architecture: config
            .architecture
            .clone()
            .unwrap_or_else(|| crate::Platform::host().as_oci_arch().to_string()),
    })
}

/// A registry endpoint: its base URL scheme and whether to HTTPS-pin. Loopback → `http://` + no pin
/// (local-dev registries; safe over loopback). Everything else → `https://` + `TLS_PIN`.
struct Endpoint {
    base: String, // e.g. "https://ghcr.io" or "http://localhost:5000"
    pin: bool,
}

impl Endpoint {
    fn for_registry(registry: &str) -> Self {
        // Shared loopback rule with the pull path (`is_loopback_registry`/`reg_base`) - one source of
        // truth so push and pull can't disagree on which registries are insecure-OK.
        Endpoint {
            base: reg_base(registry),
            pin: !is_loopback_registry(registry),
        }
    }
    /// The TLS-pin curl args for this endpoint (empty when talking plain HTTP to loopback).
    fn pin_args(&self) -> &'static [&'static str] {
        if self.pin {
            TLS_PIN
        } else {
            &[]
        }
    }

    /// This endpoint's authority as curl would dial it - host **and port** (no scheme/userinfo),
    /// lowercased. We compare host+port (not host alone) so a compromised registry can't bounce the
    /// upload to a DIFFERENT PORT on the same host (a distinct service, e.g. an internal admin port).
    fn authority(&self) -> String {
        authority_no_userinfo(authority_of(&self.base))
    }

    /// Vet a registry-supplied upload `Location` before we PUT the blob (with credentials) to it.
    ///
    /// SECURITY (CVE-2020-15157 class): the registry is untrusted and may answer the upload POST with
    /// an ABSOLUTE `Location: https://evil.com/…`. `curl_authed` unconditionally attaches the bearer
    /// token (or the long-lived `kern login` basic creds) - so following a cross-host Location would
    /// exfiltrate the credentials AND the private layer bytes to an attacker-chosen host. We therefore
    /// require an absolute Location to have the SAME host as the registry (a cross-host CDN upload is
    /// not worth leaking creds for); a relative Location is resolved against our own base and is always
    /// same-host. On a plain-HTTP loopback endpoint we additionally reject an absolute `http://` host
    /// that isn't the loopback base itself (blocks a `http://169.254.169.254/…` SSRF from a local reg).
    fn resolve_upload_location(&self, location: &str) -> Result<String, OciError> {
        if !location.starts_with("http://") && !location.starts_with("https://") {
            // Relative → same host by construction.
            return Ok(format!("{}{location}", self.base));
        }
        let loc_auth = authority_no_userinfo(authority_of(location));
        if loc_auth != self.authority() || loc_auth.is_empty() {
            return Err(OciError::Registry(format!(
                "registry redirected the blob upload to a different host ('{loc_auth}' != '{}') - \
                 refusing to send credentials off-registry",
                self.authority()
            )));
        }
        // Same host, but a pinned (HTTPS) endpoint must not be downgraded to http:// by the Location.
        if self.pin && location.starts_with("http://") {
            return Err(OciError::Registry(
                "registry redirected an HTTPS upload to plain http:// - refusing".into(),
            ));
        }
        Ok(location.to_string())
    }
}

/// A URL authority with any `userinfo@` dropped and lowercased, KEEPING the `:port` (curl dials the
/// host after the LAST `@`, so `trusted@evil.com` connects to `evil.com`). Used to compare a
/// registry-supplied Location against our endpoint by host+port.
fn authority_no_userinfo(authority: &str) -> String {
    authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .to_ascii_lowercase()
}

/// The bare authority of a URL: drop a leading `scheme://`, then keep only the part before the first
/// `/`, `?` or `#` (so the caller sees `host[:port]`, not the path). Feeding the path in would make
/// `https://ghcr.io/upload` look like the host `ghcr.io/upload` and never match.
fn authority_of(url: &str) -> &str {
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme)
}

/// What a push of one image left at the registry: its manifest, by digest and size, and the
/// platform it is for. An index lists these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedManifest {
    pub digest: String,
    pub size: u64,
    pub architecture: String,
}

/// `tar` the rootfs and gzip it into `work/layer.tar.gz`. Returns `(path, "sha256:<compressed>",
/// "sha256:<uncompressed diff_id>", compressed_size)`. Uses the system `tar`/`gzip` (like the pull
/// path) - no in-process tar dependency.
fn pack_layer(
    rootfs: &Path,
    work: &Path,
    ids: &crate::ExportIds,
) -> Result<(std::path::PathBuf, String, String, u64), OciError> {
    let tar_path = work.join("layer.tar");
    // OWNERS AS THE BOX SEES THEM, as docker's layers record them: the shared packer writes each
    // member's owner and group in the box's ids, keeps a setuid/setgid bit wherever that owner is one
    // the box can name (an id outside the map would otherwise become someone it never was), and
    // carries a file capability as a v2 one (see `normalize_for_export`).
    crate::archive::tar_rootfs_as_the_box_sees_it(rootfs, &tar_path, ids)?;
    let diff_id = sha256_file(&tar_path)?; // uncompressed digest = diff_id

    // gzip the tar → layer.tar.gz.
    let gz_path = work.join("layer.tar.gz");
    let ok = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "gzip -n -c -- {} > {}",
            shell_quote(&tar_path.to_string_lossy()),
            shell_quote(&gz_path.to_string_lossy())
        ))
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        return Err(OciError::Extract("gzip of layer failed".into()));
    }
    let _ = std::fs::remove_file(&tar_path); // the compressed blob is what we upload
    let digest = sha256_file(&gz_path)?;
    let size = std::fs::metadata(&gz_path).map(|m| m.len()).unwrap_or(0);
    Ok((gz_path, digest, diff_id, size))
}

/// `sha256:<hex>` of a file, via `sha256sum` (coreutils). Errs if the tool is missing or fails.
pub fn sha256_file(path: &Path) -> Result<String, OciError> {
    // On stdin for the reason `verify_digest` gives: with the file as an argument, a backslash in its
    // path makes `sha256sum` start the line with `\` and the parse below reject a correct hash.
    let input = std::fs::File::open(path)
        .map_err(|e| OciError::Extract(format!("sha256sum: open {}: {e}", path.display())))?;
    let out = Command::new("sha256sum")
        .stdin(input)
        .output()
        .map_err(|e| OciError::Extract(format!("sha256sum: {e}")))?;
    if !out.status.success() {
        return Err(OciError::Extract("sha256sum failed".into()));
    }
    let hex = String::from_utf8_lossy(&out.stdout);
    let hex = hex.split_whitespace().next().unwrap_or("");
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OciError::Extract(
            "sha256sum gave an unexpected digest".into(),
        ));
    }
    Ok(format!("sha256:{hex}"))
}

/// The created_by of the one layer kern writes: the image's whole filesystem.
pub(crate) const FLAT_LAYER_STEP: &str = "kern: the image's filesystem as one layer";

/// Build the OCI/Docker image config JSON from the image's own config: `rootfs.diff_ids` (the one
/// layer's uncompressed digest), the runtime fields, the labels, the exposed ports, the stop signal,
/// the healthcheck and the history. JSON is emitted by hand (no serde), matching the
/// dependency-free posture of the rest of kern-oci.
///
/// ⛔ EVERY FIELD KERN KEEPS, not a subset: MEASURED, `kern save` of an image with `LABEL`,
/// `EXPOSE`, `STOPSIGNAL` and `HEALTHCHECK` loaded back (in kern and in `docker load`) with none of
/// them, and `kern push` published the same reduced config, because this wrote from a second,
/// smaller copy of the config struct.
pub(crate) fn build_config_json(cfg: &crate::ImageConfig, diff_id: &str) -> String {
    let arr = |xs: &[String]| {
        let items: Vec<String> = xs.iter().map(|s| json_str(s)).collect();
        format!("[{}]", items.join(","))
    };
    let mut config_fields = Vec::new();
    if !cfg.env.is_empty() {
        config_fields.push(format!("\"Env\":{}", arr(&cfg.env)));
    }
    if !cfg.entrypoint.is_empty() {
        config_fields.push(format!("\"Entrypoint\":{}", arr(&cfg.entrypoint)));
    }
    if !cfg.cmd.is_empty() {
        config_fields.push(format!("\"Cmd\":{}", arr(&cfg.cmd)));
    }
    if let Some(w) = &cfg.workdir {
        config_fields.push(format!("\"WorkingDir\":{}", json_str(w)));
    }
    if let Some(u) = &cfg.user {
        config_fields.push(format!("\"User\":{}", json_str(u)));
    }
    if !cfg.exposed_ports.is_empty() {
        let ports: Vec<String> = cfg
            .exposed_ports
            .iter()
            .map(|(p, udp)| {
                format!(
                    "{}:{{}}",
                    json_str(&format!("{p}/{}", if *udp { "udp" } else { "tcp" }))
                )
            })
            .collect();
        config_fields.push(format!("\"ExposedPorts\":{{{}}}", ports.join(",")));
    }
    // `VOLUME`, so a saved or pushed image declares what it was pulled or built declaring.
    let volumes: Vec<String> = cfg
        .volumes
        .iter()
        .filter(|v| crate::pull::volume_path_is_valid(v))
        .map(|v| format!("{}:{{}}", json_str(v)))
        .collect();
    if !volumes.is_empty() {
        config_fields.push(format!("\"Volumes\":{{{}}}", volumes.join(",")));
    }
    if let Some(sig) = &cfg.stop_signal {
        config_fields.push(format!("\"StopSignal\":{}", json_str(sig)));
    }
    if !cfg.labels.is_empty() {
        let labels: Vec<String> = cfg
            .labels
            .iter()
            .map(|l| {
                let (k, v) = l.split_once('=').unwrap_or((l.as_str(), ""));
                format!("{}:{}", json_str(k), json_str(v))
            })
            .collect();
        config_fields.push(format!("\"Labels\":{{{}}}", labels.join(",")));
    }
    if let Some(h) = &cfg.healthcheck {
        let mut f = vec![format!("\"Test\":{}", arr(&h.test))];
        for (k, v) in [
            ("Interval", h.interval_ns),
            ("Timeout", h.timeout_ns),
            ("StartPeriod", h.start_period_ns),
            ("StartInterval", h.start_interval_ns),
        ] {
            if let Some(v) = v {
                f.push(format!("\"{k}\":{v}"));
            }
        }
        if let Some(r) = h.retries {
            f.push(format!("\"Retries\":{r}"));
        }
        config_fields.push(format!("\"Healthcheck\":{{{}}}", f.join(",")));
    }
    // THE IMAGE'S STEPS, THEN ITS ONE LAYER. kern writes the filesystem as one layer, so each step
    // the image declares is kept as metadata (`empty_layer`) and the one entry that made a layer is
    // the last: buildah counts the non-empty entries against the layers, MEASURED, `podman build` of
    // `FROM <an image kern saved>` failed with "history lists 0 non-empty layers, but we have 1
    // layers on disk". A step that is already that one layer (an image kern saved, loaded back) is
    // not listed twice. No `created` on it, which keeps the config, and so the image digest, the
    // same for the same image.
    let mut history: Vec<String> = cfg
        .history
        .iter()
        .filter(|h| h.created_by != FLAT_LAYER_STEP)
        .map(|h| {
            let mut f = Vec::new();
            if let Some(c) = &h.created {
                f.push(format!("\"created\":{}", json_str(c)));
            }
            f.push(format!("\"created_by\":{}", json_str(&h.created_by)));
            if let Some(c) = &h.comment {
                f.push(format!("\"comment\":{}", json_str(c)));
            }
            f.push("\"empty_layer\":true".to_string());
            format!("{{{}}}", f.join(","))
        })
        .collect();
    history.push(format!("{{\"created_by\":{}}}", json_str(FLAT_LAYER_STEP)));
    format!(
        "{{\"architecture\":{},\"os\":\"linux\",\"config\":{{{}}},\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[{}]}},\"history\":[{}]}}",
        json_str(
            cfg.architecture
                .as_deref()
                .unwrap_or(crate::Platform::host().as_oci_arch())
        ),
        config_fields.join(","),
        json_str(diff_id),
        history.join(",")
    )
}

/// Build the schema-2 manifest referencing the config + the single layer.
fn build_manifest(
    config_digest: &str,
    config_size: u64,
    layer_digest: &str,
    layer_size: u64,
) -> String {
    format!(
        "{{\"schemaVersion\":2,\"mediaType\":{mm},\
         \"config\":{{\"mediaType\":{cm},\"size\":{cs},\"digest\":{cd}}},\
         \"layers\":[{{\"mediaType\":{lm},\"size\":{ls},\"digest\":{ld}}}]}}",
        mm = json_str(MANIFEST_MT),
        cm = json_str(CONFIG_MT),
        cs = config_size,
        cd = json_str(config_digest),
        lm = json_str(LAYER_MT),
        ls = layer_size,
        ld = json_str(layer_digest),
    )
}

/// How long one blob's PUT may take: ended when it STALLS, not when it is slow.
///
/// It was `--max-time 600`, a speed requirement: a layer must move at size/600 bytes a second or the
/// push fails however well it is going. MEASURED 10/12: a browser image (one layer of about 300 MB
/// compressed) over a home uplink measured at 0.41 MB/s failed twice, each time after exactly 600 s
/// with curl's "Operation timed out ... with 0 bytes received" (the response, which never came).
/// The pull had the same bound and lost it for the same reason (see `pull::BLOB_MAX_SECONDS`).
///
/// Under 1 KiB/s for 120 s ends it with curl's exit 28. 120 and not the pull's 30: after its last
/// byte the registry hashes the whole blob before it answers, and those seconds move nothing. The
/// pull's six hours bound one that keeps moving for ever. No `--retry`: a refused PUT spends its upload
/// session, so a retry would be refused too; the push fails with curl's message, as before.
const BLOB_PUT_BOUNDS: [&str; 6] = [
    "--speed-limit",
    "1024",
    "--speed-time",
    "120",
    "--max-time",
    crate::pull::BLOB_MAX_SECONDS,
];

/// Upload one blob unless the registry already has it. Registry-v2 monolithic upload:
///   HEAD /blobs/<digest> - 200 → skip.
///   POST /blobs/uploads/ - 202 with a `Location` upload URL.
///   PUT  <location>?digest=<digest> - the bytes.
fn upload_blob(
    ep: &Endpoint,
    repo: &str,
    digest: &str,
    file: &Path,
    auth: &Auth,
) -> Result<(), OciError> {
    // Already present?
    let head_url = format!("{}/v2/{repo}/blobs/{digest}", ep.base);
    let mut head = vec!["-sS", "-o", "/dev/null", "-w", "%{http_code}", "-I"];
    head.extend_from_slice(ep.pin_args());
    head.extend_from_slice(&["--connect-timeout", "10", "--max-time", "60"]);
    if let Ok(code) = curl_authed(&head, &head_url, auth) {
        if String::from_utf8_lossy(&code).trim() == "200" {
            kern_common::progress!("  blob {} already present - skipped", short(digest));
            return Ok(());
        }
    }

    // Start an upload session → capture the Location.
    let start_url = format!("{}/v2/{repo}/blobs/uploads/", ep.base);
    let mut start = vec!["-sS", "-o", "/dev/null", "-D", "-", "-X", "POST"];
    start.extend_from_slice(ep.pin_args());
    start.extend_from_slice(&["--connect-timeout", "10", "--max-time", "120"]);
    let headers = curl_authed(&start, &start_url, auth)?;
    let location = location_header(&String::from_utf8_lossy(&headers)).ok_or_else(|| {
        OciError::Registry(format!(
            "registry did not return an upload location for {repo} (push denied? try `kern login`)"
        ))
    })?;
    // The Location may be relative to the registry host, or an absolute URL. Vet it before we PUT the
    // blob WITH CREDENTIALS: an absolute cross-host Location would leak the token/password (and the
    // layer) to an attacker-chosen host (CVE-2020-15157 class). See `resolve_upload_location`.
    let location = ep.resolve_upload_location(&location)?;
    let sep = if location.contains('?') { '&' } else { '?' };
    let put_url = format!("{location}{sep}digest={digest}");

    // PUT the bytes with the digest - the monolithic completion.
    let mut put = vec![
        "-sS",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "-X",
        "PUT",
        "-H",
        "Content-Type: application/octet-stream",
        "--data-binary",
    ];
    let at = format!("@{}", file.to_string_lossy());
    put.push(&at);
    put.extend_from_slice(ep.pin_args());
    put.extend_from_slice(&["--connect-timeout", "10"]);
    put.extend_from_slice(&BLOB_PUT_BOUNDS);
    let code = curl_authed(&put, &put_url, auth)?;
    let code = String::from_utf8_lossy(&code);
    let code = code.trim();
    if code != "201" && code != "202" {
        return Err(OciError::Registry(format!(
            "blob upload for {} failed (HTTP {code})",
            short(digest)
        )));
    }
    Ok(())
}

/// PUT the manifest under `reference` (a tag). 201 = created.
fn put_manifest(
    ep: &Endpoint,
    repo: &str,
    reference: &str,
    manifest: &str,
    media_type: &str,
    auth: &Auth,
) -> Result<(), OciError> {
    let url = format!("{}/v2/{repo}/manifests/{reference}", ep.base);
    let ct = format!("Content-Type: {media_type}");
    let mut put = vec![
        "-sS",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "-X",
        "PUT",
        "-H",
        &ct,
        "--data-binary",
        manifest,
    ];
    put.extend_from_slice(ep.pin_args());
    put.extend_from_slice(&["--connect-timeout", "10", "--max-time", "120"]);
    let code = curl_authed(&put, &url, auth)?;
    let code = String::from_utf8_lossy(&code);
    let code = code.trim();
    if code != "201" && code != "202" {
        return Err(OciError::Registry(format!(
            "manifest push failed (HTTP {code}) - is the repo writable, and are you logged in?"
        )));
    }
    Ok(())
}

/// First `Location:` header value (case-insensitive) from a raw header block.
fn location_header(headers: &str) -> Option<String> {
    headers
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("location:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Minimal JSON string encoder (escapes `"`, `\`, control chars) - the values here are image refs,
/// env vars, and paths; no need for a serde dependency.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Shell-quote a path for the one `sh -c` we use (gzip redirection). Single-quote and escape any
/// embedded single quote - a cache path never contains one in practice, but be correct anyway.
pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The short 12-hex form of a `sha256:<hex>` digest, for messages.
fn short(digest: &str) -> String {
    digest
        .strip_prefix("sha256:")
        .map(|h| h[..h.len().min(12)].to_string())
        .unwrap_or_else(|| digest.to_string())
}

#[cfg(test)]
mod tests {

    /// A blob PUT is ended by a stall, not by its length: no ten-minute total, a speed floor with a
    /// window longer than a registry's hash of the blob, and the pull's own bound. See
    /// `BLOB_PUT_BOUNDS`.
    #[test]
    fn a_blob_put_ends_on_a_stall_not_on_ten_minutes() {
        let b = super::BLOB_PUT_BOUNDS;
        let after = |k: &str| b.iter().position(|a| *a == k).map(|i| b[i + 1]);
        assert_eq!(after("--speed-limit"), Some("1024"));
        assert_eq!(after("--speed-time"), Some("120"));
        assert_eq!(after("--max-time"), Some(crate::pull::BLOB_MAX_SECONDS));
        assert!(!b.contains(&"600"));
        assert!(!b.contains(&"--retry"));
    }

    /// `sha256_file` under a path with a backslash returns the hash, not `\<hash>` refused as
    /// malformed. The reason is the one `verify_digest` documents; this is the push side of it.
    #[test]
    fn sha256_file_under_a_path_with_a_backslash_is_the_real_hash() {
        let d = std::env::temp_dir().join(format!("kern-push-bs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let dir = d.join("back\\slash");
        std::fs::create_dir_all(&dir).expect("dir");
        let f = dir.join("layer.tar");
        std::fs::write(&f, b"x\n").expect("file");
        assert_eq!(
            super::sha256_file(&f).expect("hashes"),
            "sha256:73cb3858a687a8494ca3323053016282f3dad39d42cf62ca4e79dda2aac7d9ac"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
    use super::*;

    #[test]
    fn json_str_escapes() {
        assert_eq!(json_str("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(json_str("x\ny"), "\"x\\ny\"");
    }

    #[test]
    fn a_manifest_list_names_each_platform_by_digest() {
        let list = build_index(&[
            PushedManifest {
                digest: "sha256:aa".into(),
                size: 10,
                architecture: "amd64".into(),
            },
            PushedManifest {
                digest: "sha256:bb".into(),
                size: 11,
                architecture: "arm64".into(),
            },
        ]);
        assert!(list.starts_with(&format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"{INDEX_MT}\""
        )));
        for want in [
            "\"digest\":\"sha256:aa\"",
            "\"size\":10",
            "\"platform\":{\"architecture\":\"amd64\",\"os\":\"linux\"}",
            "\"digest\":\"sha256:bb\"",
            "\"platform\":{\"architecture\":\"arm64\",\"os\":\"linux\"}",
        ] {
            assert!(list.contains(want), "{want} in {list}");
        }
    }

    #[test]
    fn manifest_shape_is_valid_schema2() {
        let m = build_manifest("sha256:cc", 12, "sha256:ll", 34);
        assert!(m.contains("\"schemaVersion\":2"));
        assert!(m.contains("\"digest\":\"sha256:cc\""));
        assert!(m.contains("\"digest\":\"sha256:ll\""));
        assert!(m.contains("\"size\":12"));
        assert!(m.contains("\"size\":34"));
    }

    #[test]
    fn config_json_has_diff_id_and_fields() {
        let cfg = crate::ImageConfig {
            entrypoint: vec!["/bin/app".into()],
            cmd: vec!["--serve".into()],
            env: vec!["K=v".into()],
            workdir: Some("/srv".into()),
            user: None,
            architecture: Some("arm64".into()),
            ..Default::default()
        };
        let j = build_config_json(&cfg, "sha256:dd");
        // The image's own architecture, whatever machine publishes it.
        assert!(j.contains("\"architecture\":\"arm64\""), "{j}");
        let host = build_config_json(&crate::ImageConfig::default(), "sha256:dd");
        assert!(host.contains(&format!(
            "\"architecture\":\"{}\"",
            crate::Platform::host().as_oci_arch()
        )));
        assert!(j.contains("\"diff_ids\":[\"sha256:dd\"]"));
        assert!(j.contains("\"Entrypoint\":[\"/bin/app\"]"));
        assert!(j.contains("\"WorkingDir\":\"/srv\""));
        assert!(!j.contains("\"User\"")); // None → omitted

        // One non-empty history entry per layer, or buildah refuses the image as a base.
        assert_eq!(j.matches("\"created_by\"").count(), 1, "{j}");
        assert!(!j.contains("empty_layer"), "{j}");
    }

    /// What the image keeps goes out whole and reads back the same through the pull parser: labels,
    /// ports, stop signal, healthcheck, and the history as metadata steps under the one layer, a
    /// layer step from an earlier save not listed twice.
    #[test]
    fn config_json_round_trips_through_the_parser() {
        let step = |by: &str, empty: bool| crate::HistoryEntry {
            created: Some("2025-01-02T03:04:05Z".into()),
            created_by: by.into(),
            comment: Some("buildkit.dockerfile.v0".into()),
            empty_layer: empty,
            layer_size: None,
        };
        let cfg = crate::ImageConfig {
            cmd: vec!["nginx".into()],
            exposed_ports: vec![(8080, false), (53, true)],
            volumes: vec!["/var/lib/postgresql/data".into(), "/cache".into()],
            stop_signal: Some("SIGQUIT".into()),
            labels: vec!["org.opencontainers.image.version=1.2".into(), "bare".into()],
            healthcheck: Some(crate::ImageHealthcheck {
                test: vec!["CMD-SHELL".into(), "true".into()],
                interval_ns: Some(5_000_000_000),
                timeout_ns: None,
                start_period_ns: None,
                start_interval_ns: Some(1_000_000_000),
                retries: Some(3),
            }),
            history: vec![
                step("ADD rootfs.tar /", false),
                step("CMD [\"nginx\"]", true),
                crate::HistoryEntry {
                    created_by: FLAT_LAYER_STEP.into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let j = build_config_json(&cfg, "sha256:dd");
        let back = crate::pull::parse_image_config(&j);
        assert_eq!(back.exposed_ports, cfg.exposed_ports, "{j}");
        assert_eq!(
            back.volumes, cfg.volumes,
            "a saved image declares its VOLUMEs: {j}"
        );
        assert_eq!(back.stop_signal, cfg.stop_signal);
        assert_eq!(
            back.labels,
            vec![
                "org.opencontainers.image.version=1.2".to_string(),
                "bare=".to_string()
            ]
        );
        assert_eq!(back.healthcheck, cfg.healthcheck);
        let by: Vec<(&str, bool)> = back
            .history
            .iter()
            .map(|h| (h.created_by.as_str(), h.empty_layer))
            .collect();
        assert_eq!(
            by,
            vec![
                ("ADD rootfs.tar /", true),
                ("CMD [\"nginx\"]", true),
                (FLAT_LAYER_STEP, false)
            ]
        );
        assert_eq!(
            back.history[0].created.as_deref(),
            Some("2025-01-02T03:04:05Z")
        );
        assert_eq!(
            back.history[0].comment.as_deref(),
            Some("buildkit.dockerfile.v0")
        );
    }

    #[test]
    fn location_header_case_insensitive() {
        let h = "HTTP/1.1 202\r\nLocation: /v2/x/blobs/uploads/abc\r\n\r\n";
        assert_eq!(
            location_header(h).as_deref(),
            Some("/v2/x/blobs/uploads/abc")
        );
        assert_eq!(location_header("no header here"), None);
    }

    #[test]
    fn short_digest() {
        assert_eq!(short("sha256:0123456789abcdef00"), "0123456789ab");
    }

    #[test]
    fn upload_location_rejects_cross_host_redirect() {
        // CVE-2020-15157 class: a compromised registry returns an absolute Location on another host.
        // Following it would send the bearer token / basic creds + the layer to the attacker.
        let ep = Endpoint {
            base: "https://ghcr.io".into(),
            pin: true,
        };
        // Same host (relative) → resolved against our base.
        assert_eq!(
            ep.resolve_upload_location("/v2/x/blobs/uploads/abc")
                .unwrap(),
            "https://ghcr.io/v2/x/blobs/uploads/abc"
        );
        // Same host (absolute) → allowed verbatim.
        assert_eq!(
            ep.resolve_upload_location("https://ghcr.io/upload/abc")
                .unwrap(),
            "https://ghcr.io/upload/abc"
        );
        // Cross host → refused.
        assert!(ep
            .resolve_upload_location("https://evil.com/collect")
            .is_err());
        // Userinfo trick: curl dials the host after the LAST '@' → evil.com → refused.
        assert!(ep
            .resolve_upload_location("https://ghcr.io@evil.com/collect")
            .is_err());
        // HTTPS→http downgrade on the same host → refused (don't drop TLS mid-upload).
        assert!(ep.resolve_upload_location("http://ghcr.io/upload").is_err());
        // Uppercase host → allowed (DNS is case-insensitive; curl dials the same host).
        assert!(ep.resolve_upload_location("https://GHCR.IO/up").is_ok());
    }

    #[test]
    fn upload_location_is_port_aware() {
        // A compromised registry must not be able to bounce the upload to a DIFFERENT PORT on the same
        // host - that's a distinct service (e.g. an internal admin API) and the creds would still leak.
        let ep = Endpoint {
            base: "https://reg.example.com:5000".into(),
            pin: true,
        };
        // Same host:port → ok.
        assert!(ep
            .resolve_upload_location("https://reg.example.com:5000/up")
            .is_ok());
        // Same host, DIFFERENT port → refused.
        assert!(ep
            .resolve_upload_location("https://reg.example.com:9999/up")
            .is_err());
        // Same host, no port on the Location while the base has one → refused (5000 != <none>).
        assert!(ep
            .resolve_upload_location("https://reg.example.com/up")
            .is_err());
    }

    #[test]
    fn upload_location_loopback_blocks_ssrf() {
        // A plain-HTTP loopback dev registry must not be able to bounce the upload to an internal
        // metadata endpoint via an absolute http:// Location.
        let ep = Endpoint {
            base: "http://localhost:5000".into(),
            pin: false,
        };
        assert_eq!(
            ep.resolve_upload_location("/v2/x/uploads/abc").unwrap(),
            "http://localhost:5000/v2/x/uploads/abc"
        );
        // 169.254.169.254 (cloud metadata) is a different host → refused.
        assert!(ep
            .resolve_upload_location("http://169.254.169.254/latest/meta-data/")
            .is_err());
    }
}
