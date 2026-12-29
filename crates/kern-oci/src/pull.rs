//! OCI image pull (registry v2) via `curl` + `tar`.
//!
//! Resolves an image reference, fetches a manifest (selecting this host's arch from a manifest
//! list / image index), downloads each layer blob, extracts it into a rootfs directory, and
//! applies OCI whiteouts - with the symlink-escape guard from [`crate::whiteout_dir_symlink_free`].
//!
//! Tooling: `curl` (TLS, auth, redirects) and GNU `tar` (gzip + traversal-safe extraction, no
//! `-P`). Authentication follows the standard registry-v2 `WWW-Authenticate` challenge, so any
//! compliant registry works (Docker Hub, GHCR, GitLab, quay, Harbor, self-hosted) - anonymously, or
//! with `kern login` credentials (sent off-argv). All requests are https-pinned.
//!
//! Hardening (adversarial images): every blob is verified to hash to its `sha256:` digest
//! ([`verify_digest`]) before use. Each layer is then vetted ([`check_layer_safe`]) by reading the
//! RAW tar headers IN-PROCESS (`gzip -dc` only decompresses) - name/prefix/linkname/typeflag at fixed
//! offsets, resolving GNU long-name/link and PAX overrides - so the escape decision (no absolute/`..`
//! path, no device node, no escaping hardlink target, a 2 GiB bomb cap, an entry-count cap) never
//! depends on parsing `tar -tv`'s locale-dependent, delimiter-desyncable text. The layer is then
//! extracted into an ISOLATED staging dir and merged into the rootfs with **no-follow** semantics
//! ([`merge_layer`]) - a symlink planted by an earlier layer can never be traversed by a later
//! layer's writes, so the cross-layer escape class is closed structurally, not by trusting tar.

use crate::json::{
    all_str_values, array_after, bool_field, first_str, object_after, split_objects,
    str_array_after, u64_field,
};
use crate::net::curl;
use crate::whiteout_dir_symlink_free;
use std::path::Path;
use std::process::{Command, Stdio};

const DEFAULT_REGISTRY: &str = "registry-1.docker.io";

/// Warn if the pull destination sits on a Windows-mounted filesystem. WSL2 exposes the Windows drives
/// (`/mnt/c`, `\\wsl$`) as a **9p** (`drvfs`) mount that can't represent Linux ownership, permissions,
/// or special files - so extracting an image there is slow and, for images that carry those (e.g.
/// `debian`), fails outright with an opaque "layer extraction failed". Turn that into an actionable
/// hint BEFORE the failure: pull into a real Linux filesystem instead (the WSL home / a Linux-side
/// cache). Simple images (alpine/busybox) still extract on 9p, so this warns rather than refuses.
/// Linux-only and a no-op on every native filesystem (9p never matches there).
fn warn_if_windows_mount(dest: &Path) {
    const V9FS_MAGIC: i64 = 0x0102_1997; // WSL2 drvfs / `\\wsl$` is a 9p mount
    if kern_common::fs_magic(dest) == Some(V9FS_MAGIC) {
        eprintln!(
            "kern: warning: pulling into a Windows-mounted path (WSL2 9p/drvfs) - slow, and it fails \
             for images carrying Linux ownership/permissions (e.g. debian). Pull into a Linux \
             filesystem instead: run from your WSL home directory, not a /mnt/<drive> path."
        );
    }
}

/// An OCI pull failure.
#[derive(Debug)]
pub enum OciError {
    /// The image reference could not be parsed.
    Ref(String),
    /// An external tool (`curl`/`tar`) failed.
    Tool(&'static str, String),
    /// The registry returned something unexpected.
    Registry(String),
    /// Extraction / filesystem error.
    Extract(String),
}

impl std::fmt::Display for OciError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OciError::Ref(s) => write!(f, "bad image reference: {s}"),
            OciError::Tool(t, e) => write!(f, "{t} failed: {e}"),
            OciError::Registry(s) => write!(f, "registry: {s}"),
            OciError::Extract(s) => write!(f, "extract: {s}"),
        }
    }
}

impl std::error::Error for OciError {}

/// An image's runtime configuration, read from its OCI config blob - the defaults `kern box --image`
/// applies (explicit CLI flags win) so an official image runs like `docker run`, not a bare shell.
#[derive(Debug, Default, Clone)]
pub struct ImageConfig {
    /// `config.Entrypoint` - prepended to the command.
    pub entrypoint: Vec<String>,
    /// `config.Cmd` - the default command (used when the user gives none).
    pub cmd: Vec<String>,
    /// `config.Env` - `KEY=VALUE` strings, applied UNDER the user's `--env` (user wins).
    pub env: Vec<String>,
    /// `config.WorkingDir` - default working directory.
    pub workdir: Option<String>,
    /// `config.User` - default `uid[:gid]` / name.
    pub user: Option<String>,
    /// `config.ExposedPorts` keys, as `(port, is_udp)`. The image's IMPLICIT EXPOSE (nginx's `80`,
    /// postgres's `5432`), which the compose file need not restate. Lets a stack preflight warn when
    /// two pod services would bind the same container port even though neither DECLARES it. Empty
    /// when the image config omits it.
    pub exposed_ports: Vec<(u16, bool)>,
    /// `config.StopSignal` - the signal the image asks to be stopped with (`SIGQUIT` for nginx,
    /// `SIGWINCH` for apache). `None` when the image says nothing, which means `SIGTERM`.
    pub stop_signal: Option<String>,
    /// `config.Labels` as `KEY=VALUE` strings, in the order the config lists them.
    ///
    /// READ BECAUSE A FILTER CANNOT BE ANSWERED FROM NOTHING. `docker images --filter label=k=v` is
    /// how a build pipeline finds its own images among a shared cache, and kern refused the key
    /// outright because the cache kept no value for it - a truthful refusal, and a gap. The labels
    /// are also what `org.opencontainers.image.*` metadata lives in, so an image's source commit and
    /// version are readable without pulling its config again.
    pub labels: Vec<String>,
    /// `config.Healthcheck` - the check the IMAGE ships, used when the compose file declares none.
    ///
    /// Docker runs an image's own `HEALTHCHECK` whether or not the compose file mentions one, and
    /// `depends_on: {condition: service_healthy}` waits on exactly that. kern read only the compose
    /// file, so a stack whose dependency waited for a health an image defined got `HEALTH = "-"`
    /// forever, or started its dependents against a service that was not ready.
    pub healthcheck: Option<ImageHealthcheck>,
    /// The digest of the config blob, `sha256:...`: the image's identity, what docker calls its ID.
    /// Set only when the blob was verified against it. `--pull always` compares it with the
    /// registry's before downloading anything (see [`remote_config_digest`]).
    pub digest: Option<String>,
    /// The repository digest the image was pulled by (`sha256:...` of the manifest the registry
    /// answered for the reference, an index for a multi-arch image): Docker's `RepoDigests`, and
    /// what `name@<it>` pulls the very same image again by. `None` for a build, or an entry pulled
    /// before it was recorded.
    pub repo_digest: Option<String>,
    /// The image's `history`, oldest first: what made each layer, as `docker history` lists it
    /// (see [`HistoryEntry`]). Empty where the image declares none, or for an entry cached before
    /// it was kept.
    pub history: Vec<HistoryEntry>,
    /// The config's `architecture` (`amd64`, `arm64`, ...). Read from what was pulled, carried by a
    /// build from its base, stamped by a `--platform` build: what a push writes and what a build for
    /// another platform checks before it reuses an image.
    pub architecture: Option<String>,
    /// `config.Volumes` - the paths the image declares as volumes (`VOLUME`). A box gets an anonymous
    /// volume at each one no mount of its own covers, as a docker container does. Only paths
    /// [`volume_path_is_valid`] accepts, normalised, at most [`MAX_IMAGE_VOLUMES`].
    pub volumes: Vec<String>,
    /// `rootfs.diff_ids`, oldest layer first: the digest of each layer UNCOMPRESSED, Docker's
    /// `RootFS.Layers`. Empty for a build and for an entry cached before it was kept.
    pub diff_ids: Vec<String>,
}

/// How many `VOLUME` paths an image may declare: each is a directory and a mount at every start, and
/// the config comes off an untrusted registry.
pub const MAX_IMAGE_VOLUMES: usize = 32;

/// Is `p` a path a box may get a volume at: absolute, not `/` itself, no `..` component, and none of
/// the bytes that would change its meaning in a `-v` spec, a JSON string or a line of kern's cache
/// (`:`, `"`, `\`, a control character), at most 1024 bytes.
pub fn volume_path_is_valid(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 1024
        && !p.trim_end_matches('/').is_empty()
        && !p.split('/').any(|c| c == "..")
        && !p
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || matches!(b, b':' | b'"' | b'\\'))
}

/// The keys of the config's `Volumes` object, valid ones only ([`volume_path_is_valid`]), trailing
/// slashes dropped, each once, at most [`MAX_IMAGE_VOLUMES`].
pub(crate) fn volumes_after(cfg: &str) -> Vec<String> {
    let Some(obj) = object_after(cfg, "Volumes") else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    // Keys only: a string at depth 1 followed by `:`. The values are `{}` and carry nothing.
    let bytes = obj.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() && out.len() < MAX_IMAGE_VOLUMES {
        match bytes.get(i) {
            Some(b'{') => depth += 1,
            Some(b'}') => depth = depth.saturating_sub(1),
            Some(b'"') => {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && bytes.get(j) != Some(&b'"') {
                    j += if bytes.get(j) == Some(&b'\\') { 2 } else { 1 };
                }
                let key = obj.get(start..j.min(bytes.len())).unwrap_or_default();
                let after = obj.get(j + 1..).unwrap_or_default().trim_start();
                if depth == 1 && after.starts_with(':') && volume_path_is_valid(key) {
                    let norm = key.trim_end_matches('/').to_string();
                    if !out.contains(&norm) {
                        out.push(norm);
                    }
                }
                i = j;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// An image's own `HEALTHCHECK`, as the OCI config spells it.
///
/// Durations are NANOSECONDS in the config blob (Docker writes Go's `time.Duration`), which is why
/// they are carried as `u64` here and converted once, at the edge, rather than at each reader.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImageHealthcheck {
    /// `Test`, verbatim: `["CMD", "a", "b"]`, `["CMD-SHELL", "…"]`, or `["NONE"]` to disable a check
    /// a base image set. The prefix is kept because only the reader can decide what to do with it.
    pub test: Vec<String>,
    pub interval_ns: Option<u64>,
    pub timeout_ns: Option<u64>,
    pub start_period_ns: Option<u64>,
    /// Docker 25+'s `StartInterval`: how often to probe DURING the start period, as opposed to
    /// `Interval`, which governs the steady state.
    ///
    /// MISSING IT IS A 60x DELAY, not a missing feature. MEASURED on Immich's postgres image, which
    /// ships `Interval 300s, StartPeriod 300s, StartInterval 5s`: Docker probes every 5 s and marks
    /// it healthy in about ten, kern waited the whole 300 s interval for its FIRST probe and reported
    /// `starting` for five minutes. Anything gated on `depends_on: condition: service_healthy` waits
    /// with it. A later pass found it by sampling the process table at 0.1 s and seeing the
    /// probe run once, late, and pass.
    pub start_interval_ns: Option<u64>,
    pub retries: Option<u32>,
}

/// A health check's command WITH THE FORM IT WAS WRITTEN IN - the distinction Docker makes between
/// `CMD` and `CMD-SHELL`, kept instead of collapsed.
///
/// IT USED TO BE COLLAPSED, and that was a defect with a name: `CMD ["postgrest", "--ready"]` was
/// joined into the string `postgrest --ready` and handed to `/bin/sh -c`. An image with no shell
/// (PostgREST, distroless, `FROM scratch`) then failed EVERY probe with `execvp: No such file or
/// directory` and could never report healthy - which is precisely why such an image writes the exec
/// form in the first place. Measured on Supabase self-hosted: `supabase-rest` answered its own
/// `--ready` probe 10 times out of 10 through `kern exec`, and `kern ps` said `unhealthy`, because
/// the shell the wrapper needed does not exist in that rootfs.
///
/// Joining also loses argument boundaries: an argument containing a space becomes two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthTest {
    /// `CMD-SHELL "…"`, or a bare string: run through `/bin/sh -c`, shell metacharacters and all.
    Shell(String),
    /// `CMD ["prog", "arg", …]`: exec'd directly, no shell, argument boundaries preserved.
    Exec(Vec<String>),
}

impl HealthTest {
    /// The argv one probe execs. The shell form is wrapped here, at the single place that knows the
    /// form, so no reader has to remember to wrap it (forgetting is what the exec form was doing
    /// wrong in reverse).
    pub fn argv(&self) -> Vec<String> {
        match self {
            HealthTest::Shell(c) => vec!["/bin/sh".to_string(), "-c".to_string(), c.clone()],
            HealthTest::Exec(a) => a.clone(),
        }
    }

    /// One line naming what the probe runs, for a diagnostic. Not a shell quoting: it exists to be
    /// read by a person, never to be re-parsed.
    pub fn describe(&self) -> String {
        match self {
            HealthTest::Shell(c) => c.clone(),
            HealthTest::Exec(a) => a.join(" "),
        }
    }
}

impl ImageHealthcheck {
    /// The command this check runs and the form it runs in, or `None` when there is nothing to run.
    ///
    /// `["NONE"]` IS A DISABLE, NOT A COMMAND. Docker's `HEALTHCHECK NONE` exists to switch off a
    /// check a base image defined, so treating the word as a program would run `NONE` and report the
    /// service unhealthy forever - the exact opposite of what the image asked for.
    pub fn probe(&self) -> Option<HealthTest> {
        match self.test.split_first() {
            Some((kind, rest)) if kind == "CMD-SHELL" => Some(rest.join(" "))
                .filter(|s| !s.is_empty())
                .map(HealthTest::Shell),
            // `CMD` is an argv, and it stays one: this is the form an image uses precisely when it
            // has no shell to offer.
            Some((kind, rest)) if kind == "CMD" => {
                (!rest.is_empty()).then(|| HealthTest::Exec(rest.to_vec()))
            }
            Some((kind, _)) if kind == "NONE" => None,
            // A bare list with no prefix is the legacy shell form.
            Some(_) => Some(self.test.join(" "))
                .filter(|s| !s.is_empty())
                .map(HealthTest::Shell),
            None => None,
        }
    }
}

/// Pull `image` into `dest` (created if needed), producing a usable rootfs, and return its OCI
/// runtime config (entrypoint/cmd/env/workdir/user). Progress is reported to **stderr** (so stdout
/// stays clean) - the user always sees what's happening, never a silent hang.
/// Resolve a reference to the ARCH-SPECIFIC manifest, with every content-address check on the way.
///
/// EXTRACTED FROM [`pull`] WITHOUT A LINE CHANGED, so the two callers cannot come to verify
/// different things. It is the whole security-relevant prologue: the digest pin on a pinned
/// reference, the exact-arch selection with no fallback, and the verification of the sub-manifest
/// against the digest the index named.
///
/// The second caller is [`fetch_image_config`], which needs the manifest to find the config blob and
/// must NOT download a single layer to get it.
///
/// `announce` prints the resolving line. `pull` wants it; a `config` that is answering a question
/// about a file does not, and printing it would put registry traffic in the middle of a dry run's
/// output with no explanation.
/// A reference resolved to this platform's manifest: where it is, the manifest, the credentials, and
/// the REPOSITORY digest, that of the manifest the registry answered for the reference itself (an
/// index for a multi-arch image), which is what Docker records as `RepoDigests` and what
/// `name@sha256:...` pulls the same image again by. `None` only when it could not be computed.
struct Resolved {
    registry: String,
    repo: String,
    manifest: String,
    auth: Auth,
    repo_digest: Option<String>,
}

fn resolve_manifest(
    image: &str,
    platform: Option<&Platform>,
    announce: bool,
) -> Result<Resolved, OciError> {
    let host = Platform::host();
    let want = platform.unwrap_or(&host);
    if announce {
        kern_common::progress!("→ resolving {image} ({}/{})", want.os, want.arch);
    }
    let (registry, repo, reference) = parse_ref(image)?;
    let auth = discover_auth(&registry, &repo)?;

    let manifest = fetch_manifest(&registry, &repo, &reference, &auth)?;
    // A digest PIN is a content-address: verify the bytes hash to it, so a compromised registry cannot
    // serve a DIFFERENT manifest under a pinned reference (TLS protects the transport, not a malicious
    // or backdoored registry). Only sha256 references reach here as digests; a tag skips this.
    // That digest is also the repository digest; asked by tag, it is the hash of what the registry
    // answered, taken before descending into the platform's manifest.
    let repo_digest = if reference.starts_with("sha256:") {
        manifest_is(&manifest, &reference, &registry, &repo)?;
        Some(reference.clone())
    } else {
        sha256_of(manifest.as_bytes())
    };
    let manifest = if is_manifest_list(&manifest) {
        // Select the requested arch EXACTLY - no wrong-arch fallback. Under an explicit `--platform`
        // that would silently pull the wrong image; even by default it's safer to error with the list
        // of available arches than to hand back a mismatched rootfs.
        let digest = select_arch_digest(&manifest, want).ok_or_else(|| {
            let avail = available_arches(&manifest);
            OciError::Registry(if avail.is_empty() {
                format!("no linux/{} manifest in the index", want.arch)
            } else {
                format!(
                    "no linux/{} manifest - available: {}",
                    want.arch,
                    avail.join(", ")
                )
            })
        })?;
        // The index names the sub-manifest by digest; verify the fetched sub-manifest against it, so the
        // chain is content-addressed end to end (index -> arch manifest -> already-verified blobs).
        let sub = fetch_manifest(&registry, &repo, &digest, &auth)?;
        manifest_is(&sub, &digest, &registry, &repo)?;
        sub
    } else {
        manifest
    };
    Ok(Resolved {
        registry,
        repo,
        manifest,
        auth,
        repo_digest,
    })
}

/// An image's runtime CONFIG, fetched WITHOUT downloading a layer.
///
/// WHAT IT IS FOR. kern reads an image's `EXPOSE` set to find two services claiming one internal
/// port, and that finding decides how a compose stack is wired. Reading it from the local cache only
/// made the answer depend on what happened to be pulled: measured, the same file answered `pod`
/// before a pull and `bridge` after one, and on a cold cache the first `up` put two services that
/// both EXPOSE a port into one namespace, where the second died.
///
/// The config is a JSON document of a few kilobytes named by the manifest, not a layer. Fetching it
/// is the same registry round-trip `pull` already makes, minus every byte that costs anything: on a
/// 400 MB image it is three requests and single-digit kilobytes.
///
/// THE BLOB IS WRITTEN TO A CALLER-OWNED DIRECTORY AND NOT TO THE IMAGE STORE. An image store entry
/// with a config and no layers would read as "this image is present" to every other caller, and the
/// next `kern box --image` would fail on a rootfs that was never extracted. The caller passes a
/// scratch directory and owns its lifetime.
pub fn fetch_image_config(
    image: &str,
    scratch: &Path,
    platform: Option<&Platform>,
) -> Result<ImageConfig, OciError> {
    let r = resolve_manifest(image, platform, false)?;
    std::fs::create_dir_all(scratch).map_err(|e| OciError::Extract(e.to_string()))?;
    let mut config = fetch_config(&r.registry, &r.repo, &r.manifest, &r.auth, scratch)?;
    config.repo_digest = r.repo_digest;
    Ok(config)
}

/// The config digest the registry names for `image` now, reading the manifest only: no blob, no
/// layer. What docker compares under `pull_policy: always` before it downloads anything.
///
/// ⛔ WHY: kern's `--pull always` re-downloaded the WHOLE image on every start. MEASURED in the
/// field on a WSL2 guest: valiantlynx/ollama-docker sets `pull_policy: always` on `ollama`, and
/// `up` fetched every layer of `ollama/ollama:latest` (two of them over 1 GB) a second time right
/// after compose had fetched them, and would again on every restart. Docker re-reads the manifest
/// and downloads only what changed.
pub fn remote_config_digest(image: &str) -> Result<String, OciError> {
    remote_config_digest_for(image, None)
}

/// [`remote_config_digest`] for one platform of a multi-arch image (`None`: this host's).
pub fn remote_config_digest_for(
    image: &str,
    platform: Option<&Platform>,
) -> Result<String, OciError> {
    remote_digests_for(image, platform).map(|d| d.config)
}

/// What the registry names for a reference now, from the manifests alone: the config digest (the
/// image's identity) and the repository digest (see [`ImageConfig::repo_digest`]).
pub struct RemoteDigests {
    pub config: String,
    pub repo: Option<String>,
}

/// [`RemoteDigests`] of `image` for one platform (`None`: this host's). No blob, no layer.
pub fn remote_digests_for(
    image: &str,
    platform: Option<&Platform>,
) -> Result<RemoteDigests, OciError> {
    let r = resolve_manifest(image, platform, false)?;
    let config = config_digest_of(&r)?;
    Ok(RemoteDigests {
        config,
        repo: r.repo_digest,
    })
}

fn config_digest_of(r: &Resolved) -> Result<String, OciError> {
    object_after(&r.manifest, "config")
        .and_then(|d| first_str(d, "digest"))
        .ok_or_else(|| manifest_error(&r.manifest, &r.registry, &r.repo))
}

/// [`RemoteDigests`] and the image's history (with the manifest's layer sizes), for a cached image
/// kept from before kern recorded either: the manifest and the config blob, a few KB, size-capped
/// and sha256-verified exactly as a pull's; no layer. `scratch` is a directory of the caller's own
/// for the blob while it is checked. The history is empty when the blob could not be had.
pub fn remote_record_for(
    image: &str,
    platform: Option<&Platform>,
    scratch: &Path,
) -> Result<(RemoteDigests, Vec<HistoryEntry>), OciError> {
    let r = resolve_manifest(image, platform, false)?;
    let config = config_digest_of(&r)?;
    // The history is a description, not something a box runs: an entry whose config cannot be read
    // keeps the digests it was asked for and shows no steps.
    let mut history = fetch_config(&r.registry, &r.repo, &r.manifest, &r.auth, scratch)
        .map(|c| c.history)
        .unwrap_or_default();
    attach_layer_sizes(&mut history, &r.manifest);
    Ok((
        RemoteDigests {
            config,
            repo: r.repo_digest,
        },
        history,
    ))
}

/// What an extraction does with an image file's setuid/setgid bit.
///
/// ⛔ KEPT IN KERN'S OWN CACHE, AS DOCKER KEEPS IT. A box lets a setuid program raise its user, as a
/// docker container does, and an image's `sudo` cannot do that without its bit: MEASURED in the field
/// on ComfyUI-Nvidia-Docker, whose start script stopped at "sudo: /usr/bin/sudo must be owned by uid
/// 0 and have the setuid bit set" once no-new-privileges was no longer forced. The cache directory is
/// the caller's alone (`0700`), as docker's `/var/lib/docker` is root's alone, so no other host user
/// can reach a setuid file in it. STRIPPED for `kern pull --dest`, whose tree the caller may put
/// anywhere: there a setuid-root file pulled by root would be a way to host root for whoever can
/// reach it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetuidBits {
    /// Extract the bits as the image has them (kern's private cache).
    Keep,
    /// Clear `0o6000` from every regular file (a tree outside the cache).
    Strip,
}

pub fn pull(
    image: &str,
    dest: &Path,
    platform: Option<&Platform>,
    setuid: SetuidBits,
) -> Result<ImageConfig, OciError> {
    let Resolved {
        registry,
        repo,
        manifest,
        auth,
        repo_digest,
    } = resolve_manifest(image, platform, true)?;

    let layers = layer_digests(&manifest);
    if layers.is_empty() {
        return Err(manifest_error(&manifest, &registry, &repo));
    }
    // Bound the layer COUNT before downloading any: a hostile manifest (limited only by the manifest
    // body cap → tens of thousands of digests) times MAX_LAYER_BYTES each is a large disk-fill. Real
    // images stay well under Docker's 127-layer ceiling; MAX_LAYERS is generous headroom that still
    // refuses an absurd manifest up front rather than mid-download.
    const MAX_LAYERS: usize = 512;
    if layers.len() > MAX_LAYERS {
        return Err(OciError::Registry(format!(
            "manifest lists {} layers (max {MAX_LAYERS}) - refusing a likely resource-exhaustion image",
            layers.len()
        )));
    }
    let total = layers.len();
    kern_common::progress!(
        "→ {total} layer{} to download + extract",
        if total == 1 { "" } else { "s" }
    );
    std::fs::create_dir_all(dest).map_err(|e| OciError::Extract(e.to_string()))?;
    warn_if_windows_mount(dest);
    // ONE-CONNECTION PRE-DOWNLOAD (cold-pull speedup): fetch the config blob + every layer blob in a
    // SINGLE `curl` process (keep-alive reused across `--next`), so the whole blob set costs ONE TLS
    // handshake instead of one per blob - the measured cold-pull bottleneck was that each separate
    // `curl` process re-handshakes to the same registry host. Best-effort and TRANSPORT-ONLY: it writes
    // each blob to the SAME tmp path `fetch_config`/`download_layer` use, so they find it already there
    // and skip their own download; every blob is still sha256-verified and every layer still vetted +
    // merged no-follow, byte-identical to before. A no-op for Basic-credential registries (leaves that
    // audited off-argv `-K` path untouched) and on any failure (tmps cleaned → the per-blob path re-runs).
    // THE BYTES, NOT ONLY THE LAYERS, while the two downloads below run: an image of one large
    // layer said nothing between "1 layer to download" and its end. MEASURED (16/12): the Kern
    // Browser image is one 365 MB layer, 45 s on a first start with no line at all.
    let watch = DownloadWatch::start(
        image,
        dest,
        layer_sizes(&manifest).iter().map(|l| l.1).sum(),
    );
    download_blobs_oneconn(&registry, &repo, &manifest, &layers, &auth, dest);
    // A LAYER OF HUNDREDS OF MEGABYTES COMES OVER SEVERAL CONNECTIONS AT ONCE (see
    // `download_large_layers_ranged`). AFTER the batch, which leaves such layers to it: the batch
    // uses the token it was given, and a registry's token outlives a few seconds of small blobs and
    // not the minutes a large layer takes. MEASURED the other way round: Docker Hub's token expired
    // during the 3.25 GB layer and the batch that followed was refused 401 for every blob it asked.
    download_large_layers_ranged(&registry, &repo, &manifest, &layers, &auth, dest);
    // STOPPED (its thread joined) BEFORE ANY LAYER IS UNPACKED: a non-root unpack forks, and the
    // process must be single-threaded at that fork (see the prefetch note below).
    drop(watch);
    // The image's runtime config (entrypoint/env/…) - now usually already fetched above; `fetch_config`
    // reuses the pre-downloaded tmp when present. A config that cannot be read FAILS THE PULL: an image
    // cached without its entrypoint runs `/bin/sh` on every later start (see `fetch_config`).
    let mut config = fetch_config(&registry, &repo, &manifest, &auth, dest)?;
    config.repo_digest = repo_digest;
    attach_layer_sizes(&mut config.history, &manifest);
    // PREFETCH: download layer K+1 concurrently while layer K is verified + extracted + merged. The
    // per-layer download command is UNCHANGED (same TLS pin, auth, timeouts) - only the SCHEDULING
    // overlaps the next layer's network with the current layer's CPU (decompress/extract). Extract +
    // merge stay strictly ordered (overlay whiteout semantics demand it), so the result is byte-identical
    // to the sequential path; security is untouched. Wall-clock ≈ slowest download + Σ extracts, not Σ both.
    let spawn_dl = |i: usize| {
        let (reg, rp, dig, dst, a) = (
            registry.clone(),
            repo.clone(),
            layers[i].clone(),
            dest.to_path_buf(),
            auth.clone(),
        );
        // Pass the layer INDEX so the tmp blob name is unique per layer, not per digest: an OCI manifest
        // may legally list the SAME digest for adjacent layers, and with prefetch two threads would else
        // `curl -o` the same `.kern-layer-<digest>.tar.gz` at once → torn read / spurious digest mismatch.
        std::thread::spawn(move || download_layer(i, &reg, &rp, &dig, &a, &dst))
    };
    // Escape hatch (like KERN_NO_SCOPE): KERN_NO_PREFETCH=1 → the pre-prefetch execution model,
    // downloads run INLINE (no worker thread at all), strictly before each extract. Off by default;
    // also used to A/B the speedup.
    //
    // NON-root ALSO disables prefetch - and this is a CORRECTNESS guarantee, not a perf choice: a
    // non-root unpack `fork()`s a userns child (see `unpack_as_root`), and forking while a prefetch
    // DOWNLOAD THREAD is live risks the classic fork-in-threaded-process deadlock (the child inherits a
    // possibly-locked allocator). With no prefetch thread, the process is single-threaded at every fork,
    // so the child can never deadlock. Root never forks here (it unpacks in-process), so it keeps the
    // overlap. The cost is only non-root multi-layer pulls losing download/extract overlap - a fair
    // price for a can't-deadlock guarantee on the exact hosts that fork (edge boards run as a user).
    let is_root = unsafe { libc::geteuid() == 0 };
    let prefetch = std::env::var_os("KERN_NO_PREFETCH").is_none() && is_root;
    let mut next = prefetch.then(|| spawn_dl(0));
    // index loop, not `.enumerate()`: we need `i + 1` to prefetch the NEXT layer's download.
    #[allow(clippy::needless_range_loop)]
    for i in 0..total {
        let tmp = match next.take() {
            Some(h) => h
                .join()
                .map_err(|_| OciError::Extract("layer download thread panicked".into()))??,
            None => download_layer(i, &registry, &repo, &layers[i], &auth, dest)?,
        };
        // Prefetch: start layer i+1's download BEFORE extracting i - the SINGLE spawn site - so its
        // network overlaps i's CPU.
        if prefetch && i + 1 < total {
            next = Some(spawn_dl(i + 1));
        }
        // On error, don't just bail: an already-spawned prefetch thread would detach and keep writing its
        // blob into `dest` after the pull failed. Wait for it - SAYING SO first: the join can take as
        // long as that download (the error is worth more than the wait; a detached writer is worse) -
        // and unlink its blob whatever the outcome (`download_layer` cleans up its own curl failures;
        // the deterministic tmp name covers a panicked thread).
        if let Err(e) = process_layer(&tmp, &layers[i], dest, i + 1, total, setuid) {
            if let Some(h) = next.take() {
                kern_common::progress!(
                    "✗ layer {}/{total} failed - stopping the in-flight prefetch…",
                    i + 1
                );
                let _ = h.join();
                let _ = std::fs::remove_file(layer_tmp_path(dest, i + 1, &layers[i + 1]));
            }
            return Err(e);
        }
        kern_common::pull_layer_done(image, i + 1, total);
    }
    kern_common::progress!("✓ pulled {image} → {} ({total} layers)", dest.display());
    Ok(config)
}

/// Fetch and parse the image's OCI config blob (the descriptor is in `manifest.config`). Best-effort:
/// any failure (missing descriptor, network, digest mismatch) returns the default config rather than
/// failing the pull - the box just falls back to a shell / the user's flags. The blob is
/// sha256-verified against its digest before use, like every other blob.
/// The image's runtime config (entrypoint, cmd, env, workdir, user, ...), size-capped and sha256-verified.
///
/// ⛔ AN ERROR, NEVER AN EMPTY CONFIG. This returned `ImageConfig::default()` for every failure - a
/// refused download, a token that expired under a slow pull, a body over the cap, a digest that did not
/// match - and an empty config is indistinguishable from an image that declares nothing. The pull then
/// cached the image without its entrypoint, and the upgrade path stamped the empty config over a good
/// one, so every later `run -d` of that image exec'd `/bin/sh` and exited 0. MEASURED on a Mac's Lima
/// VM on 2026-11-26: nginx:alpine cached by v0.56.0, run by the next kern, `exit 0` with `/bin/sh` as
/// its command and the published port never up, until `--pull always`. The pull on that line had just
/// printed the registry's 401 for an expired token.
///
/// A REFUSED DOWNLOAD IS ASKED AGAIN ONCE WITH A NEW TOKEN, as the layers already are
/// (`curl_download_resilient`): Docker Hub's token is minted for the manifest and can expire before
/// the config blob is asked for on a slow line.
fn fetch_config(
    registry: &str,
    repo: &str,
    manifest: &str,
    auth: &Auth,
    dest: &Path,
) -> Result<ImageConfig, OciError> {
    let digest = object_after(manifest, "config")
        .and_then(|d| first_str(d, "digest"))
        .ok_or_else(|| manifest_error(manifest, registry, repo))?;
    let tmp = dest.join(".kern-image-config.json");
    let tmp_s = tmp.to_string_lossy().into_owned();
    let url = format!("{}/v2/{repo}/blobs/{digest}", reg_base(registry));
    // Independent size guard checked AFTER the download, BEFORE we read the blob into memory: curl's
    // `--max-filesize` only aborts a transfer whose length is known in advance, so a hostile registry
    // could stream a huge Content-Length-less body. A real config blob is a few KB; refuse over 4 MB.
    const MAX_CONFIG_BYTES: u64 = 4_000_000;
    let result = (|| {
        // `tmp.exists()` = the one-connection batch pre-download already fetched it; else fetch it now.
        if !tmp.exists() {
            if let Err(first) = download_blob_quiet(&url, &tmp_s, auth) {
                let _ = std::fs::remove_file(&tmp);
                let fresh = discover_auth(registry, repo).map_err(|_| first)?;
                download_blob_quiet(&url, &tmp_s, &fresh)?;
            }
        }
        let len = std::fs::metadata(&tmp)
            .map_err(|e| OciError::Extract(format!("image config of {repo}: {e}")))?
            .len();
        if len > MAX_CONFIG_BYTES {
            return Err(OciError::Registry(format!(
                "image config of {repo} is {len} bytes, over the {MAX_CONFIG_BYTES}-byte cap"
            )));
        }
        verify_digest(&tmp, &digest)?;
        let body = std::fs::read_to_string(&tmp)
            .map_err(|e| OciError::Extract(format!("image config of {repo}: {e}")))?;
        let mut c = parse_image_config(&body);
        c.digest = Some(digest.to_string());
        Ok(c)
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// A request header for curl in a 0600 file, passed as `-H @<path>`: never on curl's command line,
/// which every user of the machine can read in `/proc/<pid>/cmdline` while curl runs. A registry's
/// Bearer token went there, and for a push its scope is the repository's WRITE access. Created new
/// (`O_EXCL`, no link followed) in the temporary directory, removed when dropped.
pub(crate) struct HeaderFile {
    path: std::path::PathBuf,
    arg: String,
}

impl HeaderFile {
    pub(crate) fn new(header: &str) -> Result<Self, OciError> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!(".kern-hdr-{}-{nanos}-{n}", std::process::id()));
        let fail = |e: std::io::Error| OciError::Tool("curl", format!("auth header file: {e}"));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(fail)?;
        let made = Self {
            arg: format!("@{}", path.display()),
            path,
        };
        f.write_all(header.as_bytes())
            .and_then(|()| f.write_all(b"\n"))
            .map_err(fail)?;
        Ok(made)
    }

    /// The value for curl's `-H`: `@<path>`.
    pub(crate) fn arg(&self) -> &str {
        &self.arg
    }
}

impl Drop for HeaderFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Run `curl <base> [Authorization: Bearer …] -- <url>`, routing Basic credentials off-argv (`-K`
/// STDIN config) exactly like every other request - the ONE place the "Basic creds never in argv"
/// decision is made for GET-style fetches (manifest + config blob). Returns curl's stdout (empty
/// when `base` already redirects the body to a file with `-o`).
pub(crate) fn curl_authed(base: &[&str], url: &str, auth: &Auth) -> Result<Vec<u8>, OciError> {
    let bearer = auth
        .bearer_header()
        .map(|h| HeaderFile::new(&h))
        .transpose()?;
    let mut args: Vec<&str> = base.to_vec();
    if let Some(b) = &bearer {
        args.push("-H");
        args.push(b.arg());
    }
    args.push("--");
    args.push(url);
    match auth.basic_config() {
        Some(cfg) => crate::net::curl_with_config(&args, &cfg),
        None => crate::net::curl(&args),
    }
}

/// Quietly download a small blob (the config JSON) to `tmp` - no progress bar (unlike a layer), size-
/// and time-capped, https-pinned, with the same off-argv auth as every other request.
fn download_blob_quiet(url: &str, tmp: &str, auth: &Auth) -> Result<(), OciError> {
    let mut args = vec!["-sS", "-L"];
    args.extend_from_slice(pin_for_url(url));
    args.extend_from_slice(&[
        "--max-redirs",
        "10",
        "--max-filesize",
        "4000000",
        "--connect-timeout",
        "10",
        "--max-time",
        "120",
        "-o",
        tmp,
    ]);
    args.extend_from_slice(&STALL_GUARD);
    curl_authed(&args, url, auth)?;
    Ok(())
}

/// Parse the OCI image config blob's `config.{Entrypoint,Cmd,Env,WorkingDir,User}` into [`ImageConfig`].
pub(crate) fn parse_image_config(blob: &str) -> ImageConfig {
    // No `"config"` object (malformed/unexpected) → scan the whole blob defensively; a real OCI
    // config always carries it, so this fallback is belt-and-braces, not the normal path.
    let cfg = object_after(blob, "config").unwrap_or(blob);
    let nonempty = |s: String| (!s.is_empty()).then_some(s);
    ImageConfig {
        entrypoint: str_array_after(cfg, "Entrypoint"),
        cmd: str_array_after(cfg, "Cmd"),
        env: str_array_after(cfg, "Env"),
        workdir: first_str(cfg, "WorkingDir").and_then(nonempty),
        user: first_str(cfg, "User").and_then(nonempty),
        exposed_ports: exposed_ports_after(cfg),
        stop_signal: first_str(cfg, "StopSignal").and_then(nonempty),
        labels: labels_after(cfg),
        healthcheck: healthcheck_after(cfg),
        // Set by the caller, which holds the digest the blob was verified against.
        digest: None,
        // Set by the pull, which holds the manifest the reference resolved to.
        repo_digest: None,
        history: history_after(blob),
        architecture: first_str(blob, "architecture").and_then(nonempty),
        volumes: volumes_after(cfg),
        diff_ids: object_after(blob, "rootfs")
            .map(|r| str_array_after(r, "diff_ids"))
            .unwrap_or_default(),
    }
}

/// One step of an image's `history`: when it ran, what ran (`created_by`), its comment, whether it
/// made a layer, and that layer's COMPRESSED size from the manifest (the bytes a pull downloads:
/// kern extracts the layers into one tree, so a layer's own unpacked size is not known here).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryEntry {
    pub created: Option<String>,
    pub created_by: String,
    pub comment: Option<String>,
    pub empty_layer: bool,
    pub layer_size: Option<u64>,
}

/// The `history` array of an image config blob, oldest first, as the image declares it.
pub(crate) fn history_after(blob: &str) -> Vec<HistoryEntry> {
    let Some(arr) = array_after(blob, "history") else {
        return Vec::new();
    };
    split_objects(arr)
        .into_iter()
        .map(|o| HistoryEntry {
            created: first_str(o, "created").filter(|c| !c.is_empty()),
            created_by: first_str(o, "created_by").unwrap_or_default(),
            comment: first_str(o, "comment").filter(|c| !c.is_empty()),
            empty_layer: bool_field(o, "empty_layer").unwrap_or(false),
            layer_size: None,
        })
        .collect()
}

/// Give each history entry that made a layer the size the manifest lists for that layer, in order:
/// the n-th non-empty entry is the n-th layer. Left unknown when the counts disagree.
pub(crate) fn attach_layer_sizes(history: &mut [HistoryEntry], manifest: &str) {
    let sizes: Vec<u64> = array_after(manifest, "layers")
        .map(|l| {
            split_objects(l)
                .into_iter()
                .filter_map(|o| u64_field(o, "size"))
                .collect()
        })
        .unwrap_or_default();
    let made: Vec<&mut HistoryEntry> = history.iter_mut().filter(|h| !h.empty_layer).collect();
    if made.len() != sizes.len() {
        return;
    }
    for (h, size) in made.into_iter().zip(sizes) {
        h.layer_size = Some(size);
    }
}

/// The image's `config.Labels` as `KEY=VALUE`, or empty when it declares none.
///
/// SCOPED TO THE LABELS OBJECT, for the reason `healthcheck_after` is: a scan across the whole blob
/// would pick up keys from anywhere. The object is a flat `{"k":"v", …}` map of strings, so the
/// quoted runs inside it alternate key, value, key, value - which is the only structure this needs
/// and the only one Docker writes there. A key with no value (a truncated object) is dropped rather
/// than paired with the next key's value.
pub(crate) fn labels_after(cfg: &str) -> Vec<String> {
    let Some(obj) = object_after(cfg, "Labels") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut strings = crate::json::quoted_strings(obj);
    while let (Some(k), Some(v)) = (strings.next(), strings.next()) {
        if !k.is_empty() {
            out.push(format!("{k}={v}"));
        }
    }
    out
}

/// The image's own `config.Healthcheck`, or `None` when it declares none.
///
/// SCOPED TO THE HEALTHCHECK OBJECT, not scanned across the whole config: `Test` is a distinctive
/// key but `Interval`, `Timeout` and `Retries` are not, and reading them from anywhere in the blob
/// would let an unrelated field decide how often a service is probed.
pub(crate) fn healthcheck_after(cfg: &str) -> Option<ImageHealthcheck> {
    let obj = object_after(cfg, "Healthcheck")?;
    let test = str_array_after(obj, "Test");
    if test.is_empty() {
        return None;
    }
    Some(ImageHealthcheck {
        test,
        interval_ns: crate::json::u64_field(obj, "Interval"),
        timeout_ns: crate::json::u64_field(obj, "Timeout"),
        start_period_ns: crate::json::u64_field(obj, "StartPeriod"),
        start_interval_ns: crate::json::u64_field(obj, "StartInterval"),
        retries: crate::json::u64_field(obj, "Retries").and_then(|r| u32::try_from(r).ok()),
    })
}

/// The container ports the image's `config.ExposedPorts` declares, as `(port, is_udp)`. That object is
/// keyed `"80/tcp"` / `"53/udp"` with empty `{}` values, so the only quoted strings inside it are the
/// keys - pull each and parse `<port>/<proto>`. Escape handling is unnecessary: a port key is ASCII
/// digits and one slash. Deduplicated; empty when the key is absent or malformed.
pub(crate) fn exposed_ports_after(cfg: &str) -> Vec<(u16, bool)> {
    let Some(obj) = object_after(cfg, "ExposedPorts") else {
        return Vec::new();
    };
    let mut out: Vec<(u16, bool)> = Vec::new();
    let mut in_str = false;
    let mut key = String::new();
    for c in obj.chars() {
        if in_str {
            if c == '"' {
                if let Some((num, proto)) = key.split_once('/') {
                    if let Ok(port) = num.parse::<u16>() {
                        let udp = proto.eq_ignore_ascii_case("udp");
                        if (udp || proto.eq_ignore_ascii_case("tcp")) && !out.contains(&(port, udp))
                        {
                            out.push((port, udp));
                        }
                    }
                }
                key.clear();
                in_str = false;
            } else {
                key.push(c);
            }
        } else if c == '"' {
            in_str = true;
        }
    }
    out
}

/// The tag an untagged reference means. `alpine` is `alpine:latest`, everywhere.
pub const DEFAULT_TAG: &str = "latest";

/// Split `image` into `(name, tag)` when it carries an EXPLICIT tag, else `None`.
///
/// **The single definition of "does this reference name a tag".** A trailing `:tag` only counts if
/// the part after `:` has no `/`, otherwise `localhost:5000/img` would read its port as a tag. A
/// digest (`img@sha256:<hex>`) splits at that same `:` and so counts as explicit, which is what we
/// want: a digest pins harder than a tag and must never have `:latest` bolted onto it.
pub fn split_tag(image: &str) -> Option<(&str, &str)> {
    match image.rsplit_once(':') {
        Some((n, t)) if !t.contains('/') && !n.is_empty() => Some((n, t)),
        _ => None,
    }
}

/// Give a reference its implied tag: `alpine` → `alpine:latest`. Already-tagged, digest-pinned and
/// empty references are returned unchanged.
///
/// Callers that key a cache, a file name or a lookup on the reference MUST go through this first.
/// Without it `alpine` and `alpine:latest` are two different keys for one image, which is how the
/// same 8.7 MB got stored twice, `rmi alpine` left `alpine:latest` behind, and a `save`+`load` round
/// trip renamed an image so the reference that worked before stopped resolving.
///
/// AND ITS FAMILIAR NAME, Docker's: `docker.io/library/alpine` is `alpine`, `docker.io/bitnami/redis`
/// is `bitnami/redis`, for the three spellings of Docker Hub's host. MEASURED before: the Docker
/// client pulls through kern's socket as `docker.io/library/wordpress`, kern cached it under that
/// name beside `wordpress`, the 740 MB image was stored twice, and the create that named it
/// `wordpress:php8.2-apache` answered "No such image".
pub fn normalize_ref(image: &str) -> String {
    let image = familiar_ref(image);
    if image.is_empty() || split_tag(image).is_some() {
        return image.to_string();
    }
    format!("{image}:{DEFAULT_TAG}")
}

/// `image` without Docker Hub's host, and without `library/` for an official image: the name Docker
/// prints and keys its images by. Any other registry is left as it is.
pub fn familiar_ref(image: &str) -> &str {
    for host in ["docker.io/", "index.docker.io/", "registry-1.docker.io/"] {
        if let Some(rest) = image.strip_prefix(host) {
            let rest = rest.strip_prefix("library/").unwrap_or(rest);
            // `docker.io/library/` with nothing after it is not a name; leave it to fail as it was.
            if !rest.is_empty() {
                return rest;
            }
        }
    }
    image
}

/// `[registry/]repo[:tag]` → `(registry, repo, reference)`. Bare names get `library/` +
/// `registry-1.docker.io`; the first path segment is a registry only if it looks like a host.
pub(crate) fn parse_ref(image: &str) -> Result<(String, String, String), OciError> {
    if image.is_empty() {
        return Err(OciError::Ref("empty".into()));
    }
    // A DIGEST pin (`name[:tag]@sha256:<hex>`) splits at `@`: the WHOLE `sha256:<hex>` is the manifest
    // reference. Handle it BEFORE `split_tag`, which splits on the LAST `:` and would tear the digest
    // into `name@sha256` + `<hex>`, yielding a nonsensical repo path so the pull never resolves - digest
    // pinning (a supply-chain feature) would silently be broken. The digest wins over any tag, so strip
    // a trailing `:tag` from the name too (keeping a `host:port`, which `split_tag` already distinguishes).
    let (name, reference) = match image.split_once('@') {
        Some((n, digest)) if !n.is_empty() && !digest.is_empty() => {
            let base = split_tag(n).map(|(b, _)| b).unwrap_or(n);
            (base.to_string(), digest.to_string())
        }
        _ => match split_tag(image) {
            Some((n, t)) => (n.to_string(), t.to_string()),
            None => (image.to_string(), DEFAULT_TAG.to_string()),
        },
    };
    let (registry, repo) = match name.split_once('/') {
        Some((host, rest)) if host.contains('.') || host.contains(':') || host == "localhost" => {
            (host.to_string(), rest.to_string())
        }
        _ if name.contains('/') => (DEFAULT_REGISTRY.to_string(), name.clone()),
        _ => (DEFAULT_REGISTRY.to_string(), format!("library/{name}")),
    };
    // DOCKER HUB IS NOT AT `docker.io`, and a ref that says so is not exotic: it is Podman's
    // recommended style, what its short-name policy produces, and what Immich's own compose file
    // ships (`image: docker.io/valkey/valkey:9@sha256:...`). Taken literally, kern asked `docker.io`
    // for a manifest and got a document that is not one: unpinned it parsed as a manifest with NO
    // LAYERS, and pinned it failed as a digest mismatch against a digest that returns 404
    // MANIFEST_UNKNOWN in that repository. Two symptoms, one cause, and both messages sent the reader
    // to look at the image instead of at the host. MEASURED by a later pass bringing up
    // Immich on WSL2, and reproduced here.
    //
    // `library/` is added AFTER the alias, and only for Docker Hub: `docker.io/alpine` means
    // `library/alpine` exactly as bare `alpine` does, while `ghcr.io/alpine` means what it says.
    let registry = match registry.as_str() {
        "docker.io" | "index.docker.io" => DEFAULT_REGISTRY.to_string(),
        _ => registry,
    };
    let repo = if registry == DEFAULT_REGISTRY && !repo.contains('/') {
        format!("library/{repo}")
    } else {
        repo
    };
    Ok((registry, repo, reference))
}

/// Is `image` a syntactically valid OCI image reference (`[registry[:port]/]name[:tag][@digest]`)?
///
/// Used to tell a `COPY --from=<image>` apart from an unresolved build-stage name (or plain garbage):
/// the parser first checks for an earlier stage, and only falls back to "is this a real image ref?".
/// This mirrors the distribution-spec grammar closely enough to ACCEPT the everyday forms - `busybox`,
/// `nginx:alpine`, `ghcr.io/org/img:1.2`, `registry:5000/img@sha256:<hex>` - while REJECTING an
/// uppercase repo, a `..`/absolute path, whitespace, a stray `--flag`, or an empty string. It is pure
/// (no I/O), so it stays usable from the pure Dockerfile parser. Deliberately syntactic only - a
/// well-formed ref that doesn't exist still fails later, at pull time, with the registry's own error.
///
/// SSRF note: like `FROM`, an accepted ref names ANY registry host - including a numeric IP or
/// `localhost:<port>` - so a `FROM`/`COPY --from=<image>` in a Dockerfile triggers a build-time fetch
/// to whatever host the ref names. This is not a new capability (`FROM` already does it) and the
/// **Dockerfile author is the trust boundary** - they already choose the base images. The fetch itself
/// is HTTPS + TLS-pinned and runs the full pull hardening (sha256 blob verify, layer vetting), so a
/// plain-HTTP metadata endpoint (e.g. cloud IMDS `169.254.169.254`) fails the TLS handshake, not
/// silently exfiltrating. Kept syntactic on purpose: an allow/deny-list of registries is a
/// policy/config concern layered on top, not a job for the ref validator.
pub fn valid_reference(image: &str) -> bool {
    if image.is_empty() || image.len() > 255 {
        return false;
    }
    // Peel an optional `@<algo>:<hex>` digest off the end.
    let name_tag = match image.split_once('@') {
        Some((n, digest)) => {
            let Some((algo, hex)) = digest.split_once(':') else {
                return false;
            };
            if algo.is_empty()
                || hex.len() < 32
                || !algo.bytes().all(|b| b.is_ascii_alphanumeric())
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return false;
            }
            n
        }
        None => image,
    };
    // Split off an optional leading registry host: the first `/`-segment is a registry only if it looks
    // like a host (has a `.`/`:`, or is `localhost`) - matching `parse_ref`'s rule, so the two agree.
    let (registry, rest) = match name_tag.split_once('/') {
        Some((host, r)) if host.contains('.') || host.contains(':') || host == "localhost" => {
            (Some(host), r)
        }
        _ => (None, name_tag),
    };
    if let Some(host) = registry {
        if !valid_registry(host) {
            return false;
        }
    }
    // `rest` = `path[:tag]`. A `:` (host:port already peeled) after the last `/` introduces the tag.
    let (path, tag) = match rest.rsplit_once(':') {
        Some((p, t)) if !t.contains('/') => (p, Some(t)),
        _ => (rest, None),
    };
    if let Some(t) = tag {
        if !valid_tag(t) {
            return false;
        }
    }
    valid_repo_path(path)
}

/// A registry host: dot-separated labels (`[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?`) with an optional
/// `:<port>`. Accepts `localhost`, `ghcr.io`, `registry-1.docker.io`, `host:5000`.
fn valid_registry(host: &str) -> bool {
    let (h, port) = match host.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host, None),
    };
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    if h.is_empty() {
        return false;
    }
    h.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// An image tag: `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`.
fn valid_tag(tag: &str) -> bool {
    let b = tag.as_bytes();
    if b.is_empty() || b.len() > 128 {
        return false;
    }
    let head_ok = b[0].is_ascii_alphanumeric() || b[0] == b'_';
    head_ok
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-')
}

/// A repository path: one or more `/`-separated components, each a lowercase `[a-z0-9]` run with
/// interior `.`/`_`/`-` separators (no leading/trailing separator, no `..`). Rejects uppercase (OCI
/// repos are lowercase), a leading `/`, an empty component, and any `..` traversal.
fn valid_repo_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    path.split('/').all(valid_path_component)
}

/// One repository-path component: `[a-z0-9]+((\.|_|-)+[a-z0-9]+)*` - starts and ends alphanumeric
/// (lowercase), only `.`/`_`/`-` in between, and never a `..`.
fn valid_path_component(c: &str) -> bool {
    let b = c.as_bytes();
    if b.is_empty() {
        return false;
    }
    let is_alnum = |x: u8| x.is_ascii_lowercase() || x.is_ascii_digit();
    if !is_alnum(b[0]) || !is_alnum(b[b.len() - 1]) {
        return false;
    }
    if c.contains("..") {
        return false;
    }
    b.iter()
        .all(|&x| is_alnum(x) || x == b'.' || x == b'_' || x == b'-')
}

/// Explain a manifest that yielded no layers. A registry error body (`UNAUTHORIZED`/`denied`) or an
/// empty body (a bare `401`) almost always means a **private repo you're not logged into**, so point
/// at `kern login` rather than the opaque "no layers"; otherwise the tag is malformed or absent.
/// Is `body` a registry's error document (an `errors[]` with at least one entry), the same reading
/// [`manifest_error`] gives it?
fn is_registry_error(body: &str) -> bool {
    array_after(body, "errors").is_some_and(|arr| !split_objects(arr).is_empty())
}

/// The manifest asked for as `digest` is that one.
///
/// THE REGISTRY'S ANSWER FIRST: a digest it does not have, and a pull past its limit, come back as an
/// `errors[]` document, and hashing that against the digest reported "manifest digest mismatch" with advice to
/// pull again for a damaged blob. MEASURED on Docker Hub: with `alpine@sha256:000...`, and with the limit
/// reached between the index and the manifest of this processor. A body that is not an error is verified.
fn manifest_is(body: &str, digest: &str, registry: &str, repo: &str) -> Result<(), OciError> {
    if is_registry_error(body) {
        return Err(manifest_error(body, registry, repo));
    }
    verify_digest_bytes(body.as_bytes(), digest)
}

fn manifest_error(manifest: &str, registry: &str, repo: &str) -> OciError {
    let low = manifest.to_ascii_lowercase();
    // ⛔ THE CAUSE IS READ FROM THE FIELD THE SPEC DEFINES FOR IT, not from a substring of the whole
    // body. The distribution spec answers an error with `{"errors":[{"code":"...","message":"..."}]}`,
    // so `errors[].code` is the registry DECLARING what happened; `manifest.contains("denied")` is a
    // guess that fires on any body that happens to carry the word - a proxy's HTML interstitial, a
    // `message` quoting a policy, a repository literally named `denied`. What made it visible was
    // exactly that, and the consequence was the sharpest possible: a reader sent to `kern login` for a
    // repository that is public.
    //
    // No code field means the body is NOT an error document, and then nothing here claims to know the
    // cause: the last arm quotes what arrived. That is the honest answer for HTML from a load balancer
    // or a truncated response, and it is one the reader can act on, because the text is in front of
    // them. Codes are uppercased for comparison because the spec's are uppercase and registries have
    // been seen lowercasing them.
    // ⛔ AND THE HUNT IS RESTRICTED TO `errors[]`, not run over the whole document. A later pass
    // round caught this: `all_str_values(manifest, "code")` finds the key ANYWHERE, so a body that
    // embeds `"code":"DENIED"` in some unrelated object - an annotation, a nested policy, a vendor
    // extension - still took the auth arm, which is the same defect one level down from the substring
    // scan it replaced. The spec puts the cause in `errors[].code` and nowhere else, so the array is
    // located first and each of its objects is read on its own.
    //
    // No `errors` array means no declared cause, and `codes` is then empty: every `declared(...)` test
    // answers false and the last arm quotes what arrived, which is the honest end for a document that
    // is not an error document.
    let codes: Vec<String> = array_after(manifest, "errors")
        .map(|arr| {
            split_objects(arr)
                .into_iter()
                .filter_map(|o| first_str(o, "code"))
                .map(|c| c.to_ascii_uppercase())
                .collect()
        })
        .unwrap_or_default();
    let declared = |want: &str| codes.iter().any(|c| c == want);

    // RATE LIMIT first, because it is the one a working setup hits and the one the old wording sent
    // people furthest from. Docker Hub answers an over-quota anonymous pull with HTTP 429 and
    // `{"errors":[{"code":"TOOMANYREQUESTS","message":"You have reached your unauthenticated pull rate
    // limit..."}]}`. That body contains none of the auth keywords below, so it fell through to "no
    // layers in manifest" and a hint about checking the image name - about an image whose name is
    // perfectly correct. Measured against Docker Hub on 2026-08-01 after a burst of pulls across six
    // machines. The registry's own `message` is quoted rather than paraphrased: it is the field the
    // distribution spec provides for exactly this, and it carries the current limit and its URL.
    // `rate limit` in the prose is kept as a SECOND chance on purpose, unlike the auth arm below: the
    // advice it produces (authenticate or wait) is correct for any body that says a rate limit was
    // reached, and wrong for nothing - it never sends the reader at a credential they do not need.
    if declared("TOOMANYREQUESTS") || low.contains("rate limit") {
        let said = first_str(manifest, "message").unwrap_or_default();
        let said = if said.is_empty() {
            String::new()
        } else {
            format!(" - {said}")
        };
        return OciError::Registry(format!(
            "{registry} is rate-limiting this pull of '{repo}'{said}. Authenticate with \
             `kern login {registry}` (an authenticated pull has a much higher quota), or wait and \
             retry - the image name and tag are not the problem"
        ));
    }
    // The tag or the repository genuinely does not exist, and the registry DECLARED it.
    if declared("MANIFEST_UNKNOWN") || declared("NAME_UNKNOWN") {
        let said = first_str(manifest, "message").unwrap_or_default();
        return OciError::Registry(format!(
            "{registry} has no such manifest for '{repo}'{}",
            if said.is_empty() {
                String::new()
            } else {
                format!(" - {said}")
            }
        ));
    }
    // ⛔ AN EMPTY BODY IS NOT EVIDENCE OF A PRIVATE REPO, and reading it as one sent a reader to
    // `kern login` for a problem no login fixes. It used to be folded into `auth_ish` because a bare
    // 401 looks like this - true, and so does a connection that was reset, timed out, or was cut by a
    // proxy, and this function is handed the BODY without the status that would tell them apart.
    //
    // MEASURED 2026-10-16: the suite's cache-path test, run under load average 11, failed with
    // "cannot access 'library/alpine' on registry-1.docker.io - it may be private (run `kern login`)
    // or the tag may not exist" - for the most public image there is, which the same run had pulled
    // successfully moments earlier. Nothing was private and no tag was missing. So the arm says what
    // arrived (nothing) and names both causes, with the one that needs no credentials first, because
    // a reader who runs `kern login` and retries learns nothing from the second failure either.
    if manifest.trim().is_empty() {
        return OciError::Registry(format!(
            "nothing came back from {registry} for '{repo}': the response body was EMPTY. That is \
             what a dropped, timed-out or proxy-filtered connection looks like, and also what a bare \
             `401` looks like - retry first, and if it is reproducible and the repo is private, \
             `kern login {registry}`"
        ));
    }
    // AUTH IS THE ONE ARM THAT MUST NOT GUESS, because `kern login` is the one action that costs the
    // reader a credential and fixes nothing when the diagnosis is wrong.
    if declared("UNAUTHORIZED") || declared("DENIED") {
        OciError::Registry(format!(
            "cannot access '{repo}' on {registry} - it may be private (run `kern login {registry}`) \
             or the tag may not exist"
        ))
    } else {
        // THE LAST RESORT NAMES WHAT ARRIVED, because "no layers in manifest" describes the document
        // and not the reason, and a reader acts on the reason. MEASURED: an explicit `docker.io/`
        // prefix sent kern to a host that answers HTML, and this line reported a manifest problem for
        // a response that was never a manifest - so the diagnosis went to the image name, three
        // falsified hypotheses deep, instead of to the address. The first line of what came back is
        // the cheapest thing that separates "this repository has no layers" from "this is not a
        // registry": scrubbed and clipped, since it is a remote-controlled string.
        let head: String = manifest
            .trim_start()
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect();
        OciError::Registry(if head.is_empty() {
            "no layers in manifest, and the response was empty: is this address a registry?".into()
        } else {
            format!(
                "no layers in manifest: the response begins {head:?}, so this address may not be serving a registry API"
            )
        })
    }
}

/// A target platform for an image (`os/arch`), used to select a manifest from a multi-arch index and
/// to stamp the arch on push. kern models the two arches it runs on (amd64/arm64) and OS `linux`;
/// arm variants (v7/v8) are not selected (a documented limitation). One type so the host default, the
/// `--platform` override, and the push stamp can't drift into three different notions of "arch".
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

impl Platform {
    /// This host's platform: `linux` + the compile-time arch (arm64 on aarch64, else amd64).
    pub fn host() -> Self {
        Platform {
            os: "linux".into(),
            arch: if cfg!(target_arch = "aarch64") {
                "arm64"
            } else {
                "amd64"
            }
            .into(),
        }
    }

    /// Parse a `--platform` string: `os/arch` or a bare `arch` (⇒ `linux/arch`). Arch aliases are
    /// normalised (`x86_64`/`x86-64`→`amd64`, `aarch64`/`arm64v8`→`arm64`). A 3-part `os/arch/variant`
    /// (e.g. `linux/arm/v7`) is rejected legibly - kern doesn't select variants. An unknown arch is
    /// allowed through (the registry error then lists the available arches); a non-`linux` OS is rejected.
    pub fn parse(s: &str) -> Result<Self, OciError> {
        let s = s.trim().to_ascii_lowercase();
        let parts: Vec<&str> = s.split('/').collect();
        let (os, arch) = match parts.as_slice() {
            [a] => ("linux", *a),
            [o, a] => (*o, *a),
            _ => {
                return Err(OciError::Ref(format!(
                    "platform '{s}': use os/arch (e.g. linux/arm64); variants (arm/v7) aren't supported"
                )))
            }
        };
        if os != "linux" {
            return Err(OciError::Ref(format!(
                "platform '{s}': only linux is supported"
            )));
        }
        let arch = match arch {
            "x86_64" | "x86-64" | "amd64" => "amd64",
            "aarch64" | "arm64" | "arm64v8" => "arm64",
            other => other,
        };
        Ok(Platform {
            os: os.into(),
            arch: arch.into(),
        })
    }

    /// Is this the host platform? (A host-equal `--platform` is a no-op - the normal native pull.)
    pub fn is_host(&self) -> bool {
        *self == Platform::host()
    }

    pub fn as_oci_arch(&self) -> &str {
        &self.arch
    }
}

/// Download a blob to `tmp`. curl runs with `--no-progress-meter` - its built-in bar is a mess for a
/// redirected CDN blob (it re-emits the `#=#=#O` connection meter on every hop), so kern prints its
/// own clean per-layer line instead (see `extract_layer`). `-S` still surfaces errors; `-L` follows
/// redirects (registries hand blobs off to a CDN) but `--proto-redir =https` (in `TLS_PIN`) keeps
/// every hop on TLS - a hostile registry can't redirect a blob to `http://`/`file://`. Bearer creds
/// go in a header; Basic creds go via `-K` STDIN (off-argv).
/// curl's exit codes for a TRANSFER THAT BROKE, as opposed to a registry that said no: the name did
/// not resolve (6), no connection (7), HTTP/2 framing or a stream reset (16, 92), a body cut short
/// (18), a stall or timeout (28), a TLS handshake that failed (35), an empty reply (52), a send or
/// receive that failed (55, 56). An HTTP error is exit 22 and is not here: a 401 or a 404 is an
/// answer, and asking again gets the same one.
const TRANSIENT_CURL_EXITS: [i32; 10] = [6, 7, 16, 18, 28, 35, 52, 55, 56, 92];

/// How many times a broken blob transfer is tried again, and the longest wait between two.
const BLOB_RETRIES: u32 = 5;
const BLOB_RETRY_MAX_WAIT_SECS: u64 = 16;

/// Download one blob, CONTINUING it when the connection breaks, as docker's puller does.
///
/// ⛔ WHY: a 5 GB pull died at its last layer with curl exit 92 (an HTTP/2 stream reset by the CDN)
/// and the whole image was lost; the WSL2 guest's DNS then timed out for a while (exit 28 while
/// resolving). MEASURED in the field with Kokoro-FastAPI's image. curl's own `--retry` does not
/// treat 92 as transient, and a retry from byte 0 of a multi-GB layer on a line that just broke is
/// the slowest way to finish. So kern retries the transient codes itself, up to [`BLOB_RETRIES`]
/// times with a doubling wait, and resumes from the bytes already on disk (`-C -`). A server that
/// will not resume (curl 33 or 36) gets a fresh download. Every blob is still verified against its
/// digest afterwards, so a resumed one that came out wrong is refused like any other.
///
/// ⛔ AND A TOKEN THAT EXPIRES MID-PULL IS RENEWED. Docker Hub's anonymous token lasts five minutes,
/// and kern fetched it once per pull: MEASURED in the field, `mmartial/comfyui-nvidia-docker` (a
/// multi-GB CUDA image on a slow line) got `401 Unauthorized` on a blob thirteen minutes in, and the
/// pull died. Docker asks the token endpoint again on a 401; so does kern, through `reauth`, twice at
/// most per blob, so a repository that really is private still fails, with the registry's answer.
fn curl_download_resilient(
    url: &str,
    tmp: &str,
    auth: &Auth,
    what: &str,
    reauth: &dyn Fn() -> Result<Auth, OciError>,
) -> Result<(), OciError> {
    curl_download_resilient_with(url, tmp, auth, what, &STALL_GUARD, 1, reauth)
}

/// [`curl_download_resilient`] with the stall guard and the first wait as parameters, for a test.
#[allow(clippy::too_many_arguments)]
fn curl_download_resilient_with(
    url: &str,
    tmp: &str,
    auth: &Auth,
    what: &str,
    stall_guard: &[&str],
    first_wait_secs: u64,
    reauth: &dyn Fn() -> Result<Auth, OciError>,
) -> Result<(), OciError> {
    let mut wait = first_wait_secs;
    let mut resume = false;
    let mut attempt = 0;
    let mut renewed = 0;
    let mut auth = auth.clone();
    loop {
        match curl_download_code(url, tmp, &auth, stall_guard, resume) {
            Ok(()) => return Ok(()),
            Err(fail) => {
                let code = fail.exit;
                let c = code.unwrap_or(-1);
                // The token ran out under a long transfer: a new one, and the blob continues.
                if fail.http == 401 && renewed < 2 {
                    renewed += 1;
                    eprintln!(
                        "kern: note: {what}: the registry's token expired (401); asking for a new one"
                    );
                    auth = reauth()?;
                    resume = std::fs::metadata(tmp).is_ok_and(|m| m.len() > 0);
                    continue;
                }
                // The server will not continue a partial transfer: start this blob again.
                if c == 33 || c == 36 {
                    let _ = std::fs::remove_file(tmp);
                    resume = false;
                    if attempt < BLOB_RETRIES {
                        attempt += 1;
                        continue;
                    }
                }
                if !TRANSIENT_CURL_EXITS.contains(&c) || attempt >= BLOB_RETRIES {
                    return Err(fail.into_error());
                }
                attempt += 1;
                eprintln!(
                    "kern: note: {what}: the transfer broke (curl exit {c}); continuing it in {wait} s \
                     ({attempt}/{BLOB_RETRIES})"
                );
                std::thread::sleep(std::time::Duration::from_secs(wait));
                wait = (wait * 2).min(BLOB_RETRY_MAX_WAIT_SECS);
                resume = std::fs::metadata(tmp).is_ok_and(|m| m.len() > 0);
            }
        }
    }
}

/// One blob, one curl run, with the stall guard as a parameter so a test can shrink its thirty
/// seconds. Production goes through [`curl_download_resilient`], which is this plus the retries.
#[cfg(test)]
fn curl_download_guarded(
    url: &str,
    tmp: &str,
    auth: &Auth,
    stall_guard: &[&str],
) -> Result<(), OciError> {
    curl_download_code(url, tmp, auth, stall_guard, false).map_err(CurlFail::into_error)
}

/// One curl run for a blob; `Err` carries curl's exit code. `resume` continues `tmp` from its size.
/// Why one curl run for a blob failed: its exit code, and the last HTTP status it saw (0 for none),
/// which is what tells a token that expired (401) from a blob that is not there (404): curl exits 22
/// for both.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CurlFail {
    exit: Option<i32>,
    http: u16,
    /// What curl said on stderr (`-S`), kept for the error a FINAL failure reports. Captured, not
    /// inherited: a 401 that a new token then answers printed `curl: (22) The requested URL
    /// returned error: 401` above a pull that went on to succeed.
    said: String,
}

impl CurlFail {
    /// The error a blob that will not be retried reports: curl's exit and its own sentence.
    fn into_error(self) -> OciError {
        let said = self.said.trim();
        OciError::Tool(
            "curl",
            if said.is_empty() {
                format!("download failed ({})", crate::net::exit_words(self.exit))
            } else {
                format!(
                    "download failed ({}): {said}",
                    crate::net::exit_words(self.exit)
                )
            },
        )
    }
}

fn curl_download_code(
    url: &str,
    tmp: &str,
    auth: &Auth,
    stall_guard: &[&str],
    resume: bool,
) -> Result<(), CurlFail> {
    let mut cmd = Command::new("curl");
    if resume {
        cmd.args(["-C", "-"]);
    }
    // The status, on stdout (the body goes to `-o`): the one way to see a 401 behind exit 22.
    cmd.args(["-w", "%{http_code}"]).stdout(Stdio::piped());
    // `--fail`: AN HTTP ERROR IS NOT A BLOB. Without it curl writes a 403 or 503 body to `-o` and
    // exits 0 (measured: curl 8.5.0, a 503 answered with exit 0 and an empty file), and the caller
    // then refuses the pull as a digest mismatch with no retry.
    cmd.args(["--no-progress-meter", "-S", "-L", "--fail"])
        .args(pin_for_url(url))
        .args(stall_guard)
        .args([
            "--max-redirs",
            "10",
            "--connect-timeout",
            "10",
            "--max-time",
            BLOB_MAX_SECONDS,
            // Bound the download itself: a hostile registry could otherwise stream an arbitrarily large
            // body for the whole `--max-time` window and fill the disk before any size check runs. The
            // uncompressed layer is separately capped in `check_layer_safe`; this bounds the compressed
            // fetch. Generous enough for any realistic layer.
            "--max-filesize",
            MAX_LAYER_DOWNLOAD_BYTES,
            "-o",
            tmp,
        ]);
    // Held to the end of this function: curl reads the file when it starts.
    let header_file = match auth
        .bearer_header()
        .map(|h| HeaderFile::new(&h))
        .transpose()
    {
        Ok(f) => f,
        Err(e) => {
            return Err(CurlFail {
                exit: None,
                http: 0,
                said: e.to_string(),
            })
        }
    };
    if let Some(h) = &header_file {
        cmd.args(["-H", h.arg()]);
    }
    // This re-hand-rolls the `-K -` STDIN plumbing that `net::curl_with_config` owns because it needs
    // a different I/O shape: stream to `-o tmp`, the status on stdout and curl's `-S` errors captured
    // for the caller (see `CurlFail::said`) - so it can't reuse that helper.
    let basic_cfg = auth.basic_config();
    if basic_cfg.is_some() {
        cmd.args(["-K", "-"]).stdin(Stdio::piped());
    }
    cmd.arg("--").arg(url).stderr(Stdio::piped());
    let none = || CurlFail {
        exit: None,
        http: 0,
        said: String::new(),
    };
    let mut child = cmd.spawn().map_err(|_| none())?;
    if let (Some(cfg), Some(mut sin)) = (basic_cfg, child.stdin.take()) {
        use std::io::Write;
        let _ = sin.write_all(cfg.as_bytes()); // drop closes stdin → curl proceeds
    }
    let out = child.wait_with_output().map_err(|_| none())?;
    if !out.status.success() {
        let http = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        return Err(CurlFail {
            exit: out.status.code(),
            http,
            said: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(())
}

/// Pre-download the config blob + every layer blob in ONE `curl` process - `--next` between requests
/// makes curl reuse the SAME keep-alive connection, so the whole set pays ONE TLS handshake instead of
/// one per blob (the measured cold-pull bottleneck: each separate `curl` process re-handshakes to the
/// registry host). Best-effort and TRANSPORT-ONLY: each blob is written to the exact tmp path
/// `fetch_config` / `download_layer` use, so they find it and skip their own fetch; every blob is still
/// sha256-verified and every layer vetted + merged no-follow by the caller - byte-identical to the
/// per-blob path. Scoped to Bearer / anonymous auth (the public path - ~all of Docker Hub & GHCR): a
/// Basic-credential registry returns early, leaving the audited off-argv `-K` credential plumbing
/// untouched. On ANY curl failure every partial tmp is removed, so the caller's per-blob path re-runs.
fn download_blobs_oneconn(
    registry: &str,
    repo: &str,
    manifest: &str,
    layers: &[String],
    auth: &Auth,
    dest: &Path,
) {
    // Escape hatch (like KERN_NO_PREFETCH): opt out of the one-connection batch and let the per-blob
    // path run. For A/B measuring, or if a registry mishandles `--next` connection reuse.
    if kern_common::env_flag("KERN_NO_BLOB_BATCH") {
        return;
    }
    // Basic creds go off-argv via `-K` stdin; do NOT reshape that into a `--next` chain - fall back.
    let bearer_file = match auth {
        Auth::Basic { .. } => return,
        Auth::Bearer(t) => match HeaderFile::new(&format!("Authorization: Bearer {t}")) {
            Ok(f) => Some(f),
            Err(_) => return,
        },
        Auth::None => None,
    };
    let bearer: Option<&str> = bearer_file.as_ref().map(HeaderFile::arg);
    // (url, tmp_path) for the config blob (if present) then each layer, in order - the exact tmp paths
    // `fetch_config` and `download_layer` expect.
    let mut blobs: Vec<(String, std::path::PathBuf)> = Vec::new();
    let mut blob_digests: Vec<String> = Vec::new();
    if let Some(d) = object_after(manifest, "config").and_then(|d| first_str(d, "digest")) {
        blobs.push((
            format!("{}/v2/{repo}/blobs/{d}", reg_base(registry)),
            dest.join(".kern-image-config.json"),
        ));
        blob_digests.push(d.to_string());
    }
    // The layers the ranged download takes, which this batch leaves to it.
    let ranged = !kern_common::env_flag("KERN_NO_RANGED_PULL");
    let sizes = if ranged {
        layer_sizes(manifest)
    } else {
        Vec::new()
    };
    let is_large = |dig: &str| {
        sizes
            .iter()
            .any(|(d, s)| d == dig && !ranged_plan(*s).is_empty())
    };
    for (i, dig) in layers.iter().enumerate() {
        if is_large(dig) {
            continue;
        }
        let tmp = layer_tmp_path(dest, i, dig);
        // A LAYER ALREADY HERE AND VERIFIED IS NOT DOWNLOADED AGAIN: it was kept from an interrupted
        // pull (see `salvage_layer_blobs`). One that does not verify is a partial download: removed,
        // and fetched in full below.
        if tmp.exists() {
            if verify_digest(&tmp, dig).is_ok() {
                continue;
            }
            let _ = std::fs::remove_file(&tmp);
        }
        blobs.push((format!("{}/v2/{repo}/blobs/{dig}", reg_base(registry)), tmp));
        blob_digests.push(dig.clone());
    }
    if blobs.len() < 2 {
        return; // 0-1 blobs: no second request to share a connection with - nothing to save.
    }
    // Build one `curl` command, a `--next`-separated segment per blob. curl RESETS per-request options
    // at `--next`, so the TLS pin + size cap + `-o` + Bearer header MUST be repeated on every segment
    // (dropping the pin on a later segment would silently weaken it - hence per-segment, identical to
    // `curl_download`'s single-blob options).
    let tmp_strs: Vec<String> = blobs
        .iter()
        .map(|(_, t)| t.to_string_lossy().into_owned())
        .collect();
    let mut args: Vec<&str> = Vec::new();
    for (i, (url, _)) in blobs.iter().enumerate() {
        if i > 0 {
            args.push("--next");
        }
        args.push("--no-progress-meter");
        args.push("-S");
        args.push("-L");
        args.push("--fail");
        args.extend_from_slice(pin_for_url(url));
        args.push("--max-redirs");
        args.push("10");
        args.push("--connect-timeout");
        args.push("10");
        args.push("--max-time");
        args.push(BLOB_MAX_SECONDS);
        args.extend_from_slice(&STALL_GUARD);
        args.push("--max-filesize");
        args.push(MAX_LAYER_DOWNLOAD_BYTES);
        args.push("-o");
        args.push(tmp_strs[i].as_str());
        if let Some(h) = bearer {
            args.push("-H");
            args.push(h);
        }
        // The URL goes POSITIONAL (no `--`): a leading `--` ends option parsing for the segment and
        // then swallows the following `--next` (breaking every later segment's `-o`, sending its body
        // to stdout). Safe without it - the URL always comes from `reg_base` (`https://…`, never `-`)
        // and `--proto =https` above rejects any non-https anyway.
        args.push(url.as_str());
    }
    // EVERY BLOB IS VERIFIED, WHATEVER CURL RETURNS: a `--next` batch exits with the status of its
    // LAST transfer only, so a blob that failed in the middle of a successful-looking batch was used
    // as it was (measured in the field). And a FAILED BATCH KEEPS WHAT IT GOT RIGHT: it used to delete
    // every blob it had written, so a connection that dropped on the last layer threw away the layers
    // already complete. Only a blob that does not match is removed; the per-blob path fetches it.
    let _ = crate::net::curl(&args);
    for ((_, t), digest) in blobs.iter().zip(blob_digests.iter()) {
        if verify_digest(t, digest).is_err() {
            let _ = std::fs::remove_file(t);
        }
    }
}

/// A layer at least this large is fetched in byte ranges over several connections at once.
const RANGED_MIN_BYTES: u64 = 256 << 20;
/// About how much of a blob one connection carries, which sets how many connections a blob gets.
const RANGED_PART_BYTES: u64 = 128 << 20;
/// The most connections one blob gets.
const RANGED_MAX_PARTS: u64 = 8;

/// The inclusive byte ranges `(first, last)`, as HTTP writes them, a blob of `size` bytes is fetched
/// in: none below [`RANGED_MIN_BYTES`], else one per [`RANGED_PART_BYTES`], between 2 and
/// [`RANGED_MAX_PARTS`], covering every byte once and in order.
fn ranged_plan(size: u64) -> Vec<(u64, u64)> {
    if size < RANGED_MIN_BYTES {
        return Vec::new();
    }
    let parts = (size / RANGED_PART_BYTES).clamp(2, RANGED_MAX_PARTS);
    let chunk = size.div_ceil(parts);
    (0..parts)
        .map(|i| (i * chunk, ((i + 1) * chunk).min(size) - 1))
        .filter(|(first, last)| first <= last)
        .collect()
}

/// Each layer's digest and the size its manifest declares, in manifest order.
/// Images smaller than this download in a few seconds and get no byte counter.
const WATCH_MIN_BYTES: u64 = 16 << 20;

/// A line on stderr with the bytes downloaded so far, the total and the rate, while the layer
/// downloads run. Redrawn in place on a terminal (`\r`), a plain line every few seconds otherwise.
/// Reads only the sizes of the blob files the downloads write in `dest` (`.kern-layer-*`, the
/// ranged parts included), so it touches no download. Stops, its thread joined, when dropped.
struct DownloadWatch {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DownloadWatch {
    fn start(image: &str, dest: &Path, total: u64) -> Self {
        use std::io::IsTerminal;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        if total < WATCH_MIN_BYTES || !kern_common::progress_wanted() {
            return Self { stop, thread: None };
        }
        let redraw = match kern_common::progress_mode() {
            kern_common::ProgressMode::Tty => true,
            kern_common::ProgressMode::Plain => false,
            _ => std::io::stderr().is_terminal(),
        };
        let (image, dest, flag) = (image.to_string(), dest.to_path_buf(), stop.clone());
        let thread = std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            let tick = std::time::Duration::from_millis(250);
            let every = if redraw { 1 } else { 20 };
            let (mut seen, mut n, mut drew) = (0u64, 0u32, false);
            while !flag.load(std::sync::atomic::Ordering::Acquire) {
                std::thread::sleep(tick);
                n += 1;
                // The highest seen, at most the total: the parts and the blob they are joined
                // into exist together for a moment.
                seen = seen.max(blob_bytes(&dest)).min(total);
                if n % every == 0 && seen > 0 {
                    let line = download_line(&image, seen, total, t0.elapsed());
                    if redraw {
                        // The carriage return in the value: the line itself starts `kern: `.
                        let redrawn = format!("\r{line}   ");
                        eprint!("{redrawn}");
                    } else {
                        eprintln!("{line}");
                    }
                    drew = true;
                }
            }
            if drew && redraw {
                eprintln!();
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for DownloadWatch {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The bytes of the layer blobs being downloaded into `dest`, their ranged parts included.
fn blob_bytes(dest: &Path) -> u64 {
    std::fs::read_dir(dest).map_or(0, |rd| {
        rd.filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".kern-layer-"))
            .filter_map(|e| e.metadata().ok())
            .map(|m| m.len())
            .sum()
    })
}

/// `kern: pulling IMAGE: 120 of 293 MB, 14.2 MB/s`, the rate averaged since the start.
fn download_line(image: &str, done: u64, total: u64, took: std::time::Duration) -> String {
    let mb = |b: u64| b as f64 / 1e6;
    let secs = took.as_secs_f64().max(0.001);
    format!(
        "kern: pulling {image}: {:.0} of {:.0} MB, {:.1} MB/s",
        mb(done),
        mb(total),
        mb(done) / secs
    )
}

fn layer_sizes(manifest: &str) -> Vec<(String, u64)> {
    let Some(arr) = array_after(manifest, "layers") else {
        return Vec::new();
    };
    split_objects(arr)
        .into_iter()
        .filter_map(|o| Some((first_str(o, "digest")?, u64_field(o, "size")?)))
        .collect()
}

/// Pre-download every layer of at least [`RANGED_MIN_BYTES`] in byte ranges, several connections
/// at once, to the tmp path `download_layer` reads.
///
/// MEASURED BOTTLENECK, the images an AI stack runs: `ollama/ollama` is four layers, one of them
/// 3.25 GB, and one connection to Docker Hub's CDN carried it at 0.7 to 1.7 MB/s while a second,
/// independent connection to the same blob took 2.1 MB/s on top: the link had room and the single
/// stream did not use it. Docker parallelises across layers, so a single large one is one stream
/// there too.
///
/// TRANSPORT-ONLY, like the batch beside it: the joined blob is sha256-verified against the
/// manifest's digest before it is left in place, and the extraction path checks it again. Anything
/// else (a registry that does not answer a range with 206, a part that is not its exact length, a
/// digest mismatch) removes every file it wrote, and the ordinary path fetches the layer whole.
/// Bearer and anonymous only, for the reason the batch gives: a Basic credential travels off-argv.
fn download_large_layers_ranged(
    registry: &str,
    repo: &str,
    manifest: &str,
    layers: &[String],
    auth: &Auth,
    dest: &Path,
) {
    if kern_common::env_flag("KERN_NO_RANGED_PULL") {
        return;
    }
    if matches!(auth, Auth::Basic { .. }) {
        return;
    }
    // A FRESH TOKEN EACH TIME ONE IS NEEDED: a large layer takes longer than a registry's token
    // lives (Docker Hub's: five minutes). The one this pull started with is the fallback.
    let header = || {
        let fresh = match auth {
            Auth::Bearer(_) => discover_auth(registry, repo).ok(),
            _ => None,
        };
        match fresh.as_ref().unwrap_or(auth) {
            Auth::Bearer(t) => Some(format!("Authorization: Bearer {t}")),
            _ => None,
        }
    };
    let sizes = layer_sizes(manifest);
    for (i, dig) in layers.iter().enumerate() {
        let Some(size) = sizes.iter().find(|(d, _)| d == dig).map(|(_, s)| *s) else {
            continue;
        };
        let plan = ranged_plan(size);
        if plan.is_empty() {
            continue;
        }
        let tmp = layer_tmp_path(dest, i, dig);
        if tmp.exists() && verify_digest(&tmp, dig).is_ok() {
            continue;
        }
        let url = format!("{}/v2/{repo}/blobs/{dig}", reg_base(registry));
        kern_common::progress!(
            "→ layer {}: {:.2} GB over {} connections at once",
            i + 1,
            size as f64 / 1e9,
            plan.len()
        );
        if !download_ranged(&url, &tmp, dig, &plan, &header) {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// The curl arguments for one byte range of `url` written to `out`: the batch's own options, plus
/// the range, a size cap equal to the range, and the status code on stdout.
fn ranged_args<'a>(
    url: &'a str,
    out: &'a str,
    range: &'a str,
    cap: &'a str,
    bearer: Option<&'a str>,
) -> Vec<&'a str> {
    let mut args: Vec<&str> = vec!["--no-progress-meter", "-S", "-L", "--fail"];
    args.extend_from_slice(pin_for_url(url));
    args.extend_from_slice(&[
        "--max-redirs",
        "10",
        "--connect-timeout",
        "10",
        "--max-time",
        BLOB_MAX_SECONDS,
    ]);
    args.extend_from_slice(&STALL_GUARD);
    // A RANGE THE SERVER IGNORES IS STOPPED AT ONCE: a 200 carrying the whole blob declares a length
    // above this cap, and curl refuses it before the body.
    args.extend_from_slice(&[
        "--max-filesize",
        cap,
        "-r",
        range,
        "-o",
        out,
        "-w",
        "%{http_code}",
    ]);
    if let Some(h) = bearer {
        args.extend_from_slice(&["-H", h]);
    }
    args.push(url);
    args
}

/// Fetch `url` into `tmp` in the ranges of `plan`, all at once, then join and verify the blob
/// against `digest`. `true` only when the blob at `tmp` is the one the digest names; every part is
/// removed either way.
fn download_ranged(
    url: &str,
    tmp: &Path,
    digest: &str,
    plan: &[(u64, u64)],
    header: &dyn Fn() -> Option<String>,
) -> bool {
    // The header goes to curl in a file (see `HeaderFile`), held until every range has run.
    let first_header = header().and_then(|h| HeaderFile::new(&h).ok());
    let bearer = first_header.as_ref().map(HeaderFile::arg);
    let part = |j: usize| tmp.with_extension(format!("part{j}"));
    let cleanup = || {
        for j in 0..plan.len() {
            let _ = std::fs::remove_file(part(j));
        }
    };
    // A PROBE FIRST, ONE BYTE: a server that does not answer a range with 206 would otherwise be
    // asked for the whole blob once per connection.
    let probe = part(plan.len());
    let probe_s = probe.to_string_lossy().into_owned();
    let answered = curl(&ranged_args(url, &probe_s, "0-0", "1", bearer));
    let probe_ok = answered.as_deref().is_ok_and(|o| o == b"206")
        && std::fs::metadata(&probe).is_ok_and(|m| m.len() == 1);
    let _ = std::fs::remove_file(&probe);
    if !probe_ok {
        return false;
    }
    let ranges: Vec<(String, String, String)> = plan
        .iter()
        .enumerate()
        .map(|(j, (first, last))| {
            (
                part(j).to_string_lossy().into_owned(),
                format!("{first}-{last}"),
                (last - first + 1).to_string(),
            )
        })
        .collect();
    let run = |j: usize, bearer: Option<&str>| -> bool {
        let (Some((out, range, cap)), Some((first, last))) = (ranges.get(j), plan.get(j)) else {
            return false;
        };
        let args = ranged_args(url, out, range, cap, bearer);
        let got = Command::new("curl")
            .args(&args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        let want = last - first + 1;
        got.is_ok_and(|o| o.status.success() && o.stdout == b"206")
            && std::fs::metadata(out).is_ok_and(|m| m.len() == want)
    };
    // All at once, one thread per range; a range that failed gets ONE more attempt, alone.
    let firsts: Vec<bool> = std::thread::scope(|sc| {
        let handles: Vec<_> = (0..plan.len())
            .map(|j| sc.spawn(move || run(j, bearer)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(false))
            .collect()
    });
    // The retry asks for its own token: the first may have expired while the others finished.
    let retry_header = if firsts.iter().all(|ok| *ok) {
        None
    } else {
        header().and_then(|h| HeaderFile::new(&h).ok())
    };
    let whole = firsts
        .iter()
        .enumerate()
        .all(|(j, ok)| *ok || run(j, retry_header.as_ref().map(HeaderFile::arg)));
    if !whole {
        cleanup();
        return false;
    }
    // Joined in order, each part removed as soon as it is copied, so the disk holds the blob and at
    // most one part beside it.
    let joined = (|| -> std::io::Result<()> {
        let mut out = std::fs::File::create(tmp)?;
        for j in 0..plan.len() {
            let mut f = std::fs::File::open(part(j))?;
            std::io::copy(&mut f, &mut out)?;
            drop(f);
            std::fs::remove_file(part(j))?;
        }
        out.sync_all()
    })();
    cleanup();
    joined.is_ok() && verify_digest(tmp, digest).is_ok()
}

/// Drop every control character. The single definition of that rule in this crate: it is a security
/// property in two different places (a credential must not inject a curl directive, a registry's
/// error text must not inject a terminal escape), and two spellings of one rule is how one of them
/// silently stops matching the other.
fn without_control_chars(s: &str) -> String {
    s.chars()
        .filter(|c| !kern_common::is_terminal_unsafe(*c))
        .collect()
}

/// The registry's OWN diagnosis, lifted out of an auth/token error body and SCRUBBED.
///
/// ONE FUNCTION, TWO CALLERS, and the second is why it exists. The token-fetch path carried a remote
/// `message` into an error and stripped its control characters, with a test pinning that rule; the
/// credential check `kern login` runs was then written beside it and lifted the same field WITHOUT
/// the strip, because the rule lived in an expression rather than in a name. A registry that answers
/// a failed login with `denied\e[2K\e[1A\e[32m logged in` repaints the line above it and leaves
/// the operator reading a success that did not happen.
///
/// Control characters include newline and tab, which is also what keeps a multi-line reply from
/// breaking a single-line error. An empty or whitespace-only value is `None`: a registry that says
/// nothing must not produce an error that says nothing either.
fn registry_diagnosis(body: &str) -> Option<String> {
    // A CAP, BECAUSE LENGTH IS ITSELF A WAY TO HIDE SOMETHING. Scrubbing decides WHICH characters
    // reach the terminal and says nothing about HOW MANY. MEASURED on 2026-09-19: a hostile token
    // endpoint on loopback put 1 MB of its own text on the terminal through `kern pull`, and curl's
    // `--max-filesize` allows eight. No cursor is moved and no colour is set; the scrollback simply
    // carries away whatever the reader was meant to see, which is the same end by a duller means.
    // A registry's own diagnosis is a sentence - Hub says `incorrect username or password`, GHCR
    // says `DENIED` - so the cap is far above any real one and the overflow is ANNOUNCED rather
    // than silently dropped, or a truncated message would read as the registry's whole answer.
    const MAX: usize = 200;
    first_str(body, "message")
        .or_else(|| first_str(body, "details"))
        .or_else(|| first_str(body, "error_description"))
        .or_else(|| first_str(body, "error"))
        .map(|m| without_control_chars(&m))
        .filter(|m| !m.trim().is_empty())
        .map(|m| {
            if m.chars().count() <= MAX {
                m
            } else {
                let head: String = m.chars().take(MAX).collect();
                format!(
                    "{head}… (the registry sent {} characters; truncated)",
                    m.chars().count()
                )
            }
        })
}

/// Escape a value for curl's `-K` config double-quoted string: backslash-escape `\` and `"`, and
/// DROP control characters (`\n`/`\r`/…). A newline would otherwise close the `user = "…"` line and
/// let a crafted credential inject an arbitrary curl directive; control chars can't appear in a valid
/// HTTP Basic credential anyway. (`kern login` already reads a single line, so this is defence in
/// depth against a hand-edited credentials file.)
fn curl_cfg_escape(s: &str) -> String {
    without_control_chars(s)
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// How to authenticate requests to a registry, discovered from its `WWW-Authenticate` challenge.
/// `Clone` so a layer prefetch thread can carry its own copy (Bearer token / Basic creds are Strings).
#[derive(Clone)]
pub(crate) enum Auth {
    /// Open (or already-satisfied) - no `Authorization` header.
    None,
    /// A short-lived Bearer token from the registry's token endpoint (Docker Hub, GHCR, GitLab,
    /// Harbor, quay, …). Sent as a header (tokens are not the long-lived secret).
    Bearer(String),
    /// HTTP Basic - the `kern login` credentials, sent to curl **off-argv** via a `-K` STDIN config.
    Basic { user: String, pass: String },
}

impl Auth {
    /// The `Authorization: Bearer …` header, if this is a Bearer auth.
    fn bearer_header(&self) -> Option<String> {
        match self {
            Auth::Bearer(t) => Some(format!("Authorization: Bearer {t}")),
            _ => None,
        }
    }
    /// A curl `-K` config line carrying the Basic credentials off-argv, if this is Basic auth.
    fn basic_config(&self) -> Option<String> {
        match self {
            Auth::Basic { user, pass } => Some(curl_user_config(user, pass)),
            _ => None,
        }
    }
}

/// The single place that renders stored credentials into curl's `-K` config `user = "u:p"` line,
/// with the control-char/quote escaping ([`curl_cfg_escape`]) that stops a crafted credential from
/// injecting a curl directive. Every credential-bearing request goes through here.
fn curl_user_config(user: &str, pass: &str) -> String {
    format!(
        "user = \"{}:{}\"\n",
        curl_cfg_escape(user),
        curl_cfg_escape(pass)
    )
}

/// Discover how to authenticate to `registry` for pulling `repo`, via the standard registry-v2
/// `WWW-Authenticate` challenge - so ANY compliant registry works (Docker Hub, GHCR, GitLab, Harbor,
/// quay, self-hosted `distribution`), not just Docker Hub. Pings `/v2/`: a `200` means no auth is
/// needed; a `401` carries the challenge. For a `Bearer` challenge we fetch a pull-scoped token from
/// the advertised realm (anonymously, or upgraded with `kern login` credentials for private repos);
/// for a `Basic` challenge we carry the credentials directly. Credentials always travel to curl via a
/// `-K` STDIN config, never argv, so another same-uid process can't read them from `/proc/<pid>/cmdline`.
fn discover_auth(registry: &str, repo: &str) -> Result<Auth, OciError> {
    discover_auth_scoped(registry, repo, "pull")
}

/// Like [`discover_auth`] but for an explicit `action` scope - `"pull"` for reads, `"push,pull"` for
/// an upload (`kern push`). Push needs a write-scoped token; everything else in the challenge dance
/// (realm/service parsing, credential-host trust, off-argv creds) is identical, so it's shared here.
pub(crate) fn discover_auth_scoped(
    registry: &str,
    repo: &str,
    action: &str,
) -> Result<Auth, OciError> {
    let headers = match crate::net::head_headers(&format!("{}/v2/", reg_base(registry))) {
        Ok(h) => h,
        // A registry that won't answer the ping (older/odd) - fall back to anonymous and let the
        // manifest fetch surface a clear error if auth turns out to be required.
        Err(_) => return Ok(Auth::None),
    };
    if http_status(&headers) != 401 {
        return Ok(Auth::None); // open registry, or already authorized
    }
    let creds = kern_common::registry_auth::lookup(registry);
    match parse_www_authenticate(&headers) {
        Some(Challenge::Bearer { realm, service }) => {
            // Ask the token endpoint for a token scoped to this repo + action. The realm/service come
            // from the (TLS-authenticated) challenge; the scope we request ourselves.
            let scope = format!("repository:{repo}:{action}");
            let sep = if realm.contains('?') { '&' } else { '?' };
            let url = format!("{realm}{sep}service={service}&scope={scope}");
            let mut base = vec!["-sSL"];
            base.extend_from_slice(reg_pin(registry));
            base.extend_from_slice(&[
                "--max-redirs",
                "5",
                "--max-filesize",
                "8000000", // a token response is tiny - cap it so a hostile realm can't OOM us
                "--connect-timeout",
                "10",
                "--max-time",
                "60",
                "--",
                url.as_str(),
            ]);
            // CREDENTIAL SAFETY (CVE-2020-15157 class): only send the stored credentials to the token
            // endpoint if its host belongs to the SAME registry (same host, or a subdomain of the
            // registry's parent domain - e.g. Docker Hub's registry-1.docker.io ↔ auth.docker.io). A
            // hostile/compromised registry could otherwise advertise `realm="https://evil/token"` and
            // harvest the creds the user stored for it. If the realm is foreign we withhold the creds
            // and fetch an ANONYMOUS token instead (fine for public repos; a private one then fails
            // with a clear 401), warning so it's never a silent behaviour change.
            let send_creds = creds
                .as_ref()
                .filter(|_| realm_host_trusted(&realm, registry));
            if creds.is_some() && send_creds.is_none() {
                eprintln!(
                    "kern: withholding credentials - {registry} pointed its auth to a different host \
                     ({realm}); fetching an anonymous token instead"
                );
            }
            let body = match send_creds {
                Some((user, pass)) => {
                    crate::net::curl_with_config(&base, &curl_user_config(user, pass))?
                }
                None => curl(&base)?,
            };
            let s = String::from_utf8_lossy(&body);
            // Docker uses `token`; GHCR/others use `access_token` (both per the OAuth2 token spec).
            let token_in = |s: &str| first_str(s, "token").or_else(|| first_str(s, "access_token"));
            let tok = match token_in(&s) {
                Some(t) => t,
                // STORED CREDENTIALS REFUSED ON A PULL: ask once more without them. MEASURED on a real
                // stack (2026-11-18, ghcr.io, a public image): credentials saved by an old `kern login`
                // were sent, ghcr.io answered DENIED, and the pull failed, while an anonymous token for
                // the same image came back at once. A public image does not need them; a private one
                // is refused anonymously too, and then the error below says which case it is. A push
                // never retries: without credentials it cannot succeed, and the account's refusal is
                // the answer.
                None if action == "pull" && send_creds.is_some() => {
                    let anon = curl(&base)?;
                    let anon = String::from_utf8_lossy(&anon);
                    match token_in(&anon) {
                        Some(t) => {
                            eprintln!(
                                "kern: the credentials stored for {registry} were refused; pulled anonymously (fine for a \
                                 public image). Fix them with `kern login {registry}`, or remove \
                                 them with `kern logout {registry}`"
                            );
                            t
                        }
                        None => {
                            return Err(match registry_diagnosis(&s) {
                                Some(m) => OciError::Registry(format!(
                                    "{registry} refused the token request: {m} (the credentials \
                                     stored for it were sent and refused, and so was an anonymous \
                                     request: the image is private or the name is wrong, and those \
                                     credentials cannot read it. Check the name, or run `kern \
                                     login {registry}` again)"
                                )),
                                None => {
                                    OciError::Registry("no auth token in token response".into())
                                }
                            })
                        }
                    }
                }
                None => {
                    // A token endpoint that refuses answers with the registry's OWN diagnosis, and
                    // that is the only thing here worth reading. GHCR replies
                    // `{"errors":[{"code":"DENIED","message":"requested access to the resource is
                    // denied"}]}` when the account cannot write that namespace, and this used to be
                    // reported as "no auth token in token response" with a hint to run `kern login`,
                    // to a user who had just run `kern login` successfully. Measured on a real push
                    // to ghcr.io: the generic message sent the reader looking at the wrong thing.
                    // Carry the registry's message through, and keep the generic one only when the
                    // response has nothing to say.
                    //
                    // SCRUBBED: this text comes from a REMOTE server and is about to be printed to
                    // the operator's terminal. A hostile or compromised registry could answer with
                    // ANSI escapes and repaint the line, hide what it did, or move the cursor. kern
                    // already strips control characters from every other untrusted string it shows
                    // (registry search results, cached image refs); carrying a remote message
                    // through without the same filter would have opened that hole in the one place
                    // where the text is guaranteed to be attacker-influenced. Control characters
                    // include newline and tab, which is also what keeps a multi-line reply from
                    // breaking the single-line error format.
                    let refusal = match registry_diagnosis(&s) {
                        Some(m) if send_creds.is_some() => OciError::Registry(format!(
                            "{registry} refused the token request: {m} (the credentials reached it, \
                             so this is about what that account may do with this name, not about \
                             logging in again)"
                        )),
                        Some(m) => OciError::Registry(format!(
                            "{registry} refused the token request: {m} (no credentials were sent: \
                             if the image is private, run `kern login {registry}`)"
                        )),
                        None => OciError::Registry("no auth token in token response".into()),
                    };
                    return Err(refusal);
                }
            };
            Ok(Auth::Bearer(tok))
        }
        Some(Challenge::Basic) => {
            let (user, pass) = creds.ok_or_else(|| {
                OciError::Registry(format!(
                    "{registry} requires authentication - run `kern login {registry}`"
                ))
            })?;
            Ok(Auth::Basic { user, pass })
        }
        // A 401 with no recognizable scheme: nothing we can do but try anonymously.
        None => Ok(Auth::None),
    }
}

/// Whether it's safe to send the registry's stored credentials to a Bearer `realm` (token endpoint).
/// True only when the realm host is the registry host, or a subdomain of the registry's parent domain
/// (so Docker Hub's `registry-1.docker.io` trusts `auth.docker.io`, but no registry can point auth at
/// an unrelated host to harvest creds - the CVE-2020-15157 credential-leak class). The realm must be
/// `https://`. Both hosts are parsed the SAME way curl resolves them (userinfo + port stripped, see
/// [`host_from_authority`]) - a parser differential here would itself be an allowlist bypass.
fn realm_host_trusted(realm: &str, registry: &str) -> bool {
    let reg_host = host_from_authority(registry.split('/').next().unwrap_or(registry));
    let Some(after) = realm.strip_prefix("https://") else {
        return false; // non-TLS realm → never trust creds to it
    };
    let realm_host = host_from_authority(after.split(['/', '?', '#']).next().unwrap_or(after));
    if realm_host.is_empty() {
        return false;
    }
    // EXACT host match is always trusted.
    if realm_host == reg_host {
        return true;
    }
    // Otherwise, trust ONLY a known, hardcoded registry↔auth mapping. The old rule trusted ANY sibling
    // under the registry's parent domain (`realm_host.ends_with(".{parent}")`) - but on shared PaaS /
    // hosting / a delegated-subdomain org, an attacker who controls a sibling subdomain (say
    // `attacker.acme.com`) could make a hostile `registry.acme.com` point its auth realm there and
    // harvest the user's long-lived, WRITE-scoped `kern login` password. Credentials must never go to a
    // host the user didn't log into unless it's a real, known auth endpoint. (Hacker-mode audit.)
    known_auth_pair(&reg_host, &realm_host)
}

/// The hardcoded registry-host ↔ auth-realm-host pairs kern trusts for sending stored credentials to a
/// DIFFERENT host than the one the user logged into. Only well-known public registries whose auth lives
/// on a sibling host belong here - never a generic parent-domain rule (which a hostile sibling abuses).
fn known_auth_pair(reg_host: &str, realm_host: &str) -> bool {
    const PAIRS: &[(&str, &str)] = &[
        // Docker Hub: the registry is registry-1.docker.io, its token realm is auth.docker.io.
        ("registry-1.docker.io", "auth.docker.io"),
        ("docker.io", "auth.docker.io"),
        ("index.docker.io", "auth.docker.io"),
    ];
    PAIRS
        .iter()
        .any(|(r, a)| *r == reg_host && *a == realm_host)
}

/// The host of a URL authority as curl would dial it: drop any `userinfo@` (curl uses the part after
/// the LAST `@` as the host - a `realm="https://trusted:0@evil.com/…"` connects to `evil.com`, NOT
/// `trusted`) and any `:port`, lowercased (DNS is case-insensitive). Parsing the host the same way
/// curl resolves it is what keeps [`realm_host_trusted`] sound.
fn host_from_authority(authority: &str) -> String {
    let host = authority.rsplit('@').next().unwrap_or(authority);
    host.split(':').next().unwrap_or(host).to_ascii_lowercase()
}

/// The auth scheme advertised in a registry's `WWW-Authenticate` challenge header.
enum Challenge {
    Bearer { realm: String, service: String },
    Basic,
}

/// Does `registry` ACCEPT these credentials? The check `kern login` runs before it stores anything.
///
/// IT USED TO STORE WHATEVER IT WAS GIVEN AND PRINT `logged in`. MEASURED: `kern login --username
/// AWS` with the password `x` answered `logged in to registry-1.docker.io as AWS` and wrote that
/// pair to the credential store, over whatever was there. Two things follow from a login that
/// cannot fail, and both were live. A CI job runs
/// `aws ecr get-login-password | kern login --username AWS --password-stdin <ecr>` and continues on
/// exit 0, so an expired or empty token is discovered several steps later at the `push`, reported as
/// a push problem. And the store holds ONE entry per registry, so a typo silently replaces working
/// credentials with broken ones.
///
/// THE CHECK IS THE SAME CHALLENGE DANCE A PULL DOES, with two differences: the credentials are the
/// ones being tested rather than the ones on disk, and the token is requested WITHOUT a repository
/// scope, because there is no repository here - the question is "are you who you say you are", not
/// "may you read that". The credential-host guard is the same and is not optional: a registry that
/// points its `realm` at another host does not get told the password, and the check fails loudly
/// rather than quietly proving nothing.
///
/// An OPEN registry (no `401` on `/v2/`) has nothing to verify against and cannot reject anything;
/// that is reported as success, because refusing would make `kern login` impossible against a
/// registry whose write path authenticates and whose read path does not.
pub fn verify_credentials(registry: &str, user: &str, pass: &str) -> Result<(), OciError> {
    let headers = crate::net::head_headers(&format!("{}/v2/", reg_base(registry)))?;
    if http_status(&headers) != 401 {
        return Ok(());
    }
    match parse_www_authenticate(&headers) {
        Some(Challenge::Bearer { realm, service }) => {
            if !realm_host_trusted(&realm, registry) {
                return Err(OciError::Registry(format!(
                    "{registry} points its authentication at a different host ({realm}) - refusing \
                     to send it a password. Nothing was stored"
                )));
            }
            let sep = if realm.contains('?') { '&' } else { '?' };
            let url = format!("{realm}{sep}service={service}");
            let mut base = vec!["-sSL"];
            base.extend_from_slice(reg_pin(registry));
            base.extend_from_slice(&[
                "--max-redirs",
                "5",
                "--max-filesize",
                "8000000",
                "--connect-timeout",
                "10",
                "--max-time",
                "60",
                "--",
                url.as_str(),
            ]);
            let body = crate::net::curl_with_config(&base, &curl_user_config(user, pass))?;
            let s = String::from_utf8_lossy(&body);
            if first_str(&s, "token").is_some() || first_str(&s, "access_token").is_some() {
                return Ok(());
            }
            // The registry's OWN diagnosis when it has one: `incorrect username or password` from
            // Hub, `DENIED` from GHCR. A generic sentence here would send the reader to look at
            // their network while the answer was in the body.
            //
            // SCRUBBED, because that text is REMOTE and lands on a terminal. A registry that answers
            // a failed login with `denied\e[2K\e[1A\e[32m logged in` repaints the line above and
            // leaves the operator reading a success that did not happen. Same rule, same function,
            // as the token-fetch path one screen down.
            let why =
                registry_diagnosis(&s).unwrap_or_else(|| "the registry rejected them".to_string());
            Err(OciError::Registry(format!(
                "{registry} did not accept the credentials for '{user}': {why}"
            )))
        }
        // A `Basic` registry answers the ping itself once the header is right, so the ping IS the
        // check: 401 again means the pair is wrong.
        Some(Challenge::Basic) => {
            let url = format!("{}/v2/", reg_base(registry));
            let mut args = vec!["-sS"];
            args.extend_from_slice(reg_pin(registry));
            args.extend_from_slice(&[
                "--max-filesize",
                "1000000",
                "--connect-timeout",
                "10",
                "--max-time",
                "30",
                "-o",
                "/dev/null",
                "-D",
                "-",
                "--",
                url.as_str(),
            ]);
            let out = crate::net::curl_with_config(&args, &curl_user_config(user, pass))?;
            let headers = String::from_utf8_lossy(&out);
            match http_status(&headers) {
                200..=299 => Ok(()),
                401 | 403 => Err(OciError::Registry(format!(
                    "{registry} did not accept the credentials for '{user}'"
                ))),
                other => Err(OciError::Registry(format!(
                    "{registry} answered {other} to the credential check; nothing was stored"
                ))),
            }
        }
        None => Err(OciError::Registry(format!(
            "{registry} asked for authentication in a scheme kern does not implement (neither \
             Bearer nor Basic); nothing was stored"
        ))),
    }
}

/// Parse the `WWW-Authenticate` header from a raw HTTP response-header block.
fn parse_www_authenticate(headers: &str) -> Option<Challenge> {
    let line = headers
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("www-authenticate:"))?;
    let val = line.split_once(':')?.1.trim();
    let scheme = val.split_whitespace().next()?.to_ascii_lowercase();
    match scheme.as_str() {
        "bearer" => Some(Challenge::Bearer {
            realm: auth_param(val, "realm")?,
            service: auth_param(val, "service").unwrap_or_default(),
        }),
        "basic" => Some(Challenge::Basic),
        _ => None,
    }
}

/// Pull `key="value"` out of a `WWW-Authenticate` parameter list (`realm="…",service="…"`).
fn auth_param(s: &str, key: &str) -> Option<String> {
    let pat = format!("{key}=\"");
    let start = s.find(&pat)? + pat.len();
    let rest = &s[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// The numeric status from an HTTP response's first line (`HTTP/1.1 401 …` → `401`).
fn http_status(headers: &str) -> u16 {
    headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

fn fetch_manifest(
    registry: &str,
    repo: &str,
    reference: &str,
    auth: &Auth,
) -> Result<String, OciError> {
    let url = format!("{}/v2/{repo}/manifests/{reference}", reg_base(registry));
    let accept = "Accept: application/vnd.oci.image.index.v1+json,\
        application/vnd.oci.image.manifest.v1+json,\
        application/vnd.docker.distribution.manifest.list.v2+json,\
        application/vnd.docker.distribution.manifest.v2+json";
    let mut args = vec!["-sSL"];
    args.extend_from_slice(reg_pin(registry));
    args.extend_from_slice(&[
        "--max-redirs",
        "5",
        // A manifest is small (KBs); cap the body so a hostile registry can't stream GBs into memory
        // (unlike blobs, the manifest is buffered in RAM).
        "--max-filesize",
        "8000000",
        "--connect-timeout",
        "10",
        "--max-time",
        "60",
        "-H",
        accept,
    ]);
    let body = curl_authed(&args, &url, auth)?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// First 12 hex of a `sha256:HEX` digest for progress lines (or the digest verbatim if not sha256).
fn short_digest(digest: &str) -> &str {
    digest
        .strip_prefix("sha256:")
        .map(|h| &h[..h.len().min(12)])
        .unwrap_or(digest)
}

/// Download ONE layer blob to a tmp file, returning its path. The download command is IDENTICAL to the
/// old inline one (same TLS pin, auth, redirects, timeouts) - split out only so the pull loop can
/// PREFETCH the next layer concurrently. No security logic lives here (verify/vet/extract/merge do).
fn download_layer(
    idx: usize,
    registry: &str,
    repo: &str,
    digest: &str,
    auth: &Auth,
    dest: &Path,
) -> Result<std::path::PathBuf, OciError> {
    let short = short_digest(digest);
    kern_common::progress!("→ layer  {short}  downloading…");
    let url = format!("{}/v2/{repo}/blobs/{digest}", reg_base(registry));
    let tmp = layer_tmp_path(dest, idx, digest);
    let tmp_s = tmp.to_string_lossy().into_owned();
    // Already fetched by the one-connection batch pre-download? Use it (it wrote this exact path). The
    // blob is still sha256-verified + vetted by `process_layer` afterwards, so a bad batch download is
    // caught there exactly as a bad per-blob download would be.
    if !tmp.exists() {
        let reauth = || discover_auth(registry, repo);
        if let Err(e) =
            curl_download_resilient(&url, &tmp_s, auth, &format!("layer {short}"), &reauth)
        {
            // curl `-o` may have written a partial blob before failing - never leave it inside `dest`
            // (which can be the user's rootfs dir): a junk `.kern-layer-*` would end up visible at `/`
            // in every box booted from that rootfs.
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    Ok(tmp)
}

/// Move every layer blob in `dir` that matches its own digest into `keep`, and return how many and
/// how many bytes. What does not match (a download cut off part-way) is left behind, to be cleared
/// with the rest of a partial image.
///
/// ⛔ WHY: an interrupted pull lost EVERYTHING it had downloaded, because the next attempt clears the
/// partial image directory. MEASURED in the field on a WSL2 guest: Kokoro-FastAPI's image had eight
/// of its nine layers complete when the pull was interrupted, and the next `up` fetched all of them
/// again. Docker keeps the layers a pull completed. The digest is in the blob's own name, so a kept
/// blob is checked against the manifest's digest again when it is used.
pub fn salvage_layer_blobs(dir: &Path, keep: &Path) -> (usize, u64) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut kept = (0usize, 0u64);
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(digest) = layer_blob_digest(&name) else {
            continue;
        };
        let path = e.path();
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            continue;
        }
        if verify_digest(&path, &digest).is_err() {
            continue;
        }
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if std::fs::create_dir_all(keep).is_ok() && std::fs::rename(&path, keep.join(&name)).is_ok()
        {
            kept.0 += 1;
            kept.1 += size;
        }
    }
    kept
}

/// The `sha256:<hex>` a layer blob's file name carries (see [`layer_tmp_path`]), or `None` for any
/// other file.
fn layer_blob_digest(name: &str) -> Option<String> {
    let rest = name.strip_prefix(".kern-layer-")?.strip_suffix(".tar.gz")?;
    let (_, digest) = rest.split_once('-')?;
    let hex = digest.strip_prefix("sha256_")?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("sha256:{hex}"))
}

/// The tmp blob path for layer `idx` - per-INDEX (not per-digest): adjacent layers may legally
/// share a digest, and prefetch runs two downloads at once - a digest-only name would make them
/// collide on one file. One definition, so the download and the error-path cleanup can't drift.
fn layer_tmp_path(dest: &Path, idx: usize, digest: &str) -> std::path::PathBuf {
    dest.join(format!(
        ".kern-layer-{idx}-{}.tar.gz",
        digest.replace([':', '/'], "_")
    ))
}

/// Verify + vet + extract + merge ONE already-downloaded layer, strictly IN ORDER (never concurrent:
/// overlay whiteout semantics require sequential merge). Every security gate is here, unchanged from the
/// old `extract_layer`; only the download moved out (see `download_layer`). `tmp` is the downloaded blob.
fn process_layer(
    tmp: &Path,
    digest: &str,
    dest: &Path,
    idx: usize,
    total: usize,
    setuid: SetuidBits,
) -> Result<(), OciError> {
    let short = short_digest(digest);

    // INTEGRITY: the blob's content must hash to its digest - defends against a compromised or
    // MITM'd registry (TLS only protects the transport), and against a corrupt download. Report the
    // downloaded size on the same line so a big multi-hundred-MB image shows real progress per layer
    // (curl's own meter is off - it's noise over a redirected CDN blob).
    let size = std::fs::metadata(tmp).map(|m| m.len()).unwrap_or(0);
    kern_common::progress!(
        "  layer {idx}/{total}  {short}  {}  verifying + extracting…",
        kern_common::fmt_bytes(size)
    );
    if let Err(e) = verify_digest(tmp, digest) {
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }

    // Detect the codec from the verified bytes (gzip / zstd / uncompressed) ONCE, and reuse it for
    // both the vet and the extract so they can never disagree.
    let comp = detect_compression(tmp);

    // HARDENING: strip any device member into a FRESH PLAIN tar and RE-VET that with the unchanged
    // vetter - the security gate. Rejects path traversal, absolute members, oversized (bomb) layers, and
    // any device the strip missed (fail-closed: the re-vet still refuses `3`/`4`). A legitimate image
    // that ships an inert device node (amazonlinux's base layer) now pulls; the box's own fresh `/dev`
    // and dropped CAP_MKNOD keep the image's device PATHS inert regardless. Because the filtered layer is
    // a plain tar, the extraction below collapses to a single `tar -xf` - no codec branch, no zstd pipe.
    let filtered = match filter_layer(tmp, comp, setuid) {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_file(tmp);
            return Err(e);
        }
    };
    let _ = std::fs::remove_file(tmp); // the original compressed blob is consumed by the filter
    let filtered_s = filtered.to_string_lossy().into_owned();

    // ISOLATED STAGING: extract this layer into a FRESH empty sibling dir, never directly into
    // `dest`. Then merge it into `dest` ourselves with no-follow semantics (see `merge_layer`),
    // so a symlink planted by a previous layer cannot be traversed by this layer's writes - the
    // cross-layer symlink-escape class is closed structurally, not by trusting tar.
    //
    // The extract + merge + cleanup below touch the image's REAL modes (a 0555 dir, a setuid file), so
    // run them with the capability to override permissions - directly as root, or inside a forked
    // single-uid userns for a non-root user (see `unpack_as_root`). verify + vet above stayed in the
    // parent (they need no privilege and produce detailed errors). Plain `tar` here (no `unshare -r`
    // wrapper): we're already in-ns root when non-root, so it has the caps.
    let unpack = unpack_as_root(move |keep_owner| {
        let staging = dest.with_file_name(format!(".kern-stg-{}", digest.replace([':', '/'], "_")));
        // NOT best-effort. This clears a leftover staging from an interrupted earlier run BEFORE
        // extracting into it, and `create_dir_all` below succeeds whether or not the directory was
        // emptied - so a swallowed failure here would extract on top of content this run never
        // produced and merge the union as if it were the layer. Refuse instead: a staging we could not
        // clear is not a staging we can vouch for.
        remove_tree_no_follow(&staging).map_err(|e| {
            OciError::Extract(format!(
                "cannot clear the layer staging dir {}: {e}",
                staging.display()
            ))
        })?;
        std::fs::create_dir_all(&staging).map_err(|e| OciError::Extract(e.to_string()))?;
        let staging_s = staging.to_string_lossy().into_owned();
        // `--same-permissions`: preserve the image's EXACT modes, including the sticky bit and world-write
        // on `/tmp` (1777) that many images rely on - without it, tar as a non-root user applies the umask
        // (022) and drops world-write + sticky, so a workload that drops to a non-root uid can't write
        // `/tmp` (e.g. mariadb InnoDB temp files fail EACCES). Docker/podman extract with `-p` for the same
        // reason. Ownership is preserved INTO THE MAPPED RANGE when there is one, so the image's uid
        // N lands on the caller's subuid base + N and never on a host uid belonging to a real user;
        // without a range there is one id and `--no-same-owner` is the only representable answer. `filter_layer` above already DROPPED every device node and STRIPPED the
        // setuid/setgid bit off every file (see `clear_suid_sgid`), so the modes tar restores here are only
        // the benign set - and a setuid bit would be doubly inert regardless (the box root mount is
        // MS_NOSUID and rootless extraction owns every file as the caller, never root).
        // Extract with the codec detected above. gzip → tar's own `-z`; plain → no decompressor (`-xf`);
        // zstd → pipe `zstd -dc` into `tar -xf -` rather than relying on `tar --zstd`, which BusyBox/musl
        // edge builds often lack even when a standalone `zstd` is present. `--no-same-owner`
        // `--same-permissions` are preserved on every path (see the mode-preservation note above).
        let extract_err = |e: OciError| -> OciError {
            discard_staging(&staging);
            e
        };
        // The filtered layer is a PLAIN tar with device members stripped, so extraction collapses to a
        // single `tar -xf` - no codec branch, no zstd pipe. `--same-permissions` preserves the image's
        // exact modes (sticky bit + world-write on `/tmp`); `--no-same-owner` maps ownership to the
        // extracting user (never the image's raw uids). `filter_layer` already re-vetted these bytes, and
        // tar consumes exactly them, so tar never sees a device node.
        // `--no-same-owner` ONLY when ownership cannot be represented (see `unpack_as_root`). With a
        // subordinate range mapped, dropping the flag is what lets an image that gives a directory to
        // a non-root user hand it to that same user inside the box; without one there is no id to
        // give it to, and the flag keeps the extraction from failing on every chown.
        // FILE CAPABILITIES, WITH THE SETUID BITS AND FOR THE SAME REASON (see `SetuidBits`): an
        // image's `newuidmap` is `cap_setuid=ep` on Alpine, not setuid, and rootless BuildKit stops
        // at "newuidmap: Could not set caps" without it. Written by this namespace's root, the kernel
        // stores it as a v3 capability whose root id is the caller's uid: honoured in a box, whose
        // root is that uid, and by nothing on the host. MEASURED: such a copy of `cat` runs on the
        // host with CapEff 0. `--dest` takes neither.
        let caps = setuid == SetuidBits::Keep && tar_takes_xattrs();
        let run_tar = |keep: bool| -> Result<bool, OciError> {
            let mut args = vec!["-xf", &filtered_s, "-C", &staging_s, "--same-permissions"];
            if !keep {
                args.push("--no-same-owner");
            }
            if caps {
                args.extend(["--xattrs", "--xattrs-include=security.capability"]);
            }
            Command::new("tar")
                .args(&args)
                .status()
                .map_err(|e| OciError::Tool("tar", e.to_string()))
                .map(|s| s.success())
        };
        let mut succeeded = match run_tar(keep_owner) {
            Ok(s) => s,
            Err(e) => return Err(extract_err(e)),
        };
        // AN IMAGE MAY NAME AN ID THE RANGE DOES NOT COVER, and that must not make it unpullable.
        //
        // The mapped range is `/etc/subuid`-sized (65536 ids on a stock host), and images built for
        // OpenShift routinely use ids in the millions. MEASURED on a tar carrying uid 1000600000,
        // extracted as root of a mapped namespace: `tar` reports "cannot change ownership" per member
        // and EXITS 2, so the whole layer would fail where before this change it succeeded with every
        // file owned by the caller. Retried exactly that way (measured: exit 0), so the service in
        // such an image is no worse off than it was and every image keeps pulling.
        if !succeeded && keep_owner {
            let _ = remove_tree_no_follow(&staging);
            std::fs::create_dir_all(&staging).map_err(|e| OciError::Extract(e.to_string()))?;
            eprintln!(
                "kern: warning: this layer names a uid outside the mapped range - unpacking it with \
                 every file owned by you instead. A service in this image that runs as a non-root \
                 user may not be able to write its own directories"
            );
            succeeded = match run_tar(false) {
                Ok(s) => s,
                Err(e) => return Err(extract_err(e)),
            };
        }
        if !succeeded {
            discard_staging(&staging);
            return Err(OciError::Extract("layer extraction failed".into()));
        }
        let merged = merge_layer(&staging, dest);
        discard_staging(&staging);
        merged
    });
    let _ = std::fs::remove_file(&filtered); // remove the filtered plain tar (extraction consumed it)
    unpack
}

/// Compare the hex in `sha256sum`'s stdout (its first whitespace field) against `expected_hex`,
/// case-insensitively; `noun` names the object in the mismatch error. Shared by [`verify_digest`] and
/// [`verify_digest_bytes`] so the two paths cannot drift into one accepting a hash the other rejects.
fn sha256_stdout_matches(stdout: &[u8], expected_hex: &str, noun: &str) -> Result<(), OciError> {
    let got = String::from_utf8_lossy(stdout);
    let got = got.split_whitespace().next().unwrap_or("");
    if !got.eq_ignore_ascii_case(expected_hex) {
        return Err(OciError::Registry(format!(
            "{noun} digest mismatch (expected {expected_hex}, got {got}) - refusing"
        )));
    }
    Ok(())
}

/// What a file IS, for [`verify_digest`]'s memory: the same path with another inode, size or mtime
/// is another file, and is hashed again.
#[derive(Clone, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
}

impl FileIdentity {
    fn of(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        FileIdentity {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
        }
    }
}

/// Every `(file, digest)` this process has already proven, with the identity it had when it was
/// hashed. ⛔ WHY: once the batch download verified every blob (a blob broken in the middle of a
/// batch went unnoticed before), each layer was hashed again before extraction, a `sha256sum` reading
/// the whole blob for the same answer. MEASURED on a cold pull of `python:3.12-slim`: 11 runs of
/// `sha256sum` without this memory, 6 with it, as many as before the batch verified every blob.
static VERIFIED: std::sync::Mutex<Vec<(std::path::PathBuf, String, FileIdentity)>> =
    std::sync::Mutex::new(Vec::new());

/// Verify `file` hashes to `digest` (`sha256:HEX`); a mismatch is a hard error, as is a digest that
/// is not sha256. A file this process already proved against the same digest, and that is still the
/// same file (see [`FileIdentity`]), is not hashed again.
fn verify_digest(file: &Path, digest: &str) -> Result<(), OciError> {
    let now = std::fs::metadata(file).ok().map(|m| FileIdentity::of(&m));
    if let (Some(id), Ok(seen)) = (&now, VERIFIED.lock()) {
        if seen
            .iter()
            .any(|(p, d, i)| p == file && d == digest && i == id)
        {
            return Ok(());
        }
    }
    let hashed = hash_and_compare(file, digest)?;
    if let Ok(mut seen) = VERIFIED.lock() {
        seen.push((file.to_path_buf(), digest.to_string(), hashed));
    }
    Ok(())
}

/// [`verify_digest`]'s actual check, returning the identity of the file it hashed: taken from the
/// OPEN handle that `sha256sum` reads, so what is remembered is what was hashed.
fn hash_and_compare(file: &Path, digest: &str) -> Result<FileIdentity, OciError> {
    let Some(expected) = digest.strip_prefix("sha256:") else {
        // Refuse any digest we can't verify - a non-sha256 algorithm must not be a free pass for
        // a compromised registry to serve unverified bytes.
        return Err(OciError::Registry(format!(
            "unsupported digest algorithm (only sha256 is verified): {digest}"
        )));
    };
    // ON STDIN, NOT AS AN ARGUMENT. `sha256sum` prints the file's NAME after the hash, and when that
    // name holds a backslash or a newline it starts the line with a `\` - its documented escape - so
    // the first field became `\<hex>`. MEASURED: under a cache path with a backslash every blob of
    // every pull was refused as `digest mismatch (expected 17a3…, got \17a3…)`. It failed closed, so
    // nothing unverified got through, but nothing could be pulled either. On stdin the name is `-`,
    // which has nothing to escape and cannot be read as an option.
    let input = std::fs::File::open(file)
        .map_err(|e| OciError::Tool("sha256sum", format!("open {}: {e}", file.display())))?;
    let identity = input
        .metadata()
        .map(|m| FileIdentity::of(&m))
        .map_err(|e| OciError::Tool("sha256sum", format!("stat {}: {e}", file.display())))?;
    let out = Command::new("sha256sum")
        .stdin(input)
        .output()
        .map_err(|e| OciError::Tool("sha256sum", e.to_string()))?;
    if !out.status.success() {
        return Err(OciError::Tool("sha256sum", "hashing failed".into()));
    }
    sha256_stdout_matches(&out.stdout, expected, "blob")?;
    Ok(identity)
}

/// Verify in-memory bytes (a manifest) against a `sha256:<hex>` digest, mirroring [`verify_digest`]
/// but WITHOUT a temp file - a manifest is already in memory and small. Refuses a non-sha256 algorithm
/// (no free pass for an unverified algorithm). sha256sum reads the bytes on stdin and emits its hash
/// only after EOF, so a blocking `write_all` of a small manifest cannot deadlock on the stdout pipe.
/// sha256 of `bytes` as `sha256:<hex>`, via `sha256sum` like every digest kern-oci computes; `None`
/// when it cannot be had, never a made-up value.
pub(crate) fn sha256_of(bytes: &[u8]) -> Option<String> {
    use std::io::Write;
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // Written and closed before the wait, so `sha256sum` sees its end of input.
    let wrote = child.stdin.take().map(|mut si| si.write_all(bytes));
    let out = child.wait_with_output().ok()?;
    if !out.status.success() || !matches!(wrote, Some(Ok(()))) {
        return None;
    }
    let hex = String::from_utf8_lossy(&out.stdout);
    let h = hex.split_whitespace().next()?;
    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("sha256:{h}"))
}

fn verify_digest_bytes(bytes: &[u8], digest: &str) -> Result<(), OciError> {
    let Some(expected) = digest.strip_prefix("sha256:") else {
        return Err(OciError::Registry(format!(
            "unsupported digest algorithm (only sha256 is verified): {digest}"
        )));
    };
    use std::io::Write;
    let mut child = Command::new("sha256sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| OciError::Tool("sha256sum", e.to_string()))?;
    child
        .stdin
        .take()
        .ok_or_else(|| OciError::Tool("sha256sum", "no stdin".into()))?
        .write_all(bytes)
        .map_err(|e| OciError::Tool("sha256sum", e.to_string()))?;
    let out = child
        .wait_with_output()
        .map_err(|e| OciError::Tool("sha256sum", e.to_string()))?;
    if !out.status.success() {
        return Err(OciError::Tool("sha256sum", "hashing failed".into()));
    }
    sha256_stdout_matches(&out.stdout, expected, "manifest")
}

/// A tar member path that would escape the rootfs: absolute, `..`-traversing, or NUL-bearing.
pub(crate) fn unsafe_member_path(p: &str) -> bool {
    p.starts_with('/') || p.split('/').any(|c| c == "..") || p.contains('\0')
}

/// Canonicalize a (relative, already `..`-free) member path the way a tar extractor lays it on disk:
/// drop `.` and empty components (leading `./`, `//`, `/./`, trailing `/`). The symlink-escape tracking
/// keys on this, so a member spelled `./A/x` / `A//x` / `A/./x` can't slip past a symlink recorded as
/// `A` - the vetter's string view has to equal the filesystem's, or the textual prefix check is fooled.
pub(crate) fn normalize_member_path(p: &str) -> String {
    p.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Is `p` AT, or UNDER, a recorded escaping symlink? True iff `p` itself or one of its ancestor
/// directories is a path in `set`. Walks `p`'s prefixes from the root down - O(path depth) HashSet
/// lookups, so vetting stays linear in the number of members even at the 2M-entry cap. Used for BOTH
/// the per-member escape check and the chain resolution (a symlink whose target lands here escapes).
pub(crate) fn under_escaping(p: &str, set: &std::collections::HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    let mut prefix = String::new();
    for comp in p.split('/') {
        if prefix.is_empty() {
            prefix.push_str(comp);
        } else {
            prefix.push('/');
            prefix.push_str(comp);
        }
        if set.contains(&prefix) {
            return true;
        }
    }
    false
}

/// Max uncompressed bytes per layer for a SMALL layer - the decompression-bomb floor (2 GiB). A large
/// layer gets [`layer_byte_cap`] instead.
pub(crate) const MAX_LAYER_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// How far a layer may expand over its compressed size before it is read as a bomb.
const MAX_LAYER_EXPANSION: u64 = 20;
/// The absolute ceiling, whatever the compressed size.
const MAX_LAYER_BYTES_CEILING: u64 = 64 * 1024 * 1024 * 1024;

/// The uncompressed-size cap for a layer whose compressed blob is `compressed` bytes.
///
/// ⛔ A BOMB IS A RATIO, NOT A SIZE. The cap was a flat 2 GiB, and MEASURED in the field on a WSL2
/// guest it refused `ghcr.io/ggml-org/llama.cpp:server-cuda`, whose CUDA layer is 2058 MB COMPRESSED
/// and larger than that expanded: a published image docker runs, refused as "a possible decompression
/// bomb", while kern accepts downloads of 8 GB. What makes a bomb is a small blob that expands without
/// end, so a small layer keeps the 2 GiB floor exactly as before, and a large one may expand
/// [`MAX_LAYER_EXPANSION`] times what was downloaded (shared libraries compress 2 to 4 times), up to
/// [`MAX_LAYER_BYTES_CEILING`].
pub(crate) fn layer_byte_cap(compressed: u64) -> u64 {
    compressed
        .saturating_mul(MAX_LAYER_EXPANSION)
        .clamp(MAX_LAYER_BYTES, MAX_LAYER_BYTES_CEILING)
}
/// Max entries per layer - a dir/empty-file *inode* bomb has ~0 byte total but still exhausts the fs.
const MAX_LAYER_ENTRIES: u64 = 2_000_000;
/// Max COMPRESSED bytes for a single layer download (curl `--max-filesize`), as a string for the argv.
/// Bounds a disk-fill DoS from a hostile registry; generous enough for any realistic layer (8 GB).
const MAX_LAYER_DOWNLOAD_BYTES: &str = "8000000000";

/// A blob transfer that STOPS is ended and started again, instead of holding the pull for the whole
/// `--max-time`. MEASURED on 29/09/2026: a registry CDN connection delivered 32 MB of a layer and then
/// nothing for 142 s with the socket still ESTABLISHED, and with only `--max-time 600` curl waits out
/// the ten minutes while the `kern box` that asked for the image prints nothing. Under 1 KiB/s for 30 s
/// is a stall on any link a pull can finish on; curl ends it with exit 28, which `--retry` treats as
/// transient, and a retry rewrites `-o` from the start (measured: the file held one attempt's bytes,
/// not three). Two retries, a second apart: a registry that keeps stalling still fails, in about a
/// minute and a half, with curl's own message on stderr.
/// How long one blob may take, in seconds: SIX HOURS, a bound and not a speed requirement.
///
/// It was 600, which is a speed requirement: a 2058 MB layer needs 3.4 MB/s to fit, and a WSL2 guest
/// measured at about 4 MB/s with other traffic did not make it (the pull died at 614 s). A stalled
/// transfer is ended by [`STALL_GUARD`] (under 1 KiB/s for 30 s), so this only has to stop one that
/// keeps moving for ever; at the 8 GB [`MAX_LAYER_DOWNLOAD_BYTES`] cap six hours is 370 KB/s.
pub(crate) const BLOB_MAX_SECONDS: &str = "21600";

const STALL_GUARD: [&str; 8] = [
    "--speed-limit",
    "1024",
    "--speed-time",
    "30",
    "--retry",
    "2",
    "--retry-delay",
    "1",
];

/// The TLS-pinning flags EVERY registry fetch must carry: HTTPS-only on the initial request AND on
/// every redirect hop (registries hand blobs to a CDN), with a bounded redirect count. Single-sourced
/// so a copy can't silently drop `--proto-redir =https` and let a hostile registry downgrade a hop to
/// `http://` or `file://`. (`--max-redirs` stays per-call - the count legitimately differs.)
pub(crate) const TLS_PIN: &[&str] = &["--proto", "=https", "--proto-redir", "=https"];

/// Is `registry` a loopback host (`localhost` / `127.x.y.z` / `[::1]`)? Loopback registries speak plain
/// HTTP (the local-dev / `registry:2` case) and are insecure-OK by default, like Docker - there's no
/// MITM to pin against over the loopback interface. Single source of truth, shared by pull AND push so
/// the two can't drift on which registries are treated as insecure.
///
/// SECURITY: the match must be EXACT, never a prefix. A naive `starts_with("127.")` would treat
/// `127.0.0.1.evil.com` (a real public domain an attacker controls) as loopback → HTTP + no TLS pin on
/// a REAL push/pull = MITM / credential leak. So a `127.` host is loopback only if it's a valid dotted
/// IPv4 in 127/8 (four numeric octets), and `localhost`/`::1` are exact-string matches.
pub(crate) fn is_loopback_registry(registry: &str) -> bool {
    // `localhost` is a NAME, not an IP - exact match, never a prefix (`localhost.evil.com` is NOT
    // loopback). NOTE (documented residual, per a later pass): this trusts that `localhost` resolves to
    // loopback - the default, but not guaranteed if `/etc/hosts` is tampered. The decision is on the
    // STRING, never on DNS resolution: we never treat "an arbitrary host that resolves to 127.0.0.1"
    // as a reason for http (which would let `attacker.com`→127.0.0.1 bypass pinning).
    if registry == "localhost" || registry.starts_with("localhost:") {
        return true;
    }
    // A bare IPv6 loopback (`::1`, no port) - matched before the `:`-split, since it's all colons.
    if registry == "::1" {
        return true;
    }
    // Everything else: parse the HOST as a canonical IP and ask the stdlib. `IpAddr::is_loopback()` is
    // the DEFINITION of loopback (all of 127.0.0.0/8 and ::1). This closes the whole "form I forgot"
    // class BY CONSTRUCTION instead of enumerating: `127.0.0.1.evil.com` (not an IP → parse fails),
    // `127.999.0.1` / `127.0x1.0.1` (invalid octet → parse fails), `::ffff:127.0.0.1` (an IPv4-mapped
    // address whose `is_loopback()` is false) - ALL fall to NOT-loopback → https + TLS pin. A real
    // domain also fails to parse → pinned. Fail-closed in the safe direction for every non-IP host.
    let host = if let Some(rest) = registry.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest) // `[::1]` / `[::1]:port`
    } else {
        registry.split(':').next().unwrap_or(registry) // IPv4 host before `:port`
    };
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// `<scheme>://<registry>` - `http` for a loopback registry, `https` otherwise.
pub(crate) fn reg_base(registry: &str) -> String {
    let scheme = if is_loopback_registry(registry) {
        "http"
    } else {
        "https"
    };
    format!("{scheme}://{registry}")
}

/// The HTTPS-pin curl args for `registry` - `TLS_PIN` for a real registry, empty for loopback HTTP.
pub(crate) fn reg_pin(registry: &str) -> &'static [&'static str] {
    if is_loopback_registry(registry) {
        &[]
    } else {
        TLS_PIN
    }
}

/// The HTTPS-pin curl args for a URL, by its scheme: an `http://` URL (only ever produced by
/// `reg_base` for a loopback registry) needs no pin; anything else is pinned. Deriving from the URL
/// keeps `download_blob_quiet`/`curl_download` (which take a URL, not a registry) consistent with the
/// scheme `reg_base` already chose.
pub(crate) fn pin_for_url(url: &str) -> &'static [&'static str] {
    if url.starts_with("http://") {
        &[]
    } else {
        TLS_PIN
    }
}

/// One-time probe: can this host create a `unshare -r`-style single-uid user namespace? Mirrors the
/// old tar-probe style. Used to decide whether a NON-root unpack can gain CAP_DAC_OVERRIDE.
fn userns_ok() -> bool {
    use std::sync::OnceLock;
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        // A PROBE: its verdict is the exit status, and its words have no reader. Inherited, they
        // reached the user ahead of kern's own refusal: MEASURED on Ubuntu 24.04 with
        // `apparmor_restrict_unprivileged_userns=1`, a first `kern box --image` printed
        // `unshare: write failed /proc/self/uid_map: Operation not permitted` before kern's sentence.
        Command::new("unshare")
            .args(["-r", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
}

/// Run the mode-sensitive part of a layer unpack (extract + merge + cleanup) with the capability to
/// override file/dir permissions. ROOT (any OS, incl. WSL's default root) already has it → runs `f`
/// DIRECTLY, byte-identical to before (no fork, no userns). A NON-root user forks a child that maps
/// its uid to in-ns root (a single-uid user namespace - the same primitive as `unshare -r`), then
/// runs `f` there: with CAP_DAC_OVERRIDE/DAC_READ_SEARCH the extractor and merger never EACCES on an
/// image's restrictive dir/file modes (fedora's 0555 `etc/pki/...` dirs, a setuid `/usr/bin/sudo`) -
/// the exact failures a plain non-root unpack hit on edge boards. Falls back to a direct best-effort
/// run where userns is unavailable (no worse than before there).
///
/// FORK SAFETY (not by timing - by construction): forking a MULTI-threaded process is a deadlock
/// hazard (the child inherits a possibly-locked allocator). We fork ONLY on the non-root path, and the
/// caller (`pull`) DISABLES the layer-prefetch thread whenever non-root - so the process is provably
/// SINGLE-THREADED at every `fork()` here and the child can't inherit a held lock. Root keeps prefetch
/// but never forks. The child reports failure via a non-zero exit (its specific error already went to
/// the inherited stderr); the single-uid mapping means its in-ns root can only override perms on the
/// USER'S OWN files (a root-owned host file appears as the unmapped overflow uid → DAC still blocks
/// it), so the unpack gains no power over anything outside the user's own image cache.
pub(crate) fn unpack_as_root<F: FnOnce(bool) -> Result<(), OciError>>(
    f: F,
) -> Result<(), OciError> {
    // ⛔ ROOT GOES THROUGH THE SAME MAP, NOT AROUND IT. This ran as root with no namespace and kept
    // the tar's raw owners, while root's BOXES use root's subordinate range (box uid N = host
    // 100000+N-1 on a stock `/etc/subuid`): the two disagreed by exactly that offset. MEASURED in the
    // field on a WSL2 Ubuntu guest, where one works as root: `/var/cache/apt/archives/partial` of
    // `ubuntu:24.04` was host uid 42, apt's `_apt` in the box is host 100041, so every
    // `apt-get install` in a box and in every `kern build` RUN step failed with "Permission denied".
    // Through the box's own map the image's uid 42 lands on 100041 and apt works; with no range the
    // map is one id and the extraction gives everything to it, as for any caller.
    //
    // ROOT OF A MAPPED NAMESPACE IS NOT ROOT, and keeps the direct path: there uid 42 already IS the
    // mapped id, so the tar's owners are the box's (this is how `kern save` re-runs itself as root of
    // the caller's range, and a nested namespace would lose that access).
    let euid = unsafe { libc::geteuid() };
    if euid == 0 && !kern_isolation::is_initial_root() {
        return f(true);
    }
    // Flush our own buffered output so the forked child doesn't duplicate it on exit.
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    // ONE OWNER OF THE NAMESPACE. This used to build its own single-uid map here, which is precisely
    // why an image's ownership could not survive: one mapped id has nowhere to put a file the image
    // gave to a non-root user. Routed through the crate that maps a box, the unpack now carries the
    // SAME subordinate range, and `keep_owner` is read back from the map the kernel installed.
    // THE DEGRADED PATH IS CHOSEN BEFORE `f` IS HANDED OVER, because a closure moved into the mapped
    // run cannot be taken back for a second attempt. Both preconditions are asked here: a host with
    // no user namespace at all, and a process that must not fork.
    if !userns_ok() || !kern_isolation::single_threaded() {
        // A best-effort direct run, which is what such a host did before any of this existed.
        // `false`: nothing can own an image's uids without a namespace to map them into.
        return f(false);
    }
    match kern_isolation::with_id_mapped_userns(|keep_owner| match f(keep_owner) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("kern: {e}");
            1
        }
    }) {
        Ok(0) => Ok(()),
        Ok(_) => Err(OciError::Extract("layer extraction failed".into())),
        Err(e) => Err(OciError::Extract(format!(
            "could not map a user namespace to unpack the layer: {e}"
        ))),
    }
}

/// How a layer blob is compressed. Detected from the blob's leading magic bytes (never from the
/// manifest's declared media type, which can lie or be omitted), so the codec is decided by the
/// actual, already-sha256-verified bytes. `Plain` is an uncompressed tar (`…tar`, no `+gzip`/`+zstd`)
/// - accepting it also fixes a latent gap where uncompressed OCI layers failed the gzip-only path.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Compression {
    Gzip,
    Zstd,
    Plain,
}

/// Sniff a (verified, on-disk) layer blob's compression from its first bytes: gzip = `1f 8b`, zstd =
/// `28 b5 2f fd`, anything else = an uncompressed tar. Reads at most 4 bytes; a short/empty read is
/// treated as `Plain` (tar then errors cleanly). Called only AFTER `verify_digest`, so the content is
/// authentic - sniffing adds no attack surface.
pub(crate) fn detect_compression(path: &Path) -> Compression {
    use std::io::Read;
    let mut buf = [0u8; 4];
    let n = std::fs::File::open(path)
        .and_then(|mut f| f.read(&mut buf))
        .unwrap_or(0);
    match &buf[..n] {
        [0x1f, 0x8b, ..] => Compression::Gzip,
        [0x28, 0xb5, 0x2f, 0xfd] => Compression::Zstd,
        _ => Compression::Plain,
    }
}

/// Is a `zstd` decompressor available? Probed once. Used to give a specific
/// "install zstd" error BEFORE spawning, rather than a cryptic spawn failure, when a zstd-compressed
/// image is pulled on a host without it (common on BusyBox/musl edge boards).
fn zstd_available() -> bool {
    use std::sync::OnceLock;
    static Z: OnceLock<bool> = OnceLock::new();
    *Z.get_or_init(|| {
        Command::new("zstd")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

/// The specific, actionable error when a zstd layer is pulled without `zstd` installed.
fn zstd_missing() -> OciError {
    OciError::Tool(
        "zstd",
        "this image uses zstd-compressed layers but `zstd` is not installed".into(),
    )
}

/// Vet a downloaded layer tarball before extraction by reading its RAW tar headers in-process
/// (`gzip -dc` does ONLY the decompression). We deliberately do NOT parse `tar -tv`'s human-readable
/// text: it is locale-dependent and can be desynced by a member name that contains the ` -> ` /
/// ` link to ` delimiter, hiding an escaping link target - a real BusyBox-tar escape. Header fields
/// (name / prefix / linkname / typeflag) live at FIXED offsets, so this decision is sound on GNU and
/// BusyBox alike. Rejects: absolute / `..` paths, an escaping hardlink target (always) or symlink
/// target (on non-GNU tar), device/special nodes, a total uncompressed size over the 2 GiB bomb cap,
/// and an entry count over the inode cap. (Cross-layer symlink escapes are additionally handled
/// structurally by isolated staging + no-follow merge in [`merge_layer`].)
pub(crate) fn check_layer_safe(tar_path: &Path, comp: Compression) -> Result<(), OciError> {
    let path = tar_path.to_string_lossy();
    let cap = layer_byte_cap(std::fs::metadata(tar_path).map(|m| m.len()).unwrap_or(0));
    // Plain (uncompressed) tar: vet the file directly, no decompressor process.
    if comp == Compression::Plain {
        let mut f = std::fs::File::open(tar_path).map_err(|e| OciError::Extract(e.to_string()))?;
        return vet_tar_stream_capped(&mut f, cap);
    }
    // gzip / zstd: the decompressor does ONLY the decompression; `vet_tar_stream` (the fuzzed core)
    // reads the DECOMPRESSED stream and is codec-agnostic - so the entire hardening surface (bomb
    // caps, symlink/whiteout/device guards) is identical regardless of codec.
    let (bin, args) = match comp {
        Compression::Gzip => ("gzip", ["-dc", &path]),
        Compression::Zstd => {
            if !zstd_available() {
                return Err(zstd_missing());
            }
            ("zstd", ["-dc", &path])
        }
        // An uncompressed layer has no decompressor to spawn, and every caller reads it directly
        // instead of coming here. That makes this arm unreachable TODAY, which is exactly why it
        // must not be `unreachable!()`: the guarantee lives in the callers, so a later one that
        // forgets would turn a routing mistake into a panic in the middle of a pull. Refusing is
        // the same fail-closed answer the vetter gives everywhere else.
        Compression::Plain => return Err(OciError::Tool(
            "kern",
            "internal: a plain (uncompressed) layer was routed through the decompressing vetter"
                .into(),
        )),
    };
    let mut child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            if bin == "zstd" {
                zstd_missing()
            } else {
                OciError::Tool("gzip", e.to_string())
            }
        })?;
    // `.stdout(Stdio::piped())` was set on the spawn above, so this is `Some` by construction; say so
    // with an error rather than an abort, since this runs while decompressing an untrusted layer.
    let Some(mut stdout) = child.stdout.take() else {
        return Err(OciError::Tool(
            bin,
            "child stdout was not piped".to_string(),
        ));
    };
    let res = vet_tar_stream_capped(&mut stdout, cap);
    // We stop reading at the end-of-archive marker (or on rejection), so the decompressor may take a
    // SIGPIPE - its exit status isn't meaningful here. Truncation/corruption is caught inside
    // `vet_tar_stream` (a short read before the end-of-archive marker is an error), so a cut-off unsafe
    // member can't slip.
    let _ = child.kill();
    let _ = child.wait();
    res
}

pub(crate) const TAR_BLOCK: usize = 512;
/// Cap on a GNU long-name / long-link / PAX record set - a real one is a few KB; refuse the absurd.
const TAR_MAX_LONG: u64 = 1 << 20;

/// Read up to `buf.len()` bytes (retrying on EINTR). Returns the count: `0` = clean EOF, `< len` = a
/// short final read.
pub(crate) fn read_block(r: &mut impl std::io::Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// A NUL-terminated tar header string field → an owned (lossy) String.
fn tar_field(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// A tar numeric field: octal (space/NUL-terminated), or GNU base-256 (high bit of the first byte).
/// Base-256 magnitude is accumulated in `u128` and rejected (returns `None`) if it doesn't fit in a
/// `u64` - `checked_shl(8)` on a `u64` only fails when the shift is ≥ 64, so it would SILENTLY WRAP a
/// large value, desyncing our byte-skip from what tar extracts. (A field this large exceeds our layer
/// caps anyway; refusing it is fail-closed.)
fn tar_num(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|&b| b & 0x80 != 0) {
        let mut v: u128 = (field[0] & 0x7f) as u128;
        for &b in &field[1..] {
            v = (v << 8) | (b as u128);
            if v > u64::MAX as u128 {
                return None;
            }
        }
        return Some(v as u64);
    }
    let s: String = field
        .iter()
        .take_while(|&&b| b != 0 && b != b' ')
        .map(|&b| b as char)
        .collect();
    let s = s.trim();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

/// Does `block`, the first of a file, say that the file is a tar? Its checksum decides, as for docker.
pub(crate) fn is_tar_header(block: &[u8; TAR_BLOCK]) -> bool {
    let said = tar_field(&block[148..156]);
    let Ok(said) = i64::from_str_radix(said.trim(), 8) else {
        return false;
    };
    // The field itself counts as eight spaces. Some old writers summed signed bytes.
    let sum = |of: fn(u8) -> i64| -> i64 {
        let field = 148..156;
        block
            .iter()
            .enumerate()
            .map(|(i, &b)| if field.contains(&i) { 32 } else { of(b) })
            .sum()
    };
    said == sum(i64::from) || said == sum(|b| i64::from(b as i8))
}

/// The directories `r`, a VETTED plain tar, has a member of its own for, as paths under its root: only of these does it say
/// an owner and a mode. One that is only in the path of a file is not here.
pub(crate) fn directories_said(
    r: &mut impl std::io::Read,
) -> Result<std::collections::HashSet<std::path::PathBuf>, OciError> {
    let mut said = std::collections::HashSet::new();
    let mut header = [0u8; TAR_BLOCK];
    let (mut name, mut pax_size): (Option<String>, Option<u64>) = (None, None);
    loop {
        let n = read_block(r, &mut header).map_err(|e| OciError::Extract(e.to_string()))?;
        if n < TAR_BLOCK || header.iter().all(|&b| b == 0) {
            return Ok(said);
        }
        let own = tar_num(&header[124..136])
            .ok_or_else(|| OciError::Extract("bad tar size field".into()))?;
        match header[156] {
            b'L' | b'x' | b'K' | b'g' if own > TAR_MAX_LONG => {
                return Err(OciError::Extract("oversized tar record".into()))
            }
            b'L' => name = Some(tar_field(&take_data(r, own, own as usize)?)),
            b'x' => {
                let info = parse_pax(&take_data(r, own, own as usize)?);
                name = info.path.or(name);
                pax_size = info.size;
            }
            b'K' | b'g' => drop(take_data(r, own, 0)?),
            kind => {
                let path = name.take().unwrap_or_else(|| {
                    let (dir, base) = (tar_field(&header[345..500]), tar_field(&header[..100]));
                    if dir.is_empty() {
                        base
                    } else {
                        format!("{dir}/{base}")
                    }
                });
                if kind == b'5' {
                    let plain = Path::new(&path).components();
                    said.insert(
                        plain
                            .filter(|c| matches!(c, std::path::Component::Normal(_)))
                            .collect(),
                    );
                }
                take_data(r, pax_size.take().unwrap_or(own), 0)?;
            }
        }
    }
}

/// Consume `len` bytes of member data plus its zero-padding to the next 512-block boundary, keeping
/// (returning) at most the first `keep` real bytes. Bounded memory regardless of `len`.
fn take_data(r: &mut impl std::io::Read, len: u64, keep: usize) -> Result<Vec<u8>, OciError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut left = len.div_ceil(TAR_BLOCK as u64) * TAR_BLOCK as u64;
    let mut real = len;
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n =
            read_block(r, &mut buf[..want]).map_err(|e| OciError::Tool("gzip", e.to_string()))?;
        if n == 0 {
            return Err(OciError::Extract("truncated layer data".into()));
        }
        let real_here = (n as u64).min(real) as usize; // real bytes precede any padding in this chunk
        if out.len() < keep {
            let room = keep - out.len();
            out.extend_from_slice(&buf[..real_here.min(room)]);
        }
        real = real.saturating_sub(n as u64);
        left -= n as u64;
    }
    Ok(out)
}

/// Copy `ceil(size/512)*512` bytes (a member's data + tar padding) VERBATIM from `r` to `w`, streamed
/// in 8 KiB chunks (never buffering a whole large file). Used by [`strip_device_members`] to re-emit an
/// accepted member's body byte-for-byte, so the extractor receives exactly what was read. A short read
/// before the expected end is a truncated layer (fail-closed).
fn pipe_data(
    r: &mut impl std::io::Read,
    size: u64,
    w: &mut impl std::io::Write,
) -> Result<(), OciError> {
    let mut buf = [0u8; 8192];
    let mut left = size.div_ceil(TAR_BLOCK as u64) * TAR_BLOCK as u64;
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n =
            read_block(r, &mut buf[..want]).map_err(|e| OciError::Tool("gzip", e.to_string()))?;
        if n == 0 {
            return Err(OciError::Extract("truncated layer data".into()));
        }
        w.write_all(&buf[..n])
            .map_err(|e| OciError::Extract(format!("write filtered layer: {e}")))?;
        left -= n as u64;
    }
    Ok(())
}

/// Read exactly `ceil(size/512)*512` bytes (a small GNU-`L`/`K` or PAX `x`/`g` record's data + padding)
/// into an owned buffer. `size` is `TAR_MAX_LONG`-capped by the caller, so the allocation is bounded.
/// [`strip_device_members`] buffers these raw bytes so an accepted member's preceding long-name/PAX
/// record is re-emitted verbatim before it. A short read is a truncated record (fail-closed).
fn read_raw_blocks(r: &mut impl std::io::Read, size: u64) -> Result<Vec<u8>, OciError> {
    let padded = (size.div_ceil(TAR_BLOCK as u64) * TAR_BLOCK as u64) as usize;
    let mut out = vec![0u8; padded];
    let mut off = 0;
    while off < padded {
        let n =
            read_block(r, &mut out[off..]).map_err(|e| OciError::Tool("gzip", e.to_string()))?;
        if n == 0 {
            return Err(OciError::Extract("truncated tar meta record".into()));
        }
        off += n;
    }
    Ok(out)
}

/// Recompute a tar header's checksum after a field changed: the chksum field (148..156) counts as 8
/// spaces while summing, then holds `<6 octal digits>\0<space>`.
fn rechecksum(header: &mut [u8; TAR_BLOCK]) {
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&b| b as u32).sum();
    let chk = format!("{sum:06o}");
    header[148..154].copy_from_slice(chk.as_bytes());
    header[154] = 0;
    header[155] = b' ';
}

/// How the ids the archiving process sees on the tree map to the ids the box sees, for one kind
/// (users or groups): `root` is the box's 0, `[sub, sub + count)` its `1..=count`, and anything
/// else is an id the box cannot name, which it sees as the overflow id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdShift {
    pub root: u64,
    pub sub: u64,
    pub count: u64,
}

impl IdShift {
    /// The id the box sees for `id`, or `None` for one outside the map.
    pub fn to_box(self, id: u64) -> Option<u64> {
        if id == self.root {
            return Some(0);
        }
        let off = id.checked_sub(self.sub)?;
        (off < self.count).then(|| off + 1)
    }
}

/// The ids an export writes: each member's owner and group as the BOX sees them, which is what a
/// `docker save` or `docker push` of the same image records.
///
/// Built by the caller, which knows where it runs: as uid 0 of the namespace that carries kern's id
/// range the tree is already in the box's ids ([`ExportIds::IDENTITY`]); outside it, the caller is
/// the box's root and its subordinate range the box's other ids ([`ExportIds::shifted`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportIds {
    pub uid: IdShift,
    pub gid: IdShift,
}

/// The id a box sees for a file owned by an id outside its map (`/proc/sys/kernel/overflowuid`).
pub const OVERFLOW_ID: u64 = 65534;

impl ExportIds {
    /// The tree's ids ARE the box's: read inside the id-mapped namespace, or by root with no range.
    pub const IDENTITY: ExportIds = ExportIds {
        uid: IdShift {
            root: 0,
            sub: 1,
            count: u64::MAX,
        },
        gid: IdShift {
            root: 0,
            sub: 1,
            count: u64::MAX,
        },
    };

    /// Outside the namespace: `(uid, gid)` is the box's root, and `range` (`sub_uid, uid_count,
    /// sub_gid, gid_count`) its other ids; with no range, only the caller's own ids map.
    pub fn shifted(uid: u64, gid: u64, range: Option<(u64, u64, u64, u64)>) -> ExportIds {
        let (su, uc, sg, gc) = range.unwrap_or((0, 0, 0, 0));
        ExportIds {
            uid: IdShift {
                root: uid,
                sub: su,
                count: uc,
            },
            gid: IdShift {
                root: gid,
                sub: sg,
                count: gc,
            },
        }
    }
}

/// The largest id the 7-digit octal field of a ustar header holds.
const TAR_MAX_OCTAL_ID: u64 = 0o7_777_777;

/// Re-emit a tar stream `r` for EXPORT (`save`, `push`) to `w`: every member's owner and group become
/// the ids the box sees ([`ExportIds`]), and a regular file keeps its setuid bit when its owner is one
/// the box can name, its setgid bit when its group is.
///
/// ⛔ WHY THE BOX'S IDS AND NOT 0. Export used to write every member 0:0, on the belief that docker
/// layers are root-owned. They are not: docker records each file's owner. MEASURED 07/12: an image
/// with a `browser` user (1000) went through `kern push` and a pull with `/home/browser` owned by root,
/// and every other owner (`systemd-network`, the `shadow` group) was lost the same way.
///
/// ⛔ WHY ON THE STREAM AND NOT ON THE TREE. The packer used to `chmod a-s` the rootfs before tarring
/// it, and for a pulled image that rootfs IS the cache entry: MEASURED, `kern save python:3.12-slim`
/// left the cached image's `/usr/bin/su` at `-rwxr-xr-x`, so every later box of that image had lost
/// it. And it cleared every bit, so a saved or pushed image's `sudo` stopped working, which docker's
/// `save` and `push` never do.
///
/// ⛔ AN ID THE BOX CANNOT NAME is written as the overflow id ([`OVERFLOW_ID`]), what the box itself
/// sees for that file, and loses its setuid/setgid bit: the image never ran it as anyone. A PAX
/// record carrying `uid`/`gid` would override the fields rewritten here, so one is refused rather
/// than exported with an owner this pass did not set.
///
/// FILE CAPABILITIES, from `caps_root` (the tree being archived): a regular file carrying
/// `security.capability` there is preceded by a PAX record with it, the form docker's layers carry,
/// and nothing else changes. Not `tar --xattrs`, which turns the whole archive to the POSIX format
/// with an `atime` and a `ctime` on EVERY member (MEASURED, GNU tar 1.35), so the same image would
/// export to another digest each time it was read. The value goes out as a v2 capability, which is
/// what the image means: a v3 one whose root is the box's (`ids.uid.root`) is rewritten, one of
/// another root is not the image's and is dropped.
pub(crate) fn normalize_for_export(
    r: &mut impl std::io::Read,
    w: &mut impl std::io::Write,
    ids: &ExportIds,
    caps_root: Option<&Path>,
) -> Result<(), OciError> {
    let bad = |m: &str| OciError::Extract(m.to_string());
    let wr = |w: &mut dyn std::io::Write, b: &[u8]| -> Result<(), OciError> {
        w.write_all(b)
            .map_err(|e| OciError::Extract(format!("write exported layer: {e}")))
    };
    let mut header = [0u8; TAR_BLOCK];
    // The GNU long name (`L`) of the member that follows it, which its own header holds truncated.
    let mut long_name: Option<Vec<u8>> = None;
    loop {
        let n = read_block(r, &mut header).map_err(|e| OciError::Tool("tar", e.to_string()))?;
        if n == 0 {
            return Ok(());
        }
        if n < TAR_BLOCK {
            return Err(bad("truncated tar header while exporting"));
        }
        // The end-of-archive zero blocks, and anything after them: copied as they are.
        if header.iter().all(|&b| b == 0) {
            wr(w, &header)?;
            let mut rest = Vec::new();
            r.read_to_end(&mut rest)
                .map_err(|e| OciError::Tool("tar", e.to_string()))?;
            return wr(w, &rest);
        }
        let typeflag = header[156];
        let size = tar_num(&header[124..136]).ok_or_else(|| bad("unreadable member size"))?;
        match typeflag {
            // Long names and PAX records: their data is the record. A PAX owner would override ours.
            b'L' | b'K' | b'x' | b'g' => {
                if size > TAR_MAX_LONG {
                    return Err(bad("oversized long-name/PAX record"));
                }
                let raw = read_raw_blocks(r, size)?;
                if matches!(typeflag, b'x' | b'g') {
                    let text = String::from_utf8_lossy(&raw[..size as usize]);
                    if text
                        .split('\n')
                        .any(|rec| rec.contains(" uid=") || rec.contains(" gid="))
                    {
                        return Err(bad(
                            "a PAX record sets an owner, which export cannot normalize",
                        ));
                    }
                }
                if typeflag == b'L' {
                    let name = raw.get(..size as usize).unwrap_or_default();
                    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                    long_name = name.get(..end).map(<[u8]>::to_vec);
                }
                wr(w, &header)?;
                wr(w, &raw)?;
            }
            _ => {
                let name = long_name
                    .take()
                    .unwrap_or_else(|| tar_field(&header[0..100]).into_bytes());
                if let (Some(root), true) = (caps_root, matches!(typeflag, b'0' | 0 | b'7')) {
                    if let Some(cap) = member_capability(root, &name, ids.uid.root) {
                        let (h, data) = pax_capability_record(&cap);
                        wr(w, &h)?;
                        wr(w, &data)?;
                    }
                }
                let to_box = |field: &[u8], shift: IdShift| {
                    tar_num(field)
                        .and_then(|id| shift.to_box(id))
                        .filter(|&id| id <= TAR_MAX_OCTAL_ID)
                };
                let uid = to_box(&header[108..116], ids.uid);
                let gid = to_box(&header[116..124], ids.gid);
                if header[100] & 0x80 == 0 && matches!(typeflag, b'0' | 0 | b'7') {
                    let mode = tar_num(&header[100..108]).unwrap_or(0);
                    let mut kept = mode;
                    if mode & 0o4000 != 0 && uid.is_none() {
                        kept &= !0o4000;
                    }
                    if mode & 0o2000 != 0 && gid.is_none() {
                        kept &= !0o2000;
                    }
                    if kept != mode {
                        let m = format!("{kept:07o}");
                        header[100..107].copy_from_slice(m.as_bytes());
                        header[107] = 0;
                    }
                }
                let uid = format!("{:07o}", uid.unwrap_or(OVERFLOW_ID));
                let gid = format!("{:07o}", gid.unwrap_or(OVERFLOW_ID));
                header[108..115].copy_from_slice(uid.as_bytes());
                header[115] = 0;
                header[116..123].copy_from_slice(gid.as_bytes());
                header[123] = 0;
                // Names of the owner, as `--numeric-owner` leaves them: empty.
                header[265..329].fill(0);
                rechecksum(&mut header);
                wr(w, &header)?;
                pipe_data(r, size, w)?;
            }
        }
    }
}

/// The `security.capability` of member `name` under `root`, as an image carries it (v2), or `None`:
/// none there, or a v3 one whose root is not the box's (`root_uid`), which is not the image's. A
/// name that climbs out of `root` is answered `None` (the vetted stream has none; this does not rely
/// on it).
fn member_capability(root: &Path, name: &[u8], root_uid: u64) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let rel = std::path::Path::new(std::ffi::OsStr::from_bytes(name));
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let path = std::ffi::CString::new(root.join(rel).as_os_str().as_bytes()).ok()?;
    let mut buf = [0u8; 64];
    // SAFETY: a NUL-terminated path and a buffer of the length passed.
    let n = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            c"security.capability".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let v = buf.get(..usize::try_from(n).ok()?)?;
    capability_for_export(v, root_uid)
}

/// A `security.capability` value as an image layer carries it: v2 kept, a v3 one of the box's root
/// rewritten as v2 (its root id dropped), anything else `None`.
fn capability_for_export(v: &[u8], root_uid: u64) -> Option<Vec<u8>> {
    const REVISION_MASK: u32 = 0xFF00_0000;
    const REVISION_2: u32 = 0x0200_0000;
    const REVISION_3: u32 = 0x0300_0000;
    let magic = u32::from_le_bytes(v.get(..4)?.try_into().ok()?);
    match (magic & REVISION_MASK, v.len()) {
        (REVISION_2, 20) => Some(v.to_vec()),
        (REVISION_3, 24) => {
            let rootid = u32::from_le_bytes(v.get(20..24)?.try_into().ok()?);
            if u64::from(rootid) != root_uid {
                return None;
            }
            let mut out = v.get(..20)?.to_vec();
            out.get_mut(..4)?
                .copy_from_slice(&((magic & !REVISION_MASK) | REVISION_2).to_le_bytes());
            Some(out)
        }
        _ => None,
    }
}

/// A PAX extended header (`x`) carrying `SCHILY.xattr.security.capability=<cap>`, and its data padded
/// to whole blocks. Root-owned, mtime 0: the same bytes for the same capability, every time.
fn pax_capability_record(cap: &[u8]) -> ([u8; TAR_BLOCK], Vec<u8>) {
    const KEY: &[u8] = b"SCHILY.xattr.security.capability";
    // `<len> <key>=<value>\n`, where `<len>` counts its own digits.
    let body = 1 + KEY.len() + 1 + cap.len() + 1;
    let mut len = body + 1;
    while len != body + len.to_string().len() {
        len = body + len.to_string().len();
    }
    let mut data = Vec::with_capacity(len.div_ceil(TAR_BLOCK) * TAR_BLOCK);
    data.extend_from_slice(len.to_string().as_bytes());
    data.push(b' ');
    data.extend_from_slice(KEY);
    data.push(b'=');
    data.extend_from_slice(cap);
    data.push(b'\n');
    let size = data.len();
    data.resize(size.div_ceil(TAR_BLOCK) * TAR_BLOCK, 0);
    let mut h = [0u8; TAR_BLOCK];
    let name = b"./PaxHeaders/capability";
    h[..name.len()].copy_from_slice(name);
    h[100..107].copy_from_slice(b"0000644");
    h[108..115].copy_from_slice(b"0000000");
    h[116..123].copy_from_slice(b"0000000");
    h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[156] = b'x';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    rechecksum(&mut h);
    (h, data)
}

/// Clear the setuid/setgid bits (`0o6000`) from a regular-file tar header IN PLACE, recomputing the
/// header checksum so `tar` still accepts the block. A setuid/setgid bit on an image file is a
/// privilege lever ONLY if the file is later executed where its owner is privileged; in kern it is not:
/// the box root mount is `MS_NOSUID` (see `real.rs`) and rootless extraction owns every file as the
/// unprivileged caller (`--no-same-owner`), so the bit is already inert on both paths. Stripping it at
/// the source makes the on-disk rootfs safe-by-construction even OUTSIDE those two defenses - a `--dest`
/// tree bind-mounted elsewhere, or a `pull` run as real root and then executed on the host. This mirrors
/// the device drop and FIFO refusal in this same pass: an image artifact a sandbox never needs is
/// neutralised here, not trusted to a downstream mount flag. A header whose mode field does not parse as
/// a plain octal number is left byte-identical (nothing to strip we can reason about); the sticky bit
/// (`0o1000`, world-writable `/tmp`) is preserved - only `0o6000` is cleared.
fn clear_suid_sgid(header: &mut [u8; TAR_BLOCK]) {
    // A base-256 (high-bit) mode field is not something any writer emits for a 12-bit permission word;
    // treat it as "don't touch" rather than reason about it. `tar_num` also accepts base-256, so gate on
    // the raw first byte to be certain we only rewrite a plain octal field.
    if header[100] & 0x80 != 0 {
        return;
    }
    let Some(mode) = tar_num(&header[100..108]) else {
        return;
    };
    if mode & 0o6000 == 0 {
        return; // no setuid/setgid bit - leave the block byte-identical (no checksum churn)
    }
    let stripped = mode & !0o6000;
    // Canonical numeric field: 7 octal digits + NUL (what GNU tar writes and every mainstream reader
    // accepts). `stripped` is <= 0o7777, so it always fits in 7 digits.
    let m = format!("{stripped:07o}");
    header[100..107].copy_from_slice(m.as_bytes());
    header[107] = 0;
    // Recompute the checksum: the chksum field (148..156) counts as 8 spaces while summing, then holds
    // `<6 octal digits>\0<space>`. Every other byte is unchanged, so re-summing the whole block is both
    // correct and self-contained. The sum of 512 bytes (<= 512*255) never exceeds 6 octal digits.
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&b| b as u32).sum();
    let chk = format!("{sum:06o}");
    header[148..154].copy_from_slice(chk.as_bytes());
    header[154] = 0;
    header[155] = b' ';
}

/// Re-emit `r` (a decompressed tar) to `w`, DROPPING every char/block device member (`3`/`4`), STRIPPING
/// the setuid/setgid bit off every regular file (see [`clear_suid_sgid`]), and copying the rest of every
/// member VERBATIM. The output is then re-vetted by [`check_layer_safe`] and only
/// then extracted, so this pass carries NO security guarantee of its own: a slip that leaves a device
/// in is caught (the re-vet refuses `3`/`4`), and a slip that corrupts the stream fails the re-vet or
/// `tar`. Its ONLY jobs are (1) drop device members so a legitimate image that ships an inert device
/// node (amazonlinux's base layer, images with `/dev/null`) can pull, and (2) stay byte-synchronized so
/// the output is a valid tar. It mirrors the vetter's STRUCTURAL typeflag handling (refuse sparse/
/// multivolume, and a nonzero size on link/dir) purely to avoid desyncing the cursor; the full
/// path/escape/bomb vetting is the re-vet's job and is deliberately NOT duplicated here.
pub(crate) fn strip_device_members(
    r: &mut impl std::io::Read,
    w: &mut impl std::io::Write,
) -> Result<(), OciError> {
    strip_device_members_capped(r, w, MAX_LAYER_BYTES, SetuidBits::Strip)
}

/// [`strip_device_members`] with the size cap of the layer at hand (see [`layer_byte_cap`]).
pub(crate) fn strip_device_members_capped(
    r: &mut impl std::io::Read,
    w: &mut impl std::io::Write,
    cap: u64,
    setuid: SetuidBits,
) -> Result<(), OciError> {
    let bad = |m: &str| OciError::Extract(m.to_string());
    let wr = |w: &mut dyn std::io::Write, b: &[u8]| -> Result<(), OciError> {
        w.write_all(b)
            .map_err(|e| OciError::Extract(format!("write filtered layer: {e}")))
    };
    let mut header = [0u8; TAR_BLOCK];
    let mut total: u64 = 0;
    // Raw bytes (header + data) of GNU L/K and PAX x records staged for the NEXT member: flushed before
    // an accepted member, DROPPED if that member is a device. PAX g (global) is written straight through.
    let mut pending: Vec<u8> = Vec::new();
    let mut next_pax: Option<PaxInfo> = None;
    loop {
        let n = read_block(r, &mut header).map_err(|e| OciError::Tool("gzip", e.to_string()))?;
        if n == 0 {
            return Err(bad("truncated layer archive (no end-of-archive marker)"));
        }
        if n < TAR_BLOCK {
            return Err(bad("truncated tar header"));
        }
        if header.iter().all(|&b| b == 0) {
            // End-of-archive: emit the canonical two zero blocks and stop (a valid tar needs only the
            // marker; we do not copy the input's trailing padding). The re-vet runs on this output next.
            wr(w, &[0u8; TAR_BLOCK * 2])?;
            return Ok(());
        }
        let typeflag = header[156];
        let own_size = tar_num(&header[124..136]).ok_or_else(|| bad("bad tar size field"))?;
        // As the vetter has it: see `vet_tar_stream_capped`.
        let its_size = match typeflag {
            b'L' | b'K' | b'x' | b'g' => None,
            _ => next_pax.take().and_then(|p| p.size),
        };
        let size = its_size.unwrap_or(own_size);
        // Bound emitted bytes up front (a decompression bomb would otherwise stream forever). The
        // re-vet caps again, but a gate must not depend on another gate.
        total = total.saturating_add(size);
        if size > cap || total > cap {
            return Err(bad(
                "layer exceeds the size cap (possible decompression bomb)",
            ));
        }
        match typeflag {
            // Per-member meta: buffer verbatim (header + capped data) for the following member.
            b'L' | b'K' | b'x' => {
                if size > TAR_MAX_LONG {
                    return Err(bad("oversized tar meta record"));
                }
                let raw = read_raw_blocks(r, size)?;
                if typeflag == b'x' {
                    let data = raw.get(..size as usize).unwrap_or(&raw);
                    next_pax = Some(pax_of_a_member(data, next_pax.is_some())?);
                }
                pending.extend_from_slice(&header);
                pending.extend_from_slice(&raw);
            }
            // PAX global: not tied to one member; pass straight through, preserving stickiness.
            b'g' => {
                if size > TAR_MAX_LONG {
                    return Err(bad("oversized tar meta record"));
                }
                let raw = read_raw_blocks(r, size)?;
                pax_of_all(raw.get(..size as usize).unwrap_or(&raw))?;
                wr(w, &header)?;
                wr(w, &raw)?;
            }
            // DEVICE: the whole point. Drop it and any meta that named it. A device node carries no
            // data (size 0); a nonzero size is a desync attempt, refused (the re-vet would too).
            b'3' | b'4' => {
                if size != 0 {
                    return Err(bad("device node with non-zero size (tar desync attack)"));
                }
                pending.clear();
            }
            // Sparse/multivolume: `size` is not the on-wire data length, so copying `size` bytes would
            // desync. The vetter refuses these; mirror it (never emit them).
            b'S' | b'M' => {
                return Err(bad(
                    "layer has a sparse or multivolume member (unsupported)",
                ));
            }
            // Symlink/hardlink/directory carry no data: a nonzero size desyncs a non-GNU extractor.
            // Mirror the vetter's refusal so the copy stays byte-synchronized.
            b'1' | b'2' | b'5' if size != 0 => {
                return Err(bad(
                    "layer has a symlink/hardlink/directory header with non-zero size",
                ));
            }
            // Every ordinary member (regular `0`/NUL/`7`, dir `5`, hardlink `1`, symlink `2`, and FIFO
            // `6`): copy verbatim. Flush staged meta first.
            b'0' | 0 | b'7' | b'5' | b'1' | b'2' | b'6' => {
                if !pending.is_empty() {
                    wr(w, &pending)?;
                    pending.clear();
                }
                // Strip setuid/setgid from image FILES when asked (regular members only - setgid on a
                // directory is legitimate group-inheritance, not a privilege lever): a tree outside
                // kern's cache, where a setuid-root file pulled by root would be reachable from the
                // host. In the cache the bits stay, as docker keeps them: see `SetuidBits`.
                if setuid == SetuidBits::Strip && matches!(typeflag, b'0' | 0 | b'7') {
                    clear_suid_sgid(&mut header);
                }
                // IN ITS HEADER TOO, for a `tar` that reads no PAX: BusyBox's goes by the header alone.
                if its_size.is_some_and(|s| s != own_size) {
                    set_size(&mut header, size);
                }
                wr(w, &header)?;
                pipe_data(r, size, w)?;
            }
            // Unknown type: refuse rather than guess `size`'s meaning and desync (mirrors the vetter).
            other => {
                return Err(bad(&format!(
                    "layer has an unsupported tar member type (0x{other:02x})"
                )));
            }
        }
    }
}

/// Produce a device-free, fully-vetted PLAIN tar for a layer, ready to hand to `tar -xf`.
///
/// Pipeline: decompress `tar_path` (per `comp`, same codecs as [`check_layer_safe`]) ->
/// [`strip_device_members`] into a fresh sibling temp -> [`check_layer_safe`] RE-VETS that temp with the
/// UNCHANGED vetter. Returns the temp's path on success; the caller extracts that PLAIN tar (no codec
/// branch) and removes it. The re-vet is the security gate: `strip` carries no guarantee of its own, so a
/// device it failed to drop, or any corruption it introduced, is caught here (fail-closed) before a
/// single byte is extracted. On any error the partial temp is removed.
pub(crate) fn filter_layer(
    tar_path: &Path,
    comp: Compression,
    setuid: SetuidBits,
) -> Result<std::path::PathBuf, OciError> {
    filter_layer_to(tar_path, comp, setuid, tar_path.with_extension("kernflt"))
}

/// [`filter_layer`], with its copy at `out_path`: beside a file that is the user's is not a place of kern's.
pub(crate) fn filter_layer_to(
    tar_path: &Path,
    comp: Compression,
    setuid: SetuidBits,
    out_path: std::path::PathBuf,
) -> Result<std::path::PathBuf, OciError> {
    let path = tar_path.to_string_lossy();
    let cap = layer_byte_cap(std::fs::metadata(tar_path).map(|m| m.len()).unwrap_or(0));
    let mut out = std::fs::File::create(&out_path)
        .map_err(|e| OciError::Extract(format!("create filtered layer: {e}")))?;
    let strip_res = match comp {
        Compression::Plain => std::fs::File::open(tar_path)
            .map_err(|e| OciError::Extract(e.to_string()))
            .and_then(|mut f| strip_device_members_capped(&mut f, &mut out, cap, setuid)),
        Compression::Gzip | Compression::Zstd => {
            let is_zstd = comp == Compression::Zstd;
            if is_zstd && !zstd_available() {
                let _ = std::fs::remove_file(&out_path);
                return Err(zstd_missing());
            }
            let bin = if is_zstd { "zstd" } else { "gzip" };
            match Command::new(bin)
                .args(["-dc", &path])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                Err(e) => Err(if is_zstd {
                    zstd_missing()
                } else {
                    OciError::Tool("gzip", e.to_string())
                }),
                Ok(mut child) => {
                    let res = match child.stdout.take() {
                        None => Err(OciError::Extract("no decompressor stdout".into())),
                        Some(mut stdout) => {
                            strip_device_members_capped(&mut stdout, &mut out, cap, setuid)
                        }
                    };
                    // We stop reading at the end-of-archive marker, so the decompressor may take a
                    // SIGPIPE - its status is not meaningful; a truncated input is caught by `strip`.
                    let _ = child.kill();
                    let _ = child.wait();
                    res
                }
            }
        }
    };
    filtered(strip_res, out, out_path)
}

/// [`filter_layer_to`] of a stream that is a plain tar already.
pub(crate) fn filter_stream_to(
    r: &mut impl std::io::Read,
    cap: u64,
    out_path: std::path::PathBuf,
) -> Result<std::path::PathBuf, OciError> {
    let mut out = std::fs::File::create(&out_path)
        .map_err(|e| OciError::Extract(format!("create filtered layer: {e}")))?;
    let strip_res = strip_device_members_capped(r, &mut out, cap, SetuidBits::Keep);
    filtered(strip_res, out, out_path)
}

/// The end of a filter: the copy it made is closed, vetted, and gone if any of it went wrong.
fn filtered(
    strip_res: Result<(), OciError>,
    mut out: std::fs::File,
    out_path: std::path::PathBuf,
) -> Result<std::path::PathBuf, OciError> {
    // Persist the output before re-vetting/extracting it, then close it so it can be re-read.
    use std::io::Write as _;
    let finish = strip_res.and_then(|()| {
        out.flush()
            .map_err(|e| OciError::Extract(format!("flush filtered layer: {e}")))
    });
    drop(out);
    if let Err(e) = finish {
        let _ = std::fs::remove_file(&out_path);
        return Err(e);
    }
    // RE-VET the filtered PLAIN tar with the UNCHANGED vetter - the security gate (fail-closed): any
    // device `strip` missed, or any corruption it introduced, is rejected here before extraction.
    if let Err(e) = check_layer_safe(&out_path, Compression::Plain) {
        let _ = std::fs::remove_file(&out_path);
        return Err(e);
    }
    Ok(out_path)
}

/// What `parse_pax` extracted from a PAX record set: the overriding `path`/`linkpath`, and whether any
/// `GNU.sparse.*` key was present (the PAX-encoded new-GNU sparse-file variant - a divergence surface we
/// refuse, same as a raw `'S'` typeflag).
///
/// And `size`, how long the member is whatever its header says, with `unlike`: a record two readers would read differently.
struct PaxInfo {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
    sparse: bool,
    unlike: bool,
}

/// Parse the PAX records we care about (`<len> key=value\n`...). Operates on the RAW bytes - never on a lossy `&str` - so a
/// `len` that an attacker tuned to fall inside a multi-byte UTF-8 sequence can't panic on a char-boundary slice. Only the
/// final value is decoded (lossily) to a `String`.
///
/// WHAT IS NOT WRITTEN AS THE FORMAT HAS IT IS `unlike`, and refused: GNU tar stops at a record with no newline, reads a
/// value up to its first NUL and skips blanks before a key, so what we made of one of those was not what it extracted.
fn parse_pax(data: &[u8]) -> PaxInfo {
    let mut info = PaxInfo {
        path: None,
        linkpath: None,
        size: None,
        sparse: false,
        unlike: false,
    };
    let digits = |d: &[u8]| -> Option<u64> {
        let all = !d.is_empty() && d.iter().all(u8::is_ascii_digit);
        all.then(|| std::str::from_utf8(d).ok()?.parse().ok())?
    };
    let mut rest: &[u8] = data;
    // A NUL where a record would begin ends them, for GNU tar too.
    while rest.first().is_some_and(|&b| b != 0) {
        // `<len>` is ASCII digits up to the first space; `len` counts the whole "<len> k=v\n" record.
        let record = (|| {
            let sp = rest.iter().position(|&b| b == b' ')?;
            let len = usize::try_from(digits(rest.get(..sp)?)?).ok()?;
            let body = rest.get(sp + 1..len)?.strip_suffix(b"\n")?;
            let eq = body.iter().position(|&b| b == b'=')?;
            let (key, value) = (body.get(..eq)?, body.get(eq + 1..)?);
            let blank = key.first().is_none_or(u8::is_ascii_whitespace);
            (!blank && !key.contains(&0)).then_some((key, value, len))
        })();
        let Some((key, value, len)) = record else {
            info.unlike = true;
            break;
        };
        let text = || String::from_utf8_lossy(value).into_owned();
        match key {
            b"path" | b"linkpath" if value.contains(&0) => info.unlike = true,
            b"path" => info.path = Some(text()),
            b"linkpath" => info.linkpath = Some(text()),
            b"size" => match digits(value) {
                // No file is longer than `i64::MAX`, and no sum of blocks passes a `u64`.
                Some(size) if i64::try_from(size).is_ok() => info.size = Some(size),
                _ => info.unlike = true,
            },
            // Any GNU.sparse.* record marks a PAX-encoded sparse member → refuse (see the 'S' branch).
            _ if key.starts_with(b"GNU.sparse.") => info.sparse = true,
            _ => {}
        }
        rest = rest.get(len..).unwrap_or_default();
    }
    info
}

/// The PAX header `data` of ONE member, after `before`: that of the same member before it, if there was one. GNU tar keeps
/// the last of two and forgets the first, so two are refused, as is what it would read otherwise than [`parse_pax`] does.
fn pax_of_a_member(data: &[u8], before: bool) -> Result<PaxInfo, OciError> {
    let info = parse_pax(data);
    if info.unlike || before {
        return Err(OciError::Extract(
            "layer has a PAX header that is read in more than one way (ambiguous - refusing)"
                .into(),
        ));
    }
    Ok(info)
}

/// The PAX header `data` of every member after it: a size there would be a size for each.
fn pax_of_all(data: &[u8]) -> Result<PaxInfo, OciError> {
    let info = pax_of_a_member(data, false)?;
    if info.size.is_some() {
        return Err(OciError::Extract(
            "layer carries a PAX global size (ambiguous - refusing)".into(),
        ));
    }
    Ok(info)
}

/// `size` in a header, in octal where it fits and as GNU's 256-based number where it does not: every `tar` reads both.
fn set_size(header: &mut [u8; TAR_BLOCK], size: u64) {
    if size <= 0o77777777777 {
        header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    } else {
        header[124..136].fill(0);
        header[124] = 0x80;
        header[128..136].copy_from_slice(&size.to_be_bytes());
    }
    rechecksum(header);
}

/// Vet the raw (decompressed) tar stream `r` block by block. Resolves the effective path/linkname
/// through ustar `prefix`, GNU `L`/`K` long name/link, and PAX `x`/`g` `path=`/`linkpath=`, so what we
/// check is what tar will actually create - never a truncated or text-desynced approximation.
pub(crate) fn vet_tar_stream(r: &mut impl std::io::Read) -> Result<(), OciError> {
    vet_tar_stream_capped(r, MAX_LAYER_BYTES)
}

/// [`vet_tar_stream`] with the size cap of the layer at hand (see [`layer_byte_cap`]).
pub(crate) fn vet_tar_stream_capped(r: &mut impl std::io::Read, cap: u64) -> Result<(), OciError> {
    let bad = |m: &str| OciError::Extract(m.to_string());
    let mut header = [0u8; TAR_BLOCK];
    let mut total: u64 = 0;
    let mut entries: u64 = 0;
    let mut next_name: Option<String> = None; // override carried by a preceding L / PAX block
    let mut next_link: Option<String> = None; // …K / PAX linkpath
    let mut next_pax: Option<PaxInfo> = None; // the PAX header of the member that follows
                                              // Paths of symlinks seen SO FAR in this layer whose target ESCAPES the rootfs (absolute / `..`).
                                              // A symlink-following extractor (BusyBox tar) writing THROUGH one would land outside the staging
                                              // dir - so a LATER member that descends through one is the real escape (tracked, not the mere
                                              // existence of an absolute symlink, which every busybox-based image - alpine's `/bin/*` - has).
    let mut escaping_symlinks: std::collections::HashSet<String> = std::collections::HashSet::new();

    loop {
        let n = read_block(r, &mut header).map_err(|e| OciError::Tool("gzip", e.to_string()))?;
        if n == 0 {
            // Clean EOF with no end-of-archive zero block = truncated (an unsafe member could have
            // been cut off) → reject.
            return Err(bad("truncated layer archive (no end-of-archive marker)"));
        }
        if n < TAR_BLOCK {
            return Err(bad("truncated tar header"));
        }
        if header.iter().all(|&b| b == 0) {
            // A zero block STARTS the end-of-archive marker (POSIX wants two). Do NOT return here: a
            // single stray zero block followed by more members would let us stop vetting while the host
            // tar reads on and extracts them. Require the tail to be all-zero - any non-zero byte after
            // the marker is a hidden trailing member → reject. But do NOT drain to EOF unboundedly: a
            // hostile image can append gigabytes of zero blocks (a zero-bomb DoS). A legitimate tail is
            // a couple of zero blocks plus at most one blocking-factor of record padding (GNU default 20
            // blocks); cap generously and, once past the cap, stop reading - the extractor's own output
            // is already bounded by MAX_LAYER_BYTES, and a multi-MiB all-zero tail carries no member.
            const MAX_TAIL_BLOCKS: usize = 4096; // 2 MiB of trailing zero padding - absurdly generous
            let mut pad = [0u8; TAR_BLOCK];
            let mut tail_blocks = 0usize;
            loop {
                let m =
                    read_block(r, &mut pad).map_err(|e| OciError::Tool("gzip", e.to_string()))?;
                if m == 0 {
                    return Ok(()); // clean EOF after the zero marker - fully vetted
                }
                if pad[..m].iter().any(|&b| b != 0) {
                    return Err(bad(
                        "data after the end-of-archive marker (hidden trailing member)",
                    ));
                }
                tail_blocks += 1;
                if tail_blocks > MAX_TAIL_BLOCKS {
                    // All-zero so far, but an unbounded zero tail is a DoS. Everything we've read is
                    // padding (no member), and any real member would have shown a non-zero byte by now.
                    return Err(bad(
                        "excessive zero padding after end-of-archive marker (zero-bomb)",
                    ));
                }
            }
        }

        let typeflag = header[156];
        let own_size = tar_num(&header[124..136]).ok_or_else(|| bad("bad tar size field"))?;
        // A MEMBER IS AS LONG AS ITS PAX HEADER SAYS, which is what `tar` reads of it.
        let size = match typeflag {
            b'L' | b'K' | b'x' | b'g' => own_size,
            _ => next_pax.take().and_then(|p| p.size).unwrap_or(own_size),
        };

        // GNU long-name/link and PAX headers carry the real path/linkname in their DATA, for the NEXT
        // entry - read (capped) and stash; they aren't entries themselves.
        //
        // FAIL-CLOSED ON AMBIGUITY: if two sources try to set the SAME field for one member (a GNU `L`
        // *and* a PAX `path=`, or `K` *and* a PAX `linkpath=`), we do NOT guess which one the host tar
        // will honour - GNU tar prefers PAX regardless of physical order, others differ, so any choice
        // we make can diverge from extraction. Legit images never mix two sources for one member, so we
        // simply reject. `set_once` enforces this: a second setter on an already-set slot is an error.
        fn set_once(slot: &mut Option<String>, val: String, what: &str) -> Result<(), OciError> {
            if slot.is_some() {
                return Err(OciError::Extract(format!(
                    "layer sets {what} for one member from two sources (ambiguous - refusing)"
                )));
            }
            *slot = Some(val);
            Ok(())
        }
        match typeflag {
            b'L' | b'K' => {
                if size > TAR_MAX_LONG {
                    return Err(bad("oversized tar long-name record"));
                }
                let s = tar_field(&take_data(r, size, size as usize)?);
                if typeflag == b'L' {
                    set_once(&mut next_name, s, "the path")?;
                } else {
                    set_once(&mut next_link, s, "the link target")?;
                }
                continue;
            }
            b'x' => {
                if size > TAR_MAX_LONG {
                    return Err(bad("oversized PAX record"));
                }
                let data = take_data(r, size, size as usize)?;
                let mut info = pax_of_a_member(&data, next_pax.is_some())?;
                if info.sparse {
                    return Err(bad(
                        "layer has a PAX-encoded sparse member (unsupported - refusing)",
                    ));
                }
                if let Some(p) = info.path.take() {
                    set_once(&mut next_name, p, "the path")?;
                }
                if let Some(lp) = info.linkpath.take() {
                    set_once(&mut next_link, lp, "the link target")?;
                }
                next_pax = Some(info);
                continue;
            }
            b'g' => {
                // A PAX GLOBAL header is sticky across all following members, and most tars ignore
                // `path`/`linkpath` inside it entirely - so trusting it here would vet a name that
                // extraction never uses. A legit OCI layer never carries a global `path`/`linkpath`;
                // refuse the archive rather than guess. (Global records without those keys are benign
                // and simply skipped.)
                if size > TAR_MAX_LONG {
                    return Err(bad("oversized PAX record"));
                }
                let info = pax_of_all(&take_data(r, size, size as usize)?)?;
                if info.sparse {
                    return Err(bad(
                        "layer has a PAX-encoded sparse member (unsupported - refusing)",
                    ));
                }
                if info.path.is_some() || info.linkpath.is_some() {
                    return Err(bad(
                        "layer carries a PAX global path/linkpath override (ambiguous - refusing)",
                    ));
                }
                continue;
            }
            // GNU SPARSE ('S') and MULTIVOLUME ('M') members are a hard divergence surface: the `size`
            // header field is the STORED (sparse) length, not the real extracted layout - the data does
            // NOT occupy `size` contiguous bytes, so skipping `size` bytes here desyncs our cursor from
            // what tar reads (→ a fake "next header" parsed from mid-data), and a sparse member also lets
            // `size` under-count the real file (a bomb the byte-cap can't see). An OCI layer never needs
            // either; refuse rather than emulate the sparse map. (The `GNU.sparse.*` PAX-encoded variant
            // is caught in `parse_pax` → the 'x' branch's set_once/`is_err`.)
            b'S' | b'M' => {
                return Err(bad(
                    "layer has a sparse or multivolume member (unsupported - refusing)",
                ));
            }
            // A FIFO ('6') is INERT toward the host: unlike a device node it reaches no hardware, it is
            // a filesystem object in the staging rootfs, and it is vetted below as any entry is (its
            // path, its place under a symlink). It used to be refused "by policy" on the ground that a
            // sandbox rootfs has no use for one. MEASURED wrong: the official `mysql:8.0` ships one in a
            // layer, and `kern pull mysql:8.0` failed where Docker pulls it (Grok round 3).
            //
            // Known member typeflags that fall through to be vetted as a real entry below: regular
            // (`0`, NUL, and pre-POSIX `7` contiguous ≈ regular), directory (`5`), hardlink (`1`),
            // symlink (`2`), FIFO (`6`), and device (`3`/`4`, rejected just below). Anything else is a
            // typeflag we don't model - fail CLOSED (don't silently treat an unknown vendor type as a
            // regular file and skip `size` bytes on a possibly-different-meaning field). Every other
            // divergence class in this vetter already fails closed; this keeps the last fallthrough
            // consistent.
            b'0' | 0 | b'7' | b'5' | b'1' | b'2' | b'6' | b'3' | b'4' => {}
            other => {
                return Err(bad(&format!(
                    "layer has an unsupported tar member type (0x{other:02x}) - refusing"
                )));
            }
        }

        entries += 1;
        if entries > MAX_LAYER_ENTRIES {
            return Err(bad("layer has too many entries (possible inode bomb)"));
        }

        let path = next_name.take().unwrap_or_else(|| {
            let name = tar_field(&header[0..100]);
            let prefix = tar_field(&header[345..500]);
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        });
        let link = next_link.take().or_else(|| {
            let l = tar_field(&header[157..257]);
            (!l.is_empty()).then_some(l)
        });

        if typeflag == b'3' || typeflag == b'4' {
            return Err(bad("layer has a device node"));
        }
        if unsafe_member_path(&path) {
            return Err(OciError::Extract(format!("unsafe path in layer: {path}")));
        }
        // CANONICALIZE the way the extractor lays it on disk (drop `.`/empty components: leading `./`,
        // `//`, `/./`, trailing `/`) - else a member spelled `./A/x` or `A//x` would slip past a symlink
        // recorded as `A` (the vetter's string view must match the filesystem's). `..` already rejected.
        let path = normalize_member_path(&path);

        // SYMLINK-ESCAPE: reject any member AT or UNDER a symlink recorded earlier in THIS layer whose
        // (resolved) target escapes the rootfs. On a symlink-FOLLOWING extractor (BusyBox tar) such a
        // member writes OUTSIDE the isolated staging dir - whether it DESCENDS the symlink (`a/x` through
        // `a -> /etc`), writes a file straight ONTO it (`a` over `a -> /etc/x`, which tar opens through
        // the link), or the symlink was reached through a CHAIN (`b -> a -> /etc`). `under_escaping` is
        // O(path depth) HashSet lookups → linear even at 2M entries (a per-member scan of all prior
        // symlinks would be O(n²)). This REPLACES the old blanket "reject any escaping symlink target":
        // that also killed the ubiquitous, harmless absolute symlink (alpine's `/bin/* -> /bin/busybox`),
        // breaking every busybox-based image on a non-GNU-tar host (the shipped WSL distro, edge Pi/Alpine).
        if under_escaping(&path, &escaping_symlinks) {
            return Err(OciError::Extract(format!(
                "layer member '{path}' would be written through an escaping symlink (rootfs escape)"
            )));
        }
        // '1' HARDLINK target is resolved to a real path AT EXTRACTION (root-relative), and `link(2)`
        // follows symlinks in intermediate components → reject an absolute/`..` target (which hardlinks
        // a HOST inode straight in) AND a target that DESCENDS an escaping symlink recorded earlier in
        // THIS layer: `b -> a/passwd` through a prior `a -> /etc` hardlinks host `/etc/passwd` into the
        // rootfs (read = host-file disclosure, write = host corruption). That is the same symlink-descend
        // class the `under_escaping` check above closes for a member PATH, but here the escape is via the
        // hardlink's TARGET, which that check does not cover. A '2' SYMLINK's escaping target is tracked
        // below. (BusyBox tar - kern's edge/WSL/Alpine hosts - has no hardlink safety, and the vetter is
        // deliberately the tar-flavour-independent boundary, so this must be caught here.)
        if typeflag == b'1' {
            if let Some(t) = link.as_deref() {
                if unsafe_member_path(t)
                    || under_escaping(&normalize_member_path(t), &escaping_symlinks)
                {
                    return Err(OciError::Extract(format!(
                        "layer hardlink target escapes the rootfs: {path} -> {t}"
                    )));
                }
            }
        }

        // A symlink('2'), hardlink('1') or directory('5') header carries NO data - its `size` MUST be
        // 0. A hostile layer that puts a NON-ZERO size on one of these desyncs the vetter from the
        // extractor: WE skip `size` bytes (trusting the lie), but a non-GNU `tar` (BusyBox on the
        // musl/edge boards kern targets) does NOT skip data for these types - it reads the skipped block
        // as the NEXT header. So the attacker hides an escaping member (esc -> /etc/shadow) in the
        // "data" of a lying symlink: the vetter never sees it, BusyBox extracts it -> full escape-guard
        // bypass. Reject a non-zero size on these types BEFORE consuming, so the vetter and every
        // extractor agree on where the next header starts. (Found in a hacker-mode audit.)
        if matches!(typeflag, b'1' | b'2' | b'5') && size != 0 {
            return Err(bad(
                "layer has a symlink/hardlink/directory header with non-zero size (tar desync attack)",
            ));
        }
        // Record this symlink if its target ESCAPES the rootfs - DIRECTLY (absolute / `..`) or via a
        // CHAIN (a relative target that resolves onto an already-escaping symlink, e.g. `b -> a` where
        // `a -> /etc`). ADD-ONLY, never cleared: once a path holds an escaping symlink a later same-path
        // member must NOT un-guard it - a symlink-following extractor may leave the original link in place
        // (a dir/file written over it EEXISTs or is opened THROUGH it), and any member at/under it is
        // already refused by `under_escaping` above. The relative-target resolution is done against the
        // symlink's PARENT dir (that's what the link is relative to), normalized like any member path.
        if typeflag == b'2' {
            let target = link.as_deref().unwrap_or("");
            let escapes = unsafe_member_path(target) || {
                let parent = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                let resolved = normalize_member_path(&format!("{parent}/{target}"));
                under_escaping(&resolved, &escaping_symlinks)
            };
            if escapes {
                escaping_symlinks.insert(path.clone());
            }
        }
        // Cap BEFORE consuming the data: a single member with a huge size would otherwise stream its
        // entire (decompressed) body from gzip before the running total tripped the cap - a per-member
        // DoS. Checking the declared size up front bounds the work to one block.
        total = total.saturating_add(size);
        if size > cap || total > cap {
            return Err(bad(
                "layer exceeds the size cap (possible decompression bomb)",
            ));
        }
        take_data(r, size, 0)?; // skip the member data (regular files only; links/dirs are size 0)
    }
}

/// Merge an isolated layer staging tree into `dest` with **no-follow** semantics. Before writing
/// any entry, the destination parent must be symlink-free (else a previous layer planted a
/// symlink to escape through - refuse). `.wh.<name>` deletes `<name>`; `.wh..wh..opq` drops the
/// directory's lower-layer contents. Targets are removed without following symlinks, so the
/// merge can never write through one.
/// Give `target` the same owner as `src`, following no symlink and reporting nothing.
///
/// BEST EFFORT, DELIBERATELY. It succeeds only when the unpack holds a mapped id range (see
/// `unpack_as_root`); without one there is a single id and every file already belongs to it, so the
/// call is a no-op and its failure means nothing. Refusing the layer here would break every host
/// that has no `/etc/subuid` allocation, which is the configuration this whole path degrades to.
fn copy_owner(src: &Path, target: &Path) {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = std::fs::symlink_metadata(src) else {
        return;
    };
    let Ok(c) = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()) else {
        return;
    };
    // SAFETY: `c` is a live NUL-terminated path for the duration of the call; `lchown` writes
    // nothing through it and never follows a final symlink.
    unsafe { libc::lchown(c.as_ptr(), m.uid(), m.gid()) };
}

pub(crate) fn merge_layer(staging: &Path, dest: &Path) -> Result<(), OciError> {
    let dest_s = dest
        .to_str()
        .ok_or_else(|| OciError::Extract("non-utf8 rootfs path".into()))?;
    merge_dir(staging, staging, dest, dest_s)
}

fn merge_dir(base: &Path, dir: &Path, dest: &Path, dest_s: &str) -> Result<(), OciError> {
    // Opaque marker: clear the dir's lower-layer contents BEFORE merging this layer's entries.
    let dir_rel = dir.strip_prefix(base).unwrap_or(Path::new(""));
    if dir.join(".wh..wh..opq").exists()
        && whiteout_dir_symlink_free(dest_s, &dir_rel.to_string_lossy())
    {
        clear_dir(&dest.join(dir_rel))?;
    }

    for entry in std::fs::read_dir(dir).map_err(|e| OciError::Extract(e.to_string()))? {
        let entry = entry.map_err(|e| OciError::Extract(e.to_string()))?;
        let src = entry.path();
        let rel = src.strip_prefix(base).unwrap_or(&src);
        let parent_rel = rel
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        // No-follow guard: never write through a symlink a previous layer planted in `dest`.
        if !whiteout_dir_symlink_free(dest_s, &parent_rel) {
            return Err(OciError::Extract(format!(
                "layer writes through a symlink: {}",
                rel.display()
            )));
        }
        let fname = entry.file_name();
        let fname = fname.to_string_lossy();
        let target = dest.join(rel);

        if let Some(victim_name) = fname.strip_prefix(".wh.") {
            // A whiteout deletes a sibling in THIS directory, so the victim must be a plain file
            // name. Reject `.`/`..`/empty/`<sep>`: a crafted `.wh...` strips to `..`, and
            // `with_file_name("..")` then points at the rootfs's PARENT - `remove_no_follow` would
            // `remove_dir_all` files OUTSIDE the image (other pulled images / the store). `..` is a
            // real dir, so the no-follow symlink guard does not stop it. (Opaque marker handled above.)
            let plain_victim = !victim_name.is_empty()
                && victim_name != "."
                && victim_name != ".."
                && !victim_name.contains('/');
            if fname.as_ref() != ".wh..wh..opq" && plain_victim {
                remove_no_follow(&target.with_file_name(victim_name))?;
            }
            continue; // never materialise a whiteout marker
        }

        let ft = entry
            .file_type()
            .map_err(|e| OciError::Extract(e.to_string()))?;
        if ft.is_dir() {
            match std::fs::symlink_metadata(&target) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    remove_no_follow(&target)?;
                    std::fs::create_dir(&target).map_err(|e| OciError::Extract(e.to_string()))?;
                }
                Err(_) => {
                    std::fs::create_dir(&target).map_err(|e| OciError::Extract(e.to_string()))?;
                }
            }
            // Copy the source dir's EXACT mode onto the merged dir - `create_dir` uses 0777&umask
            // (0755), which drops the sticky bit + world-write that images set on `/tmp` (1777). Without
            // this, a workload that drops to a non-root uid can't write `/tmp` (mariadb/mysql InnoDB temp
            // files fail EACCES). The staging was extracted with `--same-permissions`, so `src` carries
            // the image's real mode. (setuid/setgid bits on a rootfs dir are inert - the box root mount
            // is MS_NOSUID - so copying the full mode is safe.)
            // OWNER FIRST, THEN MODE: `chown` clears the setgid bit, so doing it after would undo a
            // mode this line just restored.
            //
            // THE SAME ARGUMENT AS THE MODE, and it was missing. A directory is RE-CREATED here
            // rather than moved, so it came out owned by whoever ran the unpack while the files
            // inside it kept the image's own ids - measured on `kibana:7.16.1`: 26920 files carried
            // their subuid, and all 6680 directories did not. An image that gives a directory to a
            // non-root user then hands that user a directory owned by root, and the service dies
            // writing into its own data dir (Kibana: `EACCES` on its uuid file; Prometheus:
            // `mkdir data/: permission denied`).
            copy_owner(&src, &target);
            if let Ok(m) = std::fs::metadata(&src) {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &target,
                    std::fs::Permissions::from_mode(m.permissions().mode()),
                );
            }
            merge_dir(base, &src, dest, dest_s)?;
        } else if ft.is_symlink() {
            let link = std::fs::read_link(&src).map_err(|e| OciError::Extract(e.to_string()))?;
            remove_no_follow(&target)?;
            std::os::unix::fs::symlink(&link, &target)
                .map_err(|e| OciError::Extract(e.to_string()))?;
            // A symlink is created owned by whoever creates it, and its own ownership is what a
            // `chown`-without-`-h` on the target would consult. Restored for the same reason as a
            // directory's, and with `lchown` so the link is changed and never its target.
            copy_owner(&src, &target);
        } else {
            // Regular file (device/special nodes were rejected by check_layer_safe).
            remove_no_follow(&target)?;
            if std::fs::rename(&src, &target).is_err() {
                std::fs::copy(&src, &target).map_err(|e| OciError::Extract(e.to_string()))?;
                // A copy drops the file capability the extraction kept (see `run_tar`).
                copy_file_capability(&src, &target);
            }
        }
    }
    Ok(())
}

/// Does this host's `tar` take `--xattrs` (GNU tar does; BusyBox's does not)? Asked once.
pub(crate) fn tar_takes_xattrs() -> bool {
    static ANSWER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ANSWER.get_or_init(|| {
        Command::new("tar")
            .args([
                "--xattrs",
                "--xattrs-include=security.capability",
                "--version",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Copy `security.capability` from `src` to `dst`, best-effort, without following a symlink at
/// either end.
fn copy_file_capability(src: &Path, dst: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let (Ok(s), Ok(d)) = (
        std::ffi::CString::new(src.as_os_str().as_bytes()),
        std::ffi::CString::new(dst.as_os_str().as_bytes()),
    ) else {
        return;
    };
    let name = c"security.capability";
    let mut buf = [0u8; 64];
    // SAFETY: both paths are NUL-terminated, and the buffer's length is the one passed.
    let n = unsafe {
        libc::lgetxattr(
            s.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let Ok(n) = usize::try_from(n) else {
        return;
    };
    let Some(value) = buf.get(..n) else {
        return;
    };
    unsafe {
        libc::lsetxattr(
            d.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
}

/// An open DIRECTORY descriptor, used to read and change a directory's mode by OBJECT rather than by
/// NAME.
///
/// `std::fs::metadata` and `std::fs::set_permissions` both follow symlinks. Every mode change in this
/// module is applied to a path built from attacker-supplied layer content, so a symlink at the final
/// component - planted by an earlier layer, or swapped in between a check and the call - would move
/// the `chmod` onto its target, potentially a directory outside the image. `merge_dir`'s
/// `whiteout_dir_symlink_free` guard already refuses such paths, but that is a check-then-use: this
/// closes the class structurally instead of relying on the ordering.
///
/// `O_DIRECTORY` refuses anything that is not a directory and `O_NOFOLLOW` refuses a symlink at the
/// final component, so the descriptor can only ever refer to a real directory; `fstat` and `fchmod`
/// then act on that descriptor, and re-pointing the name afterwards changes nothing.
struct DirHandle(libc::c_int);

impl DirHandle {
    /// Open `dir` for mode work. `None` if it is not a directory, is a symlink, or cannot be opened -
    /// each of which means there is no mode of ours to adjust here.
    fn open(dir: &Path) -> Option<Self> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c` is NUL-terminated and outlives the call; `open` only reads it.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        (fd >= 0).then_some(DirHandle(fd))
    }

    /// The directory's permission bits (`st_mode & 0o7777`), or `None` if `fstat` fails.
    fn mode(&self) -> Option<u32> {
        // SAFETY: `st` is fully initialised by `fstat` on success, and only read when it returns 0.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::fstat(self.0, &mut st) };
        (r == 0).then_some(st.st_mode & 0o7777)
    }

    /// Set the directory's permission bits. `false` if the kernel refused.
    fn chmod(&self, mode: u32) -> bool {
        // SAFETY: a plain syscall on a descriptor this handle owns.
        unsafe { libc::fchmod(self.0, mode as libc::mode_t) == 0 }
    }
}

impl Drop for DirHandle {
    fn drop(&mut self) {
        // SAFETY: the fd was opened by `open` above and is closed exactly once, here.
        unsafe { libc::close(self.0) };
    }
}

/// A directory's permission bits (`st_mode & 0o7777`), no link followed.
///
/// `None` when the path is not a directory or IS a symlink. It is asked, not opened: a private directory of another user of the
/// image, such as a 0750 home, had no mode here, and a COPY into it failed. The no-follow is the point: the caller uses
/// this to copy a mode from one tree to another, and a symlink planted at either end must not turn
/// that into a read of whatever it points at.
#[must_use]
pub fn dir_mode(dir: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::symlink_metadata(dir).ok()?;
    m.is_dir().then(|| m.permissions().mode() & 0o7777)
}

/// Set a directory's permission bits through an `O_NOFOLLOW` descriptor. `false` if the path could
/// not be opened as a real directory or the kernel refused the `fchmod`.
///
/// Path-based `set_permissions` FOLLOWS symlinks; this does not, so a symlink standing where the
/// caller expects a directory is skipped rather than chmod'ed through. Same discipline as the
/// widen/restore above, and for the same reason: the trees involved hold layer content.
///
/// `#[must_use]` because the ONE caller that drops this drops the whole point: a directory whose
/// chmod failed keeps `create_dir`'s `0o777 & ~umask`, which is exactly the mode-rewriting defect
/// this function was added to fix. The compiler is the only thing that catches that reliably.
#[must_use]
pub fn set_dir_mode(dir: &Path, mode: u32) -> bool {
    DirHandle::open(dir).is_some_and(|h| h.chmod(mode & 0o7777))
}

/// Grant OURSELVES `u+wx` on a directory we are about to descend into or empty, best-effort.
///
/// Unlinking an entry is governed by the mode of the DIRECTORY that holds it, and reading it needs
/// search permission, so a layer that shipped `chmod 555` on a directory blocks both. kern extracted
/// that directory, so it owns it and may chmod it. Best-effort on purpose: this is an enabler, not
/// the decision. If the chmod is refused, the `read_dir`/`remove_*` that follows fails and THAT error
/// is the one that propagates, naming the operation that actually mattered.
///
/// Nothing is granted to group or other, and only the bits needed to delete are added. Applied
/// through [`DirHandle`], so it can never land on a symlink's target.
fn grant_self_wx(dir: &Path) {
    let Some(h) = DirHandle::open(dir) else {
        return;
    };
    let Some(mode) = h.mode() else {
        return;
    };
    if mode & 0o300 != 0o300 {
        let _ = h.chmod(mode | 0o300);
    }
}

/// Delete a directory tree without ever following a symlink, repairing our own permissions as it
/// descends.
///
/// Replaces `std::fs::remove_dir_all` on image content for one reason: `remove_dir_all` gives up on a
/// directory it cannot enter, and an image may legitimately ship one. `chmod 555 /opt/foo` in one
/// layer and `rm -rf /opt/foo` in a later one is an ordinary Dockerfile; docker and containerd extract
/// as root and never meet the case, so refusing that pull would be a regression against them rather
/// than a hardening. Widening the victim's PARENT is not enough - emptying `foo` needs write+search on
/// `foo` itself, and on every directory below it.
///
/// ITERATIVE, with an explicit stack, so a deep tree cannot exhaust the call stack. Post-order: a
/// directory is removed only after its children are gone. Termination is structural rather than
/// capped - no symlink is ever traversed, so the walk stays inside one finite tree and cannot cycle
/// (a filesystem cannot contain a directory cycle without symlinks; hardlinked directories are
/// refused by every Linux filesystem).
///
/// NO-FOLLOW at every level: the file-vs-directory decision comes from `symlink_metadata`, so a
/// symlink to a directory is unlinked as a link and never descended. This is what stops a planted
/// `dir/escape -> /somewhere/else` from turning a whiteout into a deletion outside the rootfs.
///
/// Modes are NOT restored on the way out: every directory this touches is about to cease to exist.
/// If the removal fails partway, some directories are left wider than the image declared - but that
/// error fails the pull, so the half-deleted tree is never published as an image.
fn remove_tree_no_follow(root: &Path) -> std::io::Result<()> {
    // `(path, children_already_pushed)`. Pushing the directory back with `true` before its children
    // is what makes the traversal post-order under LIFO.
    let mut stack: Vec<(std::path::PathBuf, bool)> = vec![(root.to_path_buf(), false)];
    while let Some((dir, expanded)) = stack.pop() {
        if expanded {
            match std::fs::remove_dir(&dir) {
                Ok(()) => {}
                // Already gone: the end state we wanted.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            continue;
        }
        grant_self_wx(&dir);
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        stack.push((dir.clone(), true));
        for entry in rd {
            let entry = entry?;
            let path = entry.path();
            // `symlink_metadata`, never `metadata`: a symlink to a directory must be unlinked, not
            // descended. `entry.file_type()` is the same syscall-free source, but reading it again
            // here keeps the no-follow decision at the point it is used.
            let md = match std::fs::symlink_metadata(&path) {
                Ok(md) => md,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if md.is_dir() {
                stack.push((path, false));
            } else {
                match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }
    Ok(())
}

/// Remove a layer's staging directory after it has served its purpose, and SAY SO if that fails.
///
/// Best-effort by design: a cleanup that cannot run must not fail a pull whose layer already merged
/// correctly. Silent, however, it was the same defect class as the rest of this file - staging is
/// extracted with `--same-permissions`, so an image shipping a `chmod 555` directory made
/// `remove_dir_all` fail with `EACCES` and every pull of that image left a full copy of the layer on
/// disk with nothing to attribute the growth to. `remove_tree_no_follow` repairs the permissions it
/// needs, so this should now only fire on a real filesystem error, and when it does the message names
/// the path.
fn discard_staging(staging: &Path) {
    if let Err(e) = remove_tree_no_follow(staging) {
        eprintln!(
            "kern: could not remove the layer staging dir {}: {e} - it will keep using disk until \
             removed by hand",
            staging.display()
        );
    }
}

/// Remove a path without following symlinks (a symlink is unlinked, never traversed).
///
/// FALLIBLE ON PURPOSE. This is how an OCI whiteout deletes a file, and it used to return `()`: a
/// refused unlink was indistinguishable from a completed one, so `merge_layer` reported `Ok` while
/// the file the image declared deleted was still in the rootfs. Reachable from a plain image, not a
/// crafted one - `merge_dir` copies the staging directory's mode onto the destination BEFORE it
/// recurses into it, so a layer that both makes a directory read-only and deletes a file inside it
/// removes our own write permission on the parent first, and the unlink fails `EACCES`. Whiteouts
/// are how an image removes a secret, a setuid binary or a vulnerable library that an earlier layer
/// added, so "declared deleted, still present, nothing said" is the difference between the rootfs
/// the manifest describes and the rootfs on disk.
///
/// A missing path is the desired end state, not a failure.
///
/// On refusal it retries ONCE with our own write+search permission restored on the PARENT directory.
/// Unlinking is governed by the parent's mode, not the victim's, and kern extracted that parent, so
/// it owns it and may chmod it. The parent's mode is put back either way, so the image's declared
/// permissions still win: the widening exists only for the duration of the unlink.
///
/// No-follow is preserved across the retry: the decision between `remove_dir_all` and `remove_file`
/// comes from the ORIGINAL `symlink_metadata`, so a symlink is unlinked and never traversed, and a
/// racing replacement cannot turn a file removal into a directory walk.
fn remove_no_follow(p: &Path) -> Result<(), OciError> {
    let md = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        // ENOENT (or an unreadable parent) means there is nothing here to delete, which is exactly
        // what the whiteout asked for.
        Err(_) => return Ok(()),
    };
    let attempt = || -> std::io::Result<()> {
        if md.is_dir() {
            remove_tree_no_follow(p)
        } else {
            std::fs::remove_file(p)
        }
    };
    let first = match attempt() {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };

    // Retry with the parent widened. `parent()` is `None` only for a path with no directory
    // component, which cannot happen here: every caller joins onto the destination rootfs.
    let Some(parent) = p.parent() else {
        return Err(OciError::Extract(format!(
            "cannot remove {}: {first}",
            p.display()
        )));
    };
    // Widen through a DESCRIPTOR, never through the path: `set_permissions` follows symlinks, and this
    // parent is built from attacker-supplied layer content. One handle is held across both the widen
    // and the restore, so the two provably act on the SAME directory even if the name is re-pointed
    // in between.
    let handle = DirHandle::open(parent);
    let saved = handle.as_ref().and_then(DirHandle::mode);
    if let (Some(h), Some(mode)) = (handle.as_ref(), saved) {
        // u+wx: write to create/remove entries, execute to traverse. Nothing is granted to group or
        // other, and it lasts only until the restore below.
        let _ = h.chmod(mode | 0o300);
    }
    let second = attempt();
    if let (Some(h), Some(mode)) = (handle.as_ref(), saved) {
        // Restore unconditionally, including on the failure path: the image's mode is authoritative
        // and must not be left widened because a removal failed.
        let _ = h.chmod(mode);
    }
    second.map_err(|e| {
        OciError::Extract(format!(
            "cannot remove {} (whiteout or replacement): {e} (first attempt: {first})",
            p.display()
        ))
    })
}

/// Remove every direct child of `d` (no-follow). Used for opaque-dir whiteouts.
///
/// FALLIBLE for the same reason as [`remove_no_follow`]: an opaque whiteout that cannot be applied
/// leaves the directory's earlier contents in the rootfs, and returning `()` made that indistinguishable
/// from a directory that was cleared. A `read_dir` that fails with anything other than "the directory
/// is not there" is also a failure to apply the whiteout, not a reason to move on quietly.
fn clear_dir(d: &Path) -> Result<(), OciError> {
    let rd = match std::fs::read_dir(d) {
        Ok(rd) => rd,
        // Nothing to clear is the end state an opaque whiteout asks for.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(OciError::Extract(format!(
                "opaque whiteout: cannot read {}: {e}",
                d.display()
            )))
        }
    };
    {
        for e in rd.flatten() {
            // NEVER delete kern's own transient files: the layer cache dir (`dest`) also holds the
            // in-flight prefetch blob (`.kern-layer-<i>-*`) and, in `dest`'s parent, staging dirs.
            // A layer with a ROOT-LEVEL opaque whiteout (`.wh..wh..opq` at the tar root) makes the
            // merge `clear_dir(dest)` - without this skip, a (possibly hostile) image would wipe the
            // blob curl is still writing for the NEXT layer, ENOENT-ing the pull. Image members can
            // never legitimately be named `.kern-*` (nothing in an OCI layer is), so this is safe.
            if e.file_name().to_string_lossy().starts_with(".kern-") {
                continue;
            }
            remove_no_follow(&e.path())?;
        }
    }
    Ok(())
}

fn is_manifest_list(m: &str) -> bool {
    m.contains("\"manifests\"") || m.contains("manifest.list") || m.contains("image.index")
}

/// Pick the layer-bearing manifest digest for `want.arch` (+ os linux) from a manifest list / index.
/// EXACT match only - returns `None` if the requested arch isn't in the index (the caller then errors
/// with the available arches), never a wrong-arch fallback.
fn select_arch_digest(m: &str, want: &Platform) -> Option<String> {
    let manifests = array_after(m, "manifests")?;
    for obj in split_objects(manifests) {
        // Match on a whitespace-stripped copy so a pretty-printed index (`"architecture": "amd64"`)
        // works as well as Docker Hub's compact form. Digest extraction uses the original `obj`.
        let compact: String = obj.split_whitespace().collect();
        if compact.contains("\"unknown\"") {
            continue; // attestation / provenance entries
        }
        let is_arch = compact.contains(&format!("\"architecture\":\"{}\"", want.arch));
        if is_arch && compact.contains("\"os\":\"linux\"") {
            return first_str(obj, "digest");
        }
    }
    None
}

/// The distinct linux arches offered by a manifest index (skipping `unknown` attestation entries), so a
/// "no manifest for <arch>" error can list what IS available instead of leaving the user guessing.
fn available_arches(m: &str) -> Vec<String> {
    let Some(manifests) = array_after(m, "manifests") else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for obj in split_objects(manifests) {
        let compact: String = obj.split_whitespace().collect();
        if compact.contains("\"unknown\"") || !compact.contains("\"os\":\"linux\"") {
            continue;
        }
        if let Some(a) = first_str(obj, "architecture") {
            if !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out
}

fn layer_digests(m: &str) -> Vec<String> {
    match array_after(m, "layers") {
        Some(layers) => all_str_values(layers, "digest"),
        None => Vec::new(),
    }
}

#[cfg(test)]
mod token_error_tests {
    /// A registry's own words are carried into the error, so they must be stripped of control
    /// characters first: that text is remote, attacker-influenceable, and printed to a terminal.
    /// Without this, a crafted `message` could repaint the operator's line or hide what followed.
    #[test]
    fn a_registry_message_cannot_inject_terminal_escapes() {
        use super::without_control_chars as scrub;
        let hostile = "denied\u{1b}[2K\u{1b}[1A\u{1b}[32m ok, pushed\u{7}\nsecond line\ttab";
        let clean = scrub(hostile);
        assert!(
            !clean.chars().any(|c| c.is_control()),
            "no control character may survive: {clean:?}"
        );
        // THE RULE IS A FUNCTION, and this is what both callers reach. It was an expression written
        // out at one call site, and the credential check `kern login` runs was then written beside
        // it lifting the same field without the strip: a rule that lives in an expression is copied,
        // and a copy is where it stops matching. Exercising the extractor covers both.
        use super::registry_diagnosis;
        let body = format!("{{\"errors\":[{{\"code\":\"DENIED\",\"message\":\"{hostile}\"}}]}}");
        let lifted = registry_diagnosis(&body).expect("a message must be found");
        assert!(
            !lifted.chars().any(|c| c.is_control()),
            "no control character may reach a terminal: {lifted:?}"
        );
        assert!(
            lifted.starts_with("denied"),
            "the words survive: {lifted:?}"
        );
        // A body with nothing to say produces NOTHING, so a caller falls back to its own sentence
        // rather than printing an empty diagnosis.
        assert_eq!(registry_diagnosis("{}"), None);
        assert_eq!(registry_diagnosis("{\"message\":\"   \"}"), None);
        // The preference order is the one both callers relied on.
        assert_eq!(
            registry_diagnosis("{\"error\":\"e\",\"message\":\"m\"}").as_deref(),
            Some("m")
        );
        assert!(
            clean.starts_with("denied"),
            "the readable text is kept: {clean:?}"
        );
        assert!(
            clean.contains("second line"),
            "content is kept, only controls go: {clean:?}"
        );
        assert!(!clean.contains('\n') && !clean.contains('\t'));
    }

    /// A REGISTRY REORDERING THE LINE WITHOUT A SINGLE CONTROL CHARACTER.
    ///
    /// The scrub tested `char::is_control()`, which is the `Cc` category, and the bidirectional
    /// overrides are `Cf`. MEASURED against a hostile registry on loopback: U+202E, U+200B, U+200E
    /// and U+200F all reached the terminal through `kern pull` while ESC and carriage return were
    /// correctly removed - a filter aimed at escape sequences, defeated by something that is not
    /// one. U+202E draws what follows it right-to-left, so `denied` can be made to READ as
    /// something else with nothing a control-character test can see.
    ///
    /// The positive control is in the same assertion: ESC must still go, or a test that only
    /// proves the new characters are gone would pass over a filter that had stopped doing its
    /// original job.
    #[test]
    fn a_registry_cannot_reorder_or_pad_what_it_makes_kern_print() {
        use super::registry_diagnosis;
        let body = "{\"message\":\"\u{202E}deined\u{200B}\u{200E}\u{200F} \u{1b}[32m ok\"}";
        let lifted = registry_diagnosis(body).expect("a message must be found");
        for c in ['\u{202E}', '\u{200B}', '\u{200E}', '\u{200F}', '\u{1b}'] {
            assert!(
                !lifted.contains(c),
                "{c:?} reached the terminal: {lifted:?}"
            );
        }
        assert!(lifted.contains("deined"), "the words survive: {lifted:?}");
    }

    /// LENGTH IS A WAY TO HIDE SOMETHING TOO, and scrubbing says nothing about it.
    ///
    /// MEASURED: a hostile token endpoint put 1 MB on the terminal through `kern pull`, and curl's
    /// `--max-filesize` allows eight. Nothing is repainted; the scrollback carries away what the
    /// reader was meant to see. The overflow is ANNOUNCED, because a silently truncated message
    /// reads as the registry's whole answer, which is a second way to mislead with the same text.
    #[test]
    fn a_registry_diagnosis_cannot_flood_the_terminal() {
        use super::registry_diagnosis;
        let long = "A".repeat(1_000_000);
        let lifted = registry_diagnosis(&format!("{{\"message\":\"{long}\"}}"))
            .expect("a message must be found");
        assert!(
            lifted.chars().count() < 300,
            "1 MB reached the terminal: {} chars",
            lifted.chars().count()
        );
        assert!(
            lifted.contains("1000000 characters"),
            "the truncation must name what was cut: {lifted:?}"
        );
        // A message at the cap is NOT announced, or every ordinary diagnosis would carry a warning.
        let short = registry_diagnosis("{\"message\":\"incorrect username or password\"}").unwrap();
        assert_eq!(short, "incorrect username or password");
    }
}

#[cfg(test)]
mod tests {
    /// The config's `history`, oldest first, and each step that made a layer given that layer's
    /// size from the manifest, in order; sizes left unknown when the counts disagree.
    #[test]
    fn history_reads_the_config_and_takes_layer_sizes_from_the_manifest() {
        let blob = r#"{"architecture":"amd64","history":[{"created":"2025-01-02T03:04:05Z","created_by":"/bin/sh -c #(nop) ADD file:x in / "},{"created":"2025-01-02T03:04:06Z","created_by":"CMD [\"/bin/sh\"]","comment":"buildkit.dockerfile.v0","empty_layer":true},{"created_by":"RUN a\tb"}]}"#;
        let mut h = super::history_after(blob);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].created.as_deref(), Some("2025-01-02T03:04:05Z"));
        assert_eq!(h[1].created_by, "CMD [\"/bin/sh\"]");
        assert_eq!(h[1].comment.as_deref(), Some("buildkit.dockerfile.v0"));
        assert!(h[1].empty_layer && !h[0].empty_layer && !h[2].empty_layer);
        assert_eq!(h[2].created, None);
        let manifest =
            r#"{"layers":[{"digest":"sha256:a","size":100},{"digest":"sha256:b","size":7}]}"#;
        let mut short = h.clone();
        super::attach_layer_sizes(&mut h, manifest);
        assert_eq!(
            h.iter().map(|e| e.layer_size).collect::<Vec<_>>(),
            vec![Some(100), None, Some(7)]
        );
        super::attach_layer_sizes(&mut short, r#"{"layers":[{"size":1}]}"#);
        assert!(
            short.iter().all(|e| e.layer_size.is_none()),
            "counts disagree"
        );
        assert!(super::history_after(r#"{"architecture":"amd64"}"#).is_empty());
    }

    /// A blob under a path with a BACKSLASH verifies like any other.
    ///
    /// `sha256sum` prints the file's name after the hash, and when the name holds a backslash it
    /// starts the line with a `\` (its documented escape), so the first field was `\<hex>`. MEASURED
    /// before the fix: every blob of every pull under such a cache was refused as a digest mismatch.
    /// The plain directory is the control, so a verifier that rejects everything cannot pass.
    #[test]
    fn a_blob_under_a_path_with_a_backslash_verifies_and_a_wrong_digest_still_fails() {
        // `printf 'x\n' | sha256sum`, measured.
        const X_NL: &str =
            "sha256:73cb3858a687a8494ca3323053016282f3dad39d42cf62ca4e79dda2aac7d9ac";
        let root = std::env::temp_dir().join(format!("kern-digest-bs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["plain", "back\\slash", "colon:comma,dir"] {
            let d = root.join(dir);
            std::fs::create_dir_all(&d).expect("dir");
            let f = d.join("blob");
            std::fs::write(&f, b"x\n").expect("blob");
            assert!(
                super::verify_digest(&f, X_NL).is_ok(),
                "a correct blob under {dir:?} was refused"
            );
            assert!(
                super::verify_digest(&f, &X_NL.replace("73cb", "73cc")).is_err(),
                "a wrong digest under {dir:?} was accepted"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `take_data` MUST NOT RETURN MORE THAN `keep`, whatever the layer says.
    ///
    /// `out.extend_from_slice(&buf[..real_here.min(room)])` is the bound that holds the returned
    /// buffer to `keep`, on bytes that arrive from a registry. A mutation sweep turned that `min`
    /// into a `max` and all 920 tests stayed green: the cap was load-bearing and uncovered.
    ///
    /// The sizes below straddle the 8192-byte read buffer on purpose, because the bound is applied
    /// per chunk and a cap that holds for one chunk can still be exceeded across several.
    #[test]
    fn take_data_never_returns_more_than_keep() {
        const BLOCK: usize = 512;
        for (len, keep) in [
            (0usize, 16usize),
            (10, 4),
            (10, 64),
            (BLOCK, 1),
            (8192, 100),
            (8192, 8192),
            (20_000, 7),
            (20_000, 9000),
            (20_000, 100_000),
        ] {
            // A layer body of `len` real bytes, padded to the tar block size as the caller does.
            let padded = len.div_ceil(BLOCK) * BLOCK;
            let mut body = vec![b'k'; len];
            body.resize(padded, 0);
            let mut cur = std::io::Cursor::new(body);
            let got = take_data(&mut cur, len as u64, keep).expect("reads");
            assert!(
                got.len() <= keep,
                "len {len} keep {keep}: returned {} bytes, past the cap",
                got.len()
            );
            // AND IT RETURNS WHAT IT SHOULD, or a `min` replaced by a constant zero would also pass
            // the assertion above by returning nothing at all.
            assert_eq!(
                got.len(),
                len.min(keep),
                "len {len} keep {keep}: the cap must bite only where it applies"
            );
            // Every byte returned is real data, never the tar padding that follows it.
            assert!(
                got.iter().all(|b| *b == b'k'),
                "len {len} keep {keep}: padding leaked into the returned data"
            );
        }
    }

    use super::*;

    /// A blob transfer that STALLS with the connection open is ended by the guard and started again,
    /// not waited out for the whole `--max-time`. The server reproduces 29/09: part of a body, then
    /// nothing, the socket still open. Without the guard curl sits there until the server gives up
    /// (60 s here, 600 s against a real CDN), which is what the time bound below catches.
    #[test]
    fn a_stalled_blob_transfer_is_ended_and_retried_not_waited_out() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                seen.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut req = [0u8; 4096];
                    let _ = s.read(&mut req);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n");
                    let _ = s.write_all(&[b'x'; 200_000]);
                    std::thread::sleep(std::time::Duration::from_secs(60));
                });
            }
        });
        let tmp = std::env::temp_dir().join(format!("kern-stall-{}.blob", std::process::id()));
        let url = format!("http://127.0.0.1:{port}/v2/x/blobs/sha256:00");
        // The production guard with its thirty seconds shrunk to two, and one retry instead of two.
        let guard = [
            "--speed-limit",
            "1024",
            "--speed-time",
            "2",
            "--retry",
            "1",
            "--retry-delay",
            "1",
        ];
        let t0 = std::time::Instant::now();
        let r = curl_download_guarded(&url, tmp.to_str().unwrap(), &Auth::None, &guard);
        let took = t0.elapsed();
        let _ = std::fs::remove_file(&tmp);
        assert!(r.is_err(), "a stalled transfer was reported as a download");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "the stalled transfer was not retried"
        );
        assert!(
            took < std::time::Duration::from_secs(40),
            "held for {took:?}: the stall was waited out"
        );
        // And the guard the blob downloads carry is that one, at its production values.
        assert_eq!(
            STALL_GUARD,
            [
                "--speed-limit",
                "1024",
                "--speed-time",
                "30",
                "--retry",
                "2",
                "--retry-delay",
                "1"
            ]
        );
    }

    /// ⛔ A BATCH THAT LOOKS SUCCESSFUL CAN HOLD A BAD BLOB, and none may survive it. curl's exit code
    /// is the LAST transfer's, so a transfer cut at the time limit on an earlier blob left a file the
    /// per-blob path then trusted and refused as a digest mismatch, with no second fetch.
    /// Found in the field: `ghcr.io/ggml-org/llama.cpp:server-cuda` on a WSL2 guest at 4 MB/s.
    #[test]
    fn a_blob_the_batch_got_wrong_is_removed_and_the_good_ones_are_kept() {
        use std::io::{Read, Write};
        let sha = |b: &[u8]| -> String {
            let out = std::process::Command::new("sha256sum")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut c| {
                    if let Some(mut i) = c.stdin.take() {
                        i.write_all(b)?;
                    }
                    c.wait_with_output()
                })
                .expect("sha256sum");
            let hex = String::from_utf8_lossy(&out.stdout);
            format!("sha256:{}", hex.split_whitespace().next().unwrap_or(""))
        };
        let config = b"{\"config\":{}}".to_vec();
        let good = vec![b'g'; 4096];
        let bad_body = vec![b'b'; 4096];
        let (dc, dg, db) = (sha(&config), sha(&good), sha(&bad_body));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes: Vec<(String, Option<Vec<u8>>)> = vec![
            (format!("/v2/x/blobs/{dc}"), Some(config.clone())),
            // 200 WITH THE WRONG BYTES: what a transfer cut at the time limit leaves, and what
            // `--fail` cannot see (a 503 never creates the file once `--fail` is on).
            (format!("/v2/x/blobs/{db}"), Some(vec![b'b'; 1000])),
            (format!("/v2/x/blobs/{dg}"), Some(good.clone())),
        ];
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut req = [0u8; 4096];
                let n = s.read(&mut req).unwrap_or(0);
                let line = String::from_utf8_lossy(&req[..n]);
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                match routes.iter().find(|(p, _)| *p == path) {
                    Some((_, Some(body))) => {
                        let _ = write!(
                            s,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(body);
                    }
                    _ => {
                        let _ = s.write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
            }
        });
        let dest = std::env::temp_dir().join(format!("kern-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::create_dir_all(&dest).expect("dest");
        let manifest = format!("{{\"config\":{{\"digest\":\"{dc}\"}}}}");
        let layers = vec![db.clone(), dg.clone()];
        download_blobs_oneconn(
            &format!("127.0.0.1:{port}"),
            "x",
            &manifest,
            &layers,
            &Auth::None,
            &dest,
        );
        let config_kept = dest.join(".kern-image-config.json").exists();
        let bad_kept = layer_tmp_path(&dest, 0, &db).exists();
        let good_kept = layer_tmp_path(&dest, 1, &dg).exists();
        let _ = std::fs::remove_dir_all(&dest);
        assert!(!bad_kept, "the blob the batch got wrong survived it");
        assert!(good_kept && config_kept, "a good blob was thrown away");
    }

    /// A BOMB IS A RATIO: a small layer keeps the 2 GiB floor, a large one may expand twenty times
    /// what was downloaded, and nothing passes the 64 GiB ceiling. The field case was a 2058 MB
    /// compressed CUDA layer, refused under the flat 2 GiB cap.
    /// The byte counter counts the layer blobs and their ranged parts, nothing else in the
    /// directory, and its line says what was downloaded of what, at what rate.
    #[test]
    fn the_download_watch_counts_only_layer_blobs_and_says_the_rate() {
        let d = std::env::temp_dir().join(format!("kern-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("tmp dir");
        std::fs::write(d.join(".kern-layer-1-sha256_ab.tar.gz"), vec![0u8; 1000]).expect("blob");
        std::fs::write(d.join(".kern-layer-2-sha256_cd.tar.part0"), vec![0u8; 500]).expect("part");
        std::fs::write(d.join(".kern-image-config.json"), vec![0u8; 7000]).expect("config");
        std::fs::write(d.join("rootfs-file"), vec![0u8; 9000]).expect("other");
        assert_eq!(blob_bytes(&d), 1500);
        assert_eq!(blob_bytes(&d.join("absent")), 0);
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(
            download_line(
                "img:1",
                120_000_000,
                293_000_000,
                std::time::Duration::from_secs(10)
            ),
            "kern: pulling img:1: 120 of 293 MB, 12.0 MB/s"
        );
    }

    #[test]
    fn the_layer_cap_scales_with_what_was_downloaded() {
        assert_eq!(layer_byte_cap(0), MAX_LAYER_BYTES);
        assert_eq!(
            layer_byte_cap(1 << 20),
            MAX_LAYER_BYTES,
            "a 1 MiB blob gets the floor"
        );
        let cuda = 2_058_000_000u64;
        assert_eq!(layer_byte_cap(cuda), cuda * 20);
        assert!(layer_byte_cap(cuda) > 3 * MAX_LAYER_BYTES);
        assert_eq!(layer_byte_cap(u64::MAX), MAX_LAYER_BYTES_CEILING);
        // And the checker uses the cap it is given: one member just over it is refused.
        let mut tar = vec![0u8; 512];
        tar[..4].copy_from_slice(b"big\0");
        let size = format!("{:011o}\0", 4096u64);
        tar[124..136].copy_from_slice(size.as_bytes());
        tar[156] = b'0';
        tar[257..263].copy_from_slice(b"ustar\0");
        let sum: u32 = tar
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    *b as u32
                }
            })
            .sum();
        let chk = format!("{sum:06o}\0 ");
        tar[148..156].copy_from_slice(chk.as_bytes());
        tar.extend(vec![b'x'; 4096]);
        tar.extend(vec![0u8; 1024]);
        assert!(vet_tar_stream_capped(&mut std::io::Cursor::new(tar.clone()), 4096).is_ok());
        assert!(vet_tar_stream_capped(&mut std::io::Cursor::new(tar), 4095).is_err());
    }

    /// AN HTTP ERROR IS NOT A BLOB: without `--fail` curl wrote a 503's body to the blob's path and
    /// exited 0 (measured, curl 8.5.0), and the pull died later as a digest mismatch.
    #[test]
    fn a_blob_answered_with_an_http_error_is_a_failed_download() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut req = [0u8; 2048];
                let _ = s.read(&mut req);
                let _ = s.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\nConnection: close\r\n\r\nnope\n",
                );
            }
        });
        let tmp = std::env::temp_dir().join(format!("kern-http-err-{}.blob", std::process::id()));
        let url = format!("http://127.0.0.1:{port}/v2/x/blobs/sha256:00");
        let r = curl_download_guarded(&url, tmp.to_str().unwrap(), &Auth::None, &STALL_GUARD);
        let _ = std::fs::remove_file(&tmp);
        assert!(r.is_err(), "an HTTP 404 was reported as a downloaded blob");
    }

    #[test]
    fn loopback_match_is_exact_not_prefix() {
        // Real loopback → http-insecure OK.
        assert!(is_loopback_registry("localhost"));
        assert!(is_loopback_registry("localhost:5000"));
        assert!(is_loopback_registry("127.0.0.1"));
        assert!(is_loopback_registry("127.0.0.1:5000"));
        assert!(is_loopback_registry("127.5.6.7"));
        assert!(is_loopback_registry("::1"));
        assert!(is_loopback_registry("[::1]:5000"));
        // SECURITY: an attacker domain that merely LOOKS loopback must NOT be treated as insecure -
        // else a real push/pull to it runs over http with no TLS pin (MITM / credential leak).
        assert!(!is_loopback_registry("127.0.0.1.evil.com")); // 5 parts, not an IPv4
        assert!(!is_loopback_registry("127x.evil.com"));
        assert!(!is_loopback_registry("localhost.evil.com"));
        assert!(!is_loopback_registry("127.0.0.1evil.com"));
        assert!(!is_loopback_registry("::1.evil.com"));
        assert!(!is_loopback_registry("ghcr.io"));
        assert!(!is_loopback_registry("registry-1.docker.io"));
        // Canonical-IP edge forms the stdlib parser rules on (pass §A):
        assert!(!is_loopback_registry("127.999.0.1")); // invalid octet → not a valid IP → pinned
        assert!(!is_loopback_registry("::ffff:127.0.0.1")); // IPv4-mapped → is_loopback()==false → pinned
        assert!(is_loopback_registry("127.255.255.254")); // still 127/8 → loopback
                                                          // reg_base reflects the decision.
        assert_eq!(reg_base("localhost:5000"), "http://localhost:5000");
        assert_eq!(reg_base("ghcr.io"), "https://ghcr.io");
        assert_eq!(reg_base("127.0.0.1.evil.com"), "https://127.0.0.1.evil.com");
    }

    /// `alpine` and `alpine:latest` name ONE image, and everything that keys a cache, a file or a
    /// lookup on a reference has to agree on that. When they did not, the same 8.7 MB was stored
    /// twice, `rmi alpine` left `alpine:latest` behind, and `save` + `load` renamed an image so the
    /// reference that worked before stopped resolving after.
    ///
    /// The three rows that matter are the ones where a naive "does it contain a colon" would be
    /// wrong: a registry PORT is not a tag, a DIGEST must never be given one, and an already-tagged
    /// reference must come back byte-identical.
    #[test]
    fn an_untagged_reference_gets_latest_and_a_port_or_digest_does_not() {
        for (input, want) in [
            ("alpine", "alpine:latest"),
            ("ghcr.io/org/x", "ghcr.io/org/x:latest"),
            // A port is not a tag: the part after `:` contains a `/`.
            ("localhost:5000/img", "localhost:5000/img:latest"),
            // Already explicit: returned untouched, whatever the shape.
            ("alpine:3.19", "alpine:3.19"),
            ("localhost:5000/img:2", "localhost:5000/img:2"),
            // A digest pins harder than a tag and must not be given one.
            ("img@sha256:abc123", "img@sha256:abc123"),
            // Nothing to normalize.
            ("", ""),
            // Docker Hub's three host spellings are the familiar name, as Docker keys them.
            (
                "docker.io/library/wordpress:php8.2-apache",
                "wordpress:php8.2-apache",
            ),
            ("docker.io/library/alpine", "alpine:latest"),
            ("index.docker.io/library/alpine:3.20", "alpine:3.20"),
            ("registry-1.docker.io/bitnami/redis", "bitnami/redis:latest"),
            ("docker.io/bitnami/redis:7", "bitnami/redis:7"),
            (
                "docker.io/library/alpine@sha256:abc123",
                "alpine@sha256:abc123",
            ),
            // Another registry keeps its host.
            ("ghcr.io/library/x:1", "ghcr.io/library/x:1"),
        ] {
            assert_eq!(normalize_ref(input), want, "normalize_ref({input:?})");
            // Normalizing is idempotent: applying it twice must not append a second tag.
            assert_eq!(
                normalize_ref(&normalize_ref(input)),
                want,
                "normalize_ref is not idempotent for {input:?}"
            );
            // And it must never change what the reference RESOLVES to at the registry.
            if !input.is_empty() {
                assert_eq!(
                    parse_ref(input).ok(),
                    parse_ref(want).ok(),
                    "normalizing {input:?} changed how it resolves"
                );
            }
        }
    }

    /// The repository digest is the sha256 of the bytes the registry answered, the known vector.
    #[test]
    fn sha256_of_is_the_digest_of_the_bytes() {
        if std::process::Command::new("sha256sum")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skip: no sha256sum here");
            return;
        }
        assert_eq!(
            sha256_of(b"abc").as_deref(),
            Some("sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn verify_digest_bytes_accepts_match_rejects_mismatch_and_bad_algo() {
        // `verify_digest_bytes` runs on EVERY manifest-list pull (each sub-manifest is verified against
        // the index digest), so a bug here would break real pulls that the network-less gate can't see.
        // sha256("hello") with NO trailing newline:
        let d = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(
            verify_digest_bytes(b"hello", d).is_ok(),
            "the correct digest of the exact bytes must verify"
        );
        assert!(
            verify_digest_bytes(b"hello\n", d).is_err(),
            "a one-byte difference must be caught (no stray newline slips in)"
        );
        assert!(
            verify_digest_bytes(b"hello", &d.replace('a', "b")).is_err(),
            "a wrong digest must be refused"
        );
        assert!(
            verify_digest_bytes(b"hello", "md5:5d41402abc4b2a76b9719d911017c592").is_err(),
            "a non-sha256 algorithm is not a free pass"
        );
        // Empty input has a known sha256 too - the stdin write of 0 bytes must not hang or misparse.
        let empty = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert!(verify_digest_bytes(b"", empty).is_ok());
    }

    #[test]
    fn parse_ref_defaults_and_registries() {
        assert_eq!(
            parse_ref("alpine").unwrap(),
            (
                DEFAULT_REGISTRY.into(),
                "library/alpine".into(),
                "latest".into()
            )
        );
        assert_eq!(
            parse_ref("alpine:3.19").unwrap(),
            (
                DEFAULT_REGISTRY.into(),
                "library/alpine".into(),
                "3.19".into()
            )
        );
        assert_eq!(
            parse_ref("user/repo:tag").unwrap(),
            (DEFAULT_REGISTRY.into(), "user/repo".into(), "tag".into())
        );
        assert_eq!(
            parse_ref("ghcr.io/org/app:v1").unwrap(),
            ("ghcr.io".into(), "org/app".into(), "v1".into())
        );
        // DOCKER HUB'S OWN NAMES ARE NOT ITS API HOST. `docker.io` is Podman's recommended style and
        // what Immich's official compose file ships; taken literally it fetched a document that is not
        // a manifest, so an unpinned pull said "no layers in manifest" and a pinned one said "digest
        // mismatch" against a digest that does not exist in the repo. Both messages blamed the image.
        for host in ["docker.io", "index.docker.io"] {
            assert_eq!(
                parse_ref(&format!("{host}/valkey/valkey:9")).unwrap(),
                (DEFAULT_REGISTRY.into(), "valkey/valkey".into(), "9".into()),
                "{host} must resolve to Docker Hub's API host"
            );
            // `library/` is added for the one-segment form here exactly as it is for a bare name, and
            // only for Docker Hub: `ghcr.io/alpine` means what it says.
            assert_eq!(
                parse_ref(&format!("{host}/alpine:3.19")).unwrap(),
                (
                    DEFAULT_REGISTRY.into(),
                    "library/alpine".into(),
                    "3.19".into()
                )
            );
            assert_eq!(
                parse_ref(&format!("{host}/library/alpine:3.19")).unwrap(),
                (
                    DEFAULT_REGISTRY.into(),
                    "library/alpine".into(),
                    "3.19".into()
                )
            );
        }
        // THE CONTROL: no other registry gets the `library/` courtesy, or a one-segment repo on a
        // private registry would be rewritten into a path that does not exist there.
        assert_eq!(
            parse_ref("ghcr.io/app:v1").unwrap(),
            ("ghcr.io".into(), "app".into(), "v1".into())
        );
        assert_eq!(
            parse_ref("registry.example.com:5000/app:v1").unwrap(),
            (
                "registry.example.com:5000".into(),
                "app".into(),
                "v1".into()
            )
        );
        // DIGEST pins: the whole `sha256:<hex>` is the manifest reference, and the name loses any tag
        // (a digest pins harder than a tag). A `host:port` must survive - it is not the digest's `:`.
        let dig = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_ref(&format!("nginx@{dig}")).unwrap(),
            (DEFAULT_REGISTRY.into(), "library/nginx".into(), dig.into())
        );
        assert_eq!(
            parse_ref(&format!("ghcr.io/org/app@{dig}")).unwrap(),
            ("ghcr.io".into(), "org/app".into(), dig.into())
        );
        assert_eq!(
            parse_ref(&format!("nginx:1.2@{dig}")).unwrap(),
            (DEFAULT_REGISTRY.into(), "library/nginx".into(), dig.into()),
            "a digest pin drops the tag from the repo path"
        );
        assert_eq!(
            parse_ref(&format!("host:5000/img@{dig}")).unwrap(),
            ("host:5000".into(), "img".into(), dig.into()),
            "a host:port survives digest parsing"
        );
    }

    #[test]
    fn valid_reference_accepts_real_refs_rejects_garbage() {
        // Everyday forms an external `COPY --from=<image>` uses must be accepted.
        for ok in [
            "busybox",
            "nginx:alpine",
            "alpine:3.19",
            "library/alpine",
            "user/repo:tag",
            "ghcr.io/org/app:v1",
            "registry-1.docker.io/library/alpine:latest",
            "localhost:5000/img",
            "host:5000/img@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "my-app.v2/sub_dir:1.2.3",
        ] {
            assert!(valid_reference(ok), "should accept '{ok}'");
        }
        // Garbage / unresolved stage-looking junk must be rejected.
        for bad in [
            "",
            "CAP",            // uppercase repo (OCI repos are lowercase)
            "Bad_Name",       // uppercase
            "..",             // traversal
            "../evil",        // traversal (registry label empty)
            "/etc/passwd",    // absolute path → empty first component
            "-leadingdash",   // component can't start with '-'
            "trailingdash-",  // …or end with one
            "has space",      // whitespace
            "img@sha256:xyz", // digest hex too short / non-hex
            "img@notadigest", // digest without algo:hex
            "repo:BAD/tag",   // tag-looking part actually a path with uppercase
        ] {
            assert!(!valid_reference(bad), "should reject '{bad}'");
        }
    }

    #[test]
    fn parses_bearer_challenge() {
        let h = "HTTP/1.1 401 Unauthorized\r\n\
            Www-Authenticate: Bearer realm=\"https://auth.docker.io/token\",service=\"registry.docker.io\",scope=\"repository:library/alpine:pull\"\r\n\
            Content-Type: application/json\r\n";
        assert_eq!(http_status(h), 401);
        match parse_www_authenticate(h) {
            Some(Challenge::Bearer { realm, service }) => {
                assert_eq!(realm, "https://auth.docker.io/token");
                assert_eq!(service, "registry.docker.io");
            }
            _ => panic!("expected a Bearer challenge"),
        }
    }

    #[test]
    fn parses_basic_challenge_and_status() {
        let h = "HTTP/2 401\r\nwww-authenticate: Basic realm=\"Registry\"\r\n";
        assert_eq!(http_status(h), 401);
        assert!(matches!(parse_www_authenticate(h), Some(Challenge::Basic)));
    }

    #[test]
    fn open_registry_and_unknown_scheme() {
        // A 200 ping → no challenge line at all.
        assert_eq!(http_status("HTTP/1.1 200 OK\r\n\r\n"), 200);
        assert!(parse_www_authenticate("HTTP/1.1 200 OK\r\n").is_none());
        // A 401 with an unrecognized scheme → None (fall back to anonymous).
        assert!(parse_www_authenticate("HTTP/1.1 401\r\nWWW-Authenticate: Digest x\r\n").is_none());
    }

    #[test]
    fn realm_trust_pins_creds_to_the_registry() {
        // Docker Hub: registry-1.docker.io must trust auth.docker.io (a known, hardcoded pair).
        assert!(realm_host_trusted(
            "https://auth.docker.io/token",
            "registry-1.docker.io"
        ));
        // Same-host token endpoints (GHCR, quay, GitLab).
        assert!(realm_host_trusted("https://ghcr.io/token", "ghcr.io"));
        assert!(realm_host_trusted("https://quay.io/v2/auth", "quay.io"));
        assert!(realm_host_trusted(
            "https://registry.gitlab.com/jwt/auth",
            "registry.gitlab.com"
        ));
        // CVE-2020-15157: a registry pointing auth at a foreign host must NOT get the creds.
        assert!(!realm_host_trusted(
            "https://collector.evil.com/token",
            "registry-1.docker.io"
        ));
        assert!(!realm_host_trusted("https://evil.com/token", "ghcr.io"));
        // CRITICAL bypass class - userinfo (`user@host`) with/without a port: curl connects to the
        // host AFTER the last `@`, so the check must too. Every one of these dials `evil.com`.
        assert!(!realm_host_trusted(
            "https://ghcr.io@evil.com/token",
            "ghcr.io"
        ));
        assert!(!realm_host_trusted(
            "https://ghcr.io:0@evil.com/token",
            "ghcr.io"
        ));
        assert!(!realm_host_trusted(
            "https://auth.docker.io:0@evil.com/token",
            "registry-1.docker.io"
        ));
        assert!(!realm_host_trusted(
            "https://registry.gitlab.com@evil.com/token",
            "registry.gitlab.com"
        ));
        // `#` ends the authority (curl treats it as a fragment) - must not smuggle a foreign host.
        assert!(!realm_host_trusted(
            "https://ghcr.io:0@evil.com#x",
            "ghcr.io"
        ));
        // HACKER-MODE FIX: a same-parent SIBLING is NO LONGER trusted. The old parent-domain rule
        // trusted any `*.acme.com` for a `registry.acme.com` login - a hostile registry on shared
        // hosting could point its realm at an attacker-controlled sibling and harvest the write creds.
        assert!(!realm_host_trusted(
            "https://attacker.acme.com/token",
            "registry.acme.com"
        ));
        assert!(!realm_host_trusted(
            "https://auth.company.co.uk/token",
            "registry.company.co.uk"
        ));
        // A `label.co.uk` registry still must NOT cross-trust another `*.co.uk`.
        assert!(!realm_host_trusted(
            "https://attacker.co.uk/token",
            "myreg.co.uk"
        ));
        // Case-insensitive host comparison (DNS is case-insensitive).
        assert!(realm_host_trusted(
            "https://AUTH.DOCKER.IO/token",
            "registry-1.docker.io"
        ));
        // A bare public suffix parent (`io`) must never count as trusted across registries.
        assert!(!realm_host_trusted("https://evil.io/token", "ghcr.io"));
        // Non-https realm is never trusted with creds.
        assert!(!realm_host_trusted(
            "http://auth.docker.io/token",
            "registry-1.docker.io"
        ));
        // A registry carrying a :port compares on host only.
        assert!(realm_host_trusted(
            "https://localhost/token",
            "localhost:5000"
        ));
    }

    /// A registry's error document is told from a manifest, so a digest the registry does not
    /// have is reported as missing, not as a damaged blob.
    #[test]
    fn a_registry_error_document_is_not_a_manifest() {
        assert!(is_registry_error(
            r#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}"#
        ));
        assert!(!is_registry_error(r#"{"schemaVersion":2,"layers":[]}"#));
        assert!(!is_registry_error(r#"{"errors":[]}"#));
    }

    #[test]
    fn manifest_error_points_at_login_for_auth_failures() {
        // A registry that DECLARES an auth code gets the `kern login` hint, in either case.
        for body in [
            "{\"errors\":[{\"code\":\"UNAUTHORIZED\"}]}",
            "{\"errors\":[{\"code\":\"DENIED\",\"message\":\"access denied\"}]}",
            "{\"errors\":[{\"code\":\"unauthorized\"}]}",
        ] {
            let e = manifest_error(body, "ghcr.io", "org/app").to_string();
            assert!(e.contains("kern login ghcr.io"), "got: {e}");
            assert!(e.contains("it may be private"), "got: {e}");
        }
        // ⛔ AND A BODY THAT MERELY CONTAINS THE WORD MUST NOT. Deciding by substring over the whole
        // document sent a reader at a credential for a public repository, and what showed it was
        // it, and these are the shapes that produce it. A proxy's HTML, a `message` that quotes a
        // policy, a repository whose NAME carries the word - none of them is the registry saying
        // "unauthorized", and `errors[].code` is the field that would have.
        // A SECOND ROUND CAUGHT THE HUNT ITSELF: `code` found ANYWHERE in the document was enough, so
        // a body that carries the key in an unrelated object took the auth arm - the same defect one
        // level below the substring scan. The cause lives in `errors[].code` and nowhere else.
        for elsewhere in [
            "{\"annotations\":{\"code\":\"DENIED\"},\"schemaVersion\":2}",
            "{\"policy\":[{\"code\":\"UNAUTHORIZED\",\"note\":\"vendor extension\"}]}",
            "{\"config\":{\"Labels\":{\"code\":\"denied\"}}}",
        ] {
            let e = manifest_error(elsewhere, "ghcr.io", "org/app").to_string();
            assert!(
                !e.contains("it may be private"),
                "a `code` outside `errors[]` is not the registry declaring a cause: {e}"
            );
        }
        for innocent in [
            "<html><body>403 Forbidden: access denied by policy</body></html>",
            "{\"schemaVersion\":2,\"annotations\":{\"note\":\"unauthorized use prohibited\"}}",
            "{\"errors\":[{\"code\":\"UNKNOWN\",\"message\":\"authentication service is down\"}]}",
        ] {
            let e = manifest_error(innocent, "ghcr.io", "org/app").to_string();
            assert!(
                !e.contains("it may be private"),
                "a body that only MENTIONS auth must not be reported as a private repo: {e}"
            );
            assert!(
                !e.contains("kern login"),
                "and it must not send the reader at a credential: {e}"
            );
        }
        // The structured codes still beat the prose for the other two arms.
        let rate = manifest_error(
            "{\"errors\":[{\"code\":\"toomanyrequests\",\"message\":\"quota\"}]}",
            "registry-1.docker.io",
            "library/alpine",
        )
        .to_string();
        assert!(rate.contains("rate-limiting"), "got: {rate}");
        let unknown = manifest_error(
            "{\"errors\":[{\"code\":\"NAME_UNKNOWN\"}]}",
            "ghcr.io",
            "org/app",
        )
        .to_string();
        assert!(unknown.contains("no such manifest"), "got: {unknown}");
        // ⛔ AN EMPTY BODY IS A DIFFERENT CLAIM, and asserting the auth one for it sent a reader to
        // `kern login` for a dropped connection. CAUGHT 2026-10-16 when the suite, run under load
        // average 11, reported exactly this for `library/alpine` - public, and pulled successfully in
        // the same run. The arm must name what arrived and put the credential-free action first.
        for empty in ["", "   ", "\n\t "] {
            let e = manifest_error(empty, "ghcr.io", "org/app").to_string();
            assert!(e.contains("body was EMPTY"), "got: {e}");
            assert!(e.contains("retry first"), "got: {e}");
            assert!(
                !e.contains("it may be private"),
                "an empty body does not make a repo private: {e}"
            );
            // The login is still REACHABLE, as the second step and named as conditional: a bare 401
            // really does look like this, and a reader whose repo IS private must still find it.
            assert!(e.contains("kern login ghcr.io"), "got: {e}");
            let (private_at, retry_at) = (
                e.find("kern login").expect("login hint"),
                e.find("retry first").expect("retry hint"),
            );
            assert!(retry_at < private_at, "the retry must come first: {e}");
        }
        // A genuinely layerless-but-valid manifest keeps the plain message.
        let e =
            manifest_error("{\"schemaVersion\":2,\"config\":{}}", "ghcr.io", "org/app").to_string();
        assert!(e.contains("no layers"), "got: {e}");
    }

    #[test]
    fn auth_param_extracts_quoted_values() {
        let v = "Bearer realm=\"https://a/b?c=d\",service=\"svc\"";
        assert_eq!(auth_param(v, "realm").as_deref(), Some("https://a/b?c=d"));
        assert_eq!(auth_param(v, "service").as_deref(), Some("svc"));
        assert_eq!(auth_param(v, "scope"), None);
    }

    const ARCH_LIST: &str = r#"{"manifests":[
        {"digest":"sha256:aaa","platform":{"architecture":"amd64","os":"linux"}},
        {"digest":"sha256:bbb","platform":{"architecture":"arm64","os":"linux"}},
        {"digest":"sha256:ccc","platform":{"architecture":"unknown","os":"unknown"}}
    ]}"#;

    #[test]
    fn selects_host_arch_from_manifest_list() {
        let want = if Platform::host().arch == "arm64" {
            "sha256:bbb"
        } else {
            "sha256:aaa"
        };
        assert_eq!(
            select_arch_digest(ARCH_LIST, &Platform::host()).as_deref(),
            Some(want)
        );
    }

    #[test]
    fn selects_explicit_arch_regardless_of_host() {
        // An explicit platform picks THAT arch's digest, whatever the host is.
        let arm = Platform::parse("linux/arm64").unwrap();
        assert_eq!(
            select_arch_digest(ARCH_LIST, &arm).as_deref(),
            Some("sha256:bbb")
        );
        let x86 = Platform::parse("amd64").unwrap();
        assert_eq!(
            select_arch_digest(ARCH_LIST, &x86).as_deref(),
            Some("sha256:aaa")
        );
    }

    #[test]
    fn no_matching_arch_returns_none_no_fallback() {
        // A requested arch absent from the index yields None (NOT a wrong-arch fallback) - the pull
        // then errors with the available list. Locks that test-mandated dropped fallback.
        let ppc = Platform {
            os: "linux".into(),
            arch: "ppc64le".into(),
        };
        assert_eq!(select_arch_digest(ARCH_LIST, &ppc), None);
        let avail = available_arches(ARCH_LIST);
        assert!(avail.contains(&"amd64".to_string()) && avail.contains(&"arm64".to_string()));
        assert!(
            !avail.contains(&"unknown".to_string()),
            "unknown is filtered"
        );
    }

    #[test]
    fn platform_parse_forms_and_aliases() {
        assert_eq!(Platform::parse("arm64").unwrap().arch, "arm64");
        assert_eq!(Platform::parse("aarch64").unwrap().arch, "arm64");
        assert_eq!(Platform::parse("linux/amd64").unwrap().arch, "amd64");
        assert_eq!(Platform::parse("x86_64").unwrap().arch, "amd64");
        assert_eq!(Platform::parse("LINUX/ARM64").unwrap().arch, "arm64");
        // variants and non-linux are rejected legibly.
        assert!(Platform::parse("linux/arm/v7").is_err());
        assert!(Platform::parse("windows/amd64").is_err());
    }

    #[test]
    fn extracts_all_layer_digests_only() {
        let manifest = r#"{"config":{"digest":"sha256:config"},
            "layers":[{"digest":"sha256:l1"},{"digest":"sha256:l2"}]}"#;
        assert_eq!(layer_digests(manifest), vec!["sha256:l1", "sha256:l2"]);
    }

    fn have_tar() -> bool {
        Command::new("tar").arg("--version").output().is_ok()
    }

    /// `ADD` opens what this says is a tar, and gives an image's directory another owner only when the tar has it.
    #[test]
    fn a_tar_is_known_by_its_first_block_and_says_its_directories() {
        let member = |name: &str, kind: u8, size: usize| {
            let mut h = [0u8; TAR_BLOCK];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
            h[156] = kind;
            rechecksum(&mut h);
            h
        };
        let first = member("./", b'5', 0);
        assert!(is_tar_header(&first));
        let mut changed = first;
        changed[0] ^= 1;
        assert!(!is_tar_header(&changed));
        assert!(
            !is_tar_header(&[0u8; TAR_BLOCK]),
            "an empty archive is a file, as for docker"
        );
        assert!(!is_tar_header(&[0xffu8; TAR_BLOCK]));
        let long = format!("long/{}/", "d".repeat(150));
        let mut data = [0u8; TAR_BLOCK];
        data[..long.len()].copy_from_slice(long.as_bytes());
        let mut tar: Vec<u8> = Vec::new();
        for block in [
            first,
            member("./a/b/", b'5', 0),
            member("only/in/a/path", b'0', 3),
            member("body/of/a/file/", b'5', 0), // the three bytes of the file above: not a member
            member("././@LongLink", b'L', long.len()),
            data,
            member("cut", b'5', 0),
            [0u8; TAR_BLOCK],
        ] {
            tar.extend_from_slice(&block);
        }
        let mut said: Vec<_> = directories_said(&mut tar.as_slice())
            .unwrap()
            .into_iter()
            .collect();
        said.sort();
        let want = ["", "a/b", long.trim_end_matches('/')];
        assert_eq!(said, want.map(std::path::PathBuf::from));
    }

    #[test]
    fn detect_compression_reads_magic_bytes() {
        let d = std::env::temp_dir().join(format!("kern-comp-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let write = |name: &str, bytes: &[u8]| {
            let p = d.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };
        assert!(matches!(
            detect_compression(&write("g", &[0x1f, 0x8b, 0x08, 0x00])),
            Compression::Gzip
        ));
        assert!(matches!(
            detect_compression(&write("z", &[0x28, 0xb5, 0x2f, 0xfd])),
            Compression::Zstd
        ));
        // A ustar (uncompressed tar) or anything else → Plain, never a panic.
        assert!(matches!(
            detect_compression(&write("t", b"someth")),
            Compression::Plain
        ));
        // A full 2-byte gzip magic is still detected even in a tiny file.
        assert!(matches!(
            detect_compression(&write("g2", &[0x1f, 0x8b])),
            Compression::Gzip
        ));
        // A truncated (<2-byte) or empty file must not panic and falls to Plain.
        assert!(matches!(
            detect_compression(&write("s", &[0x1f])),
            Compression::Plain
        ));
        assert!(matches!(
            detect_compression(&write("e", &[])),
            Compression::Plain
        ));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn have_zstd() -> bool {
        Command::new("zstd").arg("--version").output().is_ok()
    }

    /// A zstd-compressed layer must pass the SAME vetter as gzip (codec-agnostic hardening): build a
    /// benign tar, zstd-compress it, and confirm `check_layer_safe` accepts it. Skips where `zstd` or
    /// `tar` is absent (edge boards).
    #[test]
    fn zstd_layer_passes_the_vetter() {
        if !have_tar() || !have_zstd() {
            eprintln!("skip: no tar/zstd");
            return;
        }
        let d = std::env::temp_dir().join(format!("kern-zstd-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        std::fs::write(d.join("hello.txt"), b"hi").unwrap();
        // tar the benign file, then zstd it → layer.tar.zst
        let tar_path = d.join("layer.tar");
        assert!(Command::new("tar")
            .args([
                "-cf",
                &tar_path.to_string_lossy(),
                "-C",
                &d.to_string_lossy(),
                "hello.txt"
            ])
            .status()
            .unwrap()
            .success());
        let zst_path = d.join("layer.tar.zst");
        assert!(Command::new("zstd")
            .args([
                "-q",
                "-f",
                &tar_path.to_string_lossy(),
                "-o",
                &zst_path.to_string_lossy()
            ])
            .status()
            .unwrap()
            .success());
        assert!(matches!(detect_compression(&zst_path), Compression::Zstd));
        assert!(check_layer_safe(&zst_path, Compression::Zstd).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A layer whose member path is absolute (traversal class) must be rejected before extraction.
    #[test]
    fn rejects_absolute_path_layer() {
        if !have_tar() {
            eprintln!("skip: no tar");
            return;
        }
        let dir = std::env::temp_dir().join(format!("kern-oci-evil-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let victim = dir.join("victimfile");
        std::fs::write(&victim, b"x").unwrap();
        let evil = dir.join("evil.tar.gz");
        // `-P` keeps the leading '/', so the stored member name is absolute.
        let ok = Command::new("tar")
            .args(["-czPf", evil.to_str().unwrap(), victim.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            assert!(
                check_layer_safe(&evil, Compression::Gzip).is_err(),
                "an absolute-path layer must be rejected"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SECURITY: the layer re-emit pass MUST strip the setuid/setgid bit off a regular file. In a box
    /// the bit is inert (root mount is `MS_NOSUID`) and rootless extraction owns the file, but a `--dest`
    /// tree used OUTSIDE a box, or a `pull` run as real root, must be safe by construction. A benign file
    /// passes through untouched, and the rewritten header keeps a VALID checksum so `tar` still accepts
    /// it - this is a hand-built tar (no external `tar`, fully deterministic).
    #[test]
    fn strip_clears_setuid_and_keeps_a_valid_checksum() {
        // Minimal USTAR block for a regular file with the given name/mode/data, correct checksum.
        fn member(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..107].copy_from_slice(format!("{mode:07o}").as_bytes()); // mode: 7 octal + NUL
            h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes()); // size
            h[156] = b'0'; // regular file
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            h[148..156].fill(b' ');
            let sum: u32 = h.iter().map(|&b| b as u32).sum();
            h[148..154].copy_from_slice(format!("{sum:06o}").as_bytes());
            h[154] = 0;
            h[155] = b' ';
            let mut out = h.to_vec();
            out.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                out.extend(std::iter::repeat_n(0u8, 512 - rem));
            }
            out
        }
        // A 512-byte header's stored checksum equals the value recomputed over the block.
        fn checksum_ok(block: &[u8]) -> bool {
            let Some(stored) = tar_num(&block[148..156]) else {
                return false;
            };
            let mut b = [0u8; 512];
            b.copy_from_slice(&block[..512]);
            b[148..156].fill(b' ');
            let sum: u64 = b.iter().map(|&x| x as u64).sum();
            stored == sum
        }

        let mut input = Vec::new();
        input.extend(member("suid", 0o4755, b"x")); // setuid regular file -> must become 0755
        input.extend(member("plain", 0o0644, b"yy")); // benign -> must pass byte-identical
        input.extend([0u8; 1024]); // end-of-archive

        let mut out = Vec::new();
        strip_device_members(&mut &input[..], &mut out).expect("re-emit must succeed");

        let mode0 = tar_num(&out[100..108]).expect("mode field parses");
        assert_eq!(
            mode0 & 0o7777,
            0o0755,
            "setuid bit must be stripped (4755 -> 0755)"
        );
        assert!(
            checksum_ok(&out[..512]),
            "rewritten header must carry a valid tar checksum, or `tar` rejects the block"
        );

        // Second member starts after the first member's header(512)+data-block(512).
        let second = &out[1024..1536];
        let mode1 = tar_num(&second[100..108]).expect("mode field parses");
        assert_eq!(
            mode1 & 0o7777,
            0o0644,
            "a benign file's mode must be untouched"
        );
        assert!(
            checksum_ok(second),
            "the benign header must keep its original valid checksum"
        );

        // The whole stripped stream must still pass the vetter (a valid, safe tar).
        let tmp = std::env::temp_dir().join(format!("kern-strip-{}.tar", std::process::id()));
        std::fs::write(&tmp, &out).unwrap();
        assert!(
            check_layer_safe(&tmp, Compression::Plain).is_ok(),
            "the stripped tar must re-vet clean"
        );
        let _ = std::fs::remove_file(&tmp);
    }

    /// SECURITY: merging a layer must never write THROUGH a symlink an earlier layer planted in
    /// the rootfs - the target outside the rootfs must stay untouched.
    #[test]
    fn merge_never_writes_through_a_planted_symlink() {
        let base = std::env::temp_dir().join(format!("kern-oci-merge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        let dest = base.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        // An "earlier layer" planted `dest/link -> victim` (an escape symlink).
        std::os::unix::fs::symlink(&victim, dest.join("link")).unwrap();
        // The new layer (staging) tries to drop a file under `link/`.
        let staging = base.join("stg");
        std::fs::create_dir_all(staging.join("link")).unwrap();
        std::fs::write(staging.join("link/evil"), b"pwned").unwrap();

        let _ = merge_layer(&staging, &dest); // may replace or refuse - either way must be safe

        assert!(
            !victim.join("evil").exists(),
            "must NOT write through the symlink into its target"
        );
        // The escape symlink was replaced by a real directory (no longer points at the victim).
        let md = std::fs::symlink_metadata(dest.join("link")).unwrap();
        assert!(
            !md.file_type().is_symlink(),
            "the planted symlink must be gone"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// SECURITY (regression): an OCI whiteout whose victim strips to `..` (member name `.wh...`) must
    /// An OCI whiteout that CANNOT be applied must not pass for one that was.
    ///
    /// `remove_no_follow` returns `()`, so a failed unlink is indistinguishable from a successful
    /// one, and `merge_layer` returns `Ok`. The condition is reachable from a plain image, not a
    /// crafted one: `merge_dir` copies the staging directory's mode onto the destination BEFORE it
    /// recurses into it, so a layer that both makes a directory read-only and deletes a file inside
    /// it removes the caller's write permission on the parent first. The unlink then fails `EACCES`
    /// and the file the image declared deleted stays in the rootfs.
    ///
    /// That matters beyond tidiness: whiteouts are how an image removes a secret, a setuid binary or
    /// a vulnerable library added by an earlier layer. Silently not removing it is the difference
    /// between the rootfs the manifest describes and the rootfs on disk.
    ///
    /// Skipped when the test runs with DAC override (root ignores the directory mode), because there
    /// the precondition cannot be created at all - and a test that cannot fail is not a test.
    #[test]
    fn a_whiteout_that_cannot_be_applied_is_not_reported_as_applied() {
        let base = std::env::temp_dir().join(format!("kern-oci-wh-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // Precondition probe: can this uid write into a mode-0555 directory it owns? Root can.
        let probe = base.join("probe");
        std::fs::create_dir_all(&probe).expect("probe dir");
        set_mode(&probe, 0o555);
        let dac_override = std::fs::write(probe.join("x"), b"x").is_ok();
        set_mode(&probe, 0o755);
        if dac_override {
            let _ = std::fs::remove_dir_all(&base);
            return; // running with DAC override: the precondition is not constructible
        }

        // Destination rootfs from an earlier layer: `dir/victim` exists.
        let dest = base.join("dest");
        std::fs::create_dir_all(dest.join("dir")).expect("dest dir");
        std::fs::write(dest.join("dir/victim"), b"secret").expect("victim");

        // The new layer: same directory, made read-only, with a whiteout for `victim`.
        let staging = base.join("stg");
        std::fs::create_dir_all(staging.join("dir")).expect("staging dir");
        std::fs::write(staging.join("dir/.wh.victim"), b"").expect("whiteout marker");
        set_mode(&staging.join("dir"), 0o555);

        let merged = merge_layer(&staging, &dest);

        // Restore write permission before asserting, so the assertion failure path can still clean up.
        // BOTH directories: `staging/dir` is the one this test sets to 0555, and it holds the
        // `.wh.victim` marker. Leaving it read-only made every `remove_dir_all(&base)` below fail
        // with "cannot remove .../stg/dir/.wh.victim: Permission denied" - silently, because each is
        // behind a `let _ =` - so the test left its directory in /tmp on every single run. Measured:
        // six runs, six survivors, and a plain `rm -rf` from a shell could not remove them either.
        set_mode(&dest.join("dir"), 0o755);
        set_mode(&staging.join("dir"), 0o755);
        let survived = dest.join("dir/victim").exists();
        let _ = std::fs::remove_dir_all(&base);

        assert!(
            !survived || merged.is_err(),
            "the whiteout was not applied and merge_layer still returned Ok: the file the image \
             declared deleted is still in the rootfs, and nothing said so"
        );
        assert!(
            !survived,
            "the whiteout must be APPLIED, not merely reported as failed: kern owns the parent \
             directory and can restore its own write permission to complete the unlink"
        );
    }

    /// The deep case the single-level retry does NOT cover, pinned as a behaviour rather than left as
    /// a sentence in a commit message.
    ///
    /// Removing `dir/inner` requires emptying `inner` first, which needs write+search on `inner`
    /// ITSELF, not on its parent. A layer that does `chmod 555 /opt/foo` and a later layer that does
    /// `rm -rf /opt/foo` produces exactly that: a `.wh.foo` whose victim is a directory kern cannot
    /// descend into. Widening only the parent is not enough.
    ///
    /// This is a legitimate image. Docker and containerd extract as root and never meet the case, so
    /// refusing the pull would be a functional regression against them, not a hardening. The removal
    /// therefore repairs permissions as it descends, and this test is the proof that it does.
    #[test]
    fn a_whiteout_of_a_read_only_directory_tree_is_applied() {
        let base = std::env::temp_dir().join(format!("kern-oci-wh-deep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        let probe = base.join("probe");
        std::fs::create_dir_all(&probe).expect("probe dir");
        set_mode(&probe, 0o555);
        let dac_override = std::fs::write(probe.join("x"), b"x").is_ok();
        set_mode(&probe, 0o755);
        if dac_override {
            let _ = std::fs::remove_dir_all(&base);
            return; // DAC override: the precondition cannot be constructed
        }

        // Earlier layer: `dir/inner/{victim,deeper/leaf}`, with BOTH inner levels read-only.
        let dest = base.join("dest");
        std::fs::create_dir_all(dest.join("dir/inner/deeper")).expect("dest tree");
        std::fs::write(dest.join("dir/inner/victim"), b"secret").expect("victim");
        std::fs::write(dest.join("dir/inner/deeper/leaf"), b"secret").expect("leaf");
        // A symlink pointing OUT of the tree: the removal must unlink it, never follow it.
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).expect("outside");
        std::fs::write(outside.join("keepme"), b"untouched").expect("keepme");
        std::os::unix::fs::symlink(&outside, dest.join("dir/inner/escape")).expect("escape link");
        set_mode(&dest.join("dir/inner/deeper"), 0o555);
        set_mode(&dest.join("dir/inner"), 0o555);

        // New layer: whiteout for the whole `inner` directory.
        let staging = base.join("stg");
        std::fs::create_dir_all(staging.join("dir")).expect("staging dir");
        std::fs::write(staging.join("dir/.wh.inner"), b"").expect("whiteout marker");

        let merged = merge_layer(&staging, &dest);

        // Re-widen whatever survived so the assertions can read, and cleanup can run.
        for p in [
            dest.join("dir/inner/deeper"),
            dest.join("dir/inner"),
            dest.join("dir"),
        ] {
            if p.exists() {
                let _ = std::fs::set_permissions(&p, {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::Permissions::from_mode(0o755)
                });
            }
        }
        let survived = dest.join("dir/inner").exists();
        let escaped = !outside.join("keepme").exists();
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&outside);

        assert!(
            !escaped,
            "the removal followed a symlink out of the rootfs and deleted its target"
        );
        assert!(
            merged.is_ok(),
            "a read-only directory tree is a legitimate image (chmod 555 then rm -rf); refusing the \
             pull would be a regression against docker, which extracts as root: {merged:?}"
        );
        assert!(
            !survived,
            "the whiteout of a read-only directory tree was not applied"
        );
    }

    /// Every mode change in this module must land on the DIRECTORY it names, never on a symlink's
    /// target.
    ///
    /// The paths are built from attacker-supplied layer content, and `std::fs::set_permissions`
    /// follows symlinks, so a planted `dir -> /somewhere/else` would have moved kern's `u+wx` widen
    /// onto a directory outside the image. `merge_dir`'s symlink guard already refuses such paths,
    /// but that is a check-then-use; `DirHandle` closes it structurally with
    /// `O_DIRECTORY | O_NOFOLLOW`, and this pins that.
    #[test]
    fn a_mode_change_never_follows_a_symlink_out_of_the_image() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("kern-oci-chmod-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // The victim: a directory OUTSIDE the image, deliberately narrow.
        let victim = base.join("outside");
        std::fs::create_dir_all(&victim).expect("victim dir");
        set_mode(&victim, 0o500);

        // A layer planted `link -> outside` where kern is about to widen a directory.
        let link = base.join("link");
        std::os::unix::fs::symlink(&victim, &link).expect("plant the symlink");

        grant_self_wx(&link);

        let after = std::fs::metadata(&victim)
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0);
        // Opening the symlink itself must be refused outright, and a regular file too.
        let opened_link = DirHandle::open(&link).is_some();
        let plain = base.join("plain");
        std::fs::write(&plain, b"x").expect("plain file");
        let opened_file = DirHandle::open(&plain).is_some();
        // A real directory still opens, or the guard would be indistinguishable from a broken open.
        let real = base.join("real");
        std::fs::create_dir_all(&real).expect("real dir");
        let opened_real = DirHandle::open(&real).is_some();

        let _ = std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&base);

        assert_eq!(
            after, 0o500,
            "the widen followed the symlink and changed a directory outside the image"
        );
        assert!(!opened_link, "O_NOFOLLOW must refuse a symlink");
        assert!(!opened_file, "O_DIRECTORY must refuse a regular file");
        assert!(
            opened_real,
            "a real directory must still open, or the guard proves nothing"
        );
    }

    /// A manifest asked for by digest and answered with the registry's limit is the limit, not damage.
    #[test]
    fn a_limit_reached_on_the_way_is_not_a_damaged_manifest() {
        let ask = |body: &str, digest: &str| {
            manifest_is(body, digest, "registry-1.docker.io", "library/alpine")
                .map_err(|e| e.to_string())
        };
        let hello = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let limit =
            r#"{"errors":[{"code":"TOOMANYREQUESTS","message":"You have reached your limit."}]}"#;
        let said = ask(limit, hello).expect_err("an error document is not the manifest");
        assert!(
            said.contains("rate-limiting") && said.contains("kern login"),
            "{said}"
        );
        assert!(!said.contains("mismatch"), "{said}");
        assert_eq!(ask("hello", hello), Ok(()));
        let other = ask("hellO", hello).expect_err("other bytes are refused");
        assert!(other.contains("mismatch"), "{other}");
    }

    /// A registry that says WHY must not be paraphrased into something else.
    ///
    /// Docker Hub answers an over-quota anonymous pull with HTTP 429 and a `TOOMANYREQUESTS` body.
    /// That body carries none of the auth keywords the classifier looked for, so it fell through to
    /// "no layers in manifest" with a hint to check the image name - about an image whose name is
    /// correct. The bodies below are the real ones, captured from Docker Hub and from the OCI
    /// distribution spec's error shape.
    #[test]
    fn a_registry_error_is_reported_as_the_registry_stated_it() {
        let rate = r#"{"errors":[{"code":"TOOMANYREQUESTS","message":"You have reached your unauthenticated pull rate limit. https://www.docker.com/increase-rate-limit"}]}"#;
        let e = manifest_error(rate, "registry-1.docker.io", "library/alpine").to_string();
        assert!(
            e.contains("rate-limiting") && e.contains("kern login"),
            "a 429 must be reported as a rate limit with the way out: {e}"
        );
        assert!(
            !e.contains("no layers in manifest"),
            "a 429 must not be reported as a malformed manifest: {e}"
        );
        assert!(
            e.contains("increase-rate-limit"),
            "the registry's own message carries the limit and its URL; quote it: {e}"
        );

        let unknown = r#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}"#;
        let e = manifest_error(unknown, "ghcr.io", "org/app").to_string();
        assert!(
            e.contains("no such manifest"),
            "a MANIFEST_UNKNOWN must say the manifest is absent: {e}"
        );

        // The two pre-existing branches must still behave, or this test would be trading one wrong
        // answer for another.
        let denied = r#"{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}"#;
        let e = manifest_error(denied, "registry-1.docker.io", "private/app").to_string();
        assert!(
            e.contains("kern login"),
            "a denial still points at login: {e}"
        );
        let garbage = "{\"schemaVersion\":2}";
        let e = manifest_error(garbage, "r", "x").to_string();
        assert!(
            e.contains("no layers in manifest"),
            "a manifest with no layers is still exactly that: {e}"
        );
    }

    /// `chmod` helper for the tests above: a mode is set or the test is meaningless, so a failure is
    /// reported rather than ignored.
    fn set_mode(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("chmod {:o} on {}: {e}", mode, p.display()));
    }

    /// NOT delete the rootfs's PARENT. Without the guard, `with_file_name("..")` → `<dest>/..` and
    /// `remove_no_follow` would `remove_dir_all` files OUTSIDE the image (other pulled images / store).
    #[test]
    fn whiteout_dotdot_cannot_escape_the_rootfs() {
        let base = std::env::temp_dir().join(format!("kern-oci-wh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dest = base.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        // A sibling of `dest` - i.e. living under `dest/..` (== base) - that an escape would wipe.
        let outside = base.join("outside_sibling.txt");
        std::fs::write(&outside, b"keep me").unwrap();
        // A layer (staging) carrying a single member `.wh...`: `.wh.` + `..` → victim name "..".
        let staging = base.join("stg");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join(".wh..."), b"").unwrap();

        let _ = merge_layer(&staging, &dest);

        assert!(
            outside.exists(),
            "a `.wh...` whiteout must not delete the rootfs's parent (escape)"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    // ---- Raw tar-header vetter unit tests (no external tar; craft bytes in memory) ----

    const BLK: usize = 512;

    /// Build one 512-byte tar header with the given name, typeflag, size, and linkname.
    fn hdr(name: &[u8], typeflag: u8, size: u64, linkname: &[u8]) -> [u8; BLK] {
        let mut h = [0u8; BLK];
        let n = name.len().min(100);
        h[..n].copy_from_slice(&name[..n]);
        // size: 11 octal digits + NUL at [124..136]
        let s = format!("{size:011o}");
        h[124..124 + 11].copy_from_slice(s.as_bytes());
        h[156] = typeflag;
        let l = linkname.len().min(100);
        h[157..157 + l].copy_from_slice(&linkname[..l]);
        h
    }

    /// A data block padded to 512.
    fn data_block(bytes: &[u8]) -> Vec<u8> {
        let mut v = bytes.to_vec();
        let pad = (BLK - v.len() % BLK) % BLK;
        v.extend(vec![0u8; pad]);
        v
    }

    fn end_marker() -> Vec<u8> {
        vec![0u8; BLK * 2]
    }

    /// A reader that yields `n` copies of one block and then `tail`, without materialising either.
    ///
    /// `MAX_LAYER_ENTRIES` is two million, so a `Vec` of that archive would be a gigabyte. The cap
    /// is the defence against an inode bomb and it was uncovered; a generator makes it assertable
    /// for the cost of the vetter's own work and nothing else.
    struct RepeatBlocks {
        block: [u8; BLK],
        left: u64,
        off: usize,
        tail: Vec<u8>,
        tpos: usize,
    }

    impl std::io::Read for RepeatBlocks {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.left > 0 {
                let n = (BLK - self.off).min(buf.len());
                buf[..n].copy_from_slice(&self.block[self.off..self.off + n]);
                self.off += n;
                if self.off == BLK {
                    self.off = 0;
                    self.left -= 1;
                }
                return Ok(n);
            }
            let n = (self.tail.len() - self.tpos).min(buf.len());
            buf[..n].copy_from_slice(&self.tail[self.tpos..self.tpos + n]);
            self.tpos += n;
            Ok(n)
        }
    }

    /// THE ENTRY CAP BITES ONE PAST ITS LIMIT AND NOT AT IT.
    ///
    /// `entries > MAX_LAYER_ENTRIES` is the inode-bomb defence, and a mutation sweep flipped it to
    /// `>=` with every test still green. Two million zero-length file headers, streamed rather than
    /// built, so the archive never exists in memory.
    ///
    /// It is the slowest case in this file BY DESIGN: the cap can only be asserted by reaching it.
    /// Measured: 1.8 s in release, 7.1 s in debug, which roughly doubles the workspace suite. The
    /// alternative was to leave the one limit that bounds entry COUNT untested, which is the trade
    /// this whole round exists to refuse. If the cost ever has to come down, the lever is the cap
    /// constant, not this case.
    #[test]
    fn the_entry_cap_bites_one_past_its_limit_and_not_at_it() {
        const ENTRY_CAP: u64 = 2_000_000; // MAX_LAYER_ENTRIES
        let archive = |n: u64| RepeatBlocks {
            block: hdr(b"f", b'0', 0, b""),
            left: n,
            off: 0,
            tail: end_marker(),
            tpos: 0,
        };

        // AT the cap: accepted. A `>=` would refuse an archive this vetter is documented to take.
        let mut at = archive(ENTRY_CAP);
        assert!(
            vet_tar_stream(&mut at).is_ok(),
            "an archive of exactly MAX_LAYER_ENTRIES members is not an inode bomb"
        );

        // One past: refused, naming what it is.
        let mut past = archive(ENTRY_CAP + 1);
        let e = vet_tar_stream(&mut past).expect_err("one member past the cap is an inode bomb");
        assert!(
            format!("{e:?}").contains("too many entries"),
            "the refusal must name the reason: {e:?}"
        );
    }

    /// THE RESOURCE CAPS ON A LAYER ARE ASSERTED AT THEIR BOUNDARY, and none of them was.
    ///
    /// A mutation sweep over `vet_tar_stream` turned every `>` into `>=` and every `==` into `!=`.
    /// Eight died; six survived, and FIVE of the six were caps: `MAX_TAIL_BLOCKS`, `TAR_MAX_LONG`
    /// at three sites, and `MAX_LAYER_ENTRIES`. The identity checks in this vetter were covered and
    /// not one of the LIMITS was - and the limits are the whole defence against a malicious layer
    /// (a zero bomb, a gigabyte long-name, an entry explosion) rather than a malformed one.
    ///
    /// Both sides of each boundary, because a cap that refuses everything also stops the attack.
    #[test]
    fn the_layer_caps_bite_one_past_their_limit_and_not_at_it() {
        // These mirror the constants in `vet_tar_stream`. Deliberately written out rather than
        // referenced: if a cap is ever loosened, this case must be looked at, not silently follow.
        const TAIL_CAP: usize = 4096; // MAX_TAIL_BLOCKS
        const LONG_CAP: u64 = 1 << 20; // TAR_MAX_LONG

        // ── the zero-padding cap ────────────────────────────────────────────────────────────
        // A well-formed archive: one file, then the end marker, then N blocks of zero padding.
        let with_tail = |blocks: usize| {
            let mut v = Vec::new();
            v.extend_from_slice(&hdr(b"f", b'0', 0, b""));
            v.extend(end_marker());
            v.extend(vec![0u8; BLK * blocks]);
            v
        };
        // AT the cap: still accepted. `tail_blocks > MAX_TAIL_BLOCKS` fires one past it, so exactly
        // 4096 blocks of padding must pass - which a `>=` would refuse.
        // THE BOUNDARY IS AT `TAIL_CAP - 1` EXTRA BLOCKS, NOT AT `TAIL_CAP`, and the difference is
        // worth writing down because a reader comparing this to `MAX_TAIL_BLOCKS = 4096` would go
        // looking for a bug that is not there. `end_marker()` is TWO zero blocks; the vetter
        // consumes one as the marker and the second already enters the tail loop, so `with_tail(n)`
        // presents `n + 1` blocks to the counter. Measured, not assumed: 4095 passes, 4096 does not.
        assert!(
            vet_tar_stream(&mut std::io::Cursor::new(with_tail(TAIL_CAP - 1))).is_ok(),
            "padding exactly at the cap is not a zero bomb"
        );
        // One past: refused, and the message names what it is.
        let e = vet_tar_stream(&mut std::io::Cursor::new(with_tail(TAIL_CAP)))
            .expect_err("one block past the cap is a zero bomb");
        assert!(
            format!("{e:?}").contains("zero-bomb"),
            "the refusal must name the reason: {e:?}"
        );

        // ── the long-name cap, on both the GNU ('L') and the PAX ('x') paths ────────────────
        // Each is a separate `if size > TAR_MAX_LONG` in the source, and a fix applied to one and
        // not the other is exactly what a single-site test would miss.
        let with_long = |typeflag: u8, size: u64| {
            let mut v = Vec::new();
            v.extend_from_slice(&hdr(b"././@LongLink", typeflag, size, b""));
            v.extend(data_block(&vec![b'a'; size as usize]));
            v.extend_from_slice(&hdr(b"f", b'0', 0, b""));
            v.extend(end_marker());
            v
        };
        for tf in *b"Lx" {
            // One past the cap is refused on BOTH paths.
            let e = vet_tar_stream(&mut std::io::Cursor::new(with_long(tf, LONG_CAP + 1)))
                .expect_err("a long record past the cap must be refused");
            let txt = format!("{e:?}");
            assert!(
                txt.contains("oversized"),
                "typeflag {}: the refusal must name the size: {txt}",
                tf as char
            );
        }
        // AT the cap the size check does NOT fire. A `>=` there would refuse a record this vetter
        // is documented to accept, so the assertion is that the failure - if any - is about
        // something else entirely, never about the size.
        for tf in *b"Lx" {
            let r = vet_tar_stream(&mut std::io::Cursor::new(with_long(tf, LONG_CAP)));
            if let Err(e) = r {
                let txt = format!("{e:?}");
                assert!(
                    !txt.contains("oversized"),
                    "typeflag {}: a record AT the cap was refused for its size: {txt}",
                    tf as char
                );
            }
        }
    }

    /// REGRESSION (CRITICAL, hacker-mode audit): a symlink/hardlink/directory header with a LYING
    /// non-zero size desyncs the vetter from a non-GNU (BusyBox) extractor. The vetter skips `size`
    /// bytes trusting the lie; BusyBox reads them as the next header. So a hidden escaping symlink
    /// (`esc -> /etc/shadow`) rides in the "data" of a size-512 symlink and slips past the escape guard.
    /// The vetter must REJECT a non-zero size on typeflags '1'/'2'/'5' before consuming.
    #[test]
    fn tar_link_or_dir_with_nonzero_size_is_rejected() {
        // Symlink header (typeflag '2', harmless linkname 'safe') with a FALSE size=512, followed by a
        // hidden second symlink header `esc -> /etc/shadow`. Pre-fix the vetter returned Ok (skipping
        // the hidden header); now it must reject the desync.
        for carrier in *b"215" {
            let mut stream = Vec::new();
            stream.extend_from_slice(&hdr(b"safe_looking", carrier, 512, b"safe"));
            stream.extend_from_slice(&hdr(b"esc", b'2', 0, b"/etc/shadow")); // the hidden escaper
            stream.extend(end_marker());
            // On the BusyBox target (gnu_tar=false) the desync is exploitable; reject regardless.
            for gnu in [false, true] {
                let mut r: &[u8] = &stream;
                let res = vet_tar_stream(&mut r);
                assert!(
                    res.is_err(),
                    "carrier {} size!=0 must be rejected (gnu_tar={gnu})",
                    carrier as char
                );
            }
        }
        // A legit symlink (size 0) with a safe target still passes.
        let mut ok = Vec::new();
        ok.extend_from_slice(&hdr(b"link", b'2', 0, b"target"));
        ok.extend(end_marker());
        let mut r: &[u8] = &ok;
        assert!(vet_tar_stream(&mut r).is_ok());
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
    }

    /// The device-stripping re-emitter drops char/block device members ('3'/'4') and copies every other
    /// member verbatim, and its output re-vets CLEAN (device-free, structurally valid) - the fail-closed
    /// gate `filter_layer` relies on. This is what lets an image that ships an inert device node
    /// (amazonlinux's base layer) pull while the extractor never sees a device.
    #[test]
    fn strip_drops_devices_keeps_regular_and_revets_clean() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"hello.txt", b'0', 2, b""));
        stream.extend(data_block(b"hi"));
        stream.extend_from_slice(&hdr(b"dev/console", b'3', 0, b"")); // char device -> dropped
        stream.extend_from_slice(&hdr(b"dev/sda", b'4', 0, b"")); // block device -> dropped
        stream.extend_from_slice(&hdr(b"world.txt", b'0', 2, b""));
        stream.extend(data_block(b"yo"));
        stream.extend(end_marker());

        let mut out = Vec::new();
        {
            let mut r: &[u8] = &stream;
            strip_device_members(&mut r, &mut out).expect("strip a well-formed tar");
        }
        assert!(contains(&out, b"hello.txt"), "regular member must survive");
        assert!(contains(&out, b"world.txt"), "regular member must survive");
        assert!(
            !contains(&out, b"dev/console"),
            "char device must be stripped"
        );
        assert!(!contains(&out, b"dev/sda"), "block device must be stripped");
        // The re-emitted tar is device-free and valid, so the UNCHANGED vetter accepts it.
        let mut rr: &[u8] = &out;
        assert!(
            vet_tar_stream(&mut rr).is_ok(),
            "stripped output must re-vet clean"
        );
    }

    /// A device carried by a GNU long-name ('L') record: strip must drop BOTH the device AND the staged
    /// 'L' that named it (no orphan meta), stay byte-synchronized so the following member survives, and
    /// the output must re-vet clean.
    #[test]
    fn strip_drops_longnamed_device_with_its_meta() {
        let longname = vec![b'a'; 160]; // > 100 chars -> needs an L record
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"././@LongLink", b'L', longname.len() as u64, b""));
        stream.extend(data_block(&longname));
        stream.extend_from_slice(&hdr(b"dev/long", b'3', 0, b"")); // the device the L named
        stream.extend_from_slice(&hdr(b"after.txt", b'0', 1, b""));
        stream.extend(data_block(b"z"));
        stream.extend(end_marker());

        let mut out = Vec::new();
        {
            let mut r: &[u8] = &stream;
            strip_device_members(&mut r, &mut out).expect("strip succeeds");
        }
        assert!(
            !contains(&out, &longname),
            "the long-name record naming the device must be dropped, not orphaned"
        );
        assert!(
            contains(&out, b"after.txt"),
            "the following member must survive, in sync"
        );
        let mut rr: &[u8] = &out;
        assert!(
            vet_tar_stream(&mut rr).is_ok(),
            "stripped output re-vets clean"
        );
    }

    /// A device with a LYING non-zero size is a desync attempt: `strip` must refuse it (the re-vet would
    /// too), keeping the parser byte-synchronized rather than skipping attacker-chosen "data".
    #[test]
    fn strip_refuses_device_with_nonzero_size() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"dev/evil", b'3', 512, b"")); // device claiming 512 data bytes
        stream.extend(data_block(&[0x41; 512]));
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        let mut out = Vec::new();
        assert!(
            strip_device_members(&mut r, &mut out).is_err(),
            "a device node with non-zero size must be refused (desync)"
        );
    }

    /// REGRESSION (panic): a PAX record whose `<len>` falls INSIDE a multi-byte UTF-8 sequence must not
    /// panic on a char-boundary slice. `parse_pax` operates on bytes, so this just parses harmlessly.
    #[test]
    fn parse_pax_does_not_panic_on_midchar_len() {
        // "8 path=é" - bytes: 38 20 70 61 74 68 3d c3 a9 ; len=8 lands between the two bytes of 'é'.
        let payload = b"8 path=\xc3\xa9";
        let info = parse_pax(payload); // must not panic
                                       // The declared length truncates the value mid-char; lossy decode yields a replacement - fine,
                                       // the point is it does not crash `kern pull`.
        let _ = info.path;
    }

    /// One PAX record, its length counted as the format does: itself included.
    fn pax(key: &str, value: &[u8]) -> Vec<u8> {
        let body = key.len() + value.len() + 3;
        let mut len = body + 1;
        while len != body + len.to_string().len() {
            len = body + len.to_string().len();
        }
        let mut record = format!("{len} {key}=").into_bytes();
        record.extend_from_slice(value);
        record.push(b'\n');
        record
    }

    /// An `x` header with `records`, before the member it is about.
    fn pax_header(records: &[u8]) -> Vec<u8> {
        let mut out = hdr(b"pax", b'x', records.len() as u64, b"").to_vec();
        out.extend(data_block(records));
        out
    }

    fn vetted(stream: &[u8]) -> Result<(), OciError> {
        vet_tar_stream(&mut &stream[..])
    }

    fn stripped(stream: &[u8]) -> Result<Vec<u8>, OciError> {
        let mut out = Vec::new();
        strip_device_members_capped(
            &mut &stream[..],
            &mut out,
            MAX_LAYER_BYTES,
            SetuidBits::Keep,
        )
        .map(|()| out)
    }

    /// REGRESSION: a member is as long as its PAX header says, as it is for `tar`.
    #[test]
    fn a_member_is_as_long_as_its_pax_size() {
        let hidden = hdr(b"../../escaped", b'0', 0, b"");
        let mut stream = pax_header(&pax("size", b"0"));
        stream.extend_from_slice(&hdr(b"innocent", b'0', 1024, b""));
        stream.extend_from_slice(&hidden);
        stream.extend_from_slice(&hdr(b"other", b'0', 0, b""));
        stream.extend(end_marker());
        assert!(vetted(&stream).is_err(), "the member it hid was not seen");
        // AND A FILE PAST 8 GiB, as Docker writes one: 0 in the header, which has no room for more, and its size in PAX.
        let mut stream = pax_header(&pax("size", b"5"));
        stream.extend_from_slice(&hdr(b"big", b'0', 0, b""));
        stream.extend(data_block(b"hello"));
        stream.extend_from_slice(&hdr(b"after", b'0', 0, b""));
        stream.extend(end_marker());
        vetted(&stream).expect("a size in PAX is a size");
        // What is extracted says it in the header too, for a `tar` that reads no PAX.
        let out = stripped(&stream).expect("copied");
        vetted(&out).expect("and vetted again");
        let member = out.get(1024..1536).expect("the member's header");
        assert_eq!(tar_num(&member[124..136]), Some(5));
    }

    /// The size a header has no room for in octal, in the form both GNU's and BusyBox's `tar` read.
    #[test]
    fn a_size_past_eight_gib_is_written_so_that_it_is_read_back() {
        for size in [0, 5, 0o77777777777, 0o77777777777 + 1, 1 << 40] {
            let mut header = hdr(b"big", b'0', 0, b"");
            set_size(&mut header, size);
            assert_eq!(tar_num(&header[124..136]), Some(size));
        }
    }

    /// REGRESSION: what `tar` reads of a PAX header otherwise than the vetter did is refused, not guessed.
    #[test]
    fn a_pax_header_that_two_readers_read_differently_is_refused() {
        let good = pax("path", b"safe");
        let no_newline = b"12 path=safe".to_vec();
        let two_blanks = b"14  path=safe\n".to_vec();
        let with_nul = pax("path", b"..\0/x");
        let signed = b"+13 path=safe\n".to_vec();
        let not_a_size = pax("size", b"-1");
        let of = |records: &[&[u8]]| {
            let mut stream: Vec<u8> = records.iter().flat_map(|r| pax_header(r)).collect();
            stream.extend_from_slice(&hdr(b"named", b'0', 0, b""));
            stream.extend(end_marker());
            (vetted(&stream).is_ok(), stripped(&stream).is_ok())
        };
        assert_eq!(of(&[&good]), (true, true));
        for bad in [&no_newline, &two_blanks, &with_nul, &signed, &not_a_size] {
            assert!(!of(&[bad]).0, "{:?}", String::from_utf8_lossy(bad));
        }
        // THE LAST OF TWO IS THE ONE `tar` KEEPS, whatever is in it.
        assert!(!of(&[&good, &pax("mtime", b"1")]).0);
        // One for every member that follows would be a size for each.
        let mut global = hdr(b"pax", b'g', 9, b"").to_vec();
        global.extend(data_block(b"9 size=1\n"));
        global.extend(end_marker());
        assert!(vetted(&global).is_err() && stripped(&global).is_err());
    }

    /// REGRESSION (GNU sparse, raw): a `typeflag 'S'` member desyncs the vetter from the extractor (its
    /// `size` is the STORED length, not the real data layout) → must be refused, not skipped as regular.
    #[test]
    fn rejects_gnu_sparse_typeflag() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"sparsefile", b'S', 0, b""));
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        let err = format!("{:?}", vet_tar_stream(&mut r).unwrap_err());
        assert!(
            err.contains("sparse"),
            "a GNU sparse ('S') member must be refused, got: {err}"
        );
    }

    /// REGRESSION (multivolume): a `typeflag 'M'` continuation member is likewise a divergence surface.
    #[test]
    fn rejects_multivolume_typeflag() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"contd", b'M', 0, b""));
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        assert!(
            vet_tar_stream(&mut r).is_err(),
            "a multivolume ('M') member must be refused"
        );
    }

    /// REGRESSION (GNU sparse, PAX-encoded): a `GNU.sparse.*` PAX record marks a sparse member even with
    /// a regular typeflag - must be refused via `parse_pax`'s sparse flag.
    #[test]
    fn rejects_pax_encoded_sparse() {
        let mut stream = Vec::new();
        let pax = b"22 GNU.sparse.major=1\n"; // "22" + " " + "GNU.sparse.major=1\n"(19) = 22 bytes
        stream.extend_from_slice(&hdr(b"pax", b'x', pax.len() as u64, b""));
        stream.extend_from_slice(&data_block(pax));
        stream.extend_from_slice(&hdr(b"regular/file", b'0', 0, b""));
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        let err = format!("{:?}", vet_tar_stream(&mut r).unwrap_err());
        assert!(
            err.contains("sparse"),
            "a PAX-encoded sparse member must be refused, got: {err}"
        );
    }

    /// REGRESSION (zero-bomb): an all-zero tail far larger than any legit padding must be REFUSED, not
    /// drained forever (the fix for the early-return bug must not itself become a DoS).
    #[test]
    fn rejects_excessive_zero_padding() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"safe/file", b'0', 0, b""));
        stream.extend_from_slice(&vec![0u8; BLK * 5000]); // 5000 zero blocks » the 4096 cap
        let mut r: &[u8] = &stream;
        let err = format!("{:?}", vet_tar_stream(&mut r).unwrap_err());
        assert!(
            err.contains("zero-bomb"),
            "an unbounded zero tail must be refused, got: {err}"
        );
    }

    /// HARDENING (fail-closed): an unknown/vendor tar typeflag must be refused, not silently treated as
    /// a regular file (whose `size` field we'd then trust and skip).
    #[test]
    fn rejects_unknown_typeflag() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"weird", b'Z', 0, b"")); // 'Z' is not a modelled member type
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        let err = format!("{:?}", vet_tar_stream(&mut r).unwrap_err());
        assert!(
            err.contains("unsupported tar member type"),
            "unknown typeflag must be refused: {err}"
        );
    }

    /// A FIFO ('6') is accepted, as Docker accepts it: the official `mysql:8.0` has one in a layer, and
    /// refusing it "by policy" made that image unpullable (Grok round 3). It is still vetted as an
    /// entry: a FIFO with an unsafe path is refused like any member.
    #[test]
    fn accepts_a_fifo_and_still_vets_its_path() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"var/run/pipe", b'6', 0, b""));
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        assert!(vet_tar_stream(&mut r).is_ok(), "a FIFO member is a member");
        let mut bad_path = Vec::new();
        bad_path.extend_from_slice(&hdr(b"../escape", b'6', 0, b""));
        bad_path.extend(end_marker());
        let mut r: &[u8] = &bad_path;
        assert!(
            vet_tar_stream(&mut r).is_err(),
            "a FIFO with an unsafe path is refused"
        );
    }

    /// The modelled member types (dir '5', regular '0', contiguous '7') still pass.
    #[test]
    fn accepts_known_member_typeflags() {
        for tf in *b"057" {
            let mut stream = Vec::new();
            stream.extend_from_slice(&hdr(b"usr/lib/thing", tf, 0, b""));
            stream.extend(end_marker());
            let mut r: &[u8] = &stream;
            assert!(
                vet_tar_stream(&mut r).is_ok(),
                "member typeflag {:?} should be accepted",
                tf as char
            );
        }
    }

    /// A normal short zero-padded tail (a couple of blocks) still passes - no false positive.
    #[test]
    fn accepts_normal_zero_padding() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"safe/file", b'0', 0, b""));
        stream.extend(end_marker()); // two zero blocks - the canonical end marker
        stream.extend_from_slice(&vec![0u8; BLK * 18]); // GNU pads to a 20-block record - legit
        let mut r: &[u8] = &stream;
        assert!(
            vet_tar_stream(&mut r).is_ok(),
            "normal trailing zero padding must pass"
        );
    }

    /// REGRESSION (base-256 wrap): an 11-byte-magnitude base-256 size must be REJECTED, not silently
    /// wrapped to a small u64 (which would desync the byte-skip from extraction).
    #[test]
    fn tar_num_rejects_oversized_base256() {
        let mut f = [0u8; 12];
        f[0] = 0x80; // base-256 flag, magnitude follows
        for b in f.iter_mut().skip(1) {
            *b = 0xff; // huge - far beyond u64
        }
        assert_eq!(
            tar_num(&f),
            None,
            "an oversized base-256 field must be refused, not wrapped"
        );
    }

    /// REGRESSION (L + PAX for one member): setting the path from two sources is ambiguous → reject.
    #[test]
    fn rejects_ambiguous_double_path_source() {
        let mut stream = Vec::new();
        // PAX 'x' with path="../../evil"
        let pax = b"18 path=../../evil\n"; // "18 " + "path=../../evil\n" = 18 bytes
        stream.extend_from_slice(&hdr(b"pax", b'x', pax.len() as u64, b""));
        stream.extend_from_slice(&data_block(pax));
        // GNU 'L' longname="safe" for the SAME member
        let long = b"safe\0";
        stream.extend_from_slice(&hdr(b"long", b'L', long.len() as u64, b""));
        stream.extend_from_slice(&data_block(long));
        // the real member
        stream.extend_from_slice(&hdr(b"placeholder", b'0', 0, b""));
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        assert!(
            vet_tar_stream(&mut r).is_err(),
            "two path sources for one member must be refused, not resolved to the wrong one"
        );
    }

    /// REGRESSION (PAX global path): a sticky global `path`/`linkpath` override is refused ON ITS OWN -
    /// the following member's header name is SAFE, so the ONLY thing that can trip the vetter is the
    /// global override itself (host tar would ignore it and extract the safe header name; a different
    /// tar might honour it - we don't guess, we refuse the archive).
    #[test]
    fn rejects_pax_global_path_override() {
        let mut stream = Vec::new();
        let g = b"13 path=safe\n"; // "13" + " " + "path=safe\n"(10) = 13 bytes total
        stream.extend_from_slice(&hdr(b"pax_global", b'g', g.len() as u64, b""));
        stream.extend_from_slice(&data_block(g));
        stream.extend_from_slice(&hdr(b"usr/bin/app", b'0', 0, b"")); // SAFE header name
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        let err = vet_tar_stream(&mut r).unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("global"),
            "must be refused specifically for the global override, got: {msg}"
        );
    }

    /// REGRESSION (early zero-block): a member HIDDEN after a single stray zero block must still be
    /// vetted - we must not stop at the first zero block.
    #[test]
    fn rejects_member_hidden_after_a_zero_block() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"safe/file", b'0', 0, b""));
        stream.extend_from_slice(&[0u8; BLK]); // ONE stray zero block
        stream.extend_from_slice(&hdr(b"../../evil", b'0', 0, b"")); // hidden member after it
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        assert!(
            vet_tar_stream(&mut r).is_err(),
            "a member after a stray zero block must not slip past the vetter"
        );
    }

    /// An absolute hardlink target hardlinks a host inode into the image → always rejected.
    #[test]
    fn rejects_absolute_hardlink_target_raw() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"x link to y", b'1', 0, b"/etc/shadow"));
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        assert!(
            vet_tar_stream(&mut r).is_err(),
            "an absolute hardlink target must be refused (delimiter-in-name class stays dead)"
        );
    }

    /// REGRESSION (hardlink-through-symlink, host-inode escape): a hardlink whose TARGET descends an
    /// escaping symlink recorded earlier in the SAME layer (`a -> /etc`, then hardlink `b -> a/passwd`)
    /// resolves at extraction to host `/etc/passwd` and hardlinks that inode into the rootfs (read =
    /// host disclosure, write = host corruption). The vetter rejected an absolute/`..` hardlink target
    /// but not one that descends an escaping symlink - the same class the member-path check closes for
    /// symlinks, but via the hardlink's target.
    #[test]
    fn rejects_hardlink_through_an_escaping_symlink() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"a", b'2', 0, b"/etc")); // escaping symlink a -> /etc
        stream.extend_from_slice(&hdr(b"b", b'1', 0, b"a/passwd")); // hardlink b -> a/passwd (through a)
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        assert!(
            vet_tar_stream(&mut r).is_err(),
            "a hardlink descending an escaping symlink must be refused (host-inode escape)"
        );
    }

    /// REGRESSION (busybox images): alpine's `/bin/*` and `/usr/bin/*` are ABSOLUTE symlinks to
    /// `/bin/busybox`. The old guard blanket-rejected every escaping symlink target under non-GNU tar,
    /// so `kern box --image alpine` failed on EVERY BusyBox host (the shipped WSL distro, edge Pi/Alpine).
    /// A lone absolute symlink with nothing written through it must now PASS - on GNU tar AND BusyBox.
    #[test]
    fn accepts_absolute_symlinks_with_no_write_through() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"bin", b'5', 0, b"")); // dir
        stream.extend_from_slice(&hdr(b"bin/arch", b'2', 0, b"/bin/busybox")); // alpine applet symlink
        stream.extend_from_slice(&hdr(b"bin/sh", b'2', 0, b"/bin/busybox"));
        stream.extend_from_slice(&hdr(b"bin/busybox", b'0', 0, b"")); // the real binary
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        assert!(
            vet_tar_stream(&mut r).is_ok(),
            "absolute symlinks with no write-through must pass (the alpine regression)"
        );
    }

    /// AN IMAGE'S OWN `HEALTHCHECK` AND `StopSignal` ARE READ, and the shapes are the ones real
    /// images use. Docker runs the image's check whether or not a compose file mentions one, and
    /// `depends_on: {condition: service_healthy}` waits on exactly that; kern read neither, so such
    /// a service reported `HEALTH = "-"` forever.
    #[test]
    fn the_image_config_carries_its_healthcheck_and_stop_signal() {
        let c = parse_image_config(
            r#"{"config":{"Cmd":["nginx"],"StopSignal":"SIGQUIT","Healthcheck":{"Test":["CMD-SHELL","curl -f http://localhost/ || exit 1"],"Interval":30000000000,"Timeout":5000000000,"StartPeriod":2000000000,"Retries":3}}}"#,
        );
        assert_eq!(c.stop_signal.as_deref(), Some("SIGQUIT"));
        let h = c.healthcheck.expect("the image declares a healthcheck");
        assert_eq!(h.interval_ns, Some(30_000_000_000));
        assert_eq!(h.timeout_ns, Some(5_000_000_000));
        assert_eq!(h.start_period_ns, Some(2_000_000_000));
        assert_eq!(h.retries, Some(3));
        // `CMD-SHELL` is a shell string; the prefix is not part of the command.
        assert_eq!(
            h.probe(),
            Some(HealthTest::Shell(
                "curl -f http://localhost/ || exit 1".to_string()
            ))
        );

        // `CMD` IS AN ARGV AND STAYS ONE: it is exec'd, never joined and handed to a shell the
        // image may not have. Its `argv()` is the argv itself, with no `/bin/sh` in front.
        let c = parse_image_config(
            r#"{"config":{"Healthcheck":{"Test":["CMD","pg_isready","-U","postgres"]}}}"#,
        );
        let h = c.healthcheck.expect("declared");
        let p = h.probe().expect("an exec-form check");
        assert_eq!(
            p,
            HealthTest::Exec(vec![
                "pg_isready".to_string(),
                "-U".to_string(),
                "postgres".to_string()
            ])
        );
        assert_eq!(p.argv(), vec!["pg_isready", "-U", "postgres"]);
        // ... while the shell form carries its wrapper, at the one place that knows the form.
        assert_eq!(
            HealthTest::Shell("test -f /r".to_string()).argv(),
            vec!["/bin/sh", "-c", "test -f /r"]
        );
        // An argument WITH A SPACE survives the exec form; joining would have made it two.
        assert_eq!(
            HealthTest::Exec(vec!["prog".to_string(), "a b".to_string()]).argv(),
            vec!["prog", "a b"]
        );
        // Absent numbers stay absent rather than becoming zero, so the reader can fall back.
        assert_eq!((h.interval_ns, h.retries), (None, None));

        // `NONE` DISABLES a check a base image set. Reading it as a command would run `NONE` and
        // report the service unhealthy forever - the opposite of what the image asked for.
        let c = parse_image_config(r#"{"config":{"Healthcheck":{"Test":["NONE"]}}}"#);
        assert_eq!(c.healthcheck.expect("present but disabled").probe(), None);

        // An image with neither key must produce neither, or every image would appear to have one.
        let c = parse_image_config(r#"{"config":{"Cmd":["sh"]}}"#);
        assert!(c.healthcheck.is_none() && c.stop_signal.is_none());
        // A `Healthcheck` object with an empty `Test` is not a check: there is nothing to run.
        let c = parse_image_config(r#"{"config":{"Healthcheck":{"Interval":30000000000}}}"#);
        assert!(c.healthcheck.is_none());

        // THE NUMBERS ARE READ FROM THE HEALTHCHECK OBJECT, NOT FROM THE WHOLE BLOB. `Test` is a
        // distinctive key but `Interval`, `Timeout` and `Retries` are not, and a config carrying one
        // of those names elsewhere - a label, a vendor extension, an outer field - would otherwise
        // decide how often the service is probed. Here an outer `Interval` sits BEFORE the object
        // and must lose to the one inside it.
        let c = parse_image_config(
            r#"{"config":{"Interval":999000000000,"Retries":99,"Healthcheck":{"Test":["CMD","true"],"Interval":7000000000,"Retries":2}}}"#,
        );
        let h = c.healthcheck.expect("declared");
        assert_eq!(
            (h.interval_ns, h.retries),
            (Some(7_000_000_000), Some(2)),
            "the healthcheck's own numbers must win over identically-named fields outside it"
        );
    }

    /// `Volumes` keys become the image's volume paths: normalised (no trailing `/`), each once, and a
    /// path that is not absolute, climbs with `..`, is `/` itself, or carries a byte that would change
    /// its meaning in a `-v` spec (`:`) is dropped. The config comes off an untrusted registry.
    #[test]
    fn image_volumes_are_absolute_normalised_and_safe() {
        let c = parse_image_config(
            r#"{"config":{"Volumes":{"/var/lib/docker":{},"/data/":{},"/data":{},"rel":{},"/a/../etc":{},"/":{},"/x:y":{},"/ok/sub":{"nested":"/no"}},"Cmd":["x"]}}"#,
        );
        assert_eq!(c.volumes, vec!["/var/lib/docker", "/data", "/ok/sub"]);
        assert!(parse_image_config(r#"{"config":{"Cmd":["x"]}}"#)
            .volumes
            .is_empty());
        let many: Vec<String> = (0..40).map(|i| format!("\"/v{i}\":{{}}")).collect();
        let c = parse_image_config(&format!(
            r#"{{"config":{{"Volumes":{{{}}}}}}}"#,
            many.join(",")
        ));
        assert_eq!(c.volumes.len(), MAX_IMAGE_VOLUMES);
    }

    #[test]
    fn exposed_ports_parses_proto_dedups_and_skips_garbage() {
        // The pod port-collision warning reads this. tcp/udp both, insertion order, deduplicated.
        let c = parse_image_config(
            r#"{"config":{"ExposedPorts":{"80/tcp":{},"443/tcp":{},"53/udp":{},"80/tcp":{}},"Cmd":["nginx"]}}"#,
        );
        assert_eq!(c.exposed_ports, vec![(80, false), (443, false), (53, true)]);
        // Absent -> empty (the common no-EXPOSE image).
        assert!(parse_image_config(r#"{"config":{"Cmd":["x"]}}"#)
            .exposed_ports
            .is_empty());
        // A garbage key (no `/`, or a port past u16) is SKIPPED, never a panic - the config comes off
        // an untrusted registry.
        let bad = parse_image_config(
            r#"{"config":{"ExposedPorts":{"notaport":{},"70000/tcp":{},"22/tcp":{}}}}"#,
        );
        assert_eq!(bad.exposed_ports, vec![(22, false)]);
    }

    /// SECURITY (the real escape the guard exists for): a symlink whose target escapes the rootfs
    /// (`evil -> /etc`) FOLLOWED by a member that writes THROUGH it (`evil/passwd`) would make a
    /// symlink-following extractor write to `/etc/passwd` on the HOST. Must be refused. Also the
    /// FILE-OVER-SYMLINK variant: a regular file written straight ONTO the escaping symlink path.
    #[test]
    fn rejects_write_through_an_escaping_symlink() {
        // (target, follow-member) - follow descends OR lands on the symlink.
        let cases: &[(&str, &str)] = &[
            ("/etc", "evil/passwd"),       // absolute escape, descend
            ("../../../../etc", "evil/x"), // `..` escape, descend
            ("/etc/cron.d/x", "evil"),     // file written straight onto the escaping symlink
        ];
        for (target, follow) in cases {
            let mut stream = Vec::new();
            stream.extend_from_slice(&hdr(b"evil", b'2', 0, target.as_bytes()));
            stream.extend_from_slice(&hdr(follow.as_bytes(), b'0', 0, b""));
            stream.extend(end_marker());
            let mut r: &[u8] = &stream;
            let res = vet_tar_stream(&mut r);
            assert!(
                res.is_err(),
                "member through an escaping symlink must be refused (target={target}, follow={follow})"
            );
            assert!(
                format!("{:?}", res.unwrap_err()).contains("escaping symlink"),
                "the refusal must name the symlink escape"
            );
        }
    }

    /// SECURITY (audit findings - the subtle bypasses of a naive textual guard). Each of these would
    /// escape on a symlink-following extractor while a first-cut guard passed it. All must be refused.
    #[test]
    fn rejects_symlink_escape_bypasses() {
        // Helper: a symlink member sequence followed by a write, expected to be refused.
        let refuse = |members: &[(&[u8], u8, &[u8])]| {
            let mut stream = Vec::new();
            for (name, tf, link) in members {
                stream.extend_from_slice(&hdr(name, *tf, 0, link));
            }
            stream.extend(end_marker());
            let mut r: &[u8] = &stream;
            assert!(
                vet_tar_stream(&mut r).is_err(),
                "must refuse: {:?}",
                members
                    .iter()
                    .map(|(n, _, _)| String::from_utf8_lossy(n))
                    .collect::<Vec<_>>()
            );
        };
        // CHAIN: b -> a -> /etc, then write through b. `a` escapes (absolute); `b`'s target `a`
        // resolves onto the escaping `a` → `b` escapes too → `b/passwd` refused.
        refuse(&[
            (b"a", b'2', b"/etc"),
            (b"b", b'2', b"a"),
            (b"b/passwd", b'0', b""),
        ]);
        // NORMALIZATION: symlink `a`, write spelled `./a/passwd` / `a//passwd` / `a/./passwd`.
        refuse(&[(b"a", b'2', b"/etc"), (b"./a/passwd", b'0', b"")]);
        refuse(&[(b"a", b'2', b"/etc"), (b"a//passwd", b'0', b"")]);
        refuse(&[(b"a", b'2', b"/etc"), (b"a/./passwd", b'0', b"")]);
        // NORMALIZATION of the SYMLINK name: recorded via a `.`/`//`-spelled name, write plain.
        refuse(&[(b"x/./a", b'2', b"/etc"), (b"x/a/passwd", b'0', b"")]);
        refuse(&[(b"a//b", b'2', b"/etc"), (b"a/b/passwd", b'0', b"")]);
        // SET-CLEARING: a -> /etc, then a dir at `a` (must NOT un-guard), then a/passwd.
        refuse(&[
            (b"a", b'2', b"/etc"),
            (b"a", b'5', b""),
            (b"a/passwd", b'0', b""),
        ]);
        // A symlink UNDER an escaping symlink can't even be created.
        refuse(&[(b"a", b'2', b"/etc"), (b"a/b", b'2', b"whatever")]);
    }

    /// A symlink with a SAFE (in-rootfs) target is NOT escaping, so writing through it stays inside
    /// staging - allowed. A deeper member that does NOT descend an escaping symlink is fine too. And a
    /// CHAIN of safe symlinks (c -> d -> real) stays allowed.
    #[test]
    fn safe_symlink_traversal_and_sibling_writes_pass() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"data", b'2', 0, b"real")); // relative, in-rootfs target
        stream.extend_from_slice(&hdr(b"data/file", b'0', 0, b"")); // writes through a SAFE symlink - ok
        stream.extend_from_slice(&hdr(b"d", b'2', 0, b"real2")); // safe
        stream.extend_from_slice(&hdr(b"c", b'2', 0, b"d")); // safe chain c -> d -> real2
        stream.extend_from_slice(&hdr(b"c/x", b'0', 0, b"")); // through a safe chain - ok
        stream.extend_from_slice(&hdr(b"lib", b'2', 0, b"/usr/lib")); // escaping symlink…
        stream.extend_from_slice(&hdr(b"libexec/tool", b'0', 0, b"")); // …but this does NOT descend it
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        assert!(
            vet_tar_stream(&mut r).is_ok(),
            "safe-symlink traversal, safe chains, and non-descending writes must pass"
        );
    }

    /// A plain, well-formed member stream is accepted.
    #[test]
    fn accepts_a_clean_raw_stream() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr(b"usr/bin/app", b'0', 5, b""));
        stream.extend_from_slice(&data_block(b"hello"));
        stream.extend_from_slice(&hdr(b"etc/ssl/cert.pem", b'2', 0, b"/etc/ssl/real.pem"));
        stream.extend(end_marker());
        let mut r: &[u8] = &stream;
        assert!(
            vet_tar_stream(&mut r).is_ok(),
            "a normal member stream (incl. an absolute symlink target) should pass"
        );
    }

    /// A normal, well-formed layer passes the check.
    #[test]
    fn accepts_a_normal_layer() {
        if !have_tar() {
            eprintln!("skip: no tar");
            return;
        }
        let dir = std::env::temp_dir().join(format!("kern-oci-ok-{}", std::process::id()));
        let payload = dir.join("payload/sub");
        std::fs::create_dir_all(&payload).unwrap();
        std::fs::write(payload.join("file"), b"hello").unwrap();
        let good = dir.join("good.tar.gz");
        let ok = Command::new("tar")
            .args([
                "-czf",
                good.to_str().unwrap(),
                "-C",
                dir.join("payload").to_str().unwrap(),
                ".",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            assert!(
                check_layer_safe(&good, Compression::Gzip).is_ok(),
                "a normal layer should pass"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod label_tests {
    use super::labels_after;

    /// AN IMAGE'S LABELS ARE READ, and they were dropped on both paths that produce an image.
    ///
    /// `docker images --filter label=` cannot answer for an image whose labels were thrown away, and
    /// `org.opencontainers.image.*` is where a build records its source commit and its version. The
    /// pull path did not parse them and the build path discarded them at the parser with a comment
    /// saying so, so the cache held images about which one true question could not be asked.
    #[test]
    fn labels_are_read_from_the_config_and_only_from_the_labels_object() {
        // The ordinary shape, in the order the config lists them.
        let cfg = r#"{"Cmd":["nginx"],"Labels":{"maintainer":"NGINX Docker Maintainers","org.opencontainers.image.version":"1.27"}}"#;
        assert_eq!(
            labels_after(cfg),
            [
                "maintainer=NGINX Docker Maintainers",
                "org.opencontainers.image.version=1.27"
            ]
        );

        // SCOPED TO THE OBJECT, which is the property that stops an unrelated field becoming a
        // label: `Env` is a sibling and its strings must not be paired into this list.
        let sibling = r#"{"Env":["PATH=/usr/bin","TZ=UTC"],"Labels":{"a":"1"},"User":"root"}"#;
        assert_eq!(labels_after(sibling), ["a=1"]);

        // Absent, empty, and a value carrying JSON escapes (Go escapes `<`, `>` and `&` by default,
        // which is exactly how a maintainer's email address arrives).
        assert!(labels_after(r#"{"Cmd":["sh"]}"#).is_empty());
        assert!(labels_after(r#"{"Labels":{}}"#).is_empty());
        assert_eq!(
            labels_after(r#"{"Labels":{"maintainer":"a <b@c>"}}"#),
            ["maintainer=a <b@c>"]
        );

        // A KEY WITH NO VALUE IS DROPPED, not paired with the next key's value - the failure mode of
        // reading a flat map as a flat list of strings, and the one that would silently mislabel
        // every image after a truncated one.
        assert_eq!(labels_after(r#"{"Labels":{"a":"1","b"}}"#), ["a=1"]);
        // An empty key is not a label.
        assert_eq!(labels_after(r#"{"Labels":{"":"1","b":"2"}}"#), ["b=2"]);
    }
}

#[cfg(test)]
mod salvage_tests {
    use super::*;

    /// Only kern's own layer blob names carry a digest, and only a full sha256 is believed: anything
    /// else in an image directory (a rootfs file named like one, a truncated name) keeps nothing.
    #[test]
    fn a_layer_blob_name_yields_its_digest_and_nothing_else_does() {
        let hex = "09675ba1127c055a5b7b417945af6b9d26d46572a499ab40028ecd624b950544";
        assert_eq!(
            layer_blob_digest(&format!(".kern-layer-8-sha256_{hex}.tar.gz")),
            Some(format!("sha256:{hex}"))
        );
        assert_eq!(layer_blob_digest(".kern-image-config.json"), None);
        assert_eq!(
            layer_blob_digest(&format!(".kern-layer-8-sha256_{}.tar.gz", &hex[..63])),
            None
        );
        assert_eq!(
            layer_blob_digest(&format!(".kern-layer-8-sha512_{hex}.tar.gz")),
            None
        );
        assert_eq!(
            layer_blob_digest(&format!("kern-layer-8-sha256_{hex}.tar.gz")),
            None
        );
        assert_eq!(
            layer_blob_digest(&format!(".kern-layer-8-sha256_{hex}.tar")),
            None
        );
    }

    /// A blob that matches its name is moved; one cut off part-way stays behind to be cleared.
    #[test]
    fn salvage_moves_what_verifies_and_leaves_a_partial_blob() {
        let d = std::env::temp_dir().join(format!("kern-salvage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (dir, keep) = (d.join("img"), d.join("keep"));
        std::fs::create_dir_all(&dir).unwrap();
        let body = b"a whole layer";
        let out = Command::new("sha256sum")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                use std::io::Write;
                if let Some(mut i) = c.stdin.take() {
                    let _ = i.write_all(body);
                }
                c.wait_with_output()
            })
            .unwrap();
        let hex = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string();
        let whole = format!(".kern-layer-0-sha256_{hex}.tar.gz");
        let partial = format!(".kern-layer-1-sha256_{hex}.tar.gz");
        std::fs::write(dir.join(&whole), body).unwrap();
        std::fs::write(dir.join(&partial), &body[..4]).unwrap();
        std::fs::write(dir.join("etc-file"), b"rootfs content").unwrap();
        let (n, bytes) = salvage_layer_blobs(&dir, &keep);
        assert_eq!((n, bytes), (1, body.len() as u64));
        assert!(keep.join(&whole).exists());
        assert!(dir.join(&partial).exists() && !keep.join(&partial).exists());
        assert!(dir.join("etc-file").exists() && !keep.join("etc-file").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod resilient_download_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// ⛔ A TRANSFER THAT BREAKS IS CONTINUED, NOT LOST. The first connection sends half the body and
    /// closes (curl exit 18, a body cut short); the second must ask for the rest with a `Range`
    /// header, and the file must come out whole. MEASURED in the field: a 5 GB pull died at its last
    /// layer on an HTTP/2 stream reset and lost the whole image.
    #[test]
    fn a_broken_blob_transfer_is_continued_from_where_it_stopped() {
        let body: Vec<u8> = (0..200_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let total = body.len();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let ranges = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (h2, r2, b2) = (hits.clone(), ranges.clone(), body.clone());
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let mut s = s;
                let n = h2.fetch_add(1, Ordering::SeqCst);
                let mut req = vec![0u8; 8192];
                let got = s.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..got]).to_string();
                let range = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Range: bytes="))
                    .map(|r| r.trim_end_matches('-').trim().to_string());
                if let Ok(mut r) = r2.lock() {
                    r.push(range.clone().unwrap_or_default());
                }
                if n == 0 {
                    let _ = s.write_all(
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n\r\n").as_bytes(),
                    );
                    let _ = s.write_all(&b2[..total / 2]);
                    continue; // dropped: the connection closes here
                }
                let from: usize = range.and_then(|r| r.parse().ok()).unwrap_or(0);
                let head = if from > 0 {
                    format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{}/{total}\r\nContent-Length: {}\r\n\r\n",
                        total - 1,
                        total - from
                    )
                } else {
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n\r\n")
                };
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&b2[from..]);
            }
        });
        let tmp = std::env::temp_dir().join(format!("kern-resume-{}.blob", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let url = format!("http://127.0.0.1:{port}/v2/x/blobs/sha256:00");
        // No curl-level retry here: the continuation under test is kern's own.
        let guard = ["--speed-limit", "1024", "--speed-time", "5"];
        let r = curl_download_resilient_with(
            &url,
            tmp.to_str().unwrap(),
            &Auth::None,
            "test",
            &guard,
            0,
            &|| Ok(Auth::None),
        );
        let got = std::fs::read(&tmp).unwrap_or_default();
        let _ = std::fs::remove_file(&tmp);
        let seen = ranges.lock().map(|r| r.clone()).unwrap_or_default();
        assert!(r.is_ok(), "the broken transfer was not completed: {r:?}");
        assert_eq!(got.len(), total, "the file is not whole");
        assert!(got == body, "the continued file is not the body");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "ranges asked: {seen:?}");
        assert_eq!(
            seen.get(1).map(String::as_str),
            Some((total / 2).to_string().as_str())
        );
    }

    /// ⛔ A TOKEN THAT EXPIRED MID-PULL IS RENEWED AND THE BLOB CONTINUES. The server refuses the
    /// old token with 401 and serves the new one; exactly one renewal, and the file is whole.
    /// MEASURED in the field: Docker Hub's five-minute token ran out thirteen minutes into a
    /// multi-GB pull and kern gave up on the image.
    #[test]
    fn an_expired_token_is_renewed_and_the_blob_completes() {
        let body = b"the whole blob".to_vec();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let b2 = body.clone();
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let mut s = s;
                let mut req = vec![0u8; 8192];
                let got = s.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..got]).to_string();
                if text.contains("Authorization: Bearer fresh") {
                    let _ = s.write_all(
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", b2.len())
                            .as_bytes(),
                    );
                    let _ = s.write_all(&b2);
                } else {
                    let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });
        let tmp = std::env::temp_dir().join(format!("kern-reauth-{}.blob", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let url = format!("http://127.0.0.1:{port}/v2/x/blobs/sha256:00");
        let renewals = AtomicUsize::new(0);
        let reauth = || {
            renewals.fetch_add(1, Ordering::SeqCst);
            Ok(Auth::Bearer("fresh".into()))
        };
        let r = curl_download_resilient_with(
            &url,
            tmp.to_str().unwrap(),
            &Auth::Bearer("expired".into()),
            "test",
            &[],
            0,
            &reauth,
        );
        let got = std::fs::read(&tmp).unwrap_or_default();
        let _ = std::fs::remove_file(&tmp);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(got, body);
        assert_eq!(renewals.load(Ordering::SeqCst), 1);
    }

    /// An HTTP error is an answer, and asking again gets the same one: no retry, no wait.
    #[test]
    fn an_http_error_is_not_retried() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let h2 = hits.clone();
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let mut s = s;
                h2.fetch_add(1, Ordering::SeqCst);
                let mut req = [0u8; 4096];
                let _ = s.read(&mut req);
                let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let tmp = std::env::temp_dir().join(format!("kern-404-{}.blob", std::process::id()));
        let url = format!("http://127.0.0.1:{port}/v2/x/blobs/sha256:00");
        let r = curl_download_resilient_with(
            &url,
            tmp.to_str().unwrap(),
            &Auth::None,
            "test",
            &[],
            0,
            &|| Ok(Auth::None),
        );
        let _ = std::fs::remove_file(&tmp);
        // CURL'S OWN SENTENCE IS IN THE ERROR, which is what capturing its stderr bought: inherited,
        // it reached the terminal on its own line, a 401 a new token answered included.
        let msg = format!("{:?}", r.as_ref().err());
        assert!(msg.contains("404"), "{msg}");
        assert!(r.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod verified_memory_tests {
    use super::*;

    fn digest_of(bytes: &[u8]) -> String {
        let mut child = Command::new("sha256sum")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("sha256sum");
        use std::io::Write;
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(bytes)
            .expect("write");
        let out = child.wait_with_output().expect("wait");
        let hex = String::from_utf8_lossy(&out.stdout);
        format!(
            "sha256:{}",
            hex.split_whitespace().next().unwrap_or_default()
        )
    }

    /// ⛔ AN IMAGE'S FILE CAPABILITY IS KEPT IN THE CACHE AND DROPPED FROM A `--dest` TREE, as its
    /// setuid bits are. The fixture is made the way an image carries one: a file given `cap_setuid=ep`
    /// in a user namespace, archived by GNU tar with `--xattrs` (a `SCHILY.xattr.security.capability`
    /// record). Through the whole layer path (verify, filter, vet, extract, merge) the cache's copy
    /// holds the attribute and the `--dest` copy does not.
    #[test]
    fn a_layer_keeps_its_file_capability_in_the_cache_and_not_in_a_dest_tree() {
        let dir = std::env::temp_dir().join(format!("kern-ut-fcap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("dir");
        std::fs::write(dir.join("src/nu"), b"#!/bin/sh\n").expect("write");
        // v2 `cap_setuid=ep`: magic 0x02000001 (revision 2, effective), permitted bit 7.
        let script = format!(
            "python3 -c \"import os; os.setxattr('{src}/nu', 'security.capability', \
             bytes.fromhex('0100000280000000000000000000000000000000'))\" && \
             tar --xattrs --xattrs-include=security.capability --format=posix --owner=0 \
             --group=0 --numeric-owner -C {src} -cf {dir}/layer.tar nu",
            src = dir.join("src").display(),
            dir = dir.display()
        );
        let made = Command::new("unshare")
            .args(["-r", "sh", "-c", &script])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !made || !tar_takes_xattrs() {
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!(
                "SKIP: no user namespace, python3 or GNU tar with xattrs to build the fixture"
            );
            return;
        }
        let tar = std::fs::read(dir.join("layer.tar")).expect("read");
        let digest = digest_of(&tar);
        let has_cap = |p: &std::path::Path| {
            use std::os::unix::ffi::OsStrExt;
            let c = std::ffi::CString::new(p.as_os_str().as_bytes()).expect("path");
            unsafe {
                libc::lgetxattr(
                    c.as_ptr(),
                    c"security.capability".as_ptr(),
                    std::ptr::null_mut(),
                    0,
                ) > 0
            }
        };
        let run = |setuid: SetuidBits, name: &str| {
            let blob = dir.join(format!("{name}.blob"));
            std::fs::write(&blob, &tar).expect("blob");
            let dest = dir.join(name);
            std::fs::create_dir_all(&dest).expect("dest");
            process_layer(&blob, &digest, &dest, 1, 1, setuid).map(|()| has_cap(&dest.join("nu")))
        };
        // IN A SINGLE-THREADED CHILD: the test harness runs threads, and `unpack_as_root` then
        // extracts without a namespace (it must not fork a threaded process), where no capability
        // can be written. A pull runs single-threaded and maps one.
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe");
        let child = unsafe { libc::fork() };
        if child == 0 {
            let one = |v: Result<bool, OciError>| match v {
                Ok(true) => b'y',
                Ok(false) => b'n',
                Err(_) => b'e',
            };
            let got = [
                one(run(SetuidBits::Keep, "cache")),
                one(run(SetuidBits::Strip, "dest")),
            ];
            unsafe {
                libc::write(fds[1], got.as_ptr().cast(), got.len());
                libc::_exit(0)
            };
        }
        unsafe { libc::close(fds[1]) };
        let mut got = [0u8; 2];
        let n = unsafe { libc::read(fds[0], got.as_mut_ptr().cast(), got.len()) };
        unsafe {
            libc::close(fds[0]);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(n, 2, "the child said nothing");
        assert_eq!(got[0], b'y', "the cache lost the file capability: {got:?}");
        assert_eq!(
            got[1], b'n',
            "a --dest tree kept the file capability: {got:?}"
        );
    }

    /// ⛔ THE MEMORY NEVER VOUCHES FOR A CHANGED FILE. A blob proven once is not hashed again while it
    /// is the same file; overwritten in place (another size) or replaced by a rename (another inode),
    /// it is hashed again and the old digest refused.
    #[test]
    fn a_verified_blob_is_trusted_only_while_it_is_the_same_file() {
        let dir = std::env::temp_dir().join(format!("kern-ut-verified-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let blob = dir.join("blob");
        std::fs::write(&blob, b"layer bytes A").expect("write");
        let good = digest_of(b"layer bytes A");
        let first = verify_digest(&blob, &good).is_ok();
        let again = verify_digest(&blob, &good).is_ok();
        std::fs::write(&blob, b"layer bytes A, then tampered").expect("rewrite");
        let after_rewrite = verify_digest(&blob, &good).is_err();
        let other = dir.join("other");
        std::fs::write(&other, b"layer bytes B").expect("write");
        std::fs::rename(&other, &blob).expect("rename");
        let after_rename = verify_digest(&blob, &good).is_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(first && again, "a good blob was refused");
        assert!(
            after_rewrite,
            "a blob rewritten in place passed on the old digest"
        );
        assert!(
            after_rename,
            "a blob replaced by a rename passed on the old digest"
        );
    }
}

#[cfg(test)]
mod setuid_bits_tests {
    use super::*;

    /// The mode of the first member of a plain tar, read from its header.
    fn first_mode(tar: &[u8]) -> u64 {
        tar_num(&tar[100..108]).unwrap_or(0)
    }

    /// ⛔ THE CACHE KEEPS AN IMAGE'S SETUID BIT AND `--dest` CLEARS IT. The cache kept nothing, so an
    /// image's `sudo` could never raise in a box (MEASURED on ComfyUI-Nvidia-Docker); a `--dest` tree
    /// may be anywhere, where a setuid-root file pulled by root is a way to host root.
    #[test]
    fn the_filter_keeps_setuid_for_the_cache_and_strips_it_for_a_dest_tree() {
        let dir = std::env::temp_dir().join(format!("kern-ut-suidbits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("root")).expect("dir");
        std::fs::write(dir.join("root/sudo"), b"#!/bin/sh\n").expect("write");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("root/sudo"),
                std::fs::Permissions::from_mode(0o4755),
            )
            .expect("chmod");
        }
        // `--format=gnu`: the first member must be the file. A `tar` whose default is POSIX puts a
        // pax header first (mode 0644), and this test then read that header's mode: MEASURED on
        // openSUSE Leap 16, `kept` came back 0o644. The filter passes pax headers through; the
        // fixture is what had to be pinned.
        let made = Command::new("tar")
            .args([
                "--format=gnu",
                "--owner=0",
                "--group=0",
                "--numeric-owner",
                "-C",
            ])
            .arg(dir.join("root"))
            .arg("-cf")
            .arg(dir.join("layer.tar"))
            .arg("sudo")
            .status()
            .is_ok_and(|s| s.success());
        assert!(made, "tar");
        let tar = std::fs::read(dir.join("layer.tar")).expect("read");
        let run = |setuid: SetuidBits| {
            let mut out = Vec::new();
            strip_device_members_capped(&mut &tar[..], &mut out, MAX_LAYER_BYTES, setuid)
                .expect("filter");
            first_mode(&out)
        };
        let kept = run(SetuidBits::Keep);
        let stripped = run(SetuidBits::Strip);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(kept & 0o7777, 0o4755, "the cache lost the setuid bit");
        assert_eq!(
            stripped & 0o7777,
            0o0755,
            "a --dest tree kept the setuid bit"
        );
    }
}

#[cfg(test)]
mod export_tests {
    use super::*;

    /// A capability goes out as an image carries it: v2 as it is, v3 of the box's root rewritten as v2,
    /// v3 of another root dropped (it is not the image's), anything malformed dropped.
    #[test]
    fn a_capability_is_exported_as_v2_and_only_the_boxs() {
        let v2: Vec<u8> = [1u8, 0, 0, 2, 0x80, 0, 0, 0]
            .into_iter()
            .chain([0u8; 12])
            .collect();
        let v3 = |root: u32| -> Vec<u8> {
            let mut v = v2.clone();
            v[3] = 3;
            v.extend_from_slice(&root.to_le_bytes());
            v
        };
        assert_eq!(capability_for_export(&v2, 1000), Some(v2.clone()));
        assert_eq!(capability_for_export(&v3(1000), 1000), Some(v2.clone()));
        assert_eq!(capability_for_export(&v3(1001), 1000), None);
        assert_eq!(capability_for_export(&v2[..19], 1000), None);
        assert_eq!(capability_for_export(&[], 1000), None);
        // The record is a PAX `x` member whose length prefix counts itself.
        let (h, data) = pax_capability_record(&v2);
        assert_eq!(h[156], b'x');
        let size = tar_num(&h[124..136]).unwrap_or(0) as usize;
        let rec = &data[..size];
        let len: usize =
            std::str::from_utf8(&rec[..rec.iter().position(|&b| b == b' ').unwrap_or(0)])
                .ok()
                .and_then(|t| t.parse().ok())
                .unwrap_or(0);
        assert_eq!(len, size, "the length prefix must count the whole record");
        assert_eq!(data.len() % TAR_BLOCK, 0);
    }

    /// ⛔ EXPORT CARRIES A FILE CAPABILITY, AND ONLY WHERE THERE IS ONE. A tree with one file given
    /// `cap_setuid=ep` (in a user namespace, as the cache holds it: v3 of the caller) and one without:
    /// one record, v2, before the first; the export of the same tree twice is the same bytes (what
    /// `tar --xattrs` would not give, see `normalize_for_export`).
    #[test]
    fn export_carries_a_file_capability_as_v2_and_stays_byte_stable() {
        let dir = std::env::temp_dir().join(format!("kern-ut-export-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("t")).expect("dir");
        std::fs::write(dir.join("t/nu"), b"x").expect("nu");
        std::fs::write(dir.join("t/plain"), b"y").expect("plain");
        let script = format!(
            "import os; os.setxattr('{}', 'security.capability', \
             bytes.fromhex('0100000280000000000000000000000000000000'))",
            dir.join("t/nu").display()
        );
        let made = Command::new("unshare")
            .args(["-r", "python3", "-c", &script])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !made {
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("SKIP: no user namespace or python3 to give the fixture a capability");
            return;
        }
        let export = |out: &str| {
            // SAFETY: geteuid/getegid cannot fail.
            let ids = ExportIds::shifted(
                unsafe { libc::geteuid() } as u64,
                unsafe { libc::getegid() } as u64,
                None,
            );
            crate::archive::tar_rootfs_as_the_box_sees_it(&dir.join("t"), &dir.join(out), &ids)
                .expect("export");
            std::fs::read(dir.join(out)).expect("read")
        };
        let a = export("a.tar");
        let b = export("b.tar");
        let _ = std::fs::remove_dir_all(&dir);
        let key = b"SCHILY.xattr.security.capability=";
        let at: Vec<usize> = a
            .windows(key.len())
            .enumerate()
            .filter(|(_, w)| *w == key)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            at.len(),
            1,
            "one capability record, for the one file that has one"
        );
        let value = &a[at[0] + key.len()..at[0] + key.len() + 21];
        assert_eq!(
            value,
            &[1u8, 0, 0, 2, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'\n'][..],
            "a v2 capability, cap_setuid effective"
        );
        assert_eq!(a, b, "the same tree must export to the same bytes");
    }

    /// ⛔ EXPORT WRITES THE BOX'S OWNERS AND FORGES NO SETUID. Seen from outside the namespace (the
    /// caller 1000 is the box's root, 100000.. its other ids): the caller's file comes out 0:0, a file
    /// of the box's user 1000 (100999 on disk) comes out 1000:1000 with its setuid bit, as docker keeps
    /// it; an owner outside the map comes out as the overflow id and loses the bit, as does a group
    /// outside it its setgid bit. Inside the namespace the ids are the box's already.
    #[test]
    fn export_writes_the_boxs_owners_and_forges_no_setuid() {
        let dir = std::env::temp_dir().join(format!("kern-ut-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("t")).expect("dir");
        for f in ["mine", "user", "stranger", "grp"] {
            std::fs::write(dir.join("t").join(f), b"x").expect("write");
        }
        let tar_one = |name: &str, mode: &str, owner: &str, group: &str| {
            Command::new("tar")
                .args([
                    "--numeric-owner",
                    "--owner",
                    owner,
                    "--group",
                    group,
                    "--mode",
                    mode,
                    "-C",
                ])
                .arg(dir.join("t"))
                .arg("-rf")
                .arg(dir.join("in.tar"))
                .arg(name)
                .status()
                .is_ok_and(|s| s.success())
        };
        let made = tar_one("mine", "4755", "1000", "1000")
            && tar_one("user", "4755", "100999", "100999")
            && tar_one("stranger", "4755", "1999", "1000")
            && tar_one("grp", "2755", "1000", "1999");
        assert!(made, "GNU tar is needed to build the fixture");
        let input = std::fs::read(dir.join("in.tar")).expect("read");
        let _ = std::fs::remove_dir_all(&dir);
        let export = |ids: &ExportIds| {
            let mut out = Vec::new();
            normalize_for_export(&mut &input[..], &mut out, ids, None).expect("export");
            let mut seen = Vec::new();
            let mut off = 0;
            while off + TAR_BLOCK <= out.len() && out[off..off + TAR_BLOCK].iter().any(|&b| b != 0)
            {
                let h = &out[off..off + TAR_BLOCK];
                let name = tar_field(&h[0..100]);
                let mode = tar_num(&h[100..108]).unwrap_or(0) & 0o7777;
                let owner = (tar_num(&h[108..116]), tar_num(&h[116..124]));
                let size = tar_num(&h[124..136]).unwrap_or(0);
                seen.push((name, mode, owner));
                off += TAR_BLOCK + (size.div_ceil(TAR_BLOCK as u64) * TAR_BLOCK as u64) as usize;
            }
            seen
        };
        let outside = export(&ExportIds::shifted(
            1000,
            1000,
            Some((100000, 65536, 100000, 65536)),
        ));
        type Member = (String, u64, (Option<u64>, Option<u64>));
        let find = |seen: &[Member], n: &str| {
            seen.iter()
                .find(|(name, _, _)| name == n)
                .map(|e| (e.1, e.2))
        };
        let o = OVERFLOW_ID;
        assert_eq!(
            find(&outside, "mine"),
            Some((0o4755, (Some(0), Some(0)))),
            "{outside:?}"
        );
        assert_eq!(
            find(&outside, "user"),
            Some((0o4755, (Some(1000), Some(1000)))),
            "the box's user lost its own file or its setuid: {outside:?}"
        );
        assert_eq!(
            find(&outside, "stranger"),
            Some((0o0755, (Some(o), Some(0)))),
            "an owner outside the map kept its setuid: {outside:?}"
        );
        assert_eq!(
            find(&outside, "grp"),
            Some((0o0755, (Some(0), Some(o)))),
            "a group outside the map kept its setgid: {outside:?}"
        );
        let inside = export(&ExportIds::IDENTITY);
        assert_eq!(
            find(&inside, "mine"),
            Some((0o4755, (Some(1000), Some(1000)))),
            "inside the namespace an id is the box's already: {inside:?}"
        );
        assert_eq!(
            find(&inside, "user"),
            Some((0o4755, (Some(100999), Some(100999))))
        );
    }

    /// The map itself: root, the first and last id of the range, one past it, and none at all.
    #[test]
    fn an_id_shift_maps_root_and_the_range_and_nothing_else() {
        let s = IdShift {
            root: 1000,
            sub: 100000,
            count: 65536,
        };
        assert_eq!(s.to_box(1000), Some(0));
        assert_eq!(s.to_box(100000), Some(1));
        assert_eq!(s.to_box(165535), Some(65536));
        assert_eq!(s.to_box(165536), None);
        assert_eq!(s.to_box(0), None);
        assert_eq!(s.to_box(99999), None);
        let none = ExportIds::shifted(1000, 1000, None);
        assert_eq!(none.uid.to_box(1000), Some(0));
        assert_eq!(none.uid.to_box(1), None);
        assert_eq!(ExportIds::IDENTITY.uid.to_box(0), Some(0));
        assert_eq!(ExportIds::IDENTITY.uid.to_box(u64::MAX), Some(u64::MAX));
    }
}

#[cfg(test)]
mod ranged_tests {
    use super::{download_ranged, layer_sizes, ranged_plan, RANGED_MAX_PARTS, RANGED_MIN_BYTES};
    use std::io::{Read, Write};

    /// The plan covers every byte once and in order, and asks for neither one connection nor more
    /// than the cap.
    #[test]
    fn a_ranged_plan_covers_the_blob_exactly() {
        assert!(ranged_plan(RANGED_MIN_BYTES - 1).is_empty());
        for size in [
            RANGED_MIN_BYTES,
            RANGED_MIN_BYTES + 7,
            3_249_000_001,
            8_000_000_000,
        ] {
            let plan = ranged_plan(size);
            assert!(
                plan.len() >= 2 && plan.len() as u64 <= RANGED_MAX_PARTS,
                "{size}: {plan:?}"
            );
            assert_eq!(plan.first().map(|p| p.0), Some(0));
            assert_eq!(plan.last().map(|p| p.1), Some(size - 1));
            for w in plan.windows(2) {
                assert_eq!(
                    w[0].1 + 1,
                    w[1].0,
                    "{size}: a gap or an overlap in {plan:?}"
                );
            }
            assert_eq!(plan.iter().map(|(a, b)| b - a + 1).sum::<u64>(), size);
        }
    }

    #[test]
    fn the_layer_sizes_come_from_the_manifest() {
        let m = r#"{"schemaVersion":2,"config":{"digest":"sha256:cc","size":9},"layers":[
            {"mediaType":"x","digest":"sha256:aa","size":30000000},
            {"mediaType":"x","size":3249000001,"digest":"sha256:bb"}]}"#;
        assert_eq!(
            layer_sizes(m),
            vec![
                ("sha256:aa".to_string(), 30_000_000),
                ("sha256:bb".to_string(), 3_249_000_001)
            ]
        );
    }

    /// A loopback server for one blob: `honour` answers a range with 206 and the slice; otherwise
    /// it sends 200 and the whole blob, as a server that ignores `Range` does.
    fn serve(blob: Vec<u8>, honour: bool) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let blob = std::sync::Arc::new(blob);
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let blob = blob.clone();
                std::thread::spawn(move || {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&req).to_lowercase();
                    let range = text
                        .lines()
                        .find_map(|l| l.strip_prefix("range: bytes="))
                        .and_then(|r| {
                            let (a, b) = r.trim().split_once('-')?;
                            Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
                        });
                    // `Bearer old` is an expired token for the ranges (the one-byte probe passes).
                    let expired = text.contains("authorization: bearer old");
                    let (head, body) = match range {
                        Some((a, b)) if expired && b > a => (
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                            Vec::new(),
                        ),
                        Some((a, b)) if honour && b < blob.len() => (
                            format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {a}-{b}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                blob.len(),
                                b - a + 1
                            ),
                            blob[a..=b].to_vec(),
                        ),
                        _ => (
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", blob.len()),
                            blob.to_vec(),
                        ),
                    };
                    let _ = s.write_all(head.as_bytes());
                    let _ = s.write_all(&body);
                });
            }
        });
        (port, asked)
    }

    /// The digest the way the crate itself computes it, with `sha256sum`.
    ///
    /// ONE FILE PER CALL: the name used to be `<pid>-<len>`, so two tests hashing blobs of the same
    /// length in parallel shared it, one removed it under the other's `sha256sum`, and the empty
    /// output panicked (seen once in a full run as the unprivileged user, never alone).
    fn digest_of(b: &[u8]) -> String {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let k = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let f = std::env::temp_dir().join(format!(
            "kern-ranged-digest-{}-{}-{k}",
            std::process::id(),
            b.len()
        ));
        std::fs::write(&f, b).unwrap();
        let out = std::process::Command::new("sha256sum")
            .arg(&f)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&f);
        let hex = String::from_utf8_lossy(&out.stdout);
        format!("sha256:{}", hex.split_whitespace().next().unwrap())
    }

    fn work(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kern-ranged-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn leftovers(d: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    }

    /// Four ranges at once from a server that honours them join into the blob, byte for byte.
    #[test]
    fn a_blob_fetched_in_ranges_is_the_blob() {
        let blob: Vec<u8> = (0..1_000_003u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        let (port, _) = serve(blob.clone(), true);
        let d = work("ok");
        let tmp = d.join("layer.tar.gz");
        let plan = vec![
            (0, 249_999),
            (250_000, 499_999),
            (500_000, 749_999),
            (750_000, 1_000_002),
        ];
        let url = format!("http://127.0.0.1:{port}/v2/x/blobs/b");
        assert!(download_ranged(
            &url,
            &tmp,
            &digest_of(&blob),
            &plan,
            &|| None
        ));
        assert_eq!(std::fs::read(&tmp).unwrap(), blob);
        assert_eq!(
            leftovers(&d),
            vec!["layer.tar.gz".to_string()],
            "parts left behind"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A range refused 401 because the token expired is asked again with a NEW one: the header is
    /// fetched again for the retry, not reused.
    #[test]
    fn a_range_refused_for_an_expired_token_is_retried_with_a_new_one() {
        let blob: Vec<u8> = (0..400_000u32).map(|i| (i % 251) as u8).collect();
        let (port, _) = serve(blob.clone(), true);
        let d = work("expired");
        let tmp = d.join("layer.tar.gz");
        let url = format!("http://127.0.0.1:{port}/v2/x/blobs/b");
        let calls = std::cell::Cell::new(0);
        let header = || {
            calls.set(calls.get() + 1);
            Some(
                if calls.get() == 1 {
                    "Authorization: Bearer old"
                } else {
                    "Authorization: Bearer new"
                }
                .to_string(),
            )
        };
        let plan = [(0, 199_999), (200_000, 399_999)];
        assert!(download_ranged(
            &url,
            &tmp,
            &digest_of(&blob),
            &plan,
            &header
        ));
        assert_eq!(std::fs::read(&tmp).unwrap(), blob);
        assert_eq!(calls.get(), 2, "the retry did not ask for a new token");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A server that ignores `Range` is caught by the one-byte probe, and nothing is written.
    #[test]
    fn a_server_that_ignores_ranges_is_not_asked_again() {
        let blob = vec![7u8; 400_000];
        let (port, asked) = serve(blob.clone(), false);
        let d = work("norange");
        let tmp = d.join("layer.tar.gz");
        let url = format!("http://127.0.0.1:{port}/v2/x/blobs/b");
        assert!(!download_ranged(
            &url,
            &tmp,
            &digest_of(&blob),
            &[(0, 199_999), (200_000, 399_999)],
            &|| None
        ));
        assert!(leftovers(&d).is_empty(), "{:?}", leftovers(&d));
        // ONE request, the probe: the ranges were never asked for.
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Ranges that join into something else are not the blob: refused, and nothing is left.
    #[test]
    fn a_joined_blob_that_does_not_verify_is_removed() {
        let blob = vec![1u8; 300_000];
        let (port, _) = serve(blob, true);
        let d = work("bad");
        let tmp = d.join("layer.tar.gz");
        let url = format!("http://127.0.0.1:{port}/v2/x/blobs/b");
        let other = digest_of(&[2u8; 300_000]);
        assert!(!download_ranged(
            &url,
            &tmp,
            &other,
            &[(0, 149_999), (150_000, 299_999)],
            &|| None
        ));
        assert!(
            leftovers(&d).iter().all(|n| !n.contains("part")),
            "parts left: {:?}",
            leftovers(&d)
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
