//! Local image archive - `kern save` / `kern load`, the offline dual of push/pull. `save` writes a
//! `docker save`-compatible tar of a cached (single-layer) image; `load` imports such a tar - produced
//! by kern OR by `docker save` - for offline / air-gapped transfer.
//!
//! SECURITY: a loaded archive is **untrusted** exactly like a registry pull. `load` therefore routes
//! every tar it touches (the outer archive AND each layer.tar) through the SAME hardened path pull
//! uses - [`check_layer_safe`] (in-process header vetting: no setuid, no device nodes, no `..`/symlink
//! escape, 2 GiB bomb + entry-count caps) and, for layers, isolated-staging extraction + no-follow
//! [`merge_layer`]. There is no naive `tar -xf` on attacker bytes anywhere here.

use crate::pull::{
    check_layer_safe, detect_compression, filter_layer, merge_layer, unpack_as_root, Compression,
    ImageConfig,
};
use crate::push::{build_config_json, sha256_file, shell_quote};
use crate::OciError;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// One image recovered from an archive: its tags, the assembled rootfs dir, and its runtime config.
pub struct Loaded {
    pub repo_tags: Vec<String>,
    pub rootfs: PathBuf,
    pub config: ImageConfig,
}

/// The hex part of a `sha256:<hex>` digest (for use as an in-archive filename).
fn hex_of(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

/// Minimal JSON string quoting (kern-oci is serde-free) - shared with the push manifest builder shape.
fn jstr(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c.is_control() => o.push_str(&format!("\\u{:04x}", c as u32)),
            _ => o.push(c),
        }
    }
    o.push('"');
    o
}

// ── save ────────────────────────────────────────────────────────────────────────────────────────

/// Write a `docker save`-compatible archive of the single-layer image at `rootfs` (runtime `config`,
/// tagged `repo_tags`) to `out` (a file, or stdout when `None`). `work` is a caller-owned scratch dir;
/// `ids` maps the tree's owners to the box's (see [`crate::ExportIds`]).
pub fn save(
    rootfs: &Path,
    config: &crate::ImageConfig,
    repo_tags: &[String],
    out: Option<&Path>,
    work: &Path,
    ids: &crate::ExportIds,
) -> Result<(), OciError> {
    save_many(
        &[SaveItem {
            rootfs,
            config,
            repo_tags,
        }],
        out,
        work,
        ids,
    )
}

/// One image of a [`save_many`] archive.
pub struct SaveItem<'a> {
    pub rootfs: &'a Path,
    pub config: &'a crate::ImageConfig,
    pub repo_tags: &'a [String],
}

/// Several images in ONE archive, as `docker save a b` writes them: one `manifest.json` listing each
/// with its config and layer, a layer two images share stored once (its directory is its digest).
pub fn save_many(
    items: &[SaveItem<'_>],
    out: Option<&Path>,
    work: &Path,
    ids: &crate::ExportIds,
) -> Result<(), OciError> {
    let layout = work.join("layout");
    let _ = std::fs::remove_dir_all(&layout);
    std::fs::create_dir_all(&layout).map_err(|e| OciError::Extract(format!("save layout: {e}")))?;
    let mut entries = Vec::with_capacity(items.len());
    for (n, item) in items.iter().enumerate() {
        let layer_tar = work.join(format!("layer-{n}.tar"));
        tar_rootfs_as_the_box_sees_it(item.rootfs, &layer_tar, ids)?;
        let diff_id = sha256_file(&layer_tar)?;
        let layer_id = hex_of(&diff_id).to_string();
        let config_json = build_config_json(item.config, &diff_id);
        let conf_digest = sha256_bytes(config_json.as_bytes());
        let conf_name = format!("{}.json", hex_of(&conf_digest));
        std::fs::create_dir_all(layout.join(&layer_id))
            .map_err(|e| OciError::Extract(format!("save layout: {e}")))?;
        std::fs::rename(&layer_tar, layout.join(&layer_id).join("layer.tar"))
            .map_err(|e| OciError::Extract(format!("save layer: {e}")))?;
        std::fs::write(layout.join(&conf_name), &config_json)
            .map_err(|e| OciError::Extract(format!("save config: {e}")))?;
        let tags_json = item
            .repo_tags
            .iter()
            .map(|t| jstr(t))
            .collect::<Vec<_>>()
            .join(",");
        entries.push(format!(
            "{{\"Config\":{},\"RepoTags\":[{}],\"Layers\":[{}]}}",
            jstr(&conf_name),
            tags_json,
            jstr(&format!("{layer_id}/layer.tar")),
        ));
    }
    std::fs::write(
        layout.join("manifest.json"),
        format!("[{}]", entries.join(",")),
    )
    .map_err(|e| OciError::Extract(format!("save manifest: {e}")))?;

    let layout_s = layout.to_string_lossy().into_owned();
    let status = match out {
        Some(p) => Command::new("tar")
            .args(["-cf"])
            .arg(p)
            .args(["-C", &layout_s, "."])
            .status(),
        None => Command::new("tar")
            .args(["-cf", "-", "-C", &layout_s, "."])
            .status(),
    }
    .map_err(|e| OciError::Tool("tar", e.to_string()))?;
    let _ = std::fs::remove_dir_all(&layout);
    if !status.success() {
        return Err(OciError::Extract("tar of the archive failed".into()));
    }
    Ok(())
}

pub(crate) fn tar_rootfs_as_the_box_sees_it(
    rootfs: &Path,
    out: &Path,
    ids: &crate::ExportIds,
) -> Result<(), OciError> {
    // THE TREE IS ONLY READ. `tar` records the real owners, and `normalize_for_export` turns them into
    // the box's and decides each setuid/setgid bit on the stream (see there for why the tree is never
    // touched).
    let mut child = Command::new("tar")
        .arg("-C")
        .arg(rootfs)
        .arg("--numeric-owner")
        .args(["-cf", "-", "."])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| OciError::Tool("tar", e.to_string()))?;
    let mut file = std::fs::File::create(out)
        .map_err(|e| OciError::Extract(format!("create {}: {e}", out.display())))?;
    let filtered = match child.stdout.take() {
        Some(mut stdout) => {
            crate::pull::normalize_for_export(&mut stdout, &mut file, ids, Some(rootfs))
        }
        None => Err(OciError::Tool("tar", "no stdout".into())),
    };
    let done = child
        .wait_with_output()
        .map_err(|e| OciError::Tool("tar", e.to_string()))?;
    filtered?;
    if !done.status.success() {
        let said = String::from_utf8_lossy(&done.stderr);
        let said: Vec<&str> = said.lines().take(3).collect();
        return Err(OciError::Extract(format!(
            "tar of rootfs failed: {}",
            said.join("; ")
        )));
    }
    Ok(())
}

/// sha256 of an in-memory byte slice → `sha256:<hex>`, via `sha256sum` (coreutils); all zeros when
/// it cannot be had, which this module's callers compare against and never record.
fn sha256_bytes(bytes: &[u8]) -> String {
    const ZERO: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    crate::pull::sha256_of(bytes).unwrap_or_else(|| ZERO.into())
}

// ── load ────────────────────────────────────────────────────────────────────────────────────────

/// Import a `docker save`-format archive from `src` (a file, or stdin when `None`), returning one
/// [`Loaded`] per image. Every tar (outer + each layer) is vetted by [`check_layer_safe`] before any
/// extraction, and layers are merged no-follow - an archive is as untrusted as a registry pull.
pub fn load(src: Option<&Path>, work: &Path) -> Result<Vec<Loaded>, OciError> {
    std::fs::create_dir_all(work).map_err(|e| OciError::Extract(format!("load work: {e}")))?;
    // Materialize the archive to a file (stdin → a temp file, so we can vet it before extracting).
    let archive = match src {
        Some(p) => p.to_path_buf(),
        None => {
            let dst = work.join("stdin.tar");
            let f = std::fs::File::create(&dst)
                .map_err(|e| OciError::Extract(format!("load stdin: {e}")))?;
            let ok = Command::new("cat")
                .stdout(f)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return Err(OciError::Extract(
                    "reading the archive from stdin failed".into(),
                ));
            }
            dst
        }
    };

    // VET then extract the OUTER archive (json + layer tars - regular files, no privileged modes, so
    // no `unpack_as_root` needed here; the LAYERS get the privileged path below).
    check_layer_safe(&archive, Compression::Plain)?;
    // A `tar` THAT READS NO PAX gets a copy whose headers say all of it, as it does for each layer: what it would make of
    // this one is not what was vetted.
    let archive = if crate::pull::tar_takes_xattrs() {
        archive
    } else {
        let keep = crate::pull::SetuidBits::Keep;
        let copy = work.join("archive.tar");
        crate::pull::filter_layer_to(&archive, Compression::Plain, keep, copy)?
    };
    let unpacked = work.join("unpacked");
    std::fs::create_dir_all(&unpacked).map_err(|e| OciError::Extract(e.to_string()))?;
    let ok = Command::new("tar")
        .args(["-xf"])
        .arg(&archive)
        .args(["-C"])
        .arg(&unpacked)
        .args(["--no-same-owner"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        return Err(OciError::Extract("extracting the archive failed".into()));
    }

    let manifest = std::fs::read_to_string(unpacked.join("manifest.json"))
        .map_err(|_| OciError::Extract("not a docker-save archive (no manifest.json)".into()))?;

    let mut out = Vec::new();
    for (i, obj) in crate::json::split_objects(&manifest)
        .into_iter()
        .enumerate()
    {
        let config_rel = str_field(obj, "Config")
            .ok_or_else(|| OciError::Extract("manifest: no Config".into()))?;
        let repo_tags = crate::json::str_array_after(obj, "RepoTags");
        let layers = crate::json::str_array_after(obj, "Layers");
        if layers.is_empty() {
            return Err(OciError::Extract("manifest: image has no layers".into()));
        }
        // Resolve each in-archive path SAFELY under `unpacked` (reject any `..`/absolute escape - the
        // manifest is attacker-controlled just like the tar members).
        let config_path = under(&unpacked, &config_rel)?;
        let config_json = std::fs::read_to_string(&config_path)
            .map_err(|e| OciError::Extract(format!("load config: {e}")))?;
        // THE ARCHIVE SAYS ITSELF WHAT IT MUST HOLD: a config is named by its digest, and names each layer's. Read and
        // not compared, one byte changed in a layer was an image that loaded with nothing said (measured).
        let named = config_rel.rsplit(['/', ':']).next().unwrap_or_default();
        let named = named.strip_suffix(".json").unwrap_or(named);
        if named.len() == 64
            && named.bytes().all(|b| b.is_ascii_hexdigit())
            && hex_of(&sha256_bytes(config_json.as_bytes())) != named
        {
            return Err(damaged("the image's config"));
        }
        let config = parse_image_config(&config_json);
        if !config.diff_ids.is_empty() && config.diff_ids.len() != layers.len() {
            return Err(OciError::Extract(format!(
                "the archive is not whole: its config names {} layers, and it has {}",
                config.diff_ids.len(),
                layers.len()
            )));
        }

        // Build the rootfs by merging the layers in order, each through the hardened path.
        let rootfs = work.join(format!("rootfs-{i}"));
        std::fs::create_dir_all(&rootfs).map_err(|e| OciError::Extract(e.to_string()))?;
        for (j, layer_rel) in layers.iter().enumerate() {
            let layer = under(&unpacked, layer_rel)?;
            let comp = detect_compression(&layer);
            // Strip device members into a fresh PLAIN tar and RE-VET it (the same gate as pull's
            // `filter_layer`), so a saved image that ships an inert device node loads identically to how
            // it pulls. A device the strip missed is rejected by the re-vet (fail-closed).
            // `load` fills kern's own cache, so an image's setuid bits stay (see `SetuidBits`).
            // Its digest is taken beside, so that it costs no time of its own where there is a second core.
            let (filtered, digest) = std::thread::scope(|s| {
                let digest = s.spawn(|| plain_digest(&layer, comp));
                let filtered = filter_layer(&layer, comp, crate::pull::SetuidBits::Keep);
                (filtered, digest.join())
            });
            let filtered = filtered?;
            let digest =
                digest.unwrap_or_else(|_| Err(OciError::Extract("sha256sum failed".into())));
            let sound = digest.and_then(|got| match config.diff_ids.get(j) {
                Some(want) if *want != got => {
                    Err(damaged(&format!("layer {} of {}", j + 1, layers.len())))
                }
                _ => Ok(()),
            });
            if let Err(e) = sound {
                let _ = std::fs::remove_file(&filtered);
                return Err(e);
            }
            let staging = work.join(format!("stg-{i}-{j}"));
            let rootfs_c = rootfs.clone();
            let filtered_c = filtered.clone();
            let staging_c = staging.clone();
            unpack_as_root(move |keep_owner| {
                extract_into(&filtered_c, Compression::Plain, &staging_c, keep_owner)?;
                let r = merge_layer(&staging_c, &rootfs_c);
                let _ = std::fs::remove_dir_all(&staging_c);
                r
            })?;
            let _ = std::fs::remove_file(&filtered);
        }
        out.push(Loaded {
            repo_tags,
            rootfs,
            config,
        });
    }
    Ok(out)
}

fn damaged(what: &str) -> OciError {
    OciError::Extract(format!(
        "the archive is damaged: {what} is not what its digest says. Nothing was loaded: copy or save the archive again"
    ))
}

/// The digest of what `layer` holds once its compression is off: what an image's config names a layer by.
fn plain_digest(layer: &Path, comp: Compression) -> Result<String, OciError> {
    let program = match comp {
        Compression::Plain => return sha256_file(layer),
        Compression::Gzip => "gzip",
        Compression::Zstd => "zstd",
    };
    let failed = |e: std::io::Error| OciError::Tool(program, e.to_string());
    let mut by = Command::new(program)
        .arg("-dc")
        .stdin(std::fs::File::open(layer).map_err(failed)?)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(failed)?;
    let out = by.stdout.take().map(|plain| {
        Command::new("sha256sum")
            .stdin(plain)
            .stderr(std::process::Stdio::null())
            .output()
    });
    // `sha256sum` has read all of it, or is gone and the pipe with it: either way the program ends.
    let _ = by.wait();
    let out = match out {
        Some(Ok(out)) if out.status.success() => out,
        _ => return Err(OciError::Extract("sha256sum failed".into())),
    };
    let said = String::from_utf8_lossy(&out.stdout);
    Ok(format!(
        "sha256:{}",
        said.split_whitespace().next().unwrap_or_default()
    ))
}

/// What `ADD` opens, by the first bytes of the file: the program that takes the compression off, or none for a plain tar.
/// The same five as docker.
fn takes_it_off(head: &[u8]) -> Option<&'static str> {
    match head {
        [0x1f, 0x8b, 0x08, ..] => Some("gzip"),
        [b'B', b'Z', b'h', ..] => Some("bzip2"),
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Some("xz"),
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Some("zstd"),
        _ => None,
    }
}

/// `file` read with its compression taken off, by a program that ends when this is dropped.
struct Opened {
    from: Box<dyn std::io::Read>,
    by: Option<std::process::Child>,
}

impl Opened {
    fn of(file: &Path) -> Result<Self, OciError> {
        use std::io::{Read, Seek};
        let cannot = |e: std::io::Error| OciError::Extract(format!("{}: {e}", file.display()));
        let mut f = std::fs::File::open(file).map_err(cannot)?;
        let mut head = Vec::with_capacity(6);
        f.by_ref().take(6).read_to_end(&mut head).map_err(cannot)?;
        f.rewind().map_err(cannot)?;
        let Some(program) = takes_it_off(&head) else {
            return Ok(Opened {
                from: Box::new(f),
                by: None,
            });
        };
        let mut by = Command::new(program)
            .arg("-dc")
            .stdin(f)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => OciError::Extract(format!(
                    "`{program}` is not installed, and this file is compressed with it: install {program}, or give the file uncompressed"
                )),
                _ => OciError::Tool(program, e.to_string()),
            })?;
        let from: Box<dyn Read> = match by.stdout.take() {
            Some(out) => Box::new(out),
            None => Box::new(std::io::empty()),
        };
        Ok(Opened { from, by: Some(by) })
    }

    /// Read what is left, up to `cap`, and ask the program how it ended: ONLY THERE does it say that the file is
    /// damaged. MEASURED: one byte changed in the middle of a `.tar.gz` gave an image with that byte in it and a build
    /// that said nothing, because a tar ends before the checksum of its gzip does. (2 is gzip's warning: something
    /// follows the compressed data, which is whole.)
    fn sound(mut self, cap: u64) -> Result<(), OciError> {
        let rest = std::io::copy(
            &mut std::io::Read::take(&mut self.from, cap),
            &mut std::io::sink(),
        );
        self.from = Box::new(std::io::empty());
        let Some(mut by) = self.by.take() else {
            return Ok(());
        };
        let ended = by.wait();
        match (rest, ended) {
            (Ok(_), Ok(s)) if matches!(s.code(), Some(0 | 2)) => Ok(()),
            _ => Err(OciError::Extract(
                "the file is damaged: its compressed data does not match its checksum".into(),
            )),
        }
    }
}

/// `file`, a tar, compressed or not, as a vetted plain one at `tar`.
fn plain_of(file: &Path, tar: PathBuf, cap: u64) -> Result<PathBuf, OciError> {
    let mut opened = Opened::of(file)?;
    let tar = crate::pull::filter_stream_to(&mut opened.from, cap, tar)?;
    opened.sound(cap).inspect_err(|_| {
        let _ = std::fs::remove_file(&tar);
    })?;
    Ok(tar)
}

impl Drop for Opened {
    fn drop(&mut self) {
        if let Some(mut by) = self.by.take() {
            let _ = by.kill();
            let _ = by.wait();
        }
    }
}

/// Is `file` a tar, as it is or compressed? What it holds says it, not its name.
pub fn is_tar(file: &Path) -> Result<bool, OciError> {
    let mut block = [0u8; crate::pull::TAR_BLOCK];
    let n = crate::pull::read_block(&mut Opened::of(file)?.from, &mut block).unwrap_or(0);
    Ok(n == block.len() && crate::pull::is_tar_header(&block))
}

/// Open `file`, a tar [`is_tar`] knows, under `work`, a directory of the caller's own, and hand what it held to `place`: vetted
/// and extracted as each layer of [`load`] is. `place` gets the directory, the ones the archive has a member for, and whether
/// the owners there are the archive's (`keep_owner` asked, and a range of ids to give them); it runs with the powers of the
/// unpacking over the files of the image's users, in another process: what it says goes to the screen.
pub fn unpack_added(
    file: &Path,
    work: &Path,
    keep_owner: bool,
    place: impl FnOnce(&Path, &std::collections::HashSet<PathBuf>, bool) -> Result<(), String>,
) -> Result<(), OciError> {
    let cannot = |e: std::io::Error| OciError::Extract(e.to_string());
    let cap = crate::pull::layer_byte_cap(std::fs::metadata(file).map_err(cannot)?.len());
    let (tar, open) = (work.join("added.tar"), work.join("added"));
    let tar = plain_of(file, tar, cap)?;
    let said = std::fs::File::open(&tar)
        .map_err(cannot)
        .and_then(|f| crate::pull::directories_said(&mut std::io::BufReader::new(f)));
    let done = said.and_then(|said| {
        let (tar, open) = (tar.clone(), open.clone());
        unpack_as_root(move |ranged| {
            extract_into(&tar, Compression::Plain, &open, ranged && keep_owner)?;
            let placed = place(&open, &said, ranged).map_err(OciError::Extract);
            let _ = std::fs::remove_dir_all(&open);
            placed
        })
    });
    let _ = std::fs::remove_file(&tar);
    done
}

/// Extract a vetted layer tar (compression `comp`) into a FRESH `staging` dir, preserving the image's
/// exact modes and mapping ownership to the (in-ns root) extracting user - the same tar invocation
/// pull uses for a registry layer. Caller runs this inside [`unpack_as_root`].
/// The `tar` ownership flag for this unpack: NONE when the caller holds a subordinate range (so tar
/// restores the image's own uids into it), `--no-same-owner` otherwise.
///
/// ONE FUNCTION, THREE EXTRACTION PATHS. The gzip, plain and zstd arms each build their own argument
/// list, and a flag written out three times is a flag that can be dropped from two of them - which is
/// exactly how the zstd path came to be the one that differs.
fn owner_flag(keep_owner: bool) -> Vec<&'static str> {
    if keep_owner {
        Vec::new()
    } else {
        vec!["--no-same-owner"]
    }
}

fn extract_into(
    layer: &Path,
    comp: Compression,
    staging: &Path,
    keep_owner: bool,
) -> Result<(), OciError> {
    let _ = std::fs::remove_dir_all(staging);
    std::fs::create_dir_all(staging).map_err(|e| OciError::Extract(e.to_string()))?;
    let staging_s = staging.to_string_lossy().into_owned();
    let ok = match comp {
        Compression::Gzip | Compression::Plain => {
            let flag = if matches!(comp, Compression::Gzip) {
                "-xzf"
            } else {
                "-xf"
            };
            // `load` fills kern's cache: an image's file capabilities stay, as pull keeps them.
            let caps: &[&str] = if crate::pull::tar_takes_xattrs() {
                &["--xattrs", "--xattrs-include=security.capability"]
            } else {
                &[]
            };
            Command::new("tar")
                .args([flag])
                .arg(layer)
                .args(["-C", &staging_s, "--same-permissions"])
                .args(owner_flag(keep_owner))
                .args(caps)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
        Compression::Zstd => {
            // Same `zstd -dc | tar -xf -` shape as pull's zstd path (busybox/musl `tar --zstd` gaps).
            Command::new("sh")
                .arg("-c")
                .arg(format!(
                    "zstd -dc -- {} | tar -xf - -C {} --same-permissions {}",
                    shell_quote(&layer.to_string_lossy()),
                    shell_quote(&staging_s),
                    owner_flag(keep_owner).join(" "),
                ))
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
    };
    if ok {
        Ok(())
    } else {
        let _ = std::fs::remove_dir_all(staging);
        Err(OciError::Extract("layer extraction failed".into()))
    }
}

/// Resolve `rel` (a manifest-supplied, UNTRUSTED path) under `base`, rejecting any component that
/// would escape (`..`, absolute, or a symlink pointing out). Belt-and-suspenders on top of the outer
/// `check_layer_safe`: the manifest's `Config`/`Layers` strings are attacker-controlled too.
fn under(base: &Path, rel: &str) -> Result<PathBuf, OciError> {
    if rel.starts_with('/') || rel.split('/').any(|c| c == ".." || c == ".") || rel.is_empty() {
        return Err(OciError::Extract(format!("unsafe archive path '{rel}'")));
    }
    let p = base.join(rel);
    // The file must exist AND its canonical path must stay under the canonical base (no symlink hop).
    let (cbase, cp) = (
        std::fs::canonicalize(base).map_err(|e| OciError::Extract(e.to_string()))?,
        std::fs::canonicalize(&p)
            .map_err(|_| OciError::Extract(format!("archive path missing: '{rel}'")))?,
    );
    if cp.starts_with(&cbase) {
        Ok(cp)
    } else {
        Err(OciError::Extract(format!("archive path escapes: '{rel}'")))
    }
}

/// Parse an OCI/Docker image `config.json` into the runtime [`ImageConfig`] (Env/Cmd/Entrypoint/
/// WorkingDir/User under the nested `"config"` object). Missing fields default; a garbled config
/// yields an empty config rather than failing the load (the rootfs is still usable).
fn parse_image_config(json: &str) -> ImageConfig {
    let cfg = crate::json::object_after(json, "config").unwrap_or(json);
    ImageConfig {
        entrypoint: crate::json::str_array_after(cfg, "Entrypoint"),
        cmd: crate::json::str_array_after(cfg, "Cmd"),
        env: crate::json::str_array_after(cfg, "Env"),
        workdir: str_field(cfg, "WorkingDir").filter(|s| !s.is_empty()),
        user: str_field(cfg, "User").filter(|s| !s.is_empty()),
        exposed_ports: crate::pull::exposed_ports_after(cfg),
        // Same reason as every other field here: a loaded archive carries the same OCI config a
        // pulled image does, so the two paths must agree on what they read from it. A label the
        // pull path keeps and the load path drops would make `images --filter label=` answer
        // differently about one image depending on how it arrived.
        labels: crate::pull::labels_after(cfg),
        // A `kern load`ed archive carries the same OCI config a pulled image does, so it must yield
        // the same fields: a `docker save`d image whose HEALTHCHECK vanished on load would be a
        // difference between two doors into the same picture.
        stop_signal: str_field(cfg, "StopSignal").filter(|s| !s.is_empty()),
        healthcheck: crate::pull::healthcheck_after(cfg),
        // Nothing to compare a registry against: a loaded archive has no tag to re-pull.
        digest: None,
        // A loaded archive came from no registry, as Docker leaves its `RepoDigests` empty.
        repo_digest: None,
        // A `docker save`d image keeps its history in the same config, so it loads with it.
        history: crate::pull::history_after(json),
        architecture: str_field(json, "architecture").filter(|s| !s.is_empty()),
        volumes: crate::pull::volumes_after(cfg),
        diff_ids: crate::json::object_after(json, "rootfs")
            .map(|r| crate::json::str_array_after(r, "diff_ids"))
            .unwrap_or_default(),
    }
}

/// The string value of `"key"` in `json` (first occurrence), or `None`.
fn str_field(json: &str, key: &str) -> Option<String> {
    let pos = json.find(&format!("\"{key}\""))?;
    crate::json::value_after_colon(&json[pos..])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A compressed archive with one byte changed is refused, and leaves nothing behind; whole, it is read, also with
    /// something after its end.
    #[test]
    fn a_damaged_archive_is_not_taken_for_a_whole_one() {
        let dir = std::env::temp_dir().join(format!("kern-damaged-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        // Bytes gzip cannot make smaller are kept as they are: the changed one comes out changed, in its place.
        let mut x = 1u64;
        let noise: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            })
            .collect();
        std::fs::write(dir.join("noise"), noise).expect("noise");
        let sh = |line: &str| {
            let done = Command::new("sh")
                .args(["-c", line])
                .current_dir(&dir)
                .status();
            assert!(done.is_ok_and(|s| s.success()), "{line}");
        };
        sh("tar -cf a.tar noise && gzip -c a.tar >a.gz && { cat a.gz; echo more; } >longer.gz");
        let mut bytes = std::fs::read(dir.join("a.gz")).expect("a.gz");
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        std::fs::write(dir.join("bad.gz"), bytes).expect("bad.gz");
        let read = |name: &str| plain_of(&dir.join(name), dir.join("out"), 1 << 20);
        for whole in ["a.tar", "a.gz", "longer.gz"] {
            assert!(read(whole).is_ok(), "{whole}");
        }
        let _ = std::fs::remove_file(dir.join("out"));
        let bad = read("bad.gz");
        assert!(
            matches!(&bad, Err(OciError::Extract(why)) if why.contains("damaged")),
            "{bad:?}"
        );
        assert!(!dir.join("out").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `load` compares each layer, and the config, with the digest the archive itself gives: one byte changed in either
    /// was an image that loaded. Refused before anything is unpacked.
    #[test]
    fn a_loaded_layer_that_is_not_its_digest_is_refused() {
        let dir = std::env::temp_dir().join(format!("kern-load-damaged-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("in/l")).expect("dir");
        let sh = |line: &str| {
            let done = Command::new("sh")
                .args(["-c", line])
                .current_dir(&dir)
                .status();
            assert!(done.is_ok_and(|s| s.success()), "{line}");
        };
        let config = |layer: &str| {
            let json =
                format!(r#"{{"config":{{}},"rootfs":{{"type":"layers","diff_ids":["{layer}"]}}}}"#);
            let name = format!("{}.json", hex_of(&sha256_bytes(json.as_bytes())));
            (name, json)
        };
        let refused = |name: &str, json: &str| {
            let manifest =
                format!(r#"[{{"Config":"{name}","RepoTags":["x:1"],"Layers":["l/layer.tar"]}}]"#);
            std::fs::write(dir.join("in").join(name), json).expect("config");
            std::fs::write(dir.join("in/manifest.json"), manifest).expect("manifest");
            sh("tar -cf a.tar -C in .");
            let got = load(Some(&dir.join("a.tar")), &dir.join("work"));
            matches!(got, Err(OciError::Extract(why)) if why.contains("the archive is damaged"))
        };
        sh("echo what the image was saved with >f && tar -cf in/l/layer.tar f");
        let digest = sha256_file(&dir.join("in/l/layer.tar")).expect("digest");
        let (name, json) = config(&digest);
        assert!(refused(&name, &json.replace("config", "konfig")), "config");
        for press in ["cat", "gzip -c"] {
            sh(&format!(
                "echo what the image was sAved with >f && tar -cf p f && {press} p >in/l/layer.tar"
            ));
            assert!(refused(&name, &json), "layer, {press}");
        }
        // Compressed or not, the digest is of the plain layer.
        sh("tar -cf p f && gzip -c p >p.gz");
        let of = |file: &str, comp| plain_digest(&dir.join(file), comp).ok();
        let plain = of("p", Compression::Plain);
        assert!(plain.is_some() && plain == of("p.gz", Compression::Gzip));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn under_rejects_traversal_and_absolute() {
        let base = std::env::temp_dir();
        assert!(under(&base, "../etc/passwd").is_err());
        assert!(under(&base, "/etc/passwd").is_err());
        assert!(under(&base, "a/../../b").is_err());
        assert!(under(&base, "").is_err());
    }

    #[test]
    fn parse_config_extracts_runtime_fields() {
        let json = r#"{"architecture":"amd64","os":"linux","config":{"Env":["A=1","B=2"],"Entrypoint":["/bin/sh"],"Cmd":["-c","echo hi"],"WorkingDir":"/app","User":"1000"},"rootfs":{"type":"layers","diff_ids":["sha256:x"]}}"#;
        let c = parse_image_config(json);
        assert_eq!(c.env, vec!["A=1", "B=2"]);
        assert_eq!(c.entrypoint, vec!["/bin/sh"]);
        assert_eq!(c.cmd, vec!["-c", "echo hi"]);
        assert_eq!(c.workdir.as_deref(), Some("/app"));
        assert_eq!(c.user.as_deref(), Some("1000"));
        assert_eq!(c.diff_ids, vec!["sha256:x"]);
        // an empty/garbled config → empty runtime config, not a panic.
        assert!(parse_image_config("{}").entrypoint.is_empty());
    }

    /// Two images are one archive: a manifest with an entry each, their tags, and every config and
    /// layer it names present in the tar. What `docker load` reads.
    #[test]
    fn two_images_are_one_archive_with_an_entry_each() {
        let base = std::env::temp_dir().join(format!("kern-save2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (a, b, work) = (base.join("a"), base.join("b"), base.join("w"));
        for (d, f) in [(&a, "one"), (&b, "two")] {
            std::fs::create_dir_all(d).expect("rootfs");
            std::fs::write(d.join(f), f).expect("file");
        }
        std::fs::create_dir_all(&work).expect("work");
        let cfg = crate::ImageConfig::default();
        let (ta, tb) = (vec!["a:1".to_string()], vec!["b:2".to_string()]);
        let out = base.join("two.tar");
        let saved = save_many(
            &[
                SaveItem {
                    rootfs: &a,
                    config: &cfg,
                    repo_tags: &ta,
                },
                SaveItem {
                    rootfs: &b,
                    config: &cfg,
                    repo_tags: &tb,
                },
            ],
            Some(&out),
            &work,
            // SAFETY: geteuid/getegid cannot fail.
            &crate::ExportIds::shifted(
                unsafe { libc::geteuid() } as u64,
                unsafe { libc::getegid() } as u64,
                None,
            ),
        );
        let list = Command::new("tar").arg("-tf").arg(&out).output();
        let manifest = Command::new("tar")
            .arg("-xOf")
            .arg(&out)
            .arg("./manifest.json")
            .output();
        let _ = std::fs::remove_dir_all(&base);
        saved.expect("save_many");
        let list = String::from_utf8_lossy(&list.expect("tar -t").stdout).into_owned();
        let manifest = String::from_utf8_lossy(&manifest.expect("tar -xO").stdout).into_owned();
        assert_eq!(manifest.matches("\"Config\":").count(), 2, "{manifest}");
        assert!(
            manifest.contains("\"a:1\"") && manifest.contains("\"b:2\""),
            "{manifest}"
        );
        for name in manifest
            .split('"')
            .filter(|p| p.ends_with(".json") || p.ends_with("layer.tar"))
        {
            assert!(list.contains(name), "{name} named and absent: {list}");
        }
    }

    #[test]
    fn hex_of_strips_prefix() {
        assert_eq!(hex_of("sha256:abc123"), "abc123");
        assert_eq!(hex_of("abc123"), "abc123");
    }
}

#[cfg(test)]
mod owner_flag_tests {
    /// THREE EXTRACTION ARMS, ONE FLAG. The gzip, plain and zstd paths each build their own argument
    /// list, and the flag written out three times is the flag that gets dropped from two of them -
    /// which is how the zstd path came to be the one that differed. Asserted here so the shared
    /// function cannot be quietly bypassed by one of them.
    #[test]
    fn ownership_is_kept_exactly_when_the_unpack_can_represent_it() {
        // A mapped range: no flag, so `tar` restores the image's own ids into it.
        assert!(super::owner_flag(true).is_empty());
        // No range: one identity exists, so every chown would fail and the flag is the only
        // representable answer.
        assert_eq!(super::owner_flag(false), ["--no-same-owner"]);

        // EVERY LAYER ARM GOES THROUGH IT. The flag written by hand in one of the three arms is an
        // arm that ignores the decision, and the zstd one already drifted that way once.
        //
        // SCOPED TO `extract_into`, because the OUTER archive above keeps the flag on purpose: its
        // members are the manifest and the layer tars, regular files whose ownership means nothing.
        // The literal is assembled so this test and the comments around it are not counted.
        let src = include_str!("archive.rs");
        let body = {
            let start = src.find("fn extract_into(").expect("the layer extractor");
            let rest = &src[start..];
            let end = rest.find("\n}\n").expect("its end");
            &rest[..end]
        };
        let literal = format!("--no-same-{}", "owner");
        assert_eq!(
            body.matches(&literal).count(),
            0,
            "no layer arm may name the flag: each asks `owner_flag` instead"
        );
        assert_eq!(
            body.matches("owner_flag(").count(),
            2,
            "both the `tar` arm and the zstd pipe must ask it"
        );
    }
}
