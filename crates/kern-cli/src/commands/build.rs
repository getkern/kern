//! `kern build` and the build-history verbs (`builds`, `build logs|inspect|rm|prune`).
//!
//! The Dockerfile front end: parse a spec, run each stage in a box, and cache the layers. Split out
//! of `commands/mod.rs` for size; helpers shared with the image and box paths (the layer cache, the
//! puller) stay in the parent and are reached through `use super::*`.

use super::*;

/// The version of how a file-writing step resolves its destination, part of that step's layer key.
///
/// BUMPED WHEN A CACHED LAYER IS WRONG FOR THE SAME INPUTS. `2`: the destination is resolved through
/// the image's symlinks (`imagecache::chain_resolve`). `3`: the parents a COPY creates keep the
/// image's owner and mode (`rootfs::own_created_dirs`). A layer built before that put a real `bin/`
/// over a usr-merged image's `/bin` symlink, and with the old key it would be reused for ever by a
/// build of the same Dockerfile: MEASURED, the fixed binary kept failing on a two-line repro until
/// the step's inputs changed. A new key makes every such layer a miss, once.
const DST_RESOLUTION: &str = "DSTV3";

/// The version of how a layer gives owners to the directories it creates (`rootfs::own_created_dirs`).
/// Part of the WORKDIR key for the same reason as [`DST_RESOLUTION`]: a layer from before the rule
/// put the image's `/home/<user>` under the builder's ownership, and must not be reused.
const DIR_OWNERSHIP: &str = "OWNV1";

/// Remove from a RUN's new layer the empty mountpoints its bind mounts left, where nothing below
/// had that path: the image must not keep an empty `pyproject.toml` that only stood in for a mount.
fn drop_mountpoints(layer: &std::path::Path, below: &[String], binds: &[(String, String, bool)]) {
    for (_, target, _) in binds {
        let rel = target.trim_start_matches('/');
        if rel.is_empty() {
            continue;
        }
        let was_below = below
            .iter()
            .any(|d| std::fs::symlink_metadata(std::path::Path::new(d).join(rel)).is_ok());
        if was_below {
            continue;
        }
        // ⛔ NO LINK ALONG THE PATH: the step wrote this layer, and a link it put in place of a
        // parent (`mv /a /a2 && ln -s <host dir> /a`) made the host follow it, so the empty file or
        // directory removed was the HOST's. FOUND BY AUDIT, reproduced rootless. Every directory
        // walked up below is a prefix of this path, so this one check covers those too.
        if link_along(layer, rel) {
            continue;
        }
        let here = layer.join(rel);
        let removed = match std::fs::symlink_metadata(&here) {
            Ok(m) if m.is_file() && m.len() == 0 => std::fs::remove_file(&here).is_ok(),
            Ok(m) if m.is_dir() => std::fs::remove_dir(&here).is_ok(),
            // A socket an SSH mount stood on is created as a file the size of nothing too.
            Ok(m) if !m.is_dir() && m.len() == 0 => std::fs::remove_file(&here).is_ok(),
            _ => false,
        };
        // AND THE DIRECTORIES THAT EXIST ONLY FOR IT: `/run/secrets/tok` in an image with no `/run`
        // left an empty `/run/secrets` behind, and BuildKit leaves nothing (measured with buildx
        // v0.39.0 on busybox: no `/run` in the image). Up the path, while a directory is empty and
        // nothing below had it.
        if removed {
            let mut up = std::path::Path::new(rel).parent();
            while let Some(p) = up.filter(|p| !p.as_os_str().is_empty()) {
                let below_has = below
                    .iter()
                    .any(|d| std::fs::symlink_metadata(std::path::Path::new(d).join(p)).is_ok());
                if below_has || std::fs::remove_dir(layer.join(p)).is_err() {
                    break;
                }
                up = p.parent();
            }
        }
    }
}

/// Whether any component of `rel` under `root`, the last included, is a symbolic link.
fn link_along(root: &std::path::Path, rel: &str) -> bool {
    let mut at = root.to_path_buf();
    rel.split('/').filter(|c| !c.is_empty()).any(|c| {
        at.push(c);
        std::fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink())
    })
}

/// One build record as a JSON object - the single emitter for both `kern builds --json` (an array of
/// these) and `kern build inspect --json` (one of these), so the two can't drift on fields or escaping.
pub(crate) fn build_json(r: &crate::builds::Record) -> String {
    format!(
        "{{\"id\":{},\"tag\":{},\"status\":{},\"duration_ms\":{},\"started\":{},\"size_bytes\":{},\"warnings\":{},\"dockerfile\":{},\"context\":{},\"error\":{},\"strategy\":{}}}",
        json_str(&r.id),
        json_str(&r.tag),
        json_str(r.label()),
        r.duration_ms,
        r.started,
        r.size,
        r.warnings,
        json_str(&r.dockerfile),
        json_str(&r.context),
        json_str(&r.error),
        json_str(&r.strategy),
    )
}

/// `kern builds [<tag>] [--status S] [-n N] [--json]` - the build history: one row per past `kern
/// build`, newest first (the kern analogue of Docker Desktop's "Builds" panel / `docker buildx
/// history`). Optional query: `<tag>` keeps builds whose tag contains the substring, `--status`
/// filters by outcome, `-n` caps to the N newest.
pub fn builds_list(
    json: bool,
    filter: Option<&str>,
    status: Option<&str>,
    limit: Option<usize>,
) -> Result<(), Error> {
    let status = match status {
        Some(s) => Some(crate::builds::Status::filter_label(s).ok_or(Error::Usage(
            "builds --status ok|warn|failed|running|interrupted",
        ))?),
        None => None,
    };
    let recs = crate::builds::query(filter, status, limit);
    if json {
        let out = kern_common::json_array(&recs, build_json);
        println!("{out}");
    } else if recs.is_empty() {
        // Distinguish "history is empty" from "your query matched nothing" - else a filter that finds
        // nothing looks like you've never built.
        if filter.is_some() || status.is_some() || limit.is_some() {
            println!("no builds match - run `kern builds` to see the full history");
        } else {
            println!("no builds yet - build one with `kern build -t <name> .`");
        }
    } else {
        let p = crate::ui::Palette::detect();
        // Size TAG to its widest value (capped) so STATUS stays aligned.
        let tw = recs
            .iter()
            .map(|r| r.tag.chars().count())
            .chain(std::iter::once(3))
            .max()
            .unwrap_or(3)
            .min(30);
        println!(
            "{d}{:<18} {:<tw$} {:<11} {:>8} {:>9}  CREATED{z}",
            "ID",
            "TAG",
            "STATUS",
            "TIME",
            "SIZE",
            d = p.d,
            z = p.z
        );
        let now = registry::now_unix();
        for r in &recs {
            let sc = match r.status {
                crate::builds::Status::Ok => p.g,
                crate::builds::Status::Warn => p.y,
                crate::builds::Status::Failed => p.r,
                crate::builds::Status::Running => p.d,
            };
            let id = format!("{}{}{:<18}{}", p.b, p.c, r.id, p.z);
            // Show the warning count inline (Docker's `⚠️ N`): a `warn` row reads `warn 2`. Other
            // outcomes just show their label; `warn` ⟺ warnings>0, so the number is unambiguous.
            let label = if r.status == crate::builds::Status::Warn && r.warnings > 0 {
                format!("warn {}", r.warnings)
            } else {
                r.label().to_string()
            };
            let status = format!("{sc}{:<11}{}", label, p.z);
            println!(
                "{id} {:<tw$} {status} {:>8} {:>9}  {}",
                truncate(&r.tag, tw),
                // ELAPSED, NOT `duration_ms`. That field is written at finalize, so a build in
                // flight has zero in it, and `0ms` next to a live process is the same false report
                // as calling it interrupted. `elapsed_ms` counts up while it runs.
                fmt_dur(r.shown_ms(now)),
                human_bytes(r.size),
                fmt_age(now.saturating_sub(r.started)),
            );
        }
    }
    Ok(())
}

/// `kern build logs <id>` - the captured transcript of a past build.
pub fn build_logs(id: &str) -> Result<(), Error> {
    if crate::builds::get(id).is_none() {
        return Err(Error::Build(format!("no build '{id}'")));
    }
    match crate::builds::read_log(id) {
        Some(s) => print!("{s}"),
        None => println!("(no transcript captured for build '{id}')"),
    }
    Ok(())
}

/// `kern build inspect <id> [--json]` - full detail for one past build.
pub fn build_inspect(id: &str, json: bool) -> Result<(), Error> {
    let r = crate::builds::get(id).ok_or_else(|| Error::Build(format!("no build '{id}'")))?;
    if json {
        println!("{}", build_json(&r));
    } else {
        let p = crate::ui::Palette::detect();
        // Free-text fields (tag/dockerfile/context/error) are scrubbed of terminal escapes - a record
        // with a crafted tag can't inject an escape sequence into a terminal that runs `inspect` (same
        // guard the `builds` table and `--json` already apply).
        let s = crate::ui::scrub;
        println!("{}{}build {}{}", p.b, p.c, r.id, p.z);
        println!("  tag        {}", s(&r.tag));
        println!("  status     {}", r.label());
        println!(
            "  duration   {}",
            fmt_dur(r.shown_ms(crate::registry::now_unix()))
        );
        println!(
            "  size       {} (what the build adds to its base)",
            human_bytes(r.size)
        );
        println!("  warnings   {}", r.warnings);
        println!("  dockerfile {}", s(&r.dockerfile));
        println!("  context    {}", s(&r.context));
        if !r.strategy.is_empty() {
            // The one line that says whether this build had a per-instruction cache, for a reader who
            // was not watching a terminal when it ran.
            println!("  strategy   {}", s(&r.strategy));
        }
        if !r.error.is_empty() {
            println!("  error      {}", s(&r.error));
        }
        println!("  logs       kern build logs {}", r.id);
    }
    Ok(())
}

/// `kern build rm <id>...` - delete build-history records.
pub fn build_rm(ids: &[String]) -> Result<(), Error> {
    let mut left = Vec::new();
    for id in ids {
        // Three outcomes, three messages. "removed" used to be printed whenever the record had
        // existed, whether or not the removal succeeded. What was not removed is the exit status too.
        match crate::builds::remove(id) {
            Ok(true) => println!("removed build '{id}'"),
            Ok(false) => left.push(format!("no build '{id}'")),
            Err(e) => left.push(format!("build '{id}' could NOT be removed: {e}")),
        }
    }
    if left.is_empty() {
        return Ok(());
    }
    Err(Error::Build(left.join("; ")))
}

/// `kern build prune [--keep N]` - keep the N newest build records, delete the rest.
pub fn build_prune(keep: usize) -> Result<(), Error> {
    let n = crate::builds::prune(keep);
    let left = crate::builds::list().len();
    println!("pruned {n} build record(s), kept {left}");
    Ok(())
}

/// `kern build -t <name> [-f Dockerfile] [--build-arg K=V] [<context>]` - build a local image from a
/// **subset** of Dockerfile (see [`crate::dockerfile`]). `FROM` pulls the base into a mutable build
/// rootfs; `RUN` executes inside a `kern box` (bind-mounted rootfs + host net); `COPY`/`ADD` copy
/// from the context (symlink-safe both sides); `ENV`/`WORKDIR`/`USER`/`CMD`/`ENTRYPOINT` accumulate
/// into the image config. The result is stored in the image cache so `kern box --image <name>` runs
/// it with no pull (reusing the P1 config sidecar). Daemonless, dependency-free (curl/tar/cp).
/// The context directory and the Dockerfile a `BuildArgs` names, with the guards a build needs.
///
/// SHARED BY `build` AND `build --check`, because `--check` exists to answer "what will the build
/// do", and a dry run that resolved a DIFFERENT file from the one that would be built would answer
/// about the wrong thing while sounding authoritative. It was written out twice - the same
/// Containerfile-then-Dockerfile order, copied - and a comment above the copy claimed the two were
/// the same resolution. That claim is now a fact rather than a promise.
///
/// The two registry guards travel with it for the same reason: they are properties of reading these
/// paths at all, not of executing them, and a check that read what a build refuses to read would be
/// the one place the pair disagree.
fn resolve_build_inputs(args: &BuildArgs) -> Result<(PathBuf, PathBuf), Error> {
    let ctx = std::fs::canonicalize(args.context)
        .map_err(|e| Error::Build(format!("build context '{}': {e}", args.context)))?;
    if !ctx.is_dir() {
        return Err(Error::Build(format!(
            "build context '{}' is not a directory",
            args.context
        )));
    }
    // A `COPY`/`ADD` reads from the context root into the image, so `kern build <runtime>/kern` would
    // copy a peer's ssh keys, secrets and posture records into a published image. Refuse a context that
    // resolves onto the registry, the same inverted guard `-v`/`--secret`/`--env-file` apply.
    if crate::registry::path_overlaps_trusted_state(&ctx) {
        return Err(Error::Build(format!(
            "build context '{}' resolves onto the kern registry - refusing (a COPY would read another \
             box's secrets/state into the image)",
            args.context
        )));
    }
    // `Containerfile` FIRST, `Dockerfile` second, which is the order podman and buildah use and the
    // order that lets a project drop the other project's name from its tree without losing kern. Both
    // are read: a build file is an INPUT, and refusing to open a file someone already has because of
    // what it is called would be a position, not a behaviour.
    //
    // The order matters only where BOTH exist, which is rare and is a repository saying something
    // about itself. Taking the neutral one there is the whole point of accepting it at all.
    let dfpath = match args.file {
        Some(f) => PathBuf::from(f),
        None => {
            let neutral = ctx.join("Containerfile");
            if neutral.exists() {
                neutral
            } else {
                ctx.join("Dockerfile")
            }
        }
    };
    // `-f <path>` reads a host file whose CONTENT becomes build INSTRUCTIONS (a `RUN`/`COPY`/`ADD` run
    // against the box) - the same host-content-reaches-the-box class as `--env-file`, in a MORE powerful
    // form (commands, not values). Guard it against the registry (a `key=value` record parses far enough
    // to carry a line) the same inverted way `-v`/`--secret`/`--env-file`/context do, and read the
    // canonical path so a symlink can't redirect it after the check.
    let dfcanon = std::fs::canonicalize(&dfpath).map_err(|e| {
        Error::Build(if e.kind() == std::io::ErrorKind::NotFound {
            format!(
                "there is no {}: name the Dockerfile with `-f PATH`, or give the folder that \
                     has it as the last word",
                dfpath.display()
            )
        } else {
            format!("cannot read {}: {e}", dfpath.display())
        })
    })?;
    if crate::registry::path_overlaps_trusted_state(&dfcanon) {
        return Err(Error::Build(format!(
            "Dockerfile '{}' resolves onto the kern registry - refusing (its lines run as build steps)",
            dfpath.display()
        )));
    }
    Ok((ctx, dfcanon))
}

/// `--build-arg K=V` pairs as a map, refusing a pair with no `=` rather than dropping it. Shared, so
/// a value `--check` substitutes is the value the build would substitute.
fn build_arg_map(args: &BuildArgs) -> Result<std::collections::HashMap<String, String>, Error> {
    let mut m = std::collections::HashMap::new();
    for ba in args.build_args {
        let (k, v) = ba
            .split_once('=')
            .ok_or(Error::Usage("--build-arg expects K=V"))?;
        m.insert(k.to_string(), v.to_string());
    }
    Ok(m)
}

/// `kern build`, for this machine or for the platforms `--platform` names.
///
/// ONE PLATFORM builds the image under the name asked for, with its base images and every RUN that
/// platform's (a RUN of another architecture goes through the kernel's binfmt handler; see
/// [`check_emulation`]), and its config saying which architecture it is: what `docker build
/// --platform` produces. SEVERAL build one variant each, under `<name>__<os>_<arch>`, then give the
/// name to this machine's variant (else the first), and record the set in `<name>.platforms` for
/// `kern push`, which publishes a manifest list: what `docker buildx build --platform a,b --push`
/// publishes. Measured first that an arm64 rootfs runs here through qemu-user.
/// A `build_step` event (`--progress json`): step `s` of `total` starts, with how long the same
/// step took last time when there was a last time.
/// Whether a step is timed on its own (`together` steps run as one box: a batch of RUNs is timed
/// once, on its first step) or not at all (the batch's other steps have no time of their own).
#[derive(Clone, Copy)]
enum Clock {
    Timed { together: usize },
    Untimed,
}

fn step_event(s: usize, total: usize, what: &str, clock: Clock) -> Option<u64> {
    let last = match clock {
        Clock::Timed { together } => step_clock::start(s, &format!("{what}\u{1}{together}")),
        Clock::Untimed => None,
    };
    // `cached` AS A FIELD: the instruction is the Dockerfile's, and a reader matching on it must not
    // find ` (cached)` glued to its end.
    let (instruction, cached) = match what.strip_suffix(" (cached)") {
        Some(w) => (w, true),
        None => (what, false),
    };
    // The live view's row for this image (a standalone `kern build` on a terminal). A BATCH OF RUNs
    // IS ONE ROW: its steps are announced back to back and run as one box from the first, so each
    // rewriting the row left the LAST step on screen while the first was running. The first step
    // names the span; the others, untimed, leave the row as it is.
    if crate::progress::board_active() {
        if let Clock::Timed { together } = clock {
            let image = step_clock::image();
            let last_said = step_clock::said(last, 1);
            let span = if together > 1 {
                format!(
                    "step {s}-{}/{total} {what} (with the next {})",
                    s + together - 1,
                    together - 1
                )
            } else {
                format!("step {s}/{total} {what}")
            };
            crate::progress::service(&image, "building", &format!("{span}{last_said}"));
        }
    }
    kern_common::progress_event(
        "build_step",
        &format!(
            "\"step\":{s},\"total\":{total},\"instruction\":{},\"cached\":{cached},\"last_ms\":{}",
            kern_common::json_str(instruction),
            last.map_or("null".to_string(), |ms| ms.to_string())
        ),
    );
    last
}

/// How long each build step took the last time it really ran, so a step can say "last time 1m02s"
/// instead of an estimate nobody measured.
///
/// One line per step in `<cache>/build-steps.tsv`: `<image>\t<step>\t<instruction hash>\t<ms>`,
/// the newest last, the file cut to its newest half past [`MAX`]. A step under [`FLOOR_MS`] is not
/// recorded: that is a cache hit, and recording it would replace the real duration with nothing.
pub(crate) mod step_clock {
    use std::io::Write;

    const MAX: u64 = 256 * 1024;
    const FLOOR_MS: u128 = 100;

    struct Clock {
        image: String,
        running: Option<(String, std::time::Instant)>,
    }

    static CLOCK: std::sync::Mutex<Option<Clock>> = std::sync::Mutex::new(None);

    fn file() -> std::path::PathBuf {
        crate::commands::imagecache::cache_dir().join("build-steps.tsv")
    }

    fn key(image: &str, step: usize, what: &str) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in what.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        format!("{image}\t{step}\t{h:016x}")
    }

    /// The image being built now, empty outside a build.
    pub fn image() -> String {
        CLOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| c.image.clone())
            .unwrap_or_default()
    }

    /// The build of `image` begins.
    pub fn begin(image: &str) {
        let mut g = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(Clock {
            image: image.to_string(),
            running: None,
        });
    }

    /// Step `step` (`what`) starts: the previous one ends here. Returns the step's last duration.
    pub fn start(step: usize, what: &str) -> Option<u64> {
        let mut g = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
        let c = g.as_mut()?;
        if let Some((k, t)) = c.running.take() {
            record(&k, t.elapsed().as_millis());
        }
        let k = key(&c.image, step, what);
        let last = lookup(&k);
        c.running = Some((k, std::time::Instant::now()));
        last
    }

    /// The build ended: the running step ends here, and only a finished build's step is kept.
    pub fn end(ok: bool) {
        let mut g = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.take() {
            if let (true, Some((k, t))) = (ok, c.running) {
                record(&k, t.elapsed().as_millis());
            }
        }
    }

    fn lookup(k: &str) -> Option<u64> {
        let text = std::fs::read_to_string(file()).ok()?;
        text.lines()
            .rev()
            .find_map(|l| {
                l.rsplit_once('\t')
                    .filter(|(head, _)| *head == k)
                    .map(|(_, ms)| ms)
            })
            .and_then(|ms| ms.parse().ok())
    }

    fn record(k: &str, ms: u128) {
        if ms < FLOOR_MS {
            return;
        }
        let path = file();
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX) {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let lines: Vec<&str> = text.lines().collect();
                let keep = lines[lines.len() / 2..].join("\n") + "\n";
                let tmp = path.with_extension("tsv.tmp");
                if std::fs::write(&tmp, keep).is_ok() {
                    let _ = std::fs::rename(&tmp, &path);
                }
            }
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = writeln!(f, "{k}\t{ms}");
        }
    }

    /// `  (last time 1m02s)`, `  (last time 1m02s, with the next 2)` for a batch, or nothing
    /// without a last time.
    pub fn said(last: Option<u64>, together: usize) -> String {
        last.map_or(String::new(), |ms| {
            let with = if together > 1 {
                format!(", with the next {}", together - 1)
            } else {
                String::new()
            };
            format!("  (last time {}{with})", short_ms(ms))
        })
    }

    /// `0.5s`, `12.3s`, `1m02s`: a tenth of a second under a minute, whole seconds above.
    pub fn short_ms(ms: u64) -> String {
        if ms < 60_000 {
            format!("{}.{}s", ms / 1000, (ms % 1000) / 100)
        } else {
            format!("{}m{:02}s", ms / 60_000, (ms / 1000) % 60)
        }
    }
}

pub fn build(args: BuildArgs) -> Result<(), Error> {
    for t in args
        .tag
        .into_iter()
        .chain(args.extra_tags.iter().map(String::as_str))
    {
        super::imagecache::refuse_pin_name(t, "build -t")?;
    }
    let tag = args.tag.unwrap_or_default().to_string();
    let started = std::time::Instant::now();
    step_clock::begin(&tag);
    crate::progress::quiet_flag(args.quiet);
    // THE SAME LIVE VIEW `compose up` DRAWS, for a build on its own on a terminal: one row for the
    // image, the step it is on and how long that step took last time; what the RUNs print goes above
    // it. Not under `compose`, which starts its builds with `--progress json` and draws them itself.
    let board = crate::progress::Board::start("kern build", "");
    if board.is_some() {
        kern_common::set_live_view(true);
        crate::progress::service(&tag, "building", "");
    }
    let result = build_inner(args);
    step_clock::end(result.is_ok());
    if board.is_some() {
        match &result {
            Ok(()) => crate::progress::service(&tag, "completed", ""),
            Err(e) => crate::progress::service(&tag, "failed", &e.to_string()),
        }
        drop(board);
        kern_common::set_live_view(false);
    }
    if result.is_err() && kern_common::progress_mode() == kern_common::ProgressMode::Quiet {
        crate::builds::print_failed_tail(15);
    }
    // A FAILED BUILD IS AN EVENT TOO: the stream must end in an answer either way.
    if let Err(e) = &result {
        kern_common::progress_event(
            "build_done",
            &format!(
                "\"image\":{},\"ok\":false,\"ms\":{},\"error\":{}",
                kern_common::json_str(&tag),
                started.elapsed().as_millis(),
                kern_common::json_str(&e.to_string())
            ),
        );
    }
    result
}

fn build_inner(args: BuildArgs) -> Result<(), Error> {
    let mut platforms: Vec<kern_oci::Platform> = Vec::new();
    for p in args.platforms {
        let p = kern_oci::Platform::parse(p).map_err(|e| Error::Build(e.to_string()))?;
        if !platforms.contains(&p) {
            platforms.push(p);
        }
    }
    let tag = args
        .tag
        .filter(|t| !t.is_empty())
        .ok_or(Error::Usage("build needs -t <name[:tag]>"))?;
    // A NAME REBUILT FOR ONE PLATFORM IS NO LONGER A LIST: its old variants would otherwise be what
    // `kern push` publishes.
    let drop_list = |name: &str| {
        let _ = std::fs::remove_file(platforms_file(name));
    };
    match platforms.as_slice() {
        [] => {
            build_one(args)?;
            drop_list(tag);
            args.extra_tags.iter().for_each(|t| drop_list(t));
            Ok(())
        }
        [one] => {
            with_image_platform(Some(one.clone()), || build_one(args))?;
            drop_list(tag);
            args.extra_tags.iter().for_each(|t| drop_list(t));
            stamp_architecture(tag, one)?;
            for extra in args.extra_tags {
                stamp_architecture(extra, one)?;
            }
            Ok(())
        }
        many => {
            let mut variants: Vec<(kern_oci::Platform, String)> = Vec::new();
            for p in many {
                let variant = platform_variant_tag(tag, p);
                kern_common::progress!("→ building for {}/{} as {variant}", p.os, p.arch);
                let one = BuildArgs {
                    tag: Some(&variant),
                    extra_tags: &[],
                    ..args
                };
                with_image_platform(Some(p.clone()), || build_one(one))?;
                stamp_architecture(&variant, p)?;
                variants.push((p.clone(), variant));
            }
            let host = kern_oci::Platform::host();
            let primary = variants
                .iter()
                .find(|(p, _)| *p == host)
                .or_else(|| variants.first())
                .map(|(_, v)| v.clone())
                .ok_or(Error::Usage("build --platform needs at least one platform"))?;
            crate::commands::tag(&primary, tag)?;
            write_platforms(tag, &variants)?;
            for extra in args.extra_tags {
                crate::commands::tag(tag, extra)?;
                write_platforms(extra, &variants)?;
            }
            Ok(())
        }
    }
}

/// The local name of one platform's variant of `tag`: `repo:tag__linux_arm64`.
pub(crate) fn platform_variant_tag(tag: &str, p: &kern_oci::Platform) -> String {
    let full = kern_oci::normalize_ref(tag);
    let (repo, t) = kern_oci::split_tag(&full).unwrap_or((full.as_str(), "latest"));
    format!(
        "{repo}:{t}{}",
        crate::commands::imagecache::platform_suffix(p)
    )
}

/// Where a multi-platform image lists its variants: `<cache>/<stem>.platforms`.
fn platforms_file(tag: &str) -> std::path::PathBuf {
    cache_dir().join(format!("{}.platforms", sanitize_ref(tag)))
}

/// Write which platform an image is into its config, where the build did not (a `FROM scratch`
/// image has no base to inherit it from).
fn stamp_architecture(tag: &str, p: &kern_oci::Platform) -> Result<(), Error> {
    let file = cache_dir().join(format!("{}.image", sanitize_ref(tag)));
    let mut config = read_image_config(&file);
    if config.architecture.as_deref() != Some(p.arch.as_str()) {
        config.architecture = Some(p.arch.clone());
        write_image_config(&file, &config)
            .map_err(|e| Error::Build(format!("image config for '{tag}': {e}")))?;
    }
    Ok(())
}

/// Record a multi-platform image's variants beside it: one `<os>/<arch> <variant tag>` per line.
fn write_platforms(tag: &str, variants: &[(kern_oci::Platform, String)]) -> Result<(), Error> {
    let body: String = variants
        .iter()
        .map(|(p, v)| format!("{}/{} {v}\n", p.os, p.arch))
        .collect();
    std::fs::write(platforms_file(tag), body)
        .map_err(|e| Error::Build(format!("platforms of '{tag}': {e}")))
}

/// A multi-platform image's variants, as [`write_platforms`] recorded them, or `None` for an image
/// of one platform.
pub(crate) fn read_platforms(tag: &str) -> Option<Vec<(kern_oci::Platform, String)>> {
    let body = std::fs::read_to_string(platforms_file(tag)).ok()?;
    let list: Vec<(kern_oci::Platform, String)> = body
        .lines()
        .filter_map(|l| {
            let (p, v) = l.trim().split_once(' ')?;
            Some((kern_oci::Platform::parse(p).ok()?, v.trim().to_string()))
        })
        .collect();
    (!list.is_empty()).then_some(list)
}

/// A RUN for another platform needs the kernel to run that architecture's binaries, inside a user
/// namespace: a binfmt_misc handler for it with the F flag (the interpreter opened when it was
/// registered, so it works whatever the box's root holds). Asked once per RUN of such a build, and
/// refused BEFORE the box starts with what to install, instead of an "exec format error" from inside.
pub(crate) fn check_emulation(p: &kern_oci::Platform) -> Result<(), Error> {
    match emulation_missing(p) {
        None => Ok(()),
        Some(why) => Err(Error::Build(format!(
            "a RUN for {}/{}: {why}, or build on a {} machine",
            p.os, p.arch, p.arch
        ))),
    }
}

/// The same question for `kern run --platform`, refused in the run's own words before anything is
/// pulled: a RUN and a Dockerfile are not what the reader asked about.
pub(crate) fn check_run_emulation(p: &kern_oci::Platform) -> Result<(), Error> {
    match emulation_missing(p) {
        None => Ok(()),
        Some(why) => Err(Error::Cli(format!(
            "--platform {}/{}: {why}, or run it on a {} machine",
            p.os, p.arch, p.arch
        ))),
    }
}

/// Why this kernel cannot run `p`'s binaries in a box, with what to install; `None` when it can.
fn emulation_missing(p: &kern_oci::Platform) -> Option<String> {
    if p.is_host() {
        return None;
    }
    let qemu = match p.arch.as_str() {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        "386" => "i386",
        other => other,
    };
    let entry = format!("/proc/sys/fs/binfmt_misc/qemu-{qemu}");
    let body = std::fs::read_to_string(&entry).unwrap_or_default();
    let why = emulation_problem(&p.arch, &entry, &body)?;
    // ROSETTA ANSWERS amd64 IN A MAC'S VM. Lima registers Apple's translator as `rosetta` (interpreter
    // /mnt/lima-rosetta/rosetta, flags OCF, so it is opened at registration and works inside a box):
    // MEASURED on a Mac mini with `--rosetta`, while kern looked for qemu-x86_64 only and refused.
    if p.arch == "amd64" {
        let rosetta = "/proc/sys/fs/binfmt_misc/rosetta";
        let body = std::fs::read_to_string(rosetta).unwrap_or_default();
        if !body.is_empty() && emulation_problem(&p.arch, rosetta, &body).is_none() {
            return None;
        }
    }
    // On a Mac (the shim says so) the VM is kern's installer's, and the installer turns Rosetta on.
    if crate::global_env("KERN_HOST_SHARED").is_some() && p.arch == "amd64" {
        return Some(format!(
            "{why}. On a Mac, run kern's install line again: it turns on Rosetta in kern's VM, which \
             runs amd64 images"
        ));
    }
    Some(format!(
        "{why}. Install qemu-user with its binfmt registration (Debian/Ubuntu: apt install \
         qemu-user-static, which registers it with the F flag)"
    ))
}

/// What is wrong with a binfmt_misc entry `body` (read from `entry`) for running `arch` in a box, or
/// `None` when it is usable: enabled, and registered with the F flag.
fn emulation_problem(arch: &str, entry: &str, body: &str) -> Option<String> {
    let enabled = body.lines().next().map(str::trim) == Some("enabled");
    let fix_binary = body
        .lines()
        .find_map(|l| l.strip_prefix("flags:"))
        .is_some_and(|f| f.contains('F'));
    if enabled && fix_binary {
        return None;
    }
    Some(if body.is_empty() {
        format!("this kernel has no binfmt handler for {arch} ({entry} does not exist)")
    } else if !enabled {
        format!("the binfmt handler for {arch} is disabled ({entry})")
    } else {
        format!("the binfmt handler for {arch} lacks the F flag ({entry}), so it cannot run inside a box")
    })
}

/// Give a built image its history, as `docker history` lists it: the history of the image its final
/// stage starts from (through any stages it starts from in turn; none for `scratch`), then one
/// step per instruction of those stages, the instruction as written. RECOMPUTED WHOLE at every
/// build, so a build answered from the layer cache, which may not rewrite the image's config,
/// cannot list its steps twice. `RUN`, `COPY`, `ADD` and `WORKDIR` make a layer; the others
/// (`ENV`, `CMD`, `LABEL`, ...) are metadata, as Docker marks them.
///
/// A build that made no new layer (`unchanged` holds the history from before it) and lists the
/// same steps keeps the times it had, as Docker keeps the image id of a fully cached build: the
/// history goes into the config `kern push` and `kern save` write, so new times would give the same
/// image a new digest.
fn record_build_history(
    tag: &str,
    text: &str,
    instrs: &[crate::dockerfile::Instr],
    target: Option<&str>,
    unchanged: Option<Vec<kern_oci::HistoryEntry>>,
) {
    let stages = crate::dockerfile::stage_lines(text);
    let froms: Vec<(&str, Option<&str>)> = instrs
        .iter()
        .filter_map(|i| match i {
            crate::dockerfile::Instr::From { image, as_name } => {
                Some((image.as_str(), as_name.as_deref()))
            }
            _ => None,
        })
        .collect();
    if froms.is_empty() || stages.len() != froms.len() {
        return;
    }
    let stage_named = |name: &str, before: usize| {
        froms[..before]
            .iter()
            .position(|(_, n)| n.is_some_and(|n| n.eq_ignore_ascii_case(name)))
    };
    let last = froms.len() - 1;
    let final_ix = target
        .and_then(|t| stage_named(t, froms.len()))
        .unwrap_or(last);
    // The chain of stages, final first, back to the one that starts from an image or scratch.
    let mut chain = vec![final_ix];
    while let Some(parent) = chain.last().and_then(|&ix| stage_named(froms[ix].0, ix)) {
        chain.push(parent);
    }
    chain.reverse();
    let root = froms[chain[0]].0;
    let mut history = if root.eq_ignore_ascii_case("scratch") {
        Vec::new()
    } else {
        let cache = cache_dir();
        [kern_oci::normalize_ref(root), root.to_string()]
            .iter()
            .map(|r| cache.join(format!("{}.image", sanitize_ref(r))))
            .find(|f| f.exists())
            .map(|f| read_image_config(&f).history)
            .unwrap_or_default()
    };
    let created = kern_common::rfc3339(registry::now_unix());
    for ix in chain {
        for line in &stages[ix] {
            let kw = line.split_whitespace().next().unwrap_or_default();
            history.push(kern_oci::HistoryEntry {
                created: Some(created.clone()),
                created_by: line.clone(),
                comment: Some("kern build".to_string()),
                empty_layer: !["RUN", "COPY", "ADD", "WORKDIR"]
                    .iter()
                    .any(|k| kw.eq_ignore_ascii_case(k)),
                layer_size: None,
            });
        }
    }
    let cache = cache_dir();
    let safe = sanitize_ref(tag);
    let cfgfile = cache.join(format!("{safe}.image"));
    if !cfgfile.exists() {
        return;
    }
    let mut cfg = read_image_config(&cfgfile);
    let same_steps = |a: &[kern_oci::HistoryEntry], b: &[kern_oci::HistoryEntry]| {
        a.len() == b.len()
            && a.iter()
                .zip(b)
                .all(|(x, y)| x.created_by == y.created_by && x.empty_layer == y.empty_layer)
    };
    cfg.history = match unchanged {
        Some(before) if same_steps(&before, &history) => before,
        _ => history,
    };
    super::imagecache::replace_image_config(&cache, &safe, &cfgfile, &cfg);
}

/// What a RUN runs with: the image's configuration so far, and in its environment the ARGs too. One of the name of an ENV is here
/// only when it comes after it, and wins.
fn with_args(
    config: &kern_oci::ImageConfig,
    args: &std::collections::BTreeMap<String, String>,
) -> kern_oci::ImageConfig {
    let mut with = config.clone();
    for (k, v) in args {
        set_config_env(&mut with.env, k, v);
    }
    with
}

/// `--chown` in a layer's key: without it, one added to a COPY already built found the layer that was there, and changed nothing.
fn key_owner(chown: Option<&str>) -> String {
    chown.map_or(String::new(), |c| format!("+CHOWN={c}"))
}

fn build_one(args: BuildArgs) -> Result<(), Error> {
    let tag = args
        .tag
        .filter(|t| !t.is_empty())
        .ok_or(Error::Usage("build needs -t <name[:tag]>"))?;
    let (ctx, dfcanon) = resolve_build_inputs(&args)?;
    let text = std::fs::read_to_string(&dfcanon)
        .map_err(|e| Error::Build(format!("cannot read {}: {e}", dfcanon.display())))?;
    let bmap = build_arg_map(&args)?;
    let instrs = crate::dockerfile::parse(&text, &bmap).map_err(Error::Build)?;
    // Read before anything runs, so a malformed `--secret` fails the build at its first line.
    super::buildmounts::set_build_inputs(
        args.secrets,
        args.ssh,
        args.no_cache,
        args.build_contexts,
    )?;
    let instrs = from_named_contexts(instrs)?;

    let cache = cache_dir();
    own_only_dir(&cache).map_err(|e| Error::Oci(format!("cache dir: {e}")))?;
    let _images = crate::registry::claim_images(&cache, "", &images_of_build(&args, tag, &instrs));
    // A private, mutable build tree, cleaned up on every exit (a stale one from a crashed build is
    // cleared first). Keyed by pid so concurrent builds don't collide.
    let work = cache.join(format!(".build-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| Error::Sandbox(format!("build dir: {e}")))?;
    // Multi-stage (a second `FROM`, or any `COPY --from`) is orchestrated across stages; a single-stage
    // build goes straight to `build_run`, byte-for-byte unchanged.
    let multi = instrs
        .iter()
        .skip(1)
        .any(|i| matches!(i, crate::dockerfile::Instr::From { .. }))
        || instrs
            .iter()
            .any(|i| matches!(i, crate::dockerfile::Instr::Copy { from: Some(_), .. }));

    // ── Build history ──
    // Mint an id, lint the Dockerfile (advisory → drives the `warn` status), and pre-write a `running`
    // record so a build killed mid-flight (Ctrl-C) still leaves an "interrupted" trace. `Capture`
    // redirects stderr into the record's log for the build's lifetime (teed live to the terminal), so
    // `kern build logs <id>` shows the real transcript incl. child RUN output.
    let started = registry::now_unix();
    let id = crate::builds::new_id(started, std::process::id());
    let warns = crate::dockerfile::lint(&instrs);
    let mut rec = crate::builds::Record {
        id: id.clone(),
        tag: tag.to_string(),
        dockerfile: dfcanon.display().to_string(),
        context: ctx.display().to_string(),
        started,
        duration_ms: 0,
        status: crate::builds::Status::Running,
        warnings: warns.len() as u32,
        size: 0,
        // Recorded at the same moment as the pid, so the pair identifies THIS process and a later
        // reader cannot mistake a recycled pid for a build still in flight.
        pid_starttime: registry::proc_starttime(std::process::id() as i32),
        error: String::new(),
        // Filled in when the build ends: the choice is made per stage, inside `build_run`.
        strategy: String::new(),
    };
    let _ = crate::builds::write(&rec);
    // A READER THAT GOES AWAY DOES NOT END THE BUILD HALFWAY. kern restores SIGPIPE's default
    // (main.rs), so `kern build ... | head -1` used to die at its own `built` line, BEFORE the
    // record was finalized: the image existed and `kern builds` said `interrupted` (measured).
    // Ignored from here until the record is written; restored by the guard, so every line printed
    // after it (an extra `-t`'s `tagged`) behaves as every Unix tool does. A RUN box is kern
    // re-executed, and its `main` restores the default for the workload, so no RUN inherits this.
    let _sigpipe = SigpipeIgnored::new();
    let capture = crate::builds::Capture::start(&id);
    for w in &warns {
        if !args.quiet {
            // `kern: warning:`, like every other diagnostic: the SDK separates kern's voice from
            // the workload's by that prefix, and a bare `warning:` is invisible to it.
            eprintln!("kern: warning: {w}");
        }
    }
    // The image's layer list before the build: unchanged after it, the build made nothing new.
    let (cache, safe) = (cache_dir(), sanitize_ref(tag));
    let layers_file = cache.join(format!("{safe}.layers"));
    let layers_before = std::fs::read(&layers_file).ok();
    // And its history, read now: the build rewrites the config before the history is recorded.
    let history_before = layers_before
        .as_ref()
        .map(|_| read_image_config(&cache.join(format!("{safe}.image"))).history);
    let t0 = std::time::Instant::now();
    let result = if multi {
        build_multi_stage(args.quiet, tag, &ctx, &work, &instrs, args.target)
    } else {
        build_run(args.quiet, tag, &ctx, &work, &instrs)
    };
    if result.is_ok() {
        let unchanged = history_before.filter(|_| {
            layers_before.is_some() && std::fs::read(&layers_file).ok() == layers_before
        });
        record_build_history(tag, &text, &instrs, args.target, unchanged);
    }
    super::buildmounts::finish_build(); // the key agents `--ssh id=<key>` started
    remove_build_tree(&work); // overlay leaves mode-000 workdirs; force-clean so nothing leaks
                              // Finalize the record: outcome from `result`, size read back the way `images()` computes it. Drop
                              // the capture (restores stderr) before appending the summary so it lands after the transcript.
    rec.duration_ms = t0.elapsed().as_millis() as u64;
    rec.strategy = taken_strategy();
    match &result {
        Ok(()) => {
            rec.status = if rec.warnings > 0 {
                crate::builds::Status::Warn
            } else {
                crate::builds::Status::Ok
            };
            rec.size = image_size(&cache, &sanitize_ref(&rec.tag));
        }
        Err(e) => {
            rec.status = crate::builds::Status::Failed;
            rec.error = e.to_string();
        }
    }
    drop(capture);
    let _ = crate::builds::write(&rec);
    // THE REASON A BUILD FAILED IS IN ITS LOG, not only in `kern build inspect`: it is printed by the
    // caller after the capture has ended, so the transcript never held it (reported).
    if let Err(e) = &result {
        crate::builds::append_log(&id, &format!("error: {e}"));
    }
    crate::builds::append_log(
        &id,
        &format!(
            "--- {} in {}ms · {} ---",
            rec.label(),
            rec.duration_ms,
            rec.tag
        ),
    );
    // `[kern] build_keep`: the record just written is the newest, so it is always among the kept.
    // After the summary line, so this build's own log is complete before anything is counted.
    let _ = crate::builds::prune_to_config();
    drop(_sigpipe);
    result?;
    // EVERY OTHER `-t` IS APPLIED HERE, and only after the build has succeeded: naming an image that
    // does not exist is what `tag` refuses, and naming one that failed would be worse than losing the
    // name. A failure to apply one is RETURNED rather than warned - the caller's next line is a
    // `push` of that exact name, and a warning on stderr does not stop it.
    //
    // `tag` is content-shared (a layered image's manifest is copied, its layers are referenced), so
    // this costs a manifest write per name and not a second build. A repeated name is a no-op there,
    // so `-t x -t x` does not need de-duplicating here.
    //
    // [`tag`] announces each name itself (`tagged '<built>' → '<extra>'`), which says both what was
    // built and what it is now also called. Printing a second line here said the same thing twice,
    // and repeating the "run: kern box …" hint per name would suggest N images where there is one.
    for extra in args.extra_tags {
        crate::commands::tag(tag, extra)?;
    }
    Ok(())
}

/// Which stage `--target <name>` selects, or the refusal.
///
/// A FUNCTION SO THE DECISION CAN BE ASSERTED. It decides which image a build produces, and a wrong
/// answer here is a stack running an image nobody asked for - the failure `--target` exists to
/// prevent, so it must not be reachable only through a full build.
///
/// AN UNKNOWN NAME IS REFUSED, WITH THE LIST. Falling back to the last stage would build a working
/// image that is the wrong one, silently. The available names are printed because a bad target is
/// almost always a typo or a rename, and the reader then has the answer in front of them.
///
/// An unnamed stage (a bare `FROM x` with no `AS`) can never be selected: Docker cannot name it
/// either, so matching it would invent a spelling that works only here.
fn resolve_target_stage(stage_names: &[Option<String>], target: &str) -> Result<usize, Error> {
    let want = target.trim();
    stage_names
        .iter()
        .position(|n| n.as_deref().is_some_and(|n| n == want))
        .ok_or_else(|| {
            let known: Vec<&str> = stage_names.iter().filter_map(|n| n.as_deref()).collect();
            Error::Build(format!(
                "--target '{want}': no stage by that name in this Dockerfile{}",
                if known.is_empty() {
                    " (it names none)".to_string()
                } else {
                    format!(" (it has: {})", known.join(", "))
                }
            ))
        })
}

fn build_multi_stage(
    quiet: bool,
    tag: &str,
    ctx: &std::path::Path,
    work: &std::path::Path,
    instrs: &[crate::dockerfile::Instr],
    target: Option<&str>,
) -> Result<(), Error> {
    use crate::dockerfile::Instr;
    // Split into stages at each FROM. `stages[i]` = the instruction slice for stage i (starts with FROM).
    let from_idxs: Vec<usize> = instrs
        .iter()
        .enumerate()
        .filter(|(_, x)| matches!(x, Instr::From { .. }))
        .map(|(i, _)| i)
        .collect();
    // Stage names in order, for resolving `--from=<name>` (mirrors the parser).
    let stage_names: Vec<Option<String>> = from_idxs
        .iter()
        .map(|&i| match &instrs[i] {
            Instr::From { as_name, .. } => as_name.clone(),
            _ => None,
        })
        .collect();
    // `--target`: TRUNCATE THE BUILD AT THE NAMED STAGE, which then becomes the final one and takes
    // the user's tag. Everything after it is not built at all, which is the point of the flag: a
    // `development` target must not pay for the `production` stage, and on many Dockerfiles the later
    // stages cannot even run in a dev tree.
    //
    // AN UNKNOWN NAME IS REFUSED, WITH THE LIST. Falling back to the last stage would build a working
    // image that is the wrong one, silently - the failure this flag exists to prevent. The available
    // names are printed because a target is usually a typo or a rename, and the reader has the answer
    // in front of them either way.
    let (instrs, from_idxs, stage_names) = match target {
        None => (instrs, from_idxs, stage_names),
        Some(t) => {
            let k = resolve_target_stage(&stage_names, t)?;
            // The kept slice ends where the NEXT stage begins, or at the end for the last one.
            let end = from_idxs.get(k + 1).copied().unwrap_or(instrs.len());
            (
                &instrs[..end],
                from_idxs[..=k].to_vec(),
                stage_names[..=k].to_vec(),
            )
        }
    };
    let n = from_idxs.len();
    let pid = std::process::id();
    // Temp tags for the non-final stages, cleaned up at the end (whatever happens).
    let mut stage_tags: Vec<String> = Vec::with_capacity(n);
    // Set when the LAST stage's `FROM` named an earlier stage: its overlay chain then rests on a temp
    // tag that `cleanup_stage_tags` is about to delete.
    let mut final_rests_on_stage = false;
    let cleanup_stage_tags = |tags: &[String]| {
        for t in tags {
            let _ = drop_cached_image(t);
        }
    };

    // WHOLE-BUILD flat cache. Intermediate stages get throwaway pid-based temp tags (below) that are
    // deleted at the end, so they can't cache individually - but we CAN cache the final result: key the
    // whole multi-stage build by ALL instructions (every FROM ref, RUN, COPY dst - captured by `Debug`)
    // + the bytes of every context COPY source (`.dockerignore`-aware). If the final tag already holds
    // exactly this build, skip it entirely. Content-addressed → any change to any stage / file / FROM
    // rebuilds; never serves a stale image. Only hits when the final image is FLAT (`<safe>` dir); a
    // LAYERED final stage already caches per-layer, and the `is_dir` guard means a stale `.flatkey`
    // there can't false-hit. A base that is another image now under the same name is seen (`image_now`).
    let ms_ig = crate::dockerignore::DockerIgnore::load(ctx);
    let ms_ctx_root = std::fs::canonicalize(ctx).unwrap_or_else(|_| ctx.to_path_buf());
    // `2`: under the key without it, what a stage gave could be the context's, another stage's or nothing (`prepare_stage`).
    let ms_key = flat_image_key("multistage2", instrs, ctx, &ms_ctx_root, ms_ig.as_ref());
    if flat_cache_hit(tag, &ms_key) {
        // Nothing was built, so no stage chose a path: the record says that rather than carrying a
        // value from a previous build in this process.
        note_strategy("cached: multi-stage image unchanged".to_string());
        if !quiet {
            kern_common::progress_step!("  [cached · multi-stage image unchanged]");
        }
        announce_built(tag);
        return Ok(());
    }

    for si in 0..n {
        let start = from_idxs[si];
        let end = from_idxs.get(si + 1).copied().unwrap_or(instrs.len());
        let is_last = si == n - 1;
        let stage_tag = if is_last {
            tag.to_string()
        } else {
            format!("{STAGE_TAG_PREFIX}{pid}-{si}")
        };

        // Prepare this stage's rewritten instructions + sub-context (all the `COPY --from` handling and
        // its cleanup live in the helper, so this loop stays a straight-line `?`).
        let subctx = work.join(format!("from-{si}"));
        let prep = match prepare_stage(&instrs[start..end], &stage_tags, &stage_names, si, &subctx)
        {
            Ok(p) => p,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&subctx);
                cleanup_stage_tags(&stage_tags);
                return Err(e);
            }
        };
        let StagePrep {
            stage_instrs,
            from_stage,
        } = prep;
        // Only the FINAL stage's dependency matters. An intermediate stage that rests on an earlier
        // one is itself a temp tag that gets dropped; nothing survives to reference it. The final
        // image is the one artifact that outlives the build, and if its chain rests on a temp tag it
        // has to be materialised before the cleanup below.
        if is_last {
            final_rests_on_stage = from_stage;
        }

        let stage_work = work.join(format!("s{si}"));
        let _ = std::fs::create_dir_all(&stage_work);
        if let Err(e) = build_run(quiet, &stage_tag, ctx, &stage_work, &stage_instrs) {
            cleanup_stage_tags(&stage_tags);
            return Err(e);
        }
        if !is_last {
            stage_tags.push(stage_tag);
        }
    }
    // MATERIALISE BEFORE THE CLEANUP, and the order is the whole correctness of `FROM <stage>`.
    //
    // `COPY --from` takes FILES out of a stage, so the product owns them and the stage can go. `FROM
    // <stage>` makes the stage the product's BASE: the final image's overlay chain rests on the temp
    // tag, and `cleanup_stage_tags` deletes that tag's layer directory. MEASURED without this step:
    // the build printed `built` and the image would not run (`registry: no layers in manifest`) - a
    // loud failure at build time traded for a silent one at run time.
    //
    // Keeping the temp tag instead is worse, not better: the tags are `kern-stage-<pid>-<i>`, so
    // leaving one alive leaks an image under a name nobody recognises, and the first `kern gc
    // --images` deletes it and breaks an image that worked yesterday. A delayed failure is the worst
    // of the three.
    //
    // So the final image is squashed into a flat rootfs it OWNS. The merge is read from the
    // KERNEL-MERGED overlay view, never hand-rolled: a bottom-up copy of the raw layer dirs
    // re-includes a file a higher layer deleted, both for a per-file `.wh.` whiteout and for an
    // OPAQUE directory (`rm -rf d && mkdir d`), which is how a secret removed in a build step
    // reappears in the shipped image. Same reader the push path uses, for the same reason.
    //
    // FAIL CLOSED: if any part of this cannot be done, the tag is dropped and the build FAILS. A
    // half-materialised image is exactly the silent breakage this block exists to prevent.
    if final_rests_on_stage {
        if let Err(e) = materialize_final_image(tag) {
            let _ = drop_cached_image(tag);
            cleanup_stage_tags(&stage_tags);
            return Err(e);
        }
    }
    cleanup_stage_tags(&stage_tags);
    // Stamp the whole-build key on the final tag so the NEXT identical multi-stage build hits the cache
    // above (overwrites the last stage's per-stage key that its `build_run` wrote). Harmless on a
    // layered final image - the `is_dir` guard in `flat_cache_hit` never false-hits on it.
    write_flat_key(tag, &ms_key);
    Ok(())
}

/// Every image a build reads or writes: its tags, what its stages start from and copy from, and the
/// stages' own.
fn images_of_build(
    args: &BuildArgs,
    tag: &str,
    instrs: &[crate::dockerfile::Instr],
) -> Vec<String> {
    use crate::dockerfile::{CopyFrom, Instr};
    let mut images = vec![tag.to_string()];
    images.extend(args.extra_tags.iter().cloned());
    let mut stages = 0;
    for i in instrs {
        match i {
            Instr::From { image, .. } => {
                images.push(image.clone());
                images.push(format!("{STAGE_TAG_PREFIX}{}-{stages}", std::process::id()));
                stages += 1;
            }
            Instr::Copy {
                from: Some(CopyFrom::Image(image)),
                ..
            } => images.push(image.clone()),
            Instr::RunMounts(m) => images.extend(m.iter().filter_map(|m| m.from.clone())),
            _ => {}
        }
    }
    images
}

/// Put the image made at `new` where the tag's is, `at`, and then take the old one away.
///
/// THE OLD ONE IS MOVED FIRST AND REMOVED LAST. It was removed first, with what the builder may remove: an image with a
/// directory of another user in it (`RUN chown -R 1000 /x && chmod 700 /x`) lost its other files, the new one found its place
/// taken, and the tag was left half an image. `.old-<pid>` is the name [`super::imagecache::sweep_retired_images`] looks for.
///
/// The two change places in one step, so a container that starts meanwhile finds the one or the other; and the old one stays
/// while a container has it as its root (see [`super::imagecache::set_aside`]).
fn put_in_place(new: &std::path::Path, at: &std::path::Path) -> std::io::Result<()> {
    let aside = super::imagecache::aside_of(at);
    if super::imagecache::exchange(new, at).unwrap_or(false) {
        let _ = std::fs::rename(new, &aside);
        super::imagecache::delete_aside(at, &aside);
        return Ok(());
    }
    let had = match std::fs::rename(at, &aside) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if let Err(e) = std::fs::rename(new, at) {
        if had {
            let _ = std::fs::rename(&aside, at);
        }
        return Err(e);
    }
    if had {
        super::imagecache::delete_aside(at, &aside);
    }
    Ok(())
}

/// Squash `tag`'s overlay chain into a flat rootfs that the tag OWNS, so nothing it references can be
/// deleted out from under it.
///
/// Only used by the multi-stage path, and only when the final stage's `FROM` named an earlier stage:
/// everywhere else an image already owns its layers or shares ones nobody is about to drop.
///
/// # Why the kernel-merged view and not a copy of the layer dirs
///
/// A bottom-up `cp -a` of the raw layers re-includes a file a higher layer DELETED. Two shapes do it:
/// a per-file `.wh.` whiteout, and an OPAQUE directory (`rm -rf d && mkdir d`, recorded in an xattr,
/// with no `.wh.` file anywhere). A secret removed in a build step would reappear in the shipped
/// image. `merged_view_extract` reads the view the kernel has already resolved, which is the only
/// correct reader; a single-layer chain has no cross-layer opaque and is copied directly.
///
/// # Failure modes, all of which return `Err` rather than leaving a partial image
///
/// * the chain will not resolve, or the merged view cannot be extracted (no unprivileged overlay);
/// * the temp tree cannot be created, or the rename onto the tag fails;
/// * the config cannot be written.
///
/// The caller drops the tag on any of them, so the build ends with no image rather than a broken one.
///
/// # What the squash does NOT preserve, measured
///
/// The extraction reads the merged view as a tree of files, so structure that lives BELOW the
/// directory entry does not survive. Measured on a stage built for the purpose:
///
/// | property                     | before | after |
/// |------------------------------|--------|-------|
/// | directory mode, incl. sticky and setgid | 1777, 2755, 0555 | unchanged |
/// | hard link count              | 2      | **1** (two copies) |
/// | sparse file, 8 MB apparent   | 0 blocks | **16384 blocks** (hole filled) |
///
/// NOT INTRODUCED HERE. `push` squashes through the same `merged_view_extract` with the same shape,
/// so an image pushed from kern has always had this; `FROM <stage>` is a second door onto a property
/// that was already there. It is written down because the door is new: an author who never pushes can
/// now reach it, and the cost is disk - a rootfs whose binaries are hard-linked (a coreutils
/// multi-call image) pays a copy per link.
///
/// The directory-mode row is the one that had to be checked rather than assumed: this branch exists
/// because `COPY` was rewriting directory modes, and a second copier that did the same would have
/// reintroduced the defect through the fix for a different one.
fn materialize_final_image(tag: &str) -> Result<(), Error> {
    // TOP first, one path each. The COUNT picks the branch below, and the merged view is what hides a
    // file a later layer deleted: it has to be the real layer count, not the number of `:` in a path.
    let (chain, config) = resolve_image(tag)?;
    let cache = cache_dir();
    let safe = sanitize_ref(tag);
    // A sibling of the final location, so the rename below is within one filesystem.
    let tmp = cache.join(format!(".materialize-{}-{}", safe, std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)
        .map_err(|e| Error::Sandbox(format!("materialize '{tag}': temp dir: {e}")))?;
    if chain.len() >= 2 {
        merged_view_extract(&chain, crate::commands::Extract::Whole, &tmp).inspect_err(|_| {
            let _ = std::fs::remove_dir_all(&tmp);
        })?;
    } else {
        // One layer is already its own merged rootfs: no cross-layer opaque can exist.
        let ok = std::process::Command::new("cp")
            .arg("-a")
            .arg("--reflink=auto")
            .arg("--")
            .arg(format!("{}/.", chain[0]))
            .arg(&tmp)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(Error::Sandbox(format!(
                "materialize '{tag}': could not copy the single-layer rootfs"
            )));
        }
    }
    // Commit in the SAME order the flat build finalises in: put the new form in place first, then
    // drop the layered form, so a failed rename never leaves the tag with neither.
    let flat = cache.join(&safe);
    put_in_place(&tmp, &flat).map_err(|e| {
        let _ = std::fs::remove_dir_all(&tmp);
        Error::Sandbox(format!("materialize '{tag}': finalize: {e}"))
    })?;
    super::imagecache::set_aside(&cache.join(format!("{safe}.diff")));
    let _ = std::fs::remove_file(cache.join(format!("{safe}.base")));
    let _ = std::fs::remove_file(cache.join(format!("{safe}.layers")));
    write_image_config(&cache.join(format!("{safe}.image")), &config)
        .map_err(|e| Error::Sandbox(format!("materialize '{tag}': image config: {e}")))?;
    // Sealed like every other way into the cache: see `imagecache::seal_entry`.
    // `true`: a BUILT image is its own source. The "re-extract an entry an older kern stripped"
    // repair asks a registry for the image, and a local build is on none: MEASURED, a `FROM <stage>`
    // build was re-pulled from registry-1.docker.io/library/<local tag> at its first start.
    let _ = super::imagecache::seal_entry(
        &cache,
        &safe,
        tag,
        super::imagecache::Owners::ThisProcess,
        true,
    );
    Ok(())
}

/// The build body - separated so [`build`] can always clean up the work tree, success or error.
///
/// Prefers a **layered** build: the base stays a shared read-only overlay lower, and RUN/COPY writes
/// accumulate in a persistent upper (the diff) - so the base is **never copied** (closing the
/// base-copy bottleneck). The image is stored as its diff + a `<tag>.base` marker, and
/// Why a build took the FLAT path (copy the base) instead of the layered one (overlay).
///
/// One message used to cover all three, and it named the least likely of them. See where this is
/// decided for the cost of that.
#[derive(Clone, Copy)]
pub(crate) enum FlatReason {
    /// `KERN_BUILD_FLAT=1`: the operator asked for it. Nothing is unavailable.
    Forced,
    /// The unprivileged overlay mount is refused by this kernel. The base is copied because there is
    /// no other way to build here.
    NoUnprivilegedOverlay,
    /// The mount works and kern will not use it: this kernel does not record overlay OPAQUE markers,
    /// so a file deleted in one build step would come back in a `COPY --from` or a push. Measured on
    /// tegra 5.15. The flat path deletes for real, which closes the leak by construction.
    OpaqueNotHonoured,
    /// The opaque probe could not FINISH, so it learned nothing, and a probe that learned nothing is
    /// a flat build like the others. Separate from `OpaqueNotHonoured` because that one is a claim
    /// about the KERNEL: on WSL's 9p the probe's own delete is refused with an I/O error, and telling
    /// that user their kernel omits opaque markers sends them to look at the wrong thing. The code is
    /// the child's exit status, so the cause is reportable rather than guessed.
    OpaqueProbeFailed(i32),
}

/// WHICH WAY THE LAST BUILD STRATEGY DECISION WENT, for the record `build` finalises.
///
/// The decision is made deep in `build_run`, once per STAGE, and the record belongs to the whole
/// build; threading a `&mut` down every call would put the record in the signature of functions that
/// have no other business with it. A slot the decision writes and the finaliser reads keeps that out
/// of the API. For a multi-stage build the LAST stage's choice is the one kept: that is the stage
/// whose layers the final image is made of. `kern build` is single-threaded, and this is only ever
/// touched by it, so an ordinary mutex would do; the atomic-free `Mutex<String>` is the simplest thing
/// that cannot be read half-written.
static BUILD_STRATEGY: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Record how this stage is being built. Overwrites, so the last stage wins (see [`BUILD_STRATEGY`]).
fn note_strategy(what: String) {
    if let Ok(mut slot) = BUILD_STRATEGY.lock() {
        *slot = what;
    }
}

/// Take what [`note_strategy`] left, clearing it so the next build in this process starts empty.
fn taken_strategy() -> String {
    BUILD_STRATEGY
        .lock()
        .map(|mut slot| std::mem::take(&mut *slot))
        .unwrap_or_default()
}

/// What to do about an opaque-marker probe that could not run, by the step that failed (the child's
/// exit code). One spelling for the refusal of a layered base and for the flat build's own line.
pub(crate) const fn opaque_probe_remedy(code: i32) -> &'static str {
    match code {
        15 | 16 => {
            "the probe could not delete and recreate a directory in its own overlay, which is \
                    the filesystem under $XDG_CACHE_HOME refusing it (measured on WSL's 9p); point \
                    XDG_CACHE_HOME at a local disk."
        }
        13 | 17 | 18 => {
            "the probe could not mount its own throwaway overlay; `kern doctor` reports \
                         whether this kernel allows one."
        }
        _ => "rebuild the base with KERN_BUILD_FLAT=1 so it is a single layer.",
    }
}

impl FlatReason {
    /// The clause the build line prints, worded to complete `[flat · ___, copying the base]`.
    pub(crate) const fn why(self) -> &'static str {
        match self {
            Self::Forced => "KERN_BUILD_FLAT=1",
            Self::NoUnprivilegedOverlay => "unprivileged overlay unavailable",
            Self::OpaqueNotHonoured => {
                "this kernel does not record overlay opaque markers, so a layered build could \
                 resurrect a deleted file"
            }
            // Not `const`, so this arm carries the code: `why` stays `&'static str` by keeping the
            // number out of it, and the caller that needs it says so.
            Self::OpaqueProbeFailed(_) => {
                "the overlay opaque-marker probe could not run here, and an unproven marker is \
                 treated as a missing one"
            }
        }
    }
}

/// [`resolve_image`] stacks it back over the (re-resolvable) base at run. Where unprivileged overlay
/// isn't usable (probed once), it falls back to a **flat** build: copy the base, RUN over a bind
/// mount, store a full rootfs - exactly as before, at the cost of the base copy.
fn build_run(
    quiet: bool,
    tag: &str,
    ctx: &std::path::Path,
    work: &std::path::Path,
    instrs: &[crate::dockerfile::Instr],
) -> Result<(), Error> {
    use crate::dockerfile::Instr;
    let self_exe = std::env::current_exe()
        .map_err(|e| Error::Sandbox(format!("cannot locate the kern binary: {e}")))?;
    let total = instrs.len();

    // FROM is always the first instruction (the parser guarantees it). Resolve the base to an overlay
    // lower: its layers, TOP first (one entry for a pulled image, several for a built one).
    let Some(Instr::From {
        image: base_ref, ..
    }) = instrs.first()
    else {
        return Err(Error::Sandbox("internal: build has no FROM".into()));
    };
    // `build_run` builds ONE stage. A multi-stage Dockerfile is orchestrated by `build_multi_stage`,
    // which calls us once per stage with a single-stage slice - so we never see a second FROM here.
    let last = step_event(
        1,
        total,
        &format!("FROM {base_ref}"),
        Clock::Timed { together: 1 },
    );
    if !quiet {
        kern_common::progress_step!("[1/{total}] FROM {base_ref}{}", step_clock::said(last, 1));
    }
    let (base_lower, base_cfg) = resolve_image(base_ref)?;
    let mut config = base_cfg;
    // The base's repository digest names the base's manifest, not this image: a build has none,
    // as Docker's `RepoDigests` of a built image is empty until it is pushed.
    config.repo_digest = None;

    // Choose the build strategy: layered (overlay, no base copy) unless the user forces a flat build
    // (`KERN_BUILD_FLAT=1`, an escape hatch for a misbehaving overlay) or the probe says overlay
    // isn't usable here. A layered base can only be built on with overlay (cp can't duplicate a colon
    // chain), so require overlay in that case.
    //
    // SECURITY (opaque-dir leak, fail-CLOSED across kernels): a layered build represents `rm -rf dir &&
    // mkdir dir` as an OPAQUE directory in the upper layer - a file the delete hid stays out of the
    // merged view ONLY IF the kernel actually records the opaque. On some rootless overlay kernels it
    // does NOT (measured: tegra 5.15 silently omits it → a secret `rm`'d in a build step reappears in a
    // `COPY --from`/push; rpi/android hard-fail the delete). Where the opaque isn't honoured, layered is
    // UNSAFE, so we fall back to the FLAT build - which copies the base and deletes files for real (no
    // opaque marker involved), closing the leak by construction on every kernel. `probe_opaque_honored`
    // tests this once, in-process, and only matters on the (older/vendor) kernels that lack it; on a
    // modern kernel it's a sub-ms no-op that returns true.
    // WHICH of the three reasons put this build on the flat path, because they are not the same
    // fact and the single message they all produced said the wrong thing for two of them:
    //
    //   * the operator FORCED it - nothing is unavailable;
    //   * the unprivileged overlay mount is refused by this kernel - the message was true here;
    //   * the mount works and kern REFUSES to use it, because this kernel does not record overlay
    //     opaque markers and a layered build would let a file deleted in a step reappear in a
    //     `COPY --from` or a push. That is a deliberate security fallback, and reporting it as a
    //     missing capability hides a decision kern made on the operator's behalf behind an apparent
    //     limitation of their machine. A field report measured 2m49s of base copying on WSL2 and
    //     concluded the cost "may be our host, not kern"; with one message for three causes there
    //     was no way for them to tell which one they had.
    //
    // Evaluated in the same order as the `&&` chain it replaces, so the expensive probe still runs
    // only when the cheap check has not already decided.
    let flat_because = if crate::global_env("KERN_BUILD_FLAT").is_some() {
        Some(FlatReason::Forced)
    } else if !probe_overlay(&self_exe, &base_lower, work) {
        Some(FlatReason::NoUnprivilegedOverlay)
    } else {
        match probe_opaque_honored() {
            crate::commands::OpaqueProbe::Honoured => None,
            crate::commands::OpaqueProbe::NotHonoured => Some(FlatReason::OpaqueNotHonoured),
            crate::commands::OpaqueProbe::Inconclusive(c) => Some(FlatReason::OpaqueProbeFailed(c)),
        }
    };
    let layered = flat_because.is_none();
    // NOTED WHERE THE CHOICE IS MADE, not where it is printed. Recorded at the print site, it was
    // missing from exactly the records a reader most wants it in: a flat build whose whole-build cache
    // HIT returns before the print (so an unchanged rebuild said nothing about why it is slow when it
    // misses), a refused layered base, and in a multi-stage build those returns left an earlier
    // stage's value standing as if it were the last's.
    note_strategy(match flat_because {
        None => "layered".to_string(),
        Some(reason) => format!("flat: {}", reason.why()),
    });
    // A FLAT BUILD COPIES ONE DIRECTORY, and a base built locally is several layers that only an
    // overlay can stack. This asked `base_lower.contains(':')`, which counted the `:` in a PATH as a
    // layer boundary: under a cache such as `colon:cache` a one-layer pulled base looked layered,
    // `probe_overlay` had already failed on the same `:`, and the user on a 7.0 kernel was told to
    // "rebuild on a newer kernel". It is the layer count now, and the message says which of the
    // reasons it was, because only one of them is about the kernel.
    if let (Some(reason), true) = (flat_because, base_lower.len() > 1) {
        return Err(Error::Sandbox(format!(
            "cannot build FROM '{base_ref}': it is a locally built image of {} layers, which only an \
             overlay can stack, and this build is on the flat path ({}). {}",
            base_lower.len(),
            reason.why(),
            match reason {
                FlatReason::Forced => "Unset KERN_BUILD_FLAT to build on it.",
                FlatReason::NoUnprivilegedOverlay => {
                    "`kern doctor` reports whether this kernel allows an unprivileged overlay."
                }
                FlatReason::OpaqueNotHonoured => {
                    "kern refuses the layered path here on purpose; rebuild the base with \
                     KERN_BUILD_FLAT=1 so it is a single layer, or build on a kernel that records \
                     the markers."
                }
                FlatReason::OpaqueProbeFailed(c) => opaque_probe_remedy(c),
            }
        )));
    }
    // Layered mode: per-unit **cached** layers (each RUN batch / COPY / WORKDIR is a content-addressed
    // overlay layer reused on an unchanged rebuild). Feedback-first: name the strategy so a silent flat
    // fallback (slower + a full base copy) never looks like "layered but big".
    if layered {
        if !quiet {
            kern_common::progress_step!("  [layered · base shared, no copy]");
        }
        return build_layered_cached(quiet, tag, ctx, work, instrs, base_ref, &base_lower, config);
    }
    // From here on this is the FLAT fallback only (layered returned above). The whole image is a full
    // copy of the base that COPY/WORKDIR/RUN mutate in place; a bind-mounted box runs each RUN.
    //
    // FLAT CACHE: the flat path has no per-layer cache, so without this an UNCHANGED rebuild (the common
    // case on WSL / kernels without unprivileged overlay) redoes the whole base-copy + RUN + COPY. Key
    // the finished image by its content and, if the tag already holds exactly that image, skip the
    // build. Content-addressed (`flat_image_key`), so a changed Dockerfile / build-arg / copied file
    // busts the key and rebuilds - it never serves a stale image.
    let ig = crate::dockerignore::DockerIgnore::load(ctx);
    let ctx_root = std::fs::canonicalize(ctx).unwrap_or_else(|_| ctx.to_path_buf());
    // The key is the ESCAPED lowerdir: byte-identical to the old `:`-joined string for every path
    // free of `\`, `:` and `,` - exactly the paths that could mount before - so no valid cache moves,
    // and unlike the plain join it cannot make two different layer lists into one key.
    let flat_key = flat_image_key(
        &kern_isolation::overlay_lowerdir(&base_lower),
        instrs,
        ctx,
        &ctx_root,
        ig.as_ref(),
    );
    if flat_cache_hit(tag, &flat_key) {
        if !quiet {
            kern_common::progress_step!("  [cached · flat image unchanged]");
        }
        announce_built(tag);
        return Ok(());
    }
    // A real flat build (cache miss) - now note the base copy (slower than layered).
    if !quiet {
        // AND WHAT THE COPY WILL COST, which is a property of the filesystem and was never stated.
        // `copy_tree` passes `--reflink=auto`: on btrfs/xfs/bcachefs the base is cloned and the line
        // below is nearly free, everywhere else it is a full byte copy of the whole base image. A
        // field report measured 2m49s and 1.9 GB per build and could not tell whether that was kern
        // or their host. It is neither; it is whether this filesystem does copy-on-write.
        let cow = supports_reflink(work);
        // THE PROBE'S STEP, when it was the probe that sent the build here: the remedies differ per
        // step, and the line used to say only that the probe "could not run".
        let probe_step = match flat_because {
            Some(FlatReason::OpaqueProbeFailed(c)) => {
                format!(" (probe step {c}: {})", opaque_probe_remedy(c))
            }
            _ => String::new(),
        };
        kern_common::progress!(
            "  [flat · {}{probe_step}, copying the base{}]",
            flat_because.map_or("no layered build", FlatReason::why),
            match cow {
                Some(true) => " (cloned: this filesystem does copy-on-write)",
                // Short and on ONE line, deliberately. The first version wrapped this with a `\`
                // continuation and `cargo fmt` joined it back with the indentation inside the
                // literal, so the user would have read "the whole base is<35 spaces>re-read".
                // `scripts/flat-continuation.py` caught it on the same file it was written into.
                Some(false) => " in full: no copy-on-write here, so the whole base is re-copied",
                None => "",
            }
        );
    }
    let write_dir = work.join("rootfs");
    // Exactly one layer here: a multi-layer base returned above.
    let Some(base_dir) = base_lower.first() else {
        return Err(Error::Sandbox(format!(
            "FROM '{base_ref}': the base has no layer"
        )));
    };
    copy_tree(std::path::Path::new(base_dir), &write_dir)?;
    // DNS for RUN: seed the host resolv.conf into the copied rootfs so apk/apt resolve; stripped
    // before finalize (if we created it) so the host's DNS servers aren't baked into the image.
    let seeded_resolv = seed_resolv_conf(&write_dir);

    let announce_as = |s: usize, what: String, clock: Clock| {
        let last = step_event(s, total, &what, clock);
        let together = match clock {
            Clock::Timed { together } => together,
            Clock::Untimed => 1,
        };
        if !quiet {
            kern_common::progress_step!("[{s}/{total}] {what}{}", step_clock::said(last, together));
        }
    };
    let announce = |s: usize, what: String| announce_as(s, what, Clock::Timed { together: 1 });
    let mut cmd_from_dockerfile = false;
    let mut run_mounts: Vec<crate::dockerfile::RunMount> = Vec::new();
    let mut run_args = std::collections::BTreeMap::new();
    // The environment as an `ENV` line found it.
    let mut line_env = Vec::new();
    let mut i = 1; // instrs[0] is the FROM handled above
    while i < instrs.len() {
        let step = i + 1;
        match &instrs[i] {
            Instr::From { .. } => i += 1, // only one FROM in single-stage (parser+guard enforced)
            Instr::Args(a) => {
                run_args = a.clone();
                i += 1;
            }
            Instr::RunMounts(m) => {
                run_mounts = m.clone();
                i += 1;
            }
            Instr::Run(argv) => {
                let mounts = std::mem::take(&mut run_mounts);
                let run_config = with_args(&config, &run_args);
                // Batch CONSECUTIVE shell-form RUNs into ONE box, so the per-box overhead (fork+exec
                // + overlay mount) is paid once, not per step. Each original RUN still runs in its own
                // `/bin/sh -c` subshell, chained with `&&` (fail-fast, and Docker's per-RUN cwd reset).
                // An exec-form RUN (`RUN ["a","b"]`) or any non-RUN instruction ends the batch.
                let mut scripts: Vec<&str> = Vec::new();
                let mut j = i;
                while let Some(Instr::Run(a)) = instrs.get(j) {
                    // A RUN WITH MOUNTS RUNS ALONE: the mounts are its own, not the next RUN's.
                    if !mounts.is_empty() && j > i {
                        break;
                    }
                    match run_shell_script(a) {
                        Some(s) => {
                            scripts.push(s);
                            j += 1;
                        }
                        None => break,
                    }
                }
                // ONE BOX, ONE TIME: the batch is timed on its first step, the others say nothing.
                let together = scripts.len();
                for (k, s) in scripts.iter().enumerate() {
                    let clock = if k == 0 {
                        Clock::Timed { together }
                    } else {
                        Clock::Untimed
                    };
                    announce_as(i + 1 + k, format!("RUN {s}"), clock);
                }
                let (run_argv, next) = if scripts.is_empty() {
                    announce(step, format!("RUN {}", display_run(argv))); // exec-form: run alone
                    (argv.clone(), i + 1)
                } else {
                    (combine_run_scripts(&scripts), j)
                };
                let step_mounts = super::buildmounts::resolve_step_mounts(
                    ctx, &mounts, &config, work, step, &self_exe,
                )?;
                run_build_step(
                    &self_exe,
                    false, // flat fallback: bind-mount the copied rootfs
                    &base_lower,
                    work,
                    &write_dir,
                    &run_config,
                    &run_argv,
                    step,
                    &step_mounts,
                )?;
                drop_mountpoints(&write_dir, &base_lower, &step_mounts.targets());
                drop(step_mounts);
                i = next;
            }
            Instr::Copy {
                srcs,
                dst,
                from,
                chmod,
                chown,
                unpack,
                pick,
            } => {
                // What came out of a stage or an image is by itself: the context's ignore file is not about it.
                let (ctx, ig) = match from {
                    Some(crate::dockerfile::CopyFrom::Taken(t)) => (t.dir.as_path(), None),
                    _ => (ctx, ig.as_ref()),
                };
                let owners = crate::dockerfile::CopyFrom::owners(from.as_ref());
                let verb = if *unpack { "ADD" } else { "COPY" };
                announce(step, format!("{verb} {} {dst}", srcs.join(" ")));
                // Expand `*`/`?`/`[…]` globs against the context (Docker does), so `COPY *.txt /d/`
                // copies each match; a literal source passes through. Errors if a glob matches nothing.
                let srcs = rootfs::copy_sources(ctx, srcs, pick, ig)?;
                // Copying multiple sources requires a directory destination (else each would clobber
                // the same name) - error rather than silently keep only the last, like Docker.
                if srcs.len() > 1
                    && !pick.parents
                    && !(dst.ends_with('/') || write_dir.join(dst.trim_start_matches('/')).is_dir())
                {
                    return Err(Error::Sandbox(format!(
                        "COPY with multiple sources needs a directory destination (end '{dst}' with '/')"
                    )));
                }
                rootfs::copy_all(
                    ctx,
                    &srcs,
                    pick,
                    ig,
                    &write_dir,
                    dst,
                    config.workdir.as_deref(),
                    &[],
                    crate::commands::rootfs::CopyMeta {
                        chmod: chmod.as_deref(),
                        chown: chown.as_deref(),
                        unpack: unpack.then_some(work),
                        left_out: None,
                        owners,
                    },
                )?;
                i += 1;
            }
            Instr::AddUrl {
                url,
                dst,
                checksum,
                chmod,
                chown,
                unpack,
            } => {
                announce(step, format!("ADD {url} {dst}"));
                let dl = work.join(format!("addurl{step}"));
                let name = fetch_add_url(url, checksum.as_deref(), &dl)?;
                apply_chmod(&dl.join(&name), chmod.as_deref().or(Some("600")))?;
                copy_into_rootfs(
                    &dl,
                    &name,
                    &write_dir,
                    dst,
                    config.workdir.as_deref(),
                    &[],
                    crate::commands::rootfs::CopyMeta {
                        chmod: None,
                        chown: chown.as_deref(),
                        unpack: unpack.then_some(work),
                        left_out: None,
                        owners: None,
                    },
                )?;
                i += 1;
            }
            Instr::WriteFile {
                content,
                known,
                dst,
                chmod,
                chown,
            } => {
                let content = &crate::dockerfile::inline_file(content, known.as_ref(), &config.env);
                announce(step, format!("COPY (inline heredoc) {dst}"));
                let dl = work.join(format!("inline{step}"));
                write_inline_file(&dl, content)?;
                apply_chmod(&dl.join("f"), chmod.as_deref().or(Some("644")))?;
                copy_into_rootfs(
                    &dl,
                    "f",
                    &write_dir,
                    dst,
                    config.workdir.as_deref(),
                    &[],
                    crate::commands::rootfs::CopyMeta {
                        chmod: None,
                        chown: chown.as_deref(),
                        unpack: None,
                        left_out: None,
                        owners: None,
                    },
                )?;
                i += 1;
            }
            Instr::Env(k, v) | Instr::EnvToo(k, v) => {
                if matches!(instrs[i], Instr::Env(..)) {
                    line_env.clone_from(&config.env);
                }
                // Finish the value HERE: the parser deliberately left references it could not know
                // (the base image's own env) verbatim. See `dockerfile::subst_env`.
                let v = crate::dockerfile::expand_env_value(v, &line_env);
                set_config_env(&mut config.env, k, &v);
                i += 1;
            }
            Instr::Workdir(d) => {
                let wd = resolve_workdir(config.workdir.as_deref(), d);
                // THE COMPONENTS THIS CREATES belong to the build USER, as BuildKit makes them; the
                // ones the image already has are left alone (see `own_created_dirs`).
                let rel = wd.trim_start_matches('/').to_string();
                let write_dir_s = write_dir.to_string_lossy().into_owned();
                let user = config.user.as_deref().and_then(|u| {
                    resolve_user(u, &Accounts::Layers(std::slice::from_ref(&write_dir_s)))
                });
                let (uid, gid) = user.unwrap_or((0, 0));
                let mut missing: Vec<(String, DirOwner)> = Vec::new();
                let mut acc = String::new();
                for part in rel.split('/').filter(|p| !p.is_empty()) {
                    if !acc.is_empty() {
                        acc.push('/');
                    }
                    acc.push_str(part);
                    if std::fs::symlink_metadata(write_dir.join(&acc)).is_err() {
                        missing.push((acc.clone(), DirOwner::Ids(uid, gid)));
                    }
                }
                mkdir_in_rootfs(&write_dir, &wd)?;
                own_created_dirs(&write_dir, &missing);
                config.workdir = Some(wd);
                i += 1;
            }
            Instr::User(u) => {
                config.user = Some(u.clone());
                i += 1;
            }
            Instr::Cmd(_) | Instr::Entrypoint(_) => {
                apply_cmd_entrypoint(&mut config, &instrs[i], &mut cmd_from_dockerfile);
                i += 1;
            }
            Instr::Expose(p) => {
                // DECLARED, not merely announced: see `apply_declaration`. The line still says the
                // port is not published, because that is the part a reader gets wrong.
                apply_declaration(&mut config, &instrs[i]);
                announce(
                    step,
                    format!("EXPOSE {p} (declared by the image - publish with -p at run)"),
                );
                i += 1;
            }
            Instr::Volume(p) => {
                apply_declaration(&mut config, &instrs[i]);
                announce(
                    step,
                    format!(
                        "VOLUME {p} (declared by the image - a box gets an anonymous volume there \
                         unless -v mounts one)"
                    ),
                );
                i += 1;
            }
            // CONFIG-ONLY, like EXPOSE above: a label changes what the image DECLARES and touches no
            // file, so it costs no box and no layer. It used to be dropped at the parser, which is
            // why `images --filter label=` could answer for a pulled image and not for a built one.
            Instr::Label(k, v) => {
                apply_declaration(&mut config, &instrs[i]);
                announce(step, truncate(&format!("LABEL {k}={v}"), 68));
                i += 1;
            }
            // SAID OUT LOUD. An instruction kern parses and does not act on is a difference between
            // what the file asks for and what the image becomes, and a difference nobody is told
            // about is the defect this codebase spends most of its comments on. One line, at the
            // step where the reader is already looking.
            Instr::Dropped { keyword, why } => {
                announce(step, format!("{keyword} - no effect here: {why}"));
                i += 1;
            }
            // CONFIG-ONLY, like CMD/ENTRYPOINT/EXPOSE: they change what the image DECLARES and never
            // the filesystem, so they are applied to `config` and do not advance the layer key.
            // Editing a healthcheck must not bust a cached RUN.
            Instr::Healthcheck { .. } | Instr::StopSignal(_) => {
                apply_declaration(&mut config, &instrs[i]);
                i += 1;
            }
        }
    }
    // Undo the seed so host DNS isn't baked in. EXACT, not a delete: a base that shipped an empty
    // `/etc/resolv.conf` (every Debian and Ubuntu image does) gets its empty file back rather than
    // losing it. See `seed_resolv_conf`.
    restore_resolv_conf(&write_dir, &seeded_resolv);

    // Finalize: commit the new form FIRST (clearing only THIS mode's prior target so the rename can
    // land), THEN drop the OTHER mode's stale artifacts and the sentinel - so a failed rename never
    // leaves the tag with neither the old nor the new image.
    let cache = cache_dir();
    let safe = sanitize_ref(tag);
    // Flat fallback (build_run is only reached when NOT layered - layered returns early above).
    let flat = cache.join(&safe);
    put_in_place(&write_dir, &flat)
        .map_err(|e| Error::Sandbox(format!("finalize image '{tag}': {e}")))?;
    // Drop any stale LAYERED form of this tag (single-diff or multi-layer).
    super::imagecache::set_aside(&cache.join(format!("{safe}.diff")));
    let _ = std::fs::remove_file(cache.join(format!("{safe}.base")));
    let _ = std::fs::remove_file(cache.join(format!("{safe}.layers")));
    write_image_config(&cache.join(format!("{safe}.image")), &config)
        .map_err(|e| Error::Sandbox(format!("image config for '{tag}': {e}")))?;
    // Sealed like every other way into the cache: see `imagecache::seal_entry`.
    // `true`: a BUILT image is its own source. The "re-extract an entry an older kern stripped"
    // repair asks a registry for the image, and a local build is on none: MEASURED, a `FROM <stage>`
    // build was re-pulled from registry-1.docker.io/library/<local tag> at its first start.
    let _ = super::imagecache::seal_entry(
        &cache,
        &safe,
        tag,
        super::imagecache::Owners::ThisProcess,
        true,
    );
    // Record the content key so the NEXT identical build hits the flat cache above and skips the rebuild.
    write_flat_key(tag, &flat_key);
    announce_built(tag);
    Ok(())
}

/// Layered build with a Docker-style **per-unit layer cache**. Each unit - a batched RUN, a COPY, a
/// WORKDIR - is a content-addressed overlay layer keyed by the running chain key (which folds in the
/// previous key + the instruction + its context: ENV/WORKDIR/USER for RUN, the copied file contents
/// for COPY). An unchanged unit is a **cache hit** → its cached layer is stacked as a lower and the
/// unit is NOT re-executed; the first changed unit (and everything after) is a miss and re-runs.
/// Config-only instructions produce no layer: ENV/USER advance the key (they change a later RUN's
/// output), but CMD/ENTRYPOINT/EXPOSE do NOT (they only set config, never the filesystem). The tag
/// stores its base ref + ordered layer keys (`<tag>.layers`); [`resolve_image`] stacks them at run.
#[allow(clippy::too_many_arguments)]
fn build_layered_cached(
    quiet: bool,
    tag: &str,
    ctx: &std::path::Path,
    work: &std::path::Path,
    instrs: &[crate::dockerfile::Instr],
    base_ref: &str,
    base_lower: &[String],
    mut config: kern_oci::ImageConfig,
) -> Result<(), Error> {
    use crate::dockerfile::Instr;
    let self_exe = std::env::current_exe()
        .map_err(|e| Error::Sandbox(format!("cannot locate the kern binary: {e}")))?;
    let lc = layer_cache_dir();
    own_only_dir(&lc).map_err(|e| Error::Sandbox(format!("layer cache: {e}")))?;
    let total = instrs.len();
    let announce_as = |s: usize, what: String, clock: Clock| {
        let last = step_event(s, total, &what, clock);
        let together = match clock {
            Clock::Timed { together } => together,
            Clock::Untimed => 1,
        };
        if !quiet {
            kern_common::progress_step!("[{s}/{total}] {what}{}", step_clock::said(last, together));
        }
    };
    let announce = |s: usize, what: String| announce_as(s, what, Clock::Timed { together: 1 });
    // Overlay lower chain (base first); a layer dir is appended per fs-unit. `key` is the running
    // chained key; `layer_keys` are the produced layers in order (→ the tag's `.layers` manifest).
    // The base arrives TOP first, so reversing it gives this chain's base-first order, one path each.
    let mut chain: Vec<String> = base_lower.iter().rev().cloned().collect();
    // Seed the chain key from the RESOLVED base lower (content-addressed for a locally-built base:
    // its chain of layer keys), not just the ref string - so rebuilding the base busts a child. The
    // escaped lowerdir, for the same reason as the flat key: every key that could exist is unchanged.
    let mut key = layer_key("", &kern_isolation::overlay_lowerdir(base_lower));
    let mut layer_keys: Vec<String> = Vec::new();
    let mut cmd_from_dockerfile = false;
    let mut unit = 0usize;
    // `.dockerignore`/`.kernignore` and the canonical context root are BUILD-INVARIANT - load + resolve
    // them ONCE here instead of re-opening/re-parsing/re-canonicalizing on every COPY instruction.
    let ig = crate::dockerignore::DockerIgnore::load(ctx);
    let ctx_root = std::fs::canonicalize(ctx).unwrap_or_else(|_| ctx.to_path_buf());
    let mut i = 1;
    let mut run_mounts: Vec<crate::dockerfile::RunMount> = Vec::new();
    let mut run_args = std::collections::BTreeMap::new();
    // The environment as an `ENV` line found it.
    let mut line_env = Vec::new();
    while i < instrs.len() {
        // The overlay `lowerdir=` string (all layers + base) must fit ~one kernel page. Stop with a
        // clear message BEFORE the chain overflows and the mount fails with a cryptic EINVAL.
        // The LENGTH does not depend on the order, so this measures the chain as it is rather than
        // cloning the whole list once per instruction just to reverse it.
        if kern_isolation::overlay_lowerdir(&chain).len() > MAX_LOWERDIR_BYTES {
            return Err(Error::Sandbox(
                "build has too many layers to overlay - squash consecutive RUN/COPY steps or reduce \
                 the number of instructions"
                    .into(),
            ));
        }
        let step = i + 1;
        match &instrs[i] {
            Instr::From { .. } => i += 1,
            Instr::Args(a) => {
                run_args = a.clone();
                i += 1;
            }
            Instr::RunMounts(m) => {
                run_mounts = m.clone();
                i += 1;
            }
            Instr::Run(argv) => {
                let mounts = std::mem::take(&mut run_mounts);
                let run_config = with_args(&config, &run_args);
                // Batch consecutive shell-form RUNs (one box + one cache unit); an exec-form RUN or a
                // non-RUN ends the batch.
                let mut scripts: Vec<&str> = Vec::new();
                let mut j = i;
                while let Some(Instr::Run(a)) = instrs.get(j) {
                    // A RUN WITH MOUNTS RUNS ALONE: the mounts are its own, not the next RUN's.
                    if !mounts.is_empty() && j > i {
                        break;
                    }
                    match run_shell_script(a) {
                        Some(s) => {
                            scripts.push(s);
                            j += 1;
                        }
                        None => break,
                    }
                }
                let (run_argv, next, body) = if scripts.is_empty() {
                    (argv.clone(), i + 1, argv.join("\u{0}"))
                } else {
                    (combine_run_scripts(&scripts), j, scripts.join("\u{0}"))
                };
                // The key folds in the ENV/WORKDIR/USER the box runs with (they change the result).
                // THE MOUNTED CONTENT IS AN INPUT, as BuildKit keys it: a changed `uv.lock` behind a
                // bind mount must not reuse the layer built from the old one.
                // A secret, a cache, an SSH agent and a tmpfs key on what they are, never on what they
                // hold (see `mount_cache_key`).
                let mount_key: Vec<String> = mounts
                    .iter()
                    .map(|m| {
                        super::buildmounts::mount_cache_key(m, || {
                            // From an image or stage the identity is its layer set (the cache
                            // directories carry the digest); from the context it is the content.
                            match &m.from {
                                Some(f) => format!(
                                    "{f}\u{3}{}\u{3}{}",
                                    m.source,
                                    resolve_image(f)
                                        .map(|(l, _)| l.join(","))
                                        .unwrap_or_default()
                                ),
                                None => content_hash(
                                    &rootfs::context_path(ctx, &m.source),
                                    &ctx_root,
                                    ig.as_ref(),
                                ),
                            }
                        })
                    })
                    .collect();
                key = layer_key(
                    &key,
                    &format!(
                        "RUN\u{0}{body}\u{0}ENV\u{0}{}\u{0}WD\u{0}{}\u{0}U\u{0}{}\u{0}M\u{0}{}",
                        run_config.env.join("\u{1}"),
                        config.workdir.as_deref().unwrap_or(""),
                        config.user.as_deref().unwrap_or(""),
                        mount_key.join("\u{1}"),
                    ),
                );
                let hit = layer_cached(&lc, &key);
                let mark = if hit { " (cached)" } else { "" };
                if scripts.is_empty() {
                    announce(step, format!("RUN {}{mark}", display_run(argv)));
                } else {
                    let together = scripts.len();
                    for (k, s) in scripts.iter().enumerate() {
                        let clock = if k == 0 {
                            Clock::Timed { together }
                        } else {
                            Clock::Untimed
                        };
                        announce_as(i + 1 + k, format!("RUN {s}{mark}"), clock);
                    }
                }
                if !hit {
                    let fresh = work.join(format!("u{unit}"));
                    let _ = std::fs::remove_dir_all(&fresh);
                    let step_mounts = super::buildmounts::resolve_step_mounts(
                        ctx, &mounts, &config, work, step, &self_exe,
                    )?;
                    run_build_step(
                        &self_exe,
                        true,
                        &chain_top_first(&chain),
                        &fresh,
                        &fresh,
                        &run_config,
                        &run_argv,
                        step,
                        &step_mounts,
                    )?;
                    let content = build_upper_dir(&fresh);
                    drop_mountpoints(&content, &chain, &step_mounts.targets());
                    drop(step_mounts);
                    let _ = std::fs::remove_file(content.join("etc/resolv.conf")); // no host DNS baked in
                    commit_layer(&content, &lc, &key)?;
                    unit += 1;
                }
                chain.push(lc.join(&key).to_string_lossy().into_owned());
                layer_keys.push(key.clone());
                i = next;
            }
            Instr::Copy {
                srcs,
                dst,
                from,
                chmod,
                chown,
                unpack,
                pick,
            } => {
                // What came out of a stage or an image is by itself: the context's ignore file is not about it.
                let (ctx, root, ig) = match from {
                    Some(crate::dockerfile::CopyFrom::Taken(t)) => {
                        (t.dir.as_path(), t.dir.as_path(), None)
                    }
                    _ => (ctx, ctx_root.as_path(), ig.as_ref()),
                };
                let owners = crate::dockerfile::CopyFrom::owners(from.as_ref());
                let verb = if *unpack { "ADD" } else { "COPY" };
                // Expand `*`/`?`/`[…]` globs against the context before hashing, so the cache key
                // reflects the ACTUAL matched files (a new match must miss the cache).
                let expanded = rootfs::copy_sources(ctx, srcs, pick, ig)?;
                // Hash only what a real COPY would keep: apply the context `.dockerignore` (loaded once
                // above, matched against the CANONICAL context root, like `copy_into_rootfs`) so an
                // ignored `node_modules`/`.git`/secret neither busts the key nor gets hashed at all.
                let content: Vec<String> = expanded
                    .iter()
                    .map(|s| {
                        let out = rootfs::left_out(ctx, s, &pick.exclude, ig);
                        let from = rootfs::context_path(ctx, s);
                        let bytes = content_hash(&from, root, out.as_ref());
                        // A file goes by its name into a directory: `COPY b /d/` is not `COPY a /d/`, were they alike.
                        match from.file_name() {
                            Some(name) if !from.is_dir() => {
                                format!("{bytes}={}", name.to_string_lossy())
                            }
                            _ => bytes,
                        }
                    })
                    .collect();
                // `chmod` is part of the cache key: two builds identical but for `--chmod` must NOT
                // share a layer (else the second would inherit the first's mode).
                let picked = match pick.parents {
                    // Its sources' paths are in the image.
                    true => format!("\u{0}{pick:?}\u{0}{}", expanded.join("\u{0}")),
                    false if pick.exclude.is_empty() => String::new(),
                    false => format!("\u{0}{pick:?}"),
                };
                let owned = owners.map_or(String::new(), |o| format!("\u{0}OWN{o:?}"));
                key = layer_key(
                    &key,
                    &format!(
                        "{verb}{}\u{0}{DST_RESOLUTION}\u{0}{dst}\u{0}CHMOD\u{0}{}\u{0}WD\u{0}{}\u{0}{}{picked}{owned}",
                        key_owner(chown.as_deref()),
                        chmod.as_deref().unwrap_or(""),
                        config.workdir.as_deref().unwrap_or(""),
                        content.join(","),
                    ),
                );
                let hit = layer_cached(&lc, &key);
                announce(
                    step,
                    format!(
                        "{verb} {} {dst}{}",
                        srcs.join(" "),
                        if hit { " (cached)" } else { "" }
                    ),
                );
                if !hit {
                    let fresh = work.join(format!("u{unit}"));
                    let _ = std::fs::remove_dir_all(&fresh);
                    own_only_dir(&fresh)
                        .map_err(|e| Error::Sandbox(format!("build layer: {e}")))?;
                    if expanded.len() > 1
                        && !pick.parents
                        && !(dst.ends_with('/')
                            || chain_has_dir(&chain, dst.trim_start_matches('/')))
                    {
                        return Err(Error::Sandbox(format!(
                            "COPY with multiple sources needs a directory destination (end '{dst}' with '/')"
                        )));
                    }
                    rootfs::copy_all(
                        ctx,
                        &expanded,
                        pick,
                        ig,
                        &fresh,
                        dst,
                        config.workdir.as_deref(),
                        &chain,
                        crate::commands::rootfs::CopyMeta {
                            chmod: chmod.as_deref(),
                            chown: chown.as_deref(),
                            unpack: unpack.then_some(work),
                            left_out: None,
                            owners,
                        },
                    )?;
                    commit_layer(&fresh, &lc, &key)?;
                    unit += 1;
                }
                chain.push(lc.join(&key).to_string_lossy().into_owned());
                layer_keys.push(key.clone());
                i += 1;
            }
            Instr::AddUrl {
                url,
                dst,
                checksum,
                chmod,
                chown,
                unpack,
            } => {
                // Key on url + checksum + chmod + dst: with a `--checksum` this layer is fully
                // content-addressed; without one, the URL string identifies it (a changed remote
                // won't bust the cache - the documented BuildKit behaviour, so pin with --checksum).
                key = layer_key(
                    &key,
                    &format!(
                        "ADDURL2{}{}\u{0}{DST_RESOLUTION}\u{0}{url}\u{0}{}\u{0}{}\u{0}{dst}\u{0}WD\u{0}{}",
                        if *unpack { "+UNPACK" } else { "" },
                        key_owner(chown.as_deref()),
                        checksum.as_deref().unwrap_or(""),
                        chmod.as_deref().unwrap_or(""),
                        config.workdir.as_deref().unwrap_or(""),
                    ),
                );
                let hit = layer_cached(&lc, &key);
                announce(
                    step,
                    format!("ADD {url} {dst}{}", if hit { " (cached)" } else { "" }),
                );
                if !hit {
                    let fresh = work.join(format!("u{unit}"));
                    let _ = std::fs::remove_dir_all(&fresh);
                    own_only_dir(&fresh)
                        .map_err(|e| Error::Sandbox(format!("build layer: {e}")))?;
                    let dl = work.join(format!("addurl{unit}"));
                    let name = fetch_add_url(url, checksum.as_deref(), &dl)?;
                    apply_chmod(&dl.join(&name), chmod.as_deref().or(Some("600")))?;
                    copy_into_rootfs(
                        &dl,
                        &name,
                        &fresh,
                        dst,
                        config.workdir.as_deref(),
                        &chain,
                        crate::commands::rootfs::CopyMeta {
                            chmod: None,
                            chown: chown.as_deref(),
                            unpack: unpack.then_some(work),
                            left_out: None,
                            owners: None,
                        },
                    )?;
                    commit_layer(&fresh, &lc, &key)?;
                    unit += 1;
                }
                chain.push(lc.join(&key).to_string_lossy().into_owned());
                layer_keys.push(key.clone());
                i += 1;
            }
            Instr::WriteFile {
                content,
                known,
                dst,
                chmod,
                chown,
            } => {
                let content = &crate::dockerfile::inline_file(content, known.as_ref(), &config.env);
                // Content-addressed: the full body (+ chmod) is folded into the layer key (layer_key
                // hashes its whole repr), so editing the heredoc or its mode busts the cache.
                key = layer_key(
                    &key,
                    &format!(
                        "WRITEFILE2{}\u{0}{DST_RESOLUTION}\u{0}{dst}\u{0}{}\u{0}WD\u{0}{}\u{0}{content}",
                        key_owner(chown.as_deref()),
                        chmod.as_deref().unwrap_or(""),
                        config.workdir.as_deref().unwrap_or(""),
                    ),
                );
                let hit = layer_cached(&lc, &key);
                announce(
                    step,
                    format!("COPY (inline) {dst}{}", if hit { " (cached)" } else { "" }),
                );
                if !hit {
                    let fresh = work.join(format!("u{unit}"));
                    let _ = std::fs::remove_dir_all(&fresh);
                    own_only_dir(&fresh)
                        .map_err(|e| Error::Sandbox(format!("build layer: {e}")))?;
                    let dl = work.join(format!("inline{unit}"));
                    write_inline_file(&dl, content)?;
                    apply_chmod(&dl.join("f"), chmod.as_deref().or(Some("644")))?;
                    copy_into_rootfs(
                        &dl,
                        "f",
                        &fresh,
                        dst,
                        config.workdir.as_deref(),
                        &chain,
                        crate::commands::rootfs::CopyMeta {
                            chmod: None,
                            chown: chown.as_deref(),
                            unpack: None,
                            left_out: None,
                            owners: None,
                        },
                    )?;
                    commit_layer(&fresh, &lc, &key)?;
                    unit += 1;
                }
                chain.push(lc.join(&key).to_string_lossy().into_owned());
                layer_keys.push(key.clone());
                i += 1;
            }
            Instr::Workdir(d) => {
                let wd = resolve_workdir(config.workdir.as_deref(), d);
                // THE USER IS AN INPUT NOW (the directories it creates are the USER's), and so is the
                // ownership rule: a WORKDIR layer from before it re-owned the image's own parents.
                key = layer_key(
                    &key,
                    &format!(
                        "WD\u{0}{DIR_OWNERSHIP}\u{0}{wd}\u{0}U\u{0}{}",
                        config.user.as_deref().unwrap_or("")
                    ),
                );
                let hit = layer_cached(&lc, &key);
                announce(
                    step,
                    format!("WORKDIR {wd}{}", if hit { " (cached)" } else { "" }),
                );
                if !hit {
                    let fresh = work.join(format!("u{unit}"));
                    let _ = std::fs::remove_dir_all(&fresh);
                    own_only_dir(&fresh)
                        .map_err(|e| Error::Sandbox(format!("build layer: {e}")))?;
                    mkdir_in_rootfs(&fresh, &wd)?;
                    // The image's own parents keep their owner; what WORKDIR creates is the build
                    // USER's, as BuildKit makes it (see `own_created_dirs`).
                    let below = chain_top_first(&chain);
                    let user = config
                        .user
                        .as_deref()
                        .and_then(|u| resolve_user(u, &Accounts::Layers(&below)));
                    own_created_dirs(
                        &fresh,
                        &dir_owners(&chain, wd.trim_start_matches('/'), user),
                    );
                    commit_layer(&fresh, &lc, &key)?;
                    unit += 1;
                }
                chain.push(lc.join(&key).to_string_lossy().into_owned());
                layer_keys.push(key.clone());
                config.workdir = Some(wd);
                i += 1;
            }
            Instr::Env(k, v) | Instr::EnvToo(k, v) => {
                if matches!(instrs[i], Instr::Env(..)) {
                    line_env.clone_from(&config.env);
                }
                // Same deferred expansion as the flat loop. The EXPANDED value goes into the layer
                // key: two bases with different `PATH` must not share a cached layer.
                let v = crate::dockerfile::expand_env_value(v, &line_env);
                set_config_env(&mut config.env, k, &v);
                key = layer_key(&key, &format!("ENV\u{0}{k}={v}"));
                i += 1;
            }
            Instr::User(u) => {
                config.user = Some(u.clone());
                key = layer_key(&key, &format!("USER\u{0}{u}"));
                i += 1;
            }
            // CMD/ENTRYPOINT/EXPOSE change only the image CONFIG, never the filesystem - they persist
            // via `config`/`.image` and are reapplied on resolve. So they do NOT advance the layer key
            // (editing a CMD must not bust the cached RUN/COPY layers). ENV/USER above DO advance it,
            // because they change a subsequent RUN's output.
            Instr::Cmd(_) | Instr::Entrypoint(_) => {
                apply_cmd_entrypoint(&mut config, &instrs[i], &mut cmd_from_dockerfile);
                i += 1;
            }
            Instr::Expose(p) => {
                // DECLARED, not merely announced: see `apply_declaration`. The line still says the
                // port is not published, because that is the part a reader gets wrong.
                apply_declaration(&mut config, &instrs[i]);
                announce(
                    step,
                    format!("EXPOSE {p} (declared by the image - publish with -p at run)"),
                );
                i += 1;
            }
            Instr::Volume(p) => {
                apply_declaration(&mut config, &instrs[i]);
                announce(
                    step,
                    format!(
                        "VOLUME {p} (declared by the image - a box gets an anonymous volume there \
                         unless -v mounts one)"
                    ),
                );
                i += 1;
            }
            // CONFIG-ONLY, like EXPOSE above: a label changes what the image DECLARES and touches no
            // file, so it costs no box and no layer. It used to be dropped at the parser, which is
            // why `images --filter label=` could answer for a pulled image and not for a built one.
            Instr::Label(k, v) => {
                apply_declaration(&mut config, &instrs[i]);
                announce(step, truncate(&format!("LABEL {k}={v}"), 68));
                i += 1;
            }
            // SAID OUT LOUD. An instruction kern parses and does not act on is a difference between
            // what the file asks for and what the image becomes, and a difference nobody is told
            // about is the defect this codebase spends most of its comments on. One line, at the
            // step where the reader is already looking.
            Instr::Dropped { keyword, why } => {
                announce(step, format!("{keyword} - no effect here: {why}"));
                i += 1;
            }
            // CONFIG-ONLY, like CMD/ENTRYPOINT/EXPOSE: they change what the image DECLARES and never
            // the filesystem, so they are applied to `config` and do not advance the layer key.
            // Editing a healthcheck must not bust a cached RUN.
            Instr::Healthcheck { .. } | Instr::StopSignal(_) => {
                apply_declaration(&mut config, &instrs[i]);
                i += 1;
            }
        }
    }
    // Finalize: write the tag's layer manifest (base ref + ordered layer keys) + config sidecar +
    // sentinel; clear any prior form of this tag (flat dir, old .diff/.base) first.
    let cache = cache_dir();
    let safe = sanitize_ref(tag);
    // An image built for another platform names its base WITH that platform, so whatever platform
    // asks for it later stacks it on the right one (see `resolve_image_depth`).
    let mut manifest = match image_platform() {
        Some(p) => format!("{base_ref} {}/{}", p.os, p.arch),
        None => base_ref.to_string(),
    };
    manifest.push('\n');
    for k in &layer_keys {
        manifest.push_str(k);
        manifest.push('\n');
    }
    super::imagecache::write_whole(&cache.join(format!("{safe}.layers")), manifest.as_bytes())
        .map_err(|e| Error::Sandbox(format!("finalize image '{tag}': {e}")))?;
    super::imagecache::set_aside(&cache.join(&safe));
    super::imagecache::set_aside(&cache.join(format!("{safe}.diff")));
    let _ = std::fs::remove_file(cache.join(format!("{safe}.base")));
    write_image_config(&cache.join(format!("{safe}.image")), &config)
        .map_err(|e| Error::Sandbox(format!("image config for '{tag}': {e}")))?;
    // Sealed like every other way into the cache: see `imagecache::seal_entry`.
    // `true`: a BUILT image is its own source. The "re-extract an entry an older kern stripped"
    // repair asks a registry for the image, and a local build is on none: MEASURED, a `FROM <stage>`
    // build was re-pulled from registry-1.docker.io/library/<local tag> at its first start.
    let _ = super::imagecache::seal_entry(
        &cache,
        &safe,
        tag,
        super::imagecache::Owners::ThisProcess,
        true,
    );
    announce_built(tag);
    Ok(())
}

/// `kern build --check [ctx]`: what kern will do with this Dockerfile, WITHOUT building it.
///
/// THE QUESTION IT ANSWERS is the one nobody can answer by reading kern's source: "will my
/// Dockerfile build here, and is there a line kern will quietly not act on?". A build answers it
/// too, eventually, after downloading a base image and running half the file - which is the wrong
/// moment and the wrong cost for a question about the FIRST line that does not work.
///
/// It is `compose config`'s sibling and is shaped like it: parse, validate, report, touch nothing.
/// Nothing is pulled, no box starts, and the exit code is the answer - 0 if the file builds here,
/// non-zero with the refusal if it does not, so it can be a gate in someone else's CI.
///
/// THE REPORT COMES FROM THE PARSER'S OWN OUTPUT and not from a second scan of the file. A separate
/// scanner would be a second opinion about what a Dockerfile says, and two opinions drift: the
/// instruction list is what the builder itself will execute, so a line reported here as honoured is
/// honoured by construction. That is also why an instruction kern drops now carries an
/// [`crate::dockerfile::Instr::Dropped`] rather than vanishing - a report can only describe what the
/// list contains.
pub fn build_check(args: BuildArgs) -> Result<(), Error> {
    // ONE RESOLVER, shared with `build`, so this cannot report about a different file from the one
    // that would be built - including the two registry guards, which are properties of reading these
    // paths at all rather than of executing them.
    let (ctx, dfcanon) = resolve_build_inputs(&args)?;
    let text = std::fs::read_to_string(&dfcanon)
        .map_err(|e| Error::Build(format!("cannot read {}: {e}", dfcanon.display())))?;
    let bmap = build_arg_map(&args)?;
    let p = crate::ui::Palette::detect();
    println!("{}{}{}{}", p.b, p.c, dfcanon.display(), p.z);

    // A PARSE FAILURE IS THE ANSWER, not an obstacle to reporting one: the refusals kern has are
    // precisely the lines that would stop a build (`ONBUILD`, an unknown instruction, a
    // `RUN --mount=type=secret` whose credential cannot be delivered), and each already carries the
    // line number and the reason. Printed as the error, with the exit code that goes with it.
    let instrs = crate::dockerfile::parse(&text, &bmap).map_err(Error::Build)?;

    let (mut honoured, mut dropped) = (0usize, 0usize);
    let mut stages = 0usize;
    // EXTERNAL IMAGES A `COPY --from=` WILL PULL, collected to be NAMED in the summary.
    //
    // This is where a typo changes meaning silently. `resolve_from` classifies a `--from=` token as a
    // STAGE when it matches a declared one and as an IMAGE otherwise, which is Docker's rule too - so
    // `--from=buidler` for `builder` is not an error, it becomes a pull of an image called `buidler`.
    // Measured: `COPY --from=inesistente` passed this check with "builds here, and every line it
    // contains has an effect", and the build then failed with "cannot access 'library/inesistente' on
    // registry-1.docker.io - it may be private", which talks about a registry to someone who mistyped
    // a stage name. The check cannot resolve it (it pulls nothing, by design, and that is the
    // direction that never refuses something that works), so it says so instead of implying it did.
    let mut pulled_by_copy: Vec<String> = Vec::new();
    for ins in &instrs {
        let (kw, note) = match ins {
            crate::dockerfile::Instr::From { image, as_name } => {
                stages += 1;
                (
                    "FROM".to_string(),
                    match as_name {
                        Some(n) => format!("{image} as stage '{n}'"),
                        None => image.clone(),
                    },
                )
            }
            crate::dockerfile::Instr::Args(a) => (
                "ARG".to_string(),
                a.keys().cloned().collect::<Vec<_>>().join(" "),
            ),
            crate::dockerfile::Instr::RunMounts(m) => (
                "RUN".to_string(),
                format!(
                    "--mount {}",
                    m.iter()
                        .map(|x| x.kind.name())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            ),
            crate::dockerfile::Instr::Run(argv) => (
                "RUN".to_string(),
                truncate(&argv.join(" ").replace('\n', " "), 68),
            ),
            crate::dockerfile::Instr::Copy {
                srcs,
                dst,
                from,
                unpack,
                ..
            } => {
                // A CONTEXT COPY IS CHECKED, not merely listed. The verb's claim is "this builds
                // here", and a file whose first `COPY ../../etc/passwd` the build refuses does NOT
                // build here - reporting it as fine is a gate giving the one answer a gate must
                // never give. MEASURED before this: `build --check` printed "builds here, and every
                // line it contains has an effect" for exactly that file, and the build then stopped
                // on it.
                //
                // Only a COPY FROM THE CONTEXT can be answered: a `COPY --from=<stage>` resolves
                // against a filesystem that does not exist until that stage has been built, and a
                // `--from=<image>` against one that has not been pulled. Those are listed and left
                // to the build, which is the direction that never refuses something that works.
                if from.is_none() {
                    for src in srcs {
                        if let Some(why) = crate::commands::context_escape_reason(&ctx, src) {
                            return Err(Error::Build(format!(
                                "COPY {why} - this Dockerfile does not build here"
                            )));
                        }
                    }
                }
                (
                    match from {
                        Some(crate::dockerfile::CopyFrom::Stage(s)) => format!("COPY --from={s}"),
                        Some(crate::dockerfile::CopyFrom::Image(i)) => {
                            // Recorded once per distinct reference: a file copying three paths out
                            // of one image has one unresolved image, not three.
                            if !pulled_by_copy.iter().any(|seen| seen == i) {
                                pulled_by_copy.push(i.clone());
                            }
                            format!("COPY --from={i}")
                        }
                        Some(crate::dockerfile::CopyFrom::Taken(_)) => "COPY --from".to_string(),
                        None if *unpack => "ADD".to_string(),
                        None => "COPY".to_string(),
                    },
                    format!("{} -> {dst}", truncate(&srcs.join(" "), 46)),
                )
            }
            crate::dockerfile::Instr::WriteFile { dst, .. } => {
                ("COPY <<EOF".to_string(), dst.clone())
            }
            crate::dockerfile::Instr::AddUrl { url, dst, .. } => (
                "ADD <url>".to_string(),
                format!("{} -> {dst}", truncate(url, 46)),
            ),
            crate::dockerfile::Instr::Env(k, _) | crate::dockerfile::Instr::EnvToo(k, _) => {
                ("ENV".to_string(), k.clone())
            }
            crate::dockerfile::Instr::Workdir(d) => ("WORKDIR".to_string(), d.clone()),
            crate::dockerfile::Instr::User(u) => ("USER".to_string(), u.clone()),
            crate::dockerfile::Instr::Cmd(a) => ("CMD".to_string(), truncate(&a.join(" "), 68)),
            crate::dockerfile::Instr::Entrypoint(a) => {
                ("ENTRYPOINT".to_string(), truncate(&a.join(" "), 68))
            }
            crate::dockerfile::Instr::Expose(p) => ("EXPOSE".to_string(), p.clone()),
            crate::dockerfile::Instr::Volume(p) => ("VOLUME".to_string(), p.clone()),
            crate::dockerfile::Instr::Label(k, v) => {
                ("LABEL".to_string(), truncate(&format!("{k}={v}"), 68))
            }
            crate::dockerfile::Instr::StopSignal(s) => ("STOPSIGNAL".to_string(), s.clone()),
            crate::dockerfile::Instr::Healthcheck { test, .. } => {
                ("HEALTHCHECK".to_string(), truncate(&test.join(" "), 68))
            }
            crate::dockerfile::Instr::Dropped { keyword, why } => {
                dropped += 1;
                println!("  {y}dropped{z}  {:<12} {why}", keyword, y = p.y, z = p.z);
                continue;
            }
        };
        honoured += 1;
        println!(
            "  {g}ok{z}       {:<12} {d}{}{z}",
            kw,
            crate::ui::scrub(&note),
            g = p.g,
            d = p.d,
            z = p.z
        );
    }
    // THE COUNTS ARE THE SUMMARY AND THE DROPPED ONE IS THE POINT. A file with no dropped line
    // builds into exactly what it says; one with dropped lines builds into something slightly
    // different, and the number is how a reader knows which of the two they have without re-reading
    // the list.
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    println!(
        "\n{stages} stage{}, {honoured} instruction{} kern acts on, {dropped} it does not",
        plural(stages),
        plural(honoured)
    );
    if dropped == 0 {
        println!("this Dockerfile builds here, and every line it contains has an effect");
    } else {
        println!(
            "this Dockerfile builds here; the {dropped} line{} above marked `dropped` {} no effect \
             on the image",
            plural(dropped),
            if dropped == 1 { "has" } else { "have" }
        );
    }
    // THE ONE THING THE SENTENCE ABOVE CANNOT COVER, SAID RATHER THAN LEFT TO BE DISCOVERED.
    //
    // Every `--from=` token that is not a declared stage is an image, so a mistyped stage name reads
    // as fine here and fails the build with a registry error. Naming the references is enough: the
    // reader who meant a stage sees their typo in a list of images, and the reader who meant an
    // image learns which pulls are still ahead of them. A base `FROM` is not listed, because its
    // name is the first line of the file and the build's first action; a `--from` hides mid-file.
    if !pulled_by_copy.is_empty() {
        let one = pulled_by_copy.len() == 1;
        println!(
            "note: {} `COPY --from=` reference{} no stage in this file declares, so {} pulled as \
             {} at build time and this check did not resolve {}: {}",
            pulled_by_copy.len(),
            if one { " that" } else { "s that" },
            if one { "it is" } else { "they are" },
            if one { "an image" } else { "images" },
            if one { "it" } else { "them" },
            pulled_by_copy.join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod target_tests {
    use super::resolve_target_stage;

    /// `--target` PICKS A STAGE OR REFUSES; it never falls back.
    ///
    /// Compose spells this `build.target:`, and it is how a project chooses between the
    /// `development` and `production` stages of one Dockerfile. Before it existed the key was dropped
    /// in the parser and kern built the LAST stage, so a file asking for `development` got the
    /// production image with nothing said. Verified end to end after the fix: `target: development`
    /// produced the development stage's marker and a service without a target produced the final
    /// stage's.
    #[test]
    fn a_target_selects_its_stage_and_an_unknown_one_is_refused_with_the_list() {
        let names = vec![
            Some("base".to_string()),
            Some("deps".to_string()),
            None, // a bare `FROM x` with no `AS`: unnameable, in Docker too
            Some("runner".to_string()),
        ];
        assert_eq!(resolve_target_stage(&names, "base").ok(), Some(0));
        assert_eq!(resolve_target_stage(&names, "deps").ok(), Some(1));
        assert_eq!(resolve_target_stage(&names, "runner").ok(), Some(3));
        // Surrounding whitespace is the file's, not the author's intent.
        assert_eq!(resolve_target_stage(&names, "  deps  ").ok(), Some(1));

        // Unknown: refused, and the message carries every name that DOES exist.
        let e = resolve_target_stage(&names, "prod").expect_err("must refuse");
        let msg = format!("{e}");
        assert!(msg.contains("'prod'"), "{msg}");
        for n in ["base", "deps", "runner"] {
            assert!(msg.contains(n), "the refusal must list {n}: {msg}");
        }

        // A file whose stages are all unnamed can satisfy no target at all, and says so.
        let anon = vec![None, None];
        let e = resolve_target_stage(&anon, "x").expect_err("must refuse");
        assert!(format!("{e}").contains("names none"), "{e}");
    }
}

#[cfg(test)]
mod platform_tests {
    use super::*;

    /// The binfmt entry this host's qemu-user-static writes (MEASURED: flags POF), and the three ways
    /// it is unusable inside a box.
    #[test]
    fn emulation_needs_an_enabled_handler_with_the_f_flag() {
        let e = "/proc/sys/fs/binfmt_misc/qemu-aarch64";
        let good = "enabled\ninterpreter /usr/libexec/qemu-binfmt/aarch64-binfmt-P\nflags: POF\noffset 0\n";
        assert_eq!(emulation_problem("arm64", e, good), None);
        assert!(emulation_problem("arm64", e, "").is_some_and(|w| w.contains("does not exist")));
        assert!(
            emulation_problem("arm64", e, &good.replace("enabled", "disabled"))
                .is_some_and(|w| w.contains("disabled"))
        );
        assert!(emulation_problem("arm64", e, &good.replace("POF", "PO"))
            .is_some_and(|w| w.contains("F flag")));
        assert_eq!(check_emulation(&kern_oci::Platform::host()).ok(), Some(()));
    }

    /// A variant's local name keeps the repository and says the platform in the tag, in the
    /// characters a tag allows.
    #[test]
    fn a_platform_variant_has_its_own_valid_name() {
        let arm = kern_oci::Platform::parse("linux/arm64").unwrap();
        assert_eq!(platform_variant_tag("app:1", &arm), "app:1__linux_arm64");
        assert_eq!(platform_variant_tag("app", &arm), "app:latest__linux_arm64");
        assert_eq!(
            platform_variant_tag("localhost:5000/a/b:v2", &arm),
            "localhost:5000/a/b:v2__linux_arm64"
        );
        assert!(kern_oci::valid_reference(&platform_variant_tag(
            "ghcr.io/o/app:1.2",
            &arm
        )));
        assert_eq!(
            crate::commands::platform_stem("alpine_3_19", &arm),
            "alpine_3_19__linux_arm64"
        );
    }
}

#[cfg(test)]
mod mountpoint_tests {
    /// ⛔ A LINK THE STEP PUT ALONG A MOUNTPOINT'S PATH IS NEVER FOLLOWED onto the host: `mv /a /a2
    /// && ln -s <host dir> /a` made the empty `<host dir>/b` the thing removed. The positive control:
    /// a real empty mountpoint nothing below had is still removed, with the directory made for it.
    #[test]
    fn a_mountpoint_behind_a_link_is_left_alone_and_a_real_one_is_removed() {
        let base = std::env::temp_dir().join(format!("kern-ut-mountpts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let layer = base.join("layer");
        let victim = base.join("victim");
        std::fs::create_dir_all(victim.join("b")).expect("dir");
        std::fs::write(victim.join("emptyfile"), "").expect("write");
        std::fs::create_dir_all(layer.join("real/m")).expect("dir");
        std::fs::create_dir_all(&layer).expect("dir");
        std::os::unix::fs::symlink(&victim, layer.join("a")).expect("link");
        std::os::unix::fs::symlink(victim.join("emptyfile"), layer.join("c")).expect("link");
        let binds = vec![
            (String::new(), "/a/b".to_string(), true),
            (String::new(), "/a/emptyfile".to_string(), true),
            (String::new(), "/real/m".to_string(), true),
        ];
        super::drop_mountpoints(&layer, &[], &binds);
        let host_dir_kept = victim.join("b").is_dir();
        let host_file_kept = victim.join("emptyfile").is_file();
        let real_removed = !layer.join("real").exists();
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            host_dir_kept,
            "an empty directory behind a link was removed on the host"
        );
        assert!(
            host_file_kept,
            "an empty file behind a link was removed on the host"
        );
        assert!(
            real_removed,
            "a real empty mountpoint and its directory were left in the layer"
        );
    }
}

/// SIGPIPE ignored for the life of the value, its default restored on drop (see `build_one`).
struct SigpipeIgnored;

impl SigpipeIgnored {
    fn new() -> Self {
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
        SigpipeIgnored
    }
}

impl Drop for SigpipeIgnored {
    fn drop(&mut self) {
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
}

/// `FROM <name>` where `<name>` is a `--build-context`, as buildx reads it: a `docker-image://`
/// context replaces the reference, a stage of that name defined EARLIER keeps it (it is that stage,
/// as for `COPY --from`), and a directory context is refused by name (kern builds on an image).
fn from_named_contexts(
    instrs: Vec<crate::dockerfile::Instr>,
) -> Result<Vec<crate::dockerfile::Instr>, Error> {
    use super::buildmounts::{named_context, NamedContext};
    use crate::dockerfile::Instr;
    let mut stages: Vec<String> = Vec::new();
    let mut out = Vec::with_capacity(instrs.len());
    for ins in instrs {
        match ins {
            Instr::From { image, as_name } => {
                let is_stage = stages.iter().any(|s| s.eq_ignore_ascii_case(&image));
                let image = match (is_stage, named_context(&image)) {
                    (false, Some(NamedContext::Image(r))) => r,
                    (false, Some(NamedContext::Dir(d))) => {
                        return Err(Error::Build(format!(
                        "FROM {image}: the build context '{image}' is a directory ({}), and kern \
                             builds a stage on an image; name an image (docker-image://<ref>), or \
                             COPY --from={image} into one",
                        d.display()
                    )))
                    }
                    _ => image,
                };
                if let Some(n) = &as_name {
                    stages.push(n.clone());
                }
                out.push(Instr::From { image, as_name });
            }
            other => out.push(other),
        }
    }
    Ok(out)
}
