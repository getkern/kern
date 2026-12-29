//! A tiny, dependency-free parser for a **subset** of the Dockerfile format, used by `kern build`.
//!
//! Supported instructions: `FROM RUN COPY ADD ENV WORKDIR USER CMD ENTRYPOINT EXPOSE ARG LABEL SHELL`.
//! `VOLUME`, `HEALTHCHECK` and `STOPSIGNAL` are ACCEPTED (parsed, no build-time effect) so stock
//! upstream Dockerfiles build instead of failing; `HEALTHCHECK` nudges the user to kern's runtime
//! `--health-cmd`. `SHELL [...]` swaps the shell that wraps shell-form RUN/CMD/ENTRYPOINT.
//! Real-world flags are accepted: `FROM --platform=`, BuildKit `RUN --mount/--network/--security`
//! (except `--mount=type=secret|ssh`, which is REFUSED rather than dropped: without the credential
//! the command would run unauthenticated and report success),
//! and `COPY`/`ADD --chown/--link/--exclude/--parents/--keep-git-dir` are dropped; `--checksum` is
//! HONOURED for the file an `ADD <url>` creates, and `--chmod` is HONOURED for EVERY copied file/dir -
//! a context `COPY`, a `COPY --from`, an `ADD <url>`, and a `COPY <<heredoc` (Docker applies it
//! recursively). Without `--chmod` the source mode is kept (`cp -a`).
//! Whole-line `#` comments are honoured even INSIDE a `\` continuation (Docker strips them before
//! joining), so a `RUN a \` … `# note` … `&& b` folds to one instruction.
//! Multi-stage builds are supported: `FROM … AS <name>` and `COPY --from=<stage>` are parsed here
//! (stage names tracked, `--from` validated against earlier stages via [`resolve_from`]) and executed by
//! `commands::build_multi_stage`, which builds each stage through the single-stage path and copies
//! artifacts across stages.
//! `ADD <url> <dst>` fetches a remote file (HTTPS-only, optional `--checksum` verified), and `ADD` of a tar of
//! the context, compressed or not, opens it; `--unpack=` says otherwise for either. `TARGETOS`/`TARGETARCH`/`TARGETPLATFORM` and the
//! `BUILD*` platform ARGs are auto-seeded for the host, exactly as BuildKit does.
//! Deliberately NOT supported (rejected with a clear error, never silently ignored): `ONBUILD` (it
//! changes downstream build behaviour). Comments (`#`),
//! blank lines and backslash line-continuations are handled; `ARG`/`ENV` values substitute into
//! later `${VAR}`/`$VAR`.
//! BuildKit `RUN` **heredocs** (`RUN <<EOF … EOF`, incl. `<<-` tab-strip, quoted `<<'EOF'`, and the
//! interpreter form `RUN python3 <<EOF`) are parsed and reduced to a single `/bin/sh -c` argv; a
//! `COPY <<DELIM <dst>` heredoc writes its body to `<dst>`; multiple/stacked heredocs on one
//! instruction are rejected with a clear error.
//!
//! The parser is pure (text in, instructions out) so it is unit-testable without touching disk or
//! the network; the executor lives in `commands::build`.

use std::collections::HashMap;

/// One resolved build step. `RUN`/`CMD`/`ENTRYPOINT` are already reduced to an argv (shell form
/// `X` becomes `["/bin/sh","-c","X"]`, exec form `["a","b"]` stays as given). `ARG`/`LABEL` produce
/// no instruction (they only affect variable substitution / are ignored).
/// One `RUN --mount=...`, with BuildKit's meaning. `kind` says which of BuildKit's five mount types it
/// is; the fields below are the ones they share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunMount {
    /// The path in the build context (`source=`, default the whole context), or in `from=`.
    pub source: String,
    /// Where it appears for the command: absolute, or relative to the `WORKDIR`. Empty only for a
    /// secret exposed as an environment variable alone (`env=` with no `target=`).
    pub target: String,
    /// The command may write to it. For `bind` what it writes is thrown away, as BuildKit does; for
    /// `cache` it is kept for the next build.
    pub rw: bool,
    /// `from=`: an earlier stage or an image the source is taken from, instead of the context. The
    /// multi-stage driver rewrites a stage name to that stage's local tag, so the executor sees an
    /// image reference either way. For `cache` it seeds a new cache.
    pub from: Option<String>,
    /// Which mount, and what only that type carries.
    pub kind: MountKind,
}

/// How concurrent builds share one `type=cache` mount: BuildKit's `sharing=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheSharing {
    /// Every build uses it at once (the default).
    Shared,
    /// A build that finds it in use gets a fresh, throwaway one.
    Private,
    /// A build that finds it in use waits for it.
    Locked,
}

/// BuildKit's mount types. Defaults are BuildKit's, MEASURED with buildx v0.39.0: a secret is
/// `/run/secrets/<id>`, mode 0400, owner 0:0; an SSH agent socket is `/run/buildkit/ssh_agent.<n>`,
/// mode 0600, owner 0:0; a cache directory is mode 0755, owner 0:0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountKind {
    /// Files from the context, a stage or an image.
    Bind,
    /// A directory kept between builds under `id` (default: the target as written).
    Cache {
        id: String,
        sharing: CacheSharing,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    /// A secret the build was given (`kern build --secret id=...`): a file at `target`, the variable
    /// `env`, or both. Never part of the layer or of its cache key.
    Secret {
        id: String,
        env: Option<String>,
        required: bool,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    /// The SSH agent the build was given (`kern build --ssh <id>`), as a socket at `target` with
    /// `SSH_AUTH_SOCK` pointing at it.
    Ssh {
        id: String,
        required: bool,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    /// An empty tmpfs, gone when the command ends.
    Tmpfs,
}

impl MountKind {
    /// The `type=` that names this kind in a Dockerfile.
    pub fn name(&self) -> &'static str {
        match self {
            MountKind::Bind => "bind",
            MountKind::Cache { .. } => "cache",
            MountKind::Secret { .. } => "secret",
            MountKind::Ssh { .. } => "ssh",
            MountKind::Tmpfs => "tmpfs",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Instr {
    /// `FROM <image> [AS <name>]`. `as_name` is `Some` only in a multi-stage build; a plain single-stage
    /// `FROM` leaves it `None`, so the single-stage executor path is byte-for-byte unchanged.
    From {
        image: String,
        as_name: Option<String>,
    },
    Run(Vec<String>),
    /// The ARGs the RUNs after it have in their environment, all of them each time. The programs a RUN starts read them there;
    /// one is gone from here when an ENV of its name comes after it, and none is in the image.
    Args(std::collections::BTreeMap<String, String>),
    /// One more pair of the `ENV` line before it: its value is what the line found, not what the line sets.
    EnvToo(String, String),
    /// The `RUN --mount=...` mounts of the `Run` that FOLLOWS this instruction, which alone sees them.
    /// A separate instruction so the many readers of `Run` stay as they are.
    RunMounts(Vec<RunMount>),
    /// `COPY [--from=<stage|image>] <srcs...> <dst>`. `from` is `Some(_)` for a `COPY --from`; a normal
    /// `COPY` from the build context leaves it `None`. The [`CopyFrom`] variant records whether the
    /// source is an earlier build STAGE or an external IMAGE, so the executor takes the right path.
    Copy {
        srcs: Vec<String>,
        dst: String,
        from: Option<CopyFrom>,
        /// Optional `--chmod=<octal>`: the mode applied to every copied file/dir (like Docker), for
        /// a context COPY and a `COPY --from`. `None` preserves the source mode (`cp -a`).
        chmod: Option<String>,
        /// Optional `--chown=<user>[:<group>]`: the owner of every copied file/dir, resolved against
        /// the image's own `/etc/passwd` and `/etc/group` as Docker resolves it. `None` = the box's
        /// root, which is what a COPY gives under Docker.
        chown: Option<String>,
        /// An `ADD`, which opens a source that is a tar; `COPY` and `ADD --unpack=false` copy it.
        unpack: bool,
        pick: Pick,
    },
    Env(String, String),
    Workdir(String),
    User(String),
    Cmd(Vec<String>),
    Entrypoint(Vec<String>),
    Expose(String),
    /// `VOLUME`, one path per instruction (`VOLUME /a /b` and `VOLUME ["/a","/b"]` give two): the image
    /// declares it, and a box gets an anonymous volume there unless a mount of its own covers it.
    Volume(String),
    /// An instruction kern PARSES AND DOES NOT ACT ON, carried so it leaves a trace.
    ///
    /// `VOLUME` was once dropped in the parser with a comment and no output: the build said nothing,
    /// the image said nothing, and a reader had to know kern's source to learn that the line had no
    /// effect. A dropped instruction is a difference between what the file says and what the image
    /// is, and this codebase's rule about differences is that they are NAMED. Carrying it as an
    /// instruction means one list describes the whole file, so `build --check` reports from the
    /// parser's own output rather than from a second scanner that could disagree with it. NO
    /// instruction is dropped today (`VOLUME` is declared since 23/11); the variant is how the next
    /// one would be reported, which is why it stays.
    #[allow(dead_code)]
    Dropped {
        keyword: String,
        /// One line, present tense, saying what happens instead. Shown by `build --check` and by a
        /// real build.
        why: &'static str,
    },
    /// `LABEL <key>=<value>` - one instruction per pair, so `LABEL a=1 b=2` arrives twice.
    ///
    /// IT WAS PARSED AND DROPPED, with a comment saying so, and the comment was honest about a gap
    /// rather than describing a decision: `docker images --filter label=` cannot answer for an image
    /// whose labels were thrown away at build time, and `org.opencontainers.image.*` is where a
    /// build records its source commit and version. A pulled image's labels were read; a built one's
    /// were not, so one cache held two kinds of image.
    Label(String, String),
    /// `ADD <url> <dst>` - fetch a remote file into the image at build time. `checksum` is the
    /// optional BuildKit `--checksum=<algo>:<hex>` the executor verifies after download; `chmod` is the
    /// optional `--chmod=<octal>` mode (needed for the download-a-binary-and-run-it pattern, where the
    /// fetched file must be executable). Only the URL form of `ADD` produces this; a local-file
    /// `ADD`/`COPY` is an [`Instr::Copy`].
    AddUrl {
        url: String,
        dst: String,
        checksum: Option<String>,
        chmod: Option<String>,
        /// `--chown`, as on `Copy`.
        chown: Option<String>,
        /// `--unpack`: a tar is opened at `dst`, as one of the context is.
        unpack: bool,
    },
    /// `COPY <<DELIM … DELIM <dst>` - BuildKit's inline-file COPY: the heredoc body is written
    /// to `dst` in the image, no build context needed. Its variables are replaced, unless the word is in quotes: see
    /// [`inline_file`]. `chmod` is the optional `--chmod=<octal>`
    /// (a heredoc script commonly needs `--chmod=755`).
    WriteFile {
        content: String,
        /// The ARG and ENV of the Dockerfile so far; `None` when the word is in quotes.
        known: Option<std::collections::BTreeMap<String, String>>,
        dst: String,
        chmod: Option<String>,
        /// `--chown`, as on `Copy`.
        chown: Option<String>,
    },
    /// `HEALTHCHECK [--interval=D] [--timeout=D] [--start-period=D] [--retries=N] CMD ...`, or
    /// `HEALTHCHECK NONE`.
    ///
    /// BAKED INTO THE IMAGE CONFIG, which it was not: the instruction was parsed and dropped with a
    /// note telling the operator to pass `--health-cmd` by hand. That is unusable from compose,
    /// where nobody types a `kern box` line: a service with `build:` whose Dockerfile declares a
    /// check got no check at all, and a peer with `depends_on: condition: service_healthy` on it
    /// could never be satisfied, so kern refuses the whole stack at config and the file does not run.
    ///
    /// `test` follows the OCI/Docker convention exactly, because that is what the image config
    /// carries and what `ImageHealthcheck::probe` already reads: `["NONE"]` disables an inherited
    /// check, `["CMD", argv...]` is the exec form, `["CMD-SHELL", script]` is the shell form.
    /// Durations are NANOSECONDS, the unit of the OCI config, not the seconds the CLI flag takes.
    Healthcheck {
        test: Vec<String>,
        interval_ns: Option<u64>,
        timeout_ns: Option<u64>,
        start_period_ns: Option<u64>,
        /// Docker 25+'s probe cadence INSIDE the start period. Parsed and now APPLIED: kern's checker
        /// used one interval, so this was accepted with an apology printed at build time.
        start_interval_ns: Option<u64>,
        retries: Option<u32>,
    },
    /// `STOPSIGNAL <signal>`: the signal the runtime sends to PID 1 to stop the container. Baked for
    /// the same reason as `Healthcheck`: a compose `stop_signal:` can override it, but a file that
    /// relies on the image's own signal has no other way to express it.
    StopSignal(String),
}

/// Parse a Docker duration (`30s`, `1m30s`, `500ms`, `2h`, `100us`, `10ns`) to NANOSECONDS.
///
/// Docker parses these with Go's `time.ParseDuration`, which accepts a sequence of
/// `<decimal><unit>` pairs and sums them. Implemented here rather than pulled in: the subset that
/// appears in a Dockerfile is small, and a dependency for six units is not worth the supply chain.
///
/// Returns `None` for anything that is not exactly that shape, so a malformed duration becomes a
/// build error the caller reports rather than a silent zero: `--interval=30` without a unit means
/// nothing in Docker either.
pub fn parse_go_duration_ns(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut total: u64 = 0;
    let mut saw_pair = false;
    while i < b.len() {
        // The numeric part: digits, optionally with a fractional tail (`1.5s` is legal Go).
        let start = i;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
            i += 1;
        }
        if i == start {
            return None;
        }
        let num: f64 = s.get(start..i)?.parse().ok()?;
        // The unit: the longest match wins, so `ms` is not read as `m` followed by `s`.
        let rest = s.get(i..)?;
        let (unit_len, mult): (usize, f64) = if rest.starts_with("ns") {
            (2, 1.0)
        } else if rest.starts_with("us") {
            (2, 1_000.0)
        } else if rest.starts_with("ms") {
            (2, 1_000_000.0)
        } else if rest.starts_with('s') {
            (1, 1_000_000_000.0)
        } else if rest.starts_with('m') {
            (1, 60.0 * 1_000_000_000.0)
        } else if rest.starts_with('h') {
            (1, 3600.0 * 1_000_000_000.0)
        } else {
            return None;
        };
        i += unit_len;
        let part = num * mult;
        // A duration that does not fit a u64 of nanoseconds (about 584 years) is not one anyone
        // wrote on purpose, and saturating it would silently change the meaning.
        if !part.is_finite() || part < 0.0 || part > u64::MAX as f64 {
            return None;
        }
        total = total.checked_add(part as u64)?;
        saw_pair = true;
    }
    saw_pair.then_some(total)
}

/// The source of a `COPY --from=<X>`. `X` is resolved at parse time: it names an earlier build
/// [`Stage`](CopyFrom::Stage) if it matches one (by name or numeric index), otherwise - if it's a
/// syntactically valid OCI reference - it's an external [`Image`](CopyFrom::Image) to pull and copy
/// out of. A stage ALWAYS wins over an image of the same spelling (Docker's rule); anything that is
/// neither is rejected. The distinction is preserved at the type level so the executor never has to
/// re-guess which path to take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyFrom {
    /// An earlier build stage, kept as the raw `--from=<name-or-index>` token (resolved to an index by
    /// [`resolve_from`] on the executor side, exactly as the parser validated it).
    Stage(String),
    /// An external image reference (`busybox`, `nginx:alpine`, `ghcr.io/org/img:1.2`, …) to pull.
    Image(String),
    /// What was taken out of one of those for this COPY alone, on this computer. Never written by the parser.
    Taken(Taken),
}

impl CopyFrom {
    /// The owners a COPY keeps: those of a stage or an image, never those of the build context.
    pub fn owners(from: Option<&Self>) -> Option<&Owners> {
        match from {
            Some(Self::Taken(t)) if !t.owners.is_empty() => Some(&t.owners),
            _ => None,
        }
    }
}

/// The directory of a [`CopyFrom::Taken`]. It has another name in every build, so a cache key, which is made of what an
/// instruction prints as, does not see it: what is in it is hashed on its own.
#[derive(Clone, PartialEq, Eq)]
pub struct Taken {
    pub dir: std::path::PathBuf,
    /// Who owns, in the image, each path under `dir` that is not root's: on disk they are all the builder's.
    pub owners: Owners,
}

/// Ids in the image, by path.
pub type Owners = std::collections::BTreeMap<std::path::PathBuf, (u32, u32)>;

impl std::fmt::Debug for Taken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("taken")
    }
}

/// Which files of its sources a COPY takes, and under which names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pick {
    /// `--exclude`, one pattern each: of the paths under a directory, or of the name of a file.
    pub exclude: Vec<String>,
    /// `--parents`: a source keeps its directories, those after `/./` when it has one.
    pub parents: bool,
}

impl Pick {
    /// The path under the destination that `source` keeps with `--parents`.
    pub fn kept(source: &str) -> String {
        let kept = source.split_once("/./").map_or(source, |(_, kept)| kept);
        let parts = kept.split('/').filter(|p| !p.is_empty() && *p != ".");
        parts.collect::<Vec<_>>().join("/")
    }
}

/// Lint a parsed instruction list for common Dockerfile smells, returning a human-readable warning per
/// finding (empty = clean). These are advisory only - they never fail a build - but drive the `warn`
/// status in the build history (`kern builds`). Deliberately a small, high-signal set (the same
/// families `hadolint`/BuildKit surface most): unpinned base image, `apt-get`/`apk` without a
/// no-recommends / `--no-cache` flag, a `RUN cd` that doesn't persist, and a missing final `CMD`.
pub fn lint(instrs: &[Instr]) -> Vec<String> {
    let mut warns = Vec::new();
    // The stage names declared so far: `FROM base` naming an earlier `AS base` is a stage, not an
    // image, and has no tag to pin (it warned once per stage built on it).
    let mut stages: Vec<&str> = Vec::new();
    for i in instrs {
        match i {
            Instr::From { image, as_name } => {
                let is_stage = stages.iter().any(|s| s.eq_ignore_ascii_case(image));
                if let Some(n) = as_name {
                    stages.push(n.as_str());
                }
                if is_stage {
                    continue;
                }
                // Unpinned tag: no `:tag`/`@digest`, or the mutable `:latest` - non-reproducible builds.
                let bare = image.rsplit('/').next().unwrap_or(image);
                if !bare.contains(':') && !bare.contains('@') {
                    warns.push(format!("FROM {image}: no tag pinned (implicit ':latest' - builds aren't reproducible); pin a version"));
                } else if image.ends_with(":latest") {
                    warns.push(format!("FROM {image}: ':latest' is mutable - pin a specific version for reproducible builds"));
                }
            }
            Instr::Run(argv) => {
                let joined = argv.join(" ");
                if joined.contains("apt-get install") && !joined.contains("--no-install-recommends")
                {
                    warns.push("RUN apt-get install without --no-install-recommends (pulls extra packages, larger image)".into());
                }
                if joined.contains("apt-get")
                    && joined.contains("install")
                    && !joined.contains("rm -rf /var/lib/apt/lists")
                {
                    warns.push("RUN apt-get install without cleaning /var/lib/apt/lists (bloats the layer)".into());
                }
                if joined.contains("apk add")
                    && !joined.contains("--no-cache")
                    && !joined.contains("rm -rf /var/cache/apk")
                {
                    warns.push(
                        "RUN apk add without --no-cache (leaves the apk index in the layer)".into(),
                    );
                }
                // A `cd` in its own RUN doesn't persist to later instructions - a frequent footgun.
                let trimmed = joined.trim_start();
                if (trimmed == "cd" || trimmed.starts_with("cd "))
                    && !joined.contains("&&")
                    && !joined.contains(';')
                {
                    warns.push("RUN cd <dir>: the directory change doesn't persist to later steps - use WORKDIR".into());
                }
            }
            _ => {}
        }
    }
    // A DOCKERFILE WITHOUT `CMD` INHERITS THE BASE'S, so this may only speak when there is no base to
    // inherit from. It used to fire on every `FROM <image>` that added no command of its own, and
    // Sentry's official file is 21 such builds: kern printed "the image has no default command" for
    // images whose config it had just written with `entrypoint /docker-entrypoint.sh` and `cmd run
    // web`. A warning that the artifact beside it contradicts teaches the reader to skip warnings.
    //
    // `FROM scratch` is the case that IS knowable here: nothing precedes it, so a stage with no
    // command really has none. Everything else needs the base's config, which the executor has and
    // this pure lint does not, so it says nothing rather than something false.
    let last_base = instrs.iter().rev().find_map(|i| match i {
        Instr::From { image, .. } => Some(image.as_str()),
        _ => None,
    });
    if last_base == Some("scratch")
        && !instrs
            .iter()
            .any(|i| matches!(i, Instr::Cmd(_) | Instr::Entrypoint(_)))
    {
        warns.push("no CMD or ENTRYPOINT: the image has no default command".into());
    }
    warns
}

/// A heredoc operator (`<<WORD`, `<<-WORD`, `<<"WORD"`, `<<'WORD'`) found on a RUN/COPY opener line,
/// with its byte range in the scanned string so the opener text can be reconstructed without it.
struct HeredocOp {
    /// Byte range of the whole operator token (`<<…WORD` incl. any `-`/quotes) in the scanned string.
    start: usize,
    end: usize,
    /// The delimiter word (unquoted), e.g. `EOF`.
    delim: String,
    /// `true` for `<<-`: strip leading TABs from body lines and allow a tab-indented close.
    strip_tabs: bool,
    /// The word was in quotes: nothing in the body is replaced.
    quoted: bool,
}

/// One collected heredoc: its delimiter, the joined body (`\n`-separated, tabs already stripped for
/// `<<-`), and whether its closing delimiter was found before EOF.
struct Heredoc {
    delim: String,
    body: String,
    /// It has at least one line, be it blank.
    any: bool,
    quoted: bool,
    terminated: bool,
}

/// A folded instruction line: `text` is the opener (backslash-continuations already joined), plus any
/// heredoc bodies attached to it (RUN/COPY/ADD only). `lineno` is the 1-based line of the opener.
struct Logical {
    lineno: usize,
    text: String,
    heredocs: Vec<Heredoc>,
}

/// Scan a string for heredoc operators in order. A `<<` is only an operator when a delimiter word
/// (starting with a letter/`_`, optionally quoted, optionally `<<-`) follows - so a shell bit-shift
/// like `1<<2` (a digit follows) is NOT mistaken for one.
fn scan_heredoc_ops(s: &str) -> Vec<HeredocOp> {
    let b = s.as_bytes();
    let mut ops = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] != b'<' || b[i + 1] != b'<' {
            i += 1;
            continue;
        }
        let start = i;
        let mut j = i + 2;
        let strip_tabs = j < b.len() && b[j] == b'-';
        if strip_tabs {
            j += 1;
        }
        let quote = if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
            let q = b[j];
            j += 1;
            Some(q)
        } else {
            None
        };
        // The delimiter word must start with a letter or `_` (rules out `1<<2`).
        if j >= b.len() || !(b[j].is_ascii_alphabetic() || b[j] == b'_') {
            i += 2;
            continue;
        }
        let ds = j;
        j += 1;
        while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
            j += 1;
        }
        let delim = s[ds..j].to_string();
        if let Some(q) = quote {
            if j < b.len() && b[j] == q {
                j += 1; // consume the closing quote
            }
        }
        ops.push(HeredocOp {
            start,
            end: j,
            delim,
            strip_tabs,
            quoted: quote.is_some(),
        });
        i = j;
    }
    ops
}

/// The heredoc operators an instruction OPENS: only RUN/COPY/ADD may open a heredoc, so a stray `<<`
/// on any other instruction (or a bit-shift) never starts consuming following lines as a body.
fn opener_heredoc_ops(text: &str) -> Vec<HeredocOp> {
    let kw = text
        .split_once(char::is_whitespace)
        .map(|(k, _)| k)
        .unwrap_or(text)
        .to_ascii_uppercase();
    if matches!(kw.as_str(), "RUN" | "COPY" | "ADD") {
        scan_heredoc_ops(text)
    } else {
        Vec::new()
    }
}

/// Build the argv for a `RUN` that opens a heredoc. `rest` is the opener minus the `RUN` keyword.
/// Two shapes. With no command before `<<`, the body IS a shell script: `["/bin/sh","-c",<body>]`
/// (BuildKit's `RUN <<EOF … EOF`, the dominant case). With a command/interpreter before `<<` (e.g.
/// `python3 <<EOF`), feed the body on that command's stdin by handing a real heredoc to `/bin/sh`:
/// `["/bin/sh","-c","<cmd> <<'DELIM'\n<body>\nDELIM"]`.
///
/// The body is kept verbatim (kern doesn't env-expand RUN bodies). Multiple heredocs on one RUN and
/// an unterminated heredoc are rejected with a clear error.
fn heredoc_run_argv(rest: &str, heredocs: &[Heredoc]) -> Result<Vec<String>, String> {
    let ops = scan_heredoc_ops(rest);
    if ops.len() > 1 {
        return Err(
            "multiple heredocs on one instruction aren't supported yet - use one `<<DELIM` per RUN"
                .to_string(),
        );
    }
    let op = &ops[0]; // caller only routes here when opener_heredoc_ops found ≥1
    let hd = &heredocs[0];
    if !hd.terminated {
        return Err(format!("unterminated heredoc `<<{}`", hd.delim));
    }
    let prefix = format!("{}{}", &rest[..op.start], &rest[op.end..]);
    let prefix = prefix.trim();
    let argv = if prefix.is_empty() {
        vec!["/bin/sh".to_string(), "-c".to_string(), hd.body.clone()]
    } else {
        let script = format!(
            "{prefix} <<{q}{d}{q}\n{body}\n{d}",
            q = if hd.quoted { "'" } else { "" },
            d = hd.delim,
            body = hd.body
        );
        vec!["/bin/sh".to_string(), "-c".to_string(), script]
    };
    Ok(argv)
}

/// The instruction lines of each stage, as written (one logical line each, comments dropped), the
/// `FROM` itself left out: what an image's history names for each step. A line before the first
/// `FROM` (a global `ARG`) belongs to no stage. Stage `n` here is the `n`-th `FROM` of [`parse`].
pub fn stage_lines(text: &str) -> Vec<Vec<String>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut stages: Vec<Vec<String>> = Vec::new();
    for ll in logical_lines(text, escape_directive(text)) {
        let line = ll.text.trim();
        if line.is_empty() {
            continue;
        }
        let kw = line.split_whitespace().next().unwrap_or_default();
        if kw.eq_ignore_ascii_case("FROM") {
            stages.push(Vec::new());
        } else if let Some(stage) = stages.last_mut() {
            stage.push(line.to_string());
        }
    }
    stages
}

/// Parse Dockerfile `text` into an ordered instruction list. `build_args` seed the substitution
/// table (they override any in-file `ARG` default). Returns a human-readable error on the first
/// malformed or unsupported line, tagged with the 1-based line number.
pub fn parse(text: &str, build_args: &HashMap<String, String>) -> Result<Vec<Instr>, String> {
    // A leading UTF-8 BOM (editors on Windows add one) would glue onto the first `FROM`; strip it so
    // the file parses like Docker, which ignores a BOM.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // Parser directives (`# escape=…`, `# syntax=…`) sit at the very top as comments; `escape` selects
    // the line-continuation char (default `\`, or a backtick for Windows-style Dockerfiles).
    let esc = escape_directive(text);
    let mut out = Vec::new();
    // Substitution table: `ARG` defaults + `--build-arg` overrides + `ENV` values, applied to later
    // instruction operands. `build_args` win over in-file `ARG` defaults (Docker semantics).
    let mut vars: HashMap<String, String> = HashMap::new();
    // Seed BuildKit's automatic platform ARGs (TARGETOS/TARGETARCH/TARGETPLATFORM, BUILD*) from the
    // host, exactly as Docker/BuildKit auto-populates them, so a stock `FROM ${TARGETARCH}` or
    // `ARG FLAVOR=${TARGETARCH}` resolves instead of expanding to empty. A `--build-arg` for any of
    // them wins immediately; a later in-file `ARG X=…` can still override.
    for (k, v) in automatic_platform_args() {
        vars.insert(k.to_string(), build_args.get(k).cloned().unwrap_or(v));
    }
    // SCOPES, AS DOCKER HAS THEM. An `ARG` before the first FROM is GLOBAL: it reaches the FROM
    // lines, and the inside of a stage only through an `ARG NAME` there. An `ARG` or `ENV` in a stage
    // ends with it; a stage built FROM an earlier one inherits that one's ENV. MEASURED before: one
    // table for the whole file, so `--build-arg V=secret` with `ARG V` in stage one reached
    // `RUN echo $V` in stage two, which never declared it (Docker gives an empty value there).
    let auto_args = vars.clone();
    // The ARGs this stage declared so far, and those the last RUN was given.
    // Docker knows these without an ARG.
    let proxies: std::collections::BTreeMap<String, String> = build_args
        .iter()
        .filter(|(k, _)| {
            ["http", "https", "ftp", "no", "all"]
                .iter()
                .any(|p| k.eq_ignore_ascii_case(&format!("{p}_proxy")))
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut args = proxies.clone();
    let mut given = std::collections::BTreeMap::new();
    let mut globals: HashMap<String, String> = HashMap::new();
    let mut stage_envs: Vec<HashMap<String, String>> = Vec::new();
    let mut cur_env: HashMap<String, String> = HashMap::new();
    let mut saw_from = false;
    // The shell used to wrap shell-form RUN/CMD/ENTRYPOINT (`/bin/sh -c <script>`). `SHELL [...]`
    // replaces it for all subsequent instructions (Docker semantics).
    let mut shell: Vec<String> = vec!["/bin/sh".to_string(), "-c".to_string()];
    // Stage names in parse order (one per FROM; `None` for an unnamed stage). Used to validate a
    // `COPY --from=<name-or-index>` against EARLIER stages only (no forward-ref, no self-ref).
    let mut stage_names: Vec<Option<String>> = Vec::new();

    for ll in logical_lines(text, esc).into_iter() {
        let Logical {
            lineno,
            text: logical,
            heredocs,
        } = ll;
        let line = logical.trim();
        if line.is_empty() {
            continue;
        }
        let (kw_raw, rest) = match line.split_once(char::is_whitespace) {
            Some((k, r)) => (k, r.trim()),
            None => (line, ""),
        };
        let kw = kw_raw.to_ascii_uppercase();
        let err = |m: &str| Err(format!("Dockerfile line {lineno}: {m}"));

        match kw.as_str() {
            "FROM" => {
                // Substitute FIRST (a `FROM $BASE AS build` must expand `$BASE`), THEN split off a
                // trailing `AS <name>` so the AS keyword/name can't come from a variable's contents.
                // A FROM sees the global ARGs (and the automatic ones), never a stage's.
                let mut from_vars = auto_args.clone();
                from_vars.extend(globals.clone());
                let expanded = subst(rest, &from_vars);
                let mut toks = expanded.split_whitespace().peekable();
                // Drop BuildKit `FROM` flags (e.g. `--platform=$BUILDPLATFORM`) - kern builds for the
                // host platform, so a cross-platform hint is accepted and ignored, not a parse error.
                while toks.peek().is_some_and(|t| t.starts_with("--")) {
                    toks.next();
                }
                let image = toks.next().unwrap_or("").to_string();
                if image.is_empty() {
                    return err("FROM needs an image reference");
                }
                // Optional `AS <name>`: exactly `as <name>` (case-insensitive) after the image.
                let as_name = match (toks.next(), toks.next(), toks.next()) {
                    (None, _, _) => None,
                    (Some(kw), Some(name), None) if kw.eq_ignore_ascii_case("as") => {
                        let name = name.to_ascii_lowercase();
                        if name.is_empty()
                            || !name.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-'
                            })
                        {
                            return err("FROM … AS <name>: name allows only letters/digits/_/./-");
                        }
                        if stage_names
                            .iter()
                            .any(|n| n.as_deref() == Some(name.as_str()))
                        {
                            return err(&format!("duplicate build-stage name '{name}'"));
                        }
                        Some(name)
                    }
                    _ => return err("FROM takes '<image>' or '<image> AS <name>'"),
                };
                if saw_from {
                    stage_envs.push(std::mem::take(&mut cur_env));
                }
                // A stage FROM an earlier stage (by name or index) starts with that stage's ENV.
                let parent = stage_names
                    .iter()
                    .position(|n| n.as_deref() == Some(image.to_ascii_lowercase().as_str()))
                    .or_else(|| {
                        image
                            .parse::<usize>()
                            .ok()
                            .filter(|i| *i < stage_envs.len())
                    });
                cur_env = parent
                    .and_then(|i| stage_envs.get(i).cloned())
                    .unwrap_or_default();
                vars = auto_args.clone();
                vars.extend(cur_env.clone());
                args = proxies.clone();
                given.clear();
                saw_from = true;
                stage_names.push(as_name.clone());
                out.push(Instr::From { image, as_name });
            }
            _ if !saw_from && kw != "ARG" => {
                return err("the first instruction must be FROM (ARG may precede it)");
            }
            "ARG" => {
                // `ARG K`, `ARG K=default`, or several bare names on one line (`ARG TARGETOS
                // TARGETARCH`, common in real multi-arch Dockerfiles). Each token is `name[=default]`;
                // a matching --build-arg overrides the default.
                if rest.trim().is_empty() {
                    return err("ARG needs a name");
                }
                for tok in rest.split_whitespace() {
                    let (k, def) = match tok.split_once('=') {
                        Some((k, v)) => (k.trim().to_string(), Some(subst(v.trim(), &vars))),
                        None => (tok.trim().to_string(), None),
                    };
                    if k.is_empty() {
                        return err("ARG needs a name");
                    }
                    // A --build-arg wins; else the default written here; else, for a bare `ARG K` in
                    // a stage, the global ARG's value (how Docker brings one into a stage).
                    let name = k.clone();
                    let value = build_args
                        .get(&k)
                        .cloned()
                        .or(def)
                        .or_else(|| saw_from.then(|| globals.get(&k).cloned()).flatten());
                    if let Some(v) = value {
                        if !saw_from {
                            globals.insert(k.clone(), v.clone());
                        }
                        vars.insert(k, v);
                    }
                    if let Some(v) = vars.get(name.as_str()).filter(|_| saw_from) {
                        args.insert(name, v.clone());
                    }
                }
            }
            "ENV" => {
                let pairs =
                    parse_env(rest, &vars).map_err(|m| format!("Dockerfile line {lineno}: {m}"))?;
                for (n, (k, v)) in pairs.into_iter().enumerate() {
                    // A value that still carries a reference is NOT resolved yet (see `subst_env`):
                    // the build loop finishes it against the base image's env. Publishing the
                    // half-done string to `vars` would let it reach the instructions that substitute
                    // from there - notably RUN, where `subst_soft` would inject `/opt/venv/bin:${PATH}`
                    // into the command line and the box's shell would then expand the inner `${PATH}`
                    // a SECOND time, so `RUN echo $PATH` reported the prefix twice. Dropping the key
                    // instead leaves `$PATH` verbatim for that shell, which reads the real, finished
                    // value. Measured: with the entry published, `RUN echo $PATH` printed
                    // `/FFF:/FFF:/usr/local/sbin:...` while the image itself was correct.
                    if v.contains('$') {
                        vars.remove(&k);
                        cur_env.remove(&k);
                    } else {
                        vars.insert(k.clone(), v.clone());
                        cur_env.insert(k.clone(), v.clone());
                    }
                    args.remove(&k);
                    out.push(if n == 0 {
                        Instr::Env(k, v)
                    } else {
                        Instr::EnvToo(k, v)
                    });
                }
            }
            "RUN" => {
                // A BuildKit heredoc (`RUN <<EOF … EOF`) is folded here: `heredocs` holds the body
                // lines the parser consumed verbatim. Reduce it to a single `/bin/sh -c` argv.
                // Leading BuildKit RUN flags: every `--mount=` is read (see `run_mount`), and
                // `--network=`/`--security=` are accepted and dropped rather than mistaken for the
                // command.
                let (rest, mounts) =
                    strip_run_flags(rest).map_err(|m| format!("Dockerfile line {lineno}: {m}"))?;
                if args != given {
                    out.push(Instr::Args(args.clone()));
                    given.clone_from(&args);
                }
                if !mounts.is_empty() {
                    out.push(Instr::RunMounts(mounts));
                }
                if heredocs.is_empty() {
                    // The ARGs and ENVs are in its environment: the shell reads them, and leaves what is in single quotes.
                    out.push(Instr::Run(cmd_argv(rest, &HashMap::new(), &shell)))
                } else {
                    out.push(Instr::Run(
                        heredoc_run_argv(rest, &heredocs)
                            .map_err(|m| format!("Dockerfile line {lineno}: {m}"))?,
                    ))
                }
            }
            "CMD" => out.push(Instr::Cmd(cmd_argv(rest, &vars, &shell))),
            "ENTRYPOINT" => out.push(Instr::Entrypoint(cmd_argv(rest, &vars, &shell))),
            "WORKDIR" => {
                let d = subst(rest, &vars);
                if d.is_empty() {
                    return err("WORKDIR needs a path");
                }
                out.push(Instr::Workdir(d));
            }
            "USER" => {
                let u = subst(rest, &vars);
                if u.is_empty() {
                    return err("USER needs a name/uid");
                }
                out.push(Instr::User(u));
            }
            "COPY" | "ADD" => {
                // `COPY <<EOF <dest>` (heredoc → file) is a valid BuildKit form we don't implement
                // yet. Its body was consumed verbatim into `heredocs`, so error clearly rather than
                // mis-parsing the opener (never silently drop the body).
                if !heredocs.is_empty() {
                    // `COPY <<DELIM <dst>` writes the heredoc body verbatim to <dst>. ADD's heredoc
                    // form (extract-to-dir) isn't implemented; reject it clearly.
                    if kw == "ADD" {
                        return err("ADD heredoc (`<<…`) isn't supported yet");
                    }
                    if heredocs.len() > 1 {
                        return err("multiple heredocs on one COPY aren't supported yet");
                    }
                    let hd = &heredocs[0];
                    if !hd.terminated {
                        return err(&format!("unterminated heredoc `<<{}`", hd.delim));
                    }
                    // The opener minus any flags and the `<<DELIM` operator token is the destination.
                    // A `--chmod=<octal>` is captured (a heredoc script usually needs `--chmod=755`);
                    // other flags are dropped.
                    let mut toks = split_ws(&subst(rest, &vars));
                    let mut hd_chmod: Option<String> = None;
                    let mut hd_chown: Option<String> = None;
                    while let Some(t) = toks.first() {
                        let Some(flag) = t.strip_prefix("--") else {
                            break;
                        };
                        if let Some(m) = flag.strip_prefix("chmod=") {
                            hd_chmod = Some(m.to_string());
                        } else if let Some(c) =
                            flag.strip_prefix("chown=").filter(|c| !c.is_empty())
                        {
                            hd_chown = Some(c.to_string());
                        }
                        toks.remove(0);
                    }
                    toks.retain(|t| !t.contains("<<"));
                    // Exactly one token, checked immediately above; `pop` is then `Some`. Taken as a
                    // pattern rather than asserted so the length check and the use cannot drift.
                    let [dst] = toks.as_slice() else {
                        return err("COPY <<DELIM needs exactly a destination path");
                    };
                    out.push(Instr::WriteFile {
                        content: if hd.any {
                            format!("{}\n", hd.body)
                        } else {
                            String::new()
                        },
                        known: (!hd.quoted)
                            .then(|| vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect()),
                        dst: dst.clone(),
                        chmod: hd_chmod,
                        chown: hd_chown,
                    });
                    continue;
                }
                let mut toks = split_ws(&subst(rest, &vars));
                // Strip the leading build flags. `COPY --from=<stage|image>` (multi-stage / external
                // image) is captured; the metadata flags Docker/BuildKit allow - `--chown`, `--chmod`,
                // `--link`, `--checksum`, `--exclude`, `--parents`, ADD's `--keep-git-dir` - are
                // accepted and dropped (kern copies as-is). Anything else, or `--from` on `ADD`, errors.
                let mut from: Option<CopyFrom> = None;
                // `--checksum=<algo>:<hex>` (verify a downloaded ADD url) and `--chmod=<octal>` (the mode
                // for a file this instruction CREATES - an ADD url or a COPY heredoc) are captured so the
                // executor can apply them. For a local-file COPY/ADD they're dropped (source mode is kept).
                let mut checksum: Option<String> = None;
                let mut chmod: Option<String> = None;
                let mut chown: Option<String> = None;
                // `ADD` opens an archive of the context and not one it fetched, unless it is told.
                let mut unpack: Option<bool> = None;
                let mut pick = Pick::default();
                while toks.first().is_some_and(|t| t.starts_with("--")) {
                    let flag = toks.remove(0);
                    if let Some(c) = flag.strip_prefix("--chown=") {
                        // HONOURED, no longer dropped. MEASURED 2026-11-18: `COPY --chown=1000:1000`,
                        // `--chown=nobody` and `--chown=nobody:nogroup` all left the file 0:0, so a
                        // `COPY --chown=node:node` followed by `USER node` gave the process files it
                        // could not write. Docker sets them.
                        if c.is_empty() {
                            return err(
                                "COPY --chown needs a user, e.g. --chown=node or --chown=1000:1000",
                            );
                        }
                        chown = Some(c.to_string());
                    } else if let Some(cs) = flag.strip_prefix("--checksum=") {
                        checksum = Some(cs.to_string());
                    } else if let Some(m) = flag.strip_prefix("--chmod=") {
                        chmod = Some(m.to_string());
                    } else if kw == "COPY" && flag.starts_with("--from=") {
                        let x = flag["--from=".len()..].to_string();
                        // Resolve `--from=<X>` at parse time. A build STAGE wins over an image of the same
                        // spelling (Docker's rule), so check stages FIRST: `upto` = index of the CURRENT
                        // stage (the last FROM pushed), which excludes it → self- and forward-references
                        // are rejected for free; a numeric `--from=N` must index an already-built stage.
                        // Otherwise, if `X` is a valid OCI reference, it's an external image to pull;
                        // anything that is neither an earlier stage nor a valid ref is an error.
                        let cur = stage_names.len().saturating_sub(1);
                        from = Some(if resolve_from(&x, &stage_names, cur).is_some() {
                            CopyFrom::Stage(x)
                        } else if x.parse::<usize>().is_ok() || !kern_oci::valid_reference(&x) {
                            // A bare NUMBER is always a stage INDEX (never an external image), so an
                            // out-of-range index is an error - as is anything that's neither a known
                            // stage nor a syntactically valid image reference.
                            return err(
                                "COPY --from must reference an earlier build stage (by name or index) \
                                 or a valid image reference (e.g. --from=busybox)",
                            );
                        } else {
                            CopyFrom::Image(x)
                        });
                    } else if flag.starts_with("--from") {
                        return err("--from is only supported on COPY (multi-stage)");
                    } else if kw == "ADD" && (flag == "--unpack" || flag.starts_with("--unpack=")) {
                        unpack = Some(match flag.strip_prefix("--unpack=") {
                            None | Some("true" | "1") => true,
                            Some("false" | "0") => false,
                            Some(_) => return err("ADD --unpack is true or false"),
                        });
                    } else if let Some(pattern) = flag.strip_prefix("--exclude=") {
                        if pattern.is_empty() {
                            return err(&format!(
                                "{kw} --exclude needs a pattern, e.g. --exclude=*.log"
                            ));
                        }
                        pick.exclude.push(pattern.to_string());
                    } else if let Some(v) = flag.strip_prefix("--parents") {
                        pick.parents = match v {
                            "" | "=true" | "=1" => true,
                            "=false" | "=0" => false,
                            _ => return err(&format!("{kw} --parents is true or false")),
                        };
                    } else if is_accepted_copy_flag(&flag) {
                        // metadata flag - accepted and dropped
                    } else {
                        return err(&format!("{kw} flag {flag} isn't supported yet"));
                    }
                }
                // `COPY ["with space.txt", "/x/"]`: each string is one path. What is no list of strings is words, as in docker.
                if toks.first().is_some_and(|t| t.starts_with('[')) {
                    let mut list = rest.trim_start();
                    while list.starts_with("--") {
                        list = list.split_once(char::is_whitespace).map_or("", |(_, l)| l);
                        list = list.trim_start();
                    }
                    if let Some(paths) = parse_exec_array(list.trim_end()) {
                        toks = paths.iter().map(|p| subst(p, &vars)).collect();
                    }
                }
                if kw == "ADD"
                    && toks
                        .iter()
                        .any(|t| t.starts_with("http://") || t.starts_with("https://"))
                {
                    // `ADD <url> <dst>` - fetch a remote file at build time. Mixing a URL with local
                    // sources, or several URLs, in one ADD is rare and ambiguous, so require exactly
                    // one URL and one destination (the overwhelmingly common shape).
                    let n_urls = toks
                        .iter()
                        .filter(|t| t.starts_with("http://") || t.starts_with("https://"))
                        .count();
                    // Exactly two tokens and exactly one URL; destructured so the arity check and the
                    // use are the same statement.
                    let ([url, dst], 1) = (toks.as_slice(), n_urls) else {
                        return err("ADD <url> takes exactly one URL and a destination");
                    };
                    let (url, dst) = (url.clone(), dst.clone());
                    out.push(Instr::AddUrl {
                        url,
                        dst,
                        checksum,
                        chmod,
                        chown,
                        unpack: unpack == Some(true),
                    });
                    continue;
                }
                // At least two tokens, so the last one is the destination and at least one source
                // remains. `pop` states the emptiness case instead of asserting it away.
                let Some(dst) = toks.pop().filter(|_| !toks.is_empty()) else {
                    return err(&format!("{kw} needs at least a source and a destination"));
                };
                out.push(Instr::Copy {
                    srcs: toks.iter().map(|s| from_its_root(s)).collect(),
                    dst,
                    from,
                    chmod,
                    chown,
                    unpack: kw == "ADD" && unpack != Some(false),
                    pick,
                });
            }
            "EXPOSE" => {
                for p in split_ws(&subst(rest, &vars)) {
                    out.push(Instr::Expose(p));
                }
            }
            // `LABEL k=v [k2=v2 …]`, and `LABEL k v` - Docker's legacy space form, still in old
            // Dockerfiles. `MAINTAINER` is the deprecated spelling of `LABEL maintainer=…` and is
            // recorded as exactly that, which is what Docker itself does with it.
            "LABEL" => {
                let operands = split_ws(&subst(rest, &vars));
                match operands.iter().any(|o| o.contains('=')) {
                    // The `k=v` form, one pair per operand.
                    true => {
                        for o in &operands {
                            if let Some((k, v)) = o.split_once('=') {
                                if !k.is_empty() {
                                    out.push(Instr::Label(k.to_string(), v.to_string()));
                                }
                            }
                        }
                    }
                    // The legacy `LABEL key value with spaces` form: one pair, the value being
                    // everything after the first word.
                    false => {
                        if let Some((k, rest)) = operands.split_first() {
                            out.push(Instr::Label(k.clone(), rest.join(" ")));
                        }
                    }
                }
            }
            "MAINTAINER" => {
                let who = subst(rest, &vars).trim().to_string();
                if !who.is_empty() {
                    out.push(Instr::Label("maintainer".to_string(), who));
                }
            }
            // VOLUME/HEALTHCHECK are ACCEPTED (parsed, not fatal) so a real-world upstream Dockerfile that
            // uses them builds instead of exploding - they were the two commonest reasons a `kern build`
            // of a stock image failed. They carry NO build-time filesystem effect, so we emit no Instr:
            //   VOLUME    → a runtime mount point; kern mounts volumes at run via `-v`, so it's advisory
            //               at build (Docker also only *declares* it - the anonymous volume is a runtime
            //               concern). Parsed and dropped.
            //   HEALTHCHECK → maps onto kern's runtime `--health-cmd`/`--health-interval`/… flags; kern
            //               doesn't yet BAKE it into the image config, so we accept it and (once, on the
            //               first HEALTHCHECK) tell the user to pass the health flags at `kern box` time,
            //               rather than silently dropping a health contract or failing the build.
            // A runtime mount point. Docker only DECLARES it at build too (the anonymous volume is
            // a run-time concern), so there is no filesystem effect to reproduce - but the line is
            // recorded rather than vanishing, because "kern did nothing with this" is a fact the
            // reader of a build is entitled to.
            // DECLARED IN THE IMAGE, as docker declares it: no build-time effect, and at run a box
            // gets an anonymous volume at each path no mount of its own covers. Both of Docker's
            // forms: a JSON array, or paths separated by spaces.
            "VOLUME" => {
                let text = subst(rest, &vars);
                let paths = if text.trim_start().starts_with('[') {
                    parse_exec_array(text.trim()).ok_or_else(|| {
                        format!("Dockerfile line {lineno}: VOLUME's JSON form must be an array of strings")
                    })?
                } else {
                    split_ws(&text)
                };
                for p in paths {
                    out.push(Instr::Volume(p));
                }
            }
            // `SHELL ["/bin/bash","-c"]` swaps the shell that wraps subsequent shell-form
            // RUN/CMD/ENTRYPOINT. Must be a JSON exec array (Docker's rule); anything else is an error.
            "SHELL" => {
                shell = parse_exec_array(rest.trim())
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "Dockerfile line {lineno}: SHELL needs a JSON array, e.g. [\"/bin/bash\",\"-c\"]"
                        )
                    })?;
            }
            // A runtime stop signal - no build-time filesystem effect, so accept and drop (like VOLUME)
            // rather than failing a stock Dockerfile that declares one.
            // BAKED, not advisory. See `Instr::StopSignal`. The value is not validated here: the
            // runtime's own signal table is the one authority, and a name it refuses must fail
            // where that table lives rather than in two places that can disagree.
            "STOPSIGNAL" => out.push(Instr::StopSignal(subst(rest, &vars).trim().to_string())),
            // BAKED INTO THE IMAGE CONFIG. See `Instr::Healthcheck` for what dropping it cost.
            //
            // The grammar is Docker's: zero or more `--flag=value` before the verb, then `NONE` or
            // `CMD` followed by an exec array or a shell string. An unknown flag or a malformed
            // duration is an ERROR and not a shrug: a check whose interval silently became the
            // default is a check that reports on a schedule nobody chose.
            "HEALTHCHECK" => {
                let body = subst(rest, &vars);
                let body = body.trim();
                if body.eq_ignore_ascii_case("none") {
                    out.push(Instr::Healthcheck {
                        test: vec!["NONE".to_string()],
                        interval_ns: None,
                        timeout_ns: None,
                        start_period_ns: None,
                        start_interval_ns: None,
                        retries: None,
                    });
                } else {
                    let mut interval_ns = None;
                    let mut timeout_ns = None;
                    let mut start_period_ns = None;
                    let mut start_interval_ns = None;
                    let mut retries = None;
                    let mut tail = body;
                    while tail.starts_with("--") {
                        let (flag, rest_of) = match tail.find(char::is_whitespace) {
                            Some(n) => (&tail[..n], tail[n..].trim_start()),
                            None => (tail, ""),
                        };
                        let (name, value) = flag.split_once('=').ok_or_else(|| {
                            format!(
                                "Dockerfile line {lineno}: HEALTHCHECK flag `{flag}` needs a value, \
                                 as in `--interval=30s`"
                            )
                        })?;
                        let dur = |v: &str| -> Result<Option<u64>, String> {
                            parse_go_duration_ns(v).map(Some).ok_or_else(|| {
                                format!(
                                    "Dockerfile line {lineno}: HEALTHCHECK {name}={v} is not a \
                                     duration (expected a form like 30s, 1m30s, 500ms)"
                                )
                            })
                        };
                        match name {
                            "--interval" => interval_ns = dur(value)?,
                            "--timeout" => timeout_ns = dur(value)?,
                            "--start-period" => start_period_ns = dur(value)?,
                            // BuildKit's newer knob, APPLIED since the checker learned to probe at
                            // its own cadence inside the start period. It used to be accepted with a
                            // printed apology, which was the honest thing to do while it was true.
                            "--start-interval" => start_interval_ns = dur(value)?,
                            "--retries" => {
                                retries = Some(value.parse::<u32>().map_err(|_| {
                                    format!(
                                    "Dockerfile line {lineno}: HEALTHCHECK --retries={value} is \
                                         not a whole number"
                                )
                                })?)
                            }
                            _ => {
                                return Err(format!(
                                    "Dockerfile line {lineno}: HEALTHCHECK does not take `{name}`"
                                ))
                            }
                        }
                        tail = rest_of;
                    }
                    let (verb, cmd) = match tail.find(char::is_whitespace) {
                        Some(n) => (&tail[..n], tail[n..].trim()),
                        None => (tail, ""),
                    };
                    if !verb.eq_ignore_ascii_case("cmd") || cmd.is_empty() {
                        return Err(format!(
                            "Dockerfile line {lineno}: HEALTHCHECK needs `NONE` or `CMD <command>`"
                        ));
                    }
                    // The exec form keeps its argv; anything else is the shell form, and the two are
                    // distinguished by the first element exactly as the OCI config does.
                    let test = match parse_exec_array(cmd) {
                        Some(argv) if !argv.is_empty() => {
                            let mut v = vec!["CMD".to_string()];
                            v.extend(argv);
                            v
                        }
                        _ => vec!["CMD-SHELL".to_string(), cmd.to_string()],
                    };
                    out.push(Instr::Healthcheck {
                        test,
                        interval_ns,
                        timeout_ns,
                        start_period_ns,
                        start_interval_ns,
                        retries,
                    });
                }
            }
            // Still genuinely unsupported: ONBUILD changes DOWNSTREAM build behaviour (deferred
            // triggers), so silently ignoring it would mis-build - fail clearly instead.
            "ONBUILD" => {
                return err(&format!("{kw} isn't supported yet"));
            }
            other => return err(&format!("unknown instruction {other}")),
        }
    }
    if !saw_from {
        return Err("Dockerfile has no FROM instruction".to_string());
    }
    Ok(out)
}

/// BuildKit's automatic platform build args, populated for the HOST platform (kern builds for the
/// host - it doesn't cross-compile). `TARGETARCH` uses Docker's arch spelling (`amd64`/`arm64`/…),
/// not Rust's (`x86_64`/`aarch64`). Build and target are the same here, so `BUILD*` mirror `TARGET*`.
fn automatic_platform_args() -> Vec<(&'static str, String)> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "x86" => "386",
        "powerpc64" => "ppc64le",
        "s390x" => "s390x",
        "riscv64" => "riscv64",
        other => other,
    };
    let platform = format!("linux/{arch}");
    vec![
        ("TARGETPLATFORM", platform.clone()),
        ("TARGETOS", "linux".to_string()),
        ("TARGETARCH", arch.to_string()),
        ("TARGETVARIANT", String::new()),
        ("BUILDPLATFORM", platform),
        ("BUILDOS", "linux".to_string()),
        ("BUILDARCH", arch.to_string()),
        ("BUILDVARIANT", String::new()),
    ]
}

/// Resolve a `COPY --from=<x>` reference to a 0-based stage index, considering ONLY stages `[0, upto)`
/// (i.e. stages built BEFORE the current one). A numeric `<x>` must be a valid index `< upto`; otherwise
/// `<x>` is matched (case-insensitively) against the stage names. `None` = not an earlier stage → the
/// parser rejects it, and the executor treats a `None` here as an internal error. Shared by the parser
/// (validation) and the executor (lookup) so they can't disagree on what a `--from` resolves to.
pub fn resolve_from(from: &str, stage_names: &[Option<String>], upto: usize) -> Option<usize> {
    let upto = upto.min(stage_names.len());
    if let Ok(n) = from.parse::<usize>() {
        return (n < upto).then_some(n);
    }
    let want = from.to_ascii_lowercase();
    stage_names[..upto]
        .iter()
        .position(|n| n.as_deref() == Some(want.as_str()))
}

/// The line-continuation char selected by a `# escape=` parser directive: `\` (default) or a
/// backtick (Windows-style Dockerfiles). Only a directive at the very top counts - Docker stops
/// scanning directives at the first line that isn't one (a blank line, a normal comment, or an
/// instruction), so a mid-file `# escape=` is just a comment.
fn escape_directive(text: &str) -> char {
    for raw in text.lines() {
        let line = raw.trim();
        let Some(body) = line.strip_prefix('#') else {
            break; // first non-comment line ends the directive block
        };
        let body = body.trim();
        let Some((key, val)) = body.split_once('=') else {
            break; // a normal comment (no `key=value`) ends the directive block
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "escape" => match val.trim() {
                "`" => return '`',
                "\\" => return '\\',
                _ => return '\\', // invalid value → Docker keeps the default
            },
            // Other known directives (`syntax`, `check`) don't affect us; keep scanning.
            "syntax" | "check" => continue,
            _ => break, // unknown `key=value` isn't a parser directive → end of block
        }
    }
    '\\'
}

/// Fold physical lines into logical ones: drop full-line comments, honour a trailing continuation
/// (`esc`, normally `\`), and - for a RUN/COPY/ADD line that OPENS a heredoc (`<<DELIM`) - consume
/// the following physical lines VERBATIM (no comment stripping, no continuation) as the heredoc body,
/// up to the closing delimiter (tab-indented close allowed for `<<-`). Each `Logical` carries the
/// opener text plus any attached heredoc bodies.
fn logical_lines(text: &str, esc: char) -> Vec<Logical> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < lines.len() {
        // A `#` comment line (when not mid-continuation) is dropped whole.
        if lines[idx].trim_start().starts_with('#') {
            idx += 1;
            continue;
        }
        let start = idx + 1;
        // Fold backslash continuations into the opener text.
        let mut cur = String::new();
        let mut first = true;
        loop {
            // A whole-line `#` comment OR a blank line INSIDE a continuation is skipped and the
            // continuation carries on - BuildKit ignores both while accumulating a `\`-continued line
            // (a trailing `\` in a comment does NOT itself continue). The opener (`first`) is
            // guaranteed non-comment/non-blank by the outer loop, so real content like
            // `RUN echo '# not a comment'` is never mistaken for one.
            if !first {
                let t = lines[idx].trim_start();
                if t.is_empty() || t.starts_with('#') {
                    idx += 1;
                    if idx >= lines.len() {
                        break;
                    }
                    continue;
                }
            }
            first = false;
            let raw = lines[idx];
            let trimmed_end = raw.trim_end();
            idx += 1;
            if let Some(stripped) = trimmed_end.strip_suffix(esc) {
                cur.push_str(stripped);
                cur.push(' ');
                if idx >= lines.len() {
                    break;
                }
            } else {
                cur.push_str(raw);
                break;
            }
        }
        // If this opener opens heredoc(s), consume their bodies verbatim from the following lines.
        let mut heredocs = Vec::new();
        for op in opener_heredoc_ops(&cur) {
            let mut body = Vec::new();
            let mut terminated = false;
            while idx < lines.len() {
                let raw = lines[idx];
                idx += 1;
                // Closing delimiter: the line (leading tabs stripped for `<<-`, trailing CR ignored)
                // must equal the delimiter exactly.
                let close = if op.strip_tabs {
                    raw.trim_start_matches('\t')
                } else {
                    raw
                };
                if close.strip_suffix('\r').unwrap_or(close) == op.delim {
                    terminated = true;
                    break;
                }
                // Body line: `<<-` strips leading TABs (only tabs, not spaces).
                let line = if op.strip_tabs {
                    raw.trim_start_matches('\t')
                } else {
                    raw
                };
                body.push(line.to_string());
            }
            let unterminated = !terminated;
            heredocs.push(Heredoc {
                delim: op.delim,
                body: body.join("\n"),
                any: !body.is_empty(),
                quoted: op.quoted,
                terminated,
            });
            // A body that ran to EOF swallowed any later openers - stop; the RUN handler reports it.
            if unterminated {
                break;
            }
        }
        out.push(Logical {
            lineno: start,
            text: cur,
            heredocs,
        });
    }
    out
}

/// Reduce a RUN/CMD/ENTRYPOINT operand to an argv. Exec form (`["a","b"]`) is honoured literally;
/// shell form is wrapped in `/bin/sh -c`. Uses **soft** substitution: Docker doesn't env-expand
/// these three, so unknown `$VAR`/`$1`/`$$` are left verbatim for the shell (only known ARG/ENV are
/// filled) - otherwise `RUN echo $HOME` or `awk '{print $1}'` would be silently gutted.
fn cmd_argv(rest: &str, vars: &HashMap<String, String>, shell: &[String]) -> Vec<String> {
    let t = rest.trim();
    if t.starts_with('[') {
        if let Some(v) = parse_exec_array(t) {
            return v.iter().map(|s| subst_soft(s, vars)).collect();
        }
        // Fall through to shell form if the JSON array is malformed.
    }
    // Shell form: wrap in the active SHELL (default `/bin/sh -c`, or whatever `SHELL [...]` set).
    let mut argv = shell.to_vec();
    argv.push(subst_soft(t, vars));
    argv
}

/// Strip leading BuildKit `RUN` flags (`--mount=…`, `--network=…`, `--security=…`) from a RUN
/// operand, returning the command that follows. These flag tokens contain no whitespace (specs use
/// commas), so a whitespace-delimited token that starts with `--` is a flag; the first token that
/// doesn't begins the command (a real command never starts with `--`).
///
/// `Err` for a `--mount` that cannot be read (no target where one is needed, an unknown type, a mode
/// that is not octal): a mount the command depends on must not be dropped quietly.
fn strip_run_flags(rest: &str) -> Result<(&str, Vec<RunMount>), String> {
    let mut r = rest.trim_start();
    let mut mounts: Vec<RunMount> = Vec::new();
    let mut ssh_n = 0usize;
    while r.starts_with("--") {
        let end = r.find(char::is_whitespace).unwrap_or(r.len());
        if let Some(mut m) = run_mount(&r[..end])? {
            // BuildKit numbers the agent sockets of one RUN from 0 when no target is given.
            if matches!(m.kind, MountKind::Ssh { .. }) {
                if m.target.is_empty() {
                    m.target = format!("/run/buildkit/ssh_agent.{ssh_n}");
                }
                ssh_n += 1;
            }
            mounts.push(m);
        }
        r = r[end..].trim_start();
    }
    Ok((r, mounts))
}

/// A `--mount=...` flag, read with BuildKit's grammar, or `None` for any other flag.
///
/// ⛔ A BIND MOUNT IS NOT LAYOUT, IT IS INPUT, and dropping it was wrong. MEASURED in the field on
/// speaches' Dockerfile: `RUN --mount=type=bind,source=pyproject.toml,target=pyproject.toml uv sync`
/// mounts files the image does not have yet (the pattern that lets the dependency layer be cached
/// apart from the code), and with the flag dropped `uv` answered "No `pyproject.toml` found". The
/// common case, a path from the build context, is honoured, and so is `from=` (another stage or an
/// image): open-webui's Dockerfile mounts `uv` that way (`from=ghcr.io/astral-sh/uv:0.12.10`).
///
/// ⛔ AND THE OTHER FOUR TYPES ARE PERFORMED TOO. `secret` and `ssh` used to be refused, because
/// dropping them runs `npm ci` or `git clone` unauthenticated; refusing was honest and still left a
/// project with a private dependency unable to build at all. `cache` was dropped, which costs a full
/// download on every build. Each now does what BuildKit does, with BuildKit's defaults (see
/// [`MountKind`]).
fn run_mount(flag: &str) -> Result<Option<RunMount>, String> {
    let Some(spec) = flag.strip_prefix("--mount=") else {
        return Ok(None);
    };
    let fields: Vec<&str> = spec.split(',').map(str::trim).collect();
    let kind = fields
        .iter()
        .find_map(|f| f.strip_prefix("type="))
        .unwrap_or("bind")
        .to_ascii_lowercase();
    let value = |names: &[&str]| -> Option<String> {
        fields.iter().find_map(|f| {
            let (k, v) = f.split_once('=')?;
            names.contains(&k).then(|| v.to_string())
        })
    };
    // A boolean option is true written bare (`ro`) or `=true`, false with `=false`.
    let flag_on = |names: &[&str]| -> bool {
        fields.iter().any(|f| match f.split_once('=') {
            None => names.contains(f),
            Some((k, v)) => names.contains(&k) && !v.eq_ignore_ascii_case("false"),
        })
    };
    let number = |name: &str, radix: u32, default: u32| -> Result<u32, String> {
        match value(&[name]) {
            None => Ok(default),
            Some(v) => u32::from_str_radix(v.trim(), radix).map_err(|_| {
                format!("`RUN --mount=type={kind}`: `{name}={v}` is not a valid number")
            }),
        }
    };
    let target = value(&["target", "dst", "destination"]);
    let from = value(&["from"]);
    let source = value(&["source", "src"]).map_or(".".to_string(), |s| from_its_root(&s));
    let ro = flag_on(&["ro", "readonly"]);
    let needs_target = |t: Option<String>| -> Result<String, String> {
        t.filter(|t| !t.is_empty())
            .ok_or_else(|| format!("`RUN --mount=type={kind}` needs a `target=`"))
    };
    let mount = match kind.as_str() {
        "bind" => RunMount {
            source,
            target: needs_target(target)?,
            rw: flag_on(&["rw", "readwrite"]),
            from,
            kind: MountKind::Bind,
        },
        "cache" => {
            let target = needs_target(target)?;
            let sharing = match value(&["sharing"]).as_deref() {
                None | Some("shared") => CacheSharing::Shared,
                Some("private") => CacheSharing::Private,
                Some("locked") => CacheSharing::Locked,
                Some(other) => {
                    return Err(format!(
                    "`RUN --mount=type=cache`: `sharing={other}` is not one of shared, private, \
                         locked"
                ))
                }
            };
            RunMount {
                source,
                kind: MountKind::Cache {
                    id: value(&["id"]).unwrap_or_else(|| target.clone()),
                    sharing,
                    mode: number("mode", 8, 0o755)?,
                    uid: number("uid", 10, 0)?,
                    gid: number("gid", 10, 0)?,
                },
                target,
                rw: !ro,
                from,
            }
        }
        "secret" => {
            let env = value(&["env"]);
            // The id defaults to the target's file name, as BuildKit's does.
            let id = match (value(&["id"]), target.as_deref()) {
                (Some(id), _) => id,
                (None, Some(t)) => std::path::Path::new(t)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                (None, None) => String::new(),
            };
            if id.is_empty() {
                return Err("`RUN --mount=type=secret` needs an `id=` (or a `target=`)".to_string());
            }
            // A file unless the secret is asked for as a variable alone (measured: `env=` with no
            // `target=` leaves no `/run/secrets` at all).
            let target = match (target, &env) {
                (Some(t), _) => t,
                (None, Some(_)) => String::new(),
                (None, None) => format!("/run/secrets/{id}"),
            };
            RunMount {
                source: String::new(),
                target,
                rw: false,
                from: None,
                kind: MountKind::Secret {
                    id,
                    env,
                    required: flag_on(&["required"]),
                    mode: number("mode", 8, 0o400)?,
                    uid: number("uid", 10, 0)?,
                    gid: number("gid", 10, 0)?,
                },
            }
        }
        "ssh" => RunMount {
            source: String::new(),
            // Filled in by `strip_run_flags`, which knows this socket's number within the RUN.
            target: target.unwrap_or_default(),
            rw: false,
            from: None,
            kind: MountKind::Ssh {
                id: value(&["id"]).unwrap_or_else(|| "default".to_string()),
                required: flag_on(&["required"]),
                mode: number("mode", 8, 0o600)?,
                uid: number("uid", 10, 0)?,
                gid: number("gid", 10, 0)?,
            },
        },
        "tmpfs" => RunMount {
            source: String::new(),
            target: needs_target(target)?,
            rw: true,
            from: None,
            kind: MountKind::Tmpfs,
        },
        other => {
            return Err(format!(
            "`RUN --mount=type={other}` is not a BuildKit mount type (bind, cache, secret, ssh, \
                 tmpfs)"
        ))
        }
    };
    Ok(Some(mount))
}

/// Whether a `COPY`/`ADD` `--flag` is one kern accepts and drops (no bearing on kern's copy, which
/// preserves source ownership as-is): `--chown`, `--link`, `--exclude`, `--parents`, and ADD's
/// `--keep-git-dir`. `--chmod` and `--checksum` are captured (not dropped) by the caller BEFORE this
/// check; `--from` is handled by the caller too.
fn is_accepted_copy_flag(flag: &str) -> bool {
    let name = flag.trim_start_matches('-');
    let name = name.split('=').next().unwrap_or(name);
    matches!(
        name,
        "chown" | "chmod" | "link" | "checksum" | "keep-git-dir"
    )
}

/// Parse a JSON-ish exec array `["a","b"]` into its string elements (escape-aware). `None` if it
/// isn't a well-formed array of strings.
fn parse_exec_array(s: &str) -> Option<Vec<String>> {
    let inner = s.strip_prefix('[')?.strip_suffix(']')?;
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut in_str, mut esc, mut seen) = (false, false, false);
    for c in inner.chars() {
        if in_str {
            if esc {
                cur.push(match c {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    other => other,
                });
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                out.push(std::mem::take(&mut cur));
                in_str = false;
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_str = true;
            seen = true;
        } else if c == ',' || c.is_whitespace() {
            // separators between elements
        } else {
            return None; // stray token outside a string → not a clean exec array
        }
    }
    if in_str {
        return None; // unterminated
    }
    if !seen {
        return Some(Vec::new());
    }
    Some(out)
}

/// A source with its `..` taken away as docker does: by name, and never above the root of the context, stage or image it is in,
/// so `../a.txt` is that root's `a.txt`. Without one it is as written.
fn from_its_root(source: &str) -> String {
    if !source.split('/').any(|p| p == "..") {
        return source.to_string();
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in source.split('/').filter(|p| !p.is_empty()) {
        match part {
            ".." => {
                while parts.pop() == Some(".") {} // the `/./` of --parents names no directory
            }
            _ => parts.push(part),
        }
    }
    match parts.is_empty() {
        true => ".".to_string(),
        false => parts.join("/"),
    }
}

/// Parse an `ENV` operand into `(key, value)` pairs. Supports `ENV K=V [K2=V2 …]` (the modern form,
/// values may be double-quoted) and the legacy `ENV KEY the rest is the value`.
fn parse_env(rest: &str, vars: &HashMap<String, String>) -> Result<Vec<(String, String)>, String> {
    let t = rest.trim();
    if t.is_empty() {
        return Err("ENV needs KEY=VALUE".to_string());
    }
    // Legacy `ENV KEY value with spaces` - no `=` in the first token.
    let first = t.split_whitespace().next().unwrap_or("");
    if !first.contains('=') {
        let (k, v) = t
            .split_once(char::is_whitespace)
            .ok_or("ENV KEY needs a value")?;
        return Ok(vec![(k.to_string(), subst_env(v.trim(), vars))]);
    }
    // Modern `K=V K2=V2` - split on unquoted whitespace, then each token on its first `=`.
    let mut pairs = Vec::new();
    for tok in split_ws(t) {
        let (k, v) = tok.split_once('=').ok_or("ENV expects KEY=VALUE tokens")?;
        if k.is_empty() {
            return Err("ENV key can't be empty".to_string());
        }
        pairs.push((k.to_string(), subst_env(v, vars)));
    }
    Ok(pairs)
}

/// Whitespace split honouring double-quotes and backslash escapes (so a quoted path with spaces
/// stays one token). Used for COPY/ADD/EXPOSE/ENV operands.
fn split_ws(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut in_q, mut esc, mut has) = (false, false, false);
    for c in s.chars() {
        if esc {
            cur.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
            has = true;
        } else if c == '"' {
            in_q = !in_q;
            has = true;
        } else if c.is_whitespace() && !in_q {
            if has {
                out.push(std::mem::take(&mut cur));
                has = false;
            }
        } else {
            cur.push(c);
            has = true;
        }
    }
    if has {
        out.push(cur);
    }
    out
}

/// **Hard** substitution (ADD/COPY/ENV/FROM/USER/WORKDIR/EXPOSE, matching Docker's env-replace
/// list): `${VAR}`/`$VAR` from `vars`, an unknown var → **empty**, `$$` → literal `$`.
fn subst(s: &str, vars: &HashMap<String, String>) -> String {
    subst_impl(s, vars, false, false)
}

/// Substitution for **ENV values**, which cannot be finished at parse time.
///
/// `vars` holds only what THIS Dockerfile has declared (ARG/ENV). The base image's environment is not
/// in it and cannot be: the parser runs before `FROM` is resolved, and a multi-stage file has a
/// different base per stage. So `ENV PATH="/opt/venv/bin:${PATH}"` - the prepend-to-PATH idiom every
/// venv/toolchain Dockerfile uses - hard-substituted `${PATH}` to EMPTY, and the image shipped
/// `PATH=/opt/venv/bin:`. Measured: the next `RUN mkdir -p ...` died with `mkdir: not found` (exit
/// 127), because /usr/bin had fallen off the path.
///
/// Unknown references are therefore left VERBATIM here and finished by [`expand_env_value`] in the
/// build loop, where the base image's env is known. `$$` still collapses to a literal `$` (hard
/// semantics), because that part does not depend on what the base image declares.
fn subst_env(s: &str, vars: &HashMap<String, String>) -> String {
    subst_impl(s, vars, false, true)
}

/// What a `COPY <<WORD` writes: `content` with each `$VAR` replaced from `env`, the image's environment so far, and `known`;
/// a backslash gives the character after it as it is, `\$VAR` too. All as docker. With no `known` the content is as written.
pub(crate) fn inline_file(
    content: &str,
    known: Option<&std::collections::BTreeMap<String, String>>,
    env: &[String],
) -> String {
    let Some(known) = known else {
        return content.to_string();
    };
    // The later of an ARG and an ENV of one name is the one in `known`.
    let mut vars: HashMap<String, String> = env
        .iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    vars.extend(known.iter().map(|(k, v)| (k.clone(), v.clone())));
    let (mut out, mut rest) = (String::with_capacity(content.len()), content);
    while let Some((before, after)) = rest.split_once('\\') {
        out.push_str(&subst(before, &vars));
        let mut next = after.chars();
        out.extend(next.next());
        rest = next.as_str();
    }
    out.push_str(&subst(rest, &vars));
    out
}

/// Finish an ENV value against the environment accumulated so far, as `KEY=VALUE` entries - the image
/// config, which IS seeded from the base image. A reference still unknown here is genuinely undefined
/// and expands to empty, which is what Docker does.
pub(crate) fn expand_env_value(v: &str, env: &[String]) -> String {
    if !v.contains('$') {
        return v.to_string();
    }
    let map: HashMap<String, String> = env
        .iter()
        .filter_map(|e| {
            e.split_once('=')
                .map(|(k, val)| (k.to_string(), val.to_string()))
        })
        .collect();
    subst_impl(v, &map, false, false)
}

/// **Soft** substitution for RUN/CMD/ENTRYPOINT, which Docker does NOT env-expand: known ARG/ENV are
/// filled, but an unknown `$VAR`/`${VAR}` and `$$` are left **verbatim** for the shell - so
/// `RUN echo $HOME`, `awk '{print $1}'` and `$$` (PID) keep working.
fn subst_soft(s: &str, vars: &HashMap<String, String>) -> String {
    subst_impl(s, vars, true, true)
}

/// Shared substitution engine; `soft` decides how unknown vars and `$$` are treated (see the two
/// wrappers above).
///
/// Accumulates BYTES (not `char`s) so multibyte UTF-8 in a value passes through intact - every byte
/// copied comes from a valid `&str`, so the final `from_utf8` never fails. The `$`/`{`/`}`/name
/// bytes we branch on are all ASCII, and every `&s[..]` slice boundary lands on one, so no panic.
fn subst_impl(s: &str, vars: &HashMap<String, String>, soft: bool, keep_unknown: bool) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        // `$` at end, or `$$`: soft leaves `$$` for the shell, hard collapses it to a literal `$`.
        if i + 1 >= b.len() {
            out.push(b'$');
            break;
        }
        if b[i + 1] == b'$' {
            out.extend_from_slice(if soft { b"$$" } else { b"$" });
            i += 2;
            continue;
        }
        let (name, next) = if b[i + 1] == b'{' {
            // THE MATCHING BRACE, not the first one: a default may itself hold a reference
            // (`${BASE:-${FALLBACK}}`), and the first `}` would cut it in two.
            let mut depth = 1usize;
            let mut deepest = 1usize;
            let mut k = i + 2;
            while k < b.len() {
                match b[k] {
                    b'{' => {
                        depth += 1;
                        deepest = deepest.max(depth);
                    }
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            // BOUNDED NESTING: a default is substituted by calling this function again, so a file with
            // thousands of nested `${A:-${A:-...}}` would exhaust the stack. Past 32 levels the text is
            // kept as written (an unterminated reference already is).
            if k >= b.len() || deepest > 32 {
                out.push(b'$'); // unterminated, or nested past the bound - emit literally
                i += 1;
                continue;
            }
            (&s[i + 2..k], k + 1)
        } else {
            let start = i + 1;
            let mut j = start;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            (&s[start..j], j)
        };
        if name.is_empty() {
            out.push(b'$');
            i += 1;
            continue;
        }
        // `${VAR:-word}`, `${VAR-word}`, `${VAR:+word}`, `${VAR+word}`, Docker's modifiers. MEASURED on
        // 0.51.3: `FROM alpine:${V:-3.20}` looked up a variable literally named `V:-3.20`, found none,
        // and pulled `alpine:` (a 404), with or without `--build-arg V=...`; every Dockerfile of
        // docker-elk is written that way. The word is substituted the same way as the rest.
        if let Some((var, op, word)) = modifier(name) {
            let set = vars.get(var);
            if set.is_none() && keep_unknown {
                // Not known here: left as written, for the shell (RUN) or for the build loop (ENV),
                // which both understand the modifier.
                out.extend_from_slice(&b[i..next]);
            } else {
                let word = || subst_impl(word, vars, soft, keep_unknown);
                let value = match (op, set) {
                    (":-", Some(v)) if !v.is_empty() => v.clone(),
                    (":-", _) => word(),
                    ("-", Some(v)) => v.clone(),
                    ("-", None) => word(),
                    (":+", Some(v)) if !v.is_empty() => word(),
                    ("+", Some(_)) => word(),
                    _ => String::new(),
                };
                out.extend_from_slice(value.as_bytes());
            }
            i = next;
            continue;
        }
        match vars.get(name) {
            Some(v) => out.extend_from_slice(v.as_bytes()),
            // Soft mode leaves an unknown reference verbatim (the shell may expand it); hard mode
            // drops it (empty), as Docker does for its env-replaced instructions.
            None if keep_unknown => out.extend_from_slice(&b[i..next]),
            None => {}
        }
        i = next;
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Split `VAR:-word` (and `-`, `:+`, `+`) into its variable, operator and word; `None` for a plain
/// name or anything that is not a variable followed by one of these.
fn modifier(name: &str) -> Option<(&str, &'static str, &str)> {
    let end = name
        .bytes()
        .position(|c| !(c.is_ascii_alphanumeric() || c == b'_'))?;
    let (var, rest) = name.split_at(end);
    if var.is_empty() {
        return None;
    }
    for op in [":-", ":+", "-", "+"] {
        if let Some(word) = rest.strip_prefix(op) {
            return Some((var, op, word));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    /// Each stage's lines as written, `FROM` left out, comments dropped, a continuation one line,
    /// and a global `ARG` before the first `FROM` in no stage.
    #[test]
    fn stage_lines_are_each_stages_instructions_as_written() {
        let text = "ARG V=1\nFROM alpine AS a\n# note\nRUN echo a \\\n  && echo b\nENV X=1\n\nfrom a\nCMD [\"sh\"]\n";
        assert_eq!(
            super::stage_lines(text),
            vec![
                vec!["RUN echo a    && echo b".to_string(), "ENV X=1".to_string()],
                vec!["CMD [\"sh\"]".to_string()],
            ]
        );
        assert!(
            super::stage_lines("RUN x\n").is_empty(),
            "no FROM, no stage"
        );
    }

    /// Docker's `${VAR:-word}` family, in FROM and the other hard-substituted instructions, and left
    /// alone for the shell in RUN when the variable is not known.
    #[test]
    fn the_default_and_alternate_modifiers_expand_as_dockers_do() {
        use std::collections::HashMap;
        let vars = |kv: &[(&str, &str)]| -> HashMap<String, String> {
            kv.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let none = vars(&[]);
        let empty = vars(&[("V", "")]);
        let set = vars(&[("V", "3.19"), ("B", "base")]);
        assert_eq!(super::subst("alpine:${V:-3.20}", &none), "alpine:3.20");
        assert_eq!(super::subst("alpine:${V:-3.20}", &empty), "alpine:3.20");
        assert_eq!(super::subst("alpine:${V:-3.20}", &set), "alpine:3.19");
        assert_eq!(super::subst("alpine:${V-3.20}", &empty), "alpine:");
        assert_eq!(super::subst("alpine:${V-3.20}", &none), "alpine:3.20");
        assert_eq!(super::subst("x${V:+-slim}", &set), "x-slim");
        assert_eq!(super::subst("x${V:+-slim}", &empty), "x");
        assert_eq!(super::subst("x${V+-slim}", &empty), "x-slim");
        assert_eq!(super::subst("${X:-${B}}:1", &set), "base:1");
        assert_eq!(super::subst("${X:-${Y:-z}}", &none), "z");
        // RUN: an unknown variable's modifier is the shell's to apply.
        assert_eq!(super::subst_soft("echo ${X:-d}", &none), "echo ${X:-d}");
        assert_eq!(super::subst_soft("echo ${V:-d}", &set), "echo 3.19");
        // Not a modifier: an unknown name expands to empty, as before.
        assert_eq!(super::subst("a${V!x}b", &none), "ab");
        // Nesting past the bound is kept as written instead of recursing without end.
        let deep = format!("{}x{}", "${A:-".repeat(5000), "}".repeat(5000));
        assert!(super::subst(&deep, &none).starts_with("${A:-"));
        // Through the parser, the docker-elk shape.
        let instrs = super::parse("ARG V\nFROM alpine:${V:-3.20}\n", &none).expect("parses");
        assert!(
            instrs
                .iter()
                .any(|i| matches!(i, super::Instr::From { image, .. } if image == "alpine:3.20")),
            "{instrs:?}"
        );
    }

    /// `LABEL` REACHES THE IMAGE, in both of Docker's spellings, and `MAINTAINER` is one of them.
    ///
    /// It was parsed and dropped, with a comment saying "metadata - parsed and ignored". That is an
    /// honest description of a gap rather than a decision: the pull path reads an image's labels, so
    /// dropping them here left a cache holding two kinds of image, one of which
    /// `images --filter label=` could answer about and one of which it could not.
    #[test]
    fn label_and_maintainer_reach_the_image_config() {
        let vars = std::collections::HashMap::new();
        let labels = |src: &str| -> Vec<(String, String)> {
            super::parse(src, &vars)
                .expect("parses")
                .into_iter()
                .filter_map(|i| match i {
                    super::Instr::Label(k, v) => Some((k, v)),
                    _ => None,
                })
                .collect()
        };

        // The `k=v` form, several pairs on one line, which is what a real Dockerfile writes.
        assert_eq!(
            labels("FROM alpine\nLABEL a=1 b=2\n"),
            [("a".into(), "1".into()), ("b".into(), "2".into())]
        );
        // A quoted value with spaces stays one value.
        assert_eq!(
            labels("FROM alpine\nLABEL \"org.opencontainers.image.title\"=\"my app\"\n"),
            [("org.opencontainers.image.title".into(), "my app".into())]
        );
        // DOCKER'S LEGACY SPACE FORM, still in old Dockerfiles: one pair, the value being everything
        // after the key. Distinguished from the `k=v` form by the absence of any `=`, which is the
        // same rule Docker uses.
        assert_eq!(
            labels("FROM alpine\nLABEL version 1.2.3\n"),
            [("version".into(), "1.2.3".into())]
        );
        // `MAINTAINER` IS `LABEL maintainer=`, which is what Docker itself turns it into, rather
        // than a second concept to carry.
        assert_eq!(
            labels("FROM alpine\nMAINTAINER Ada <ada@example.com>\n"),
            [("maintainer".into(), "Ada <ada@example.com>".into())]
        );
        // Nothing to record is nothing recorded: an empty operand list must not push a pair with an
        // empty key, which would then match `--filter label=` for every bare key.
        assert!(labels("FROM alpine\nLABEL\n").is_empty());
        assert!(labels("FROM alpine\nMAINTAINER\n").is_empty());
    }

    /// ⛔ EVERY BUILDKIT MOUNT TYPE IS READ, WITH BUILDKIT'S DEFAULTS, measured with buildx v0.39.0:
    /// a secret is `/run/secrets/<id>` at 0400 owned 0:0 and takes its id from the target when none is
    /// given; `env=` alone is a variable with no file; an SSH socket is `/run/buildkit/ssh_agent.<n>`
    /// at 0600, numbered per RUN; a cache keys on its target and is 0755. A secret and an SSH agent
    /// used to be REFUSED, which left a project with a private dependency unable to build at all.
    #[test]
    fn every_buildkit_mount_type_is_read_with_buildkits_defaults() {
        let one = |flag: &str| {
            let line = format!("{flag} npm ci");
            let (cmd, m) = super::strip_run_flags(&line).unwrap();
            assert_eq!(cmd, "npm ci", "{flag}");
            assert_eq!(m.len(), 1, "{flag}");
            m[0].clone()
        };
        let s = one("--mount=type=secret,id=npm");
        assert_eq!(s.target, "/run/secrets/npm");
        assert_eq!(
            s.kind,
            MountKind::Secret {
                id: "npm".into(),
                env: None,
                required: false,
                mode: 0o400,
                uid: 0,
                gid: 0
            }
        );
        let s = one("--mount=type=secret,target=/root/.npmrc,uid=1000,mode=0440,required");
        assert_eq!(s.target, "/root/.npmrc");
        assert_eq!(
            s.kind,
            MountKind::Secret {
                id: ".npmrc".into(),
                env: None,
                required: true,
                mode: 0o440,
                uid: 1000,
                gid: 0
            }
        );
        let s = one("--mount=type=secret,id=tok,env=TOKEN,required=false");
        assert_eq!(s.target, "", "env= alone is a variable and no file");
        assert!(
            matches!(s.kind, MountKind::Secret { env: Some(ref e), required: false, .. } if e == "TOKEN")
        );
        let (_, two) = super::strip_run_flags(
            "--mount=type=ssh --mount=type=ssh,id=gh,target=/a.sock,uid=1000 git clone x",
        )
        .unwrap();
        assert_eq!(two[0].target, "/run/buildkit/ssh_agent.0");
        assert_eq!(
            two[0].kind,
            MountKind::Ssh {
                id: "default".into(),
                required: false,
                mode: 0o600,
                uid: 0,
                gid: 0
            }
        );
        assert_eq!(two[1].target, "/a.sock");
        assert!(matches!(two[1].kind, MountKind::Ssh { ref id, uid: 1000, .. } if id == "gh"));
        let c = one("--mount=type=cache,target=/root/.cache/pip");
        assert!(c.rw);
        assert_eq!(
            c.kind,
            MountKind::Cache {
                id: "/root/.cache/pip".into(),
                sharing: CacheSharing::Shared,
                mode: 0o755,
                uid: 0,
                gid: 0
            }
        );
        let c = one("--mount=type=cache,id=apt,target=/var/cache/apt,sharing=locked,ro");
        assert!(!c.rw);
        assert!(
            matches!(c.kind, MountKind::Cache { ref id, sharing: CacheSharing::Locked, .. } if id == "apt")
        );
        assert_eq!(one("--mount=type=tmpfs,target=/t").kind, MountKind::Tmpfs);
        // NOT A MOUNT: dropped, and the command survives.
        for flag in ["--network=none", "--security=insecure"] {
            let line = format!("{flag} echo hi");
            let (cmd, m) = super::strip_run_flags(&line).unwrap();
            assert_eq!(cmd, "echo hi", "{flag}");
            assert!(m.is_empty(), "{flag}");
        }
        // REFUSED, never dropped: a mount the command depends on that cannot be read.
        for bad in [
            "--mount=type=cache",
            "--mount=type=tmpfs",
            "--mount=type=secret",
            "--mount=type=cache,target=/c,sharing=sometimes",
            "--mount=type=secret,id=a,mode=rw",
            "--mount=type=volume,target=/v",
        ] {
            assert!(
                super::strip_run_flags(&format!("{bad} true")).is_err(),
                "must be refused: {bad}"
            );
        }
        // A BIND MOUNT FROM ANOTHER STAGE OR IMAGE is kept, with its source, as is one with no
        // `type=` (BuildKit's default is `bind`).
        for flag in [
            "--mount=type=bind,from=src,target=/s",
            "--mount=target=/s,from=src",
        ] {
            let m = one(flag);
            assert_eq!(m.from.as_deref(), Some("src"), "{flag}");
            assert_eq!(m.kind, MountKind::Bind, "{flag}");
        }
    }

    /// ⛔ A BIND MOUNT FROM THE CONTEXT IS KEPT, with BuildKit's fields: `source`/`src` (the whole
    /// context by default), `target`/`dst`/`destination`, and `rw`. Measured in the field on speaches'
    /// Dockerfile, where dropping it left `uv sync` without its `pyproject.toml`.
    #[test]
    fn a_context_bind_mount_is_kept_with_buildkits_fields() {
        let (cmd, m) = super::strip_run_flags(
            "--mount=type=bind,source=pyproject.toml,target=pyproject.toml --mount=type=bind,src=a,dst=/b,rw uv sync",
        )
        .unwrap();
        assert_eq!(cmd, "uv sync");
        assert_eq!(
            m,
            vec![
                super::RunMount {
                    source: "pyproject.toml".into(),
                    target: "pyproject.toml".into(),
                    rw: false,
                    from: None,
                    kind: super::MountKind::Bind,
                },
                super::RunMount {
                    source: "a".into(),
                    target: "/b".into(),
                    rw: true,
                    from: None,
                    kind: super::MountKind::Bind,
                },
            ]
        );
        let (_, whole) = super::strip_run_flags("--mount=target=/ctx echo").unwrap();
        assert_eq!(whole[0].source, ".", "the whole context by default");
        assert!(
            super::strip_run_flags("--mount=type=bind,source=a echo").is_err(),
            "no target"
        );
        // And the parse emits it right before its RUN.
        let got = parse(
            "FROM a\nRUN --mount=type=bind,source=x,target=/x cat /x\n",
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            matches!(&got[1], Instr::RunMounts(m) if m.len() == 1),
            "{got:?}"
        );
        assert!(matches!(&got[2], Instr::Run(_)), "{got:?}");
    }

    use super::*;

    fn ba() -> HashMap<String, String> {
        HashMap::new()
    }

    #[test]
    fn lint_flags_unpinned_base_and_missing_cmd_but_not_clean() {
        // Unpinned FROM → one warning, and NOT the "no CMD" one: a Dockerfile without `CMD`
        // inherits its base's, so that sentence is false for every base that has one. MEASURED on
        // Sentry's official file, 21 builds `FROM $SENTRY_IMAGE`: kern printed "the image has no
        // default command" for images whose config it had just written with `entrypoint
        // /docker-entrypoint.sh` and `cmd run web`. The artifact contradicted the warning.
        let dirty = lint(&[Instr::From {
            image: "alpine".into(),
            as_name: None,
        }]);
        assert!(dirty.iter().any(|w| w.contains("no tag pinned")));
        assert!(
            !dirty.iter().any(|w| w.contains("no CMD")),
            "a base can supply the command: {dirty:?}"
        );
        // `FROM scratch` is the case this lint CAN decide: nothing precedes it, so a stage with no
        // command really has none.
        let scratch = lint(&[
            Instr::From {
                image: "scratch".into(),
                as_name: None,
            },
            Instr::Run(vec!["true".into()]),
        ]);
        assert!(
            scratch.iter().any(|w| w.contains("no CMD")),
            "nothing precedes scratch: {scratch:?}"
        );
        // A pinned base + a CMD → clean, zero warnings.
        let clean = lint(&[
            Instr::From {
                image: "alpine:3.19".into(),
                as_name: None,
            },
            Instr::Cmd(vec!["/bin/sh".into()]),
        ]);
        assert!(clean.is_empty(), "pinned + CMD must be clean: {clean:?}");
        // ':latest' is flagged as mutable even though it's "tagged".
        assert!(lint(&[Instr::From {
            image: "ubuntu:latest".into(),
            as_name: None,
        }])
        .iter()
        .any(|w| w.contains("mutable")));
        // RUN apt-get install without --no-install-recommends is flagged.
        assert!(lint(&[
            Instr::From {
                image: "debian:12".into(),
                as_name: None,
            },
            Instr::Run(vec!["apt-get install -y curl".into()]),
            Instr::Cmd(vec!["/bin/sh".into()]),
        ])
        .iter()
        .any(|w| w.contains("no-install-recommends")));
    }

    /// A plain single-stage `FROM <image>` instruction (as_name None), for terse test assertions.
    fn from(image: &str) -> Instr {
        Instr::From {
            image: image.into(),
            as_name: None,
        }
    }

    #[test]
    fn minimal_from_run_cmd() {
        let df = "FROM alpine:3.19\nRUN echo hi\nCMD [\"/bin/sh\"]\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(
            got[0],
            Instr::From {
                image: "alpine:3.19".into(),
                as_name: None
            }
        );
        assert_eq!(
            got[1],
            Instr::Run(vec!["/bin/sh".into(), "-c".into(), "echo hi".into()])
        );
        assert_eq!(got[2], Instr::Cmd(vec!["/bin/sh".into()]));
    }

    #[test]
    fn comments_blanks_and_continuations() {
        let df = "# a comment\nFROM alpine\n\nRUN apk add \\\n  curl \\\n  bash\n";
        let got = parse(df, &ba()).unwrap();
        // Continuations join into one RUN; exact inter-token spacing is irrelevant (the shell
        // collapses it), so assert on the collapsed form.
        let Instr::Run(argv) = &got[1] else {
            panic!("expected RUN")
        };
        assert_eq!(argv[0], "/bin/sh");
        assert_eq!(argv[1], "-c");
        assert_eq!(
            argv[2].split_whitespace().collect::<Vec<_>>(),
            ["apk", "add", "curl", "bash"]
        );
    }

    #[test]
    fn env_forms_and_substitution() {
        let df =
            "FROM alpine\nENV A=1 B=two\nENV C hello world\nWORKDIR /app/${A}\nRUN echo $B$C\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(got[1], Instr::Env("A".into(), "1".into()));
        assert_eq!(got[2], Instr::EnvToo("B".into(), "two".into()));
        assert_eq!(got[3], Instr::Env("C".into(), "hello world".into()));
        assert_eq!(got[4], Instr::Workdir("/app/1".into()));
        assert_eq!(
            got[5],
            Instr::Run(vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo $B$C".into() // the shell reads them, in the environment
            ])
        );
    }

    #[test]
    fn arg_default_and_build_arg_override() {
        let mut ba = HashMap::new();
        ba.insert("VER".to_string(), "9".to_string());
        // GLOBAL ARGs reach a stage only when the stage names them again, as Docker scopes them;
        // there, --build-arg VER=9 wins over the default and NAME takes its global default.
        let df = "ARG VER=1\nARG NAME=box\nFROM alpine\nARG VER\nARG NAME\nRUN echo $VER-$NAME\n";
        let got = parse(df, &ba).unwrap();
        let args = |a: &[(&str, &str)]| {
            Instr::Args(
                a.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            )
        };
        assert_eq!(got[1], args(&[("NAME", "box"), ("VER", "9")]));
        assert_eq!(
            got[2],
            Instr::Run(vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo $VER-$NAME".into()
            ])
        );
        // Not named again: left to the RUN's shell, where Docker has it unset.
        let df = "ARG VER=1\nFROM alpine\nRUN echo $VER\n";
        assert_eq!(
            parse(df, &ba).unwrap()[1],
            Instr::Run(vec!["/bin/sh".into(), "-c".into(), "echo $VER".into()])
        );
    }

    /// An ARG or ENV of one stage does not reach the next, unless it is built FROM that stage (ENV
    /// then carries); a FROM sees only the global ARGs. MEASURED before: `--build-arg V=secret`
    /// declared in stage one was expanded in stage two, which never declared it.
    #[test]
    fn arg_and_env_are_scoped_to_their_stage() {
        let mut ba = HashMap::new();
        ba.insert("V".to_string(), "secret".to_string());
        let df = "FROM alpine AS a\nARG V\nENV E=one\nRUN echo $V $E\nFROM alpine\nRUN echo X${V}Y $E\nFROM a\nRUN echo $E $V\n";
        let runs: Vec<Instr> = parse(df, &ba)
            .unwrap()
            .into_iter()
            .filter(|i| matches!(i, Instr::Run(_) | Instr::Args(_) | Instr::From { .. }))
            .collect();
        let sh = |c: &str| Instr::Run(vec!["/bin/sh".into(), "-c".into(), c.into()]);
        let given = [("V".to_string(), "secret".to_string())].into();
        assert_eq!(runs[1], Instr::Args(given));
        assert_eq!(runs[2], sh("echo $V $E"));
        // No `Args` in the other two: a FROM begins with none.
        assert!(matches!(runs[3], Instr::From { .. }));
        assert_eq!(runs[4], sh("echo X${V}Y $E"), "stage two declared neither");
        assert!(matches!(runs[5], Instr::From { .. }));
        assert_eq!(runs[6], sh("echo $E $V"), "FROM a inherits no ARG");
        assert_eq!(runs.len(), 7);
        // A FROM uses the global ARGs only.
        let df = "ARG BASE=alpine\nFROM ${BASE}\nARG BASE=other\nFROM ${BASE} AS b\n";
        let froms: Vec<String> = parse(df, &HashMap::new())
            .unwrap()
            .into_iter()
            .filter_map(|i| match i {
                Instr::From { image, .. } => Some(image),
                _ => None,
            })
            .collect();
        assert_eq!(froms, ["alpine", "alpine"]);
    }

    #[test]
    fn copy_multiple_srcs_and_dst() {
        let df = "FROM alpine\nCOPY a.txt b.txt /dst/\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(
            got[1],
            Instr::Copy {
                srcs: vec!["a.txt".into(), "b.txt".into()],
                dst: "/dst/".into(),
                from: None,
                chmod: None,
                chown: None,
                unpack: false,
                pick: Pick::default(),
            }
        );
    }

    #[test]
    fn copy_chmod_is_captured_on_a_context_copy() {
        // A plain `COPY --chmod=<octal>` (not a heredoc/ADD-url) must CAPTURE the mode so the executor
        // applies it - Docker chmods every copied file. Regression guard for the "COPY --chmod ignored
        // on a context file (stayed 0644)" bug found on Windows.
        let got = parse("FROM alpine\nCOPY --chmod=755 app /app\n", &ba()).unwrap();
        assert_eq!(
            got[1],
            Instr::Copy {
                srcs: vec!["app".into()],
                dst: "/app".into(),
                from: None,
                chmod: Some("755".into()),
                chown: None,
                unpack: false,
                pick: Pick::default(),
            }
        );
        // And on a `COPY --from` too (flag order independent; needs a real earlier stage).
        let got2 = parse(
            "FROM alpine AS build\nFROM alpine\nCOPY --from=build --chmod=0640 /a /a\n",
            &ba(),
        )
        .unwrap();
        assert!(matches!(
            &got2[2],
            Instr::Copy { chmod: Some(m), from: Some(CopyFrom::Stage(s)), .. } if m == "0640" && s == "build"
        ));
    }

    #[test]
    fn dollar_dollar_is_literal() {
        assert_eq!(subst("a$$b", &ba()), "a$b");
        assert_eq!(subst("${X}y", &ba()), "y"); // unknown → empty
    }

    #[test]
    fn run_is_left_to_its_shell() {
        // As Docker: the text of a RUN is its shell's, what is in single quotes too, and the ARG is in the environment.
        let mut v = HashMap::new();
        v.insert("VER".to_string(), "9".to_string());
        let df = "FROM alpine\nARG VER\nRUN echo $VER '${VER}' $HOME $$ && awk '{print $1}'\n";
        let got = parse(df, &v).unwrap();
        assert_eq!(got[1], Instr::Args([("VER".into(), "9".into())].into()));
        assert_eq!(
            got[2],
            Instr::Run(vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo $VER '${VER}' $HOME $$ && awk '{print $1}'".into()
            ])
        );
        // But WORKDIR (hard subst) drops an unknown var to empty, Docker-style.
        assert_eq!(
            parse("FROM a\nWORKDIR /x/$NOPE/y\n", &HashMap::new()).unwrap()[1],
            Instr::Workdir("/x//y".into())
        );
    }

    #[test]
    fn subst_preserves_multibyte_utf8() {
        // Bytes are copied verbatim, so multibyte chars around a substitution stay intact (and it
        // never panics on a non-char-boundary slice).
        let mut v = HashMap::new();
        v.insert("N".to_string(), "café".to_string());
        assert_eq!(subst("日本 ${N} €", &v), "日本 café €");
        assert_eq!(subst("ünïcödé$$", &ba()), "ünïcödé$");
    }

    #[test]
    fn rejects_unsupported_and_malformed() {
        // `COPY --from=<garbage>` (neither an earlier stage nor a valid image ref) is rejected - an
        // uppercase repo is not a legal OCI reference. (A bare lowercase `nope` IS a valid ref now, so
        // it's accepted as an external image - see `copy_from_external_image_ref`.)
        assert!(parse("FROM a\nCOPY --from=NOPE /a /b\n", &ba())
            .unwrap_err()
            .contains("earlier build stage"));
        // SHELL/ONBUILD/STOPSIGNAL are still genuinely unsupported → clear error.
        assert!(parse("FROM a\nONBUILD RUN x\n", &ba())
            .unwrap_err()
            .contains("ONBUILD"));
        assert!(parse("RUN echo hi\n", &ba())
            .unwrap_err()
            .contains("must be FROM"));
        assert!(parse("FROM a\nBOGUS x\n", &ba())
            .unwrap_err()
            .contains("unknown instruction"));
        assert!(parse("RUN x", &ba()).is_err());
        assert!(parse("# only a comment\n", &ba())
            .unwrap_err()
            .contains("no FROM"));
    }

    #[test]
    fn arg_may_precede_from() {
        let df = "ARG BASE=alpine\nFROM $BASE\n";
        assert_eq!(parse(df, &ba()).unwrap()[0], from("alpine"));
    }

    /// `VOLUME` CHANGES NO BYTE AND LEAVES A TRACE; `HEALTHCHECK` AND `STOPSIGNAL` REACH THE CONFIG.
    ///
    /// All three used to be parsed and dropped so a stock upstream Dockerfile would build. For the
    /// last two that lost a contract the file states: a Dockerfile healthcheck vanished, and a peer
    /// with `depends_on: condition: service_healthy` on that service could never be satisfied.
    ///
    /// For `VOLUME` the FILESYSTEM answer is still nothing: it declares a runtime mount point, and
    /// Docker's own build does nothing with it either. It was once invisible (no instruction), then a
    /// trace ([`Instr::Dropped`]); since 23/11 it is DECLARED in the image, as Docker declares it, and
    /// a box gets an anonymous volume there.
    ///
    /// This test was RED when that changed, which is what it is for: the instruction stream is a
    /// contract, and a deliberate change to it has to be written down rather than absorbed.
    #[test]
    fn volume_leaves_a_trace_while_healthcheck_and_stopsignal_are_baked() {
        let df = "FROM alpine\nVOLUME /data\nHEALTHCHECK --interval=30s --retries=2 CMD curl -f localhost || exit 1\nSTOPSIGNAL SIGQUIT\nRUN echo hi\n";
        let got = parse(df, &ba()).expect("a stock Dockerfile must build");
        assert_eq!(got[0], from("alpine"));
        // A TRACE, NOT AN EFFECT: the instruction exists so a reader can be told, and carries a
        // sentence saying what happens instead. Nothing downstream acts on it.
        assert_eq!(
            got[1],
            Instr::Volume("/data".to_string()),
            "VOLUME is declared"
        );
        assert_eq!(
            got[2],
            Instr::Healthcheck {
                test: vec![
                    "CMD-SHELL".to_string(),
                    "curl -f localhost || exit 1".to_string()
                ],
                interval_ns: Some(30_000_000_000),
                timeout_ns: None,
                start_period_ns: None,
                start_interval_ns: None,
                retries: Some(2),
            }
        );
        assert_eq!(got[3], Instr::StopSignal("SIGQUIT".to_string()));
        assert!(matches!(got[4], Instr::Run(_)));
        assert_eq!(got.len(), 5);
        // THE EXEC FORM KEEPS ITS ARGV, and is told apart from the shell form by the first element,
        // exactly as the OCI config does.
        let exec = parse("FROM alpine\nHEALTHCHECK CMD [\"/bin/true\"]\n", &ba()).unwrap();
        assert_eq!(
            exec[1],
            Instr::Healthcheck {
                test: vec!["CMD".to_string(), "/bin/true".to_string()],
                interval_ns: None,
                timeout_ns: None,
                start_period_ns: None,
                start_interval_ns: None,
                retries: None,
            }
        );
        // `HEALTHCHECK NONE` disables an inherited check rather than describing one.
        let none = parse("FROM alpine\nHEALTHCHECK NONE\n", &ba()).unwrap();
        assert!(matches!(&none[1], Instr::Healthcheck { test, .. } if test == &["NONE"]));
        // A MALFORMED DURATION IS AN ERROR, not a silent default: a check whose interval quietly
        // became something else reports on a schedule nobody chose.
        assert!(parse("FROM alpine\nHEALTHCHECK --interval=30 CMD true\n", &ba()).is_err());
        assert!(parse("FROM alpine\nHEALTHCHECK --nope=1 CMD true\n", &ba()).is_err());
        assert!(parse("FROM alpine\nHEALTHCHECK --retries=x CMD true\n", &ba()).is_err());
        assert!(parse("FROM alpine\nHEALTHCHECK\n", &ba()).is_err());
        // Go durations, the forms a Dockerfile actually uses.
        assert_eq!(parse_go_duration_ns("30s"), Some(30_000_000_000));
        assert_eq!(parse_go_duration_ns("1m30s"), Some(90_000_000_000));
        assert_eq!(parse_go_duration_ns("500ms"), Some(500_000_000));
        assert_eq!(parse_go_duration_ns("2h"), Some(7_200_000_000_000));
        assert_eq!(parse_go_duration_ns("30"), None);
        assert_eq!(parse_go_duration_ns(""), None);
    }

    #[test]
    fn from_as_names_stages() {
        let df = "FROM golang AS build\nRUN go build\nFROM alpine\nCOPY --from=build /app /app\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(
            got[0],
            Instr::From {
                image: "golang".into(),
                as_name: Some("build".into())
            }
        );
        assert_eq!(got[2], from("alpine"));
        assert_eq!(
            got[3],
            Instr::Copy {
                srcs: vec!["/app".into()],
                dst: "/app".into(),
                from: Some(CopyFrom::Stage("build".into())),
                chmod: None,
                chown: None,
                unpack: false,
                pick: Pick::default(),
            }
        );
    }

    #[test]
    fn copy_from_by_index_and_name() {
        // Numeric --from=0 references the first stage; a $BASE in FROM still substitutes before AS-split.
        let df = "FROM alpine AS base\nFROM alpine\nCOPY --from=0 /a /a\nCOPY --from=base /b /b\n";
        let got = parse(df, &ba()).unwrap();
        assert!(matches!(&got[2], Instr::Copy { from: Some(CopyFrom::Stage(f)), .. } if f == "0"));
        assert!(
            matches!(&got[3], Instr::Copy { from: Some(CopyFrom::Stage(f)), .. } if f == "base")
        );
    }

    #[test]
    fn multi_stage_reference_rules() {
        // forward-ref (a stage defined LATER) → not an earlier stage. With a name that ISN'T a valid
        // image ref (uppercase), it's rejected rather than silently treated as an image.
        assert!(parse(
            "FROM alpine\nCOPY --from=Later /a /a\nFROM alpine AS later\n",
            &ba()
        )
        .unwrap_err()
        .contains("earlier build stage"));
        // self-ref (the current stage's own name, upper-cased so it's not a valid ref) → rejected
        // (upto excludes the current stage, and `Me` is not a legal image reference).
        assert!(parse("FROM alpine AS me\nCOPY --from=Me /a /a\n", &ba())
            .unwrap_err()
            .contains("earlier build stage"));
        // numeric out-of-range → rejected (a bare number is a stage index, never an external image).
        assert!(parse("FROM alpine\nCOPY --from=5 /a /a\n", &ba())
            .unwrap_err()
            .contains("earlier build stage"));
        // duplicate stage name → rejected.
        assert!(parse("FROM alpine AS x\nFROM alpine AS x\n", &ba())
            .unwrap_err()
            .contains("duplicate build-stage name"));
        // `--from` on ADD → rejected.
        assert!(parse("FROM a AS s\nFROM a\nADD --from=s /x /y\n", &ba())
            .unwrap_err()
            .contains("--from is only supported on COPY"));
    }

    #[test]
    fn copy_from_external_image_ref() {
        // A `--from=<image>` that names no earlier stage but IS a valid OCI reference is accepted as an
        // external image to pull (BuildKit's `COPY --from=nginx:alpine …`).
        let df = "FROM alpine\nCOPY --from=busybox /bin/busybox /bb\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(
            got[1],
            Instr::Copy {
                srcs: vec!["/bin/busybox".into()],
                dst: "/bb".into(),
                from: Some(CopyFrom::Image("busybox".into())),
                chmod: None,
                chown: None,
                unpack: false,
                pick: Pick::default(),
            }
        );
        // A tagged/registry-qualified ref is fine too.
        assert!(matches!(
            &parse("FROM alpine\nCOPY --from=nginx:alpine /etc/nginx/nginx.conf /\n", &ba()).unwrap()[1],
            Instr::Copy { from: Some(CopyFrom::Image(i)), .. } if i == "nginx:alpine"
        ));
        assert!(matches!(
            &parse("FROM alpine\nCOPY --from=ghcr.io/org/img:1.2 /a /a\n", &ba()).unwrap()[1],
            Instr::Copy { from: Some(CopyFrom::Image(i)), .. } if i == "ghcr.io/org/img:1.2"
        ));
        // Garbage (an uppercase repo isn't a legal ref, nor an earlier stage) is still rejected.
        assert!(parse("FROM alpine\nCOPY --from=Bad_Ref /a /b\n", &ba())
            .unwrap_err()
            .contains("earlier build stage"));
    }

    #[test]
    fn copy_from_stage_wins_over_same_named_image() {
        // `busybox` is both a real image AND an earlier stage name here → the STAGE must win (Docker's
        // rule), so `--from=busybox` resolves to the Stage, not an external Image pull.
        let df = "FROM alpine AS busybox\nRUN true\nFROM alpine\nCOPY --from=busybox /a /a\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(
            got[3],
            Instr::Copy {
                srcs: vec!["/a".into()],
                dst: "/a".into(),
                from: Some(CopyFrom::Stage("busybox".into())),
                chmod: None,
                chown: None,
                unpack: false,
                pick: Pick::default(),
            }
        );
    }

    #[test]
    fn resolve_from_numeric_and_named() {
        let names = vec![Some("build".to_string()), None, Some("final".to_string())];
        // upto excludes the current stage; only earlier stages resolve.
        assert_eq!(resolve_from("build", &names, 3), Some(0));
        assert_eq!(resolve_from("final", &names, 3), Some(2));
        assert_eq!(resolve_from("0", &names, 3), Some(0));
        assert_eq!(resolve_from("2", &names, 3), Some(2));
        // out of `upto` range → None (forward/self reference).
        assert_eq!(resolve_from("final", &names, 2), None); // final is index 2, not < upto=2
        assert_eq!(resolve_from("3", &names, 3), None); // no such index
        assert_eq!(resolve_from("nope", &names, 3), None);
    }

    /// Pull the shell script out of a `RUN` reduced to `["/bin/sh","-c",<script>]`.
    fn run_script(instr: &Instr) -> &str {
        match instr {
            Instr::Run(a) if a.len() == 3 && a[0] == "/bin/sh" && a[1] == "-c" => &a[2],
            other => panic!("expected shell-form RUN, got {other:?}"),
        }
    }

    #[test]
    fn scan_heredoc_ops_detects_forms_and_ignores_bitshift() {
        // Bare, tab-strip, and both quote styles are recognised (delimiter word only).
        assert_eq!(scan_heredoc_ops("<<EOF").len(), 1);
        let dash = &scan_heredoc_ops("cat <<-END x")[0];
        assert_eq!(dash.delim, "END");
        assert!(dash.strip_tabs);
        assert_eq!(scan_heredoc_ops("python3 <<'PY'")[0].delim, "PY");
        assert_eq!(scan_heredoc_ops("sh <<\"SH\"")[0].delim, "SH");
        // A shell bit-shift (digit after `<<`) is NOT a heredoc.
        assert!(scan_heredoc_ops("echo $((1<<2))").is_empty());
        // Two openers on one line are both found (RUN handler then rejects the pair).
        assert_eq!(scan_heredoc_ops("<<A <<B").len(), 2);
    }

    #[test]
    fn run_heredoc_basic_body_runs_as_shell_script() {
        // The two body lines become ONE `/bin/sh -c` script (newline-joined), the dominant case.
        let df =
            "FROM alpine\nRUN <<EOF\necho line1\necho line2 > /tmp/x\nEOF\nCMD [\"/bin/sh\"]\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(
            got[1],
            Instr::Run(vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo line1\necho line2 > /tmp/x".into()
            ])
        );
        // The delimiter line is consumed, not parsed as an instruction: FROM, RUN, CMD only.
        assert_eq!(got.len(), 3);
    }

    #[test]
    fn run_heredoc_dash_strips_leading_tabs() {
        // `<<-` strips leading TABs from body lines and allows a tab-indented close; spaces are kept.
        let df = "FROM alpine\nRUN <<-EOF\n\techo hi\n\t  spaced\n\tEOF\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(run_script(&got[1]), "echo hi\n  spaced");
    }

    #[test]
    fn run_heredoc_quoted_delimiter_body_verbatim() {
        // A quoted delimiter matches the unquoted word; the body is kept verbatim.
        let df = "FROM alpine\nRUN <<'EOF'\necho ${NOT_EXPANDED}\nEOF\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(run_script(&got[1]), "echo ${NOT_EXPANDED}");
    }

    #[test]
    fn run_heredoc_interpreter_form_feeds_stdin() {
        // A command before `<<` (here `cat`) gets the body on stdin via a real shell heredoc.
        let df = "FROM alpine\nRUN cat <<EOF\nhello\nworld\nEOF\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(run_script(&got[1]), "cat <<EOF\nhello\nworld\nEOF");
        // A body containing single quotes survives (the batcher single-quote-escapes when combining).
        let py = "FROM alpine\nRUN python3 <<EOF\nprint('hi')\nEOF\n";
        assert_eq!(
            run_script(&parse(py, &ba()).unwrap()[1]),
            "python3 <<EOF\nprint('hi')\nEOF"
        );
        // Quoted, it stays quoted: the shell then replaces nothing in the body.
        let quoted = "FROM alpine\nRUN cat <<'EOF'\n$X\nEOF\n";
        assert_eq!(
            run_script(&parse(quoted, &ba()).unwrap()[1]),
            "cat <<'EOF'\n$X\nEOF"
        );
    }

    #[test]
    fn run_heredoc_bitshift_is_not_a_heredoc() {
        // `RUN echo $((1<<2))` is an ordinary single-line RUN, never a heredoc opener.
        let got = parse("FROM alpine\nRUN echo $((1<<2))\n", &ba()).unwrap();
        assert_eq!(run_script(&got[1]), "echo $((1<<2))");
    }

    #[test]
    fn run_heredoc_unterminated_errors() {
        // Delimiter never reappears before EOF → a clear "unterminated heredoc" error, no panic.
        let err = parse("FROM alpine\nRUN <<EOF\necho hi\n", &ba()).unwrap_err();
        assert!(err.contains("unterminated heredoc"), "{err}");
        assert!(err.contains("EOF"), "{err}");
    }

    #[test]
    fn run_multiple_heredocs_rejected() {
        // Stacked heredocs on one instruction are detected and rejected, not mis-parsed.
        let err = parse("FROM alpine\nRUN <<A <<B\nx\nA\ny\nB\n", &ba()).unwrap_err();
        assert!(err.contains("multiple heredocs"), "{err}");
    }

    #[test]
    fn copy_heredoc_replaces_variables_as_docker_does() {
        // Each answer read from docker 29.1 with BuildKit.
        let known = [("V", "arg"), ("L", "late")].map(|(k, v)| (k.to_string(), v.to_string()));
        let known = known.into_iter().collect();
        let env = ["E=ee=1", "L=x"].map(String::from);
        for (text, want) in [
            ("v $V ${E} \"$V\" '$V'\n", "v arg ee=1 \"arg\" 'arg'\n"),
            ("\\$V ${N:-def} \\\\ \\n end\n\n", "$V def \\ n end\n\n"),
            ("[$N $L]\n", "[ late]\n"),
            ("", ""),
        ] {
            assert_eq!(super::inline_file(text, Some(&known), &env), want);
        }
        assert_eq!(super::inline_file("\\$V $V\n", None, &env), "\\$V $V\n");
    }

    #[test]
    fn copy_heredoc_writes_the_body_to_the_destination() {
        // BuildKit `COPY <<DELIM <dst>` writes the heredoc body verbatim to <dst>.
        let df = "FROM alpine\nCOPY <<EOF /app/x\nhello\nworld\nEOF\n";
        let mut got = parse(df, &ba()).unwrap();
        if let Instr::WriteFile { known, .. } = &mut got[1] {
            // The word has no quotes: the variables known here, the platform's among them.
            assert!(known.as_ref().is_some_and(|k| k.contains_key("TARGETARCH")));
            *known = None;
        }
        assert_eq!(
            got[1],
            Instr::WriteFile {
                content: "hello\nworld\n".into(),
                known: None,
                dst: "/app/x".into(),
                chmod: None,
                chown: None,
            }
        );
        // A quoted delimiter + a leading `--chmod` flag: the mode is CAPTURED (a heredoc script needs
        // it), dst still resolved, body kept verbatim (no `${VAR}` expansion inside).
        let df2 = "FROM alpine\nCOPY --chmod=755 <<\"EOF\" /run.sh\n#!/bin/sh\necho ${NOPE}\nEOF\n";
        assert_eq!(
            parse(df2, &ba()).unwrap()[1],
            Instr::WriteFile {
                content: "#!/bin/sh\necho ${NOPE}\n".into(),
                known: None,
                dst: "/run.sh".into(),
                chmod: Some("755".into()),
                chown: None,
            }
        );
        // ADD heredoc (extract-to-dir) is still rejected clearly.
        assert!(parse("FROM alpine\nADD <<EOF /app/x\nhi\nEOF\n", &ba())
            .unwrap_err()
            .contains("ADD heredoc"));
    }

    #[test]
    fn comment_inside_a_backslash_continuation_is_dropped() {
        // Real Dockerfiles (nginx, postgres, redis) put whole-line `#` comments between continued
        // lines; Docker strips them before joining, so the RUN must fold to one instruction.
        let df = "FROM debian\nRUN set -x \\\n# a comment mid-continuation\n    && echo hi \\\n    && echo bye\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(
            run_script(&got[1]).split_whitespace().collect::<Vec<_>>(),
            ["set", "-x", "&&", "echo", "hi", "&&", "echo", "bye"]
        );
    }

    #[test]
    fn bom_and_escape_parser_directive() {
        // A leading UTF-8 BOM is stripped (Windows editors add one) - the file parses like Docker.
        assert_eq!(
            parse("\u{feff}FROM alpine\nRUN echo hi\n", &ba()).unwrap()[0],
            from("alpine")
        );
        // `# escape=\`` flips the line-continuation char to a backtick; `\` is then literal.
        let df = "# escape=`\nFROM alpine\nRUN echo a `\n  && echo b\n";
        assert_eq!(
            run_script(&parse(df, &ba()).unwrap()[1])
                .split_whitespace()
                .collect::<Vec<_>>(),
            ["echo", "a", "&&", "echo", "b"]
        );
        // The directive must be at the very top: after a normal comment it's just a comment (one-shot
        // rule), so the DEFAULT `\` continuation still applies.
        let after = "# a comment\n# escape=`\nFROM alpine\nRUN echo a \\\n  && echo b\n";
        assert_eq!(
            run_script(&parse(after, &ba()).unwrap()[1])
                .split_whitespace()
                .collect::<Vec<_>>(),
            ["echo", "a", "&&", "echo", "b"]
        );
        // `# syntax=` before `# escape=` doesn't end the directive block.
        assert!(parse(
            "# syntax=docker/dockerfile:1\n# escape=`\nFROM alpine\nRUN echo a `\n  && echo b\n",
            &ba()
        )
        .is_ok());
    }

    #[test]
    fn blank_line_inside_a_continuation_keeps_folding() {
        // BuildKit skips BOTH blank and comment lines while accumulating a `\`-continued line, so an
        // explicit trailing `\` continues across an empty line (author's evident intent).
        let df = "FROM alpine\nRUN echo a \\\n\n# mid comment\n\n    && echo b \\\n    && echo c\n";
        assert_eq!(
            run_script(&parse(df, &ba()).unwrap()[1])
                .split_whitespace()
                .collect::<Vec<_>>(),
            ["echo", "a", "&&", "echo", "b", "&&", "echo", "c"]
        );
        // A trailing `\` right before EOF (after a blank) doesn't panic and just ends the instruction.
        assert!(parse("FROM alpine\nRUN echo x \\\n\n", &ba()).is_ok());
    }

    #[test]
    fn from_run_copy_buildkit_flags_are_accepted_and_dropped() {
        // `FROM --platform=…`, `RUN --network=…` and `COPY --link` parse and drop; `--chown` and `--chmod`
        // and `RUN --mount=…` parse too but are CAPTURED (the executor applies them), not dropped.
        let df = "FROM --platform=$BUILDPLATFORM alpine AS b\n\
                  RUN --mount=type=cache,target=/c --network=none echo hi\n\
                  COPY --chown=1000:1000 --chmod=644 --link a b /dst/\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(
            got[0],
            Instr::From {
                image: "alpine".into(),
                as_name: Some("b".into())
            }
        );
        assert!(
            matches!(&got[1], Instr::RunMounts(m) if matches!(m[0].kind, MountKind::Cache { .. })),
            "{got:?}"
        );
        assert_eq!(run_script(&got[2]), "echo hi");
        assert_eq!(
            got[3],
            Instr::Copy {
                srcs: vec!["a".into(), "b".into()],
                dst: "/dst/".into(),
                from: None,
                chmod: Some("644".into()),
                chown: Some("1000:1000".into()),
                unpack: false,
                pick: Pick::default(),
            }
        );
        // An unknown COPY flag is still rejected (never silently ignored).
        assert!(parse("FROM a\nCOPY --bogus x y\n", &ba())
            .unwrap_err()
            .contains("isn't supported yet"));
    }

    #[test]
    fn shell_swaps_the_wrapper_for_shell_form() {
        // `SHELL ["/bin/bash","-c"]` changes the shell that wraps subsequent shell-form RUN/CMD.
        let df = "FROM alpine\nSHELL [\"/bin/bash\", \"-c\"]\nRUN echo hi\nCMD echo bye\n";
        let got = parse(df, &ba()).unwrap();
        assert_eq!(
            got[1],
            Instr::Run(vec!["/bin/bash".into(), "-c".into(), "echo hi".into()])
        );
        assert_eq!(
            got[2],
            Instr::Cmd(vec!["/bin/bash".into(), "-c".into(), "echo bye".into()])
        );
        // Exec form ignores SHELL (runs the argv directly).
        assert_eq!(
            parse(
                "FROM a\nSHELL [\"/bin/bash\",\"-c\"]\nRUN [\"/bin/true\"]\n",
                &ba()
            )
            .unwrap()[1],
            Instr::Run(vec!["/bin/true".into()])
        );
        // A non-array SHELL is a clear error.
        assert!(parse("FROM a\nSHELL /bin/bash\n", &ba())
            .unwrap_err()
            .contains("SHELL needs a JSON array"));
    }

    #[test]
    fn stopsignal_is_accepted_and_automatic_platform_args_resolve() {
        // STOPSIGNAL is accepted (no build effect); ONBUILD is still rejected.
        assert!(parse("FROM alpine\nSTOPSIGNAL SIGQUIT\n", &ba()).is_ok());
        assert!(parse("FROM alpine\nONBUILD RUN x\n", &ba())
            .unwrap_err()
            .contains("ONBUILD"));
        // BuildKit's automatic `TARGETOS` is seeded, so `FROM ${TARGETOS}/img` resolves (not empty).
        let got = parse("FROM ${TARGETOS}/base\n", &ba()).unwrap();
        assert_eq!(got[0], from("linux/base"));
        // Multi-name ARG on one line declares each (common `ARG TARGETOS TARGETARCH`), so a
        // --build-arg for either name takes effect.
        let mut ba2 = HashMap::new();
        ba2.insert("A".to_string(), "xx".to_string());
        ba2.insert("B".to_string(), "yy".to_string());
        let df = "FROM alpine\nARG A B\nRUN echo $A-$B\n";
        let got = parse(df, &ba2).unwrap();
        let given = [("A".into(), "xx".into()), ("B".into(), "yy".into())];
        assert_eq!(got[1], Instr::Args(given.into()));
        assert_eq!(run_script(&got[2]), "echo $A-$B");
    }

    #[test]
    fn add_opens_and_copy_does_not() {
        let none = HashMap::new();
        let opens = |line: &str| match parse(&format!("FROM alpine\n{line}\n"), &none)
            .unwrap()
            .pop()
        {
            Some(Instr::Copy { unpack, .. } | Instr::AddUrl { unpack, .. }) => unpack,
            other => panic!("{other:?}"),
        };
        assert!(opens("ADD a.tar /x/"));
        assert!(opens("ADD --unpack a.tar /x/"));
        assert!(!opens("ADD --unpack=false a.tar /x/"));
        assert!(!opens("COPY a.tar /x/"));
        assert!(!opens("ADD https://example.com/a.tar /x/"));
        assert!(opens("ADD --unpack=true https://example.com/a.tar /x/"));
        assert!(parse("FROM alpine\nADD --unpack=maybe a.tar /x/\n", &none).is_err());
        assert!(parse("FROM alpine\nCOPY --unpack a.tar /x/\n", &none).is_err());
    }

    #[test]
    fn add_url_becomes_an_addurl_instruction_with_checksum() {
        // `ADD <url> <dst>` is now a real fetch instruction (executed by the builder via curl).
        let df = "FROM alpine\nADD https://example.com/f.tar.gz /tmp/f.tar.gz\n";
        assert_eq!(
            parse(df, &ba()).unwrap()[1],
            Instr::AddUrl {
                url: "https://example.com/f.tar.gz".into(),
                dst: "/tmp/f.tar.gz".into(),
                checksum: None,
                chmod: None,
                chown: None,
                unpack: false,
            }
        );
        // With BuildKit `--checksum` (verified) and `--chmod` (applied - the download-a-binary pattern).
        let df2 = "FROM alpine\nADD --chmod=755 --checksum=sha256:abc123 https://x/y /y\n";
        assert_eq!(
            parse(df2, &ba()).unwrap()[1],
            Instr::AddUrl {
                url: "https://x/y".into(),
                dst: "/y".into(),
                checksum: Some("sha256:abc123".into()),
                chmod: Some("755".into()),
                chown: None,
                unpack: false,
            }
        );
        // A local-file ADD stays a Copy (no URL).
        assert!(matches!(
            parse("FROM a\nADD file.txt /dst\n", &ba()).unwrap()[1],
            Instr::Copy { .. }
        ));
        // Mixing a URL with a local source in one ADD is rejected (ambiguous).
        assert!(parse("FROM a\nADD https://x/y local.txt /dst/\n", &ba())
            .unwrap_err()
            .contains("exactly one URL"));
    }
}
