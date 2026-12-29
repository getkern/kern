//! Error type for the CLI.
//!
//! A hand-rolled enum keeps the binary dependency-free. The roadmap target is a
//! `thiserror`-derived enum per crate (see .github/CONTRIBUTING.md); the *shape* - a typed error with
//! an optional actionable hint, mapped to an exit code in one place - is already here.

#[derive(Debug)]
pub enum Error {
    UnknownCommand(String),
    /// A box name failed validation (path separator / traversal / empty).
    InvalidBox(&'static str),
    /// An operational/validation failure inside a box command (a bad `-v` spec, a secret, a `box cp`,
    /// a pod op…). The message is self-explanatory, so it carries no generic hint - unlike [`Setup`],
    /// which is the genuine "the sandbox couldn't start here" failure. ([`Setup`]: Error::Setup)
    Sandbox(String),
    /// The sandbox itself could not be created/run (namespaces, mounts, exec) - an environment
    /// problem, not bad input. Carries the "needs unprivileged user namespaces" hint.
    Setup(String),
    /// A named box isn't running (or has no logs) - a lookup miss, not a setup failure.
    NotRunning(String),
    /// A box name is already held by a live box - a naming conflict, not a setup failure.
    AlreadyRunning(String),
    /// A `kern volume` operation failed for a non-in-use reason (unknown name, bad name, I/O). The
    /// hint points at `kern volume ls` - NOT at boxes (that's [`AlreadyRunning`], used when a volume
    /// is in use) - and is dropped entirely when the message already carries its own remedy, which
    /// it does for the EACCES case. ([`AlreadyRunning`]: Error::AlreadyRunning)
    Volume(String),
    /// An OCI image pull/extract failed.
    Oci(String),
    /// A compose file could not be parsed or brought up.
    Compose(String),
    /// A `kern build` failed: a bad Dockerfile, a COPY that escapes the image, or the build context.
    Build(String),
    /// A `kern.toml` profile could not be parsed, found, or applied.
    Config(String),
    /// A recognised command was invoked with missing/invalid arguments.
    /// A flag or verb the CLI does not take. Displays BARE, with no kind prefix: routed through
    /// `Config` it read `error: config: config list: unknown flag …` with "config" doubled, and through
    /// `Sandbox` it read `error: sandbox: uninstall: unknown flag …`, announcing a parse error as a
    /// sandbox failure. The message already names the verb, so a prefix can only get in the way. Its
    /// hint points at `--help`, unlike `Config`'s, which sent someone who mistyped a flag to read about
    /// where profiles live.
    Cli(String),
    Usage(&'static str),
    /// A WORKLOAD's own exit status, to be adopted as kern's.
    ///
    /// `compose run <service> <command>` is transparent about what the command did: a test runner
    /// that exits 3 must make `kern` exit 3, or a CI job cannot tell a failing suite from a failing
    /// runtime. Carried as an error variant rather than a `process::exit` inside the command layer,
    /// because that layer returns `Result` and the mapping to a status happens in exactly one place
    /// (see `main`). It prints NOTHING: the command already said whatever it had to say on its own
    /// stdout, and "error: exited 3" underneath would be kern narrating someone else's result.
    Workload(i32),
    /// `kern self-update` refused or failed. Every message names its own way out (the package
    /// manager to use, the flag, the file kept), so it carries no generic hint.
    SelfUpdate(String),
}

impl Error {
    /// An optional one-line, actionable hint shown under the error.
    pub fn hint(&self) -> Option<String> {
        match self {
            // A workload's own status carries no hint: kern has nothing to add about someone
            // else's exit code.
            Error::Workload(_) => None,
            // The Docker verbs this used to answer with a replacement (`rm`, `start`, `restart`,
            // `create`) are kern verbs now, so the only hint left is the list.
            Error::UnknownCommand(_) => Some("run `kern --help` for the list of commands".to_string()),
            Error::InvalidBox(_) => Some(
                "box names: letters/digits/_/./- only, no leading '-' or '.', max 200 chars".into(),
            ),
            // Operational/validation errors are self-explanatory - no generic hint (it used to
            // wrongly show the userns/rootfs hint on `-v`/secret/port errors).
            Error::Sandbox(_) => None,
            // Branch on the message, for the same reason `oci_hint` does: the setup step that failed
            // decides what the reader should do next, and the variant alone does not know it. A
            // later pass measured a box refused by `RLIMIT_NPROC` and got
            //
            //   error: sandbox: fork(idmap helper) failed: Resource temporarily unavailable (os error 11)
            //   hint: needs unprivileged user namespaces and a valid --rootfs directory
            //
            // The message is exact and the hint sends the reader to two places that are both fine.
            // EAGAIN on a fork is a process-limit problem: user namespaces are enabled and the rootfs
            // is valid, or the code would not have reached the fork.
            //
            // Matched on `(os error 11)` rather than on the prose, and the reason is structural
            // rather than empirical: that suffix is APPENDED by `io::Error`'s Display impl, so only
            // the text before it can ever come from libc. It is invariant by construction, which also
            // means a glibc build is as safe as the shipped musl one. Checking locales instead would
            // have proved nothing on the shipped binary, which is static musl with no locale
            // machinery in it at all.
            //
            // The key is asserted from a REAL failure, not from a rendering a test built: see
            // `eagain_hint_survives_a_real_failure_not_a_constructed_one` in tests/smoke.rs. The
            // gap that closes is an errno reaching here through something that is not an
            // `io::Error`, which drops the suffix and reverts this hint in silence.
            // "TASKS (threads), not processes" is not a detail. That test who reported this hint
            // then read `ulimit -u` against a PROCESS count, got 10 against 149, and concluded the
            // kernel was accounting something unobservable. It costs two rounds and a wrong mechanism
            // to omit it, to a reader who already had the errno and a reason to care. Measured here:
            // an x86_64 desktop owned 208 processes and 1918 TASKS, and the limit at which a single
            // fork started succeeding was 1932. Against the task count the threshold IS the count;
            // against the process count it looks like a factor of nine.
            //
            // What is deliberately NOT said: the charge is per-UID across the whole KERNEL, so on a
            // shared-kernel host (WSL2 runs several distributions on one) the tasks are spread over
            // PID namespaces and no single `/proc` can see them all. True, and measured, and it would
            // read as noise to the reader on a laptop. The threads clause is the half that is true
            // everywhere and wrong to omit.
            Error::Setup(msg) if msg.contains("os error 11") => Some(
                "out of process slots: `ulimit -u` is per-UID and counts TASKS (threads), not \
                 processes, across the whole system, so another program owned by this user, or one \
                 with many threads, can exhaust it. Compare `ulimit -u` against the task count, or \
                 raise `LimitNPROC=`/`DefaultLimitNPROC=` for this session"
                    .into(),
            ),
            // A FORK FAILURE IS NEVER A USERNS OR ROOTFS PROBLEM, whatever the errno, and the
            // generic hint below asserts that it is.
            //
            // The EAGAIN branch above fixed one errno in this class after a later pass was sent to two
            // places that were both fine. A second later pass then hit the same wrong hint under a
            // DIFFERENT one, on WSL2 kernel 6.6, deterministically 3 of 3:
            //
            //   error: sandbox: fork failed: Out of memory (os error 12)
            //   hint: needs unprivileged user namespaces and a valid --rootfs directory
            //
            // and reported, correctly, that the hint invents a diagnosis. So the rule is widened from
            // one errno to the whole class, because the argument was never about EAGAIN: by the time
            // any fork on this path runs, the user namespace has been created and the rootfs has been
            // validated, or control would not have reached it. Naming them is wrong for every errno,
            // and enumerating errnos one test at a time is how the third one gets found by a user.
            //
            // WHAT THIS DELIBERATELY DOES NOT SAY IS THE CAUSE. On the developer's host,
            // `clone3(CLONE_INTO_CGROUP)` into a cgroup it may not write answers EACCES, and into a
            // populated one EBUSY; neither is the ENOMEM measured above, and the mechanism behind
            // that one is not known here. A hint that guessed would be the same defect this branch
            // exists to remove. It names the errno the kernel gave, says where the failure is not,
            // and points at the two things a reader can actually inspect.
            Error::Setup(msg) if msg.contains("fork") => Some(
                "the process could not be created. The errno above is the kernel's own answer. The two limits a fork can hit are `ulimit -u`, which is per-UID and counts threads across the whole system, and the `pids.max` of the cgroup kern is starting in. The user namespace and the rootfs are already established by the time kern forks, so neither is the cause"
                    .into(),
            ),
            // A refused `-v` already carries its own cause and its own remedy, and the general hint
            // under it is not merely redundant but false: it says the failure is "a host capability
            // rather than a wrong command" when the host is fine and the source path is the wrong
            // one, then sends the reader to `kern doctor`, which cannot see a submount under a
            // volume source. Keyed on the message rather than the variant, same shape as
            // `Error::Volume` above and `oci_hint` below, because the setup error crosses a process
            // boundary as a plain string and the variant that built it is gone by here.
            Error::Setup(msg) if msg.contains("mount(volume bind) failed for -v ") => None,
            // THE SAME STRING THE ISOLATION CRATE PRINTS from inside the forked child, which cannot
            // reach this function. Two wordings for one condition drift, and the older one here named
            // two of the four things a setup failure is.
            // THE REMEDY WHERE THE READER IS STANDING. On a stock Ubuntu 23.10+ as an ordinary user,
            // the first command in the README fails here, and the message already names the cause
            // exactly. The general hint under it then sent the reader to `kern doctor` for the fix,
            // one more command on the distribution most readers run, while the doctor's own remedy
            // was a paste-ready line all along. MEASURED 2026-09-24 as `nobody` on the Ubuntu 24.04
            // VPS: the error was precise and the hint generic. This is the doctor's text, not a copy,
            // so the two cannot come to disagree about what to run.
            Error::Setup(msg) if msg.contains(kern_isolation::USERNS_RESTRICTED) => {
                Some(crate::doctor::no_map_hint())
            }
            Error::Setup(msg) => Some(kern_isolation::setup_failure_hint(msg).into()),
            // SUPPRESSED WHEN THE MESSAGE ALREADY CARRIES ITS REPAIR, the rule `Volume` and `Compose`
            // above follow: `inspect` now answers for an image too, and its refusal names `kern ps`,
            // `kern images` and `kern pull` itself. A generic pointer under that reads as a fourth
            // suggestion and sends the reader back to the one surface they already ruled out.
            Error::NotRunning(msg) => {
                (!msg.contains('`')).then(|| "run `kern ps -a` to see the containers, ended ones too".into())
            }
            // A refusal that names its own remedy (a taken PORT says who holds it and what frees it)
            // gets no generic line about names under it; measured on `compose up` with a port held by
            // a dev server, the hint said "`kern stop <name>` frees the name" about a port.
            // `kern run` keeps its box (as `docker run` keeps the container), so stopping it does not
            // free the name there: `rm -f` does, which is Docker's answer to the same conflict.
            Error::AlreadyRunning(msg) => (!msg.contains('`')).then(|| {
                if crate::cli::run_verb() {
                    "run `kern ps` to see the running containers; `kern rm -f <name>` frees the name"
                        .into()
                } else {
                    "run `kern ps` to see the running containers; `kern stop <name>` frees the name"
                        .into()
                }
            }),
            // A volume error that already carries its own remedy needs no generic pointer under it:
            // printing "run `kern volume ls`" beneath two paste-ready commands is noise, and noise
            // under an instruction is how an instruction gets skipped. Multi-line means the message
            // brought its own fix. Same shape as `oci_hint` below, which branches on the message
            // rather than on the variant.
            // And only about a volume that is not there or is taken: the refusals of a `--path`, a
            // driver or an option name their own way through, and a list of volumes is not it.
            Error::Volume(msg) => (!msg.contains('\n')
                && (msg.contains("no volume named") || msg.contains("in use")))
            .then(|| "run `kern volume ls` to see existing volumes".into()),
            // The right hint depends on *why* the pull failed - telling someone whose image name is
            // wrong to "install curl and tar" sends them down the wrong path. Branch on the message.
            // A refusal that already names the box and both ways out has no hint to add; the generic
            // one ("check the image name and tag exist") contradicted it, the name being right.
            Error::Oci(msg) if msg.starts_with("conflict: unable to remove") => None,
            // A refusal that already names `kern login` (stored credentials refused, a private image)
            // carries its remedy; the generic "private images need `kern login` first" under it is
            // wrong when the credentials were just sent and refused.
            Error::Oci(msg) if msg.contains("`kern login") => None,
            // These name the command to type themselves.
            Error::Oci(msg)
                if msg.starts_with("no such image")
                    || msg.starts_with("no local image")
                    || msg.starts_with("an image archive is not") =>
            {
                None
            }
            Error::Oci(msg) => Some(oci_hint(msg)),
            // THE HINT USED TO DESCRIBE THE WRONG FILE FORMAT. kern reads two kinds of stack: a
            // `docker-compose.yml` and its own TOML. The hint named only the TOML
            // (``compose: `[box.NAME]` tables with image/rootfs, command, depends_on``), so every
            // refusal of a YAML file - which is almost all of them - ended with advice about a
            // syntax the reader is not writing. MEASURED on `services:` written as a list: the
            // message said the block was empty (wrong, and fixed at the parser) and the hint then
            // sent the reader to TOML. Two wrong directions under one mistake.
            //
            // SUPPRESSED WHEN THE MESSAGE ALREADY CARRIES ITS REPAIR, which is the rule `Volume`
            // above already follows and `oci_hint` below: a generic pointer printed under a
            // paste-ready instruction is noise, and noise under an instruction is how an
            // instruction gets skipped. A backtick is the marker, because that is how this codebase
            // writes a key or a command inside a sentence, and a newline is the other (a
            // multi-line message brought its own fix).
            //
            // AND ONLY WHILE THE FORMAT IS STILL IN QUESTION. A message that names a BOX is past
            // the file: kern read it, built that box, and the box is what failed, so telling the
            // reader what a stack file looks like answers a question nobody asked and buries the one
            // they have. MEASURED on Sentry's official file: `box '...-clickhouse' failed to start`
            // and `box '...-relay': timed out after 120s waiting for '...' to become healthy` both
            // ended with the file-format hint while the real reason sat in the box's own log.
            //
            // A BOX AND NOT A SERVICE, deliberately. `duplicate service 'a'` is a PARSE refusal that
            // names a service, and the reader of that one may well be writing the wrong format.
            Error::Compose(msg) if msg.contains("box '") => None,
            // DOCKER'S OWN REFUSAL IS PRINTED AS DOCKER PRINTS IT, with nothing under it: it names
            // the field and what the field must be (`services must be a mapping`), which is the
            // repair, and Docker adds no hint.
            Error::Compose(msg) if crate::compose::schema::is_docker_refusal(msg) => None,
            Error::Compose(msg) => (!msg.contains('`') && !msg.contains('\n')).then(|| {
                "compose: a stack is a `docker-compose.yml` (`services:` with `image:` or \
                 `build:`) or a kern TOML (`[box.NAME]` with image/rootfs, command, depends_on)"
                    .into()
            }),
            // A build-history lookup miss (`build logs|inspect <id>`) is not a Dockerfile problem, so
            // point it at the list - not the FROM/COPY hint, which would mislead. Same message-shape
            // routing as `oci_hint`.
            // A `--chown` that names no user of the image already says so; the FROM/COPY hint under it
            // is about a different mistake.
            Error::Build(msg) if msg.starts_with("COPY --chown") => None,
            // Nor under a COPY --from that names the path and the stage it is missing from: the FROM
            // hint there sent the reader to a line that was right.
            Error::Build(msg) if msg.starts_with(crate::commands::COPY_FROM_PREFIX) => None,
            Error::Build(msg) if msg.starts_with("no build ") => {
                Some("run `kern builds` to list build ids".into())
            }
            // ONLY UNDER THE TWO MISTAKES IT IS ABOUT: a file without its FROM, and a COPY/ADD path
            // that leaves the context or the image. Under every build error it read as the cause of
            // a `--build-context` refusal, a missing image, anything (measured).
            Error::Build(msg)
                if msg.contains("no FROM")
                    || msg.contains("must be FROM")
                    || msg.contains("escapes the build context")
                    || msg.contains("escapes the image rootfs") =>
            {
                Some(
                    "build: the Dockerfile must start with FROM (ARG may precede it); COPY/ADD \
                     paths stay inside the context and the image"
                        .into(),
                )
            }
            Error::Build(_) => None,
            // The refusals of a key that places kern's data (`data_dir`, `logs_dir`, ...) name the
            // directory and what to do with it; a pointer to the profiles would send the reader to
            // the wrong part of the file.
            Error::Config(msg)
                if crate::config::DIR_KEYS
                    .iter()
                    .any(|(k, _)| msg.starts_with(&format!("{k}:"))) =>
            {
                None
            }
            // The message names the file and the command already.
            Error::Config(msg) if msg.contains("`kern examples`") => None,
            // The file in effect, not the default one: `XDG_CONFIG_HOME` and `KERN_CONFIG` move it.
            Error::Config(_) => {
                let at = crate::config::active_path()
                    .map_or("~/.config/kern/kern.toml".into(), |p| p.display().to_string());
                Some(format!("kern's settings live in {at} - see docs/CLI.md"))
            }
            // `kern proxy` speaks about this machine (a tool to install, a store it could not write),
            // never about how the command was typed: its own sentence says what to do.
            Error::Cli(msg) if msg.starts_with("proxy ") => None,
            // The same for a network that is not there or cannot be joined.
            Error::Cli(msg) if msg.starts_with("network ") => None,
            // One that names the help of its own verb needs no pointer to the whole of it.
            Error::Cli(msg) if msg.contains("--help`") => None,
            Error::Cli(_) | Error::Usage(_) => Some("run `kern --help` for full usage".into()),
            Error::SelfUpdate(_) => None,
        }
    }
}

/// Pick the hint for a pull failure from the shape of its message. `curl`/`tar` missing is a real but
/// *rare* cause; a mistyped name or a private repo is the common one, so only surface the tooling hint
/// when a tool actually failed. The message is the `OciError` Display (or a local cache error).
fn oci_hint(msg: &str) -> String {
    if msg.starts_with("bad image reference") {
        "image refs look like `alpine`, `alpine:3.19`, or `ghcr.io/user/app:tag`".into()
    } else if msg.starts_with("load ") && !msg.contains("decompression bomb") {
        // A file on this disk: no name to check and no registry to log in to.
        "`kern load` reads an archive made by `kern save` or `docker save`, plain or gzip".into()
    } else if msg.contains("curl: (") {
        // curl ran and says what went wrong: nothing is missing on PATH.
        "check the registry's address in the image name, and this machine's network".into()
    } else if msg.contains("curl failed")
        || msg.contains("tar failed")
        || msg.contains("sha256sum")
        || msg.contains("zstd")
    {
        "pull/push need `curl`, GNU `tar`, `gzip`, `sha256sum` (and `zstd` for zstd-compressed images) on PATH, plus a working network"
            .into()
    } else if msg.contains("rate-limiting") {
        // The error already says the name and tag are NOT the problem, and already names the way out.
        // Appending the generic name/tag hint under it made the two lines contradict each other, which
        // is worse than no hint: the reader has to guess which half to believe.
        "an authenticated pull has a much higher quota; `kern login <registry>` once and it persists"
            .into()
    } else if msg.contains("possible decompression bomb") {
        "the image exists and one of its layers expands past kern's safety cap for its size (twenty \
         times what was downloaded, 2 GiB at least): nothing was installed"
            .into()
    } else if msg.contains("digest mismatch") {
        // THE NAME RESOLVED AND THE BYTES ARRIVED WRONG. The name/tag hint below sent the reader to
        // check a reference that had just served a manifest: MEASURED in the field, a 2058 MB layer
        // cut short on a slow link. Nothing was installed, and another pull fetches it again.
        "the image exists and a blob arrived damaged or incomplete, so nothing was installed: run \
         the same pull again. If it repeats on the same layer, the link or a proxy is altering it"
            .into()
    } else if msg.contains("could not be opened while reading its layers")
        || msg.contains("merged overlay view")
        || msg.contains("of the archive failed")
        || msg.contains("of rootfs failed")
        || msg.contains("stripping setuid")
    {
        // A LOCAL read of an image already in the cache. The name/tag hint below sent a reader to
        // check a reference that had resolved: MEASURED on `kern save` of a cached image whose base
        // carries a subordinate-owned directory.
        "the image is in the cache, so its name is not the problem: reading it from disk failed. \
         `kern doctor` says whether this host has the subordinate uid range such images need"
            .into()
    } else {
        // Registry / manifest / not-found: the name or tag is the likely culprit.
        "check the image name and tag exist; private images need `kern login` first".into()
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnknownCommand(c) => write!(f, "unknown command '{c}'"),
            Error::InvalidBox(why) => write!(f, "invalid box name: {why}"),
            Error::Sandbox(why) => write!(f, "sandbox: {why}"),
            Error::Setup(why) => write!(f, "sandbox: {why}"),
            Error::NotRunning(why) => write!(f, "{why}"),
            Error::AlreadyRunning(why) => write!(f, "{why}"),
            Error::Volume(why) => write!(f, "{why}"),
            // The OCI error already carries its own kind prefix (`registry:`/`extract:`/`ref:` from
            // `OciError`'s Display), so we don't add another - a doubled "registry: registry:" was the
            // symptom. A local cache error (no OCI prefix) still reads fine on its own.
            Error::Oci(why) => write!(f, "{why}"),
            Error::Compose(why) => write!(f, "compose: {why}"),
            Error::Build(why) => write!(f, "build: {why}"),
            Error::Config(why) => write!(f, "config: {why}"),
            Error::Cli(why) => write!(f, "{why}"),
            Error::SelfUpdate(why) => write!(f, "self-update: {why}"),
            Error::Usage(u) => write!(f, "usage: kern {u}"),
            // Deliberately empty: `main` never prints this one. See the variant's doc.
            Error::Workload(_) => Ok(()),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_compose_failure_that_is_not_about_the_file_gets_no_advice_about_the_file() {
        // MEASURED on a valid stack whose dependency never became healthy: the error was right and the
        // hint under it explained how to WRITE a compose file, which is advice about a thing that was
        // not wrong. The mechanism was already here - a message carrying its own repair (a backticked
        // command) suppresses the generic pointer - and that message simply had none. It does now, so
        // this asserts the rule from both sides rather than the one sentence.
        let carries_repair = Error::Compose(
            "box 'x-api': dependency 'x-db' is unhealthy (its health check keeps failing) - run \
             `kern logs x-db` for what the check sees"
                .into(),
        );
        assert!(
            carries_repair.hint().is_none(),
            "a message with its own command must not get the file-format hint"
        );
        // AND THE OTHER SIDE, or this passes on a hint that never fires: a bare refusal about the file
        // still gets the pointer, because there the reader IS writing one.
        let about_the_file = Error::Compose("this file defines no services".into());
        let h = about_the_file
            .hint()
            .expect("a file-shaped refusal keeps its hint");
        assert!(
            h.contains("docker-compose.yml") && h.contains("kern TOML"),
            "{h}"
        );
    }

    /// An image that is not here, and an archive that cannot be read, are facts of this disk: neither
    /// is answered with a registry login.
    #[test]
    fn a_local_image_error_is_not_answered_with_a_login() {
        for named in [
            "no such image 'nope' - `kern images` lists cached images",
            "an image archive is not written to a terminal: `kern save a -o image.tar`",
        ] {
            assert_eq!(Error::Oci(named.into()).hint(), None, "{named}");
        }
        for load in [
            "load nope.tar: No such file or directory (os error 2)",
            "load f.txt: truncated tar header",
            "load from standard input: tar failed",
        ] {
            let h = Error::Oci(load.into()).hint().expect("a hint");
            assert!(h.contains("kern save") && !h.contains("login"), "{h}");
        }
    }

    #[test]
    fn build_hint_routes_history_miss_to_the_builds_list() {
        // A build-history lookup miss points at `kern builds`, not the Dockerfile/FROM hint.
        let miss = Error::Build("no build '1-2'".into()).hint().unwrap();
        assert!(miss.contains("kern builds"));
        assert!(!miss.contains("FROM"));
        // The Dockerfile hint is for the mistakes it names, and for no other build error.
        let real = Error::Build("Dockerfile has no FROM instruction".into())
            .hint()
            .unwrap();
        assert!(real.contains("FROM"));
        let out = Error::Build("COPY source '../x' escapes the build context".into()).hint();
        assert!(out.is_some_and(|h| h.contains("context")));
        assert_eq!(Error::Build("RUN failed (exit 1)".into()).hint(), None);
        assert_eq!(
            Error::Build("--build-context nope: expected <name>=<dir>".into()).hint(),
            None
        );
    }

    /// **Every process-creation failure site in the isolation crate reaches the fork branch, and the
    /// set of them is pinned so a new one cannot be added silently.**
    ///
    /// The branch matches on the word `fork` in the rendered message, and a later pass could
    /// not exercise it end to end because both of our kernels answer `RLIMIT_NPROC=1` with EAGAIN,
    /// which the more specific branch takes first. So it is proven by CONSTRUCTION instead, through the
    /// real rendering chain rather than a hand-written string:
    ///
    ///     Error::last("fork")  ->  Error::Syscall("fork", io)
    ///     Display              ->  "fork failed: {io}"
    ///     the CLI              ->  Error::Setup(e.to_string())
    ///     hint()               ->  msg.contains("fork")
    ///
    /// The remaining hole is a FUTURE site named something the match cannot see - `clone3`, `posix_spawn`,
    /// `vfork` - which would silently fall through to the generic setup hint and re-open exactly the
    /// defect that was reported twice. This reads the isolation crate's own source, extracts every
    /// `Error::last("...")` operation, and requires the process-creation ones to be exactly the set
    /// named here. Adding one fails this test rather than a user.
    #[test]
    fn every_process_creation_failure_site_reaches_the_fork_hint() {
        let mut ops: Vec<String> = Vec::new();
        for dir in ["../kern-isolation/src", "crates/kern-isolation/src"] {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for e in entries.flatten() {
                let Ok(text) = std::fs::read_to_string(e.path()) else {
                    continue;
                };
                let mut rest = text.as_str();
                while let Some(i) = rest.find("Error::last(\"") {
                    rest = &rest[i + 13..];
                    if let Some(j) = rest.find('"') {
                        ops.push(rest[..j].to_string());
                        rest = &rest[j..];
                    }
                }
            }
            if !ops.is_empty() {
                break;
            }
        }
        assert!(
            ops.len() > 20,
            "the isolation source must have been read: found {} operations",
            ops.len()
        );
        ops.sort();
        ops.dedup();
        // Anything that creates a process. Matched broadly on purpose, because the point is to CATCH
        // a name nobody thought of, so the filter has to be wider than the match arm it checks.
        //
        // `unshare(...)` is excluded and that exclusion is the one judgement in this test:
        // `unshare(CLONE_NEWNS)` carries the substring `clone` and creates NO process, it moves the
        // caller into a new namespace, and the generic setup hint is right for it. The CALL is
        // excluded rather than the substring, so a future `clone3` still trips the filter.
        let creators: Vec<&String> = ops
            .iter()
            .filter(|o| {
                let lower = o.to_ascii_lowercase();
                !lower.starts_with("unshare(")
                    && (lower.contains("fork")
                        || lower.contains("clone")
                        || lower.contains("spawn")
                        || lower.contains("exec"))
            })
            .collect();
        let names: Vec<&str> = creators.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            names,
            // `fork(id-mapped)` is the layer unpack and the id-mapped removal (see
            // `kern_isolation::with_id_mapped_userns`). It CONTAINS `fork`, so the hint branch
            // already covers it; the list is pinned so a new site is a conscious addition rather
            // than something that slid in behind a substring match.
            // `fork(id-mapped run)` is `kern unshare` (`kern_isolation::exec_in_id_mapped_userns`).
            vec![
                "execvp",
                "fork",
                "fork(id-mapped run)",
                "fork(id-mapped)",
                "fork(idmap helper)",
            ],
            "the process-creation failure sites changed. A new one must either contain `fork`, so the \
             hint branch sees it, or be given its own branch: falling through to the generic setup \
             hint is the defect this test exists to stop"
        );
        // `execvp` is deliberately in that list and deliberately NOT a fork failure: it has its own
        // reporting in the isolation crate, and it must NOT collect the fork hint here.
        for op in ["fork", "fork(idmap helper)"] {
            for errno in [libc::EAGAIN, libc::ENOMEM, libc::EPERM, libc::EINVAL] {
                // THE REAL CHAIN, not a literal: `Display` is what puts the operation into the string
                // the match arm reads, so a change to it breaks this test rather than the hint.
                let iso = kern_isolation::Error::Syscall(
                    match op {
                        "fork" => "fork",
                        _ => "fork(idmap helper)",
                    },
                    std::io::Error::from_raw_os_error(errno),
                );
                let rendered = iso.to_string();
                assert!(
                    rendered.contains("fork"),
                    "the rendering must carry the operation, or the match arm cannot see it: {rendered}"
                );
                let hint = Error::Setup(rendered.clone())
                    .hint()
                    .unwrap_or_else(|| String::from("<none>"));
                let expected_specific = errno == libc::EAGAIN;
                if expected_specific {
                    assert!(
                        hint.contains("ulimit -u"),
                        "EAGAIN keeps its own, more specific branch: {hint}"
                    );
                } else {
                    assert!(
                        hint.contains("the process could not be created"),
                        "errno {errno} on {op} must reach the fork branch, got: {hint}"
                    );
                }
                assert!(
                    !hint.contains("could not be BUILT"),
                    "a fork failure must never collect the generic setup hint: {hint}"
                );
            }
        }
    }

    /// **No fork failure is blamed on user namespaces or the rootfs, for ANY errno.**
    ///
    /// The EAGAIN test below covers one errno with a measured mechanism. This one covers the CLASS,
    /// and it exists because a real-failure test could not: on the developer's host `RLIMIT_NPROC=1`
    /// produces EAGAIN, which the more specific branch catches first, so the end-to-end test in
    /// `tests/smoke.rs` stays GREEN with this branch deleted. It asserts the guard it names without
    /// exercising it, which is the same defect this project has now made twice.
    ///
    /// A constructed value is adequate HERE and not for EAGAIN, and the difference is structural
    /// rather than a shortcut: that branch matches on `(os error 11)`, a suffix appended by
    /// `io::Error`'s Display, so it can be lost by a change in how an errno reaches the formatter and
    /// needs a real failure to prove it survives. This branch matches on the word `fork`, which comes
    /// from kern's own message and from nowhere else.
    ///
    /// The ENOMEM case is the one a later pass measured on WSL2 kernel 6.6, deterministic
    /// 3 of 3, where the hint told them to check user namespaces and `--rootfs` and both were fine.
    #[test]
    fn no_errno_makes_a_fork_failure_a_userns_or_rootfs_problem() {
        // Every rendering kern can produce for a failed fork, including the two errnos measured in
        // the field and the two the developer's own kernel returns for an unreachable cgroup.
        for errno in [
            libc::EAGAIN,
            libc::ENOMEM,
            libc::EACCES,
            libc::EBUSY,
            libc::EPERM,
            libc::EINVAL,
        ] {
            let io = std::io::Error::from_raw_os_error(errno);
            for msg in [
                format!("fork failed: {io}"),
                format!("fork(idmap helper) failed: {io}"),
            ] {
                let hint = Error::Setup(msg.clone())
                    .hint()
                    .unwrap_or_else(|| String::from("<no hint>"));
                // THE EXACT SENTENCE, not the words in it. This hint mentions the rootfs in order
                // to RULE IT OUT, which is the opposite of pointing at it, and an assertion on the
                // bare word failed against the CORRECT message. What is forbidden is the generic
                // setup hint being handed to a fork failure, so that is what is named.
                assert!(
                    !hint.contains("needs unprivileged user namespaces and a valid --rootfs"),
                    "errno {errno} rendered as {msg:?} got the generic setup hint: {hint}"
                );
                // AND IT MUST READ AS A SENTENCE. A `\`-continued literal that rustfmt joins back
                // onto one line keeps the indentation as runs of spaces INSIDE the string, and the
                // user sees them. That happened while writing this very hint.
                assert!(
                    !hint.contains("  "),
                    "errno {errno}: the hint carries collapsed indentation as double spaces: {hint:?}"
                );
                assert!(
                    hint != "<no hint>",
                    "errno {errno} was left with no hint at all: {msg:?}"
                );
            }
        }
        // THE CONTROL, or the loop above is satisfiable by a build that returns nothing for every
        // Setup error: a setup failure that is NOT a fork must still get the general hint.
        //
        // Compared against the CONSTANT and not against a phrase copied out of it. The first version
        // of this line asserted the words "unprivileged user namespaces", and when that wording was
        // replaced the test went red for a reason that had nothing to do with what it guards. A test
        // that breaks when the prose is edited is a test nobody will keep.
        let general = Error::Setup("unshare(CLONE_NEWUSER) failed".into())
            .hint()
            .expect("a non-fork setup error must still carry the general hint");
        assert_eq!(general, kern_isolation::SETUP_FAILURE_HINT);
    }

    /// A box refused by Ubuntu's AppArmor userns restriction gets the doctor's remedy, not the general
    /// hint that sends the reader to the doctor to find it. Both error sites are covered, built from
    /// the constant they are made of, so rewording one cannot silently drop its remedy.
    #[test]
    fn a_restricted_user_namespace_gets_the_apparmor_remedy_under_it() {
        for tail in [
            " - an AppArmor apparmor_restrict_unprivileged_userns policy allows the namespace but blocks denying setgroups for the rootless uid map",
            " - this host allows the namespace and refuses its rootless uid map",
        ] {
            let msg = format!("sandbox: {}{tail}", kern_isolation::USERNS_RESTRICTED);
            let hint = Error::Setup(msg.clone()).hint().expect("a hint");
            assert_ne!(hint, kern_isolation::SETUP_FAILURE_HINT, "{msg}");
            assert!(hint.contains("doctor --apparmor-profile"), "no command to paste: {hint}");
            assert!(hint.contains("apparmor_parser -r /etc/apparmor.d/kern"), "{hint}");
        }
    }

    /// A setup failure caused by EAGAIN on a fork is a process-limit problem, and the userns/rootfs
    /// hint sends the reader to two places that are both already fine: the code could not have
    /// reached the fork otherwise. Reported by a later pass who hit it with a tightened
    /// `ulimit -u`, message exact and hint pointing elsewhere.
    ///
    /// The subject is the REAL rendering, not a hand-written string: the message is built from
    /// `std::io::Error::from_raw_os_error(EAGAIN)` exactly as `Error::last` builds it, so a change in
    /// how Rust renders errno breaks this test rather than the hint in the field.
    #[test]
    fn setup_hint_names_the_process_limit_on_eagain() {
        let rendered = format!(
            "fork(idmap helper) failed: {}",
            std::io::Error::from_raw_os_error(libc::EAGAIN)
        );
        assert!(
            rendered.contains("os error 11"),
            "the match key is gone from the rendering: {rendered}"
        );
        let h = Error::Setup(rendered).hint().unwrap();
        assert!(h.contains("ulimit -u"), "got: {h}");
        assert_ne!(
            h,
            kern_isolation::SETUP_FAILURE_HINT,
            "a fork that ran out of process slots must not collect the generic setup hint"
        );
        // Every other setup failure keeps the hint it had, compared against the CONSTANT so that
        // editing the prose does not fail a test about routing.
        let other = Error::Setup("pivot_root failed: Invalid argument (os error 22)".into())
            .hint()
            .unwrap_or_default();
        assert_eq!(other, kern_isolation::SETUP_FAILURE_HINT, "got: {other}");
    }

    /// AN OVERLAY MOUNT THAT ANSWERS ENOENT IS NOT BLAMED ON THE HOST.
    ///
    /// Every directory in its options existed when they were written, so the errno says one was
    /// removed in between. MEASURED: `kern recover` beside other `kern box` calls produced exactly
    /// this, and the generic line under it sent the reader to `kern doctor`, which found nothing,
    /// because there was nothing wrong with the host.
    ///
    /// The subject is rendered from a real `io::Error`, as the sandbox renders it, and the routing is
    /// checked against the CONSTANTS, so editing the prose cannot fail a test about which one is
    /// chosen. The neighbours are asserted too: another overlay errno, and ENOENT from a different
    /// mount, keep the general hint, since the key is the pair and not either half.
    #[test]
    fn an_overlay_mount_that_lost_a_directory_is_not_called_a_host_capability() {
        let render = |op: &str, errno: i32| {
            format!("{op} failed: {}", std::io::Error::from_raw_os_error(errno))
        };
        let hint = |m: String| Error::Setup(m).hint().unwrap_or_default();

        let vanished = hint(render("mount(overlay)", libc::ENOENT));
        assert_eq!(vanished, kern_isolation::OVERLAY_VANISHED_HINT);
        // The misdirection was the pointer, not a word: the generic line sends the reader to
        // `kern doctor`, which cannot see a directory that some other process removed.
        assert!(
            !vanished.contains("kern doctor") && !vanished.contains("rather than a wrong command"),
            "the specific hint must not send the reader to the host: {vanished}"
        );
        // The isolation crate's child prints through the same function.
        assert_eq!(
            kern_isolation::setup_failure_hint(&render("mount(overlay)", libc::ENOENT)),
            kern_isolation::OVERLAY_VANISHED_HINT
        );

        assert_eq!(
            hint(render("mount(overlay)", libc::EINVAL)),
            kern_isolation::SETUP_FAILURE_HINT,
            "an overlay EINVAL is still the general class"
        );
        assert_eq!(
            hint(render("mount(proc)", libc::ENOENT)),
            kern_isolation::SETUP_FAILURE_HINT,
            "ENOENT from another mount is not this case"
        );
    }

    /// A volume bind that explained itself gets no generic hint under it, and every other setup
    /// failure still does.
    ///
    /// The subject is the REAL message: it is built by the same code path the sandbox uses, so if
    /// that wording is ever rephrased past the key this test goes red instead of the field silently
    /// regaining a hint that contradicts the line above it.
    #[test]
    fn a_refused_volume_bind_does_not_collect_the_generic_setup_hint() {
        let msg = "mount(volume bind) failed for -v /tmp:/x: Invalid argument (os error 22). 1 filesystem is mounted under /tmp (/tmp/RustDesk-1000/cliprdr-server). kern binds a volume NON-recursively";
        assert!(
            Error::Setup(msg.into()).hint().is_none(),
            "a message that already names its own remedy must not be followed by the generic one"
        );
        // THE CONTROL: the suppression is keyed on this message and not on the variant, so a
        // different setup failure keeps the hint. Compared against the CONSTANT, not its prose.
        assert_eq!(
            Error::Setup("mount(overlay) failed: Invalid argument (os error 22)".into())
                .hint()
                .unwrap_or_default(),
            kern_isolation::SETUP_FAILURE_HINT
        );
    }

    #[test]
    fn oci_hint_points_at_the_actual_cause() {
        // A tool failure → the tooling hint.
        assert!(oci_hint("curl failed: exit 6").contains("curl"));
        let refused = oci_hint("curl failed: exit 7: curl: (7) Failed to connect to x port 1");
        assert!(refused.contains("address") && !refused.contains("PATH"));
        assert!(oci_hint("tar failed: bad header").contains("tar"));
        // A zstd-compressed image without the `zstd` tool → the tooling hint names zstd.
        assert!(oci_hint(
            "zstd failed: this image uses zstd-compressed layers but `zstd` is not installed"
        )
        .contains("zstd"));
        // A bad reference → the ref-format hint, not tooling.
        let r = oci_hint("bad image reference: alpine::");
        assert!(r.contains("image refs"));
        assert!(!r.contains("curl"));
        // A missing/private image → name/tag/login, not tooling.
        let reg = oci_hint("registry: cannot access 'me/app' - it may be private");
        assert!(reg.contains("kern login"));
        assert!(!reg.contains("curl"));
        // "no manifest for <arch>" and local cache errors fall through to the same safe hint.
        assert!(oci_hint("registry: no manifest for aarch64").contains("image name"));
        // A rate limit must NOT get the name/tag hint: the error itself states that the name is not
        // the problem, and two contradicting lines are worse than one.
        let rl = oci_hint(
            "registry: registry-1.docker.io is rate-limiting this pull of 'library/alpine'",
        );
        assert!(
            !rl.contains("check the image name"),
            "a rate limit must not be hinted as a naming problem: {rl}"
        );
        assert!(
            rl.contains("quota"),
            "the hint must name the actual remedy: {rl}"
        );
        // A failure READING a cached image is not a naming problem either: the reference resolved,
        // which is how the cache entry was found. Each local-read message the packers and the
        // merged-view copier produce, so a new one cannot fall back to the name/tag hint unnoticed.
        for local in [
            "a directory in the image could not be opened while reading its layers (extract stage 114)",
            "reading the image's merged overlay view failed (extract stage 116)",
            "tar of rootfs failed",
            "tar of the archive failed",
            "stripping setuid before archiving failed",
        ] {
            let h = oci_hint(local);
            assert!(!h.contains("check the image name"), "{local} -> {h}");
            assert!(h.contains("in the cache"), "{local} -> {h}");
        }
    }
}

#[cfg(test)]
mod hint_tests {
    use super::Error;

    /// A DOCKER VERB THAT KERN DOES NOT HAVE NAMES THE PAIR THAT DOES THE JOB.
    ///
    /// `kern rm` does not exist and never will: stopping a box and collecting what it left behind
    /// are two decisions, so they are two verbs. Everyone arriving from Docker types it anyway, a
    /// later pass did, and kern's own README shipped it once. A hint that only says "run
    /// --help" sends them to a list of fifty verbs to find the two.
    #[test]
    fn a_docker_verb_kern_has_is_never_described_as_missing() {
        // `rm`, `start`, `restart` and `create` are kern verbs now; a hint saying "kern has no `x`"
        // for one of them would be a sentence the parser can never reach and a reader should never
        // believe. The table keeps only the fallback.
        let hint = |v: &str| Error::UnknownCommand(v.to_string()).hint().expect("a hint");
        for v in ["rm", "start", "restart", "create", "nonsense"] {
            assert_eq!(hint(v), "run `kern --help` for the list of commands", "{v}");
        }
    }
}
