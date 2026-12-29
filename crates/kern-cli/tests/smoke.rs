//! Black-box integration tests: run the actual `kern` binary and assert its observable
//! behaviour. (Unit tests live inline in each module; these exercise the public CLI surface.)

use std::process::Command;

fn kern() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kern"))
}

/// Did `up` say what it started ("compose up: 1 container started", "2 containers started")? The tests
/// that ask it step aside on a host that cannot start a stack, so the words live in one place.
fn counted_up(said: &str) -> bool {
    said.contains(" container started") || said.contains(" containers started")
}

#[test]
fn version_prints_and_succeeds() {
    let out = kern().arg("--version").output().expect("run kern");
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    // Version-agnostic: assert the binary reports the version it was BUILT with, so a bump never
    // breaks this. Not `CARGO_PKG_VERSION`: since the version is derived at build time (the tag on a
    // release, `git describe` from source) that constant is `0.0.0` on every developer machine while
    // the binary prints something else, and this test would fail for everyone but CI.
    let want = format!("kern {}", kern_common::VERSION);
    assert!(s.starts_with(&want), "want prefix {want:?}, got: {s}");
    // The whole point of the change: a build from source must not answer `0.0.0`, because two builds
    // that both say `0.0.0` cannot be told apart, and that is how a fix and its predecessor got
    // compared as if they were one program. A release build says the tag, which is never `0.0.0`.
    //
    // SKIPPED, not failed, where git cannot answer: `0.0.0` is then the DELIBERATE fallback (a source
    // tarball, a vendored build), so asserting against it would be a false red about a designed
    // behaviour. The skip prints its reason, so a silently-skipped check cannot masquerade as a pass.
    if std::process::Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        assert_ne!(
            kern_common::VERSION,
            "0.0.0",
            "in a git checkout the binary must be able to say which build it is; \
             `git describe` did not reach it"
        );
    } else {
        eprintln!("SKIP: not a git checkout, so `0.0.0` is the intended fallback here");
    }
}

/// The EAGAIN hint asserted from a REAL failure, not from a rendering this test built itself.
///
/// The unit test beside `Error::hint` constructs the message with `from_raw_os_error` and checks the
/// matcher against it. That proves the matcher matches a string this repo wrote. It does NOT prove
/// that the string a live failure produces still contains the key: an errno carried through anything
/// that is not an `io::Error` loses the `(os error 11)` suffix, the match fails, and the hint
/// silently reverts to the misleading one while the unit test stays green. A later pass named
/// that gap; this closes it, and it costs one `setrlimit`.
///
/// `RLIMIT_NPROC` is lowered in the CHILD only, between fork and exec, so the test runner's own
/// limit is untouched. `--rootfs /tmp` rather than an image, so no pull and no cache dependency.
#[test]
fn eagain_hint_survives_a_real_failure_not_a_constructed_one() {
    use std::os::unix::process::CommandExt;
    let mut cmd = kern();
    cmd.args(["box", "hintprobe", "--rootfs", "/tmp", "--", "/bin/true"]);
    // SAFETY: async-signal-safe between fork and exec. `setrlimit` is on the permitted list and
    // nothing here allocates or takes a lock.
    unsafe {
        cmd.pre_exec(|| {
            let r = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            if libc::setrlimit(libc::RLIMIT_NPROC, &r) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let Ok(out) = cmd.output() else {
        eprintln!("SKIP: could not spawn kern under a lowered RLIMIT_NPROC");
        return;
    };
    let err = String::from_utf8_lossy(&out.stderr);
    // SKIP, not FAIL, where the host did not produce the failure we are asking about: a kernel that
    // does not refuse the fork here has nothing to say about the hint, and asserting anyway would be
    // a red about the environment. The skip prints its reason so it cannot pass for a pass.
    if !err.contains("os error 11") {
        eprintln!("SKIP: this host did not refuse the fork with EAGAIN; stderr was: {err}");
        return;
    }
    // A HOST THAT CANNOT BUILD A BOX AT ALL never reaches the box's fork: since 0.61.0 the first
    // EAGAIN here can be the default network's helper, and the box then stops on the host's own
    // refusal (a CI runner's AppArmor), which is the true reason and not this test's question.
    if host_cannot_build_a_box(&err) {
        eprintln!("SKIP: this host cannot build a box; stderr was: {err}");
        return;
    }
    assert!(
        err.contains("ulimit -u"),
        "a real EAGAIN failure did not get the process-limit hint: {err}"
    );
    assert!(
        !err.contains("user namespaces"),
        "a real EAGAIN failure was still pointed at user namespaces: {err}"
    );
}

#[test]
fn help_lists_commands() {
    let out = kern().arg("--help").output().expect("run kern");
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    for verb in [
        "box", "run", "pull", "compose", // core
        "rename", "update", "wait", "diff", "events", // container-lifecycle verbs
    ] {
        assert!(s.contains(verb), "help missing {verb}");
    }
    // `kern limit` was removed in 0.61.0: the reference must not offer it.
    assert!(
        !s.lines().any(|l| l.trim_start().starts_with("limit ")),
        "help still lists `limit`"
    );
}

/// `kern limit` was removed in 0.61.0 and answers with the systemd line that does what it did.
#[test]
fn kern_limit_is_refused_and_names_systemd() {
    let out = kern()
        .args(["limit", "--memory", "64m", "--", "true"])
        .output()
        .expect("run kern");
    assert!(!out.status.success(), "kern limit must fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("removed in kern 0.61.0"), "{err}");
    assert!(err.contains("systemd-run --user --scope"), "{err}");
    assert!(err.contains("-- true"), "{err}");
}

/// The new lifecycle verbs reject bad invocation at the parse/resolution layer - no sandbox needed,
/// so this runs everywhere (unlike a real box start). Covers both the usage errors and the
/// "no such running box" path each verb shares.
#[test]
fn lifecycle_verbs_reject_bad_input() {
    let fails = |args: &[&str]| {
        let out = kern().args(args).output().expect("run kern");
        assert!(
            !out.status.success(),
            "expected failure for `kern {}`",
            args.join(" ")
        );
    };
    // Usage errors (missing/invalid args), all before any box work.
    fails(&["rename", "only-one-arg"]); // needs <old> <new>
    fails(&["wait"]); // needs at least one box
    fails(&["diff"]); // needs a box
    fails(&["update", "somebox"]); // needs at least one of --memory/--cpus/--pids-limit
    fails(&["update", "b", "--cpus", "-1"]); // invalid cpus
    fails(&["update", "b", "--pids-limit", "abc"]); // invalid pids
                                                    // `--pids-limit` floor: a box needs a slot for its own PID 1 plus the workload, so 1 (and 0) are
                                                    // refused at PARSE, by name - the test's finding was that `1` reached the box's setup fork and
                                                    // surfaced only a generic "fork failed" that never mentioned the cap. `/tmp` exists, so the sole
                                                    // failure is the floor, and the message must name the flag.
    let fails_naming = |args: &[&str], needle: &str| {
        let out = kern().args(args).output().expect("run kern");
        assert!(
            !out.status.success(),
            "expected failure for `kern {}`",
            args.join(" ")
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(needle),
            "stderr of `kern {}` must mention {needle:?}, got: {err}",
            args.join(" ")
        );
    };
    fails_naming(
        &[
            "box",
            "x",
            "--rootfs",
            "/tmp",
            "--pids-limit",
            "1",
            "--",
            "true",
        ],
        "pids-limit",
    );
    fails_naming(
        &[
            "box",
            "x",
            "--rootfs",
            "/tmp",
            "--pids-limit",
            "0",
            "--",
            "true",
        ],
        "pids-limit",
    );
    // "no such running box" resolution errors.
    let ghost = "kern-smoke-no-such-box-zzz";
    fails(&["rename", ghost, "newname"]);
    // It said the name was not running and answered 0; `[]` stays on stdout for a JSON reader.
    fails_naming(&["stats", ghost], "no running container named");
    fails_naming(&["stats", "--json", ghost], "no running container named");
    for bad in [
        &["history", "-n", "x"][..],
        &["history", "-n", "0"],
        &["history", "-n"],
    ] {
        fails_naming(bad, "history -n <count>");
    }
    // The four verbs a new user needs were in `kern --help` and not in this list.
    fails_naming(&["sandbox", "bogus"], "sandbox run ");
    fails_naming(&["sandbox", "bogus"], "sandbox create <name>");
    fails_naming(&["sandbox", "bogus"], "sandbox exec <name>");
    fails_naming(&["sandbox", "bogus"], "sandbox rm <name>");
    // It used to say "kern keeps no stopped boxes", which `ps -a` contradicts.
    fails_naming(&["wait", ghost], "running or ended");
    fails(&["diff", ghost]);
    fails(&["update", ghost, "--memory", "64m"]);
}

#[test]
fn bare_kern_shows_the_short_banner() {
    // Bare `kern` → the concise banner, not the full command dump.
    let out = kern().output().expect("run kern");
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    // `kern run` leads since 0.61.0 (`kern run` = `kern box`, Docker's semantics).
    assert!(s.contains("kern run"), "banner should mention `kern run`");
    assert!(s.contains("--help"), "banner should point to --help");
    // The long OPTIONS-for-box reference belongs to `--help`, not the bare banner.
    assert!(!s.contains("--cpuset-cpus"), "bare banner must stay short");
}

#[test]
fn unknown_command_fails_cleanly() {
    let out = kern().arg("frobnicate").output().expect("run kern");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown command"));
}

#[test]
fn box_plan_prints_ordered_isolation_sequence() {
    let out = kern()
        .args(["box", "web", "--plan"])
        .output()
        .expect("run kern");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("isolation plan for box 'web'"), "got: {s}");
    // The mount-ordering invariant must be visible: mount, then pivot, then read-only.
    let mount = s.find("mount(").expect("mount step");
    let pivot = s.find("pivot(").expect("pivot step");
    let ro = s.find("remount_ro(").expect("remount step");
    assert!(mount < pivot && pivot < ro, "steps out of order:\n{s}");
}

/// A PER-VERB `--help` MAY ONLY CONTAIN LINES THAT BELONG TO THAT VERB.
///
/// `kern <verb> --help` is a filtered view of the one reference `kern --help` prints, and the filter
/// decided what a line was by reading its first word before looking at its indentation. A
/// continuation line in the reference begins with a word like any other, so the tail of
/// `network create` - which starts "compose file names with `external: true`" - was taken for a
/// `compose` signature and printed under `compose ps`, dragging the line after it in as its own
/// continuation. Two lines of text about networks, in the help for a different verb, reading as
/// though they described the one above them.
///
/// Both directions are asserted, because the obvious fix for the first breaks the second: the
/// continuation rule exists so that `up`'s five explanatory lines reach `kern up --help` at all.
#[test]
fn a_per_verb_help_carries_no_line_from_another_verb() {
    let verb_help = |verb: &str| -> String {
        let out = kern()
            .args([verb, "--help"])
            .output()
            .unwrap_or_else(|e| panic!("run kern {verb} --help: {e}"));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let compose = verb_help("compose");
    assert!(
        compose.contains("compose <file> ps"),
        "the compose help lost its own signatures:\n{compose}"
    );
    assert!(
        !compose.contains("external: true"),
        "a `network create` continuation leaked into the compose help:\n{compose}"
    );

    // The other direction. `up` explains itself on the lines UNDER its signature, and those are the
    // reason the filter follows continuations at all; a filter that dropped them would pass the
    // assertion above while making the help useless.
    let up = verb_help("up");
    assert!(
        up.contains("DEFAULT: a namespace per service"),
        "the up help lost the continuation lines that explain it:\n{up}"
    );
    assert!(
        up.matches("                    ").count() >= 5,
        "fewer continuation lines than the reference gives `up`:\n{up}"
    );
}

/// THE VRAM CAVEAT BELONGS TO THE GRANT AND NOT TO THE HOST.
///
/// It used to be a `!` row in `kern doctor`, which fires on every host that has a DRM node at all:
/// a Raspberry Pi's `v3d`, a Jetson's `nv_platform`, WSL's passthrough node. Four lines of
/// MIG/SR-IOV vocabulary were spent there on readers who were not handing a GPU to anybody, and a
/// warning true of every host teaches people to skim the list that also carries "unprivileged userns
/// restricted". Both halves are asserted here: present on the GPU grant, absent on the other one.
#[test]
fn the_vram_caveat_prints_on_a_gpu_grant_and_not_on_another_device() {
    const CAVEAT: &str = "NOT a boundary against malicious code";
    let dir = std::env::temp_dir().join(format!("kern-gpuplan-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let cfg = dir.join("kern.toml");
    std::fs::write(
        &cfg,
        "[[vgpio]]\nname = \"gpu\"\nbackend = \"host\"\ndisplay = [\"/dev/dri/renderD128\"]\n\n\
         [[vgpio]]\nname = \"other\"\nbackend = \"host\"\nextra = [\"/dev/null\"]\n",
    )
    .expect("write config");
    let plan = |profile: &str| -> String {
        let out = kern()
            .args(["box", "p", "--config"])
            .arg(&cfg)
            .args([profile, "--plan"])
            .output()
            .expect("run kern");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let gpu = plan("vgpio:gpu");
    let other = plan("vgpio:other");
    let _ = std::fs::remove_dir_all(&dir);
    // Skipped rather than failed when the host has no render node: the grant cannot resolve there,
    // and a test that passes because the subject never ran is the one shape worth refusing.
    if gpu.contains("bind /dev/dri/renderD128") {
        assert!(gpu.contains(CAVEAT), "no caveat on a granted GPU:\n{gpu}");
    }
    assert!(
        gpu.contains(CAVEAT) || !std::path::Path::new("/dev/dri/renderD128").exists(),
        "a host with a render node printed no caveat:\n{gpu}"
    );
    assert!(
        !other.contains(CAVEAT),
        "the caveat leaked onto a non-GPU grant:\n{other}"
    );
}

#[test]
fn box_plan_rejects_a_traversing_name() {
    let out = kern()
        .args(["box", "../etc", "--plan"])
        .output()
        .expect("run kern");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid box name"));
}

/// `--show-config` PRINTS WHAT A PROFILE GRANTS, not only the cgroup numbers it produces.
///
/// The SDKs fingerprint a reusable box from this output: a resident sandbox and a prewarmed box are
/// both handed to a later call only when the fingerprint matches. It used to print what a `vcpu:`
/// profile yields (memory, cpus) and NOTHING a `vgpio:` or `vdisk:` profile yields - the device list
/// was resolved a few lines before the call and dropped. MEASURED: `uart = ["/dev/ttyS0"]` and
/// `uart = ["/dev/ttyS0", "/dev/ttyS1"]` under one profile name printed byte-identical output, so a
/// box built with one device grant was reused for a caller whose config granted another. `vgpio:` is
/// the only way to give a box a hardware device.
///
/// `/dev/null` and `/dev/zero` and not a serial port, because a CI runner has no `ttyS*` and a
/// device that does not exist is (correctly) dropped from the grant before it is printed.
#[test]
fn show_config_prints_the_devices_and_disks_a_profile_grants() {
    let home = std::env::temp_dir().join(format!("kern-showgrants-{}", std::process::id()));
    let cfg_dir = home.join("kern");
    std::fs::create_dir_all(&cfg_dir).expect("config dir");
    let toml = cfg_dir.join("kern.toml");
    let show = |token: &str| -> String {
        let out = kern()
            .env("XDG_CONFIG_HOME", &home)
            .env_remove("KERN_CONFIG")
            .args([
                "box",
                "t",
                "--rootfs",
                "/tmp",
                "--show-config",
                token,
                "--",
                "/bin/true",
            ])
            .output()
            .expect("run kern");
        assert!(
            out.status.success(),
            "--show-config should succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let line = |out: &str, key: &str| -> String {
        out.lines()
            .find_map(|l| l.strip_prefix(&format!("{key}: ")))
            .unwrap_or_else(|| panic!("no `{key}` line in:\n{out}"))
            .trim()
            .to_string()
    };

    std::fs::write(
        &toml,
        "[[vgpio]]\nname = \"t\"\nbackend = \"host\"\nextra = [\"/dev/null\"]\n",
    )
    .expect("write");
    let one = show("vgpio:t");
    std::fs::write(
        &toml,
        "[[vgpio]]\nname = \"t\"\nbackend = \"host\"\nextra = [\"/dev/null\", \"/dev/zero\"]\n",
    )
    .expect("write");
    let two = show("vgpio:t");
    assert_eq!(line(&one, "devices"), "/dev/null");
    assert_eq!(line(&two, "devices"), "/dev/null,/dev/zero");
    assert_ne!(
        one, two,
        "a different device grant must be a different resolved configuration"
    );

    // THE SAME SET IN ANOTHER ORDER IS THE SAME GRANT, so the line is canonical. Without this a
    // reordered list in kern.toml would read as a different box and every reuse would be refused.
    std::fs::write(
        &toml,
        "[[vgpio]]\nname = \"t\"\nbackend = \"host\"\nextra = [\"/dev/zero\", \"/dev/null\"]\n",
    )
    .expect("write");
    assert_eq!(
        show("vgpio:t"),
        two,
        "reordering a grant list must not change the output"
    );

    // A disk's size is part of what the box is given.
    std::fs::write(
        &toml,
        "[[vdisk]]\nname = \"s\"\nbackend = \"ram\"\nsize = \"64m\"\n",
    )
    .expect("w");
    let small = show("vdisk:s");
    std::fs::write(
        &toml,
        "[[vdisk]]\nname = \"s\"\nbackend = \"ram\"\nsize = \"8g\"\n",
    )
    .expect("w");
    let big = show("vdisk:s");
    assert!(line(&small, "vdisks").contains("size=67108864"), "{small}");
    assert!(line(&big, "vdisks").contains("size=8589934592"), "{big}");

    let _ = std::fs::remove_dir_all(&home);
}

/// `--show-config` is a DRY RUN of the real decision, so it must not disagree with the box it
/// describes. It reported `uid_range: false` for every `--image` box while the box itself mapped a
/// range, because the per-image rule was written once in the run path and not at all in the dry run.
/// The provenance is asserted too: a default kern chose is not the same thing as a request, and a
/// caller deciding whether to opt out needs to tell them apart from the output alone.
#[test]
fn show_config_reports_the_uid_range_the_box_will_actually_get() {
    let field = |args: &[&str], key: &str| -> String {
        let out = kern()
            .args(args)
            .arg("--show-config")
            .output()
            .expect("run kern");
        assert!(out.status.success(), "--show-config should succeed");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}: ")))
            .unwrap_or_else(|| panic!("no `{key}` line for {args:?}"))
            .trim()
            .to_string()
    };

    // An image box gets the range even though nothing on the command line asked for one.
    let img = ["box", "t", "--image", "alpine"];
    assert_eq!(field(&img, "uid_range"), "true");
    assert_eq!(field(&img, "uid_range_source"), "image-default");

    // Asking explicitly is reported as a request, so it is distinguishable from the default.
    let asked = ["box", "t", "--image", "alpine", "--uid-range"];
    assert_eq!(field(&asked, "uid_range"), "true");
    assert_eq!(field(&asked, "uid_range_source"), "request");

    // The opt-out is reachable from the hot path and is reported honestly.
    let off = ["box", "t", "--image", "alpine", "--no-uid-range"];
    assert_eq!(field(&off, "uid_range"), "false");
    assert_eq!(field(&off, "uid_range_source"), "-");

    // A rootfs box is untouched by the image default: it keeps the tighter single-uid map.
    let rootfs = ["box", "t", "--rootfs", "/tmp"];
    assert_eq!(field(&rootfs, "uid_range"), "false");
    assert_eq!(field(&rootfs, "uid_range_source"), "-");

    // DROPPING `ALL` DROPS THE DEFAULT WITH IT, because the capability the range serves is already
    // refused: measured inside a box, `chown` to another uid fails under `--cap-drop ALL` whether
    // the range is mapped or not. Worth 937 us of the 3956 on this path. The dry run has to say so,
    // or a caller reading it would opt out of something they no longer have.
    // ⛔ AND THE ANSWER DEPENDS ON THIS CALLER'S GROUPS, which is why the two constants that stood
    // here were wrong from 08:40 on 2026-11-12, when `range_buys_nothing_for` gained its
    // `inherits_groups` term: dropping the range also drops the box's ability to CLEAR the
    // supplementary groups it inherited, so the range is kept whenever there are any. On the host
    // this was found on the caller carries 14 groups and the field reads `true`; on a user with
    // none it reads `false`. A constant here asserts one host and fails every other one, and it
    // stayed red for seven hours because the only target run all day was `--bin kern`: an
    // integration target nobody runs is not a green.
    let primary = String::from_utf8(
        std::process::Command::new("id")
            .arg("-g")
            .output()
            .expect("id -g")
            .stdout,
    )
    .expect("utf8");
    let all = String::from_utf8(
        std::process::Command::new("id")
            .arg("-G")
            .output()
            .expect("id -G")
            .stdout,
    )
    .expect("utf8");
    let inherits_groups = all
        .split_whitespace()
        .any(|g| g != primary.trim() && !g.is_empty());

    let dropped = ["box", "t", "--image", "alpine", "--cap-drop", "ALL"];
    let want = if inherits_groups { "true" } else { "false" };
    assert_eq!(
        field(&dropped, "uid_range"),
        want,
        "with {} supplementary group(s) the range must be {want}",
        all.split_whitespace().count()
    );
    // THE SOURCE NAMES THE ORIGIN, NOT THE SURVIVAL. Measured: with the range kept it still reads
    // `image-default`, because that is where it came from; the groups are why the `--cap-drop ALL`
    // did not take it away. The two are different questions and this field answers the first, so
    // a reader who wants the second reads the groups. A fourth value here would be a vocabulary
    // change for whoever parses this output, which is not a decision to make from a test.
    assert_eq!(
        field(&dropped, "uid_range_source"),
        if inherits_groups {
            "image-default"
        } else {
            "-"
        },
        "the source names where the range came from"
    );

    // `all` is the same flag: the comparison is case-insensitive, as it is where the profile below
    // promotes itself. `CAP_ALL` is NOT tested, because `caps::resolve` refuses that spelling by
    // name, which is why the rule does not strip the prefix.
    // THE SAME HOST CONDITION AS ABOVE: what this row pins is that the spelling does not matter,
    // so it compares `all` against `ALL` rather than against a constant that only holds for a
    // caller with no supplementary groups.
    let lower = ["box", "t", "--image", "alpine", "--cap-drop", "all"];
    assert_eq!(
        field(&lower, "uid_range"),
        field(&dropped, "uid_range"),
        "the lower-case spelling must decide exactly as the upper-case one did"
    );

    // ANY `--cap-add` PUTS IT BACK, and this is the case that decides the rule rather than
    // illustrating it: measured, `--cap-drop ALL --cap-add CHOWN` chowns successfully WITH the range
    // and fails without it. A capability handed back can use the range, so any add at all cancels
    // the skip - the conservative reading, since being wrong here is a silent failure in an
    // entrypoint while being conservative costs under a millisecond.
    let added = [
        "box",
        "t",
        "--image",
        "alpine",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "CHOWN",
    ];
    assert_eq!(field(&added, "uid_range"), "true");
    assert_eq!(field(&added, "uid_range_source"), "image-default");

    // A NARROWER DROP IS NOT `ALL`. Dropping one capability leaves the rest, so the range still
    // works and the default stands.
    let narrow = ["box", "t", "--image", "alpine", "--cap-drop", "NET_ADMIN"];
    assert_eq!(field(&narrow, "uid_range"), "true");

    // AN EXPLICIT REQUEST OUTRANKS THE SKIP, in both of its spellings. These are the caller asking
    // in as many words, and the skip is only ever a default being dropped.
    let asked_anyway = [
        "box",
        "t",
        "--image",
        "alpine",
        "--cap-drop",
        "ALL",
        "--uid-range",
    ];
    assert_eq!(field(&asked_anyway, "uid_range"), "true");
    assert_eq!(field(&asked_anyway, "uid_range_source"), "request");
    let as_user = [
        "box",
        "t",
        "--image",
        "alpine",
        "--cap-drop",
        "ALL",
        "--user",
        "5000",
    ];
    assert_eq!(field(&as_user, "uid_range"), "true");

    // THE PROFILE AND THE FLAG ARE PINNED TOGETHER. `--security-profile=untrusted` promotes itself
    // to `cap-drop ALL` inside `start`, and the rule spells that promotion out a second time because
    // it runs before it. If the profile ever stopped implying the drop, this is what would catch it:
    // the two must answer identically, including when an add cancels them.
    let profile = [
        "box",
        "t",
        "--image",
        "alpine",
        "--security-profile",
        "untrusted",
    ];
    // THE FIRST ROW IS THE POINT and it is host-independent: the profile must decide exactly as the
    // flag does. The second row used to repeat it as a constant, which is the same host assumption
    // the rows above carried, so it says what the flag said instead.
    assert_eq!(field(&profile, "uid_range"), field(&dropped, "uid_range"));
    let profile_added = [
        "box",
        "t",
        "--image",
        "alpine",
        "--security-profile",
        "untrusted",
        "--cap-add",
        "CHOWN",
    ];
    assert_eq!(field(&profile_added, "uid_range"), "true");
}

/// `kern box` killed by its own cap must say why, DETERMINISTICALLY.
///
/// TWO DEFECTS SIT UNDER THIS. The first: the message only ever existed on the systemd-scope path, so a
/// host with no systemd printed nothing. The second, found when the first was fixed and it still
/// printed nothing: `apply_limits` put the SUPERVISOR inside the box's cgroup, which carries
/// `memory.oom.group = 1`, so the kernel killed the reporter along with the box. Measured on WSL2: with
/// a workload exiting 7 the reporting branch was reached, with the OOM it never was.
///
/// The supervisor now sits in a sibling leaf and the workload joins the capped cgroup itself, and the
/// verdict is latched right after the reap, while the box's own cgroup still exists: reading it later
/// finds the directory already removed by the guard, which was a third measured miss.
///
/// WHAT THIS TEST CANNOT DO, stated rather than left to be discovered: on a host WITH systemd it does
/// not catch the supervisor-placement defect. `prepare_delegated_scope` already moves the supervisor
/// out of the box's cgroup on the scope path, so putting it back inside `apply_limits` leaves this
/// green here. Verified by doing exactly that. The defect is only visible where there is no scope, so
/// this assertion is a guard against the message disappearing, and the placement itself was measured
/// on WSL2 by hand.
#[test]
fn a_box_killed_by_its_cap_says_why() {
    let probe = kern()
        .args(["box", "captest-probe", "--image", "alpine", "--memory", "128m", "--",
               "/bin/sh", "-c",
               "cat /sys/fs/cgroup$(awk -F: '/^0::/{print $3}' /proc/self/cgroup)/memory.max 2>/dev/null"])
        .output()
        .expect("run kern");
    let cap = String::from_utf8_lossy(&probe.stdout).trim().to_string();
    if cap.is_empty() || cap == "max" {
        eprintln!("SKIP: a box gets no memory cap here (memory.max = {cap:?}), so none can fire");
        return;
    }
    let out = kern()
        .args([
            "box",
            "captest-oom",
            "--image",
            "python:3.12-slim",
            "--memory",
            "128m",
            "--",
            "python3",
            "-c",
            "bytearray(400*1024*1024)",
        ])
        .output()
        .expect("run kern");
    if out.status.code() != Some(137) {
        eprintln!(
            "SKIP: the box was not SIGKILLed here (exit {:?})",
            out.status.code()
        );
        return;
    }
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("OOM killer"),
        "exit 137 with nothing said about why: {err:?}"
    );
    assert!(
        err.contains("memory cap"),
        "the message must name the cap: {err:?}"
    );
}

/// A box's ephemeral upper is mounted `volatile` (no sync at unmount), a kept box's persistent one is
/// not, and neither is a box that restarts in place (it mounts its upper again, which a volatile mount
/// refuses). MEASURED before the second half: a `--keep` box was mounted volatile, because the check
/// read the `--overlay-upper` flag and `--keep` computes its layer after the flags. A crash would then
/// lose a kept box's writes without the sync its layer is owed.
#[test]
fn only_an_ephemeral_upper_is_mounted_volatile() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why}");
        return;
    }
    // The root's mount OPTIONS, one per entry: a match on the line alone would find the word in
    // a path (the box's name is in its upperdir).
    let root_opts = |args: &[&str]| -> Vec<String> {
        let out = kern().args(args).output().expect("run kern");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some("/"))
            .and_then(|l| l.split_whitespace().nth(3))
            .unwrap_or_default()
            .split(',')
            .map(str::to_string)
            .collect()
    };
    // `volatile` as the option was asked, `fsync=volatile` as a newer kernel reports it (7.0 here).
    let volatile = |o: &[String]| o.iter().any(|x| x == "volatile" || x == "fsync=volatile");
    let ephemeral = root_opts(&["run", "--rm", "alpine:latest", "cat", "/proc/mounts"]);
    if !volatile(&ephemeral) {
        eprintln!("SKIP: this kernel mounts no volatile overlay (before 5.10?): {ephemeral:?}");
        return;
    }
    let name = format!("volatile-kept-{}", std::process::id());
    let kept = root_opts(&[
        "run",
        "--rm",
        "--keep",
        "--name",
        &name,
        "alpine:latest",
        "cat",
        "/proc/mounts",
    ]);
    let _ = kern().args(["rm", "-f", &name]).output();
    assert!(
        !volatile(&kept),
        "a kept box's layer was mounted volatile: {kept:?}"
    );
    let name = format!("volatile-restart-{}", std::process::id());
    let restarting = root_opts(&[
        "run",
        "--name",
        &name,
        "--restart",
        "on-failure",
        "alpine:latest",
        "cat",
        "/proc/mounts",
    ]);
    let _ = kern().args(["rm", "-f", &name]).output();
    assert!(
        !volatile(&restarting),
        "a box that restarts in place was mounted volatile: {restarting:?}"
    );
}

/// Did this host refuse to BUILD a box at all, as opposed to running one and disagreeing with us?
///
/// THE DISTINCTION IS THE WHOLE POINT, and getting it wrong has cost this project in both directions.
/// A test that skips whenever its expectation is unmet is a permanent no-op (the test below used to be
/// one). A test that asserts unconditionally reports the developer's machine: the GitHub runner allows
/// the user namespace and refuses its rootless uid map (Ubuntu 23.10+ ships
/// `kernel.apparmor_restrict_unprivileged_userns=1`), so NO box starts there and a hard assertion about
/// a box's exit code fails for a reason that has nothing to do with what is being tested. Measured: CI
/// red on x86 and aarch64 within minutes of the unconditional version.
///
/// So the skip keys on kern's OWN setup diagnostic, which is printed by the parent before any box
/// exists, and never on the value under test.
fn host_cannot_build_a_box(stderr: &str) -> bool {
    stderr.contains("unprivileged user namespaces are restricted")
        || stderr.contains("unprivileged user namespaces are unavailable")
        || stderr.contains("sandbox setup failed")
        || stderr.contains("the box could not be BUILT")
        // kern's own fail-closed `exec` refusal, the same marker `sandbox_run.rs` folds into its
        // guard: a host that runs kern outside the cgroup tree it delegates cannot put an exec in a
        // box, and a test of what an exec does there measures the host (reported on WSL2 with no
        // user manager reachable: three exec tests failed on 126 while their siblings skipped).
        || stderr.contains("could not be placed in the box's cgroup")
}

/// `Some(why)` when this host cannot start a box at all, asked ONCE by starting one, and read through
/// [`host_cannot_build_a_box`], so a box that starts and misbehaves still fails its test. The GitHub
/// runner allows the user namespace and refuses its uid map: eleven tests written without this failed
/// there instead of skipping (CI, 17/11), unseen until then because `cargo test` stops at the first
/// failing test binary.
fn no_box_here() -> Option<String> {
    static PROBE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    PROBE
        .get_or_init(|| {
            let out = kern()
                .args(["box", "--rm", "--image", "alpine:latest", "--", "true"])
                .output()
                .ok()?;
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            (!out.status.success() && host_cannot_build_a_box(&said)).then_some(said)
        })
        .clone()
}

/// `Some(why)` when this host cannot `kern exec` into the box `name` at all, so a test of what an
/// exec does would measure the host. One `true` run, read through [`host_cannot_build_a_box`].
fn exec_refused_here(name: &str) -> Option<String> {
    let probe = kern()
        .args(["exec", name, "--", "true"])
        .output()
        .expect("run kern exec");
    let said = String::from_utf8_lossy(&probe.stderr).into_owned();
    (!probe.status.success() && host_cannot_build_a_box(&said)).then_some(said)
}

/// The guard above, against the message the runner ACTUALLY produced.
///
/// The fixture is copied verbatim from the failing x86 job (run 34689720520), because a guard written
/// from memory of what the runner says is a guard that stops matching the day the wording moves, and
/// the failure mode is silent: the test stops skipping and starts asserting on a host that cannot
/// answer. The positive control is the other half: an ordinary box failure must NOT be read as a host
/// that cannot build one, or every real defect would skip itself.
#[test]
fn the_host_capability_guard_matches_what_the_runner_prints() {
    let from_ci = "kern: sandbox setup failed: unprivileged user namespaces are restricted here - \
                   this host allows the namespace and refuses its rootless uid map (Ubuntu 23.10+ \
                   ships kernel.apparmor_restrict_unprivileged_userns=1), so no box can start. \
                   `kern doctor` prints the AppArmor profile to install\nhint: the box could not be \
                   BUILT, which is a host capability rather than a wrong command";
    assert!(host_cannot_build_a_box(from_ci));
    // kern's exec refusal on a host outside its delegated cgroup tree, verbatim from `real.rs`.
    assert!(host_cannot_build_a_box(
        "kern: exec: refusing: the command could not be placed in the box's cgroup, so it would \
         run outside its --memory/--pids caps."
    ));
    // POSITIVE CONTROL: the failures a test is SUPPOSED to catch must not be mistaken for a host that
    // cannot run one.
    assert!(!host_cannot_build_a_box(""));
    assert!(!host_cannot_build_a_box(
        "kern: the workload was killed by the kernel's OOM killer against this box's own memory cap."
    ));
    assert!(!host_cannot_build_a_box(
        "kern: cannot start '/x/bad.bin' in box: Exec format error (os error 8)"
    ));
}

/// The other half, on the box path: a 137 that is not the cap must not be blamed on it. A version that
/// latched unconditionally, or printed on every 137, would pass the test above and fail this one.
///
/// IT USED TO SKIP ON EVERY HOST, which is a green that guards nothing. The workload was
/// `sh -c "kill -9 $$"`, and the box's shell is pid 1 of its own pid namespace: the kernel does not
/// deliver an unhandled SIGKILL to a namespace's init from inside it, so the shell survived and exited 0
/// and the assertion below was never reached. Measured: a process with no pid namespace of its own
/// exits 137 there, `kern box` exits 0.
///
/// A workload CHOOSING exit 137 reaches the same branch (kern only sees the code) and is the sharper
/// case anyway: 137 without a signal behind it is exactly the ambiguity the message must not guess at.
#[test]
fn a_box_that_exits_137_without_an_oom_is_not_blamed_on_the_cap() {
    let out = kern()
        .args([
            "box",
            "captest-kill",
            "--image",
            "alpine",
            "--memory",
            "128m",
            "--",
            "/bin/sh",
            "-c",
            "exit 137",
        ])
        .output()
        .expect("run kern");
    let err = String::from_utf8_lossy(&out.stderr);
    if host_cannot_build_a_box(&err) {
        eprintln!("SKIP: this host cannot build a box, so it has no 137 to explain ({err})");
        return;
    }
    assert_eq!(
        out.status.code(),
        Some(137),
        "the box did not propagate the chosen exit code; stderr: {err:?}"
    );
    assert!(
        !err.contains("OOM killer"),
        "an exit 137 with no OOM behind it was blamed on the cap: {err:?}"
    );
}

/// Run `kern box` with a pipe on `KERN_STARTED_FD` and return `(exit code, the bytes it wrote)`.
///
/// The pipe is made with `libc::pipe` rather than `std::process::Command`'s own plumbing because kern
/// takes the fd NUMBER from the environment: a descriptor created without `O_CLOEXEC` is inherited with
/// its number intact, so no `pre_exec` is needed. The parent closes the write end before reading, or the
/// read would never see EOF and this test would hang instead of failing.
fn started_bytes(args: &[&str]) -> (Option<i32>, Vec<u8>) {
    let (code, sig, _) = started_bytes_and_stderr(args);
    (code, sig)
}

/// [`started_bytes`], and what kern said on stderr, from ONE run.
fn started_bytes_and_stderr(args: &[&str]) -> (Option<i32>, Vec<u8>, String) {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe");
    let (r, w) = (fds[0], fds[1]);
    let child = kern()
        .args(args)
        .env("KERN_STARTED_FD", w.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn kern");
    assert_eq!(unsafe { libc::close(w) }, 0, "close the parent's write end");
    let mut got = Vec::new();
    let mut buf = [0u8; 8];
    loop {
        let n = unsafe { libc::read(r, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        got.extend_from_slice(&buf[..n as usize]);
    }
    unsafe { libc::close(r) };
    let out = child.wait_with_output().expect("wait for kern");
    (
        out.status.code(),
        got,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The `KERN_STARTED_FD` signal is FOUR bytes: the OOM verdict is the third, the workload's SIGNAL the
/// fourth.
///
/// WHY THE THIRD BYTE EXISTS. An SDK had only the exit code and the enforcement byte, and 137 plus "the
/// cap was enforced" is also what `kern stop` of a capped box looks like. Measured through the Python
/// binding: stopping a box during a cell was reported as `fault.type == "oom"`, which sends an agent to
/// retry with more memory a kill that had nothing to do with memory. kern already knows the answer - it
/// reads the box's own `memory.events` for the stderr sentence - and this puts that same observation on
/// a channel the workload cannot write, where stderr is a stream the workload shares.
///
/// WHY THE FOURTH BYTE, and two later passes found it from opposite directions: kern propagates the
/// workload's status as `128 + N`, so a workload the kernel SIGKILLed and one that called `exit(137)` are
/// BOTH a normal exit 137 of kern. MEASURED through the Python binding: `sys.exit(137)` was reported
/// `fault = killed` (an external kill that never happened) and `sys.exit(159)` was reported
/// `escape_blocked`, a security event a cell could fabricate in one line. The code is the right thing to
/// propagate and the wrong thing to classify from.
///
/// THE DISCRIMINATOR IS THE PAIR, not either run alone: a byte that were always 1 would pass the OOM
/// half, and one that were always 0 would pass the external-kill half. Both exit 137.
#[test]
fn the_started_signal_carries_the_oom_verdict_and_the_workload_signal() {
    let (code, sig) = started_bytes(&[
        "box",
        "sigtest-ok",
        "--image",
        "alpine",
        "--memory",
        "128m",
        "--",
        "/bin/true",
    ]);
    if code != Some(0) || sig.len() < 3 {
        eprintln!(
            "SKIP: no box with a started signal here (exit {code:?}, {} bytes)",
            sig.len()
        );
        return;
    }
    assert_eq!(
        sig[0], 1,
        "byte 0 must stay the unchanged `box started` signal: {sig:?}"
    );
    assert_eq!(
        sig[2], 0,
        "a box that exited cleanly was reported OOM-killed: {sig:?}"
    );
    let enforced = sig[1] == 1;

    // A 137 THAT IS NOT AN OOM, and it is a workload CHOOSING that exit code rather than a signal:
    // `kill -9 $$` cannot be used here, because the box's shell is pid 1 of its own pid namespace and
    // the kernel does not deliver an unhandled SIGKILL to a namespace's init from inside it - measured,
    // the shell survives and exits 0, which is also why the neighbouring test above only ever SKIPS.
    // A chosen 137 is the sharper case anyway: it is exactly the ambiguity the byte exists to remove.
    let (code, sig) = started_bytes(&[
        "box",
        "sigtest-kill",
        "--image",
        "alpine",
        "--memory",
        "128m",
        "--",
        "/bin/sh",
        "-c",
        "exit 137",
    ]);
    assert_eq!(
        code,
        Some(137),
        "the box did not propagate the chosen exit code"
    );
    assert_eq!(
        sig.len(),
        4,
        "a started box must write all four bytes: {sig:?}"
    );
    assert_eq!(
        sig[2], 0,
        "an exit 137 with no OOM behind it was reported as an OOM: {sig:?}"
    );
    // THE ONE A LATER PASS FOUND: the same exit code as the OOM below, and nothing signalled this
    // workload. Without this byte a cell could fabricate `fault = killed` with one `exit 137`.
    assert_eq!(
        sig[3], 0,
        "a workload that CHOSE exit 137 was reported as killed by a signal: {sig:?}"
    );

    if !enforced {
        eprintln!(
            "SKIP: the cap is not enforced here (byte 1 = {}), so no OOM can fire",
            sig[1]
        );
        return;
    }
    let (code, sig) = started_bytes(&[
        "box",
        "sigtest-oom",
        "--image",
        "python:3.12-slim",
        "--memory",
        "128m",
        "--",
        "python3",
        "-c",
        "bytearray(400*1024*1024)",
    ]);
    if code != Some(137) {
        eprintln!("SKIP: the box was not SIGKILLed here (exit {code:?})");
        return;
    }
    assert_eq!(
        sig.len(),
        4,
        "a started box must write all four bytes: {sig:?}"
    );
    assert_eq!(
        sig[2], 1,
        "a box taken by the OOM killer against its own cap reported no OOM: {sig:?}"
    );
    // The pair that makes the fourth byte load-bearing: the SAME exit 137 as the chosen one above, with
    // a signal behind it this time.
    assert_eq!(
        sig[3], 9,
        "a workload the kernel SIGKILLed must be reported as signalled, or it cannot be told from one \
         that chose 137: {sig:?}"
    );
}

/// `kern exec` puts the OOM verdict on `KERN_STARTED_FD` too, for a command the OOM killer ended.
///
/// A `kern box` OOM is per process since 22/11 (`memory.oom.group=0`, as Docker): the command over
/// the cap dies and the box goes on, and the verdict is read from the box's own `oom_kill` counter.
/// With `--oom-group` (every SDK sandbox) the OOM takes the whole box and the command with it. The exec path attributed that kill and printed a sentence, but wrote nothing to the caller's
/// descriptor, so an SDK could only read the 137: MEASURED, a resident sandbox reported
/// `bytearray(400 << 20)` under a 128 MiB cap as `killed`, where a fresh box says `oom`.
///
/// The control comes FIRST, because the OOM takes the box with it: an exec that CHOOSES exit 137 must
/// read as an exit with no signal and no OOM, or every 137 would be a kill.
#[test]
fn an_exec_killed_with_its_box_by_the_oom_killer_says_so_on_the_started_signal() {
    let name = format!("execoom-{}", std::process::id());
    let up = kern()
        .args([
            "box",
            &name,
            "-d",
            "--init",
            "--memory",
            "128m",
            "--image",
            "python:3.12-slim",
            "--",
            "sleep",
            "120",
        ])
        .output()
        .expect("run kern");
    if !up.status.success() {
        eprintln!(
            "SKIP: no detached box here: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    if let Some(why) = exec_refused_here(&name) {
        let _ = kern().args(["stop", &name]).output();
        eprintln!("SKIP: this host cannot exec into a box: {why}");
        return;
    }
    let (code, sig) = started_bytes(&["exec", &name, "--", "sh", "-c", "exit 137"]);
    assert_eq!(
        code,
        Some(137),
        "the exec did not propagate the chosen code"
    );
    assert_eq!(
        sig,
        vec![1, 0, 0, 0],
        "an exec that CHOSE exit 137 must read as ran, no OOM, no signal"
    );
    let (code, sig) = started_bytes(&[
        "exec",
        &name,
        "--",
        "python3",
        "-c",
        "bytearray(400*1024*1024)",
    ]);
    let _ = kern().args(["stop", &name]).output();
    if code != Some(137) {
        eprintln!("SKIP: the exec was not SIGKILLed here (exit {code:?}): the cap is not enforced");
        return;
    }
    assert_eq!(
        sig,
        vec![1, 0, 1, 9],
        "an exec killed with its box by the OOM killer must say so, in `kern box`'s byte order"
    );
}

/// A `kern exec` that REFUSES writes nothing on the started signal, because nothing started.
///
/// The refusal is the child's `_exit(126)` before it runs the command (here: a box already at its
/// `--pids-limit`, where the exec could only run outside the box's caps). To the parent that is the same
/// wait status as a command that ran and exited 126, and the CLI wrote `[1, 0, 0, 0]` for it. MEASURED
/// from an ssh session, where every exec refuses: an SDK reported the sandbox's refusal as the code's
/// own exit 126 with no fault. The control, an exec that runs, is the chosen-137 case above.
#[test]
fn an_exec_that_refuses_writes_nothing_on_the_started_signal() {
    let name = format!("execrefuse-{}", std::process::id());
    let up = kern()
        .args([
            "box",
            &name,
            "-d",
            "--pids-limit",
            "2",
            "--image",
            "alpine:latest",
            "--",
            "sh",
            "-c",
            "sleep 120 & wait",
        ])
        .output()
        .expect("run kern");
    if !up.status.success() {
        eprintln!(
            "SKIP: no detached box here: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    let (code, sig) = started_bytes(&["exec", &name, "--", "true"]);
    let _ = kern().args(["stop", &name]).output();
    if code != Some(126) {
        eprintln!("SKIP: this host did not refuse the exec at the pids limit (exit {code:?})");
        return;
    }
    assert!(
        sig.is_empty(),
        "a refused exec wrote {sig:?} on KERN_STARTED_FD: an SDK reads that as a command that ran"
    );
}

/// **`kern exec -u <user>` runs as that account of the BOX, resolved from the box's CURRENT files, and
/// never from the host's.**
///
/// Five things, on one box with a uid range:
///
/// - an account created INSIDE the box after it started (`adduser`) is found, with its uid, its
///   passwd group and its passwd home, because `docker exec --user` resolves against the
///   container's files as they are now;
/// - without `-u` the command is still box root, so the flag added a way out and changed no default;
/// - an unknown name is refused before anything runs: nothing on `KERN_STARTED_FD`, which an SDK
///   would read as a command that ran;
/// - a box that points its `/etc/passwd` at an absolute HOST path, where the host has a file
///   defining the name, gets a refusal: the link resolves inside the box, where nothing is there;
/// - a FIFO at `/etc/passwd` answers at once instead of waiting for a writer the box controls.
#[test]
fn exec_user_resolves_the_box_account_and_never_a_host_file() {
    let name = format!("execuser-{}", std::process::id());
    let up = kern()
        .args([
            "box",
            &name,
            "-d",
            "--image",
            "alpine:latest",
            "--",
            "sleep",
            "120",
        ])
        .output()
        .expect("run kern");
    if !up.status.success() {
        eprintln!(
            "SKIP: no detached box here: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    let exec = |args: &[&str]| {
        let mut argv = vec!["exec", name.as_str()];
        argv.extend_from_slice(args);
        kern().args(&argv).output().expect("run kern exec")
    };
    let text = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).trim().to_string();
    let map = exec(&["--", "cat", "/proc/self/uid_map"]);
    if text(&map).lines().count() < 2 {
        let _ = kern().args(["stop", &name]).output();
        eprintln!("SKIP: this host gives a box no uid range: {}", text(&map));
        return;
    }
    let made = exec(&[
        "--",
        "adduser",
        "-D",
        "-u",
        "4321",
        "-h",
        "/home/late",
        "late",
    ]);
    assert!(made.status.success(), "adduser in the box: {made:?}");
    // A group OUTSIDE the range (gid 70000 past a 65536-id map) and one inside it. `setgroups`
    // refuses a whole list for one unmapped gid, so `-u late` must get the mapped one and no warning.
    let grouped = exec(&[
        "--",
        "sh",
        "-c",
        "addgroup -g 70000 far && addgroup -g 4400 near && addgroup late far && addgroup late near",
    ]);
    assert!(grouped.status.success(), "addgroup in the box: {grouped:?}");
    let groups = exec(&["-u", "late", "--", "id", "-G"]);

    let late = exec(&[
        "-u",
        "late",
        "--",
        "sh",
        "-c",
        "echo $(id -u) $(id -g) $HOME",
    ]);
    let root = exec(&["--", "id", "-u"]);
    let (code, sig, ghost_said) =
        started_bytes_and_stderr(&["exec", &name, "-u", "ghost", "--", "true"]);

    // A HOST file that defines `victim`, at a path the box does not have.
    let host_file = std::env::temp_dir().join(format!("kern-hostonly-{}", std::process::id()));
    std::fs::write(&host_file, "victim:x:4242:4242::/:/bin/sh\n").expect("write the host file");
    let host_path = host_file.to_string_lossy().into_owned();
    let linked = exec(&["--", "sh", "-c", &format!("ln -sf {host_path} /etc/passwd")]);
    let victim = exec(&["-u", "victim", "--", "id", "-u"]);
    let fifo = exec(&["--", "sh", "-c", "rm -f /etc/passwd && mkfifo /etc/passwd"]);
    // WITH A DEADLINE, so a read that blocks turns this red instead of hanging the suite. MEASURED with
    // the non-blocking open taken out: the exec waited on the FIFO until the run was killed.
    let mut held = kern()
        .args(["exec", &name, "-u", "late", "--", "true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn kern exec");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let blocked = loop {
        match held.try_wait().expect("wait for kern exec") {
            Some(status) => break Some(status),
            None if std::time::Instant::now() >= deadline => {
                let _ = held.kill();
                let _ = held.wait();
                break None;
            }
            None => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    };
    let _ = kern().args(["stop", &name]).output();
    let _ = std::fs::remove_file(&host_file);

    assert!(late.status.success(), "exec -u late: {late:?}");
    assert_eq!(text(&late), "4321 4321 /home/late", "exec -u late");
    let ids: Vec<&str> = std::str::from_utf8(&groups.stdout)
        .unwrap_or("")
        .split_whitespace()
        .collect();
    assert!(
        ids.contains(&"4400") && !ids.contains(&"70000"),
        "exec -u late groups: {ids:?}"
    );
    let said = String::from_utf8_lossy(&groups.stderr);
    assert!(
        !said.contains("could not give the workload the group"),
        "one unmapped gid cost the mapped ones: {said}"
    );
    assert_eq!(text(&root), "0", "exec without -u must stay box root");
    assert_eq!(
        code,
        Some(1),
        "an unknown user is kern's refusal, not the command's exit"
    );
    assert!(
        sig.is_empty(),
        "a refused -u wrote {sig:?} on KERN_STARTED_FD: an SDK reads that as a command that ran"
    );
    assert!(
        ghost_said.contains("no user 'ghost'"),
        "the refusal names the user: {ghost_said}"
    );
    assert!(linked.status.success(), "ln in the box: {linked:?}");
    assert!(
        !victim.status.success(),
        "exec -u victim resolved through a HOST file: {}",
        text(&victim)
    );
    let said = String::from_utf8_lossy(&victim.stderr);
    assert!(said.contains("no user 'victim'"), "{said}");
    assert!(fifo.status.success(), "mkfifo in the box: {fifo:?}");
    let Some(status) = blocked else {
        panic!("a FIFO at /etc/passwd held exec -u past 10 s: the read waits for a writer");
    };
    assert!(
        !status.success(),
        "a FIFO is no passwd, so `late` cannot resolve: {status:?}"
    );
}

/// **`kern exec -u` works in a box that dropped every capability, and the command keeps none.**
///
/// The exec child used to reapply the box's capability drop in one step BEFORE switching identity.
/// Under `--cap-drop ALL` that took `CAP_SETUID` and `CAP_SETGID` with it, and the switch failed
/// closed: MEASURED, `kern exec -u nobody` into a `--cap-drop ALL --user nobody` box answered "could
/// not drop to the box's own user", exit 126. That is the SDK's own posture for a non-root `user=`
/// with `persist=True`, and `kern compose exec` of a `cap_drop: [ALL]` service with a `user:`.
/// The other half is the boundary: after the switch, every capability set is empty.
#[test]
fn exec_user_works_under_cap_drop_all_and_keeps_no_capability() {
    let name = format!("execcapall-{}", std::process::id());
    let up = kern()
        .args([
            "box",
            &name,
            "-d",
            "--image",
            "alpine:latest",
            "--cap-drop",
            "ALL",
            "--user",
            "nobody",
            "--",
            "sleep",
            "120",
        ])
        .output()
        .expect("run kern");
    if !up.status.success() {
        eprintln!(
            "SKIP: no detached box here: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    if let Some(why) = exec_refused_here(&name) {
        let _ = kern().args(["stop", &name]).output();
        eprintln!("SKIP: this host cannot exec into a box: {why}");
        return;
    }
    let out = kern()
        .args([
            "exec",
            &name,
            "-u",
            "nobody",
            "--",
            "sh",
            "-c",
            "id -u; grep -E '^Cap(Inh|Prm|Eff|Bnd|Amb)' /proc/self/status",
        ])
        .output()
        .expect("run kern exec");
    let _ = kern().args(["stop", &name]).output();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "exec -u under --cap-drop ALL: {:?} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("65534"), "{text}");
    let sets: Vec<&str> = lines.collect();
    assert_eq!(sets.len(), 5, "{text}");
    for line in sets {
        assert!(
            line.ends_with("0000000000000000"),
            "a capability survived: {line}"
        );
    }
}

/// **On the single-uid map `kern exec -u` refuses an id the box does not have, by name, and box root
/// gets no warning about groups it could never hold.**
///
/// The map is the kernel's rule (an id outside every range cannot be set), read before the fork: the
/// child used to fail closed as "could not drop to the box's own user", exit 126, naming neither the
/// uid nor the map. A group the box's `/etc/group` does not have is refused by name too. And root on
/// that map: `setgroups` is denied there, root owns every mapped file, and both `kern box --user root`
/// and `kern exec -u root` used to print, on every run, that it "could not give the workload the
/// group(s) its image puts it in".
#[test]
fn exec_user_on_the_single_uid_map_refuses_by_name_and_root_hears_no_group_warning() {
    let name = format!("execsingle-{}", std::process::id());
    let up = kern()
        .args([
            "box",
            &name,
            "-d",
            "--image",
            "alpine:latest",
            "--no-uid-range",
            "--",
            "sleep",
            "120",
        ])
        .output()
        .expect("run kern");
    if !up.status.success() {
        eprintln!(
            "SKIP: no detached box here: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    if let Some(why) = exec_refused_here(&name) {
        let _ = kern().args(["stop", &name]).output();
        eprintln!("SKIP: this host cannot exec into a box: {why}");
        return;
    }
    let exec = |args: &[&str]| {
        let mut argv = vec!["exec", name.as_str()];
        argv.extend_from_slice(args);
        kern().args(&argv).output().expect("run kern exec")
    };
    let unmapped = exec(&["-u", "nobody", "--", "true"]);
    let no_group = exec(&["-u", "root:ghostgroup", "--", "true"]);
    let root = exec(&["-u", "root", "--", "id", "-u"]);
    let _ = kern().args(["stop", &name]).output();
    let boxed = kern()
        .args([
            "box",
            &format!("{name}-b"),
            "--image",
            "alpine:latest",
            "--no-uid-range",
            "--user",
            "root",
            "--",
            "true",
        ])
        .output()
        .expect("run kern box");

    let said = String::from_utf8_lossy(&unmapped.stderr);
    assert_eq!(unmapped.status.code(), Some(1), "{said}");
    assert!(said.contains("uid 65534 does not exist in box"), "{said}");
    assert!(said.contains("uid 0 alone"), "{said}");
    let said = String::from_utf8_lossy(&no_group.stderr);
    assert!(said.contains("no group 'ghostgroup'"), "{said}");
    assert!(root.status.success(), "{root:?}");
    assert_eq!(String::from_utf8_lossy(&root.stdout).trim(), "0");
    for (what, out) in [("exec -u root", &root), ("box --user root", &boxed)] {
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            !said.contains("could not give the workload the group"),
            "{what} warned about groups root on the single-uid map can never hold: {said}"
        );
    }
}

/// **A workload whose image group list is refused keeps NONE of kern's own groups.**
///
/// `setgroups` refuses a whole list for one gid outside the box's map, and the process then kept the
/// groups it inherited, which are the host user's as the box sees them. MEASURED on an image whose
/// user is in group 70000 (past a 65536-id range): `kern box --user late` ran as
/// `groups=65534(nobody) x13,0(root)`, the box's root group among them. The list is cleared now, and
/// the warning says the gid is outside the map instead of suggesting the `--uid-range` already in use.
#[test]
fn a_refused_group_list_leaves_the_workload_with_none_of_the_callers_groups() {
    let dir = std::env::temp_dir().join(format!("kern-grp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("context dir");
    std::fs::write(
        dir.join("Dockerfile"),
        "FROM alpine:latest\nRUN addgroup -g 70000 far && adduser -D -u 4321 late && addgroup late far\n",
    )
    .expect("Dockerfile");
    let tag = format!("kern-smoke-grp:{}", std::process::id());
    let built = kern()
        .args(["build", "-q", "-t", &tag, &dir.to_string_lossy()])
        .output()
        .expect("run kern build");
    let _ = std::fs::remove_dir_all(&dir);
    if !built.status.success() {
        eprintln!(
            "SKIP: no build here: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        return;
    }
    let out = kern()
        .args([
            "box",
            &format!("grp-{}", std::process::id()),
            "--image",
            &tag,
            "--user",
            "late",
            "--",
            "id",
            "-G",
        ])
        .output()
        .expect("run kern box");
    let _ = kern().args(["image", "rm", &tag]).output();
    let said = String::from_utf8_lossy(&out.stderr);
    if said.contains("cannot drop to the target") {
        eprintln!("SKIP: no uid range for this user: {said}");
        return;
    }
    assert!(out.status.success(), "{out:?}");
    let ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::to_string)
        .collect();
    assert_eq!(
        ids,
        vec!["4321".to_string()],
        "the workload kept groups that are not its own: {said}"
    );
    assert!(said.contains("outside this box's gid map"), "{said}");
}

/// **A fork failure must never be answered with the user-namespace and rootfs hint, whatever the
/// errno.**
///
/// That hint has now been wrong twice, for two different errnos, to two different later passes. The
/// first time it was EAGAIN under `RLIMIT_NPROC` and it got its own branch. The second was ENOMEM on
/// WSL2, deterministic, and the reader was again sent to two places that were both fine.
///
/// The argument was never about a particular errno: by the time any fork on this path runs, the user
/// namespace exists and the rootfs has been validated, or control would not have reached the fork.
/// So the rule is the CLASS, and this test is on the class. Enumerating errnos one test at a
/// time is how the third one gets found by a user instead.
///
/// Driven through the SAME real failure the EAGAIN test uses, an `RLIMIT_NPROC` of 1, because a hint
/// asserted against a constructed `Error` value proves the match arm and not the rendering: an errno
/// that reaches the formatter through something other than an `io::Error` loses the `(os error N)`
/// suffix and would revert the specific branch in silence. This one matches on the word `fork`,
/// which comes from kern's own message rather than from libc, so it survives that.
#[test]
fn no_fork_failure_is_ever_blamed_on_user_namespaces_or_the_rootfs() {
    use std::os::unix::process::CommandExt;
    let mut cmd = kern();
    cmd.args(["box", "forkhint", "--rootfs", "/tmp", "--", "/bin/true"]);
    // SAFETY: async-signal-safe between fork and exec. `setrlimit` is on the permitted list and
    // nothing here allocates or takes a lock.
    unsafe {
        cmd.pre_exec(|| {
            let r = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            if libc::setrlimit(libc::RLIMIT_NPROC, &r) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("skip: could not even spawn kern under RLIMIT_NPROC=1: {e}");
            return;
        }
    };
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    if !err.contains("fork") {
        eprintln!("skip: this host did not fail at a fork under RLIMIT_NPROC=1, so the branch under test was never reached: {err}");
        return;
    }
    if host_cannot_build_a_box(&err) {
        eprintln!("skip: this host cannot build a box, so the box's fork was never reached: {err}");
        return;
    }
    assert!(
        !err.contains("unprivileged user namespaces"),
        "a fork failure must not be blamed on user namespaces or the rootfs, which are both already \
         established by the time kern forks: {err}"
    );
    assert!(
        err.contains("hint:"),
        "and it must still carry SOME hint: removing the wrong one and leaving nothing would trade a \
         misleading pointer for no pointer at all: {err}"
    );
}

/// COMPOSE'S OWN VARIABLES COME FROM THE PROJECT `.env`, which is what Docker means by loading that
/// file "both for self-configuration and interpolation".
///
/// kern read `COMPOSE_PROFILES` from the process environment alone, so a project that ships its
/// profile selection in its `.env` - the ordinary way to ship one - had every profiled service
/// skipped, with a message telling the reader to set a variable their file already sets. MEASURED
/// on Sentry self-hosted, whose `.env` opens with `COMPOSE_PROFILES=feature-complete`: 28 of its 55
/// services were dropped.
///
/// The control is the same file with the line removed, which must still skip the service: without
/// it, this test would pass on a kern that ignores profiles altogether.
#[test]
fn compose_reads_its_own_variables_from_the_project_env_file() {
    let dir = std::env::temp_dir().join(format!("kern-it-profiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("docker-compose.yml");
    std::fs::write(
        &file,
        concat!(
            "services:\n",
            "  sempre:\n",
            "    image: alpine\n",
            "  opzionale:\n",
            "    image: alpine\n",
            "    profiles: [extra]\n",
        ),
    )
    .expect("write compose");

    let config = |env_body: &str| -> String {
        std::fs::write(dir.join(".env"), env_body).expect("write .env");
        let out = kern()
            .current_dir(&dir)
            // The variable must NOT be inherited from whoever runs the suite, or the control below
            // would be measuring the test runner's environment.
            .env_remove("COMPOSE_PROFILES")
            .env_remove("COMPOSE_PROJECT_NAME")
            .args(["compose", "-f", "docker-compose.yml", "config"])
            .output()
            .expect("run kern");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };

    let with_profiles = config("COMPOSE_PROFILES=extra\n");
    let without = config("# nessun profilo qui\n");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        with_profiles.contains("2 service(s)") && !with_profiles.contains("skipped - profile"),
        "a profile named in the project .env must activate its service:\n{with_profiles}"
    );
    assert!(
        without.contains("skipped - profile"),
        "the CONTROL failed: with no profile selected the service must still be skipped, or this \
         test would pass on a kern that ignores `profiles:` entirely:\n{without}"
    );
}

/// `config` PRINTS THE WIRING AS A FIELD, because a tool that counts must not read prose.
///
/// The wiring is announced on stderr in a sentence that also names the alternatives, and that is
/// right for a reader: the pod advisory recommends the bridge, in those words. It is wrong for
/// anything that counts. A census keyed on `"on a bridge"` therefore counted every POD stack as a
/// bridge and reported 60% bridge on a corpus that is 85% pod; it was caught only by a count that
/// refused to reconcile. Improving an advisory must not be able to move a number, so the decision
/// is also printed as one token that says nothing else.
///
/// Both values are asserted from ONE file plus a flag, so the test cannot pass by printing a
/// constant.
#[test]
fn compose_config_prints_the_wiring_as_a_field() {
    let dir = std::env::temp_dir().join(format!("kern-it-wiring-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(
        dir.join("docker-compose.yml"),
        concat!(
            "services:\n",
            "  a:\n",
            "    image: alpine\n",
            "  b:\n",
            "    image: alpine\n",
        ),
    )
    .expect("write compose");
    let field = |extra: &[&str], key: &str| -> String {
        let mut c = kern();
        c.current_dir(&dir)
            .args(["compose", "-f", "docker-compose.yml", "config"]);
        for a in extra {
            c.arg(a);
        }
        let out = c.output().expect("run kern");
        let want = format!("  {key}: ");
        String::from_utf8_lossy(&out.stderr)
            .lines()
            .find_map(|l| l.strip_prefix(&want).map(str::to_string))
            .unwrap_or_default()
    };
    let plain = field(&[], "wiring");
    let bridged = field(&["--bridge"], "wiring");
    let separated = field(&["--no-pod"], "wiring");
    let podded = field(&["--pod"], "wiring");
    // THE PROVENANCE, which is a second token so the first one can stay stable. `--bridge` and a
    // file that kern bridges by itself both print `bridge`, and only this line tells them apart:
    // one is a wiring the operator asked for, the other is the default for two or more services.
    let plain_src = field(&[], "wiring-source");
    let bridged_src = field(&["--bridge"], "wiring-source");
    let podded_src = field(&["--pod"], "wiring-source");
    // A SINGLE SERVICE KEEPS THE POD, and it is the control for the default: without it this test
    // would pass on a kern that has forgotten how to build a pod at all.
    std::fs::write(
        dir.join("one.yml"),
        concat!("services:\n", "  a:\n", "    image: alpine\n"),
    )
    .expect("write compose");
    let lone = kern()
        .current_dir(&dir)
        .args(["compose", "-f", "one.yml", "config"])
        .output()
        .expect("run kern");
    let lone_out = String::from_utf8_lossy(&lone.stderr).to_string();
    let lone_wiring = lone_out
        .lines()
        .find_map(|l| l.strip_prefix("  wiring: ").map(str::to_string))
        .unwrap_or_default();
    // A file that COLLIDES gets the bridge without anyone typing it.
    std::fs::write(
        dir.join("collide.yml"),
        concat!(
            "services:\n",
            "  a:\n",
            "    image: alpine\n",
            "    expose: [8080]\n",
            "  b:\n",
            "    image: alpine\n",
            "    expose: [8080]\n",
        ),
    )
    .expect("write compose");
    let auto = kern()
        .current_dir(&dir)
        .args(["compose", "-f", "collide.yml", "config"])
        .output()
        .expect("run kern");
    let auto_out = String::from_utf8_lossy(&auto.stderr).to_string();
    let line = |k: &str| -> String {
        let want = format!("  {k}: ");
        auto_out
            .lines()
            .find_map(|l| l.strip_prefix(&want).map(str::to_string))
            .unwrap_or_default()
    };
    let (auto_wiring, auto_src) = (line("wiring"), line("wiring-source"));
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        plain, "bridge",
        "two services get a namespace each by default, which is the arrangement Docker has"
    );
    assert_eq!(
        lone_wiring, "pod",
        "the CONTROL failed: one service has no peer to be separated from and keeps the pod, so \
         this test cannot pass on a kern that always answers `bridge`"
    );
    assert_eq!(bridged, "bridge", "--bridge is a namespace per service");
    assert_eq!(separated, "relay", "--no-pod reaches peers through relays");
    assert_eq!(
        podded, "pod",
        "--pod asks for the one shared namespace and gets it"
    );
    assert_eq!(plain_src, "auto", "nobody typed the bridge default");
    assert_eq!(bridged_src, "flag", "--bridge was typed");
    assert_eq!(podded_src, "flag", "--pod was typed");
    assert_eq!(
        (auto_wiring.as_str(), auto_src.as_str()),
        ("bridge", "auto"),
        "a collision gets the bridge without anyone typing it, and the source says so"
    );
}

/// A BRIDGE STACK IS NOT TOLD ABOUT RELAYS IT WILL NOT HAVE.
///
/// The relay notes describe the `--no-pod` wiring: peers reached through per-service loopback
/// aliases, and two services sharing an internal port not mutually reachable. A bridge has neither
/// property - its members meet on a real network - but the notes were keyed on "each service has its
/// own namespace", which a bridge also gives.
///
/// MEASURED on Elastic's own compose file, which kern wires on a bridge because three nodes share
/// port 9200: kern announced the bridge and then, in the very next line, said that two services
/// sharing an internal port "are still not mutually reachable", contradicting itself about the one
/// thing the reader had just been told the bridge was for.
///
/// The control is the SAME file under `--no-pod`, where every sentence in the note is true and it
/// must still appear: without it this test would pass on a kern that never prints the note at all.
#[test]
fn a_bridge_stack_is_not_told_about_the_relay_wiring_it_does_not_use() {
    let dir = std::env::temp_dir().join(format!("kern-it-relaynote-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    // Two services on the SAME internal port: the shape that makes kern choose a bridge by itself.
    std::fs::write(
        dir.join("docker-compose.yml"),
        concat!(
            "services:\n",
            "  a:\n",
            "    image: alpine\n",
            "    expose: [9200]\n",
            "  b:\n",
            "    image: alpine\n",
            "    expose: [9200]\n",
        ),
    )
    .expect("write compose");
    let config = |extra: &[&str]| -> String {
        let mut c = kern();
        c.current_dir(&dir)
            .args(["compose", "-f", "docker-compose.yml", "config"]);
        for a in extra {
            c.arg(a);
        }
        let out = c.output().expect("run kern");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let auto = config(&[]);
    let nopod = config(&["--no-pod"]);
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        auto.contains("on a bridge"),
        "the premise failed: this file must select the bridge:\n{auto}"
    );
    assert!(
        !auto.contains("loopback aliases"),
        "a bridge stack must not be told its peers are reached through relays:\n{auto}"
    );
    assert!(
        nopod.contains("loopback aliases"),
        "the CONTROL failed: under --no-pod the relay note is true and must be printed:\n{nopod}"
    );
}

/// A BRIDGE MEMBER REACHES ITS PEERS *AND* THE INTERNET, which is the arrangement a Docker container
/// has and the one `--bridge` exists to give.
///
/// Every member has its own network namespace, so the pod's single NAT - which lives in the holder's
/// namespace - is not theirs. `outbound_targets` knew that and then excluded any service writing
/// `restart:`, on the reasoning that systemd starts those and kern cannot hold them at the gate. That
/// reasoning is about a STANDALONE box: `persistent_supervision` puts every pod member on the
/// in-process supervisor whatever systemd offers, because it needs the holder's namespace.
///
/// MEASURED on Sentry self-hosted, which sets `restart: unless-stopped` on nearly every service: a
/// member's routing table held the on-link `10.89.0.0/24` and nothing else, there was no
/// `/etc/resolv.conf` at all, and pgbouncer died inside libevent's `evdns_base_new`. The stack's own
/// summary line meanwhile said "outbound to the internet (pasta)".
///
/// The peer half is asserted in the same run, because the fix adds a SECOND interface to the
/// namespace: if the default route and the bridge route ever fight, this is where it shows.
#[test]
fn a_bridge_member_has_a_route_out_and_still_reaches_its_peers() {
    let dir = std::env::temp_dir().join(format!("kern-it-bridgenet-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(
        dir.join("compose.yml"),
        concat!(
            "services:\n",
            "  uno:\n",
            "    image: alpine\n",
            // `restart:` ON PURPOSE: it is the key that used to remove the NAT.
            "    restart: unless-stopped\n",
            "    command: [\"sleep\", \"60\"]\n",
            "  due:\n",
            "    image: alpine\n",
            "    restart: unless-stopped\n",
            "    command: [\"sleep\", \"60\"]\n",
        ),
    )
    .expect("write compose");
    let xdg = std::env::temp_dir().join(format!("kern-it-bridgenet-xdg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&xdg);
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> (String, String) {
        let out = kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
            .expect("run kern");
        (
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    let (_, err) = run(&[
        "compose",
        "-f",
        "compose.yml",
        "-p",
        "brt",
        "--bridge",
        "up",
        "-d",
    ]);
    let inside = |cmd: &str| run(&["exec", "brt-uno-1", "--", "sh", "-c", cmd]).0;
    let routes = inside("ip route");
    let resolv = inside("cat /etc/resolv.conf");
    let peer = inside("getent hosts due");
    let _ = run(&["compose", "-f", "compose.yml", "-p", "brt", "down"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);

    // A host without pasta, or one whose policy refuses the namespace opens, cannot produce the
    // condition: say so instead of asserting on a machine that could not answer.
    if err.contains("user namespaces") || !err.contains("each service gets its own NAT (pasta)") {
        eprintln!("skip: this host could not bring the bridge stack up ({err})");
        return;
    }
    // THE CONTROL: the bridge route must be there, or the box under test is not a bridge member and
    // the assertion about the default route would be about something else entirely.
    assert!(
        routes.contains("eth0"),
        "the CONTROL failed: no bridge interface in the member, so this is not measuring a bridge \
         member: {routes:?}"
    );
    assert!(
        routes.contains("default"),
        "a bridge member has no route out: {routes:?}"
    );
    assert!(
        resolv.contains("nameserver"),
        "a bridge member has no resolver, so a workload that initialises one fails at start: \
         {resolv:?}"
    );
    assert!(
        peer.contains("due"),
        "the second interface must not cost the member its peers: {peer:?}"
    );
}

/// A box on two networks of one stack, the way kern's Docker API puts a compose service on its
/// second network: a pod with a bridge per network, each network's record written with every
/// member's planned address (`pod __record`), then `--network` repeated. The member on both
/// reaches the peers of each, at the addresses the records planned; a member of one network does
/// not resolve the other's; and two networks that are not one stack's are refused by name.
#[test]
fn a_box_on_two_networks_of_a_stack_reaches_each_and_only_its_peers() {
    let xdg = std::env::temp_dir().join(format!("kern-it-twonet-xdg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&xdg);
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str], stdin: Option<&str>| -> (i32, String, String) {
        use std::io::Write;
        let child = kern()
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn();
        let Ok(mut child) = child else {
            return (-1, String::new(), "spawn".into());
        };
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(stdin.unwrap_or("").as_bytes());
        }
        let Ok(o) = child.wait_with_output() else {
            return (-1, String::new(), "wait".into());
        };
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).to_string(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let (code, _, err) = run(
        &[
            "pod",
            "create",
            "tn",
            "--no-outbound",
            "--bridge",
            "10.89.0.0/24",
            "--bridge",
            "10.89.1.0/24",
        ],
        None,
    );
    if code != 0 {
        let _ = std::fs::remove_dir_all(&xdg);
        eprintln!("skip: this host could not make a bridge pod ({err})");
        return;
    }
    let front = "10.89.0.2 tna\n10.89.0.3 tnm\n";
    let back = "10.89.1.2 tnb\n10.89.1.3 tnm\n";
    let r1 = run(&["pod", "__record", "tn", "front", "0", "24"], Some(front));
    let r2 = run(
        &["pod", "__record", "tn", "back", "1", "24", "internal"],
        Some(back),
    );
    let box_on = |name: &str, nets: &[&str]| {
        let mut a = vec!["run", "-d", "-q", "--name", name];
        for n in nets {
            a.extend(["--network", n]);
        }
        a.extend(["alpine", "sleep", "60"]);
        run(&a, None)
    };
    let a = box_on("tna", &["tn_front"]);
    let b = box_on("tnb", &["tn_back"]);
    let m = box_on("tnm", &["tn_front", "tn_back"]);
    let inside = |name: &str, cmd: &str| run(&["exec", name, "--", "sh", "-c", cmd], None).1;
    let m_addrs = inside(
        "tnm",
        "ip -4 -o addr show | awk '{print $4}' | tr '\\n' ' '",
    );
    let m_peers = inside(
        "tnm",
        "getent hosts tna tnb | awk '{print $1}' | tr '\\n' ' '",
    );
    let b_sees_a = inside("tnb", "getent hosts tna || echo unseen");
    let mixed = run(
        &[
            "run",
            "--rm",
            "--network",
            "tn_front",
            "--network",
            "elsewhere",
            "alpine",
            "true",
        ],
        None,
    );
    for n in ["tna", "tnb", "tnm"] {
        let _ = run(&["rm", "-f", n], None);
    }
    let _ = run(&["pod", "rm", "tn"], None);
    let _ = std::fs::remove_dir_all(&xdg);

    assert!(r1.0 == 0 && r2.0 == 0, "pod __record: {r1:?} {r2:?}");
    assert!(
        a.0 == 0 && b.0 == 0 && m.0 == 0,
        "a box did not start: {a:?} {b:?} {m:?}"
    );
    assert!(
        m_addrs.contains("10.89.0.3/24") && m_addrs.contains("10.89.1.3/24"),
        "the member on two networks must hold the address each record planned: {m_addrs:?}"
    );
    assert!(
        m_peers.contains("10.89.0.2") && m_peers.contains("10.89.1.2"),
        "the member on two networks must resolve the peers of each: {m_peers:?}"
    );
    assert!(
        b_sees_a.contains("unseen"),
        "a member of one network resolved a member of the other: {b_sees_a:?}"
    );
    assert!(
        mixed.0 != 0 && mixed.2.contains("one pod"),
        "two networks that are not one stack's must be refused by name: {mixed:?}"
    );
}

/// `--privileged` is a box a container runtime can run in, and its caps still hold. The runtime's own
/// setup is the attack: move into a child cgroup, enable the controllers, make a cgroup whose
/// `memory.max` is `max`, and allocate past the box's cap there. THE CONTROL is that every step is
/// taken (the mount is writable and the box sees its cap at its root), so the kill that follows is
/// the cap above the box's tree and not a step that failed. Also what the runtime needs: a sysfs of
/// its own and every capability in the box's user namespace.
///
/// TWO WALLS hold it, and this asserts the property, not one of them: the cap on the box's cgroup,
/// above the box's tree, and its copy on the nested leaf, which a host mounting cgroup2 with
/// `nsdelegate` does not let the box write. MEASURED: lifting the first alone stays green here;
/// lifting both turns the control red.
#[test]
fn a_privileged_box_nests_a_cgroup_and_its_cap_still_holds() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skip: --privileged is rootless-only");
        return;
    }
    let nest = "mkdir /sys/fs/cgroup/init /sys/fs/cgroup/free && \
        echo $$ > /sys/fs/cgroup/init/cgroup.procs && \
        echo '+memory +pids' > /sys/fs/cgroup/cgroup.subtree_control && \
        echo max > /sys/fs/cgroup/free/memory.max && \
        echo $$ > /sys/fs/cgroup/free/cgroup.procs";
    let probe = format!(
        "m=$(cat /sys/fs/cgroup/memory.max); if {nest}; then w=nested; else w=refused; fi; \
         echo \"$m $w $(cat /proc/self/cgroup) $(cat /sys/fs/cgroup/free/memory.max) \
         $(stat -f -c %T /sys) $(grep CapEff /proc/self/status | cut -f2)\""
    );
    let o = kern()
        .args([
            "run",
            "--rm",
            "--privileged",
            "--memory",
            "64m",
            "alpine",
            "sh",
            "-c",
            &probe,
        ])
        .output()
        .expect("run kern");
    let (out, err) = out_err(&o);
    if err.contains("user namespaces") || err.contains("cgroup") && out.trim().is_empty() {
        eprintln!("skip: this host cannot run a capped box ({err})");
        return;
    }
    // WHETHER THIS HOST CAPS AT ALL is read from a PLAIN box: the box under test reading `max` is
    // the defect this test exists for, and must not be what turns it into a skip.
    let plain = kern()
        .args([
            "run",
            "--rm",
            "--memory",
            "64m",
            "alpine",
            "cat",
            "/sys/fs/cgroup/memory.max",
        ])
        .output()
        .expect("run kern");
    if out_err(&plain).0.trim() != "67108864" {
        eprintln!(
            "skip: a plain box is not capped here, nothing to hold ({:?})",
            out_err(&plain)
        );
        return;
    }
    let f: Vec<&str> = out.split_whitespace().collect();
    assert_eq!(
        f.get(..5),
        Some(&["67108864", "nested", "0::/free", "max", "sysfs"][..]),
        "the CONTROL: the box reads its cap, nests a cgroup at max, and has a sysfs: {out} {err}"
    );
    assert!(
        f.get(5)
            .is_some_and(|c| c.trim_start_matches('0').starts_with("1ff")),
        "every capability in the box's user namespace: {out}"
    );
    let alloc = format!("{nest} && exec dd if=/dev/zero of=/dev/null bs=200M count=1 2>/dev/null");
    let o = kern()
        .args([
            "run",
            "--rm",
            "--privileged",
            "--memory",
            "64m",
            "alpine",
            "sh",
            "-c",
            &alloc,
        ])
        .output()
        .expect("run kern");
    // `dd` reads 200 MiB into one buffer of its own, so it is the process the cap kills.
    assert_eq!(
        o.status.code(),
        Some(137),
        "200 MiB under a 64 MiB cap, from a cgroup the box made at max: {:?}",
        out_err(&o)
    );
}

/// An image's `VOLUME` gets an anonymous volume, as under Docker: a directory of kern's volumes,
/// seeded from the image, mounted at the path; gone with a `--rm` box and with `rm` of a kept one;
/// and not made where `-v` already mounts something at the path. Built here (`FROM alpine`, a
/// `VOLUME` and a file under it), with the volumes in a data dir of this test's own.
#[test]
fn an_image_volume_gets_an_anonymous_volume_that_goes_with_the_box() {
    let base = std::env::temp_dir().join(format!("kern-it-anonvol-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("ctx")).expect("ctx");
    std::fs::write(
        base.join("ctx/Dockerfile"),
        "FROM alpine\nRUN mkdir -p /data && echo seeded > /data/f\nVOLUME /data\n",
    )
    .expect("dockerfile");
    let data = base.join("data");
    let k = |args: &[&str]| {
        kern()
            .env("XDG_DATA_HOME", &data)
            .args(args)
            .output()
            .expect("run kern")
    };
    let anon = || -> Vec<String> {
        std::fs::read_dir(data.join("kern/volumes"))
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| n.starts_with("kern-anon-"))
                    .collect()
            })
            .unwrap_or_default()
    };
    let tag = format!("kern-it-anonvol:{}", std::process::id());
    let ctx = base.join("ctx");
    let built = k(&["build", "-q", "-t", &tag, ctx.to_str().expect("utf-8")]);
    if !built.status.success() {
        let _ = std::fs::remove_dir_all(&base);
        eprintln!(
            "skip: could not build the fixture image: {:?}",
            out_err(&built)
        );
        return;
    }
    let probe = "cat /data/f; grep ' /data ' /proc/self/mountinfo | cut -d' ' -f4";
    let rm_run = k(&["run", "--rm", &tag, "sh", "-c", probe]);
    let after_rm = anon();
    let named = k(&[
        "run",
        "--rm",
        "-v",
        "kern-it-named:/data",
        &tag,
        "sh",
        "-c",
        probe,
    ]);
    let after_named = anon();
    let kept_name = format!("kav{}", std::process::id());
    let started = k(&["run", "-d", "-q", "--name", &kept_name, &tag, "sleep", "30"]);
    let while_kept = anon();
    // A box that leaves nothing (foreground, not kept, no --rm) takes its volume with it: the next
    // box of the name must start fresh, as a new docker container does (Grok's round 6, case 22).
    // `kern box`, which keeps nothing: `kern run` keeps its box as `docker run` keeps its container
    // since 0.61.0, and with it the anonymous volume, until `rm -v`.
    let fg_name = format!("kfg{}", std::process::id());
    let fg = k(&[
        "box",
        &fg_name,
        "--image",
        &tag,
        "--",
        "sh",
        "-c",
        "echo CHANGED > /data/f",
    ]);
    let after_fg = anon();
    let fg_again = k(&["run", "--rm", "--name", &fg_name, &tag, "cat", "/data/f"]);
    // `volume prune` takes the anonymous volume of a box that is gone, and leaves a running one's.
    let ghost = format!("kern-anon-ghost{}-0123456789abcdef", std::process::id());
    let made_ghost = k(&["volume", "create", &ghost]);
    // NOT EMPTY, or the prune of empty volumes takes it and this proves nothing about orphans.
    let _ = std::fs::write(data.join("kern/volumes").join(&ghost).join("data/x"), b"x");
    let pruned = k(&["volume", "prune"]);
    let after_prune = anon();
    let removed = k(&["rm", "-f", &kept_name]);
    let after_kept = anon();
    let _ = k(&["rmi", &tag]);
    let _ = k(&["volume", "rm", "kern-it-named"]);
    let _ = std::fs::remove_dir_all(&base);

    let (out, err) = out_err(&rm_run);
    assert!(
        out.contains("seeded") && out.contains("/kern-anon-"),
        "the volume must be seeded from the image and mounted from kern's volumes: {out} {err}"
    );
    assert!(
        after_rm.is_empty(),
        "a --rm box's anonymous volume outlived it: {after_rm:?}"
    );
    let (out, _) = out_err(&named);
    assert!(
        out.contains("/kern-it-named/") && !out.contains("kern-anon-"),
        "-v at the path replaces the anonymous volume: {out}"
    );
    assert!(
        after_named.is_empty(),
        "an anonymous volume was made under a -v: {after_named:?}"
    );
    assert!(started.status.success(), "{:?}", out_err(&started));
    assert!(
        while_kept
            .iter()
            .any(|n| n.starts_with(&format!("kern-anon-{kept_name}-"))),
        "a kept box's anonymous volume: {while_kept:?}"
    );
    assert!(fg.status.success(), "{:?}", out_err(&fg));
    assert!(
        !after_fg
            .iter()
            .any(|n| n.starts_with(&format!("kern-anon-{fg_name}-"))),
        "a box that leaves nothing kept its anonymous volume: {after_fg:?}"
    );
    assert!(
        out_err(&fg_again).0.contains("seeded"),
        "the next box of the name must find the image's content, not the last one's: {:?}",
        out_err(&fg_again)
    );
    assert!(made_ghost.status.success(), "{:?}", out_err(&made_ghost));
    assert!(pruned.status.success(), "{:?}", out_err(&pruned));
    assert!(
        !after_prune.contains(&ghost),
        "prune left a gone box's anonymous volume: {after_prune:?}"
    );
    assert!(
        after_prune
            .iter()
            .any(|n| n.starts_with(&format!("kern-anon-{kept_name}-"))),
        "prune took a running box's anonymous volume: {after_prune:?}"
    );
    assert!(removed.status.success(), "{:?}", out_err(&removed));
    assert!(
        after_kept.is_empty(),
        "rm left the box's anonymous volume: {after_kept:?}"
    );
}

/// A stack whose FIRST service is refused must not leave its pod behind.
///
/// MEASURED before the guard existed, on 0.9.32-37-g02ecedf: `compose up` printed
/// `created pod '<project>-<hash>'`, the first box's start was refused, and the pod stayed - `up` with
/// 0 boxes. `kern ps` cannot show it, because that lists boxes, so the only place it appears is
/// `kern pod ls`, one more per attempt. A reader fixing a typo in a `mem_limit:` accumulates debris
/// nothing told them about.
///
/// The refusal used here is a `mem_limit:` below the floor a box needs to start, which is the shortest
/// way to a failure that happens BEFORE any box is registered. It is one of several ways in (an image
/// that cannot be pulled, a flag the CLI rejects) and the guard keys on the pod being empty, not on
/// which error occurred.
#[test]
fn a_refused_first_service_leaves_no_pod_behind() {
    let dir = std::env::temp_dir().join(format!("kern-it-podleak-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if std::fs::create_dir_all(&dir).is_err() {
        eprintln!("SKIP: could not create a temp project dir");
        return;
    }
    let xdg = std::env::temp_dir().join(format!("kern-it-podleak-xdg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&xdg);
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> (String, String, Option<i32>) {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
        {
            Ok(out) => (
                String::from_utf8_lossy(&out.stdout).to_string(),
                String::from_utf8_lossy(&out.stderr).to_string(),
                out.status.code(),
            ),
            Err(e) => (String::new(), e.to_string(), None),
        }
    };
    let write = |body: &str| std::fs::write(dir.join("compose.yml"), body);

    // THE CONTROL FIRST, and it decides whether this host can answer at all: the same stack with a
    // unit on the cap must come up, put its pod in `pod ls`, and have `down` remove it. Without it,
    // every assertion below would also pass on a host that cannot create a pod in the first place.
    if write(concat!(
        "services:\n",
        "  web:\n",
        "    image: alpine\n",
        "    mem_limit: 64m\n",
        "    command: [\"sleep\", \"60\"]\n",
    ))
    .is_err()
    {
        eprintln!("SKIP: could not write the compose file");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let (_, up_err, _) = run(&["compose", "-f", "compose.yml", "-p", "leakctl", "up", "-d"]);
    let (pods_up, _, _) = run(&["pod", "ls"]);
    let _ = run(&["compose", "-f", "compose.yml", "-p", "leakctl", "down"]);
    let (pods_down, _, _) = run(&["pod", "ls"]);
    if !pods_up.contains("leakctl") {
        eprintln!("SKIP: this host did not bring the control stack up, so it cannot show the leak ({up_err})");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&xdg);
        return;
    }
    assert!(
        !pods_down.contains("leakctl"),
        "the CONTROL failed: `compose down` left the pod behind, so this test cannot tell a leak from \
         ordinary teardown: {pods_down:?}"
    );

    // THE CASE: a cap of 64 BYTES. The service cannot start, and nothing is ever registered.
    if write(concat!(
        "services:\n",
        "  web:\n",
        "    image: alpine\n",
        "    mem_limit: 64\n",
        "    command: [\"sleep\", \"60\"]\n",
    ))
    .is_err()
    {
        eprintln!("SKIP: could not rewrite the compose file");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&xdg);
        return;
    }
    let (_, err, code) = run(&["compose", "-f", "compose.yml", "-p", "leakcase", "up", "-d"]);
    let (pods, _, _) = run(&["pod", "ls"]);
    let _ = run(&["compose", "-f", "compose.yml", "-p", "leakcase", "down"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);

    assert_ne!(code, Some(0), "a refused service must fail the up: {err:?}");
    assert!(
        err.contains("BARE NUMBER IS BYTES"),
        "the refusal must name the actual mistake: {err:?}"
    );
    assert!(
        !pods.contains("leakcase"),
        "the pod outlived the stack that could not start: {pods:?}"
    );
}

/// Run `kern box` with a pipe on `KERN_ALIVE_FD` and report what that pipe said, bounded.
///
/// Returns `(exit code, state)` with the SAME three states the bindings decide on, because a test that
/// modelled the protocol differently would pass while they broke:
///   * `"past-setup"`: EOF (the workload `execvp`'d, so the child's `FD_CLOEXEC` closed it) or a byte
///     beyond the ack (kern reported setup or exec failed).
///   * `"in-setup"`: the ack arrived and nothing else did, within the window.
///   * `"unknown"`: nothing at all, which is what a kern predating this channel does.
///
/// The window is what makes this a test and not a hang: a box that reaches neither end state would
/// otherwise block the suite forever.
fn alive_state(args: &[&str], window: std::time::Duration) -> (Option<i32>, &'static str) {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return (None, "open");
    }
    let (r, w) = (fds[0], fds[1]);
    let child = kern()
        .args(args)
        .env("KERN_ALIVE_FD", w.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn();
    let Ok(mut child) = child else {
        unsafe {
            libc::close(r);
            libc::close(w);
        }
        return (None, "open");
    };
    // The parent's own copy must go, or the read end can never see EOF: kern's child and this process
    // would both hold a write end. Same reason the `-d` launcher closes its copy.
    unsafe { libc::close(w) };
    let mut pfd = libc::pollfd {
        fd: r,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = i32::try_from(window.as_millis()).unwrap_or(i32::MAX);
    // Drain until an end state or the window closes: kern writes its ack FIRST, so the first readable
    // event is a byte on every path and a single read cannot tell the three states apart.
    let mut acked = false;
    let state = loop {
        pfd.revents = 0;
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n <= 0 {
            break if acked { "in-setup" } else { "unknown" };
        }
        let mut b = [0u8; 64];
        let got = unsafe { libc::read(r, b.as_mut_ptr().cast(), b.len()) };
        if got <= 0 {
            break "past-setup"; // EOF: the workload exec'd
        }
        let read = usize::try_from(got).unwrap_or(0);
        if b[..read].iter().any(|c| *c != b'A') {
            break "past-setup"; // a byte beyond the ack: kern said setup failed
        }
        acked = true;
    };
    unsafe { libc::close(r) };
    let code = match child.wait() {
        Ok(st) => st.code(),
        Err(_) => None,
    };
    let _ = child.stderr.take();
    (code, state)
}

/// `KERN_ALIVE_FD` distinguishes a box that REACHED its workload from one that did not.
///
/// WHY IT EXISTS. `KERN_STARTED_FD` is written at teardown, so an SDK whose own deadline fires first
/// kills kern before that write and learns nothing: "the workload was slow" and "kern never reached
/// `execvp` because its setup blocked" are the same overrun. MEASURED through the Python binding
/// before this: a box whose volume source was a FIFO sat in `wait_for_partner` past 404 seconds and
/// came back `fault=timeout`, a TRANSIENT class an agent retries forever. The FIFO is refused by type
/// now; an `lstat` on a dead NFS mount or a FUSE with no daemon blocks identically and is not a FIFO.
///
/// This is the readiness pipe the `-d` launcher already used, handed to the caller instead of being
/// built internally, so the three states are the ones that path has relied on for releases.
#[test]
fn the_alive_fd_tells_a_started_workload_from_a_box_still_in_setup() {
    let window = std::time::Duration::from_secs(20);
    // A healthy box: the workload execs, `FD_CLOEXEC` closes the descriptor, the reader sees EOF.
    let (code, state) = alive_state(
        &[
            "box",
            "alivetest-ok",
            "--image",
            "alpine",
            "--",
            "/bin/sh",
            "-c",
            "echo hi",
        ],
        window,
    );
    if code != Some(0) {
        eprintln!("SKIP: this host could not run a plain box (exit {code:?}), so it has no exec to observe");
        return;
    }
    assert_eq!(
        state, "past-setup",
        "a box whose workload ran must close the alive fd, or an SDK cannot tell it from a stuck setup"
    );
    // THE OTHER STATE, and without it the assertion above would also pass on a kern that closed the fd
    // unconditionally: a command that does not exist fails INSIDE the box, after the fork, so the child
    // writes the failure byte rather than reaching exec.
    let (code, state) = alive_state(
        &["box", "alivetest-127", "--image", "alpine", "--", "/nope"],
        window,
    );
    assert_eq!(
        code,
        Some(127),
        "a missing command must still be the workload's own 127"
    );
    assert_eq!(
        state, "past-setup",
        "a box whose command could not be started is past the setup phase, so it must not read as a box \
         still building"
    );
}

/// A COMPOSE REFUSAL DOES NOT END WITH ADVICE ABOUT THE OTHER FILE FORMAT.
///
/// kern reads two kinds of stack, a `docker-compose.yml` and its own TOML, and every compose error
/// used to print the same closing hint: ``compose: `[box.NAME]` tables with image/rootfs, command,
/// depends_on``. That is TOML syntax, so a refused YAML file - which is nearly every refusal - ended
/// with instructions for a language the reader is not writing.
///
/// TWO THINGS ARE ASSERTED, and the second is what stops the fix from becoming a deletion:
///   1. a message that already carries its own repair gets NO generic hint under it, because a
///      pointer printed beneath a paste-ready instruction is how the instruction gets skipped;
///   2. a message that does NOT carry one still gets a hint, and that hint names BOTH formats.
#[test]
fn a_compose_refusal_does_not_advise_the_other_file_format() {
    let dir = std::env::temp_dir().join(format!("kern-it-hint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let run = |body: &str, name: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, body).expect("write");
        let out = kern()
            .args(["compose", "-f", p.to_str().unwrap_or_default(), "config"])
            .output()
            .expect("run kern");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    // Carries its own repair (it names the keys to write): no generic hint.
    let shaped = run("services:\n  - web\n  - db\n", "a.yml");
    // Carries none: the hint appears, and covers both formats.
    let dup = run(
        "services:\n  a:\n    image: alpine\n  a:\n    image: busybox\n",
        "b.yml",
    );
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        !shaped.contains("hint:"),
        "a refusal that already tells the reader what to write must not carry a generic hint \
         too:\n{shaped}"
    );
    assert!(
        dup.contains("hint:"),
        "the CONTROL failed: a refusal with no repair of its own must still point somewhere, or \
         this test would pass on a kern that simply stopped hinting:\n{dup}"
    );
    assert!(
        dup.contains("docker-compose.yml") && dup.contains("[box.NAME]"),
        "and the hint must name BOTH formats kern reads, since the refusal cannot know which one \
         the reader is writing:\n{dup}"
    );
}

/// `kern build --check` REPORTS AND BUILDS NOTHING, and its exit code is the answer.
///
/// The verb exists so a project can ask "will my Dockerfile build here, and is there a line kern
/// will quietly not act on" WITHOUT paying for a base image and half a build to find out. Three
/// properties make it useful and each is asserted: it touches nothing, it names the lines kern does
/// not act on, and it exits non-zero on a file that would not build - so it can gate somebody else's
/// pipeline.
///
/// Run against the BINARY rather than the function, because the exit code is half the contract and a
/// unit test cannot see one.
#[test]
fn build_check_reports_without_building_and_its_status_is_the_answer() {
    let dir = std::env::temp_dir().join(format!("kern-bc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let write = |name: &str, body: &str| {
        std::fs::write(dir.join(name), body).expect("write Dockerfile");
    };
    let check = |file: &str| {
        kern()
            .args(["build", "--check", "-f"])
            .arg(dir.join(file))
            .arg(&dir)
            .output()
            .expect("run kern build --check")
    };

    // A FILE THAT BUILDS: exit 0, every acted-on line reported.
    write(
        "Dockerfile",
        "FROM alpine:3.19\nVOLUME /data\nEXPOSE 8080\nRUN true\n",
    );
    let out = check("Dockerfile");
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "a buildable file must exit 0: {text}");
    assert!(
        text.contains("EXPOSE"),
        "an honoured line is listed: {text}"
    );
    // VOLUME IS ACTED ON since 23/11 (an anonymous volume, as Docker makes one), and no instruction
    // is dropped today: the summary says so rather than leaving a reader to count.
    assert!(
        text.lines()
            .any(|l| l.contains("ok") && l.contains("VOLUME"))
            && text.contains("0 it does not"),
        "VOLUME is honoured and nothing is dropped: {text}"
    );

    // NOTHING WAS BUILT. The verb's whole point is that it costs nothing, so the image it would
    // have produced must not exist and no build record may have been written for it.
    let images = kern().arg("images").output().expect("run kern images");
    assert!(
        !String::from_utf8_lossy(&images.stdout).contains("kern-bc-"),
        "--check must not leave an image behind"
    );

    // A FILE THAT WOULD NOT BUILD: non-zero, with the refusal carried through rather than a generic
    // failure - the reason is the useful part, and it is what a pipeline prints.
    write("Dockerfile.onbuild", "FROM alpine:3.19\nONBUILD RUN true\n");
    let out = check("Dockerfile.onbuild");
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(!out.status.success(), "ONBUILD must fail the check");
    assert!(text.contains("ONBUILD"), "and name it: {text}");

    // A BUILD SECRET IS HONOURED NOW (`kern build --secret`), so the check passes and names the
    // mount by its type, where it used to refuse the file as one kern could not build.
    write(
        "Dockerfile.secret",
        "FROM alpine:3.19\nRUN --mount=type=secret,id=n,target=/r npm ci\n",
    );
    let out = check("Dockerfile.secret");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "a build secret is honoured now: {text}"
    );
    assert!(
        text.contains("--mount secret"),
        "and the report names the mount: {text}"
    );
    // A MOUNT THAT CANNOT BE READ still fails it, by name.
    write(
        "Dockerfile.badmount",
        "FROM alpine:3.19\nRUN --mount=type=volume,target=/v true\n",
    );
    let out = check("Dockerfile.badmount");
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        !out.status.success(),
        "an unknown mount type must fail the check"
    );
    assert!(text.contains("type=volume"), "and name it: {text}");

    // `..` STOPS AT THE CONTEXT, as docker reads it: this is the context's `etc/passwd`, which is not there and is never the
    // host's. That is not "BUILDS HERE", and the first version of this verb said it was. The gate's whole value is that a green means green: a file whose first COPY the build
    // then refuses is the one answer a check must never give.
    write(
        "Dockerfile.escape",
        "FROM alpine:3.19\nCOPY ../../etc/passwd /stolen\n",
    );
    let out = check("Dockerfile.escape");
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        !out.status.success(),
        "a file above the context must fail the check"
    );
    assert!(
        text.contains("COPY etc/passwd: "),
        "and say what it looked for: {text}"
    );
    // Same for a source that simply is not there, which the build refuses for its own reason.
    write("Dockerfile.missing", "FROM alpine:3.19\nCOPY nope.txt /x\n");
    assert!(
        !check("Dockerfile.missing").status.success(),
        "a COPY of a file the context does not hold must fail the check"
    );

    // WHAT IT MUST NOT REFUSE: a glob, which names no file until the directory is read, and a
    // `COPY --from`, which resolves against a filesystem that does not exist until that stage has
    // been built. Both are left to the build - the direction that never refuses something that works.
    write("Dockerfile.glob", "FROM alpine:3.19\nCOPY *.txt /x/\n");
    assert!(
        check("Dockerfile.glob").status.success(),
        "a glob must be left to the build, not guessed at"
    );
    write(
        "Dockerfile.stage",
        "FROM alpine:3.19 AS b\nRUN true\nFROM alpine:3.19\nCOPY --from=b /anywhere /x\n",
    );
    assert!(
        check("Dockerfile.stage").status.success(),
        "a COPY --from names a filesystem that does not exist yet"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// KERN DOES NOT ANSWER TO ANOTHER TOOL'S NAME UNLESS ASKED, whatever the file it is invoked through
/// is called. Since the `kern-docker` shim (2026-11-20) the name `docker` is answered only inside
/// `kern compat docker -- CMD` or through a link `kern compat docker link` recorded; a `docker` link
/// made any other way, as here, is refused in kern's words with exit 125.
///
/// Until 2026-09-19 a symlink called `docker` made this binary read its own `argv[0]`, rewrite a
/// Docker command line into kern's dialect and run it. What that cost is measurable and was
/// measured: `examples/benchmark.py` shells out to whatever `docker` is on PATH, and on a machine
/// carrying the symlink it published OUR binary as the competitor - `docker run --rm  4.2 ms` beside
/// a real podman at 285 ms in the same run - because `docker --version` answered for kern.
///
/// The compatibility kern does offer is untouched and is not this: `kern box` takes Docker's common
/// flags and `kern compose` reads a `docker-compose.yml` unchanged. Borrowing the NAME added only
/// the ability to type `docker` instead of `kern`.
///
/// Asserted through a real symlink rather than by grepping for a deleted module, because the
/// behaviour is what a user meets and a module can come back under any name.
#[test]
fn kern_does_not_translate_a_docker_command_line() {
    let dir = std::env::temp_dir().join(format!("kern-noshim-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let link = dir.join("docker");
    let _ = std::fs::remove_file(&link);
    if std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_kern"), &link).is_err() {
        eprintln!("skip: cannot create a symlink here");
        return;
    }

    // It says what it is: the control that the binary under the link really is ours. The
    // environment is cleared of the one variable that would make the name answered.
    let v = std::process::Command::new(&link)
        .arg("--version")
        .env_remove("KERN_DOCKER_SHIM")
        .output();
    let Ok(v) = v else {
        eprintln!("skip: cannot spawn through the symlink");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };
    let ver = format!(
        "{}{}",
        String::from_utf8_lossy(&v.stdout),
        String::from_utf8_lossy(&v.stderr)
    )
    .to_lowercase();
    assert!(
        ver.contains("kern"),
        "invoked as docker it must name itself kern: {ver:?}"
    );
    assert_eq!(
        v.status.code(),
        Some(125),
        "an unasked `docker` name is a refusal: {ver:?}"
    );

    // THE ASSERTION. `docker run --rm IMAGE cmd` is Docker's grammar, and the shim turned it into
    // `kern box NAME --image IMAGE -- cmd`. kern refuses the name `docker` before it parses any
    // argument, so a binary that still answered to it would succeed here (`kern run` takes this
    // grammar since 0.61.0) and one that does not must refuse in kern's voice.
    let out = std::process::Command::new(&link)
        .args(["run", "--rm", "alpine", "/bin/true"])
        .env_remove("KERN_DOCKER_SHIM")
        .output()
        .expect("spawn through the symlink");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a Docker command line was accepted through a `docker` symlink: the shim is back. \
         stderr={err:?}"
    );
    assert!(
        err.contains("kern"),
        "the refusal must come from kern in its own words, not from a translation layer: {err:?}"
    );

    // And `docker compose version` must not claim to BE the other tool. That one line said
    // `Docker Compose version <kern's number>` while `--version` and `info` both answered `kern`,
    // and its own comment claimed the surface "has never claimed to be Docker". It had.
    let c = std::process::Command::new(&link)
        .args(["compose", "version"])
        .env_remove("KERN_DOCKER_SHIM")
        .output()
        .expect("spawn through the symlink");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&c.stdout),
        String::from_utf8_lossy(&c.stderr)
    );
    assert!(
        !all.contains("Docker Compose version"),
        "kern announced itself as Docker Compose: {all:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A link called `kern-docker` in a fresh directory, or `None` (skip) where symlinks cannot be made.
fn shim_link(tag: &str, name: &str) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let dir = std::env::temp_dir().join(format!("kern-shim-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).ok()?;
    let link = dir.join(name);
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_kern"), &link).ok()?;
    Some((dir, link))
}

fn out_err(o: &std::process::Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// `kern-docker` translates what kern means the same, and refuses the rest BY NAME with docker's
/// refusal code; `docker version` is kern's version; an engine variable is refused. No box needed.
#[test]
fn kern_docker_translates_and_refuses_by_name() {
    let Some((dir, kd)) = shim_link("tr", "kern-docker") else {
        eprintln!("skip: cannot create a symlink here");
        return;
    };
    let kern_ver = kern().arg("--version").output().expect("kern --version");
    let kern_ver = String::from_utf8_lossy(&kern_ver.stdout).trim().to_string();
    let v = std::process::Command::new(&kd)
        .args(["version", "--format", "{{.Server.Version}}"])
        .output()
        .expect("spawn kern-docker");
    let (o, e) = out_err(&v);
    assert!(v.status.success(), "{e}");
    assert_eq!(
        format!("kern {}", o.trim()),
        kern_ver,
        "docker version must be kern's own"
    );

    let r = std::process::Command::new(&kd)
        .args(["run", "--log-opt", "max-size=1m", "alpine", "true"])
        .output()
        .expect("spawn kern-docker");
    let (_, e) = out_err(&r);
    assert_eq!(r.status.code(), Some(125), "{e}");
    assert!(
        e.contains("docker run --log-opt") && e.starts_with("kern-docker: "),
        "{e}"
    );

    let r = std::process::Command::new(&kd)
        .args(["ps", "-q"])
        .env("DOCKER_HOST", "tcp://engine:2375")
        .output()
        .expect("spawn kern-docker");
    let (_, e) = out_err(&r);
    assert_eq!(r.status.code(), Some(125), "{e}");
    assert!(e.contains("DOCKER_HOST is set"), "{e}");

    // The variable level 1 sets makes the name `docker` answered.
    let Some((dir2, d)) = shim_link("tr2", "docker") else {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };
    let r = std::process::Command::new(&d)
        .args(["version", "--format", "{{.Client.Version}}"])
        .env("KERN_DOCKER_SHIM", "1")
        .output()
        .expect("spawn docker link");
    let (o, e) = out_err(&r);
    assert!(r.status.success(), "{e}");
    assert_eq!(format!("kern {}", o.trim()), kern_ver);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

/// `kern compat docker -- CMD`: inside CMD, `docker` is kern; the command's exit code is kern's;
/// the folder that held the link is gone afterwards.
#[test]
fn compat_docker_answers_docker_for_one_command_and_cleans_up() {
    // ITS OWN RUNTIME DIRECTORY: the wrapper connects to the Docker API socket to point the command
    // at it, and the user's real socket (`/run/user/<uid>/kern/compat-docker.sock`) is socket-
    // activated by their systemd unit. MEASURED: this test, run with the user's directory, started
    // that unit, whose older kern could not serve, until systemd stopped the socket.
    let rt = std::env::temp_dir().join(format!("kern-smoke-compat-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&rt);
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700));
    }
    let kern = || {
        let mut c = kern();
        c.env("XDG_RUNTIME_DIR", &rt);
        c
    };
    let o = kern()
        .args([
            "compat",
            "docker",
            "--",
            "sh",
            "-c",
            "docker version --format '{{.Server.Version}}' && echo \"$KERN_DOCKER_SHIM\" && command -v docker",
        ])
        .output()
        .expect("kern compat docker");
    let (out, err) = out_err(&o);
    assert!(o.status.success(), "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.get(1).copied(), Some("1"), "{out}");
    let link = lines.get(2).copied().unwrap_or_default();
    assert!(
        link.contains("/compat-docker/"),
        "docker must resolve to kern's folder: {out}"
    );
    let folder = std::path::Path::new(link)
        .parent()
        .map(std::path::Path::to_path_buf);
    assert!(
        folder.as_deref().is_some_and(|f| !f.exists()),
        "the folder of the link outlived the command: {folder:?}"
    );
    let o = kern()
        .args(["compat", "docker", "--", "sh", "-c", "exit 7"])
        .output()
        .expect("kern compat docker");
    assert_eq!(o.status.code(), Some(7));
    let _ = std::fs::remove_dir_all(&rt);
}

/// The level-2 link: made in a folder the user names, recorded in kern's config dir (a temporary
/// one here), refused over a file that is not kern, removed by `unlink`.
#[test]
fn compat_docker_link_is_recorded_answered_and_removed() {
    let Some((dir, _kd)) = shim_link("ln", "kern-docker") else {
        eprintln!("skip: cannot create a symlink here");
        return;
    };
    let cfg = dir.join("cfg");
    let bin = dir.join("bin");
    let _ = std::fs::create_dir_all(&bin);
    let k = |args: &[&str]| {
        kern()
            .args(args)
            .env("XDG_CONFIG_HOME", &cfg)
            .output()
            .expect("kern compat docker")
    };
    let bin_s = bin.to_string_lossy().into_owned();
    let o = k(&["compat", "docker", "link", &bin_s]);
    let (out, err) = out_err(&o);
    assert!(o.status.success(), "{err}");
    assert!(
        out.contains("remove it with: kern compat docker unlink"),
        "{out}"
    );
    let recorded =
        std::fs::read_to_string(cfg.join("kern").join("docker-links")).unwrap_or_default();
    assert!(recorded.contains("/bin/docker"), "{recorded:?}");
    // Answered through the link with no variable set.
    let r = std::process::Command::new(bin.join("docker"))
        .args(["version", "--format", "{{.Server.Version}}"])
        .env_remove("KERN_DOCKER_SHIM")
        .env("XDG_CONFIG_HOME", &cfg)
        .output()
        .expect("spawn the link");
    let (o2, e2) = out_err(&r);
    assert!(r.status.success(), "a recorded link must be answered: {e2}");
    assert!(!o2.trim().is_empty());
    let o = k(&["compat", "docker", "unlink", &bin_s]);
    assert!(o.status.success(), "{}", out_err(&o).1);
    assert!(!bin.join("docker").exists());
    // A file that is not kern is never replaced.
    let _ = std::fs::write(bin.join("docker"), "#!/bin/sh\n");
    let o = k(&["compat", "docker", "link", &bin_s]);
    assert!(!o.status.success());
    assert!(out_err(&o).1.contains("is not kern"), "{}", out_err(&o).1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a seeding script does, through `kern-docker`, on real boxes: `run --rm` prints the command's
/// output, `run -d` prints the name `logs`/`exec` take, `exec -i` reads stdin to EOF.
#[test]
fn kern_docker_runs_a_script_shaped_session_on_real_boxes() {
    if let Some(why) = no_box_here() {
        eprintln!("skip: {why}");
        return;
    }
    let Some((dir, kd)) = shim_link("box", "kern-docker") else {
        eprintln!("skip: cannot create a symlink here");
        return;
    };
    let run = |args: &[&str]| {
        std::process::Command::new(&kd)
            .args(args)
            .output()
            .expect("spawn kern-docker")
    };
    let o = run(&["run", "--rm", "alpine:latest", "echo", "-n", "hi"]);
    let (out, err) = out_err(&o);
    assert!(o.status.success(), "{err}");
    assert_eq!(out, "hi");
    // NOTHING ON STDERR, as `docker run`: it is `kern run` since 0.61.0, whose network is Docker's
    // default, so the note the translation to `kern box` printed has nothing left to say.
    assert!(err.is_empty(), "{err}");
    let o = run(&["run", "-d", "alpine:latest", "sleep", "60"]);
    let (out, err) = out_err(&o);
    assert!(o.status.success(), "{err}");
    let name = out.trim().to_string();
    assert!(name.starts_with("kd-") && name.len() == 11, "{out:?}");
    let mut c = std::process::Command::new(&kd)
        .args(["exec", "-i", &name, "wc", "-l"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn exec");
    if let Some(mut w) = c.stdin.take() {
        use std::io::Write;
        let _ = w.write_all(b"a\nb\nc\n");
    }
    let o = c.wait_with_output().expect("exec output");
    let (out, err) = out_err(&o);
    let _ = run(&["stop", "-t", "0", &name]);
    assert!(o.status.success(), "{err}");
    assert_eq!(out.trim(), "3");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `kern run -d` prints the box's name alone on stdout, as `docker run -d` prints the id it made, and
/// nothing on stderr; `id=$(kern run -d nginx)` is the name.
/// `kern box -d` takes the name as an argument and keeps stdout empty. `kern rm -f` then prints the
/// three names alone, its "stopped" lines on stderr.
#[test]
fn run_detached_prints_the_name_and_box_does_not() {
    if let Some(why) = no_box_here() {
        eprintln!("skip: {why}");
        return;
    }
    let named = format!("rdn-{}", std::process::id());
    let o = kern()
        .args([
            "run",
            "-d",
            "--name",
            &named,
            "alpine:latest",
            "sleep",
            "30",
        ])
        .output()
        .expect("kern run -d --name");
    let (out, err) = out_err(&o);
    assert!(o.status.success(), "{err}");
    assert_eq!(out, format!("{named}\n"), "{err}");
    // NOTHING ON STDERR, as `docker run -d` writes nothing there (measured, Docker 29.1.3); the
    // narration is `kern box -d`'s.
    assert!(
        !err.contains("started"),
        "`kern run -d` narrates nothing: {err}"
    );
    let o = kern()
        .args(["run", "-d", "alpine:latest", "sleep", "30"])
        .output()
        .expect("kern run -d");
    let (out, err) = out_err(&o);
    assert!(o.status.success(), "{err}");
    let picked = out.trim().to_string();
    assert!(
        !picked.is_empty() && out.lines().count() == 1,
        "{out:?} {err}"
    );
    let boxed = format!("rdb-{}", std::process::id());
    let o = kern()
        .args([
            "box",
            &boxed,
            "-d",
            "--image",
            "alpine:latest",
            "--",
            "sleep",
            "30",
        ])
        .output()
        .expect("kern box -d");
    let (out, err) = out_err(&o);
    let rm = kern()
        .args(["rm", "-f", &named, &picked, &boxed])
        .output()
        .expect("kern rm -f");
    assert!(o.status.success(), "{err}");
    assert_eq!(out, "", "box -d keeps stdout empty");
    let (rm_out, rm_err) = out_err(&rm);
    assert!(
        rm.status.success(),
        "the printed name is one rm takes: {rm_err}"
    );
    assert_eq!(
        rm_out,
        format!("{named}\n{picked}\n{boxed}\n"),
        "rm prints the names it removed and nothing else, as `docker rm`: {rm_err}"
    );
}

/// A box whose `--restart always` its own supervisor keeps (a pod member: compose's services, and
/// every container of kern's Docker API on a network) is not run again after a `kern stop`, and
/// `kern restart` gives it one new run. MEASURED before: the supervisor ran the stopped workload
/// again a second later, `restart` then failed with "already running", and the stop had removed
/// the scratch under that run, which exited 125 on every retry.
#[test]
fn a_supervised_restart_always_box_stays_stopped_and_restarts_once() {
    if let Some(why) = no_box_here() {
        eprintln!("skip: {why}");
        return;
    }
    let (pod, name) = (
        format!("rsp-{}", std::process::id()),
        format!("rsb-{}", std::process::id()),
    );
    let k = |args: &[&str]| kern().args(args).output().expect("kern");
    let ps = || {
        let o = k(&["ps", "--format", "{{.Names}}"]);
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .any(|l| l == name)
    };
    let _ = k(&["pod", "create", &pod]);
    let started = k(&[
        "box",
        &name,
        "-d",
        "--keep",
        "--network",
        &pod,
        "--restart",
        "always",
        "--image",
        "alpine:latest",
        "--",
        "sh",
        "-c",
        "trap 'exit 0' TERM; sleep 60 & wait",
    ]);
    let restarted = k(&["restart", "-t", "5", &name]);
    std::thread::sleep(std::time::Duration::from_millis(2500));
    let up_after_restart = ps();
    let _ = k(&["stop", "-t", "5", &name]);
    std::thread::sleep(std::time::Duration::from_millis(2500));
    let up_after_stop = ps();
    let _ = k(&["rm", "-f", &name]);
    let _ = k(&["pod", "rm", &pod]);
    assert!(started.status.success(), "{}", out_err(&started).1);
    assert!(
        restarted.status.success(),
        "restart: {}",
        out_err(&restarted).1
    );
    assert!(up_after_restart, "the restart's run is up");
    assert!(
        !up_after_stop,
        "a stopped box is not run again by its policy"
    );
}

/// A box behind pasta that connects to a CLOSED port is refused, as under Docker, and does not wait
/// for its client's timeout. MEASURED before, with the pasta Ubuntu 24.04 ships: pasta's RST had no
/// ACK, the box's socket discarded it, and `wget -T20` of a closed port of the host ran its 20 s.
#[test]
fn a_box_behind_pasta_is_refused_by_a_closed_port() {
    if let Some(why) = no_box_here() {
        eprintln!("skip: {why}");
        return;
    }
    if !std::path::Path::new("/usr/bin/pasta").exists()
        && !std::path::Path::new("/bin/pasta").exists()
    {
        eprintln!("skip: no pasta");
        return;
    }
    // The host's own address on its default route: reached through pasta, and a port of it that
    // nothing listens on (a listener bound and closed, so the port was free a moment ago).
    let Some(host) = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|u| u.connect("192.0.2.1:9").map(|()| u))
        .and_then(|u| u.local_addr())
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
    else {
        eprintln!("skip: no address on a default route");
        return;
    };
    let port = std::net::TcpListener::bind((host, 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(1);
    let t = std::time::Instant::now();
    let o = kern()
        .args([
            "run",
            "--rm",
            "alpine:latest",
            "wget",
            "-q",
            "-T",
            "20",
            "-O",
            "-",
            &format!("http://{host}:{port}/"),
        ])
        .output()
        .expect("kern run");
    let took = t.elapsed();
    let (_, err) = out_err(&o);
    assert!(err.contains("refused"), "{err}");
    assert!(
        took < std::time::Duration::from_secs(5),
        "refused after {took:?}"
    );
}

/// `--egress-allow` with no host in it is refused, not dropped: an empty list is no restriction.
/// MEASURED before: `kern run --egress-allow "" alpine wget https://example.org` reached it. Refused
/// while reading the flags, so no box and no image are needed.
#[test]
fn an_egress_allow_with_no_host_is_refused() {
    for v in ["", " ", ","] {
        let o = kern()
            .args(["run", "--rm", "--egress-allow", v, "alpine:latest", "true"])
            .output()
            .expect("kern run");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success(), "{v:?} was accepted: {err}");
        assert!(err.contains("names no host"), "{v:?}: {err}");
    }
}

/// `-d` with `--egress-allow`: the detached box gets its filter (refused before 2026-11-20). Checked
/// with no internet: inside the box the pump answers on the proxy port, which only happens once the
/// filter was delivered the box's PID 1; after `stop` the box is gone with it.
#[test]
fn a_detached_box_gets_its_egress_filter() {
    if let Some(why) = no_box_here() {
        eprintln!("skip: {why}");
        return;
    }
    let name = format!("egd-{}", std::process::id());
    let o = kern()
        .args([
            "box",
            &name,
            "--image",
            "alpine:latest",
            "-d",
            "--egress-allow",
            "example.com",
            "--",
            "sleep",
            "60",
        ])
        .output()
        .expect("kern box -d");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let probe = kern()
        .args(["exec", &name, "--", "sh", "-c", "echo \"$http_proxy\"; nc -z -w 2 127.0.0.1 \"${http_proxy##*:}\" && echo pump-listening"])
        .output()
        .expect("kern exec");
    let out = String::from_utf8_lossy(&probe.stdout).into_owned();
    let ins = kern()
        .args(["inspect", "--json", &name])
        .output()
        .expect("kern inspect");
    let _ = kern().args(["stop", "-t", "0", &name]).output();
    assert!(out.contains("http://127.0.0.1:"), "{out}");
    assert!(
        out.contains("pump-listening"),
        "the detached box's egress pump is not listening: {out}"
    );
    assert!(
        String::from_utf8_lossy(&ins.stdout).contains("\"egress\":\"example.com\""),
        "{}",
        String::from_utf8_lossy(&ins.stdout)
    );
}

/// What stands between a box and its filter is started with an empty environment: it reads none.
#[test]
fn a_box_relay_starts_with_an_empty_environment() {
    if let Some(why) = no_box_here() {
        eprintln!("skip: {why}");
        return;
    }
    let name = format!("egenv-{}", std::process::id());
    let mark = format!("KERN_IT_MARK={name}");
    let o = kern()
        .env("KERN_IT_MARK", &name)
        .args(["box", &name, "--image", "alpine:latest", "-d"])
        .args(["--egress-allow", "example.com", "--", "sleep", "60"])
        .output()
        .expect("kern box -d");
    // This box's own: the supervisor that started it carries the mark, and is its parent.
    let read = |pid: &str, what: &str| {
        let raw = std::fs::read(format!("/proc/{pid}/{what}")).unwrap_or_default();
        String::from_utf8_lossy(&raw).into_owned()
    };
    let mut relays = Vec::new();
    for e in std::fs::read_dir("/proc").expect("/proc").flatten() {
        let pid = e.file_name().to_string_lossy().into_owned();
        if read(&pid, "cmdline").split('\0').nth(1) != Some("__egress-pump") {
            continue;
        }
        let status = read(&pid, "status");
        let parent = status.lines().find_map(|l| l.strip_prefix("PPid:"));
        if parent.is_some_and(|p| read(p.trim(), "environ").contains(&mark)) {
            relays.push(read(&pid, "environ"));
        }
    }
    let _ = kern().args(["stop", "-t", "0", &name]).output();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(relays, [""], "one relay, with nothing in its environment");
}

/// `kern top --json` is one versioned frame and `--stream` one frame a line; `kern version --json`
/// reports the same schema number the frames open with, which is how a reader decides by a number.
#[test]
fn top_json_is_a_versioned_frame_and_the_stream_one_a_line() {
    let v = kern()
        .args(["version", "--json"])
        .output()
        .expect("kern version --json");
    let vs = String::from_utf8_lossy(&v.stdout).into_owned();
    let schema = vs
        .split("\"json_schema\":")
        .nth(1)
        .and_then(|t| t.trim().trim_end_matches('}').parse::<u32>().ok());
    assert!(vs.starts_with("{\"version\":") && schema.is_some(), "{vs}");
    let open = format!("{{\"schema\":{},", schema.unwrap_or(0));
    let one = kern()
        .args(["top", "--json"])
        .output()
        .expect("kern top --json");
    let frame = String::from_utf8_lossy(&one.stdout).into_owned();
    assert!(
        one.status.success(),
        "{}",
        String::from_utf8_lossy(&one.stderr)
    );
    assert_eq!(frame.lines().count(), 1, "{frame}");
    assert!(
        frame.starts_with(&open) && frame.trim_end().ends_with('}'),
        "{frame}"
    );
    for key in [
        "\"host\":{",
        "\"gpus\":[",
        "\"boxes\":[",
        "\"counts\":{",
        "\"services\":{\"docker_api\":",
    ] {
        assert!(frame.contains(key), "{key} missing: {frame}");
    }
    let mut child = kern()
        .args(["top", "--json", "--stream", "--interval", "0.2"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("kern top --json --stream");
    let mut lines = Vec::new();
    if let Some(out) = child.stdout.take() {
        use std::io::BufRead;
        for l in std::io::BufReader::new(out).lines().take(2) {
            lines.push(l.unwrap_or_default());
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines.iter().all(|l| l.starts_with(&open)), "{lines:?}");
    let bad = kern()
        .args(["top", "--json", "--tab", "logs"])
        .output()
        .expect("kern top");
    assert!(!bad.status.success());
}

/// A name longer than the column must widen the column, not shift every row after it.
///
/// FOUR TABLES HAD A FIXED NAME WIDTH and `kern ps` had already been fixed; these are the ones that
/// fix did not reach. `volume ls` and `network ls` are asserted here because they need no box, no
/// user namespace and no busybox, so this guard runs on every host - including the CI runners where
/// the box-based half of it would honestly skip.
///
/// MEASURED BEFORE THE FIX, not supposed: this host already had a compose stack's
/// `CEIJ-GPSDEGoTracker-49cf4a99_postgres_data` (42 chars) in its volume directory, and it pushed
/// SIZE and QUOTA out of line for every row of `volume ls`, header included - a table whose header
/// lines up with no row in it.
///
/// THE TEST OWNS ITS STATE: `XDG_DATA_HOME` moves the volume directory and `XDG_RUNTIME_DIR` the
/// network directory, so it neither reads the developer's real volumes nor leaves anything behind.
/// That also makes the expected width exactly computable, which is the whole assertion: the column
/// is as wide as the longest name, so the cell after it starts at the same offset in the header and
/// in every row.
#[test]
fn a_long_name_widens_the_column_instead_of_shifting_the_row() {
    let tmp = std::env::temp_dir().join(format!("kern-it-colw-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("temp dir");
    let data = tmp.join("data");
    let run = tmp.join("run");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&run).unwrap();
    let k = |args: &[&str]| -> String {
        let o = kern()
            .env("XDG_DATA_HOME", &data)
            .env("XDG_RUNTIME_DIR", &run)
            .args(args)
            .output()
            .expect("run kern");
        String::from_utf8_lossy(&o.stdout).to_string()
    };

    // `NAME` padded to `nw`, then one separator space, in the header AND in every row.
    let aligned = |table: &str, nw: usize, names: &[&str], what: &str| {
        let mut lines = table.lines();
        let header = lines.next().unwrap_or_default();
        let cell =
            |l: &str| -> String { l.chars().take(nw).collect::<String>().trim().to_string() };
        assert_eq!(
            cell(header),
            "NAME",
            "{what}: header NAME cell is not {nw} wide: {header:?}"
        );
        assert_eq!(
            header.chars().nth(nw),
            Some(' '),
            "{what}: no separator after the header's NAME cell: {header:?}"
        );
        for l in lines.filter(|l| !l.trim().is_empty()) {
            assert!(
                names.contains(&cell(l).as_str()),
                "{what}: the first {nw} columns of a row are not one whole name - \
                 the column did not widen and every cell after it is shifted: {l:?}"
            );
            assert_eq!(
                l.chars().nth(nw),
                Some(' '),
                "{what}: no separator after a row's NAME cell: {l:?}"
            );
        }
    };

    // VOLUMES: floor 28, so a 35-character name is what proves the column moved.
    let long_vol = "a-volume-name-that-is-thirty-four-x";
    assert_eq!(long_vol.len(), 35);
    k(&["volume", "create", long_vol]);
    k(&["volume", "create", "shortvol"]);
    aligned(
        &k(&["volume", "ls"]),
        35,
        &[long_vol, "shortvol"],
        "volume ls",
    );

    // NETWORKS: floor 24, so a 29-character name proves the same for that table.
    let long_net = "a-network-name-of-twentyeight";
    assert_eq!(long_net.len(), 29);
    k(&["network", "create", long_net]);
    k(&["network", "create", "net2"]);
    aligned(
        &k(&["network", "ls"]),
        29,
        &[long_net, "net2"],
        "network ls",
    );

    // AND THE FLOOR IS UNCHANGED: with only short names the tables are exactly as wide as they were
    // before any of this, so the fix cannot have quietly reformatted everyone's output.
    k(&["volume", "rm", long_vol]);
    k(&["network", "rm", long_net]);
    aligned(
        &k(&["volume", "ls"]),
        28,
        &["shortvol"],
        "volume ls, short names only",
    );
    aligned(
        &k(&["network", "ls"]),
        24,
        &["net2"],
        "network ls, short names only",
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// No list verb lets a name off disk carry a terminal escape to stdout.
///
/// ENUMERATED, NOT WALKED. `network ls` was found printing `ev^[[2Jil^[]0;PWNED^G` with the ESC and
/// BEL bytes intact, and fixing only that one would have left `pod ls`, which had exactly the same
/// hole and was found by running every list verb against the same planted name instead of inspecting
/// the one already known broken. Both listings walk a state directory and yield every entry
/// verbatim, so what they return is what is ON DISK, not what `create` accepted - the creation-time
/// `valid_resource_name` check does not cover them, and two functions away the REFUSAL for the same
/// name already scrubbed it.
///
/// NOT REACHABLE FROM A BOX TODAY, and this test does not pretend otherwise: planting the directory
/// needs write access to kern's runtime dir, and `-v` refuses to mount that into a box by name. This
/// is the layer under that refusal, and it is cheap to hold.
///
/// THE FIXTURE IS ASSERTED LIVE. A sweep where no verb lists anything passes while testing nothing,
/// so at least one verb must be shown to have actually reached the planted name and neutralised it.
#[test]
fn no_list_verb_carries_a_terminal_escape_off_disk() {
    let tmp = std::env::temp_dir().join(format!("kern-it-esc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let (run, data, conf) = (tmp.join("run"), tmp.join("data"), tmp.join("conf"));
    for d in [&run, &data, &conf] {
        std::fs::create_dir_all(d).expect("temp dir");
    }
    // ESC + a CSI erase-screen, ESC + an OSC title set ending in BEL: the two shapes that repaint or
    // retitle a terminal. `PWNED` is the marker that says the name was actually reached.
    let evil = "ev\u{1b}[2Jil\u{1b}]0;PWNED\u{7}";
    for d in [
        "networks",
        "volumes",
        "pods",
        "secrets",
        "instances",
        "builds",
        "images",
    ] {
        let _ = std::fs::create_dir_all(run.join("kern").join(d).join(evil));
        let _ = std::fs::create_dir_all(run.join("kern").join(d).join(format!("plain-{d}")));
    }
    let _ = std::fs::create_dir_all(data.join("kern/volumes").join(evil));

    let verbs: [&[&str]; 9] = [
        &["network", "ls"],
        &["volume", "ls"],
        &["pod", "ls"],
        &["secret", "ls"],
        &["images"],
        &["ps", "-a"],
        &["stats"],
        &["history", "-n", "10"],
        &["top"],
    ];
    let mut reached = Vec::new();
    for args in verbs {
        let out = kern()
            .env("XDG_RUNTIME_DIR", &run)
            .env("XDG_DATA_HOME", &data)
            .env("XDG_CONFIG_HOME", &conf)
            .args(args)
            .output()
            .expect("run kern");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // Colour is off (not a TTY), so ANY escape here came from the planted name.
        let bad: Vec<char> = text
            .chars()
            .filter(|c| *c == '\u{1b}' || *c == '\u{7}')
            .collect();
        assert!(
            bad.is_empty(),
            "`kern {}` carried {} raw terminal control char(s) off disk: {text:?}",
            args.join(" "),
            bad.len()
        );
        if text.contains("PWNED") {
            reached.push(args.join(" "));
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        !reached.is_empty(),
        "no verb listed the planted name, so this swept nothing; the fixture stopped being live"
    );
    eprintln!("reached and neutralised by: {reached:?}");
}

/// `kern recover` LEAVES A BOX THAT IS STILL BEING BUILT ALONE.
///
/// A box creates its overlay scratch (`<runtime>/kern/scratch/<name>-<pid>/{upper,work,merged}`)
/// before it mounts the overlay and before it writes its registry entry, so during that window it is
/// a directory no live entry names. `recover` removed every such directory, and the other `kern` then
/// mounted over directories that had just been deleted: `mount(overlay) failed: No such file or
/// directory`. MEASURED on 0.30.2: 0 failures in 160 boxes from four workers, 42 in 160 with a
/// `recover` loop beside them. The Python SDK runs `recover` when a prewarmed session closes, which is
/// how several MCP servers on one machine came to break each other's calls.
///
/// Built here without the race, so the verdict does not depend on timing: one scratch directory
/// named for a creator that is ALIVE (this test process) and one for a creator that has EXITED (a
/// child reaped before `recover` runs). The control is the second one - a `recover` that removed
/// nothing would pass the first assertion by doing no work at all.
#[test]
fn recover_keeps_scratch_whose_creator_is_alive_and_removes_the_dead() {
    let runtime = std::env::temp_dir().join(format!("kern-recover-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&runtime);
    let scratch = runtime.join("kern/scratch");
    std::fs::create_dir_all(&scratch).expect("mkdir scratch");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // A pid that existed and does not any more: a child, run to completion and reaped.
    let dead = {
        let mut c = Command::new("true").spawn().expect("spawn true");
        let pid = c.id();
        c.wait().expect("reap true");
        pid
    };
    let alive = std::process::id();
    let in_build = scratch.join(format!("box-in-build-{alive}"));
    let orphan = scratch.join(format!("box-crashed-{dead}"));
    for d in [&in_build, &orphan] {
        for sub in ["upper", "work", "merged"] {
            std::fs::create_dir_all(d.join(sub)).expect("mkdir scratch leaf");
        }
    }

    let out = kern()
        .env("XDG_RUNTIME_DIR", &runtime)
        .arg("recover")
        .output()
        .expect("run kern recover");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(
        in_build.join("upper").is_dir() && in_build.join("work").is_dir(),
        "recover removed the scratch of a box whose creator is still running, which is a box \
         mid-build: its overlay mount would now fail with ENOENT\n{said}"
    );
    assert!(
        !orphan.exists(),
        "the CONTROL: recover must still reclaim the scratch of a creator that has exited, or the \
         assertion above passes by doing nothing\n{said}"
    );
    let _ = std::fs::remove_dir_all(&runtime);
}

/// "NO IMAGES CACHED YET" SAYS WHETHER THAT IS THE WHOLE TRUTH.
///
/// MEASURED from a field report: `rm -rf` over the cache to free space took everything it could and
/// stopped at the files a uid-mapped extraction had left owned by a subordinate uid, so the index was
/// gone and 5.2 MB were not. `kern images` then said "no images cached yet", and `kern rmi` - whose
/// own error sends the reader to `kern images` - said "no such image". Three true sentences
/// composing into a false one, and the reader concluded the files were not kern's.
///
/// No box and no network: a directory under the images root is all the state this needs, which is
/// also why the assertion is exact rather than a timing or a size range.
#[test]
fn an_empty_listing_names_bytes_in_the_cache_that_no_image_claims() {
    let home = std::env::temp_dir().join(format!("kern-it-cachewreck-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let images = home.join("kern/images");
    std::fs::create_dir_all(&images).expect("the images root");
    let listing = |label: &str| -> String {
        let out = kern()
            .env("XDG_CACHE_HOME", &home)
            .arg("images")
            .output()
            .unwrap_or_else(|e| panic!("{label}: run kern images: {e}"));
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };

    // THE CONTROL FIRST: an images root that is really empty gets the plain sentence and no note.
    let empty = listing("empty");
    assert!(empty.contains("no images cached yet"), "{empty}");
    assert!(
        !empty.contains("no image claims"),
        "an empty cache must not be accused of holding anything: {empty}"
    );

    // Now the wreck: a directory the listing cannot read as an image, holding bytes.
    let orphan = images.join("node_22-alpine-deadbeefdeadbeef");
    std::fs::create_dir_all(orphan.join("opt/yarn/lib")).expect("the orphan tree");
    std::fs::write(orphan.join("opt/yarn/lib/cli.js"), vec![b'x'; 4096]).expect("some bytes");
    let said = listing("wrecked");
    assert!(said.contains("no images cached yet"), "{said}");
    assert!(
        said.contains("no image claims") && said.contains("gc --images"),
        "the note must name the state and the tool that reclaims it: {said}"
    );
    assert!(
        said.contains("1 entry"),
        "one directory under the root is one entry, whatever it holds inside: {said}"
    );
    let _ = std::fs::remove_dir_all(&home);
}

/// THE DRY RUN SAYS WHAT `up` WILL SAY ABOUT A PATH THAT LEAVES THE PROJECT, AND `include:` IS READ
/// THROUGH THE REAL COMMAND.
///
/// MEASURED 2026-11-12 on LLMSystems/vLLMux, which keeps its compose file in `deploy/` and builds
/// from `..`: `compose config` printed a clean preview and `compose up` refused "build context '..'
/// escapes the compose directory". And on NVIDIA-Omniverse/usd-search, whose services live in files
/// it `include:`s from `infra/compose/`, kern listed none of them. Both are driven through the
/// binary here, because each defect lived in the command and not in a function a unit test calls.
#[test]
fn compose_config_refuses_a_path_out_of_the_project_and_reads_include() {
    let root = std::env::temp_dir().join(format!("kern-smoke-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("deploy")).expect("fixture dir");
    std::fs::create_dir_all(root.join("infra/compose")).expect("fixture dir");
    let run = |dir: &std::path::Path, body: &str| -> (bool, String) {
        std::fs::write(dir.join("docker-compose.yml"), body).expect("write compose");
        let out = kern()
            .current_dir(dir)
            .env_remove("COMPOSE_PROFILES")
            .args(["compose", "-f", "docker-compose.yml", "config"])
            .output()
            .expect("run kern");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let deploy = root.join("deploy");
    let (ok, said) = run(
        &deploy,
        "services:\n  b:\n    image: alpine\n    build: ..\n",
    );
    let (inside_ok, inside) = run(
        &deploy,
        "services:\n  b:\n    image: alpine\n    volumes:\n      - ./data:/data\n",
    );
    std::fs::write(
        root.join("infra/compose/m.yml"),
        "services:\n  included:\n    image: alpine\n",
    )
    .expect("write included");
    let (inc_ok, inc) = run(
        &root,
        "include:\n  - infra/compose/m.yml\nservices:\n  top:\n    image: alpine\n",
    );
    let _ = std::fs::remove_dir_all(&root);

    assert!(
        !ok && said.contains("escapes the project directory"),
        "config must refuse what up refuses:\n{said}"
    );
    assert!(
        inside_ok,
        "the CONTROL: a path inside the project still passes, or the guard is a blanket:\n{inside}"
    );
    assert!(
        inc_ok && inc.contains("included") && inc.contains("2 service(s)"),
        "an included model's services are part of the stack:\n{inc}"
    );
}

/// ⛔ `--project-root`: THE OPERATOR WIDENS THE PROJECT, the file cannot.
///
/// LLMSystems/vLLMux keeps its compose file in `deploy/` and builds from `..`; docker runs it and
/// kern refused. The refusal stays the default (a downloaded file must not reach `../../.ssh`), it
/// now names the flag, and with the flag the same file passes; a root that does not contain the
/// file is refused, because widening is not moving.
#[test]
fn compose_project_root_widens_the_boundary_and_only_around_the_file() {
    let root = std::env::temp_dir().join(format!("kern-smoke-proot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("repo/deploy")).expect("fixture dir");
    std::fs::create_dir_all(root.join("elsewhere")).expect("fixture dir");
    std::fs::create_dir_all(root.join("repo/data")).expect("fixture dir");
    std::fs::write(
        root.join("repo/deploy/compose.yaml"),
        "services:\n  b:\n    image: alpine\n    build: ..\n    volumes:\n      - ../data:/data\n",
    )
    .expect("write compose");
    let run = |extra: &[&str]| -> (bool, String) {
        let mut args: Vec<String> = vec!["compose".into()];
        args.extend(extra.iter().map(|s| (*s).to_string()));
        args.extend(["-f".into(), "deploy/compose.yaml".into(), "config".into()]);
        let out = kern()
            .current_dir(root.join("repo"))
            .env_remove("COMPOSE_PROFILES")
            .args(&args)
            .output()
            .expect("run kern");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (plain_ok, plain) = run(&[]);
    let repo = root.join("repo").to_string_lossy().into_owned();
    let (wide_ok, wide) = run(&["--project-root", &repo]);
    let other = root.join("elsewhere").to_string_lossy().into_owned();
    let (other_ok, other_said) = run(&["--project-root", &other]);
    let _ = std::fs::remove_dir_all(&root);

    assert!(
        !plain_ok && plain.contains("--project-root"),
        "the default refuses, and the refusal names the way to widen it:\n{plain}"
    );
    assert!(
        wide_ok,
        "the operator's root lets the file's paths reach it:\n{wide}"
    );
    assert!(
        !other_ok && other_said.contains("does not contain"),
        "a root beside the project is refused:\n{other_said}"
    );
}

/// `kern compose <verb> <service>` WITH NO FILE is docker's spelling: the word after the verb is a
/// service and the file is found in the directory. MEASURED in the field: `kern compose up -d
/// immich-machine-learning`, typed as immich's docs write it, answered "reading
/// immich-machine-learning: No such file or directory".
#[test]
fn a_word_after_the_compose_verb_is_a_service_and_the_file_is_discovered() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-disc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("docker-compose.yml"),
        "services:\n  web:\n    image: alpine\n",
    )
    .expect("write");
    let out = kern()
        .current_dir(&dir)
        .env_remove("COMPOSE_PROFILES")
        .args(["compose", "ps", "web"])
        .output()
        .expect("run kern");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !said.contains("reading web"),
        "the service name was read as a compose file:\n{said}"
    );
    assert!(out.status.success(), "{said}");
}

/// ⛔ A COMPOSE FILE CONNECTS NO BUILD TO A HOST SOCKET. FOUND BY AUDIT, rootless: `build.ssh:
/// [x=<a socket in the project>]` and a `RUN --mount=type=ssh` reached the listener, and the same
/// way the user's systemd manager or a docker socket. `-v` refuses a socket; so does `build.ssh`
/// now, unless it is the operator's own agent. The listener is real here, and nothing may connect.
#[test]
fn compose_build_ssh_never_reaches_a_host_socket_the_file_names() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-sshsock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let listener =
        std::os::unix::net::UnixListener::bind(dir.join("host.sock")).expect("bind a socket");
    listener.set_nonblocking(true).expect("nonblocking");
    std::fs::write(
        dir.join("Dockerfile"),
        "FROM scratch\nRUN --mount=type=ssh,id=x true\n",
    )
    .expect("write");
    std::fs::write(
        dir.join("compose.yaml"),
        "services:\n  a:\n    image: kern-smoke-sshsock:1\n    build:\n      context: .\n      ssh:\n        - x=./host.sock\n",
    )
    .expect("write");
    let out = kern()
        .current_dir(&dir)
        .env_remove("SSH_AUTH_SOCK")
        .args(["compose", "build"])
        .output()
        .expect("run kern");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let connected = listener.accept().is_ok();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !out.status.success() && said.contains("not your SSH agent"),
        "a compose file's socket was accepted for a build:\n{said}"
    );
    assert!(
        !connected,
        "something connected to the host socket:\n{said}"
    );
}

/// `compose up <svc>` BUILDS ONLY WHAT IT STARTS, as docker does. MEASURED in the field: `up ollama
/// ollama-webui` on valiantlynx/ollama-docker built the file's `app` service too. Here the other
/// service's build would fail outright, so trying it at all is visible.
#[test]
fn compose_up_of_one_service_does_not_build_the_others() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-onlybuild-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("compose.yaml"),
        "services:\n  a:\n    build: ./no-such-context\n  b:\n    image: kern-smoke-no-such-image:1\n",
    )
    .expect("write");
    let out = kern()
        .current_dir(&dir)
        .env_remove("COMPOSE_PROFILES")
        .args(["compose", "up", "-d", "--pull", "never", "b"])
        .output()
        .expect("run kern");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !said.contains("no-such-context"),
        "the service that was not asked for was built:\n{said}"
    );
}

/// An error says what is wrong in the words that were typed, and its remedy is about that error.
#[test]
fn an_error_names_what_is_wrong_and_what_to_do() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-said-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["run", "config", "data", "cache", "work"] {
        std::fs::create_dir_all(dir.join(d)).expect("dir");
    }
    let said = |args: &[&str]| {
        let out = kern()
            .current_dir(dir.join("work"))
            .env("XDG_RUNTIME_DIR", dir.join("run"))
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .env("XDG_CACHE_HOME", dir.join("cache"))
            .env_remove("KERN_CONFIG")
            .args(args)
            .output()
            .expect("run kern");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let own_config = dir.join("config/kern/kern.toml").display().to_string();
    std::fs::write(dir.join("work/L"), "FROM scratch\nLABEL a=b\n").expect("write");
    // (command, what it must say, what it said and must not)
    let cases: &[(&[&str], &str, &str)] = &[
        (&["validate"], "kern uses its defaults", "os error"),
        (&["validate", "/no/such.toml"], &own_config, "~/.config"),
        (
            &["compose", "ls"],
            "`compose ls` is not implemented",
            "reading ls",
        ),
        (
            &["images", "--filter", "foo=bar"],
            "--filter foo=bar",
            "foo=:",
        ),
        (
            &["run", "--nosuchflag", "x"],
            "`kern run --help`",
            "kern box",
        ),
        (
            &["run", "-p", "99999:80", "x"],
            "99999 is not a port, the highest is 65535",
            "usage:",
        ),
        (&["port", "nope"], "no running box 'nope'", "kern --help"),
        (&["build", "prune"], "kept 0", "20 newest"),
        (&["sandbox", "stats"], "0 runs", "p50"),
        (&["pod", "rm", "nope"], "`kern pod ls`", "kern: no pod"),
        (
            &["run", "--pull", "never", "nosuch:1", "true"],
            "`kern pull nosuch:1`",
            "kern login",
        ),
        (&["pause", "nope"], "named 'nope'", "box to pause"),
        (
            &["volume", "create", "v", "--size", "1q"],
            "'1q' is not a size",
            "usage:",
        ),
        (
            &["builds", "--status", "bogus"],
            "kern builds --status",
            "kern build ",
        ),
        (&["logs", "nope"], "`kern ps -a`", "running boxes"),
        (&["build", "-t", "x", "."], "`-f PATH`", "os error"),
        (&["build", "--check", "-f", "L", "."], "a=b", "cannot read"),
        (
            &["push", "localhost:1/x:1"],
            "exit 7: curl: (7)",
            "exit Some",
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(args, want, not)| {
            let out = said(args);
            (!out.contains(want) || out.contains(not)).then(|| format!("kern {args:?}: {out}"))
        })
        .collect();
    // `kern config` with one setting and no profile names the setting.
    std::fs::create_dir_all(dir.join("config/kern")).expect("dir");
    std::fs::write(
        &own_config,
        "[other]\nx = 1\n[kern] # mine\n# log_max_size = \"2m\"\nlog_max_size = \"1m\"\n",
    )
    .expect("write");
    let config = said(&["config"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        config.contains("log_max_size = \"1m\"")
            && !config.contains("2m")
            && !config.contains("x = 1"),
        "{config}"
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A quota that most containers do not have is not shown as if it were in force.
#[test]
fn every_place_that_shows_a_volume_quota_says_when_it_is_a_limit() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-quota-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let k = |args: &[&str]| {
        let out = kern()
            .env("XDG_DATA_HOME", &dir)
            .args(args)
            .output()
            .expect("run kern");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let when = "is a limit only in a container in the foreground";
    let free = k(&["volume", "create", "qfree"]);
    let ls_free = k(&["volume", "ls"]);
    let made = k(&["volume", "create", "qcap", "--size", "32m"]);
    let edited = k(&["volume", "edit", "qcap", "--size", "64m"]);
    let ls = k(&["volume", "ls"]);
    let inspect = k(&["volume", "inspect", "qcap"]);
    let json = k(&["volume", "ls", "--json"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(made.0, "qcap\n", "stdout is the name and nothing else");
    assert!(made.1.contains(when), "create: {made:?}");
    assert!(edited.1.contains(when), "edit: {edited:?}");
    assert!(ls.0.contains(when), "ls: {ls:?}");
    assert!(inspect.0.contains(when), "inspect: {inspect:?}");
    assert!(!json.0.contains(when), "json: {json:?}");
    assert!(
        !free.1.contains(when) && !ls_free.0.contains(when),
        "no quota, nothing to say: {free:?} {ls_free:?}"
    );
}

/// The size of a built image is what the build added, and `6 B` for an image of 7 MB says so.
#[test]
fn the_size_of_a_built_image_says_it_is_what_the_build_added() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-size-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ctx")).expect("dir");
    std::fs::write(dir.join("ctx/f"), "12345").expect("write");
    let k = |args: &[&str]| {
        let out = kern()
            .env("XDG_CACHE_HOME", dir.join("cache"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .args(args)
            .output()
            .expect("run kern");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let ctx = dir.join("ctx").to_string_lossy().into_owned();
    let build = |tag: &str, file: &str| {
        std::fs::write(dir.join("ctx/Dockerfile"), file).expect("write");
        k(&["build", "-t", tag, &ctx])
    };
    let first = build("sz-base:1", "FROM scratch\nCOPY f /f\n");
    let alone = k(&["images"]);
    let second = build("sz-app:1", "FROM sz-base:1\nCOPY f /g\n");
    let both = k(&["images"]);
    let base = k(&["image", "inspect", "sz-base:1"]);
    let app = k(&["image", "inspect", "sz-app:1"]);
    let builds = k(&["builds", "--json"]);
    let _ = std::fs::remove_dir_all(&dir);
    if first.contains("user namespaces") {
        eprintln!("skip: no user namespaces to build in: {first}");
        return;
    }
    let note = "the SIZE of a built image is what it adds to its base";
    assert!(second.contains("built 'sz-app:1'"), "{second}");
    if builds.contains("\"strategy\":\"flat") {
        // No layers on this host: the image holds a copy of its base, so its size is the whole size.
        assert!(
            !both.contains(note),
            "nothing is left out of the size: {both}"
        );
        assert!(!app.contains("added to"), "{app}");
        return;
    }
    assert!(both.contains(note), "{both}");
    assert!(!alone.contains(note), "no image has a base: {alone}");
    assert!(app.contains("added to sz-base:1"), "{app}");
    assert!(!base.contains("added to"), "{base}");
}

/// ⛔ `image:` + `build:` FOLLOWS DOCKER, MEASURED with Compose v5.0.2: an image that is here (or can
/// be pulled) is used and not rebuilt, one that is not is built, and `--build` builds. kern built
/// every time, so open-webui's `up` was a full build from source where docker downloads the image.
/// Offline: `pull_policy: never`, so "not here" can only mean "build it".
#[test]
fn compose_image_and_build_uses_the_image_when_it_exists_as_docker_does() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-g4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ctx")).expect("dir");
    std::fs::write(dir.join("ctx/Dockerfile"), "FROM scratch\nCOPY f /f\n").expect("write");
    std::fs::write(dir.join("ctx/f"), "x").expect("write");
    std::fs::write(
        dir.join("compose.yaml"),
        "services:\n  s:\n    image: kern-smoke-g4:1\n    build: ./ctx\n    pull_policy: never\n    command: [\"/f\"]\n",
    )
    .expect("write");
    let up = |extra: &[&str]| {
        let mut args = vec!["compose", "-f", "compose.yaml", "up", "-d"];
        args.extend_from_slice(extra);
        let out = kern()
            .current_dir(&dir)
            .env("XDG_CACHE_HOME", dir.join("cache"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .env_remove("COMPOSE_PROFILES")
            .args(&args)
            .output()
            .expect("run kern");
        let _ = kern()
            .current_dir(&dir)
            .env("XDG_CACHE_HOME", dir.join("cache"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .args(["compose", "-f", "compose.yaml", "down"])
            .output();
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let first = up(&[]);
    let second = up(&[]);
    let forced = up(&["--build"]);
    let _ = std::fs::remove_dir_all(&dir);
    if first.contains("user namespaces") {
        eprintln!("skip: no user namespaces to build in: {first}");
        return;
    }
    assert!(
        first.contains("is not available") && first.contains("built 'kern-smoke-g4:1'"),
        "an image that is not here was not built:\n{first}"
    );
    assert!(
        second.contains("using the published image") && !second.contains("built 'kern-smoke-g4:1'"),
        "an image that is here was built again:\n{second}"
    );
    assert!(
        forced.contains("built 'kern-smoke-g4:1'"),
        "`--build` did not build:\n{forced}"
    );
}

/// ⛔ A SERVICE THAT RUNS ITS PUBLISHED IMAGE IS NOT REFUSED FOR A BUILD CONTEXT IT NEVER READS.
/// InvokeAI builds from `..` and names its published image; docker uses the image. The context
/// guard still applies the moment a build is asked for.
#[test]
fn an_unread_build_context_outside_the_project_is_not_refused() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-ctxout-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("proj/docker")).expect("dir");
    std::fs::write(dir.join("proj/Dockerfile"), "FROM scratch\nCOPY f /f\n").expect("write");
    std::fs::write(dir.join("proj/f"), "x").expect("write");
    std::fs::write(
        dir.join("proj/docker/compose.yaml"),
        "services:\n  s:\n    image: kern-smoke-ctxout:1\n    build:\n      context: ..\n    pull_policy: never\n    command: [\"/f\"]\n",
    )
    .expect("write");
    let compose = |extra: &[&str]| {
        let mut args = vec!["compose", "-f", "compose.yaml"];
        args.extend_from_slice(extra);
        let out = kern()
            .current_dir(dir.join("proj/docker"))
            .env("XDG_CACHE_HOME", dir.join("cache"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .env_remove("COMPOSE_PROFILES")
            .args(&args)
            .output()
            .expect("run kern");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    // Put the image in place the way a published one would be: built once, explicitly allowed.
    let seeded = compose(&["--project-root", "..", "build"]);
    let up = compose(&["up", "-d"]);
    let _ = compose(&["down"]);
    let forced = compose(&["up", "-d", "--build"]);
    let _ = compose(&["down"]);
    let _ = std::fs::remove_dir_all(&dir);
    if seeded.contains("user namespaces") {
        eprintln!("skip: no user namespaces to build in: {seeded}");
        return;
    }
    assert!(
        seeded.contains("built 'kern-smoke-ctxout:1'"),
        "the fixture image was not built:\n{seeded}"
    );
    assert!(
        up.contains("using the published image") && !up.contains("escapes the compose directory"),
        "a context nothing reads was refused:\n{up}"
    );
    assert!(
        forced.contains("escapes the compose directory"),
        "`--build` with a context outside the project was not refused:\n{forced}"
    );
}

/// ⛔ INSIDE A GIT REPOSITORY THE REPOSITORY IS THE PROJECT, AND NOTHING OUTSIDE IT IS. Kokoro-FastAPI
/// keeps its compose file in `docker/gpu/` and binds `../../web`; docker accepts it, and kern refused
/// it until `--project-root`. A path leaving the repository is still refused, and a repository that
/// holds the home directory (a dotfiles repository) widens nothing.
#[test]
fn a_compose_file_in_a_git_repository_may_reach_the_repository_and_nothing_else() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-gitroot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join(".git")).expect("dir");
    std::fs::create_dir_all(repo.join("docker/gpu")).expect("dir");
    std::fs::create_dir_all(repo.join("web")).expect("dir");
    std::fs::create_dir_all(dir.join("outside")).expect("dir");
    let config = |bind: &str, home: &std::path::Path| {
        std::fs::write(
            repo.join("docker/gpu/compose.yaml"),
            format!("services:\n  s:\n    image: alpine:3.19\n    volumes:\n      - {bind}:/d\n"),
        )
        .expect("write");
        let out = kern()
            .current_dir(repo.join("docker/gpu"))
            .env("HOME", home)
            .env_remove("COMPOSE_PROFILES")
            .args(["compose", "-f", "compose.yaml", "config"])
            .output()
            .expect("run kern");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let elsewhere = dir.join("home");
    std::fs::create_dir_all(&elsewhere).expect("dir");
    let (in_ok, in_out) = config("../../web", &elsewhere);
    let (out_ok, out_out) = config("../../../outside", &elsewhere);
    let (dot_ok, dot_out) = config("../../web", &repo);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        in_ok && in_out.contains("the project is the git repository"),
        "a path inside the repository was refused:\n{in_out}"
    );
    assert!(
        !out_ok,
        "a path outside the repository was accepted:\n{out_out}"
    );
    assert!(
        !dot_ok,
        "a repository holding HOME widened the project:\n{dot_out}"
    );
}

/// ⛔ `compose exec` IS NOT A DEVICE GRANT: it enters a box the `up` already granted (or refused).
/// MEASURED in the field: jellyfin came up with `--allow-device-grants`, and every `compose exec`
/// after it was refused for a GPU it was not asking for. With nothing running the answer must be
/// "not running", never the grant gate.
#[test]
fn compose_exec_is_not_refused_by_the_device_grant_gate() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-execgate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("compose.yaml"),
        "services:\n  g:\n    image: kern-smoke-no-such-image:1\n    gpus: all\n",
    )
    .expect("write");
    let out = kern()
        .current_dir(&dir)
        .env_remove("COMPOSE_PROFILES")
        .args(["compose", "-f", "compose.yaml", "exec", "-T", "g", "true"])
        .output()
        .expect("run kern");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !said.contains("nothing granted it"),
        "`compose exec` met the device grant gate:\n{said}"
    );
}

/// ⛔ A BIND KERN WILL REFUSE IS REFUSED BEFORE ANYTHING IS BUILT OR PULLED. Kokoro-FastAPI's file
/// downloaded its image for nine minutes and was then refused for a bind outside the project.
#[test]
fn a_refused_bind_is_refused_before_any_build() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-bindfirst-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("proj/ctx")).expect("dir");
    std::fs::create_dir_all(dir.join("outside")).expect("dir");
    std::fs::write(dir.join("proj/ctx/Dockerfile"), "FROM scratch\nCOPY f /f\n").expect("write");
    std::fs::write(dir.join("proj/ctx/f"), "x").expect("write");
    std::fs::write(
        dir.join("proj/compose.yaml"),
        "services:\n  s:\n    build: ./ctx\n    volumes:\n      - ../outside:/o\n",
    )
    .expect("write");
    let out = kern()
        .current_dir(dir.join("proj"))
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env_remove("COMPOSE_PROFILES")
        .args(["compose", "-f", "compose.yaml", "up", "-d"])
        .output()
        .expect("run kern");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !out.status.success() && said.contains("outside"),
        "the bind outside the project was not refused:\n{said}"
    );
    assert!(
        !said.contains("built '"),
        "the service was built before its bind was refused:\n{said}"
    );
}

/// ⛔ A REGISTRY THAT CANNOT BE REACHED IS NOT A REGISTRY SAYING NO. With `image:` + `build:`, kern
/// builds from source when the registry refuses the image (docker's rule); a transfer that broke is
/// no answer about the image, and building the project from source on a line that just failed is the
/// slowest way to fail. MEASURED in the field on Kokoro-FastAPI's file.
#[test]
fn an_unreachable_registry_does_not_turn_into_a_build_from_source() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-unreach-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ctx")).expect("dir");
    std::fs::write(dir.join("ctx/Dockerfile"), "FROM scratch\nCOPY f /f\n").expect("write");
    std::fs::write(dir.join("ctx/f"), "x").expect("write");
    std::fs::write(
        dir.join("compose.yaml"),
        "services:\n  s:\n    image: 127.0.0.1:1/kern-smoke/unreachable:1\n    build: ./ctx\n",
    )
    .expect("write");
    let out = kern()
        .current_dir(&dir)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env_remove("COMPOSE_PROFILES")
        .args(["compose", "-f", "compose.yaml", "up", "-d"])
        .output()
        .expect("run kern");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = kern()
        .current_dir(&dir)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .args(["compose", "-f", "compose.yaml", "down"])
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !out.status.success() && said.contains("could not be fetched"),
        "an unreachable registry was not reported as such:\n{said}"
    );
    assert!(
        !said.contains("built '"),
        "an unreachable registry was taken as \"build it from source\":\n{said}"
    );
}

/// ⛔ A MISSING `env_file:` STOPS THE FILE BEFORE ANYTHING IS FETCHED, as docker's loader stops it
/// ("env file <path> not found", measured with docker compose v5.0.2). kern found out when the box
/// started, after InvokeAI's multi-GB image had been downloaded. The image here is on a registry
/// that cannot be reached, so a fetch attempted first would answer with a different error.
#[test]
fn a_missing_env_file_stops_config_and_up_before_any_fetch() {
    let dir = std::env::temp_dir().join(format!("kern-smoke-envfile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("compose.yaml"),
        "services:\n  s:\n    image: 127.0.0.1:1/kern-smoke/envfile:1\n    env_file:\n      - .env\n  t:\n    image: 127.0.0.1:1/kern-smoke/optional:1\n    env_file:\n      - path: ./absent.env\n        required: false\n",
    )
    .expect("write");
    let run = |args: &[&str]| {
        let out = kern()
            .current_dir(&dir)
            .env("XDG_CACHE_HOME", dir.join("cache"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .env_remove("COMPOSE_PROFILES")
            .args(args)
            .output()
            .expect("run kern");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (cfg_ok, cfg) = run(&["compose", "-f", "compose.yaml", "config"]);
    let (up_ok, up) = run(&["compose", "-f", "compose.yaml", "up", "-d", "s"]);
    let (_, optional) = run(&["compose", "-f", "compose.yaml", "up", "-d", "t"]);
    let _ = std::fs::remove_dir_all(&dir);
    for (ok, said, verb) in [(cfg_ok, &cfg, "config"), (up_ok, &up, "up")] {
        assert!(
            !ok && said.contains("env file") && said.contains(".env not found"),
            "{verb} did not stop on the missing env file:\n{said}"
        );
        assert!(
            !said.contains("could not be fetched") && !said.contains("curl"),
            "{verb} fetched before reading the file:\n{said}"
        );
    }
    assert!(
        !optional.contains("absent.env not found"),
        "`required: false` was refused:\n{optional}"
    );
}

/// `up --abort-on-container-exit --exit-code-from tests` ENDS WHEN THE TEST DOES, with its status.
///
/// MEASURED before the fix with `redis` and a `redis-cli ping` test: a test that exited before `up`
/// began following the logs was skipped, its output never shown, and `up` waited on the database
/// until the CI job's own timeout. One that exited inside the 150 ms start window was reported as
/// "died", exited 1 whatever it returned, and left the database running.
///
/// Three tests, each against a `db` that never exits on its own: a fast one that prints and exits 3,
/// a SILENT one that exits 4 (no log file to follow), and a slow one that exits 0. Each `up` is
/// given a deadline and killed past it, so a hang fails here instead of hanging the suite.
#[test]
fn abort_on_container_exit_returns_the_tests_own_status() {
    let dir = std::env::temp_dir().join(format!("kern-it-abort-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if std::fs::create_dir_all(&dir).is_err() {
        eprintln!("SKIP: could not create a temp project dir");
        return;
    }
    let xdg = std::env::temp_dir().join(format!("kern-it-abort-xdg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&xdg);
    let _ = std::fs::create_dir_all(&xdg);
    let run_within = |args: &[&str], secs: u64| -> (String, Option<i32>, bool) {
        let mut child = match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return (e.to_string(), None, false),
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        let mut hung = false;
        while matches!(child.try_wait(), Ok(None)) {
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                hung = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        match child.wait_with_output() {
            Ok(out) => (
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                out.status.code(),
                hung,
            ),
            Err(e) => (e.to_string(), None, hung),
        }
    };
    let stack = |test_cmd: &str| {
        format!(
            "services:\n  db:\n    image: alpine\n    command: [\"sleep\", \"300\"]\n  tests:\n    \
             image: alpine\n    command: [\"sh\", \"-c\", \"{test_cmd}\"]\n"
        )
    };
    // THE CONTROL: the stack must come up at all on this host, or nothing below can be measured.
    if std::fs::write(dir.join("compose.yml"), stack("sleep 1")).is_err() {
        eprintln!("SKIP: could not write the compose file");
        return;
    }
    let (out, _, _) = run_within(
        &["compose", "-f", "compose.yml", "-p", "abortctl", "up", "-d"],
        60,
    );
    let _ = run_within(
        &["compose", "-f", "compose.yml", "-p", "abortctl", "down"],
        60,
    );
    if !counted_up(&out) {
        eprintln!("SKIP: this host did not bring the control stack up ({out})");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&xdg);
        return;
    }
    let mut failures = Vec::new();
    for (cmd, want, marker) in [
        ("echo T-FAST; exit 3", 3, Some("T-FAST")),
        ("exit 4", 4, None),
        ("sleep 2; echo T-SLOW", 0, Some("T-SLOW")),
    ] {
        let _ = std::fs::write(dir.join("compose.yml"), stack(cmd));
        let args = [
            "compose",
            "-f",
            "compose.yml",
            "-p",
            "abortit",
            "up",
            "--abort-on-container-exit",
            "--exit-code-from",
            "tests",
        ];
        let (out, code, hung) = run_within(&args, 60);
        let (ps, _, _) = run_within(&["ps"], 30);
        let _ = run_within(
            &["compose", "-f", "compose.yml", "-p", "abortit", "down"],
            60,
        );
        if hung {
            failures.push(format!("`{cmd}`: up did not return within 60 s:\n{out}"));
        } else if code != Some(want) {
            failures.push(format!("`{cmd}`: exit {code:?}, want {want}:\n{out}"));
        }
        if marker.is_some_and(|m| !out.contains(m)) {
            failures.push(format!("`{cmd}`: the test's output was not shown:\n{out}"));
        }
        // THIS TEST'S OWN REGISTRY, not the `kern:` warning lines: `kern ps` also reports, on
        // stderr, running boxes recorded under OTHER runtime dirs, and a second checkout running
        // this same suite at the same time has an `abortit-db` of its own. MEASURED on 2026-11-20
        // with another worktree's suite in parallel: 3 of 6 rounds failed on that warning while this
        // registry listed nothing.
        if ps
            .lines()
            .filter(|l| !l.starts_with("kern:"))
            .any(|l| l.contains("abortit-db"))
        {
            failures.push(format!("`{cmd}`: the stack was left running:\n{ps}"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

/// A PUBLISHED PORT REACHES THE BOX'S ADDRESS, AND THE BOX'S NAME IS THAT ADDRESS, as under Docker.
///
/// MEASURED before: `-p` forwarded to the box's `127.0.0.1`, from `127.0.0.1`. A listener bound to
/// loopback only answered 200 to a LAN client, a Redis in protected mode answered `+PONG` to one, and
/// a box's own name resolved to `127.0.0.1` (or, on an image shipping `/etc/hosts`, not at all).
///
/// Two boxes on alpine's `nc`, one bound to `127.0.0.1`, one to every interface: the second is the
/// CONTROL, so a host where nothing can be published at all skips instead of passing. Then the name,
/// standalone and in a pod.
#[test]
fn a_published_port_reaches_the_box_address_and_the_name_is_that_address() {
    let xdg = std::env::temp_dir().join(format!("kern-it-boxaddr-xdg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&xdg);
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> (String, Option<i32>) {
        match kern().env("XDG_RUNTIME_DIR", &xdg).args(args).output() {
            Ok(o) => (
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
                o.status.code(),
            ),
            Err(e) => (e.to_string(), None),
        }
    };
    let free = || {
        std::net::TcpListener::bind(("127.0.0.1", 0))
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .unwrap_or(0)
    };
    let fetch = |port: u16| -> String {
        use std::io::Read;
        for _ in 0..30 {
            if let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                let mut s = String::new();
                let _ = c.read_to_string(&mut s);
                if !s.is_empty() {
                    return s;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        String::new()
    };
    let serve = |bind: &str, word: &str| {
        format!("while true; do echo {word} | nc -l -s {bind} -p 81 >/dev/null 2>&1; done")
    };
    let (lo_port, any_port) = (free(), free());
    let lo_map = format!("{lo_port}:81");
    let any_map = format!("{any_port}:81");
    let lo_cmd = serve("127.0.0.1", "LO-ONLY");
    let any_cmd = serve("0.0.0.0", "ANY-IF");
    let _ = run(&[
        "box", "smlo", "-d", "-p", &lo_map, "--image", "alpine", "--", "sh", "-c", &lo_cmd,
    ]);
    let _ = run(&[
        "box", "smany", "-d", "-p", &any_map, "--image", "alpine", "--", "sh", "-c", &any_cmd,
    ]);
    let any = fetch(any_port);
    // Only a few tries for the loopback one: the control above already waited for the box to be up.
    let lo = {
        use std::io::Read;
        let mut s = String::new();
        if let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", lo_port)) {
            let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let _ = c.read_to_string(&mut s);
        }
        s
    };
    // A box that PUBLISHES has the address and its name resolves to it; one with nothing to reach
    // it skips the address, and its name stays on loopback (that is what spares the SDK's cells).
    let name_port = format!("{}:81", free());
    let (name_alone, _) = run(&[
        "box",
        "--rm",
        "-p",
        &name_port,
        "--image",
        "alpine",
        "--",
        "sh",
        "-c",
        "getent hosts $(hostname)",
    ]);
    let (name_plain, _) = run(&[
        "box",
        "--rm",
        "--image",
        "alpine",
        "--",
        "sh",
        "-c",
        "getent hosts $(hostname); ip -4 addr",
    ]);
    let _ = run(&["pod", "create", "smaddr"]);
    let (name_pod, _) = run(&[
        "box", "smmember", "--rm", "--pod", "smaddr", "--image", "alpine", "--", "getent", "hosts",
        "smmember",
    ]);
    let _ = run(&["stop", "smlo"]);
    let _ = run(&["stop", "smany"]);
    let _ = run(&["pod", "rm", "smaddr"]);
    let _ = std::fs::remove_dir_all(&xdg);
    if !any.contains("ANY-IF") {
        eprintln!(
            "SKIP: this host did not publish the control box's port, so it cannot show the rule"
        );
        return;
    }
    assert!(
        !lo.contains("LO-ONLY"),
        "a listener on the box's 127.0.0.1 only was published: {lo:?}"
    );
    assert!(
        name_alone.contains("192.0.0.8"),
        "a box's own name must resolve to its address: {name_alone:?}"
    );
    assert!(
        name_plain.contains("127.0.0.1") && !name_plain.contains("192.0.0.8"),
        "a box with nothing to reach it must not pay for an address: {name_plain:?}"
    );
    assert!(
        name_pod.contains("192.0.0.8"),
        "a pod member's name must resolve to the pod's address: {name_pod:?}"
    );
}

/// `network_mode: service:X` JOINS X's NETWORK NAMESPACE in a stack with a namespace per service, as
/// under Docker.
///
/// MEASURED before: on a bridge stack the key was not honoured at all (kern said so), so a client put
/// behind a VPN container got a namespace, an address and a route of its own and reached the network
/// directly. Docker, same file: one namespace inode for both, the client sees the VPN's loopback, a
/// peer reaches the client's port at the VPN's name and does not resolve the client's.
///
/// Three services (a third makes the stack a bridge by default). The control is the target's own
/// line: if it never prints, the host cannot run the stack and this skips. Then the refusal Docker
/// makes for `ports:` on a joining service, in Docker's words.
#[test]
fn network_mode_service_joins_the_named_services_namespace() {
    let dir = std::env::temp_dir().join(format!("kern-it-join-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if std::fs::create_dir_all(&dir).is_err() {
        eprintln!("SKIP: could not create a temp project dir");
        return;
    }
    let xdg = std::env::temp_dir().join(format!("kern-it-join-xdg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&xdg);
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> String {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
        {
            Ok(o) => format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => e.to_string(),
        }
    };
    let _ = std::fs::write(
        dir.join("compose.yml"),
        concat!(
            "services:\n",
            "  vpn:\n    image: alpine\n",
            "    command: [\"sh\", \"-c\", \"echo VPN=$$(readlink /proc/self/ns/net); ",
            "while true; do echo CTL | nc -l -s 127.0.0.1 -p 9000; done\"]\n",
            "  client:\n    image: alpine\n    network_mode: \"service:vpn\"\n",
            "    command: [\"sh\", \"-c\", \"sleep 1; echo CLIENT=$$(readlink /proc/self/ns/net) ",
            "LO=$$(nc -w 2 127.0.0.1 9000 </dev/null); sleep 30\"]\n",
            "  peer:\n    image: alpine\n",
            "    command: [\"sh\", \"-c\", \"sleep 2; getent hosts client || echo PEER=unresolved; sleep 30\"]\n",
        ),
    );
    let _ = run(&["compose", "-f", "compose.yml", "-p", "joinit", "up", "-d"]);
    let mut logs = String::new();
    // UP TO 30 s, because `PEER=unresolved` comes when the host's resolver gives up, and that is
    // the host's speed and not kern's. MEASURED in a Debian 13 VM, whose resolver (QEMU's) does not
    // answer a single-label name: `getent hosts client` returned after 10 s, musl's two 5 s tries,
    // and this test, which waited 10, failed on Debian, Fedora 45 and Rocky 10 with the property it
    // checks holding on all three. A desktop's router answers at once.
    for _ in 0..120 {
        logs = run(&["compose", "-f", "compose.yml", "-p", "joinit", "logs"]);
        if logs.contains("CLIENT=") && logs.contains("PEER=") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let _ = run(&["compose", "-f", "compose.yml", "-p", "joinit", "down"]);
    let _ = std::fs::write(
        dir.join("ports.yml"),
        "services:\n  vpn:\n    image: alpine\n    command: [\"sleep\", \"5\"]\n  client:\n    \
         image: alpine\n    network_mode: \"service:vpn\"\n    ports: [\"18402:80\"]\n",
    );
    let refused = run(&["compose", "-f", "ports.yml", "-p", "joinpt", "up", "-d"]);
    let _ = run(&["compose", "-f", "ports.yml", "-p", "joinpt", "down"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    let field = |key: &str| {
        logs.split_whitespace()
            .find_map(|w| w.strip_prefix(key))
            .unwrap_or("")
            .to_string()
    };
    let (vpn, client) = (field("VPN="), field("CLIENT="));
    if vpn.is_empty() {
        eprintln!(
            "SKIP: this host did not bring the stack up, so it cannot show the join:\n{logs}"
        );
        return;
    }
    assert_eq!(
        client, vpn,
        "the client must be in the vpn's network namespace:\n{logs}"
    );
    assert_eq!(field("LO="), "CTL", "and see the vpn's loopback:\n{logs}");
    assert!(
        logs.contains("PEER=unresolved"),
        "a peer does not resolve a joining service:\n{logs}"
    );
    assert!(
        refused.contains("conflicting options: port publishing"),
        "ports on a joining service are refused as Docker refuses them:\n{refused}"
    );
}

/// A BOX WITH OUTBOUND NEVER REACHES WHAT THE HOST KEEPS ON LOOPBACK, by any road out of it.
///
/// MEASURED before the fix, against the real loopback-only services of a development machine (the
/// shape of `kubectl port-forward`, a kind API, a local database): a box in a pod opened 12 of 21
/// tries across 7 such ports, through the gateway pasta answered for and through `host-gateway`.
/// After: 0 of 21, in a pod, on a compose bridge and under `--no-pod`, with `--net` as the control
/// that reached all 7.
///
/// The test owns both listeners, so it needs no service of the host's: one on `127.0.0.1` (must stay
/// shut) and one on every interface (the CONTROL: it must open through `host-gateway`, or this host
/// gives a pod no outbound and the test skips instead of passing).
#[test]
fn a_pod_box_never_reaches_the_hosts_loopback() {
    use std::io::Write as _;
    let Ok(lo) = std::net::TcpListener::bind(("127.0.0.1", 0)) else {
        eprintln!("SKIP: could not bind a loopback listener");
        return;
    };
    let Ok(any) = std::net::TcpListener::bind(("0.0.0.0", 0)) else {
        eprintln!("SKIP: could not bind a wildcard listener");
        return;
    };
    let lo_port = lo.local_addr().map(|a| a.port()).unwrap_or(0);
    let any_port = any.local_addr().map(|a| a.port()).unwrap_or(0);
    for l in [lo, any] {
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let _ = c.write_all(b"HOST\n");
            }
        });
    }
    let xdg = std::env::temp_dir().join(format!("kern-it-hostlo-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> String {
        match kern().env("XDG_RUNTIME_DIR", &xdg).args(args).output() {
            Ok(o) => format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => e.to_string(),
        }
    };
    let probe = format!(
        "gw=$(ip route | awk '/^default/{{print $3; exit}}'); hg=$(awk '$2==\"hg\"{{print $1; exit}}' /etc/hosts); \
         for r in $gw $hg; do nc -z -w 3 $r {lo_port} && echo LO-OPEN-$r; done; \
         nc -z -w 3 $hg {any_port} && echo CONTROL-OPEN; echo DONE"
    );
    let _ = run(&["pod", "create", "hostlo"]);
    let out = run(&[
        "box",
        "--rm",
        "--pod",
        "hostlo",
        "--add-host",
        "hg:host-gateway",
        "--image",
        "alpine",
        "--",
        "sh",
        "-c",
        &probe,
    ]);
    let _ = run(&["pod", "rm", "hostlo"]);
    let _ = std::fs::remove_dir_all(&xdg);
    if !out.contains("CONTROL-OPEN") {
        eprintln!(
            "SKIP: a pod box here cannot reach the host at all, so the rule cannot show:\n{out}"
        );
        return;
    }
    assert!(
        !out.contains("LO-OPEN"),
        "a pod box reached a listener the host keeps on 127.0.0.1:\n{out}"
    );
}

/// `--ssh` ON A TAKEN PORT PRINTS NO `ssh` COMMAND AND LEAVES NO KEYS.
///
/// MEASURED before: a second box asking for an `--ssh` port another box held printed a ready-to-paste
/// `kern: ssh: ssh -p ...` line for a box that never ran, then the refusal, and its key directory
/// stayed in the runtime dir. The port is held here by the test itself, so no sshd is needed: the
/// refusal comes before anything starts.
#[test]
fn an_ssh_box_on_a_taken_port_prints_no_command_and_leaves_no_keys() {
    let Ok(held) = std::net::TcpListener::bind(("127.0.0.1", 0)) else {
        eprintln!("SKIP: could not hold a port");
        return;
    };
    let port = held.local_addr().map(|a| a.port()).unwrap_or(0).to_string();
    let xdg = std::env::temp_dir().join(format!("kern-it-sshport-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let out = match kern()
        .env("XDG_RUNTIME_DIR", &xdg)
        .args([
            "box", "sshtaken", "--ssh", &port, "--image", "alpine", "--", "true",
        ])
        .output()
    {
        Ok(o) => format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => e.to_string(),
    };
    let keys_left = xdg.join("kern/ssh/sshtaken").exists();
    let _ = std::fs::remove_dir_all(&xdg);
    drop(held);
    if !out.contains("cannot publish host port") {
        eprintln!("SKIP: the refusal this test is about did not happen here:\n{out}");
        return;
    }
    assert!(
        !out.contains("kern: ssh: ssh -p"),
        "no ssh command for a box that never ran:\n{out}"
    );
    assert!(!keys_left, "the refused box's keys must be removed");
}

/// A PORT WITH NO HOST NUMBER IS PUBLISHED ON ONE THE KERNEL PICKS, as Docker publishes it.
///
/// MEASURED against `docker run -p`: `80`, `ip::80` and `0:80` publish on a host port Docker picks,
/// the same number for `0.0.0.0` and `[::]`, and `docker port` lists every binding. kern refused all
/// three with its usage line, and compose turned `ports: ["80"]` into a port that was not published,
/// which is how one file runs as several stacks at once (one per pull request). Asserted here: the
/// box answers on the port `kern port` reports, every line carries the same number, and two compose
/// projects of one file get two different ports.
#[test]
fn a_port_with_no_host_number_is_published_on_a_picked_one() {
    use std::io::Read;
    let xdg = std::env::temp_dir().join(format!("kern-it-rport-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let dir = std::env::temp_dir().join(format!("kern-it-rport-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let run = |args: &[&str]| -> (String, String) {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
        {
            Ok(o) => (
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            ),
            Err(e) => (String::new(), e.to_string()),
        }
    };
    let serve = "while true; do echo PICKED | nc -l -p 80 >/dev/null 2>&1; done";
    let (_, started) = run(&[
        "box", "rport", "-d", "-p", "80", "--image", "alpine", "--", "sh", "-c", serve,
    ]);
    let (lines, _) = run(&["port", "rport", "80"]);
    let ports: Vec<u16> = lines
        .lines()
        .filter_map(|l| l.rsplit(':').next())
        .filter_map(|p| p.trim().parse().ok())
        .collect();
    let mut answer = String::new();
    if let Some(p) = ports.first() {
        for _ in 0..20 {
            if let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", *p)) {
                let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                let _ = c.read_to_string(&mut answer);
                if !answer.is_empty() {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    let _ = run(&["stop", "rport"]);
    let _ = std::fs::write(
        dir.join("compose.yml"),
        "services:\n  web:\n    image: alpine\n    command: [\"sleep\", \"30\"]\n    ports: [\"80\"]\n",
    );
    let _ = run(&["compose", "-f", "compose.yml", "-p", "rpa", "up", "-d"]);
    let _ = run(&["compose", "-f", "compose.yml", "-p", "rpb", "up", "-d"]);
    let (a, _) = run(&[
        "compose",
        "-f",
        "compose.yml",
        "-p",
        "rpa",
        "port",
        "web",
        "80",
    ]);
    let (b, _) = run(&[
        "compose",
        "-f",
        "compose.yml",
        "-p",
        "rpb",
        "port",
        "web",
        "80",
    ]);
    let _ = run(&["compose", "-f", "compose.yml", "-p", "rpa", "down"]);
    let _ = run(&["compose", "-f", "compose.yml", "-p", "rpb", "down"]);
    let _ = std::fs::remove_dir_all(&xdg);
    let _ = std::fs::remove_dir_all(&dir);
    if started.contains("error") && !started.contains("publish") {
        eprintln!("SKIP: this host could not start the box:\n{started}");
        return;
    }
    assert!(
        !ports.is_empty(),
        "`kern port` must name the picked port:\n{lines}\n{started}"
    );
    assert!(
        ports.iter().all(|p| *p == ports[0] && *p != 0),
        "one number, never 0: {lines}"
    );
    assert!(
        answer.contains("PICKED"),
        "the box must answer on the picked port: {lines}"
    );
    assert!(
        !a.trim().is_empty() && !b.trim().is_empty() && a.trim() != b.trim(),
        "two projects of one file get two ports: {a:?} {b:?}"
    );
}

/// A stack whose LATER service is refused leaves neither its pod nor its earlier services behind.
///
/// MEASURED with a GPU service asking for a card the host lacks, after a cache and a web service had
/// been prepared: nothing kept running, and the pod stayed `0 up` with its holder alive, one per
/// failed CI job. Two causes, both measured: the guard that removes an empty pod ran BEFORE the gate
/// write ends closed (locals drop in reverse order), so it was itself holding the boxes it waited
/// on; and once that order is right the prepared boxes still leave a few milliseconds after the
/// gates close. The refusal here is a `mem_limit:` below what a box needs, which needs no GPU.
///
/// AS DOCKER'S CREATE PHASE, the refusal now comes before any box is prepared: Docker refused this
/// file's `second` with `Minimum memory limit allowed is 6MB` and `first` was created and not
/// running (measured on Docker Compose 2.40.3). A failure at START is the other case, where the
/// services that started keep running: see `a_service_that_fails_to_start_stops_only_its_dependents`.
#[test]
fn a_later_refused_service_leaves_no_pod_behind() {
    let dir = std::env::temp_dir().join(format!("kern-it-laterref-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-laterref-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> String {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
        {
            Ok(o) => format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => e.to_string(),
        }
    };
    let _ = std::fs::write(
        dir.join("compose.yml"),
        concat!(
            "services:\n",
            "  first:\n    image: alpine\n    command: [\"sleep\", \"60\"]\n",
            "  second:\n    image: alpine\n    depends_on: [first]\n    mem_limit: 64\n",
            "    command: [\"sleep\", \"60\"]\n",
        ),
    );
    let up = run(&["compose", "-f", "compose.yml", "-p", "laterref", "up", "-d"]);
    let pods = run(&["pod", "ls"]);
    let ps = run(&["ps"]);
    let _ = run(&["compose", "-f", "compose.yml", "-p", "laterref", "down"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    if !up.contains("BARE NUMBER IS BYTES") {
        eprintln!("SKIP: the refusal this test is about did not happen here:\n{up}");
        return;
    }
    assert!(
        !pods.contains("laterref"),
        "the pod outlived the failed bring-up:\n{pods}\n{up}"
    );
    assert!(
        !ps.contains("first"),
        "an earlier service outlived the failed bring-up:\n{ps}"
    );
    assert!(
        up.contains("service 'second'") && up.contains("no service was started"),
        "refused before any start, naming the service:\n{up}"
    );
}

/// The process that runs a detached box is killed (`kill -9`, the kernel out of memory): its program
/// ends with it, before kern says so and before `--restart` starts the next one.
///
/// MEASURED before: without a policy the program went on under "exit 137", and `stop` and `rm` left
/// it; with one, two programs wrote to the same volume.
#[test]
fn a_box_whose_runner_is_killed_never_leaves_its_program_running() {
    if let Some(why) = no_box_here() {
        eprintln!("skip: this host cannot build a box: {why}");
        return;
    }
    // The box's programs: `sleep` with this number, by pid. Kern's own processes carry it too, under
    // another name.
    fn programs(mark: &str) -> Vec<i32> {
        std::fs::read_dir("/proc")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
            .filter(|p| {
                std::fs::read(format!("/proc/{p}/cmdline"))
                    .is_ok_and(|c| c == format!("sleep\0{mark}\0").into_bytes())
            })
            .collect()
    }
    fn parent(pid: i32) -> i32 {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        stat.rsplit(')')
            .next()
            .and_then(|r| r.split_whitespace().nth(1)?.parse().ok())
            .unwrap_or(0)
    }
    fn wait(for_what: impl Fn() -> bool) -> bool {
        (0..200).any(|_| {
            for_what() || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                false
            }
        })
    }
    // Killed, or told twice to end, as a session that closes does.
    let killed = &[libc::SIGKILL][..];
    let told_twice = &[libc::SIGHUP, libc::SIGTERM][..];
    for (n, user, policy, how) in [
        (1, "0", None, killed),
        (2, "1000", None, told_twice),
        (3, "0", Some("on-failure:3"), told_twice),
        (4, "1000", Some("on-failure:3"), killed),
    ] {
        let name = format!("it-runner-killed-{n}-{}", std::process::id());
        let mark = format!("9{n}{}", std::process::id());
        let mut c = kern();
        c.args(["box", &name, "-d", "--image", "alpine", "--user", user]);
        if let Some(p) = policy {
            c.args(["--restart", p]);
        }
        let out = c
            .args(["--", "sleep", &mark])
            .output()
            .expect("kern box -d");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(wait(|| programs(&mark).len() == 1), "the program never ran");
        let old = programs(&mark)[0];
        let runner = parent(old);
        assert!(runner > 1, "the program has kern as its parent");
        for signal in how {
            // SAFETY: a pid read a moment ago from the box this test started.
            unsafe { libc::kill(runner, *signal) };
        }
        let gone = wait(|| !programs(&mark).contains(&old));
        // With a policy the next run comes a second later: alone.
        let next = policy.is_none() || wait(|| !programs(&mark).is_empty());
        let now = programs(&mark);
        let _ = kern().args(["stop", &name]).output();
        let _ = kern().args(["rm", &name]).output();
        for p in programs(&mark) {
            // SAFETY: a program with this test's own number, left by a kern that failed the test.
            unsafe { libc::kill(p, libc::SIGKILL) };
        }
        assert!(
            gone,
            "user {user}, {policy:?}: the old program went on, beside {now:?}"
        );
        assert!(next, "user {user}, {policy:?}: it was not started again");
        assert_eq!(
            now.len(),
            usize::from(policy.is_some()),
            "user {user}, {policy:?}"
        );
    }
}

/// A SERVICE'S LOG SPANS ITS RESTARTS AND ENDS AT `down`, as a container's does under Docker.
///
/// MEASURED against Docker on one file: after two `compose restart`s Docker's `logs` held three runs'
/// lines and kern's one, so the output of a run that crashed was gone once it was restarted; and
/// kern kept every run's log file after `down`. Asserted: three runs after two restarts, `--tail k`
/// the last k lines of that history for every k, one run after `down` + `up`.
#[test]
fn a_services_log_spans_its_restarts_and_ends_at_down() {
    let dir = std::env::temp_dir().join(format!("kern-it-logs-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-logs-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> String {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
        {
            Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
            Err(_) => String::new(),
        }
    };
    let _ = std::fs::write(
        dir.join("compose.yml"),
        "services:\n  s:\n    image: alpine\n    command: [\"sh\", \"-c\", \"echo RUN-$$$$; sleep 60\"]\n",
    );
    let c = |verb: &[&str]| {
        let mut a = vec!["compose", "-f", "compose.yml", "-p", "logspan"];
        a.extend_from_slice(verb);
        run(&a)
    };
    let pause = || std::thread::sleep(std::time::Duration::from_millis(800));
    let _ = c(&["up", "-d"]);
    pause();
    let _ = c(&["restart"]);
    pause();
    let _ = c(&["restart"]);
    pause();
    let count = |s: &str| s.lines().filter(|l| l.contains("RUN-")).count();
    let full = c(&["logs"]);
    let all = count(&full);
    // `--tail k` is the last k lines of the whole history, for every k, so some k crosses from the
    // newest run into the one before it. Compared as text, not by counting `RUN-` lines: a run's log
    // can also hold kern's own start-up notes (a non-root host without cgroup delegation writes two),
    // so the lines per run are not known in advance.
    let lines: Vec<&str> = full.lines().collect();
    let tails: Vec<(usize, bool)> = (1..=lines.len())
        .map(|k| {
            let got = c(&["logs", "--tail", &k.to_string()]);
            (
                k,
                got.lines().collect::<Vec<_>>() == lines[lines.len() - k..],
            )
        })
        .collect();
    let _ = c(&["down"]);
    let _ = c(&["up", "-d"]);
    pause();
    let fresh = count(&c(&["logs"]));
    let _ = c(&["down"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    if all == 0 {
        eprintln!("SKIP: this host did not run the service");
        return;
    }
    assert_eq!(all, 3, "three runs after two restarts");
    let wrong: Vec<usize> = tails
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(k, _)| *k)
        .collect();
    assert!(
        wrong.is_empty(),
        "--tail k is not the last k lines for k in {wrong:?}:\n{full}"
    );
    assert_eq!(fresh, 1, "after down + up the history starts over");
}

/// A STACK LEAVES NO EXITED ROW IN `ps -a`: not after `down`, and not beside a restarted service.
///
/// MEASURED against Docker on a 1:1 run of the same files, three ways kern left one. A
/// `network_mode: service:X` sidecar was recorded with no pod, so `down` never found its record (one
/// `exit 137` row per run, four after four runs). A service that exits on its stop signal (sshd) had
/// its supervisor write the record AFTER `down` had cleared them, one run in three. And `restart`
/// left the stopped run's row beside the new box, where Docker restarts one container.
#[test]
fn a_stack_leaves_no_exited_row_after_down_or_a_restart() {
    let dir = std::env::temp_dir().join(format!("kern-it-psa-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-psa-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> String {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
        {
            Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
            Err(_) => String::new(),
        }
    };
    let trap = "[\"sh\", \"-c\", \"trap 'exit 0' TERM; while :; do sleep 1; done\"]";
    let _ = std::fs::write(
        dir.join("compose.yml"),
        format!(
            "services:\n  s:\n    image: alpine\n    command: {trap}\n  back:\n    image: alpine\n    \
             command: {trap}\n  sidecar:\n    image: alpine\n    network_mode: \"service:back\"\n    \
             command: [\"sleep\", \"600\"]\n"
        ),
    );
    let c = |verb: &[&str]| {
        let mut a = vec!["compose", "-f", "compose.yml", "-p", "psa"];
        a.extend_from_slice(verb);
        run(&a)
    };
    let exited = || -> Vec<String> {
        run(&["ps", "-a"])
            .lines()
            .filter(|l| l.contains("psa-") && l.contains(" exit "))
            .map(str::to_string)
            .collect()
    };
    let pause = || std::thread::sleep(std::time::Duration::from_millis(600));
    let _ = c(&["up", "-d"]);
    pause();
    let ran = run(&["ps"]).contains("sidecar");
    let _ = c(&["restart", "s"]);
    pause();
    let after_restart = exited();
    let mut after_down = Vec::new();
    for _ in 0..3 {
        let _ = c(&["down"]);
        after_down.extend(exited());
        let _ = c(&["up", "-d"]);
        pause();
    }
    let _ = c(&["down"]);
    after_down.extend(exited());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    if !ran {
        eprintln!("SKIP: this host did not run the stack");
        return;
    }
    assert!(
        after_restart.is_empty(),
        "a restarted service left an exited row: {after_restart:?}"
    );
    assert!(
        after_down.is_empty(),
        "`down` left exited rows: {after_down:?}"
    );
}

/// A BOX WHOSE WORKLOAD HAS ALREADY EXITED IS NOT WAITED ON FOR ITS GRACE, and keeps its own code.
///
/// MEASURED on WSL2 as an unprivileged user without cgroup delegation: `compose down` of a service
/// that traps SIGTERM beside a `sleep` took 10.3-11.5 s in 5 runs of 12, 0.3 s in the others. The
/// stop signal ended the trapping box before the teardown loop reached it; with no reaper hold its
/// init was already reaped, and the graceful wait, given no init, slept the whole remaining grace.
/// Here `slow` holds the loop for 1 s inside its grace while `fast` exits at once, in both orders.
/// Where a reaper hold exists (a dedicated cgroup) the init stays a zombie and this passes anyway.
#[test]
fn stop_does_not_wait_the_grace_on_a_box_that_already_exited() {
    let xdg = std::env::temp_dir().join(format!("kern-it-stopgone-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> String {
        match kern().env("XDG_RUNTIME_DIR", &xdg).args(args).output() {
            Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
            Err(_) => String::new(),
        }
    };
    let id = std::process::id();
    let (slow, fast) = (format!("stopgone-slow-{id}"), format!("stopgone-fast-{id}"));
    let start = |name: &str, on_term: &str| {
        let script = format!("trap '{on_term}' TERM; while :; do sleep 0.1; done");
        let _ = run(&[
            "box", "--image", "alpine", "-d", "--name", name, "--", "sh", "-c", &script,
        ]);
    };
    let mut timings = Vec::new();
    let mut codes = Vec::new();
    for order in [
        [slow.as_str(), fast.as_str()],
        [fast.as_str(), slow.as_str()],
    ] {
        start(&slow, "sleep 1; exit 0");
        start(&fast, "exit 0");
        std::thread::sleep(std::time::Duration::from_millis(500));
        if !run(&["ps"]).contains(&fast) {
            let _ = run(&["stop", &slow, &fast]);
            let _ = std::fs::remove_dir_all(&xdg);
            eprintln!("SKIP: this host did not run the boxes");
            return;
        }
        let t = std::time::Instant::now();
        let _ = run(&["stop", order[0], order[1]]);
        timings.push(t.elapsed());
        codes.extend(
            run(&["ps", "-a"])
                .lines()
                .filter(|l| l.contains(&fast))
                .map(str::to_string),
        );
        let _ = run(&["rm", &slow]);
        let _ = run(&["rm", &fast]);
    }
    let _ = std::fs::remove_dir_all(&xdg);
    for (i, t) in timings.iter().enumerate() {
        assert!(
            *t < std::time::Duration::from_secs(5),
            "stop order {i} took {t:?}: the grace was waited on a box that had already exited"
        );
    }
    assert!(
        codes.iter().all(|l| l.contains("exit 0")),
        "the box that exited on its signal must keep its code 0: {codes:?}"
    );
}

/// A `kern wait` ALREADY WAITING WHEN `kern stop` ENDS THE BOX PRINTS THE STOP'S CODE.
///
/// The stop ends the supervisor first and records the code after the grace; MEASURED before, the
/// waiter saw the supervisor gone, read no record, and printed "exited without a recorded exit
/// code" (6 in 6 on a kept box, 2 in 3 on a plain one), and `docker wait` beside a `docker stop`
/// through kern's socket answered -1 where Docker answers 137.
#[test]
fn a_wait_begun_before_a_stop_prints_the_stops_code() {
    let xdg = std::env::temp_dir().join(format!("kern-it-waitstop-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> String {
        match kern().env("XDG_RUNTIME_DIR", &xdg).args(args).output() {
            Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
            Err(_) => String::new(),
        }
    };
    let id = std::process::id();
    let mut answers = Vec::new();
    for keep in [false, true] {
        for round in 0..3 {
            let name = format!("waitstop-{keep}-{round}-{id}");
            let mut args = vec!["box", "--image", "alpine", "-d", "--name", &name];
            if keep {
                args.push("--keep");
            }
            args.extend(["--", "sleep", "60"]);
            let _ = run(&args);
            if !run(&["ps"]).contains(&name) {
                let _ = std::fs::remove_dir_all(&xdg);
                eprintln!("SKIP: this host did not run the box");
                return;
            }
            let waiter = kern()
                .env("XDG_RUNTIME_DIR", &xdg)
                .args(["wait", &name])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn();
            std::thread::sleep(std::time::Duration::from_millis(300));
            let _ = run(&["stop", "-t", "1", &name]);
            let answer = waiter
                .and_then(std::process::Child::wait_with_output)
                .map(|o| {
                    format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout).trim(),
                        String::from_utf8_lossy(&o.stderr).trim()
                    )
                })
                .unwrap_or_default();
            answers.push((keep, answer));
            let _ = run(&["rm", "-f", &name]);
        }
    }
    let _ = std::fs::remove_dir_all(&xdg);
    assert!(
        answers.iter().all(|(_, a)| a == "137"),
        "every wait must print the stop's 137: {answers:?}"
    );
}

/// `allow_gpu_grants` IS READ FROM THE OPERATOR'S OWN `kern.toml`, AND GRANTS THE GPU ONLY.
///
/// Through the real config reader, not the decision function: with the key in the operator's config a
/// `gpus: all` service gets past the gate with no flag, while a `devices:` node in the same config is
/// still refused; without it the GPU is refused and the refusal names the key. Whether a card is then
/// found is the host's business, so the assertion is on the gate's sentence alone.
#[test]
fn allow_gpu_grants_is_read_from_the_operators_config_and_grants_the_gpu_only() {
    let base = std::env::temp_dir().join(format!("kern-it-gpugrant-{}", std::process::id()));
    let (dir, cfg_on, cfg_off, xdg) = (
        base.join("p"),
        base.join("on"),
        base.join("off"),
        base.join("xdg"),
    );
    for d in [&dir, &cfg_on.join("kern"), &cfg_off.join("kern"), &xdg] {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(
        cfg_on.join("kern/kern.toml"),
        "[kern]\nallow_gpu_grants = true\n",
    );
    let _ = std::fs::write(cfg_off.join("kern/kern.toml"), "[kern]\n");
    let _ = std::fs::write(
        dir.join("gpu.yml"),
        "services:\n  g:\n    image: alpine\n    command: [\"true\"]\n    gpus: all\n",
    );
    let _ = std::fs::write(
        dir.join("dev.yml"),
        "services:\n  d:\n    image: alpine\n    command: [\"true\"]\n    devices:\n      - \"/dev/null:/dev/null\"\n",
    );
    let up = |file: &str, cfg: &std::path::Path| -> String {
        let out = kern()
            .current_dir(&dir)
            .env("XDG_CONFIG_HOME", cfg)
            .env("XDG_RUNTIME_DIR", &xdg)
            .env_remove("KERN_CONFIG")
            .args(["compose", "-f", file, "-p", "gpugrant", "up", "-d"])
            .output();
        let _ = kern()
            .current_dir(&dir)
            .env("XDG_CONFIG_HOME", cfg)
            .env("XDG_RUNTIME_DIR", &xdg)
            .env_remove("KERN_CONFIG")
            .args(["compose", "-f", file, "-p", "gpugrant", "down"])
            .output();
        match out {
            Ok(o) => format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => e.to_string(),
        }
    };
    let gpu_on = up("gpu.yml", &cfg_on);
    let gpu_off = up("gpu.yml", &cfg_off);
    let dev_on = up("dev.yml", &cfg_on);
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        !gpu_on.contains("nothing granted it"),
        "allow_gpu_grants in the operator's config grants the GPU with no flag:\n{gpu_on}"
    );
    assert!(
        gpu_off.contains("nothing granted it") && gpu_off.contains("allow_gpu_grants (GPUs only)"),
        "without the key the GPU is refused and the refusal names it:\n{gpu_off}"
    );
    assert!(
        dev_on.contains("--allow-device-grants") && dev_on.contains("/dev/null"),
        "allow_gpu_grants does not grant a `devices:` node:\n{dev_on}"
    );
}

/// `compose ps -q SERVICE` NAMES THAT SERVICE, BY AN ID THAT A RECREATE CHANGES.
///
/// MEASURED against Docker on a selective-recreate check (change one service, `up -d`, compare
/// `ps -q` of each before and after): kern recreated only the changed service, as Docker did, and the
/// check still failed, for two reasons. `ps -q stable` printed every service of the stack, and it
/// printed names, which a recreate does not change. Asserted: one line per named service; the
/// unchanged service keeps its id and the changed one gets a new one; the JSON `ID` is the same id.
#[test]
fn compose_ps_q_names_the_service_by_an_id_a_recreate_changes() {
    let dir = std::env::temp_dir().join(format!("kern-it-psq-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-psq-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let file = |mark: &str| {
        let _ = std::fs::write(
            dir.join("compose.yml"),
            format!(
                "services:\n  stable:\n    image: alpine\n    command: [\"sleep\", \"600\"]\n  moving:\n    \
                 image: alpine\n    environment:\n      MARK: {mark}\n    command: [\"sleep\", \"600\"]\n"
            ),
        );
    };
    let c = |verb: &[&str]| -> String {
        let mut a = vec!["compose", "-f", "compose.yml", "-p", "psq"];
        a.extend_from_slice(verb);
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(&a)
            .output()
        {
            Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            Err(_) => String::new(),
        }
    };
    file("one");
    let _ = c(&["up", "-d"]);
    let (s1, m1, all) = (
        c(&["ps", "-q", "stable"]),
        c(&["ps", "-q", "moving"]),
        c(&["ps", "-q"]),
    );
    let json = c(&["ps", "--format", "json", "stable"]);
    file("two");
    let _ = c(&["up", "-d"]);
    let (s2, m2) = (c(&["ps", "-q", "stable"]), c(&["ps", "-q", "moving"]));
    let _ = c(&["down"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    if all.is_empty() {
        eprintln!("SKIP: this host did not run the stack");
        return;
    }
    assert_eq!(
        all.lines().count(),
        2,
        "`ps -q` lists both services: {all:?}"
    );
    assert_eq!(
        s1.lines().count(),
        1,
        "`ps -q stable` lists that service alone: {s1:?}"
    );
    assert!(
        s1.parse::<u32>().is_ok() && m1.parse::<u32>().is_ok(),
        "`ps -q` prints an id: {s1:?} {m1:?}"
    );
    assert!(
        json.contains(&format!("\"ID\":\"{s1}\"")),
        "the JSON carries the same id: {json}"
    );
    assert!(
        !json.contains("psq-moving"),
        "`ps --format json stable` is that service alone: {json}"
    );
    assert_eq!(
        s1, s2,
        "the unchanged service was not recreated, so its id is the same"
    );
    assert_ne!(
        m1, m2,
        "the changed service was recreated, so its id is new"
    );
}

/// `compose down` DOES NOT WAIT FOR A PROGRAM THAT CANNOT HEAR THE STOP AND IS DOING NOTHING. MEASURED
/// before: 10,020 ms for one `httpd`, and for one `sleep`, which nothing but the kill could end. With `-t`
/// the seconds asked for are waited.
#[test]
fn compose_down_ends_an_idle_deaf_service_at_once() {
    let dir = std::env::temp_dir().join(format!("kern-it-idle-{}", std::process::id()));
    let xdg = dir.join("rt");
    std::fs::create_dir_all(&xdg).expect("runtime dir");
    std::fs::write(
        dir.join("compose.yml"),
        "services:\n  a:\n    image: alpine\n    command: sleep 9999\n",
    )
    .expect("compose file");
    let c = |verb: &[&str]| {
        let out = kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(["compose", "-f", "compose.yml", "-p", "idle"])
            .args(verb)
            .output()
            .expect("run kern");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let down = |verb: &[&str]| {
        let _ = c(&["up", "-d"]);
        std::thread::sleep(std::time::Duration::from_millis(500));
        let ran = c(&["ps"]).contains("idle");
        let t = std::time::Instant::now();
        let _ = c(verb);
        (ran, t.elapsed())
    };
    let (ran, at_once) = down(&["down"]);
    let (_, asked) = down(&["down", "-t", "2"]);
    let _ = std::fs::remove_dir_all(&dir);
    if !ran {
        eprintln!("SKIP: this host did not run the stack");
        return;
    }
    assert!(at_once < std::time::Duration::from_secs(3), "{at_once:?}");
    assert!(asked >= std::time::Duration::from_secs(2), "{asked:?}");
}

/// A COMPOSE TEARDOWN AND `kern stop` LET AN INIT THAT CANNOT HEAR SIGTERM FINISH ITS WORK INSIDE ITS GRACE,
/// AS DOCKER DOES.
///
/// MEASURED against Docker: a service whose PID 1 is Python with no SIGTERM handler (it catches only
/// SIGINT, `SigCgt 0x2`, so the kernel discards a SIGTERM to a namespace's init) printed its result
/// under Docker, which waits the grace before SIGKILL, and nothing under kern, which killed it on the
/// spot. The same init here, finishing a 2 s job in-process (no child the stop signal could reach):
/// both must let it write its file and return well inside the 10 s grace. `kern stop` killed it at once up
/// to 0.63.8; what must end at once is a program with nothing left to do.
#[test]
fn compose_down_and_kern_stop_let_a_deaf_init_finish() {
    let dir = std::env::temp_dir().join(format!("kern-it-deaf-{}", std::process::id()));
    let out = dir.join("out");
    let _ = std::fs::create_dir_all(&out);
    let xdg = std::env::temp_dir().join(format!("kern-it-deaf-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let job = "import time; time.sleep(2); open('/out/done', 'w').write('DONE')";
    let _ = std::fs::write(
        dir.join("compose.yml"),
        format!(
            "services:\n  job:\n    image: python:3.12-slim\n    volumes:\n      - ./out:/out\n    command: [\"python3\", \"-c\", \"{job}\"]\n"
        ),
    );
    let run = |args: &[&str]| {
        kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };
    let pause = || std::thread::sleep(std::time::Duration::from_millis(1000));
    let _ = run(&["compose", "-f", "compose.yml", "-p", "deaf", "up", "-d"]);
    pause();
    let ran = run(&["ps"]).contains("job");
    let t = std::time::Instant::now();
    let _ = run(&["compose", "-f", "compose.yml", "-p", "deaf", "down"]);
    let down = t.elapsed();
    let finished = std::fs::read_to_string(out.join("done")).unwrap_or_default();
    let _ = std::fs::remove_file(out.join("done"));
    let spec = format!("{}:/out", out.display());
    let name = format!("deaf-stop-{}", std::process::id());
    let _ = run(&[
        "box",
        "--image",
        "python:3.12-slim",
        "-d",
        "--name",
        &name,
        "-v",
        &spec,
        "--",
        "python3",
        "-c",
        job,
    ]);
    pause();
    let t = std::time::Instant::now();
    let _ = run(&["stop", &name]);
    let stop = t.elapsed();
    let after_stop = std::fs::read_to_string(out.join("done")).unwrap_or_default();
    let _ = run(&["rm", &name]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    if !ran {
        eprintln!("SKIP: this host did not run the stack");
        return;
    }
    assert_eq!(
        finished.trim(),
        "DONE",
        "compose down let the job finish inside its grace"
    );
    assert!(
        down > std::time::Duration::from_millis(500),
        "it waited for the job: {down:?}"
    );
    assert!(
        down < std::time::Duration::from_secs(6),
        "and returned when it ended: {down:?}"
    );
    assert_eq!(after_stop.trim(), "DONE", "and so did kern stop");
    assert!(
        stop < std::time::Duration::from_secs(6),
        "which returned when it ended: {stop:?}"
    );
}

/// A COMPOSE TEARDOWN SIGNALS THE INIT, NOT ITS CHILDREN, AS DOCKER DOES.
///
/// MEASURED against Docker on `sh -c 'sleep 3; date > /out/done'` stopped at 1 s: the shell is PID 1
/// and cannot hear SIGTERM, Docker signals only it, so the `sleep` ran to its end and the file was
/// written 1.95 s into a 2.2 s `down`. kern signalled the whole process group, which killed the
/// `sleep` at once and ran the script's next command at stop time. Asserted: the file is written
/// when the `sleep` ends, not when `down` begins.
#[test]
fn compose_down_signals_the_init_and_not_its_children() {
    let dir = std::env::temp_dir().join(format!("kern-it-grp-{}", std::process::id()));
    let out = dir.join("out");
    let _ = std::fs::create_dir_all(&out);
    let xdg = std::env::temp_dir().join(format!("kern-it-grp-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let _ = std::fs::write(
        dir.join("compose.yml"),
        "services:\n  job:\n    image: alpine\n    volumes:\n      - ./out:/out\n    \
         command: [\"sh\", \"-c\", \"sleep 2; echo DONE > /out/done\"]\n",
    );
    let c = |verb: &[&str]| {
        let mut a = vec!["compose", "-f", "compose.yml", "-p", "grp"];
        a.extend_from_slice(verb);
        kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(&a)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };
    let _ = c(&["up", "-d"]);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let ran = c(&["ps"]).contains("job");
    let began = std::time::Instant::now();
    let watch = std::thread::spawn({
        let done = out.join("done");
        move || {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
            while std::time::Instant::now() < until {
                if done.exists() {
                    return Some(std::time::Instant::now());
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            None
        }
    });
    let _ = c(&["down"]);
    let written = watch.join().ok().flatten();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    if !ran {
        eprintln!("SKIP: this host did not run the stack");
        return;
    }
    let at = written.map(|w| w.duration_since(began));
    assert!(
        at.is_some_and(|a| a > std::time::Duration::from_millis(900)),
        "the file is written when the `sleep` ends (about 1.5 s in), not at the stop signal: {at:?}"
    );
}

/// `compose top` IS DOCKER'S TABLE, AND `--abort-on-container-exit` KEEPS STREAMING WHILE IT STOPS.
///
/// MEASURED against Docker Compose v5: `top` printed one table with SERVICE # UID PID PPID C STIME
/// TTY TIME CMD where kern printed PID and COMMAND under a header per service; and with one service
/// exiting at once beside one still working, Docker's `up --abort-on-container-exit` printed the
/// working service's last lines while the stack stopped, which kern, ending the follow at the first
/// exit, did not.
#[test]
fn compose_top_is_dockers_table_and_abort_streams_while_it_stops() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-it-top-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-top-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let run = |args: &[&str]| -> String {
        kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };
    let _ = std::fs::write(
        dir.join("top.yml"),
        "services:\n  ops:\n    image: alpine\n    command: [\"sleep\", \"600\"]\n",
    );
    let _ = run(&["compose", "-f", "top.yml", "-p", "toptab", "up", "-d"]);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let top = run(&["compose", "-f", "top.yml", "-p", "toptab", "top"]);
    let _ = run(&[
        "compose", "-f", "top.yml", "-p", "toptab", "down", "-t", "0",
    ]);
    let _ = std::fs::write(
        dir.join("abort.yml"),
        "services:\n  quick:\n    image: alpine\n    command: [\"true\"]\n  slow:\n    image: alpine\n    \
         command: [\"sh\", \"-c\", \"echo SLOW-START; sleep 2; echo SLOW-DONE\"]\n",
    );
    let abort = run(&[
        "compose",
        "-f",
        "abort.yml",
        "-p",
        "abortlog",
        "up",
        "--abort-on-container-exit",
    ]);
    let _ = run(&["compose", "-f", "abort.yml", "-p", "abortlog", "down"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    if !top.contains("ops") {
        eprintln!("SKIP: this host did not run the stack:\n{top}");
        return;
    }
    // A host with no delegated cgroup cannot list a box's processes, and `top` says so; the table
    // is then not asserted, the abort below still is.
    if !top.contains("no delegated cgroup") {
        let mut lines = top.lines();
        let header: Vec<&str> = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect();
        assert_eq!(
            header,
            ["SERVICE", "#", "UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"],
            "Docker's columns:\n{top}"
        );
        let row: Vec<&str> = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect();
        assert!(
            row.first() == Some(&"ops") && row.get(3).is_some_and(|p| p.parse::<u32>().is_ok()),
            "a row per process, service first and a numeric pid:\n{top}"
        );
    }
    assert!(
        abort.contains("SLOW-START") && abort.contains("SLOW-DONE"),
        "the working service's lines are streamed while the stack stops:\n{abort}"
    );
}

/// A COMPOSE STOP OF A `restart: always` SERVICE THAT EXITS ON ITS SIGNAL DOES NOT BRING IT BACK.
///
/// A compose stop signals the init alone, as Docker does, so the supervisor never hears it and would
/// restart a workload that exited on SIGTERM; it is ended once the workload has. Asserted against the
/// shape Docker was measured on (a `trap 'exit 0' TERM` loop under `restart: always`): nothing of the
/// stack is running three seconds after `down`, past the restart policy's first one-second backoff.
#[test]
fn compose_down_of_a_restart_always_service_does_not_bring_it_back() {
    let dir = std::env::temp_dir().join(format!("kern-it-rchk-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-rchk-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    // A marker in the workload's own command line: a box restarted after `down` removed its record is
    // invisible to `kern ps`, so the host's process table is what is read.
    let marker = format!("rchk-marker-{}", std::process::id());
    let _ = std::fs::write(
        dir.join("compose.yml"),
        format!(
            "services:\n  svc:\n    image: alpine\n    restart: always\n    \
             command: [\"sh\", \"-c\", \"trap 'exit 0' TERM; while :; do sleep 1; done\", \"{marker}\"]\n"
        ),
    );
    let run = |args: &[&str]| -> String {
        kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };
    let running = || -> usize {
        std::fs::read_dir("/proc")
            .map(|rd| {
                rd.flatten()
                    .filter(|e| {
                        std::fs::read(e.path().join("cmdline"))
                            .is_ok_and(|c| String::from_utf8_lossy(&c).contains(&marker))
                    })
                    .count()
            })
            .unwrap_or(0)
    };
    let _ = run(&["compose", "-f", "compose.yml", "-p", "rchk", "up", "-d"]);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let ran = running();
    let _ = run(&["compose", "-f", "compose.yml", "-p", "rchk", "down"]);
    std::thread::sleep(std::time::Duration::from_secs(4));
    let after = running();
    let _ = run(&[
        "compose",
        "-f",
        "compose.yml",
        "-p",
        "rchk",
        "down",
        "-t",
        "0",
    ]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    if ran == 0 {
        eprintln!("SKIP: this host did not run the stack");
        return;
    }
    assert_eq!(
        after, 0,
        "no process of the service runs after `down`, restart policy or not"
    );
}

/// A MISSING BIND SOURCE IS CREATED 0755, THE MODE DOCKER'S DAEMON GIVES IT.
///
/// MEASURED on one file under both: Docker created `./shared_data` as `root:root 755`, kern as the
/// user with the user's umask (`775` under umask 002), so the group could write a directory Docker
/// keeps closed. Asserted: no group or other write bit (the umask may only take bits away).
#[test]
fn a_missing_bind_source_is_created_without_group_write() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("kern-it-mode-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-mode-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let _ = std::fs::write(
        dir.join("compose.yml"),
        "services:\n  s:\n    image: alpine\n    command: [\"true\"]\n    volumes:\n      - ./made_here:/data\n",
    );
    // UMASK 002, the common user default, under which the difference shows: with 022 the user's
    // umask alone already gives 755.
    let mut up = kern();
    up.current_dir(&dir).env("XDG_RUNTIME_DIR", &xdg).args([
        "compose",
        "-f",
        "compose.yml",
        "-p",
        "mode",
        "up",
        "--abort-on-container-exit",
    ]);
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `umask` is async-signal-safe and touches only the child's own process state.
        unsafe {
            up.pre_exec(|| {
                libc::umask(0o002);
                Ok(())
            });
        }
    }
    let _ = up.output();
    let mode = std::fs::metadata(dir.join("made_here")).map(|m| m.permissions().mode() & 0o777);
    let _ = kern()
        .current_dir(&dir)
        .env("XDG_RUNTIME_DIR", &xdg)
        .args(["compose", "-f", "compose.yml", "-p", "mode", "down"])
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    let Ok(mode) = mode else {
        eprintln!("SKIP: the bind source was not created on this host");
        return;
    };
    assert_eq!(
        mode & 0o022,
        0,
        "created {mode:o}: no group or other write, as Docker's 755"
    );
}

/// `ipc: "service:X"` SHARES X'S IPC NAMESPACE AND /dev/shm WHEN X IS `shareable`, AND IS REFUSED
/// WHEN IT IS NOT, AS DOCKER DOES BOTH.
///
/// MEASURED against Docker Compose v5 on one file: the consumer read what the producer wrote to
/// `/dev/shm` with the producer `ipc: shareable`, and Docker refused the file with "non-shareable
/// IPC" without it. kern applied neither: every service kept its own IPC namespace and `/dev/shm`,
/// with a warning. Asserted: the data, the SAME IPC namespace inode on both sides, and the refusal.
#[test]
fn ipc_service_shares_a_shareable_donors_namespace_and_shm() {
    let dir = std::env::temp_dir().join(format!("kern-it-ipc-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-ipc-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let producer_cmd =
        r#"readlink /proc/self/ns/ipc > /dev/shm/ns; echo data-sync > /dev/shm/p; sleep 30"#;
    // `$$` because Compose interpolates `$` in the file, as Docker does.
    let consumer_cmd = r#"sleep 1; cat /dev/shm/p; [ "$$(readlink /proc/self/ns/ipc)" = "$$(cat /dev/shm/ns)" ] && echo SAME_IPC_NS"#;
    let file = |shareable: bool| {
        let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            "services:\n  producer:\n    image: alpine\n{}    command: [\"sh\", \"-c\", \"{}\"]\n  consumer:\n    image: alpine\n    ipc: \"service:producer\"\n    command: [\"sh\", \"-c\", \"{}\"]\n",
            if shareable { "    ipc: shareable\n" } else { "" },
            quote(producer_cmd),
            quote(consumer_cmd),
        )
    };
    let up = |f: &str| -> (Option<i32>, String) {
        let _ = std::fs::write(dir.join("compose.yml"), f);
        let out = kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args([
                "compose",
                "-f",
                "compose.yml",
                "-p",
                "ipcs",
                "up",
                "--abort-on-container-exit",
                "--exit-code-from",
                "consumer",
            ])
            .output();
        let _ = kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args([
                "compose",
                "-f",
                "compose.yml",
                "-p",
                "ipcs",
                "down",
                "-t",
                "0",
            ])
            .output();
        match out {
            Ok(o) => (
                o.status.code(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            ),
            Err(e) => (None, e.to_string()),
        }
    };
    let (rc, shared) = up(&file(true));
    // Read right after the shareable stack's `down`: the next start of a box of that name clears a
    // stale directory too, so reading at the end would not see a teardown that forgot it.
    let left = std::fs::read_dir(xdg.join("kern").join("shm"))
        .map(|d| d.count())
        .unwrap_or(0);
    // A STALE DIRECTORY, as a box killed before its teardown leaves one: a donor started without
    // `shareable` must not be joinable because of it.
    let _ = std::fs::create_dir_all(xdg.join("kern").join("shm").join("ipcs-producer"));
    let (_, refused) = up(&file(false));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    if !shared.contains("consumer") {
        eprintln!("SKIP: this host did not run the stack:\n{shared}");
        return;
    }
    assert!(
        shared.contains("data-sync"),
        "the consumer reads the producer's /dev/shm:\n{shared}"
    );
    assert!(
        shared.contains("SAME_IPC_NS"),
        "and is in its IPC namespace:\n{shared}"
    );
    assert_eq!(rc, Some(0), "the consumer's own status:\n{shared}");
    assert!(
        refused.contains("non-shareable IPC"),
        "a donor that is not shareable is refused:\n{refused}"
    );
    assert_eq!(left, 0, "the shared memory directory goes with the stack");
}

/// A HOST PORT RANGE ONTO ONE BOX PORT GIVES EACH BOX A FREE PORT OF IT, AS DOCKER DOES.
///
/// MEASURED against Docker Compose v5: `ports: ["8080-8095:80"]` under `--scale web=15` gave each
/// replica a different port of the range. kern refused the spec as malformed. Asserted with the
/// first port of the range held by this test: the first box takes the second port, the next box the
/// third, and a box finding the whole range taken is refused in Docker's words.
#[test]
fn a_host_port_range_onto_one_box_port_picks_a_free_port_of_it() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let xdg = std::env::temp_dir().join(format!("kern-it-range-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let Ok(held) = std::net::TcpListener::bind("0.0.0.0:18320") else {
        eprintln!("SKIP: port 18320 is not free on this host");
        return;
    };
    let run = |args: &[&str]| -> (Option<i32>, String) {
        match kern().env("XDG_RUNTIME_DIR", &xdg).args(args).output() {
            Ok(o) => (
                o.status.code(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            ),
            Err(e) => (None, e.to_string()),
        }
    };
    let id = std::process::id();
    let names: Vec<String> = (1..=3).map(|n| format!("range-{n}-{id}")).collect();
    let mut started = Vec::new();
    for n in &names {
        started.push(run(&[
            "box",
            "--image",
            "alpine",
            "-d",
            "--name",
            n,
            "-p",
            "18320-18322:80",
            "--",
            "sleep",
            "30",
        ]));
    }
    let (_, ps) = run(&["ps"]);
    for n in &names {
        let _ = run(&["stop", n]);
        let _ = run(&["rm", n]);
    }
    drop(held);
    let _ = std::fs::remove_dir_all(&xdg);
    // A refusal of the SPEC is the defect this test is about, never a reason to skip. A refusal is a
    // FAILED start that talks about ports: a started box also says "port" now, in the `bound
    // 0.0.0.0 - box port 80 is reachable` notice that reaches the launcher instead of the box's log.
    assert!(
        !(started[0].0 != Some(0) && started[0].1.contains("port")),
        "the range spec is accepted: {:?}",
        started[0]
    );
    if !ps.contains(&names[0]) {
        eprintln!("SKIP: this host did not run the box:\n{ps}");
        return;
    }
    let row = |n: &str| {
        ps.lines()
            .find(|l| l.contains(n))
            .unwrap_or_default()
            .to_string()
    };
    assert!(
        row(&names[0]).contains(":18321->80"),
        "the first free port of the range:\n{ps}"
    );
    assert!(
        row(&names[1]).contains(":18322->80"),
        "the next one for the next box:\n{ps}"
    );
    assert!(
        started[2].1.contains("port is already allocated"),
        "a box finding the range taken is refused in Docker's words: {:?}",
        started[2]
    );
}

/// `--scale` AND `deploy.replicas` RUN ONE BOX PER REPLICA, AS DOCKER DOES.
///
/// MEASURED against Docker Compose v5: `up -d --scale web=3` on `ports: ["18180-18183:80"]` gave
/// three containers, each on its own port of the range, with `compose port --index N` answering each;
/// `deploy.replicas: 2` started two; a fixed host port under `--scale 2` was refused for the second
/// replica with "port is already allocated". kern refused `--scale` and ran one box per service.
#[test]
fn scale_and_deploy_replicas_run_one_box_per_replica() {
    let dir = std::env::temp_dir().join(format!("kern-it-scale-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-scale-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let _ = std::fs::write(
        dir.join("compose.yml"),
        "services:\n  web:\n    image: alpine\n    command: [\"sleep\", \"60\"]\n    ports:\n      - \"18410-18413:80\"\n  rep:\n    image: alpine\n    command: [\"sh\", \"-c\", \"echo REP-RUN; sleep 60\"]\n    deploy:\n      replicas: 2\n",
    );
    let _ = std::fs::write(
        dir.join("fixed.yml"),
        "services:\n  fixed:\n    image: alpine\n    command: [\"sleep\", \"60\"]\n    ports:\n      - \"18419:80\"\n",
    );
    let run = |args: &[&str]| -> (Option<i32>, String) {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
        {
            Ok(o) => (
                o.status.code(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            ),
            Err(e) => (None, e.to_string()),
        }
    };
    let c = |verb: &[&str]| {
        let mut a = vec!["compose", "-f", "compose.yml", "-p", "scl"];
        a.extend_from_slice(verb);
        run(&a)
    };
    let (up_rc, up) = c(&["up", "-d", "--scale", "web=3"]);
    std::thread::sleep(std::time::Duration::from_millis(800));
    let (_, web_ids) = c(&["ps", "-q", "web"]);
    // `kern ps` shows a member by the name the other commands take.
    let (_, tree) = run(&["ps"]);
    let ports: Vec<String> = (1..=3)
        .map(|i| {
            c(&["port", "--index", &i.to_string(), "web", "80"])
                .1
                .trim()
                .to_string()
        })
        .collect();
    let (_, logs) = c(&["logs", "rep"]);
    // What is asserted is WHICH replica `--index` reaches, not the caps: a host without cgroup
    // delegation refuses a capped exec (measured as kdev on WSL2), so the exec runs uncapped, and
    // only its stdout is compared so a host note on stderr cannot make the two answers differ.
    let hostname_of = |index: &str| -> String {
        let mut a = vec!["compose", "-f", "compose.yml", "-p", "scl", "exec", "-T"];
        if !index.is_empty() {
            a.extend_from_slice(&["--index", index]);
        }
        a.extend_from_slice(&["web", "hostname"]);
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .env("KERN_ALLOW_UNCAPPED", "1")
            .args(&a)
            .output()
        {
            Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
            Err(e) => e.to_string(),
        }
    };
    let host_1 = hostname_of("");
    let host_2 = hostname_of("2");
    // `stop` and `start` bring back every replica, and `start` alone never lowers their number.
    let _ = c(&["start"]);
    let (_, started_again) = c(&["ps", "-q", "web"]);
    let _ = c(&["stop", "-t", "0", "web"]);
    let (_, stopped_rows) = c(&["ps", "-a"]);
    let (_, while_stopped) = c(&["ps", "-q", "web"]);
    let _ = c(&["start", "web"]);
    let (_, back) = c(&["ps", "-q", "web"]);
    // `up` without `--scale` brings web back to the file's one replica, as Docker's does, and forgets
    // the ones above it, stopped as they are here.
    let _ = c(&["stop", "-t", "0", "web"]);
    let _ = c(&["up", "-d"]);
    let (_, scaled_down) = c(&["ps", "-q", "web"]);
    let _ = c(&["stop", "-t", "0", "web"]);
    let _ = c(&["start", "web"]);
    let (_, still_one) = c(&["ps", "-q", "web"]);
    let _ = c(&["down", "-t", "0"]);
    let (_, after) = run(&["ps", "-q"]);
    let (fixed_rc, fixed) = run(&[
        "compose",
        "-f",
        "fixed.yml",
        "-p",
        "sclf",
        "up",
        "-d",
        "--scale",
        "fixed=2",
    ]);
    let _ = run(&[
        "compose",
        "-f",
        "fixed.yml",
        "-p",
        "sclf",
        "down",
        "-t",
        "0",
    ]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    assert!(
        !up.contains("--scale") && !up.contains("one box per service"),
        "`--scale` and `deploy.replicas` are applied:\n{up}"
    );
    // A REFUSED `up` IS A FAILURE, NOT A HOST WITHOUT A RUNTIME, when kern itself said why: a
    // replica refused its port is the defect this test is about.
    assert!(
        !up.contains("port is already allocated") && !up.contains("failed to start"),
        "the scaled stack starts:\n{up}"
    );
    if up_rc != Some(0) {
        eprintln!("SKIP: this host did not run the stack:\n{up}");
        return;
    }
    assert!(tree.contains("─ scl-web-2 "), "{tree}");
    let count = |ids: &str| ids.lines().count();
    assert_eq!(count(&started_again), 3, "start stopped replicas");
    assert_eq!(
        count(&while_stopped),
        0,
        "stop leaves none: {while_stopped}"
    );
    for k in 1..=3 {
        let name = format!("web-{k}");
        assert!(stopped_rows.contains(&name), "{name} in:\n{stopped_rows}");
    }
    assert_eq!(count(&back), 3, "start brings back all three: {back}");
    assert_eq!(
        count(&still_one),
        1,
        "the count of the last up: {still_one}"
    );
    assert_eq!(
        web_ids.lines().count(),
        3,
        "three replicas of web:\n{web_ids}"
    );
    let mut seen: Vec<&str> = ports.iter().map(String::as_str).collect();
    assert!(
        seen.iter().all(|p| ["18410", "18411", "18412", "18413"]
            .iter()
            .any(|r| p.ends_with(&format!(":{r}")))),
        "each replica on a port of the range: {ports:?}"
    );
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 3, "and each on its own: {ports:?}");
    assert_eq!(
        logs.matches("REP-RUN").count(),
        2,
        "two replicas of rep:\n{logs}"
    );
    assert!(
        !host_2.trim().is_empty() && host_1.trim() != host_2.trim(),
        "`exec --index 2` runs in the second replica: {host_1:?} {host_2:?}"
    );
    assert_eq!(
        after.lines().count(),
        0,
        "nothing left after down:\n{after}"
    );
    assert_eq!(
        scaled_down.lines().count(),
        1,
        "`up` without --scale scales back to one:\n{scaled_down}"
    );
    assert_ne!(
        fixed_rc,
        Some(0),
        "two replicas on one fixed host port are refused:\n{fixed}"
    );
    assert!(
        fixed.contains("port is already allocated"),
        "in Docker's words:\n{fixed}"
    );
}

/// THE CONTAINER-MANAGEMENT VERBS OF A DOCKER TUTORIAL, ON KERN'S KEPT BOXES.
///
/// The iximiuz "docker container management commands" tutorial, re-run with kern: `create IMAGE`
/// printed an id, `rename` and `update --cpus 0.5 NAME` (flags first) worked on the created
/// container, `start`, `restart`, `start -a`, `diff`, `export -o` and `container ls|rm` too. kern had
/// no `create`, `restart`, `export` or `container`, `start` took no `-a`, `update` took `0.5` for the
/// box, `diff` refused a kept box ("uses --bind-rootfs"), `rename` moved a kept box's registry entry
/// and not its layer, and a box kept with `--name` could never start again.
#[test]
fn the_container_verbs_of_a_docker_tutorial_work_on_kept_boxes() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-it-verbs-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-verbs-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let data = std::env::temp_dir().join(format!("kern-it-verbs-data-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&data);
    let run = |args: &[&str]| -> (Option<i32>, String, String) {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .env("XDG_DATA_HOME", &data)
            .env("KERN_ALLOW_UNCAPPED", "1")
            .args(args)
            .output()
        {
            Ok(o) => (
                o.status.code(),
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            ),
            Err(e) => (None, String::new(), e.to_string()),
        }
    };
    let id = |n: &str| format!("vb{}-{n}", std::process::id());
    let web = id("web");
    let out = dir.join("web.tar");
    let out_s = out.to_string_lossy().into_owned();

    let (create_rc, created, create_err) = run(&["create", "alpine", "sleep", "60"]);
    let created = created.trim().to_string();
    let (rename_rc, _, rename_err) = run(&["rename", &created, &web]);
    let (update_rc, _, update_err) = run(&["update", "--cpus", "0.5", &web]);
    let (start_rc, _, start_err) = run(&["start", &web]);
    let (_, listed, _) = run(&["container", "ls"]);
    let (_, _, _) = run(&["exec", &web, "sh", "-c", "echo tutorial > /etc/marker"]);
    let (restart_rc, restarted, restart_err) = run(&["restart", "-t", "1", &web]);
    let (_, marker, _) = run(&["exec", &web, "cat", "/etc/marker"]);
    let (export_rc, _, export_err) = run(&["export", &web, "-o", &out_s]);
    let members = std::process::Command::new("tar")
        .arg("-tf")
        .arg(&out)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let (_, _, _) = run(&["stop", &web]);
    let (diff_rc, diffed, diff_err) = run(&["diff", &web]);
    let (rm_rc, _, rm_err) = run(&["container", "rm", &web]);

    // `start -a` on a created box: its output, and its exit code.
    let attached = id("att");
    let (_, _, _) = run(&[
        "create",
        "--name",
        &attached,
        "alpine",
        "sh",
        "-c",
        "echo only-this; exit 3",
    ]);
    let (attach_rc, attach_out, _) = run(&["start", "-a", &attached]);
    let _ = run(&["rm", &attached]);

    // A box kept with `--name` starts again.
    let named = id("named");
    let (_, _, _) = run(&[
        "box", "--name", &named, "--image", "alpine", "--keep", "-d", "--", "sleep", "60",
    ]);
    let _ = run(&["stop", &named]);
    let (named_rc, _, named_err) = run(&["start", &named]);
    let _ = run(&["rm", "-f", &named]);
    let (_, after, _) = run(&["ps", "-q"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    let _ = std::fs::remove_dir_all(&data);

    assert_eq!(create_rc, Some(0), "create IMAGE CMD:\n{create_err}");
    assert!(!created.is_empty(), "create prints the box's name");
    assert_eq!(rename_rc, Some(0), "rename a created box:\n{rename_err}");
    assert_eq!(
        update_rc,
        Some(0),
        "update --cpus 0.5 NAME on a created box:\n{update_err}"
    );
    assert_eq!(start_rc, Some(0), "start a created box:\n{start_err}");
    assert!(listed.contains(&web), "container ls lists it:\n{listed}");
    assert_eq!(restart_rc, Some(0), "restart -t 1:\n{restart_err}");
    assert_eq!(
        restarted.trim(),
        web,
        "restart prints the name, as Docker's"
    );
    assert_eq!(
        marker.trim(),
        "tutorial",
        "a kept layer survives the restart"
    );
    assert_eq!(export_rc, Some(0), "export -o:\n{export_err}");
    assert!(
        members.lines().any(|m| m == "etc/marker"),
        "the export holds the box's file under its relative name"
    );
    assert!(
        !members
            .lines()
            .any(|m| m.starts_with("proc/") && m != "proc/"),
        "and not what is mounted over the box"
    );
    assert_eq!(diff_rc, Some(0), "diff of a stopped kept box:\n{diff_err}");
    assert!(
        diffed.contains("/etc/marker"),
        "lists its change:\n{diffed}"
    );
    assert_eq!(rm_rc, Some(0), "container rm:\n{rm_err}");
    assert_eq!(
        attach_out.trim(),
        "only-this",
        "start -a: the box's output, and only it"
    );
    assert_eq!(attach_rc, Some(3), "and its exit code");
    assert_eq!(
        named_rc,
        Some(0),
        "a box kept with --name starts again:\n{named_err}"
    );
    assert_eq!(after.lines().count(), 0, "nothing left running:\n{after}");
}

/// `compose config` PRINTS THE PROJECT AS DOCKER COMPOSE DOES, byte for byte.
///
/// The expected texts are `docker compose config`'s output on Docker Compose 5.3.1 for the same
/// files (the project directory is the only part replaced): every short form expanded to the long
/// one in compose-go's field order, the default network added, an override file merged, an
/// `env_file` read in, the scalar styles and the folding at 80 columns. kern printed a summary of
/// its own there, so a script reading the resolved file got prose. The summary is on stderr now.
#[test]
fn compose_config_prints_the_project_as_docker_compose_does() {
    let root = std::env::temp_dir().join(format!("kern-it-cfgout-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["p02", "q01", "p06", "views"] {
        let _ = std::fs::create_dir_all(root.join(d));
    }
    let w = |f: &str, t: &str| {
        let _ = std::fs::write(root.join(f), t);
    };
    w(
        "p02/compose.yml",
        r#"services:
  app:
    image: alpine
    environment:
      - FOO=bar
      - EMPTY=
      - NOVALUE
      - QUOTED="x y"
    volumes:
      - ./data:/data
      - named:/named:ro
      - /abs/path:/abs:rw
      - type: tmpfs
        target: /tmp
        tmpfs:
          size: 64m
      - anon:/anon
      - /only-target
    tmpfs:
      - /run
      - /var/cache:size=1m
    depends_on:
      - db
    networks:
      - front
      - back
  db:
    image: postgres:16
    healthcheck:
      test: pg_isready -U postgres
      interval: 5s
      timeout: 3s
      retries: 5
      start_period: 1m30s
    networks:
      back:
        aliases: [database]
        ipv4_address: 172.28.0.10
volumes:
  named:
  anon:
    external: true
networks:
  front:
  back:
    ipam:
      config:
        - subnet: 172.28.0.0/24
"#,
    );
    w(
        "q01/compose.yml",
        r#"version: "3.9"
services:
  web:
    image: nginx
    ports:
      - "8080:80"
    environment:
      A: base
      B: base
    command: ["a", "b"]
    volumes:
      - ./one:/one
"#,
    );
    w(
        "q01/compose.override.yml",
        r#"services:
  web:
    ports:
      - "8443:443"
    environment:
      B: override
      C: new
    command: ["c"]
    volumes:
      - ./two:/two
  extra:
    image: alpine
"#,
    );
    w(
        "p06/compose.yml",
        r#"name: explicit-name
services:
  a:
    image: alpine:${TAG:-3.19}
    environment:
      LONG: "a very long value that will certainly exceed the eighty column limit of the emitter for sure yes"
      MULTI: |
        line one
        line two
      COLON: "a: b"
      HASH: "a #b"
      LEAD: " leading"
      STAR: "*star"
      NUM: "0755"
      HEX: "0x1F"
      FLOAT: "1.5"
      BOOL: "true"
      NULLS: "null"
      TILDE: "~"
      DASH: "-x"
      QMARK: "?x"
      UNICODE: "café"
      TAB: "a\tb"
"#,
    );
    w(
        "views/compose.yml",
        "services:\n  zeta:\n    image: \"nginx:${NGX:-1.25}\"\n    profiles: [p2, p1]\n  alpha:\n    build: .\n    depends_on: [mid]\n    pull_policy: always\n  mid:\n    image: nginx:1.25\n    volumes: [v2:/a, v1:/b]\n    networks: [n2]\nvolumes:\n  v2:\n  v1:\nnetworks:\n  n2:\n  n1:\n",
    );
    w("views/Dockerfile", "FROM alpine\n");
    let run = |dir: &str, args: &[&str]| -> (Option<i32>, String, String) {
        match kern()
            .current_dir(root.join(dir))
            .env_remove("TAG")
            .env_remove("NGX")
            .env_remove("COMPOSE_PROFILES")
            .args(args)
            .output()
        {
            Ok(o) => (
                o.status.code(),
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            ),
            Err(e) => (None, String::new(), e.to_string()),
        }
    };
    let dir_of = |d: &str| {
        std::path::absolute(root.join(d))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let (p02_rc, p02_out, p02_err) = run("p02", &["compose", "-p", "cp", "config"]);
    let (_, q01_out, _) = run("q01", &["compose", "-p", "cp", "config"]);
    let (_, p06_out, _) = run("p06", &["compose", "-p", "cp", "config"]);
    let view = |args: &[&str]| {
        let mut a = vec!["compose", "-p", "cv", "config"];
        a.extend_from_slice(args);
        run("views", &a).1
    };
    let (images, volumes, networks, profiles, hash) = (
        view(&["--images"]),
        view(&["--volumes"]),
        view(&["--networks"]),
        view(&["--profiles"]),
        view(&["--hash", "alpha,mid"]),
    );
    let whole = view(&[]);
    let _ = std::fs::remove_dir_all(&root);

    assert_eq!(p02_rc, Some(0), "config:\n{p02_err}");
    assert!(
        p02_err.contains("wiring:"),
        "kern's summary is on stderr:\n{p02_err}"
    );
    assert_eq!(
        p02_out,
        r#"name: cp
services:
  app:
    depends_on:
      db:
        condition: service_started
        required: true
    environment:
      EMPTY: ""
      FOO: bar
      NOVALUE: null
      QUOTED: '"x y"'
    image: alpine
    networks:
      back: null
      front: null
    tmpfs:
      - /run
      - /var/cache:size=1m
    volumes:
      - type: bind
        source: @DIR@/data
        target: /data
        bind: {}
      - type: volume
        source: named
        target: /named
        read_only: true
        volume: {}
      - type: bind
        source: /abs/path
        target: /abs
        bind: {}
      - type: tmpfs
        target: /tmp
        tmpfs:
          size: "67108864"
      - type: volume
        source: anon
        target: /anon
        volume: {}
      - type: volume
        target: /only-target
        volume: {}
  db:
    healthcheck:
      test:
        - CMD-SHELL
        - pg_isready -U postgres
      timeout: 3s
      interval: 5s
      retries: 5
      start_period: 1m30s
    image: postgres:16
    networks:
      back:
        aliases:
          - database
        ipv4_address: 172.28.0.10
networks:
  back:
    name: cp_back
    ipam:
      config:
        - subnet: 172.28.0.0/24
  front:
    name: cp_front
volumes:
  anon:
    name: anon
    external: true
  named:
    name: cp_named
"#
        .replace("@DIR@", &dir_of("p02"))
    );
    assert_eq!(
        q01_out,
        r#"name: cp
services:
  extra:
    image: alpine
    networks:
      default: null
  web:
    command:
      - c
    environment:
      A: base
      B: override
      C: new
    image: nginx
    networks:
      default: null
    ports:
      - mode: ingress
        target: 80
        published: "8080"
        protocol: tcp
      - mode: ingress
        target: 443
        published: "8443"
        protocol: tcp
    volumes:
      - type: bind
        source: @DIR@/one
        target: /one
        bind: {}
      - type: bind
        source: @DIR@/two
        target: /two
        bind: {}
networks:
  default:
    name: cp_default
"#
        .replace("@DIR@", &dir_of("q01"))
    );
    assert_eq!(
        p06_out,
        r#"name: cp
services:
  a:
    environment:
      BOOL: "true"
      COLON: 'a: b'
      DASH: -x
      FLOAT: "1.5"
      HASH: 'a #b'
      HEX: "0x1F"
      LEAD: ' leading'
      LONG: a very long value that will certainly exceed the eighty column limit of
        the emitter for sure yes
      MULTI: |
        line one
        line two
      NULLS: "null"
      NUM: "0755"
      QMARK: ?x
      STAR: '*star'
      TAB: "a\tb"
      TILDE: "~"
      UNICODE: café
    image: alpine:3.19
    networks:
      default: null
networks:
  default:
    name: cp_default
"#
    );
    assert_eq!(images, "cv-alpha\nnginx:1.25\n", "--images");
    assert_eq!(volumes, "v1\nv2\n", "--volumes: the used ones");
    assert_eq!(networks, "default\nn2\n", "--networks: the used ones");
    assert_eq!(profiles, "p1\np2\n", "--profiles");
    assert!(
        whole.contains("name: cv_n2") && !whole.contains("cv_n1"),
        "a network no service joins is left out, as Docker leaves it:\n{whole}"
    );
    assert_eq!(
        hash,
        "alpha 8ed9276b9b43971f5e501d66147c519a039b4cf02cb7c2f3b6c3aa25e8d28823\n\
         mid 67e8a3eeedf2e44047f2242a3228b552af46d7b1cccb51b62923c45584609418\n",
        "--hash: Docker's digests of the same services (alpha's `build`, `depends_on` and \
         `pull_policy` are not hashed)"
    );
}

/// A SERVICE THAT FAILS TO START STOPS ITS DEPENDENTS AND NOTHING ELSE, as Docker's partial bring-up.
///
/// MEASURED on Docker Compose 2.40.3, with the host port range of `b` held by another process:
/// `up -d` exited 1 naming `b`; `a`, the replicas of `d` and `f` (which depends on `a`) were running
/// and `e` (which depends on `b`) was not. kern closed every pre-exec gate at the first failure and
/// ran none of them.
#[test]
fn a_service_that_fails_to_start_stops_only_its_dependents() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    // The two ports of `b`'s range, held here so its start finds none free.
    let held: Vec<std::net::TcpListener> = [18571u16, 18572]
        .iter()
        .filter_map(|p| std::net::TcpListener::bind(("0.0.0.0", *p)).ok())
        .collect();
    if held.len() != 2 {
        eprintln!("SKIP: ports 18571-18572 are not free on this host");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-it-partial-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-partial-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let _ = std::fs::write(
        dir.join("compose.yml"),
        "services:\n  a:\n    image: alpine\n    command: [\"sleep\", \"60\"]\n  b:\n    image: alpine\n    command: [\"sleep\", \"60\"]\n    ports: [\"18571-18572:80\"]\n  d:\n    image: alpine\n    command: [\"sleep\", \"60\"]\n    deploy:\n      replicas: 2\n  e:\n    image: alpine\n    command: [\"sleep\", \"60\"]\n    depends_on: [b]\n  f:\n    image: alpine\n    command: [\"sleep\", \"60\"]\n    depends_on: [a]\n",
    );
    let run = |args: &[&str]| -> (Option<i32>, String) {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(args)
            .output()
        {
            Ok(o) => (
                o.status.code(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            ),
            Err(e) => (None, e.to_string()),
        }
    };
    let (up_rc, up) = run(&["compose", "-p", "part", "up", "-d"]);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let (_, ps) = run(&["compose", "-p", "part", "ps", "--format", "json"]);
    let running: Vec<String> = ps
        .lines()
        .filter_map(|l| l.split("\"Name\":\"").nth(1))
        .filter_map(|r| r.split('"').next())
        .map(str::to_string)
        .collect();
    let _ = run(&["compose", "-p", "part", "down", "-t", "0"]);
    let (_, after) = run(&["ps", "-q"]);
    drop(held);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);

    assert_ne!(up_rc, Some(0), "the bring-up failed for `b`:\n{up}");
    assert!(up.contains("service 'b'"), "and says which:\n{up}");
    assert!(
        up.contains("dependency failed to start: e"),
        "and which service it held back:\n{up}"
    );
    let mut got = running.clone();
    got.sort();
    assert_eq!(
        got,
        ["part-a-1", "part-d-1", "part-d-2", "part-f-1"],
        "every service that does not depend on `b` runs:\n{ps}\n{up}"
    );
    assert_eq!(
        after.lines().count(),
        0,
        "nothing left after down:\n{after}"
    );
}

/// UNDER `--no-pod` A RUNNING STACK RESCALES WITHOUT A NAME MOVING TO ANOTHER SERVICE.
///
/// Aliases (127.0.0.2 upward) were handed out by position, and replicas sit right after their
/// service, so `up --no-pod --scale web=3` on a running stack moved `api`'s alias to the new `web-3`
/// while the boxes left running still mapped `api` to it: a call to `api` from a running box reached
/// a web replica. And a running client did not learn the third replica (measured on WSL2: `getent
/// ahosts web` stayed at two).
#[test]
fn a_no_pod_stack_rescales_without_moving_a_name_to_another_service() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-it-nprs-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-nprs-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let _ = std::fs::write(
        dir.join("compose.yml"),
        "services:\n  web:\n    image: alpine\n    command: [\"sh\", \"-c\", \"while true; do hostname | nc -l -p 80; done\"]\n    expose: [\"80\"]\n  api:\n    image: alpine\n    command: [\"sh\", \"-c\", \"while true; do echo API | nc -l -p 81; done\"]\n    expose: [\"81\"]\n  cm:\n    image: alpine\n    command: [\"sleep\", \"120\"]\n",
    );
    let run = |args: &[&str]| -> (Option<i32>, String, String) {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .env("KERN_ALLOW_UNCAPPED", "1")
            .args(args)
            .output()
        {
            Ok(o) => (
                o.status.code(),
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            ),
            Err(e) => (None, String::new(), e.to_string()),
        }
    };
    let c = |verb: &[&str]| {
        let mut a = vec!["compose", "-f", "compose.yml", "-p", "nprs"];
        a.extend_from_slice(verb);
        run(&a)
    };
    let sh = |svc: &str, script: &str| -> String { c(&["exec", "-T", svc, "sh", "-c", script]).1 };
    let web_addrs = |client: &str| -> Vec<String> {
        let mut v: Vec<String> = sh(client, "getent ahosts web | awk '{print $1}'")
            .lines()
            .map(str::trim)
            .map(str::to_string)
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let answers = |client: &str, addrs: &[String]| -> Vec<String> {
        let mut v: Vec<String> = addrs
            .iter()
            .map(|a| {
                sh(client, &format!("nc -w 2 {a} 80 </dev/null"))
                    .trim()
                    .to_string()
            })
            .collect();
        v.sort();
        v.dedup();
        v
    };

    let (up2_rc, _, up2_err) = c(&["up", "-d", "--no-pod", "--scale", "web=2"]);
    std::thread::sleep(std::time::Duration::from_millis(800));
    let api_before = sh("web", "nc -w 2 api 81 </dev/null").trim().to_string();
    let (up3_rc, _, up3_err) = c(&["up", "-d", "--no-pod", "--scale", "web=3"]);
    std::thread::sleep(std::time::Duration::from_millis(800));
    // `web` (replica 1) and `cm` were left running by the second `up`.
    let api_after = sh("web", "nc -w 2 api 81 </dev/null").trim().to_string();
    let three = web_addrs("cm");
    let reached = answers("cm", &three);
    let _ = c(&["down", "-t", "0"]);
    let (_, after, _) = run(&["ps", "-q"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);

    assert_eq!(up2_rc, Some(0), "up --no-pod --scale web=2:\n{up2_err}");
    assert_eq!(api_before, "API", "control: the running web reaches api");
    assert_eq!(up3_rc, Some(0), "up --no-pod --scale web=3:\n{up3_err}");
    assert_eq!(
        api_after, "API",
        "after the rescale `api` is still api, not a web replica"
    );
    assert_eq!(
        three.len(),
        3,
        "the running client learns the third replica: {three:?}"
    );
    assert_eq!(reached.len(), 3, "and reaches each of them: {reached:?}");
    assert_eq!(
        after.lines().count(),
        0,
        "nothing left after down:\n{after}"
    );
}

/// A REPLICATED SERVICE'S NAME ANSWERS WITH EVERY REPLICA, AND A RUNNING STACK CAN BE RESCALED.
///
/// MEASURED on Docker Compose 2.40.3 with `--scale web=3`: `getent ahosts web` listed the three
/// replicas from an Alpine and from a Debian client, the first address moved between lookups,
/// `<project>-web-2` resolved and `web-2` did not. kern resolved `web` to replica 1 alone and
/// published `web-2`; and rescaling a running stack (`--scale web=2`, then `--scale web=3`) gave the
/// new replica the address a running client still held, so the client could not reach it.
#[test]
fn replicas_share_the_service_name_and_a_running_stack_rescales_cleanly() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-it-repdns-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-repdns-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    // Each replica answers one line, its hostname, on port 80; the clients only sleep.
    let _ = std::fs::write(
        dir.join("compose.yml"),
        "services:\n  web:\n    image: alpine\n    command: [\"sh\", \"-c\", \"while true; do hostname | nc -l -p 80; done\"]\n  cm:\n    image: alpine\n    command: [\"sleep\", \"120\"]\n  cg:\n    image: alpine\n    command: [\"sleep\", \"120\"]\n",
    );
    let run = |args: &[&str]| -> (Option<i32>, String, String) {
        match kern()
            .current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            // What is asserted is names and addresses, not caps: a host without cgroup delegation
            // refuses a capped exec (see the replica test above).
            .env("KERN_ALLOW_UNCAPPED", "1")
            .args(args)
            .output()
        {
            Ok(o) => (
                o.status.code(),
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            ),
            Err(e) => (None, String::new(), e.to_string()),
        }
    };
    let c = |verb: &[&str]| {
        let mut a = vec!["compose", "-f", "compose.yml", "-p", "rdns"];
        a.extend_from_slice(verb);
        run(&a)
    };
    let sh = |svc: &str, index: &str, script: &str| -> (Option<i32>, String) {
        let mut a = vec!["exec", "-T"];
        if !index.is_empty() {
            a.extend_from_slice(&["--index", index]);
        }
        a.extend_from_slice(&[svc, "sh", "-c", script]);
        let (rc, out, _) = c(&a);
        (rc, out)
    };
    let web_addrs = |client: &str| -> Vec<String> {
        let (_, out) = sh(client, "", "getent ahosts web | awk '{print $1}'");
        let mut v: Vec<String> = out.lines().map(str::trim).map(str::to_string).collect();
        v.sort();
        v.dedup();
        v
    };
    let first_web = |client: &str| sh(client, "", "getent hosts web | awk 'NR==1 {print $1}'").1;
    let own_addr = |svc: &str, index: &str| {
        sh(
            svc,
            index,
            "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1",
        )
        .1
        .trim()
        .to_string()
    };
    let answers = |client: &str, addrs: &[String]| -> Vec<String> {
        let mut v: Vec<String> = addrs
            .iter()
            .map(|a| {
                sh(client, "", &format!("nc -w 2 {a} 80 </dev/null"))
                    .1
                    .trim()
                    .to_string()
            })
            .collect();
        v.sort();
        v.dedup();
        v
    };

    let (up3_rc, _, up3_err) = c(&["up", "-d", "--scale", "web=3"]);
    std::thread::sleep(std::time::Duration::from_millis(800));
    let three = web_addrs("cm");
    let (key_rc, key_out) = sh("cm", "", "getent hosts web-2");
    let (box_rc, _) = sh("cm", "", "getent hosts rdns-web-2");
    let (cm_first, cg_first) = (first_web("cm"), first_web("cg"));
    let three_answers = answers("cm", &three);

    let (up4_rc, _, up4_err) = c(&["up", "-d", "--scale", "web=4"]);
    std::thread::sleep(std::time::Duration::from_millis(800));
    let four = web_addrs("cm");
    let mut every: Vec<String> = (1..=4)
        .map(|i| own_addr("web", &i.to_string()))
        .chain([own_addr("cm", ""), own_addr("cg", "")])
        .collect();
    every.sort();
    every.dedup();
    let four_answers = answers("cm", &four);

    let (up1_rc, _, up1_err) = c(&["up", "-d"]);
    let one = web_addrs("cm");
    let (gone_rc, gone_out) = sh("cm", "", "getent hosts rdns-web-2");
    let _ = c(&["down", "-t", "0"]);
    let (_, after, _) = run(&["ps", "-q"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);

    assert_eq!(up3_rc, Some(0), "up --scale web=3:\n{up3_err}");
    assert_eq!(three.len(), 3, "`web` lists the three replicas: {three:?}");
    assert_ne!(
        key_rc,
        Some(0),
        "`web-2` is not a name, as under Docker: {key_out}"
    );
    assert_eq!(box_rc, Some(0), "the replica's box name is");
    assert_ne!(
        cm_first, cg_first,
        "two clients start at different replicas"
    );
    assert_eq!(
        three_answers.len(),
        3,
        "each address is its own replica: {three_answers:?}"
    );
    assert_eq!(
        up4_rc,
        Some(0),
        "up --scale web=4 on the running stack:\n{up4_err}"
    );
    assert_eq!(
        four.len(),
        4,
        "the client left running learns the fourth: {four:?}"
    );
    assert_eq!(every.len(), 6, "six boxes, six addresses: {every:?}");
    assert_eq!(
        four_answers.len(),
        4,
        "and the client reaches all four: {four_answers:?}"
    );
    assert_eq!(
        up1_rc,
        Some(0),
        "up without --scale goes back to one:\n{up1_err}"
    );
    assert_eq!(one.len(), 1, "the name is one address again: {one:?}");
    assert_ne!(
        gone_rc,
        Some(0),
        "a stopped replica no longer resolves: {gone_out}"
    );
    assert_eq!(
        after.lines().count(),
        0,
        "nothing left after down:\n{after}"
    );
}

/// `COMPOSE_FILE` FROM THE WORKING DIRECTORY'S `.env`, AND DISCOVERY IN PARENT DIRECTORIES, AS DOCKER.
///
/// MEASURED on Docker Compose 2.40.3 with the same tree: the working directory's `.env` holding
/// `COMPOSE_FILE` ran those files (the shell's value won over it, `--env-file` replaced it, its
/// `COMPOSE_PATH_SEPARATOR` was honoured); from three levels below a `compose.yml` Docker ran that
/// file; the working directory's `.env` won over the project's for interpolation when no file was
/// named, and did not apply under `-f`; and `COMPOSE_FILE` set by the `.env` kept the default override
/// out, as the variable does from the shell. kern read none of the `.env` cases and looked only in
/// the working directory.
#[test]
fn compose_file_from_the_dotenv_and_discovery_in_parent_directories() {
    let root = std::env::temp_dir().join(format!("kern-it-cfenv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["w", "s", "x/y/z", "o", "f/sub"] {
        let _ = std::fs::create_dir_all(root.join(d));
    }
    let w = |f: &str, t: &str| {
        let _ = std::fs::write(root.join(f), t);
    };
    w("a.yml", "services:\n  one:\n    image: alpine\n");
    w("b.yml", "services:\n  two:\n    image: alpine\n");
    w("c.yml", "services:\n  three:\n    image: alpine\n");
    w(
        "compose.yml",
        // `image:` carries the interpolated value because it is what `compose config` prints.
        "services:\n  d:\n    image: \"${X:-unset}\"\n",
    );
    w(".env", "X=from-parent-env\n");
    w("w/.env", "COMPOSE_FILE=../a.yml:../b.yml\n");
    w("w/other.env", "COMPOSE_FILE=../c.yml\n");
    w(
        "s/.env",
        "COMPOSE_PATH_SEPARATOR=;\nCOMPOSE_FILE=\"../a.yml;../c.yml\"\n",
    );
    w("x/y/.env", "X=from-cwd-env\n");
    w("o/compose.yml", "services:\n  base:\n    image: alpine\n");
    w(
        "o/compose.override.yml",
        "services:\n  extra:\n    image: alpine\n",
    );
    let xdg = root.join("xdg");
    let _ = std::fs::create_dir_all(&xdg);
    let run = |cwd: &str, env: &[(&str, &str)], args: &[&str]| -> (Option<i32>, String) {
        let mut c = kern();
        c.current_dir(root.join(cwd))
            .env("XDG_RUNTIME_DIR", &xdg)
            .env_remove("COMPOSE_FILE")
            .env_remove("COMPOSE_PATH_SEPARATOR")
            .env_remove("X");
        for (k, v) in env {
            c.env(k, v);
        }
        match c.args(args).output() {
            Ok(o) => (
                o.status.code(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            ),
            Err(e) => (None, e.to_string()),
        }
    };
    let services = &["compose", "config", "--services"];
    let (_, dotenv_list) = run("w", &[], services);
    let (_, shell_wins) = run("w", &[("COMPOSE_FILE", "../c.yml")], services);
    let (_, env_file) = run(
        "w",
        &[],
        &["compose", "--env-file", "other.env", "config", "--services"],
    );
    let (_, separator) = run("s", &[], services);
    let (up_rc, up_three) = run("x/y/z", &[], &["compose", "config"]);
    let (_, cwd_env_wins) = run("x/y", &[], &["compose", "config"]);
    let (_, named_ignores_cwd_env) = run(
        "x/y",
        &[],
        &["compose", "-f", "../../compose.yml", "config"],
    );
    let (_, override_control) = run("o", &[], services);
    w("o/.env", "COMPOSE_FILE=compose.yml\n");
    let (_, override_kept_out) = run("o", &[], services);
    // A PARENT'S FILE THAT IS NOT THE USER'S IS NOT RUN. Only root can make a file another uid's.
    // SAFETY: geteuid has no preconditions and cannot fail.
    let foreign = if unsafe { libc::geteuid() } == 0 {
        w(
            "f/compose.yml",
            "services:\n  planted:\n    image: alpine\n",
        );
        let owned = std::os::unix::fs::chown(root.join("f/compose.yml"), Some(65534), Some(65534));
        owned.ok().map(|()| run("f/sub", &[], services))
    } else {
        None
    };
    let _ = std::fs::remove_dir_all(&root);

    let names = |out: &str| -> Vec<String> {
        out.lines()
            .map(str::trim)
            .filter(|l| ["one", "two", "three", "base", "extra", "planted"].contains(l))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(
        names(&dotenv_list),
        ["one", "two"],
        "the `.env`'s COMPOSE_FILE:\n{dotenv_list}"
    );
    assert_eq!(
        names(&shell_wins),
        ["three"],
        "the shell's COMPOSE_FILE wins:\n{shell_wins}"
    );
    assert_eq!(
        names(&env_file),
        ["three"],
        "`--env-file` replaces the `.env`:\n{env_file}"
    );
    assert_eq!(
        names(&separator),
        ["one", "three"],
        "the `.env`'s COMPOSE_PATH_SEPARATOR, quotes removed:\n{separator}"
    );
    assert_eq!(
        up_rc,
        Some(0),
        "a compose.yml three levels up is found:\n{up_three}"
    );
    assert!(
        up_three.contains("from-parent-env"),
        "and interpolated from its own `.env`:\n{up_three}"
    );
    assert!(
        cwd_env_wins.contains("from-cwd-env") && !cwd_env_wins.contains("from-parent-env"),
        "with no file named, the working directory's `.env` wins:\n{cwd_env_wins}"
    );
    assert!(
        named_ignores_cwd_env.contains("from-parent-env"),
        "under `-f` the project's `.env` is the one read:\n{named_ignores_cwd_env}"
    );
    assert_eq!(
        names(&override_control),
        ["base", "extra"],
        "control: the override is loaded beside a discovered file:\n{override_control}"
    );
    assert_eq!(
        names(&override_kept_out),
        ["base"],
        "a COMPOSE_FILE from the `.env` keeps the override out:\n{override_kept_out}"
    );
    if let Some((rc, out)) = foreign {
        assert_ne!(
            rc,
            Some(0),
            "another uid's file in a parent is not run:\n{out}"
        );
        assert!(
            out.contains("not using") && !names(&out).contains(&"planted".to_string()),
            "and the note names it:\n{out}"
        );
    }
}

/// FIVE THINGS A SECOND MODEL'S CASES FOUND, EACH MEASURED AGAINST DOCKER ON THE SAME FILE.
///
/// `run --entrypoint "sh -c 'exit 42'"` exited 42 under Docker and 127 under kern; `COMPOSE_FILE`
/// was ignored; a key that is not a compose key (`networks_advanced:`) started a stack Docker refuses
/// to start; an `on-failure:3` service under `--abort-on-container-exit` stopped the stack after its
/// third restart instead of its first exit; and a 72-character project name was refused.
#[test]
fn compose_entrypoint_compose_file_unknown_keys_first_exit_and_long_projects() {
    let dir = std::env::temp_dir().join(format!("kern-it-gem-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-gem-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let w = |f: &str, t: &str| {
        let _ = std::fs::write(dir.join(f), t);
    };
    let run = |env: &[(&str, &str)], args: &[&str]| -> (Option<i32>, String) {
        let mut c = kern();
        c.current_dir(&dir)
            .env("XDG_RUNTIME_DIR", &xdg)
            .env_remove("COMPOSE_FILE");
        for (k, v) in env {
            c.env(k, v);
        }
        match c.args(args).output() {
            Ok(o) => (
                o.status.code(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            ),
            Err(e) => (None, e.to_string()),
        }
    };
    // COMPOSE_FILE, split on `:` and merged in order, with no `-f`.
    w("a.yml", "services:\n  one:\n    image: alpine\n");
    w("b.yml", "services:\n  two:\n    image: alpine\n");
    let (_, merged) = run(
        &[("COMPOSE_FILE", "a.yml:b.yml")],
        &["compose", "config", "--services"],
    );
    // A key that is not a compose key, and a one-letter typo of one.
    w(
        "bad.yml",
        "services:\n  app:\n    image: alpine\n    networks_advanced:\n      aliases: [x]\n",
    );
    let (bad_rc, bad) = run(&[], &["compose", "-f", "bad.yml", "config"]);
    w(
        "typo.yml",
        "services:\n  app:\n    image: alpine\n    enviroment:\n      A: b\n",
    );
    let (_, typo) = run(&[], &["compose", "-f", "typo.yml", "config"]);
    // `--entrypoint` as a string.
    w("ep.yml", "services:\n  s:\n    image: alpine\n");
    let (ep_rc, ep) = run(
        &[],
        &[
            "compose",
            "-f",
            "ep.yml",
            "-p",
            "gemep",
            "run",
            "--rm",
            "--entrypoint",
            "sh -c 'exit 42'",
            "s",
        ],
    );
    // A run that ends is an exit, restart policy or not.
    w(
        "flaky.yml",
        "services:\n  flaky:\n    image: alpine\n    restart: \"on-failure:3\"\n    command: [\"sh\", \"-c\", \"echo FLAKY-RUN; exit 1\"]\n",
    );
    let (flaky_rc, flaky) = run(
        &[],
        &[
            "compose",
            "-f",
            "flaky.yml",
            "-p",
            "gemflaky",
            "up",
            "--abort-on-container-exit",
            "--exit-code-from",
            "flaky",
        ],
    );
    let _ = run(
        &[],
        &["compose", "-f", "flaky.yml", "-p", "gemflaky", "down"],
    );
    // A project name Docker accepts and the old 64-byte bound refused.
    let long = "verylongprojectnamethatextendsovermanycharactersforboundarytesting123456";
    w(
        "long.yml",
        "services:\n  s:\n    image: alpine\n    command: [\"sleep\", \"30\"]\n",
    );
    let (long_rc, long_out) = run(&[], &["compose", "-f", "long.yml", "-p", long, "up", "-d"]);
    let (_, ps) = run(&[], &["ps"]);
    let _ = run(&[], &["compose", "-f", "long.yml", "-p", long, "down"]);
    // A service behind a profile, started with it: `ps` and `down` without it still reach it.
    w(
        "prof.yml",
        "services:\n  gated:\n    image: alpine\n    profiles: [front]\n    command: [\"sleep\", \"31\"]\n",
    );
    let _ = run(
        &[],
        &[
            "compose",
            "-f",
            "prof.yml",
            "-p",
            "gemprof",
            "--profile",
            "front",
            "up",
            "-d",
        ],
    );
    let (_, prof_ps) = run(&[], &["compose", "-f", "prof.yml", "-p", "gemprof", "ps"]);
    let (prof_down_rc, prof_down) =
        run(&[], &["compose", "-f", "prof.yml", "-p", "gemprof", "down"]);
    let (_, after_prof) = run(&[], &["ps"]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);

    assert!(
        merged.contains("one") && merged.contains("two"),
        "COMPOSE_FILE merges a.yml and b.yml:\n{merged}"
    );
    assert_ne!(
        bad_rc,
        Some(0),
        "a key Docker's schema does not have is refused:\n{bad}"
    );
    assert!(
        bad.contains("not a compose key") && bad.contains("networks_advanced"),
        "{bad}"
    );
    assert!(
        typo.contains("not a compose key") && typo.contains("`environment:`"),
        "the typo names the key it is one edit from:\n{typo}"
    );
    if !ps.contains("NAME") || host_cannot_build_a_box(&ep) {
        eprintln!("SKIP (runtime half): this host lists no boxes or cannot build one");
        return;
    }
    assert_eq!(
        ep_rc,
        Some(42),
        "the entrypoint string is split as a shell would:\n{ep}"
    );
    assert_eq!(flaky_rc, Some(1), "the service's own status:\n{flaky}");
    let runs = flaky.matches("FLAKY-RUN").count();
    assert!(
        runs == 1,
        "stopped at the first exit, not after three restarts ({runs} runs):\n{flaky}"
    );
    assert_eq!(
        long_rc,
        Some(0),
        "a 72-byte project name starts:\n{long_out}"
    );
    assert!(ps.contains("sleep 30"), "and its service runs:\n{ps}");
    assert!(
        prof_ps.contains("sleep 31") && !prof_ps.contains("inactive profile"),
        "`ps` without the profile lists the running service:\n{prof_ps}"
    );
    assert_eq!(
        prof_down_rc,
        Some(0),
        "`down` without the profile succeeds:\n{prof_down}"
    );
    assert!(
        !after_prof.contains("sleep 31"),
        "and stops it:\n{after_prof}"
    );
}

/// THE SHAPE OF A CODE SANDBOX, RUN AS A ONE-OFF: `network_mode: none`, `read_only`, a `/tmp` tmpfs,
/// and the script mounted INTO that tmpfs with `run -v`. MEASURED against Docker on a case written
/// for both: kern took the `-v` spec for the service name, then (with `-v` read) mounted the tmpfs
/// over the bind so the script was not there, and the one-off joined the stack's pod with outbound.
/// Docker ran the script with no network.
#[test]
fn a_sandbox_one_off_mounts_its_script_inside_its_tmpfs_with_no_network() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-it-sandbox1-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xdg = std::env::temp_dir().join(format!("kern-it-sandbox1-xdg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&xdg);
    let _ = std::fs::write(
        dir.join("compose.yml"),
        "services:\n  sandbox:\n    image: alpine\n    network_mode: \"none\"\n    read_only: true\n    \
         tmpfs:\n      - /tmp:size=8m,mode=1777\n",
    );
    let _ = std::fs::write(
        dir.join("job.sh"),
        "echo SCRIPT-RAN; ip -o link | grep -vc ': lo:' ; echo IFACES-DONE\n",
    );
    let spec = format!("{}:/tmp/job.sh:ro", dir.join("job.sh").display());
    let out = match kern()
        .current_dir(&dir)
        .env("XDG_RUNTIME_DIR", &xdg)
        .args([
            "compose",
            "-f",
            "compose.yml",
            "-p",
            "sbx1",
            "run",
            "--rm",
            "-v",
            &spec,
            "sandbox",
            "sh",
            "/tmp/job.sh",
        ])
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(e) => e.to_string(),
    };
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&xdg);
    assert!(
        out.contains("SCRIPT-RAN"),
        "the script mounted inside the tmpfs must run:\n{out}"
    );
    let ifaces: Vec<&str> = out
        .lines()
        .skip_while(|l| !l.contains("SCRIPT-RAN"))
        .skip(1)
        .take(1)
        .collect();
    assert_eq!(
        ifaces,
        vec!["0"],
        "a `network_mode: none` one-off has no interface but lo:\n{out}"
    );
}

/// ⛔ A FILE DOCKER REFUSES IS REFUSED, WITH DOCKER'S WORDS AND THE FILE'S ABSOLUTE PATH.
///
/// MEASURED on Docker Compose 5.3.1: `command: [echo, 1, true]` is `validating <abs>: services.a.
/// command.1 must be a string` and `cap_add: SYS_ADMIN` is `... must be a array`; kern ran both. An
/// override names the override, an included file names the included file, a cast fails with Go's
/// `strconv` text and no file, and `--no-interpolate` checks `${R}` as the string it is.
#[test]
fn a_file_docker_refuses_is_refused_with_docker_s_message() {
    let root = std::env::temp_dir().join(format!("kern-it-schema-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::create_dir_all(root.join("inc"));
    let w = |f: &str, t: &str| {
        let _ = std::fs::write(root.join(f), t);
    };
    let ok = "services:\n  a:\n    image: alpine\n";
    w(
        "num.yml",
        "services:\n  a:\n    image: alpine\n    command: [echo, 1, true]\n",
    );
    w("ok.yml", ok);
    w(
        "capstr.yml",
        "services:\n  a:\n    image: alpine\n    cap_add: SYS_ADMIN\n",
    );
    w(
        "cast.yml",
        "services:\n  a:\n    image: alpine\n    deploy:\n      replicas: ${R}\n",
    );
    w(
        "inc.yml",
        "include:\n  - inc/bad.yml\nservices:\n  a:\n    image: alpine\n",
    );
    w(
        "inc/bad.yml",
        "services:\n  b:\n    image: alpine\n    cap_add: SYS_ADMIN\n",
    );
    let abs = std::path::absolute(&root)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let run = |args: &[&str], r: &str| -> (bool, String) {
        match kern().current_dir(&root).env("R", r).args(args).output() {
            Ok(o) => (
                o.status.success(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            ),
            Err(e) => (true, e.to_string()),
        }
    };
    let cases: Vec<(Vec<&str>, &str, String)> = vec![
        (
            vec!["compose", "-f", "./num.yml", "config"],
            "3",
            format!("validating {abs}/num.yml: services.a.command.1 must be a string"),
        ),
        (
            vec!["compose", "-f", "ok.yml", "-f", "capstr.yml", "config"],
            "3",
            format!("validating {abs}/capstr.yml: services.a.cap_add must be a array"),
        ),
        (
            vec!["compose", "-f", "cast.yml", "config"],
            "x",
            "error while interpolating services.a.deploy.replicas: failed to cast to expected \
             type: strconv.Atoi: parsing \"x\": invalid syntax"
                .to_string(),
        ),
        (
            vec!["compose", "-f", "inc.yml", "config"],
            "3",
            format!("validating {abs}/inc/bad.yml: services.b.cap_add must be a array"),
        ),
    ];
    for (args, r, want) in &cases {
        let (success, err) = run(args, r);
        assert!(!success, "{args:?} was accepted; stderr: {err}");
        assert!(
            err.contains(want.as_str()),
            "{args:?}: want {want:?} in: {err}"
        );
    }
    // The controls: the same shapes Docker accepts are accepted.
    for (args, r) in [
        (vec!["compose", "-f", "cast.yml", "config", "-q"], "3"),
        (
            vec![
                "compose",
                "-f",
                "cast.yml",
                "config",
                "--no-interpolate",
                "-q",
            ],
            "x",
        ),
        (vec!["compose", "-f", "ok.yml", "config", "-q"], "3"),
    ] {
        let (success, err) = run(&args, r);
        assert!(success, "{args:?} R={r} refused: {err}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// `kern config set|get` on the `kern.toml` shapes an editor or a slip produces, end to end through
/// the binary, in a private `XDG_CONFIG_HOME`. Each was measured wrong on 6d93b85:
/// - a BOM: `get` found nothing and `set` appended a second `[kern]`;
/// - a file that is not UTF-8: `set` replaced it whole with one key;
/// - `[kern` with no `]`: `set` wrote into it and left it as broken;
/// - a symlink: `set` replaced the link with a regular file and left the target stale;
/// - a comment on the line `set` replaced: dropped;
/// - a key twice: `get` printed the first while kern applied the last.
#[test]
fn config_set_and_get_on_the_files_editors_and_slips_produce() {
    let base = std::env::temp_dir().join(format!("kern-cfgset-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let cfg_home = base.join("config");
    std::fs::create_dir_all(cfg_home.join("kern")).expect("config dir");
    let cfg = cfg_home.join("kern/kern.toml");
    let run = |args: &[&str]| {
        let out = kern()
            .env("XDG_CONFIG_HOME", &cfg_home)
            .env_remove("KERN_CONFIG")
            .args(args)
            .output()
            .expect("run kern");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // BOM: the key under it is found, and a set lands in the same [kern].
    std::fs::write(&cfg, "\u{feff}[kern]\npublish_bind = \"127.0.0.1\"\n").expect("write");
    let (code, out, err) = run(&["config", "get", "publish_bind"]);
    assert_eq!((code, out.trim()), (Some(0), "127.0.0.1"), "{err}");
    let (code, _, err) = run(&["config", "set", "log_max_file", "2"]);
    assert_eq!(code, Some(0), "{err}");
    let text = std::fs::read_to_string(&cfg).expect("read");
    assert_eq!(text.matches("[kern]").count(), 1, "{text}");
    assert!(text.contains("log_max_file = 2"), "{text}");

    // Not UTF-8: refused, and every byte is still there.
    let garbage = b"\x00\x01\x02garbage\xff\xfe\n";
    std::fs::write(&cfg, garbage).expect("write");
    let (code, _, err) = run(&["config", "set", "log_max_file", "2"]);
    assert_ne!(
        code,
        Some(0),
        "a file kern cannot read must not be written over"
    );
    assert!(err.contains("cannot read"), "{err}");
    assert_eq!(std::fs::read(&cfg).expect("read"), garbage);

    // `[kern` with no `]`: refused by line, the file untouched.
    let broken = "[kern\nlog_max_size = \"10m\"\n";
    std::fs::write(&cfg, broken).expect("write");
    let (code, _, err) = run(&["config", "set", "log_max_file", "2"]);
    assert_ne!(code, Some(0));
    assert!(err.contains("line 1"), "{err}");
    // The FILE is named as the culprit, not the value being set.
    assert!(err.contains("does not parse as it stands"), "{err}");
    assert_eq!(std::fs::read_to_string(&cfg).expect("read"), broken);

    // A key twice: `get` refuses instead of printing a value that is not in force.
    std::fs::write(
        &cfg,
        "[kern]\nlog_max_size = \"10m\"\nlog_max_size = \"20m\"\n",
    )
    .expect("write");
    let (code, out, err) = run(&["config", "get", "log_max_size"]);
    // 3, as `git config` answers for an invalid file: 1 is "not set", and must stay that alone.
    assert_eq!(code, Some(3), "printed {out:?}");
    assert!(
        out.is_empty(),
        "a value printed for a file that is not in force: {out:?}"
    );
    assert!(err.contains("already set"), "{err}");

    // A comment on the replaced line stays.
    std::fs::write(&cfg, "[kern]\nlog_max_size = \"16m\"   # my own note\n").expect("write");
    let (code, _, err) = run(&["config", "set", "log_max_size", "10m"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        std::fs::read_to_string(&cfg).expect("read"),
        "[kern]\nlog_max_size = \"10m\"   # my own note\n"
    );

    // A symlink: written through to its target, the link kept.
    let real = base.join("dotfiles-kern.toml");
    std::fs::write(&real, "[kern]\n").expect("write");
    std::fs::remove_file(&cfg).expect("rm");
    std::os::unix::fs::symlink(&real, &cfg).expect("symlink");
    let (code, _, err) = run(&["config", "set", "log_max_file", "4"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        std::fs::symlink_metadata(&cfg)
            .expect("stat")
            .file_type()
            .is_symlink(),
        "the link was replaced by a regular file"
    );
    assert!(std::fs::read_to_string(&real)
        .expect("read")
        .contains("log_max_file = 4"));

    let _ = std::fs::remove_dir_all(&base);
}

/// `--log-driver none` with a log size is refused, as the reference refuses it (`invalid logging
/// opts for driver none`, exit 125, measured); alone, it parses.
#[test]
fn log_driver_none_with_a_log_size_is_refused() {
    for extra in [["--log-max-size", "1m"], ["--log-max-file", "3"]] {
        let out = kern()
            .args(["box", "x", "--rm", "--log-driver", "none"])
            .args(extra)
            .args(["--image", "alpine", "--", "true"])
            .output()
            .expect("run kern");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{extra:?} accepted");
        assert!(
            err.contains("invalid logging opts for driver none"),
            "{err}"
        );
    }
}

/// `kern build logs` holds what a RUN printed on STDOUT, not only its stderr. Measured on 6d93b85:
/// `RUN echo OUT-42-X` printed `OUT-42-X` and the record's log held only the trailer line, because
/// the capture took fd 2 and a RUN box wrote its stdout straight to the terminal. The terminal half
/// is checked too: the RUN's stdout still reaches the caller's stdout.
#[test]
fn build_logs_hold_a_runs_stdout_and_the_terminal_still_sees_it() {
    let dir = std::env::temp_dir().join(format!("kern-blog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("context dir");
    std::fs::write(
        dir.join("Containerfile"),
        "FROM alpine:latest\nRUN echo OUT-$((6*7))-X && echo ERR-$((5*5))-Y >&2\n",
    )
    .expect("Containerfile");
    let tag = format!("kern-smoke-blog:{}", std::process::id());
    let built = kern()
        .args(["build", "--no-cache", "-t", &tag, &dir.to_string_lossy()])
        .output()
        .expect("run kern build");
    let _ = std::fs::remove_dir_all(&dir);
    let said = String::from_utf8_lossy(&built.stderr);
    if !built.status.success() {
        if host_cannot_build_a_box(&said) || said.contains("pull") {
            eprintln!("SKIP: no build here: {said}");
            return;
        }
        panic!("the build failed: {said}");
    }
    assert!(
        String::from_utf8_lossy(&built.stdout).contains("OUT-42-X"),
        "the RUN's stdout no longer reaches the caller's stdout"
    );
    let listed = kern()
        .args(["builds", &tag, "--json"])
        .output()
        .expect("run kern builds");
    let listed = String::from_utf8_lossy(&listed.stdout);
    let id = listed
        .split("\"id\":\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_default()
        .to_string();
    assert!(!id.is_empty(), "no record for {tag}: {listed}");
    let logs = kern()
        .args(["build", "logs", &id])
        .output()
        .expect("run kern build logs");
    let _ = kern().args(["build", "rm", &id]).output();
    let _ = kern().args(["rmi", &tag]).output();
    let log = String::from_utf8_lossy(&logs.stdout);
    assert!(
        log.contains("OUT-42-X"),
        "RUN stdout missing from the build log: {log:?}"
    );
    assert!(
        log.contains("ERR-25-Y"),
        "RUN stderr missing from the build log: {log:?}"
    );
}

/// `kern build ... | head -1`: the reader going away ends what the terminal sees, not the build.
/// Measured before the fix, the same on 2acff4c: the RUN died of SIGPIPE (`RUN failed (exit 141)`),
/// and once that was fixed kern died at its own `built` line before the record was final, so the
/// image existed and `kern builds` said `interrupted`. A RUN that pipes into `head` itself must still
/// get SIGPIPE's default, or `yes | head` would never end.
#[test]
fn a_build_whose_reader_goes_away_still_finishes_and_records_ok() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-bhead-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("context dir");
    std::fs::write(
        dir.join("Containerfile"),
        "FROM alpine:latest\nRUN seq 1 20000\nRUN yes | head -2 && echo PIPE-$((3*3))-OK\n",
    )
    .expect("Containerfile");
    let tag = format!("kern-smoke-bhead:{}", std::process::id());
    let sh = format!(
        "'{}' build --no-cache -t '{}' '{}' 2>/dev/null | head -1 >/dev/null",
        env!("CARGO_BIN_EXE_kern"),
        tag,
        dir.display()
    );
    let ran = Command::new("sh")
        .args(["-c", &sh])
        .output()
        .expect("run sh");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ran.status.success(), "the pipeline itself failed: {ran:?}");
    let listed = kern()
        .args(["builds", &tag, "--json"])
        .output()
        .expect("run kern builds");
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    if listed.trim() == "[]" || listed.trim().is_empty() {
        eprintln!("SKIP: no build record here (no build ran): {listed}");
        return;
    }
    let id = listed
        .split("\"id\":\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_default()
        .to_string();
    let logs = kern()
        .args(["build", "logs", &id])
        .output()
        .expect("run kern build logs");
    let _ = kern().args(["build", "rm", &id]).output();
    let _ = kern().args(["rmi", &tag]).output();
    let log = String::from_utf8_lossy(&logs.stdout);
    // `warn` is a success too: the lint flags the unpinned `:latest` of this fixture.
    let finished = listed.contains("\"status\":\"ok\"") || listed.contains("\"status\":\"warn\"");
    if log.contains("pull") && !finished {
        eprintln!("SKIP: the base image could not be pulled: {log}");
        return;
    }
    assert!(
        finished,
        "the build did not finish once its reader left: {listed}\n{log}"
    );
    assert!(
        log.contains("PIPE-9-OK"),
        "the second RUN did not run to its end: {log:?}"
    );
}

/// A failed build's log keeps its END: the first and last half MiB with a line naming what was left
/// out, and the reason it failed. Reported: a 3 MB RUN before a failing one, and the log held 1 MiB of
/// the noise and neither `THE-REAL-ERROR` nor `RUN failed`.
#[test]
fn a_build_log_keeps_the_failure_after_a_noisy_run() {
    let dir = std::env::temp_dir().join(format!("kern-bnoise-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("context dir");
    std::fs::write(
        dir.join("Containerfile"),
        "FROM alpine:latest\nRUN echo FIRST-LINE && head -c 3000000 /dev/zero | tr '\\0' a | fold -w 100\n\
         RUN echo THE-REAL-ERROR-$((6*7)) >&2 && false\n",
    )
    .expect("Containerfile");
    let tag = format!("kern-smoke-bnoise:{}", std::process::id());
    let built = kern()
        .args(["build", "--no-cache", "-t", &tag, &dir.to_string_lossy()])
        .output()
        .expect("run kern build");
    let _ = std::fs::remove_dir_all(&dir);
    let said = String::from_utf8_lossy(&built.stderr).into_owned();
    if !said.contains("THE-REAL-ERROR-42") {
        eprintln!("SKIP: the build did not reach the failing RUN here: {said:.300}");
        return;
    }
    let listed = kern()
        .args(["builds", &tag, "--json"])
        .output()
        .expect("run kern builds");
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    let id = listed
        .split("\"id\":\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_default()
        .to_string();
    let logs = kern()
        .args(["build", "logs", &id])
        .output()
        .expect("run kern build logs");
    let _ = kern().args(["build", "rm", &id]).output();
    let log = String::from_utf8_lossy(&logs.stdout);
    assert!(log.contains("FIRST-LINE"), "the head is gone");
    assert!(log.contains("are not kept here"), "no line names the cut");
    assert!(
        log.contains("THE-REAL-ERROR-42"),
        "the failing RUN's output is not in the log"
    );
    assert!(
        log.contains("error: ") && log.contains("RUN failed"),
        "the failure is not in the log"
    );
    assert!(log.len() < 1_200_000, "{} bytes", log.len());
}

/// An interrupted build shows how long it ran, also when its RUN printed nothing. A terminal's Ctrl-C
/// is a SIGINT to the whole foreground group, which is what this sends. Reported twice: `0ms`, and then
/// 0.4 s for a RUN that slept silently for 4 s, when the time was read from the log's last write.
#[test]
fn an_interrupted_silent_build_shows_how_long_it_ran() {
    use std::os::unix::process::CommandExt as _;
    let dir = std::env::temp_dir().join(format!("kern-bint-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("context dir");
    std::fs::write(
        dir.join("Containerfile"),
        "FROM alpine:latest\nRUN echo START && sleep 30\n",
    )
    .expect("Containerfile");
    let tag = format!("kern-smoke-bint:{}", std::process::id());
    let mut child = kern()
        .args(["build", "--no-cache", "-t", &tag, &dir.to_string_lossy()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()
        .expect("spawn kern build");
    std::thread::sleep(std::time::Duration::from_millis(3000));
    let pgid = child.id() as i32;
    unsafe { libc::kill(-pgid, libc::SIGINT) };
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    // The logger writes the end at its EOF, a moment after the group is gone.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let listed = kern()
        .args(["builds", &tag])
        .output()
        .expect("run kern builds");
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    let Some(row) = listed.lines().find(|l| l.contains(&tag)) else {
        eprintln!("SKIP: no record for the build (no build ran here): {listed}");
        return;
    };
    let id = row
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string();
    let _ = kern().args(["build", "rm", &id]).output();
    if !row.contains("interrupted") {
        eprintln!("SKIP: the build did not reach its RUN before the signal: {row}");
        return;
    }
    // TIME is the fourth column (ID TAG STATUS TIME): `2.9s`-like, at least two seconds here.
    let time = row.split_whitespace().nth(3).unwrap_or_default();
    let secs: f64 = time
        .strip_suffix('s')
        .and_then(|t| t.parse().ok())
        .unwrap_or(0.0);
    assert!(
        time.ends_with('s') && !time.ends_with("ms") && secs >= 2.0,
        "an interrupted build that ran ~3 s shows {time:?}: {row}"
    );
}

/// `compose up --wait` reads an exited one-shot as Docker does. MEASURED on Compose v5.0.2: a service
/// that exited 0 fails `--wait` (`container ... exited (0)`, exit 1) alone, with a plain `depends_on`
/// and beside an unrelated service, and passes (exit 0) when another service waits on it with
/// `condition: service_completed_successfully`. kern failed the second case too (reported on a real
/// stack with a migration job) and its message said Docker did the same.
#[test]
fn compose_wait_accepts_a_job_that_completed_for_its_dependent() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-cwait-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let run = |file: &str, project: &str| {
        std::fs::write(dir.join("compose.yml"), file).expect("write compose");
        let up = kern()
            .current_dir(&dir)
            .args([
                "compose",
                "-p",
                project,
                "up",
                "-d",
                "--wait",
                "--wait-timeout",
                "60",
            ])
            .output()
            .expect("run kern compose up");
        let _ = kern()
            .current_dir(&dir)
            .args(["compose", "-p", project, "down", "-t", "0"])
            .output();
        (
            up.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&up.stdout),
                String::from_utf8_lossy(&up.stderr)
            ),
        )
    };
    let tag = std::process::id();
    let job = "services:\n  job:\n    image: alpine:latest\n    command: [\"true\"]\n";
    let (code, said) = run(
        &format!(
            "{job}  app:\n    image: alpine:latest\n    command: [\"sleep\", \"60\"]\n    depends_on:\n      job:\n        condition: service_completed_successfully\n"
        ),
        &format!("kcwa{tag}"),
    );
    let _ = std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).expect("dir");
    if host_cannot_build_a_box(&said) || said.contains("could not") && said.contains("pull") {
        eprintln!("SKIP: no stack here: {said:.300}");
        return;
    }
    assert_eq!(
        code,
        Some(0),
        "a completed job waited on by its dependent must pass --wait: {said}"
    );
    // The control: alone, the same job fails the wait, in Docker's words.
    let (code, said) = run(job, &format!("kcwb{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    assert_ne!(code, Some(0), "a lone one-shot passed --wait: {said}");
    assert!(said.contains("exited (0)"), "{said}");
}

/// A `build:`-only service is built when its image is missing and left running by the next `up`;
/// `up --build` recreates it only when the image changed. Each step measured against Docker Compose
/// v5.0.2 (`Running`, `Running`, `Recreate` after a Dockerfile edit). kern rebuilt and recreated it on
/// every `up` (reported on a real stack).
#[test]
fn compose_up_leaves_a_built_service_running_until_its_image_changes() {
    let dir = std::env::temp_dir().join(format!("kern-cbuild-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("app")).expect("dir");
    // The one-shot `job` is what makes a second `up` reach the builds at all, as a migration does on
    // a real stack: with every service running, `up` returns before building anything.
    std::fs::write(
        dir.join("compose.yml"),
        "services:\n  job:\n    image: alpine:latest\n    command: [\"true\"]\n  app:\n    build: ./app\n    restart: always\n",
    )
    .expect("compose");
    let dockerfile = |v: &str| {
        std::fs::write(
            dir.join("app/Dockerfile"),
            format!("FROM alpine:latest\nRUN echo {v} > /v\nCMD [\"sleep\", \"120\"]\n"),
        )
        .expect("Dockerfile");
    };
    let project = format!("kcb{}", std::process::id());
    let up = |extra: &[&str]| {
        let out = kern()
            .current_dir(&dir)
            .args(["compose", "-p", &project, "up", "-d"])
            .args(extra)
            .output()
            .expect("run kern compose up");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    dockerfile("one");
    let first = up(&[]);
    if !counted_up(&first) {
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!("SKIP: no stack here: {first:.300}");
        return;
    }
    let second = up(&[]);
    let rebuild_same = up(&["--build"]);
    dockerfile("two");
    let edited_no_build = up(&[]);
    let rebuild_changed = up(&["--build"]);
    let v = kern()
        .current_dir(&dir)
        .args(["compose", "-p", &project, "exec", "app", "cat", "/v"])
        .output()
        .expect("run kern compose exec");
    let _ = kern()
        .current_dir(&dir)
        .args([
            "compose", "-p", &project, "down", "-t", "0", "--rmi", "local",
        ])
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !second.contains("recreating") && !second.contains("built '"),
        "{second}"
    );
    // And the narration a stack has no use for: the hint for running a hand-built image, the one for
    // adding boxes to a hand-made pod, a box's own `next:` line (all reported as noise).
    for noise in ["run: kern run ", "add boxes:", "next: kern ps"] {
        assert!(
            !first.contains(noise),
            "{noise:?} in a compose `up`: {first}"
        );
    }
    // The `restart:` paragraph is said when the pod is made, not on every `up` of a running stack.
    assert!(
        !second.contains("NOTHING brings it back"),
        "the restart note repeated on a second `up`: {second}"
    );
    assert!(
        rebuild_same.contains("image unchanged, left running"),
        "{rebuild_same}"
    );
    assert!(
        !edited_no_build.contains("recreating") && !edited_no_build.contains("built '"),
        "a plain `up` must not rebuild: {edited_no_build}"
    );
    assert!(
        rebuild_changed.contains("image rebuilt, recreating"),
        "{rebuild_changed}"
    );
    assert_eq!(String::from_utf8_lossy(&v.stdout).trim(), "two");
}

/// `kern rmi` of an image a box uses is refused without `-f`, in Docker's words, and allowed once the
/// box is gone. MEASURED on Docker 29: `conflict: unable to remove repository reference "<ref>" (must
/// force) - container <id> is using its referenced image`, exit 1, running or stopped. kern removed it
/// under a running compose service, which the next `up` then rebuilt (reported).
#[test]
fn rmi_refuses_an_image_a_box_uses_unless_forced() {
    let base = format!("kern-smoke-rmibase:{}", std::process::id());
    if no_box_here().is_none() {
        let _ = kern().args(["tag", "alpine:latest", &base]).output();
    }
    let dir = std::env::temp_dir().join(format!("kern-rmiuse-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("Containerfile"),
        format!("FROM {base}\nRUN echo {} > /u\n", std::process::id()),
    )
    .expect("Containerfile");
    let tag = format!("kern-smoke-rmiuse:{}", std::process::id());
    let built = kern()
        .args(["build", "-q", "-t", &tag, &dir.to_string_lossy()])
        .output()
        .expect("run kern build");
    let _ = std::fs::remove_dir_all(&dir);
    if !built.status.success() {
        eprintln!(
            "SKIP: no build here: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        return;
    }
    let name = format!("rmiuse-{}", std::process::id());
    let up = kern()
        .args(["box", &name, "-d", "--image", &tag, "--", "sleep", "60"])
        .output()
        .expect("run kern box");
    if !up.status.success() {
        let _ = kern().args(["rmi", "-f", &tag]).output();
        eprintln!(
            "SKIP: no detached box here: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    let refused = kern().args(["rmi", &tag]).output().expect("run kern rmi");
    // FORCED OR NOT, a running container keeps its files, and so does the image it is built on.
    let forced = [&["rmi", "-f", &tag][..], &["rmi", "-f", &base]]
        .map(|args| kern().args(args).output().expect("run kern rmi"));
    let inside = kern()
        .args(["exec", &name, "find", "/u", "/etc/alpine-release"])
        .output()
        .expect("run kern exec");
    let _ = kern().args(["stop", &name, "-t", "0"]).output();
    let after = kern().args(["rmi", &tag]).output().expect("run kern rmi");
    let _ = kern().args(["rmi", "-f", &base]).output();
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success(),
        "an image in use was removed: {said}"
    );
    assert!(
        said.contains("cannot be forced") && said.contains(&format!("`kern stop {name}`")),
        "{said}"
    );
    for f in &forced {
        let said = String::from_utf8_lossy(&f.stderr);
        assert!(!f.status.success(), "forced under a running container");
        assert!(said.contains("cannot be forced"), "{said}");
    }
    assert!(
        inside.status.success(),
        "{}",
        String::from_utf8_lossy(&inside.stderr)
    );
    assert!(!said.contains("check the image name"), "{said}");
    assert!(
        after.status.success(),
        "{}",
        String::from_utf8_lossy(&after.stderr)
    );
}

/// kern's own notices about how a detached box runs go to the command that started it, never into
/// the box's LOG: `kern compose logs worker` on a real stack held nothing but kern's warnings
/// (reported). The `bound 0.0.0.0` notice of a published port is the one every host produces.
#[test]
fn a_detached_box_log_holds_the_workload_and_not_kerns_notices() {
    let name = format!("nolog-{}", std::process::id());
    let port = 20000 + (std::process::id() % 20000) as u16;
    let up = kern()
        .args([
            "box",
            &name,
            "-d",
            "-p",
            &format!("{port}:80"),
            "--image",
            "alpine:latest",
            "--",
            "sh",
            "-c",
            "echo WORKLOAD-LINE; sleep 30",
        ])
        .output()
        .expect("run kern box");
    if !up.status.success() {
        eprintln!(
            "SKIP: no detached box here: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    let logs = kern()
        .args(["logs", &name])
        .output()
        .expect("run kern logs");
    let _ = kern().args(["stop", &name, "-t", "0"]).output();
    let launcher = String::from_utf8_lossy(&up.stderr);
    let log = String::from_utf8_lossy(&logs.stdout);
    assert!(log.contains("WORKLOAD-LINE"), "{log}");
    assert!(
        !log.contains("kern: warning:") && !log.contains("NOT enforced"),
        "kern's notice in the box's log: {log}"
    );
    assert!(
        launcher.contains("is reachable from the network"),
        "the notice no longer reaches the launcher: {launcher}"
    );
}

/// `kern info` and `kern doctor` say "container" to their reader, on this host as it is. A command
/// to type (`kern box`), and a path of this host, are not the sentence.
#[test]
fn info_and_doctor_say_container_and_not_box() {
    for verb in ["info", "doctor"] {
        let out = kern().arg(verb).output().expect("run kern");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(text.contains("container"), "{verb}: {text}");
        for line in text.lines() {
            let said = line
                .split_whitespace()
                .filter(|w| !w.contains('/'))
                .collect::<Vec<_>>()
                .join(" ")
                .replace("`kern box", "`kern");
            let word = said
                .split(|c: char| !c.is_alphanumeric())
                .find(|w| ["box", "boxes"].contains(&w.to_lowercase().as_str()));
            assert!(word.is_none(), "{verb} says {word:?}: {line}");
        }
    }
}

/// What `kern doctor` says about resource caps is what a box gets, for every shape of
/// `XDG_RUNTIME_DIR` a user has: outside `/run/user`, the standard one with a trailing slash, and
/// WSLg's `/mnt/wslg/runtime-dir` where it exists. MEASURED on WSL2 on 2026-11-18: with the variable
/// outside `/run/user`, doctor said "caps enforced on a transient scope" while a `--memory 64m` box
/// read `memory.max=max`, because doctor's probe reached the user manager over the session bus and a
/// box looks for it under `XDG_RUNTIME_DIR`. The property is checked on the real host, whatever it
/// is: a box capped at 64 MiB must come with doctor's cgroup row in the green, an uncapped one with
/// a row that does not claim caps.
#[test]
fn doctor_says_what_a_box_gets_for_every_runtime_dir_shape() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let uid = unsafe { libc::getuid() };
    let outside = std::env::temp_dir().join(format!("kern-xdgshape-{}", std::process::id()));
    std::fs::create_dir_all(&outside).expect("runtime dir");
    let _ = Command::new("chmod").arg("700").arg(&outside).status();
    let mut shapes: Vec<(&str, String)> =
        vec![("outside /run/user", outside.display().to_string())];
    let standard = format!("/run/user/{uid}");
    if std::path::Path::new(&standard).is_dir() {
        shapes.push(("standard, trailing slash", format!("{standard}/")));
    }
    if std::path::Path::new("/mnt/wslg/runtime-dir").is_dir() {
        shapes.push(("WSLg", "/mnt/wslg/runtime-dir".to_string()));
    }
    let mut checked = 0;
    for (label, xdg) in &shapes {
        let boxed = kern()
            .env("XDG_RUNTIME_DIR", xdg)
            .args([
                "box",
                "--rm",
                "--memory",
                "64m",
                "--image",
                "alpine:latest",
                "--",
                "cat",
                "/sys/fs/cgroup/memory.max",
            ])
            .output()
            .expect("run kern box");
        let said = String::from_utf8_lossy(&boxed.stdout).trim().to_string();
        if !boxed.status.success() || said.is_empty() {
            eprintln!(
                "SKIP {label}: the box did not run: {:.300}",
                String::from_utf8_lossy(&boxed.stderr)
            );
            continue;
        }
        let capped = said == "67108864";
        let doc = kern()
            .env("XDG_RUNTIME_DIR", xdg)
            .arg("doctor")
            .output()
            .expect("run kern doctor");
        let doc = String::from_utf8_lossy(&doc.stdout).into_owned();
        let Some(row) = doc.lines().find(|l| l.contains("cgroup v2")) else {
            panic!("{label}: doctor printed no cgroup row:\n{doc}");
        };
        let claims = row.trim_start().starts_with('\u{2714}')
            && row.contains("enforced")
            && !row.contains("NOT")
            && !row.contains("UNCAPPED");
        assert_eq!(
            claims, capped,
            "{label} (XDG_RUNTIME_DIR={xdg}): the box read memory.max={said}, doctor said: {row}"
        );
        checked += 1;
    }
    let _ = std::fs::remove_dir_all(&outside);
    assert!(checked > 0, "no runtime-dir shape could start a box");
}

/// A box started with `XDG_RUNTIME_DIR` pointing away from a live user manager still gets its caps:
/// kern reaches the manager through `/run/user/<uid>` and keeps the box in the world that started it
/// (its record lands under the caller's runtime dir). MEASURED on WSL2 on 2026-11-18 before this:
/// such a box ran in `/init.scope` with `memory.max=max`. Skips where no manager lives at the
/// standard directory.
#[test]
fn a_box_is_capped_when_its_runtime_dir_points_away_from_the_manager() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let uid = unsafe { libc::getuid() };
    if !std::path::Path::new(&format!("/run/user/{uid}/systemd")).exists() {
        eprintln!("SKIP: no user manager at /run/user/{uid}");
        return;
    }
    let world = std::env::temp_dir().join(format!("kern-xdgaway-{}", std::process::id()));
    std::fs::create_dir_all(&world).expect("runtime dir");
    let _ = Command::new("chmod").arg("700").arg(&world).status();
    let name = format!("xdgaway{}", std::process::id());
    let out = kern()
        .env("XDG_RUNTIME_DIR", &world)
        .args([
            "box",
            &name,
            "--rm",
            "--memory",
            "64m",
            "--pids-limit",
            "50",
            "--image",
            "alpine:latest",
            "--",
            "sh",
            "-c",
            "cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max",
        ])
        .output()
        .expect("run kern box");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let kept_world = world.join("kern").is_dir();
    let _ = std::fs::remove_dir_all(&world);
    assert!(out.status.success(), "the box did not run: {err}");
    let caps: Vec<&str> = said.split_whitespace().collect();
    assert_eq!(
        caps,
        ["67108864", "50"],
        "the box is not capped with XDG_RUNTIME_DIR pointing away: {said}\n{err}"
    );
    assert!(
        kept_world,
        "the box's state did not land under its own runtime dir"
    );
}

/// `compose up` with one image it cannot fetch starts NOTHING, and says which service and why.
/// MEASURED on a real ten-service stack (2026-11-18): five services were started before `up`
/// stopped on the sixth's pull, leaving the stack half up. The bad image is on a registry that
/// refuses the connection at once (`localhost:1`), so the test needs no network.
#[test]
fn compose_up_with_an_unpullable_image_starts_nothing() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let root = std::env::temp_dir().join(format!("kern-unpulled-{}", std::process::id()));
    for sub in ["run", "data", "config", "proj"] {
        std::fs::create_dir_all(root.join(sub)).expect("world dir");
    }
    let _ = Command::new("chmod")
        .arg("700")
        .arg(root.join("run"))
        .status();
    let file = root.join("proj/compose.yml");
    std::fs::write(
        &file,
        "services:\n  good:\n    image: alpine:latest\n    command: sleep 30\n  bad:\n    image: localhost:1/nope/missing:1\n    command: sleep 30\n",
    )
    .expect("write compose file");
    let world = [
        ("XDG_RUNTIME_DIR", root.join("run")),
        ("XDG_DATA_HOME", root.join("data")),
        ("XDG_CONFIG_HOME", root.join("config")),
    ];
    let up = kern()
        .envs(world.iter().map(|(k, v)| (k, v)))
        .arg("compose")
        .arg(&file)
        .args(["up", "-d"])
        .output()
        .expect("run compose up");
    let ps = kern()
        .envs(world.iter().map(|(k, v)| (k, v)))
        .args(["ps", "-q"])
        .output()
        .expect("run ps");
    let _ = kern()
        .envs(world.iter().map(|(k, v)| (k, v)))
        .arg("compose")
        .arg(&file)
        .arg("down")
        .output();
    let _ = std::fs::remove_dir_all(&root);
    let err = String::from_utf8_lossy(&up.stderr).into_owned();
    assert!(
        !up.status.success(),
        "up succeeded with an unpullable image: {err}"
    );
    assert!(
        err.contains("no service was started") && err.contains("(service bad)"),
        "the refusal does not say what and why: {err}"
    );
    let running = String::from_utf8_lossy(&ps.stdout).trim().to_string();
    assert!(running.is_empty(), "boxes were started anyway: {running}");
}

/// `compose up` with a published port another process holds starts NOTHING, and names the holder
/// when it is this user's process. MEASURED 2026-11-18: the first service started, the second was
/// refused, the stack stayed half up, and the hint under it talked about box names.
#[test]
fn compose_up_with_a_taken_port_starts_nothing_and_names_the_holder() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let Ok(listener) = std::net::TcpListener::bind("0.0.0.0:0") else {
        eprintln!("SKIP: cannot listen on a host port here");
        return;
    };
    let Ok(port) = listener.local_addr().map(|a| a.port()) else {
        return;
    };
    let root = std::env::temp_dir().join(format!("kern-taken-{}", std::process::id()));
    for sub in ["run", "data", "config", "proj"] {
        std::fs::create_dir_all(root.join(sub)).expect("world dir");
    }
    let _ = Command::new("chmod")
        .arg("700")
        .arg(root.join("run"))
        .status();
    let file = root.join("proj/compose.yml");
    std::fs::write(
        &file,
        format!(
            "services:\n  a:\n    image: alpine:latest\n    command: sleep 30\n  b:\n    image: alpine:latest\n    command: sleep 30\n    ports:\n      - \"{port}:80\"\n"
        ),
    )
    .expect("write compose file");
    let world = [
        ("XDG_RUNTIME_DIR", root.join("run")),
        ("XDG_DATA_HOME", root.join("data")),
        ("XDG_CONFIG_HOME", root.join("config")),
    ];
    let up = kern()
        .envs(world.iter().map(|(k, v)| (k, v)))
        .arg("compose")
        .arg(&file)
        .args(["up", "-d"])
        .output()
        .expect("run compose up");
    let ps = kern()
        .envs(world.iter().map(|(k, v)| (k, v)))
        .args(["ps", "-q"])
        .output()
        .expect("run ps");
    let _ = kern()
        .envs(world.iter().map(|(k, v)| (k, v)))
        .arg("compose")
        .arg(&file)
        .arg("down")
        .output();
    drop(listener);
    let _ = std::fs::remove_dir_all(&root);
    let err = String::from_utf8_lossy(&up.stderr).into_owned();
    assert!(!up.status.success(), "up succeeded on a taken port: {err}");
    let me = format!("(pid {})", std::process::id());
    assert!(
        err.contains("no service was started") && err.contains(&me) && err.contains("service b"),
        "the refusal does not name the service and this test as the holder: {err}"
    );
    assert!(
        !err.contains("frees the name"),
        "a hint about names under a port refusal: {err}"
    );
    let running = String::from_utf8_lossy(&ps.stdout).trim().to_string();
    assert!(running.is_empty(), "boxes were started anyway: {running}");
}

/// `COPY --chown` owns what it copies, by number or by the image's own names, as under Docker.
/// MEASURED 2026-11-18: the flag was parsed and dropped, every file stayed 0:0, and a
/// `COPY --chown=node:node` followed by `USER node` left the process unable to write its own files.
#[test]
fn copy_chown_owns_the_copied_files() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-copychown-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("ctx/sub")).expect("context");
    std::fs::write(dir.join("ctx/f"), "x").expect("file");
    std::fs::write(dir.join("ctx/sub/g"), "y").expect("file");
    std::fs::write(
        dir.join("Dockerfile"),
        "FROM alpine:latest\nRUN adduser -D -u 1500 node\nCOPY f /plain\nCOPY --chown=1000:1001 f /num\nCOPY --chown=nobody f /name\nCOPY --chown=node:node sub /app/\nUSER node\nRUN stat -c '%n %u:%g' /plain /num /name /app/g && touch /app/new && echo WRITE-OK\n",
    )
    .expect("Dockerfile");
    let tag = format!("kern-copychown:{}", std::process::id());
    let out = kern()
        .args(["build", "-t", &tag, "-f"])
        .arg(dir.join("Dockerfile"))
        .arg(dir.join("ctx"))
        .output()
        .expect("run kern build");
    let _ = kern().args(["rmi", &tag]).output();
    let _ = std::fs::remove_dir_all(&dir);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if said.contains("subordinate uid range") {
        eprintln!("SKIP: no subordinate uid range here: {said:.300}");
        return;
    }
    assert!(out.status.success(), "the build failed: {said}");
    for want in [
        "/plain 0:0",
        "/num 1000:1001",
        "/name 65534:65534",
        "/app/g 1500:1500",
        "WRITE-OK",
    ] {
        assert!(said.contains(want), "missing {want:?}: {said}");
    }
}

/// `--progress json`: stdout carries the events and nothing else (a RUN's own output goes to
/// stderr), every line is an object with `schema` 1, a build ends in `build_done`, and a second
/// build of the same steps carries `last_ms`; a compose `up` reports each service and ends in
/// `up_done`, on stdout although compose narrates on stderr.
#[test]
fn progress_json_is_events_on_stdout_and_nothing_else() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-progress-json-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("app")).expect("dir");
    std::fs::write(
        dir.join("app/Dockerfile"),
        "FROM alpine:latest\nRUN sleep 0.3 && echo RUN-OUTPUT\nCMD [\"sleep\", \"30\"]\n",
    )
    .expect("Dockerfile");
    let tag = format!("kern-progress-json:{}", std::process::id());
    let build = |ctx: &std::path::Path| {
        kern()
            .args(["build", "--progress", "json", "--no-cache", "-t", &tag])
            .arg(ctx)
            .output()
            .expect("build")
    };
    let first = build(&dir.join("app"));
    let second = build(&dir.join("app"));
    let _ = kern().args(["rmi", &tag]).output();
    for out in [&first, &second] {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.lines().all(|l| l.starts_with("{\"schema\":1,")),
            "not only events: {stdout}"
        );
        assert!(
            stdout.contains("\"type\":\"build_done\"") && stdout.contains("\"ok\":true"),
            "{stdout}"
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("RUN-OUTPUT"));
    }
    let second_out = String::from_utf8_lossy(&second.stdout);
    assert!(
        second_out
            .lines()
            .any(|l| l.contains("RUN sleep 0.3") && !l.contains("\"last_ms\":null")),
        "the second build has no last time for its RUN: {second_out}"
    );
    std::fs::write(
        dir.join("compose.yml"),
        "services:\n  one:\n    image: alpine:latest\n    command: sleep 30\n  two:\n    image: alpine:latest\n    command: sleep 30\n    depends_on: [one]\n",
    )
    .expect("compose file");
    let up = kern()
        .args(["compose", "--progress", "json", "-f"])
        .arg(dir.join("compose.yml"))
        .args(["up", "-d"])
        .output()
        .expect("up");
    let _ = kern()
        .args(["compose", "-f"])
        .arg(dir.join("compose.yml"))
        .arg("down")
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&up.stdout);
    assert!(
        up.status.success(),
        "{}",
        String::from_utf8_lossy(&up.stderr)
    );
    assert!(
        stdout.lines().all(|l| l.starts_with("{\"schema\":1,")),
        "not only events: {stdout}"
    );
    // `started`, as Docker's `Started`: `up -d` releases a service and does not wait to see it run.
    assert!(stdout.contains("\"state\":\"started\""), "{stdout}");
    assert!(
        stdout
            .lines()
            .last()
            .is_some_and(|l| l.contains("\"type\":\"up_done\"")),
        "{stdout}"
    );
}

/// On a terminal, `compose up` draws its view: a header that counts the services, one row each,
/// and lines written meanwhile printed above it. The terminal comes from `script(1)`.
#[test]
fn compose_up_on_a_terminal_draws_one_row_per_service() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("SKIP: no script(1) to give `up` a terminal");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-progress-tty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let file = dir.join("compose.yml");
    std::fs::write(
        &file,
        "services:\n  alpha:\n    image: alpine:latest\n    command: sleep 30\n  beta:\n    image: alpine:latest\n    command: sh -c 'exit 4'\n",
    )
    .expect("compose file");
    let line = format!(
        "{} compose -f {} up -d",
        env!("CARGO_BIN_EXE_kern"),
        file.display()
    );
    let out = Command::new("script")
        .args(["-qec", &line, "/dev/null"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("script");
    let _ = kern()
        .args(["compose", "-f"])
        .arg(&file)
        .arg("down")
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    let screen = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    assert!(screen.contains("kern compose up · "), "no view: {screen}");
    assert!(
        screen.contains("\x1b[") && screen.contains("F\x1b[J"),
        "never redrawn: {screen}"
    );
    let last_frame = screen
        .rsplit("F\x1b[J")
        .next()
        .unwrap_or("")
        .split("compose up:")
        .next()
        .unwrap_or("");
    // `up -d` does not wait: a service it released reads `started`, as Docker's `Started`; one seen
    // to have exited reads `exited`. The rows name the service, not the project.
    assert!(
        last_frame.contains("✔ alpha-1") && last_frame.contains("started"),
        "{last_frame}"
    );
    assert!(last_frame.contains("beta-1"), "{last_frame}");
    assert!(
        !last_frame.contains("kern-progress-tty-"),
        "the project prefix stayed: {last_frame}"
    );
}

/// `compose up` prints `http://<service>.<project>.localhost[:port]/` for a service that publishes
/// a port, and the router behind it answers by the request's `Host`: the service's page for its
/// name, a sentence for a name nothing runs under, 400 for a bare-LF head.
#[test]
fn compose_up_names_a_published_service_under_localhost() {
    use std::io::{Read, Write};
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let project = format!("lr{}", std::process::id());
    let dir = std::env::temp_dir().join(format!("kern-localrouter-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let file = dir.join("compose.yml");
    std::fs::write(
        &file,
        "services:\n  web:\n    image: busybox:1.36\n    command: [\"sh\", \"-c\", \"mkdir -p /w && echo page-of-web > /w/index.html && exec httpd -f -p 80 -h /w\"]\n    ports: [\"127.0.0.1::80\"]\n    stop_grace_period: 1s\n",
    )
    .expect("compose file");
    let up = kern()
        .args(["compose", "-p", &project, "-f"])
        .arg(&file)
        .args(["up", "-d"])
        .output()
        .expect("up");
    let ask = |host: &str, raw: Option<&[u8]>, port: u16| -> String {
        let mut last = String::new();
        // The service's httpd may need a moment after `up -d` returns.
        for _ in 0..50 {
            let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            };
            let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let req = raw.map(<[u8]>::to_vec).unwrap_or_else(|| {
                format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes()
            });
            let _ = c.write_all(&req);
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out);
            last = String::from_utf8_lossy(&out).into_owned();
            // Empty: the published port took the connection before the service listened in the
            // box, and closed it.
            if !last.is_empty() && !last.contains("502 Bad Gateway") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        last
    };
    // `compose` narrates on stderr (its stdout is moved there for the run), so both are read.
    let stdout = format!(
        "{}{}",
        String::from_utf8_lossy(&up.stdout),
        String::from_utf8_lossy(&up.stderr)
    );
    let url_line = stdout
        .lines()
        .find(|l| l.contains(&format!("web.{project}.localhost")))
        .map(str::to_string);
    let port: Option<u16> = url_line.as_deref().map(|l| {
        l.rsplit_once("localhost")
            .and_then(|(_, rest)| rest.strip_prefix(':'))
            .and_then(|r| r.trim_end_matches('/').parse().ok())
            .unwrap_or(80)
    });
    let page = port.map(|p| ask(&format!("web.{project}.localhost:{p}"), None, p));
    let missing = port.map(|p| ask(&format!("nope.{project}.localhost"), None, p));
    // A REFUSED REQUEST ENDS THE CONNECTION: a valid request pipelined behind a refused one must not
    // reach the service. One answer (the 404), then the close; never the page.
    let pipelined = port.map(|p| {
        ask(
            "",
            Some(
                format!(
                    "GET / HTTP/1.1\r\nHost: nope.{project}.localhost\r\n\r\nGET / HTTP/1.1\r\nHost: web.{project}.localhost\r\n\r\n"
                )
                .as_bytes(),
            ),
            p,
        )
    });
    // The request line and Host must name one host.
    let mismatch = port.map(|p| {
        ask(
            "",
            Some(
                format!(
                    "GET http://web.{project}.localhost/ HTTP/1.1\r\nHost: other.{project}.localhost\r\n\r\n"
                )
                .as_bytes(),
            ),
            p,
        )
    });
    let bare = port.map(|p| {
        ask(
            "",
            Some(format!("GET / HTTP/1.1\nHost: web.{project}.localhost\n\n").as_bytes()),
            p,
        )
    });
    let _ = kern()
        .args(["compose", "-p", &project, "-f"])
        .arg(&file)
        .arg("down")
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        up.status.success(),
        "up: {}",
        String::from_utf8_lossy(&up.stderr)
    );
    assert!(
        url_line.is_some(),
        "no URL line: {stdout}\n{}",
        String::from_utf8_lossy(&up.stderr)
    );
    let page = page.unwrap_or_default();
    assert!(page.contains("page-of-web"), "{page}");
    let missing = missing.unwrap_or_default();
    assert!(
        missing.starts_with("HTTP/1.1 404") && missing.contains("no running service 'nope'"),
        "{missing}"
    );
    let bare = bare.unwrap_or_default();
    assert!(bare.starts_with("HTTP/1.1 400"), "{bare}");
    let pipelined = pipelined.unwrap_or_default();
    assert!(pipelined.starts_with("HTTP/1.1 404"), "{pipelined}");
    assert_eq!(pipelined.matches("HTTP/1.1 ").count(), 1, "{pipelined}");
    assert!(!pipelined.contains("page-of-web"), "{pipelined}");
    let mismatch = mismatch.unwrap_or_default();
    assert!(
        mismatch.starts_with("HTTP/1.1 400") && mismatch.contains("different hosts"),
        "{mismatch}"
    );
}

/// `kern sandbox record` keeps a call's code and output where the history is, 0600, and `kern
/// sandbox show` prints it without the escapes the output carried; `clear` removes it.
#[test]
fn a_sandbox_transcript_is_kept_shown_and_cleared() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;
    let w = std::env::temp_dir().join(format!("kern-transcript-{}", std::process::id()));
    let run = w.join("run");
    std::fs::create_dir_all(&run).expect("runtime dir");
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let env = |c: &mut Command| {
        c.env("XDG_RUNTIME_DIR", &run)
            .env("XDG_CONFIG_HOME", w.join("cfg"))
            .env("XDG_DATA_HOME", w.join("data"));
    };
    let out = b"42\n\x1b[31mred\x1b[0m\n";
    let mut frame = format!("v1 9 {} 0\n", out.len()).into_bytes();
    frame.extend_from_slice(b"print(42)");
    frame.extend_from_slice(out);
    let mut rec = kern();
    env(&mut rec);
    let mut child = rec
        .args([
            "sandbox",
            "record",
            "pysbx-tr0001",
            "--exit",
            "3",
            "--language",
            "python",
        ])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("record");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(&frame)
        .expect("write");
    assert!(child.wait().expect("wait").success());
    let dir = run.join("kern/history/transcripts");
    let files: Vec<_> = std::fs::read_dir(&dir)
        .expect("transcripts dir")
        .flatten()
        .collect();
    assert_eq!(files.len(), 1);
    let mode = files[0].metadata().expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let mut show = kern();
    env(&mut show);
    let shown = show.args(["sandbox", "show"]).output().expect("show");
    let text = String::from_utf8_lossy(&shown.stdout).into_owned();
    assert!(
        text.contains("pysbx-tr0001 python exit 3")
            && text.contains("print(42)")
            && text.contains("red"),
        "{text}"
    );
    assert!(
        !text.contains('\x1b'),
        "an escape reached the terminal: {text:?}"
    );
    let mut js = kern();
    env(&mut js);
    let j = js
        .args(["sandbox", "show", "pysbx-tr0001", "--json"])
        .output()
        .expect("json");
    assert!(String::from_utf8_lossy(&j.stdout).contains("\"code\":\"print(42)\""));
    let mut clear = kern();
    env(&mut clear);
    assert!(clear
        .args(["sandbox", "clear"])
        .output()
        .expect("clear")
        .status
        .success());
    let left = std::fs::read_dir(&dir).map(|r| r.count()).unwrap_or(0);
    let _ = std::fs::remove_dir_all(&w);
    assert_eq!(left, 0, "clear left transcripts behind");
}

/// `kern update --timeout` moves a running detached box's deadline: shorter ends it sooner, longer
/// keeps it past the old deadline, 0 removes it. What the SDK's `set_timeout` stands on.
#[test]
fn update_timeout_moves_a_running_boxs_deadline() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let tag = std::process::id();
    let alive = |name: &str| {
        kern()
            .args(["ps", "-q", "--filter", &format!("name={name}")])
            .output()
            .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty())
            .unwrap_or(false)
    };
    let start = |name: &str, secs: &str| {
        let ok = kern()
            .args([
                "box",
                name,
                "-d",
                "--timeout",
                secs,
                "--image",
                "alpine:latest",
                "--",
                "sleep",
                "600",
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "box {name} did not start");
    };
    let update = |name: &str, secs: &str| {
        let out = kern()
            .args(["update", "--timeout", secs, name])
            .output()
            .expect("update");
        assert!(
            out.status.success(),
            "update {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let wait_gone = |name: &str, within: std::time::Duration| {
        let t = std::time::Instant::now();
        while t.elapsed() < within {
            if !alive(name) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        false
    };
    let (short, long, off) = (
        format!("tos{tag}"),
        format!("tol{tag}"),
        format!("too{tag}"),
    );
    start(&short, "60");
    start(&long, "2");
    start(&off, "2");
    update(&short, "1");
    update(&long, "6");
    update(&off, "0");
    let shortened = wait_gone(&short, std::time::Duration::from_secs(6));
    std::thread::sleep(std::time::Duration::from_secs(4));
    let long_alive_past_old = alive(&long);
    let off_alive_past_old = alive(&off);
    let long_ended = wait_gone(&long, std::time::Duration::from_secs(8));
    let _ = kern().args(["stop", &short, &long, &off]).output();
    assert!(
        shortened,
        "a deadline moved from 60 s to 1 s did not end the box within 6 s"
    );
    assert!(
        long_alive_past_old,
        "a deadline moved from 2 s to 6 s ended the box at the old one"
    );
    assert!(long_ended, "a deadline moved to 6 s never ended the box");
    assert!(
        off_alive_past_old,
        "--timeout 0 did not remove the deadline"
    );
}

/// An attached `compose up` (stdout a terminal) shows a service that exited before the attach, as
/// Docker shows it. MEASURED 2026-11-18: `command: echo ...` printed nothing on a terminal, because
/// a service with no live pid was skipped. The terminal comes from `script(1)`.
#[test]
fn attached_up_shows_a_service_that_already_exited() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("SKIP: no script(1) to give `up` a terminal");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-upexited-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let file = dir.join("compose.yml");
    std::fs::write(
        &file,
        "services:\n  t:\n    image: alpine:latest\n    command: echo QUICK-AND-GONE\n",
    )
    .expect("compose file");
    let line = format!(
        "{} compose -f {} up",
        env!("CARGO_BIN_EXE_kern"),
        file.display()
    );
    let out = Command::new("script")
        .args(["-qec", &line, "/dev/null"])
        .current_dir(&dir)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("script");
    let _ = kern()
        .args(["compose", "-f"])
        .arg(&file)
        .arg("down")
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    let said = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    assert!(out.status.success(), "up failed: {said}");
    assert!(
        said.lines()
            .any(|l| l.contains("t-1") && l.contains("QUICK-AND-GONE")),
        "the exited service's output was not shown: {said}"
    );
}

/// `COPY` INTO a directory a box user owns (`RUN adduser -D app` then `COPY f /home/app/`) works,
/// with and without `--chown`, by `cp` (a file) and by the `.dockerignore` walk (a directory).
/// MEASURED 2026-11-18 after the v0.51.2 release: "cp: cannot create regular file
/// '.../home/app/f': Permission denied", because the layer's `/home/app` belongs to a subordinate
/// uid the builder cannot write as.
#[test]
fn copy_into_a_directory_a_box_user_owns() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-copyowned-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("ctx/sub")).expect("context");
    std::fs::write(dir.join("ctx/f"), "x").expect("file");
    std::fs::write(dir.join("ctx/sub/g"), "y").expect("file");
    std::fs::write(dir.join("ctx/sub/ignored"), "z").expect("file");
    std::fs::write(dir.join("ctx/.dockerignore"), "sub/ignored\n").expect("ignore");
    std::fs::write(
        dir.join("Dockerfile"),
        "FROM alpine:latest\nRUN adduser -D app\nCOPY f /home/app/\nCOPY --chown=app:app f /home/app/owned\nCOPY sub /home/app/sub/\nUSER app\nRUN stat -c '%n %U:%G' /home/app/f /home/app/owned /home/app/sub/g && ls /home/app/sub && touch /home/app/new && echo WRITE-OK\n",
    )
    .expect("Dockerfile");
    let tag = format!("kern-copyowned:{}", std::process::id());
    let out = kern()
        .args(["build", "--no-cache", "-t", &tag, "-f"])
        .arg(dir.join("Dockerfile"))
        .arg(dir.join("ctx"))
        .output()
        .expect("run kern build");
    let _ = kern().args(["rmi", &tag]).output();
    let _ = std::fs::remove_dir_all(&dir);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if said.contains("subordinate uid range") {
        eprintln!("SKIP: no subordinate uid range here: {said:.300}");
        return;
    }
    assert!(out.status.success(), "the build failed: {said}");
    for want in [
        "/home/app/f root:root",
        "/home/app/owned app:app",
        "/home/app/sub/g root:root",
        "WRITE-OK",
    ] {
        assert!(said.contains(want), "missing {want:?}: {said}");
    }
    assert!(
        !said.contains("ignored"),
        "the ignore file was not honoured: {said}"
    );
    assert!(
        !said.contains("Permission denied") && !said.contains("Permesso negato"),
        "a failed first attempt was shown: {said}"
    );
}

/// `FROM <stage>` over a stage with a directory a subordinate uid owns at 0700 (python:*-slim ships
/// `/var/lib/apt/lists/partial` so) builds rootless, keeps the directory's owner and mode, and keeps
/// setuid bits. MEASURED 2026-11-18: it failed with "extract stage 114" (or "COPY --from source does not
/// exist"), and a stage copy left `su` at 755.
#[test]
fn from_stage_reads_a_subordinate_owned_directory_and_keeps_setuid() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-fromstage-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("context");
    std::fs::write(
        dir.join("Dockerfile"),
        "FROM alpine:latest AS base\nRUN mkdir -p /x/partial && chown 42:0 /x/partial && chmod 700 /x/partial && cp /bin/busybox /suidbin && chmod 4755 /suidbin\nFROM base AS dev\nRUN echo dev > /dev.txt\n",
    )
    .expect("Dockerfile");
    let tag = format!("kern-fromstage:{}", std::process::id());
    let build = kern()
        .args(["build", "--no-cache", "-t", &tag])
        .arg(&dir)
        .output()
        .expect("build");
    let said = String::from_utf8_lossy(&build.stderr).into_owned();
    if !build.status.success() && said.contains("subordinate uid range") {
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!("SKIP: no subordinate uid range here: {said:.300}");
        return;
    }
    let run = kern()
        .args([
            "box",
            "--rm",
            "--image",
            &tag,
            "--",
            "stat",
            "-c",
            "%u %a %n",
            "/x/partial",
            "/suidbin",
            "/dev.txt",
        ])
        .output()
        .expect("box");
    let _ = kern().args(["rmi", &tag]).output();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(build.status.success(), "the build failed: {said}");
    let out = String::from_utf8_lossy(&run.stdout).into_owned();
    for want in ["42 700 /x/partial", "0 4755 /suidbin", "/dev.txt"] {
        assert!(
            out.contains(want),
            "missing {want:?}: {out}{}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
}

/// On a bridge, a box's own names resolve to its own bridge address only, so `hostname -i` answers ONE
/// address, as under Docker. MEASURED 2026-11-18: the box line and a `127.0.0.1` entry made it answer
/// two, and the docker-library healthchecks (`redis-cli -h "$(hostname -i)"`) failed forever.
#[test]
fn on_a_bridge_hostname_i_answers_one_address() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let root = std::env::temp_dir().join(format!("kern-hostni-{}", std::process::id()));
    for sub in ["run", "config", "p"] {
        std::fs::create_dir_all(root.join(sub)).expect("world dir");
    }
    let _ = Command::new("chmod")
        .arg("700")
        .arg(root.join("run"))
        .status();
    let file = root.join("p/compose.yml");
    std::fs::write(
        &file,
        "services:\n  one:\n    image: alpine:latest\n    command: sleep 30\n    networks: [n1]\n  two:\n    image: alpine:latest\n    command: sleep 30\n    networks: [n1, n2]\nnetworks:\n  n1:\n  n2:\n",
    )
    .expect("compose file");
    let world = [
        ("XDG_RUNTIME_DIR", root.join("run")),
        ("XDG_CONFIG_HOME", root.join("config")),
    ];
    let up = kern()
        .envs(world.iter().map(|(k, v)| (k, v)))
        .arg("compose")
        .arg(&file)
        .args(["up", "-d"])
        .output()
        .expect("up");
    let ip = kern()
        .envs(world.iter().map(|(k, v)| (k, v)))
        .args(["exec", "p-one-1", "--", "hostname", "-i"])
        .output()
        .expect("exec");
    let _ = kern()
        .envs(world.iter().map(|(k, v)| (k, v)))
        .arg("compose")
        .arg(&file)
        .arg("down")
        .output();
    let _ = std::fs::remove_dir_all(&root);
    if !up.status.success() {
        eprintln!(
            "SKIP: the stack did not start here: {:.300}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    let said = String::from_utf8_lossy(&ip.stdout).trim().to_string();
    assert_eq!(said.split_whitespace().count(), 1, "hostname -i: {said:?}");
    assert!(!said.starts_with("127."), "hostname -i: {said:?}");
}

/// `stop --all`, `prune` and `gc` run from one runtime directory never end a box of another. The
/// boxes of every runtime dir of a user share the user manager (and, on the direct path, one unit),
/// so a cleanup that read "every box I can see" as "every box of mine" reached the other world: the
/// class of the two defects fixed in v0.51.1 (`uninstall`, `stop <name>`).
#[test]
fn cleanups_from_one_world_never_end_a_box_of_another() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let root = std::env::temp_dir().join(format!("kern-xworld-{}", std::process::id()));
    let world = |w: &str| -> Vec<(String, std::path::PathBuf)> {
        let d = root.join(w);
        for sub in ["run", "data", "config"] {
            std::fs::create_dir_all(d.join(sub)).expect("world dir");
        }
        let _ = Command::new("chmod").arg("700").arg(d.join("run")).status();
        vec![
            ("XDG_RUNTIME_DIR".into(), d.join("run")),
            ("XDG_DATA_HOME".into(), d.join("data")),
            ("XDG_CONFIG_HOME".into(), d.join("config")),
        ]
    };
    let a = world("a");
    let b = world("b");
    let name = format!("xworld{}", std::process::id());
    let started = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args([
            "box",
            &name,
            "-d",
            "--image",
            "alpine:latest",
            "--",
            "sleep",
            "60",
        ])
        .output()
        .expect("start the box in world A");
    if !started.status.success() {
        eprintln!(
            "SKIP: the box did not start: {:.300}",
            String::from_utf8_lossy(&started.stderr)
        );
        let _ = std::fs::remove_dir_all(&root);
        return;
    }
    // Each cleanup must RUN (an unknown flag would make this test pass on a no-op), and `stop --all`
    // from B must not even see A's box.
    let mut said = String::new();
    for args in [vec!["stop", "--all", "-t", "0"], vec!["prune"], vec!["gc"]] {
        let out = kern()
            .envs(b.iter().map(|(k, v)| (k, v)))
            .args(&args)
            .output()
            .expect("cleanup in world B");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let ran = out.status.success()
            || (args[0] == "stop" && text.contains("no running boxes to stop"));
        assert!(
            ran,
            "`kern {}` in world B did not run: {text}",
            args.join(" ")
        );
        said.push_str(&format!("$ kern {}\n{text}", args.join(" ")));
    }
    let ps = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args(["ps", "-q"])
        .output()
        .expect("ps in world A");
    let alive = String::from_utf8_lossy(&ps.stdout).contains(&name);
    let _ = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args(["stop", &name, "-t", "0"])
        .output();
    let _ = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args(["rm", &name])
        .output();
    let _ = std::fs::remove_dir_all(&root);
    assert!(alive, "a cleanup in world B ended world A's box:\n{said}");
}

/// `kern stop <name>` from one runtime directory leaves a same-named box of another one alone. The
/// record-less stop (a box whose record here is gone) found its target among EVERY box of the user,
/// so it also stopped a box another directory's world started under that name. Now that box is
/// named, with its supervisor pid, and left running.
#[test]
fn stop_by_name_never_reaches_a_box_of_another_runtime_dir() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let root = std::env::temp_dir().join(format!("kern-stopx-{}", std::process::id()));
    let world = |w: &str| -> Vec<(String, std::path::PathBuf)> {
        let d = root.join(w);
        for sub in ["run", "data", "config"] {
            std::fs::create_dir_all(d.join(sub)).expect("world dir");
        }
        let _ = Command::new("chmod").arg("700").arg(d.join("run")).status();
        vec![
            ("XDG_RUNTIME_DIR".into(), d.join("run")),
            ("XDG_DATA_HOME".into(), d.join("data")),
            ("XDG_CONFIG_HOME".into(), d.join("config")),
        ]
    };
    let a = world("a");
    let b = world("b");
    let name = format!("stopx{}", std::process::id());
    let started = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args([
            "box",
            &name,
            "-d",
            "--image",
            "alpine:latest",
            "--",
            "sleep",
            "60",
        ])
        .output()
        .expect("start the box in world A");
    if !started.status.success() {
        eprintln!(
            "SKIP: the box did not start: {:.300}",
            String::from_utf8_lossy(&started.stderr)
        );
        let _ = std::fs::remove_dir_all(&root);
        return;
    }
    let stop = kern()
        .envs(b.iter().map(|(k, v)| (k, v)))
        .args(["stop", &name, "-t", "0"])
        .output()
        .expect("stop from world B");
    let said = String::from_utf8_lossy(&stop.stderr).into_owned();
    let ps = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args(["ps", "-q"])
        .output()
        .expect("ps in world A");
    let alive = String::from_utf8_lossy(&ps.stdout).contains(&name);
    let _ = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args(["stop", &name, "-t", "0"])
        .output();
    let _ = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args(["rm", &name])
        .output();
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        alive,
        "a stop from another runtime directory ended the box:\n{said}"
    );
    assert!(
        !stop.status.success() && said.contains("another runtime directory"),
        "the stop did not refuse by naming the other directory (rc {:?}):\n{said}",
        stop.status.code()
    );
}

/// `kern uninstall --yes` from one runtime directory never ends a box running from another. The
/// boxes' systemd unit holds the boxes of every runtime directory, and uninstall stopped it whenever
/// ITS OWN registry was empty: MEASURED on 2026-11-17, `readme-blocks.py` (which runs the install
/// guide's `kern uninstall --yes` in a world of its own) ended a compose stack and three boxes in
/// another world. World A starts a box; world B, with its own HOME and runtime roots, uninstalls.
#[test]
fn uninstall_from_another_world_leaves_a_running_box_alone() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let unit_active = || {
        Command::new("systemctl")
            .args(["--user", "is-active", "--quiet", "kern-boxes.service"])
            .status()
            .is_ok_and(|s| s.success())
    };
    let root = std::env::temp_dir().join(format!("kern-uninst-{}", std::process::id()));
    let world = |w: &str| -> Vec<(String, std::path::PathBuf)> {
        let d = root.join(w);
        for sub in ["run", "data", "config", "cache", "home"] {
            std::fs::create_dir_all(d.join(sub)).expect("world dir");
        }
        let _ = Command::new("chmod").arg("700").arg(d.join("run")).status();
        vec![
            ("XDG_RUNTIME_DIR".into(), d.join("run")),
            ("XDG_DATA_HOME".into(), d.join("data")),
            ("XDG_CONFIG_HOME".into(), d.join("config")),
            ("XDG_CACHE_HOME".into(), d.join("cache")),
            ("HOME".into(), d.join("home")),
        ]
    };
    // World A keeps the caller's image cache (no pull); world B gets every root of its own.
    let a: Vec<_> = world("a")
        .into_iter()
        .filter(|(k, _)| k != "XDG_CACHE_HOME")
        .collect();
    let b = world("b");
    let name = format!("uninst{}", std::process::id());
    let started = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args([
            "box",
            &name,
            "-d",
            "--image",
            "alpine:latest",
            "--",
            "sleep",
            "60",
        ])
        .output()
        .expect("start the box in world A");
    if !started.status.success() {
        eprintln!(
            "SKIP: the box did not start: {:.300}",
            String::from_utf8_lossy(&started.stderr)
        );
        let _ = std::fs::remove_dir_all(&root);
        return;
    }
    if !unit_active() {
        eprintln!("SKIP: no kern-boxes.service here (no user manager, or the direct path is off)");
        let _ = kern()
            .envs(a.iter().map(|(k, v)| (k, v)))
            .args(["stop", &name, "-t", "0"])
            .output();
        let _ = std::fs::remove_dir_all(&root);
        return;
    }
    let un = kern()
        .envs(b.iter().map(|(k, v)| (k, v)))
        .args(["uninstall", "--yes"])
        .output()
        .expect("uninstall in world B");
    let said = String::from_utf8_lossy(&un.stdout).into_owned();
    let alive = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args(["ps", "-q"])
        .output()
        .expect("ps in world A");
    let listed = String::from_utf8_lossy(&alive.stdout).contains(&name);
    let active = unit_active();
    let _ = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args(["stop", &name, "-t", "0"])
        .output();
    let _ = kern()
        .envs(a.iter().map(|(k, v)| (k, v)))
        .args(["rm", &name])
        .output();
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        active && listed,
        "uninstall in another world ended a running box (unit active: {active}, box listed: {listed}):\n{said}"
    );
    assert!(
        said.contains("left running"),
        "uninstall did not say it left the unit running:\n{said}"
    );
}

/// A box's `/sys` is read-only, as Docker mounts sysfs: a write anywhere under it fails with EROFS,
/// where it used to succeed into the box's own root (found from outside, 17/11). What kern puts there
/// is still there: the CPU topology an allocator reads and the box's cgroup view. A `-v` under `/sys`
/// keeps its own mode, and `--privileged` leaves `/sys` writable, as Docker's `--privileged` does.
#[test]
fn a_box_sys_is_read_only_like_docker_sysfs() {
    let vol = std::env::temp_dir().join(format!("kern-sysro-{}", std::process::id()));
    std::fs::create_dir_all(&vol).expect("volume dir");
    let bind = format!("{}:/sys/devices/kernvol", vol.display());
    let script = "touch /sys/x 2>/dev/null && echo SYS=rw || echo SYS=ro; \
                  touch /sys/devices/x 2>/dev/null && echo DEVICES=rw || echo DEVICES=ro; \
                  echo CPU=$(cat /sys/devices/system/cpu/online); \
                  test -r /sys/fs/cgroup/cgroup.controllers && echo CGROUP=yes; \
                  echo v > /sys/devices/kernvol/w && echo VOLUME=rw; \
                  grep -q '^tmpfs /sys tmpfs ro,' /proc/self/mounts && echo MOUNT=ro; \
                  echo END";
    let out = kern()
        .args([
            "box",
            "--rm",
            "-v",
            &bind,
            "--image",
            "alpine:latest",
            "--",
            "sh",
            "-c",
            script,
        ])
        .output()
        .expect("run kern box");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    // A box that never ran the script is a host without boxes; one that ran it to the end is judged
    // on what it printed, whatever its exit status (a failed last probe must not read as a skip).
    if !said.contains("END") {
        eprintln!("SKIP: no box here: {err:.300}");
        return;
    }
    for want in ["SYS=ro", "DEVICES=ro", "VOLUME=rw", "MOUNT=ro"] {
        assert!(said.contains(want), "{want} missing: {said}\n{err}");
    }
    assert!(
        said.lines().any(|l| l.starts_with("CPU=") && l.len() > 4),
        "the CPU topology is gone: {said}"
    );
    assert!(
        std::fs::read_to_string(vol.join("w")).is_ok_and(|v| v == "v\n"),
        "the write through the volume did not reach the host directory"
    );
    let _ = std::fs::remove_file(vol.join("w"));
    let _ = std::fs::remove_dir(&vol);
    if std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").is_ok() {
        assert!(
            said.contains("CGROUP=yes"),
            "the cgroup view is gone: {said}"
        );
    }
    let privileged = kern()
        .args([
            "box",
            "--rm",
            "--privileged",
            "--image",
            "alpine:latest",
            "--",
            "sh",
            "-c",
            "grep ' /sys ' /proc/self/mountinfo | grep -q ' rw,.* - sysfs ' && echo SYS=rw; echo END",
        ])
        .output()
        .expect("run kern box --privileged");
    let said = String::from_utf8_lossy(&privileged.stdout);
    if said.contains("END") {
        // A sysfs of the box's own, mounted read-write as Docker's `--privileged` mounts it: a
        // runtime in the box mounts one for each container it makes, which the kernel permits only
        // where one is fully visible.
        assert!(
            said.contains("SYS=rw"),
            "--privileged /sys is not a read-write sysfs: {said}"
        );
    } else {
        eprintln!(
            "SKIP --privileged: {:.300}",
            String::from_utf8_lossy(&privileged.stderr)
        );
    }
}

/// `listns` (470) answers ENOSYS in a box and `open_tree_attr` (467) is refused with EPERM (it was
/// killed before the owner's 22/11 decision for Docker's verdict), under the default
/// allowlist AND under `KERN_SECCOMP=denylist`. The denylist let both RUN on a 7.0 kernel (measured
/// 17/11: `listns` reached the kernel, `open_tree_attr` returned), because a syscall newer than the
/// lists is allowed by a denylist until someone names it. Skips on a host kernel without them, asked
/// of the host itself: a syscall the kernel lacks proves nothing about the filter.
#[test]
fn the_newest_mount_and_namespace_syscalls_are_denied_in_both_postures() {
    // EFAULT/EINVAL from the host means the kernel has the call; ENOSYS means it predates it.
    let host_has = |nr: libc::c_long| {
        let r = unsafe { libc::syscall(nr, 0usize, 0usize, 0usize, 0usize) };
        r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
    };
    if !host_has(470) || !host_has(467) {
        eprintln!("SKIP: this kernel has no listns/open_tree_attr");
        return;
    }
    let script = "import ctypes,os; l=ctypes.CDLL(None,use_errno=True); \
                  r=l.syscall(470,0,0,0,0); print('LISTNS', r, ctypes.get_errno(), flush=True); \
                  r=l.syscall(467,-100,b'/',0,0,0); print('OPEN_TREE_ATTR', r, ctypes.get_errno(), flush=True)";
    for posture in ["", "denylist"] {
        let out = kern()
            .env("KERN_SECCOMP", posture)
            .args([
                "box",
                "--rm",
                "--image",
                "python:3.12-slim",
                "--",
                "python3",
                "-c",
                script,
            ])
            .output()
            .expect("run kern box");
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        if !said.contains("LISTNS") {
            if host_cannot_build_a_box(&err) {
                eprintln!("SKIP: no box here: {err:.300}");
                return;
            }
            panic!("the probe did not run (posture {posture:?}): {said}\n{err}");
        }
        assert!(
            said.contains(&format!("LISTNS -1 {}", libc::ENOSYS)),
            "listns is not ENOSYS (posture {posture:?}): {said}"
        );
        assert!(
            said.contains(&format!("OPEN_TREE_ATTR -1 {}", libc::EPERM)),
            "open_tree_attr was not refused with EPERM (posture {posture:?}, exit {:?}): {said}",
            out.status.code()
        );
    }
}

/// A `--gpus` box's `/sys` places the card as the host does, and read-only: `bus/pci/devices/<bdf>`
/// is a LINK into `devices/`, the bridge above the card holds its attribute files and not the other
/// devices behind it, the CPU topology is there for hwloc, and nothing under it can be written.
/// MEASURED as what `nvidia-smi topo -m` needs to say `PHB` where it said `NODE`, and NCCL's dumped
/// topology then equals Docker's. Skips on a host with no NVIDIA PCI card.
#[test]
fn a_gpu_box_sees_its_cards_place_in_the_pci_tree_read_only() {
    let Some(bdf) = std::fs::read_dir("/sys/bus/pci/drivers/nvidia")
        .ok()
        .and_then(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .find(|n| n.contains(':') && n.ends_with(".0"))
        })
    else {
        eprintln!("SKIP: no NVIDIA PCI card here");
        return;
    };
    let script = format!(
        "l=$(readlink /sys/bus/pci/devices/{bdf}); echo LINK=$l; \
         d=$(dirname /sys/bus/pci/devices/$l); echo BRIDGE_CLASS=$(cat $d/class 2>/dev/null); \
         echo BRIDGE_ENTRIES=$(ls $d | grep -c ':'); \
         ls /sys/devices/system/cpu/cpu0/topology >/dev/null 2>&1 && echo CPU_TOPOLOGY=yes; \
         grep \" /sys/devices/[^ ]*{bdf} \" /proc/self/mounts | grep -q \" ro,\" && echo WRITABLE=no || echo WRITABLE=yes"
    );
    let out = kern()
        .args([
            "box",
            "--rm",
            "--gpus",
            "all",
            "--image",
            "alpine:latest",
            "--",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("run kern box");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        eprintln!("SKIP: no GPU box here: {err:.300}");
        return;
    }
    assert!(
        said.contains("LINK=../../../devices/pci"),
        "not a link into devices/: {said}"
    );
    assert!(
        said.contains("BRIDGE_CLASS=0x06"),
        "the bridge's class is missing: {said}"
    );
    // The bridge directory lists exactly ONE device: the granted card's function, not its siblings.
    assert!(
        said.contains("BRIDGE_ENTRIES=1"),
        "other devices behind the bridge are visible: {said}"
    );
    assert!(
        said.contains("CPU_TOPOLOGY=yes"),
        "hwloc has no CPU topology: {said}"
    );
    assert!(
        said.contains("WRITABLE=no"),
        "the card's sysfs is writable: {said}"
    );
}

/// A `--restart` box's later attempts do not repeat kern's notices into its log: the first start
/// handed them to the launcher's terminal, and every restart wrote them again, once per attempt
/// (reported: eleven `resource caps could not be enforced` lines for eleven attempts).
#[test]
fn restart_attempts_do_not_repeat_kerns_notices_into_the_log() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let name = format!("rnote-{}", std::process::id());
    let port = 20000 + (std::process::id() % 20000) as u16 + 1;
    let up = kern()
        .args([
            "box",
            &name,
            "-d",
            "--restart",
            "on-failure",
            "-p",
            &format!("{port}:80"),
            "--image",
            "alpine:latest",
            "--",
            "sh",
            "-c",
            "echo RUN; exit 3",
        ])
        .output()
        .expect("run kern box");
    if !up.status.success() {
        eprintln!(
            "SKIP: no detached box here: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    // Backoff 1 s, 2 s, 4 s: three restarts inside eight seconds.
    std::thread::sleep(std::time::Duration::from_secs(8));
    let logs = kern()
        .args(["logs", &name])
        .output()
        .expect("run kern logs");
    let _ = kern().args(["stop", &name, "-t", "0"]).output();
    let log = String::from_utf8_lossy(&logs.stdout).into_owned();
    let runs = log.lines().filter(|l| *l == "RUN").count();
    assert!(
        runs >= 2,
        "the box did not restart, nothing measured: {log}"
    );
    assert!(
        !log.contains("is reachable from the network"),
        "a restart wrote kern's notice into the log ({runs} runs): {log}"
    );
}

/// A `--restart` box whose WORKLOAD exits 125 is a workload that ran, not a box that could not be
/// built: from the second attempt on, the supervisor reads the exec witness and says `exited 125;
/// restarting`, where it said `never started` for every attempt (reported: `sh -c 'exit 125'`). A
/// box whose setup fails still says `never started`. The first attempt cannot know (its readiness
/// pipe is the launcher's) and says both.
#[test]
fn a_workload_that_exits_125_is_not_a_box_that_never_started() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let id = std::process::id();
    let run = |name: &str, args: &[&str]| {
        let up = kern()
            .args(["box", name, "-d", "--restart", "on-failure"])
            .args(args)
            .output()
            .expect("run kern box");
        (
            up.status.success(),
            String::from_utf8_lossy(&up.stderr).into_owned(),
        )
    };
    let w = format!("w125-{id}");
    let (ok, err) = run(
        &w,
        &[
            "--image",
            "alpine:latest",
            "--",
            "sh",
            "-c",
            "echo RAN; exit 125",
        ],
    );
    if !ok {
        eprintln!("SKIP: no detached box here: {err:.300}");
        return;
    }
    let f = format!("f125-{id}");
    let _ = run(
        &f,
        &[
            "-v",
            "/proc/sys:/f:ro",
            "--image",
            "alpine:latest",
            "--",
            "true",
        ],
    );
    std::thread::sleep(std::time::Duration::from_secs(4));
    let logs = |n: &str| {
        let o = kern().args(["logs", n]).output().expect("run kern logs");
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
    };
    let (wl, fl) = (logs(&w), logs(&f));
    let _ = kern().args(["stop", &w, &f, "-t", "0"]).output();
    assert!(
        wl.contains("exited 125; restarting"),
        "a workload's exit 125 read as never started: {wl}"
    );
    assert!(!wl.contains("never started"), "{wl}");
    if fl.contains("/proc/sys") || fl.contains("setup failed") {
        assert!(
            fl.contains("never started"),
            "a setup failure lost its sentence: {fl}"
        );
    }
}

/// `up --wait` with a job that exits 1 beside a running service fails at once, as Docker does
/// (measured: 0.8 s), not after waiting 5 s for a pod whose other service runs as asked (reported
/// at 5.1 s: the pod's guard was told how many boxes started only after the early return).
#[test]
fn compose_wait_fails_fast_when_a_job_dies_beside_a_running_service() {
    let dir = std::env::temp_dir().join(format!("kern-cwfast-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("compose.yml"),
        "services:\n  job:\n    image: alpine:latest\n    command: [\"false\"]\n  app:\n    image: alpine:latest\n    command: [\"sleep\", \"60\"]\n",
    )
    .expect("compose");
    let project = format!("kcwf{}", std::process::id());
    let t0 = std::time::Instant::now();
    let up = kern()
        .current_dir(&dir)
        .args(["compose", "-p", &project, "up", "-d", "--wait"])
        .output()
        .expect("run kern compose up");
    let took = t0.elapsed();
    let _ = kern()
        .current_dir(&dir)
        .args(["compose", "-p", &project, "down", "-t", "0"])
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    let said = String::from_utf8_lossy(&up.stderr);
    if host_cannot_build_a_box(&said) {
        eprintln!("SKIP: no stack here: {said:.300}");
        return;
    }
    assert!(!up.status.success(), "a dead job passed --wait: {said}");
    assert!(
        took < std::time::Duration::from_secs(3),
        "took {took:?}: {said}"
    );
}

/// `-it` with stdin a PIPE (an SDK with no openpty drives the box this way): `KERN_TTY_SIZE_FILE`
/// gives the box terminal its size at start and again on every `SIGWINCH`, for `box -it` and
/// `exec -it`. Without it the box terminal is 0x0 (`stty size` answers "0 0").
#[test]
fn a_piped_it_box_takes_its_size_from_kern_tty_size_file() {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-it-ttysize-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join("size");
    let set = |cols: u16, rows: u16| {
        let tmp = dir.join("size.tmp");
        std::fs::write(&tmp, format!("{cols}x{rows}\n")).expect("write size");
        std::fs::rename(&tmp, &file).expect("rename size");
    };
    let held = format!("ttysize-held-{}", std::process::id());
    let _ = kern()
        .args([
            "box",
            &held,
            "--image",
            "alpine:latest",
            "-d",
            "--timeout",
            "120",
        ])
        .args(["--", "sleep", "120"])
        .output();
    for argv in [
        vec!["box", "--rm", "--image", "alpine:latest", "-it", "--", "sh"],
        vec!["exec", held.as_str(), "-it", "--", "sh"],
    ] {
        set(100, 30);
        let mut child = kern()
            .args(&argv)
            .env("KERN_TTY_SIZE_FILE", &file)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn kern -it");
        let screen = Arc::new(Mutex::new(String::new()));
        let mut out = child.stdout.take().expect("stdout");
        let sink = Arc::clone(&screen);
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = out.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if let Ok(mut s) = sink.lock() {
                    s.push_str(&String::from_utf8_lossy(&buf[..n]).replace('\r', ""));
                }
            }
        });
        let wait_for = |mark: &str| {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while std::time::Instant::now() < end {
                if screen.lock().map(|s| s.contains(mark)).unwrap_or(false) {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            false
        };
        let mut stdin = child.stdin.take().expect("stdin");
        let _ = stdin.write_all(b"stty size; echo first-$((6*7))\n");
        let first = wait_for("first-42");
        set(120, 40);
        let pid = i32::try_from(child.id()).unwrap_or(0);
        unsafe { libc::kill(pid, libc::SIGWINCH) };
        std::thread::sleep(std::time::Duration::from_millis(200));
        let _ = stdin.write_all(b"stty size; echo second-$((1+1))\n");
        let second = wait_for("second-2");
        let _ = stdin.write_all(b"exit 5\n");
        drop(stdin);
        let status = child.wait().expect("wait kern");
        let _ = reader.join();
        let seen = screen.lock().map(|s| s.clone()).unwrap_or_default();
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut err);
        }
        if !first && host_cannot_build_a_box(&err) {
            eprintln!("SKIP: {argv:?} could not run here: {err:.300}");
            continue;
        }
        assert!(
            first && second,
            "{argv:?}: markers missing:\n{seen}\nstderr: {err}"
        );
        assert!(
            seen.contains("30 100\n"),
            "{argv:?}: initial size not applied:\n{seen}"
        );
        assert!(
            seen.contains("40 120\n"),
            "{argv:?}: resize not applied:\n{seen}"
        );
        assert_eq!(status.code(), Some(5), "{argv:?}: {seen}");
    }
    let _ = kern().args(["stop", &held]).output();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `COPY --from` path that is not in the stage is named, with the stage, in the Dockerfile's own
/// words, and without the FROM hint, which pointed at a line that was right. MEASURED on 0.51.3: the
/// error named neither and the hint said "the Dockerfile must start with FROM".
#[test]
fn a_missing_copy_from_path_is_named_with_its_stage() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kern-copyfrom-missing-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("Dockerfile"),
        "FROM alpine:3.20 AS base\nRUN echo x > /present.txt\nFROM alpine:3.20\nCOPY --from=base /does-not-exist.txt /x\n",
    )
    .expect("Dockerfile");
    let tag = format!("kern-copyfrom-missing-{}", std::process::id());
    let out = kern()
        .args(["build", "-t", &tag])
        .arg(&dir)
        .output()
        .expect("build");
    let _ = kern().args(["rmi", &tag]).output();
    let _ = std::fs::remove_dir_all(&dir);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("'/does-not-exist.txt' does not exist in stage 'base'"),
        "{err}"
    );
    assert!(!err.contains("must start with FROM"), "{err}");
}

/// `kern box -d -p` names its published port `http://<box>.kern.localhost[:port]/`, and the router
/// behind it leaves a few seconds after the last box with a published port, instead of staying on.
#[test]
fn a_published_box_gets_a_url_and_the_router_leaves_after_it() {
    use std::io::{Read, Write};
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let name = format!("rt{}", std::process::id());
    let out = kern()
        .args([
            "box",
            &name,
            "--image",
            "busybox:1.36",
            "-d",
            "-p",
            "127.0.0.1::80",
            "--",
        ])
        .args([
            "sh",
            "-c",
            "mkdir -p /w && echo page-of-box > /w/index.html && exec httpd -f -p 80 -h /w",
        ])
        .output()
        .expect("box");
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    let url = said
        .lines()
        .find_map(|l| l.trim().strip_prefix("url: "))
        .map(str::to_string);
    let port: Option<u16> = url.as_deref().map(|u| {
        u.rsplit_once("localhost")
            .and_then(|(_, r)| r.strip_prefix(':'))
            .and_then(|r| r.trim_end_matches('/').parse().ok())
            .unwrap_or(80)
    });
    let mut page = String::new();
    if let Some(p) = port {
        for _ in 0..50 {
            if let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", p)) {
                let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let _ = write!(
                    c,
                    "GET / HTTP/1.1\r\nHost: {name}.kern.localhost\r\nConnection: close\r\n\r\n"
                );
                let mut b = Vec::new();
                let _ = c.read_to_end(&mut b);
                page = String::from_utf8_lossy(&b).into_owned();
                if page.contains("page-of-box") {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    let _ = kern().args(["stop", &name]).output();
    assert!(out.status.success(), "{said}");
    assert!(
        url.as_deref()
            .is_some_and(|u| u.contains(&format!("{name}.kern.localhost"))),
        "{said}"
    );
    assert!(page.contains("page-of-box"), "{page}");
    // The router leaves within a few seconds once no box publishes a port (another box with a
    // published port keeps it on: then this only checks it still answers, which is right). Gone means
    // its port refuses a connection.
    let others = String::from_utf8_lossy(&kern().args(["ps"]).output().expect("ps").stdout)
        .lines()
        .skip(1)
        .any(|l| l.contains("->"));
    if let (false, Some(p)) = (others, port) {
        let mut gone = false;
        for _ in 0..80 {
            if std::net::TcpStream::connect(("127.0.0.1", p)).is_err() {
                gone = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(gone, "the router stayed on with no published box");
    }
}

/// A restarted service's NAT directory is taken over only after the pasta it records is stopped: the
/// new pasta writes its pid over the old one's, and `down` stops only what the file names. MEASURED
/// on WSL2 with 0.51.3: four pasta processes alive 50 minutes after `down -v`. The old pasta here is a
/// stand-in that would never quit on its own (as a pasta whose namespace watch could not be set up).
#[test]
fn a_restarted_service_does_not_leave_its_old_pasta_behind() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let tag = format!("pst{}", std::process::id());
    let dir = std::env::temp_dir().join(format!("kern-stale-pasta-{}", std::process::id()));
    let xdg = dir.join("run");
    std::fs::create_dir_all(&xdg).expect("dir");
    let _ = std::fs::set_permissions(&xdg, std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let file = dir.join("compose.yml");
    std::fs::write(
        &file,
        "services:\n  svc:\n    image: busybox:1.36\n    command: [\"sleep\", \"3600\"]\n    stop_grace_period: 1s\n  other:\n    image: busybox:1.36\n    command: [\"sleep\", \"3600\"]\n    stop_grace_period: 1s\n",
    )
    .expect("compose file");
    let compose = |args: &[&str]| {
        kern()
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(["compose", "-p", &tag, "-f"])
            .arg(&file)
            .args(args)
            .output()
            .expect("compose")
    };
    let up = compose(&["up", "-d"]);
    let nat = xdg.join("kern/relays").join(&tag).join("outbound/svc");
    if !up.status.success() || !nat.join("pasta.pid").exists() {
        let _ = compose(&["down"]);
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!(
            "SKIP: no per-service NAT here (pasta missing?): {}",
            String::from_utf8_lossy(&up.stderr)
        );
        return;
    }
    // The stand-in: a long `sleep` whose command name is `pasta`, recorded as the box's NAT.
    let stand_in = dir.join("pasta");
    std::fs::copy("/bin/sleep", &stand_in).expect("copy sleep");
    // ETXTBSY, NOT A KERN DEFECT: another test thread forking while `copy` still had the file open
    // for writing leaves a child holding that descriptor, and an exec of the file then fails with
    // "Text file busy" until it closes. MEASURED as a one-in-a-suite failure of this line at full
    // parallelism, never alone; a short retry outlasts the other test's exec.
    let mut spawned = Command::new(&stand_in).arg("3600").spawn();
    for _ in 0..100 {
        match &spawned {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(std::time::Duration::from_millis(10));
                spawned = Command::new(&stand_in).arg("3600").spawn();
            }
            _ => break,
        }
    }
    let mut old = spawned.expect("stand-in");
    let pid = old.id();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let started = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| s.rsplit(')').next().map(str::to_string))
        .and_then(|rest| rest.split_whitespace().nth(19).map(str::to_string))
        .unwrap_or_default();
    std::fs::write(nat.join("pasta.pid"), format!("{pid}\n")).expect("pid");
    std::fs::write(nat.join("pasta.id"), format!("{pid}:{started}")).expect("id");
    let _ = compose(&["restart", "svc"]);
    let mut stopped = false;
    for _ in 0..30 {
        if let Ok(Some(_)) = old.try_wait() {
            stopped = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !stopped {
        let _ = old.kill();
        let _ = old.wait();
    }
    let _ = compose(&["down"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(stopped, "the old pasta outlived the restart of its service");
}

/// `kern unshare` reaches what a box's non-root user left on a bind mount: on the host that tree is a
/// subordinate uid's (a box's 999 is 100998 here) and a plain remove is refused; through `kern
/// unshare` it is the box's 999 again and `rm -rf` takes it. The command's exit code is kern's, the
/// two codes kern's own id-mapped helper uses for its failures included.
#[test]
fn kern_unshare_removes_what_a_box_user_wrote_and_passes_the_exit_code() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let dir = std::env::temp_dir().join(format!("kern-unshare-{}", std::process::id()));
    let data = dir.join("data");
    std::fs::create_dir_all(&data).expect("data dir");
    let name = format!("un{}", std::process::id());
    let bind = format!("{}:/data", data.display());
    let wrote = kern()
        .args(["box", &name, "--image", "busybox:1.36", "-v", &bind, "--"])
        .args([
            "sh",
            "-c",
            "mkdir -p /data/pg && echo x > /data/pg/f && chown -R 999:999 /data/pg && chmod 700 /data/pg",
        ])
        .output()
        .expect("box");
    if !wrote.status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!(
            "SKIP: the box could not chown to 999 (no subordinate id range?): {:.300}",
            String::from_utf8_lossy(&wrote.stderr)
        );
        return;
    }
    let pg = data.join("pg");
    if !root {
        assert!(
            std::fs::remove_dir_all(&pg).is_err(),
            "a plain remove took a box user's 0700 tree: the test proves nothing here"
        );
    }
    let ls = kern()
        .args(["unshare", "--", "stat", "-c", "%u"])
        .arg(&pg)
        .output()
        .expect("unshare stat");
    assert_eq!(String::from_utf8_lossy(&ls.stdout).trim(), "999", "{ls:?}");
    let rm = kern()
        .args(["unshare", "--", "rm", "-rf"])
        .arg(&pg)
        .status()
        .expect("unshare rm");
    assert!(
        rm.success() && !pg.exists(),
        "kern unshare -- rm -rf left {}",
        pg.display()
    );
    for code in [0, 7, 121, 122] {
        let st = kern()
            .args(["unshare", "--", "sh", "-c", &format!("exit {code}")])
            .status()
            .expect("unshare sh");
        assert_eq!(st.code(), Some(code), "exit {code} came back as {st:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `kern compose -f -` READS THE FILE FROM STDIN, as `docker compose -f -` does, with the current
/// directory as the project's: its name, and where relative paths start. MEASURED before: "reading -:
/// No such file or directory", then, once read, "project name must not be empty". Offline: `config`.
#[test]
fn compose_reads_the_file_from_stdin_in_the_current_directory() {
    use std::io::Write as _;
    let dir = std::env::temp_dir().join(format!("kern-smoke-cstdin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let proj = dir.join("stdinproj");
    std::fs::create_dir_all(&proj).expect("dir");
    let file = "services:\n  w:\n    image: alpine:3.21\n    environment:\n      X: ${MUST:?MUST not set}\n    volumes: [\"./data:/d\"]\n";
    let config = |must: Option<&str>| {
        let mut c = kern();
        c.current_dir(&proj)
            .env("XDG_CACHE_HOME", dir.join("cache"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .env_remove("MUST")
            .env_remove("COMPOSE_PROJECT_NAME")
            .args(["compose", "-f", "-", "config"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Some(v) = must {
            c.env("MUST", v);
        }
        let mut child = c.spawn().expect("run kern");
        let _ = child
            .stdin
            .take()
            .expect("stdin")
            .write_all(file.as_bytes());
        let out = child.wait_with_output().expect("wait");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    let (ok, _, err) = config(None);
    assert!(
        !ok && err.contains("MUST not set"),
        "the required variable stops it: {err}"
    );
    let (ok, out, err) = config(Some("1"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ok, "the file read from stdin: {err}");
    assert!(
        out.contains("name: stdinproj"),
        "the project is the current directory's: {out}"
    );
    assert!(
        out.contains(&format!("{}/data", proj.display())),
        "./data starts at the current directory: {out}"
    );
}

/// `kern build -` and `-f -` READ STDIN, as `docker build` does: a Dockerfile (empty context), a tar
/// that is the context, or with `-f -` the Dockerfile for a context on disk; both at once refused.
/// MEASURED before: `kern build -t x -` answered "unknown build flag '-'". Offline: `FROM scratch`.
#[test]
fn build_reads_the_dockerfile_or_the_context_from_stdin() {
    use std::io::Write as _;
    let dir = std::env::temp_dir().join(format!("kern-smoke-stdin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ctx")).expect("dir");
    std::fs::write(dir.join("ctx/f"), "x").expect("write");
    std::fs::write(dir.join("ctx/Dockerfile"), "FROM scratch\nCOPY f /f\n").expect("write");
    let build = |args: &[&str], stdin: &[u8]| {
        let mut child = kern()
            .current_dir(&dir)
            .env("XDG_CACHE_HOME", dir.join("cache"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("run kern");
        let _ = child.stdin.take().expect("stdin").write_all(stdin);
        let out = child.wait_with_output().expect("wait");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (ok, said) = build(
        &["build", "-t", "kern-smoke-stdin:1", "-"],
        b"FROM scratch\nLABEL from=stdin\n",
    );
    if said.contains("user namespaces") {
        eprintln!("skip: no user namespaces to build in: {said}");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    assert!(
        ok && said.contains("built 'kern-smoke-stdin:1'"),
        "Dockerfile on stdin:\n{said}"
    );
    let (ok, said) = build(
        &["build", "-t", "kern-smoke-stdin:2", "-f", "-", "ctx"],
        b"FROM scratch\nCOPY f /g\n",
    );
    assert!(
        ok && said.contains("built 'kern-smoke-stdin:2'"),
        "-f - with a context:\n{said}"
    );
    let tar = std::process::Command::new("tar")
        .args(["-czf", "-", "-C"])
        .arg(dir.join("ctx"))
        .arg(".")
        .output()
        .expect("tar");
    let (ok, said) = build(&["build", "-t", "kern-smoke-stdin:3", "-"], &tar.stdout);
    assert!(
        ok && said.contains("built 'kern-smoke-stdin:3'"),
        "a tar.gz context on stdin:\n{said}"
    );
    let (ok, said) = build(&["build", "-t", "kern-smoke-stdin:4", "-f", "-", "-"], b"x");
    assert!(
        !ok && said.contains("both come from stdin"),
        "both from stdin:\n{said}"
    );
    let left = std::fs::read_dir(dir.join("cache/kern/build-stdin"))
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(left, 0, "the stdin copies must be removed after the build");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Start a detached container named `name`; `false`, with the reason printed, where none can start.
fn started(name: &str, more: &[&str], cmd: &[&str]) -> bool {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return false;
    }
    let out = kern()
        .args(["run", "-d", "--name", name])
        .args(more)
        .arg("alpine:latest")
        .args(cmd)
        .output()
        .expect("run kern");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    true
}

/// `kern inspect` shows the process cap a container holds when nobody asked for one: `-` said it
/// had none, while its cgroup held 512.
#[test]
fn inspect_shows_the_process_cap_nobody_asked_for() {
    let name = format!("capseen-{}", std::process::id());
    if !started(&name, &["--rm"], &["sleep", "30"]) {
        return;
    }
    let said = |args: &[&str]| {
        let out = kern().args(args).output().expect("run kern");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let stats = said(&["stats", "--json", &name]);
    let sheet = said(&["inspect", &name]);
    let _ = kern().args(["stop", "--timeout", "0", &name]).output();
    let held = stats
        .split("\"pids_limit\":")
        .nth(1)
        .and_then(|r| r.split(&[',', '}'][..]).next())
        .expect("pids_limit in stats")
        .to_string();
    if held == "null" {
        eprintln!("SKIP: no process cap is held on this host");
        return;
    }
    let row = sheet
        .lines()
        .find(|l| l.starts_with("pids-cap"))
        .expect("a pids-cap row");
    assert!(row.ends_with(&format!(" {held}")), "{row}, held {held}");
}

/// A container that ended and is kept is what somebody inspects to see why: `kern ps -a` lists it, so
/// `kern inspect` shows it, with its exit code. The exit record of the same run answered first, and
/// refused.
#[test]
fn inspect_shows_a_kept_container_that_exited() {
    let name = format!("keptseen-{}", std::process::id());
    if !started(&name, &["--keep"], &["sh", "-c", "exit 3"]) {
        return;
    }
    let _ = kern().args(["wait", &name]).output().expect("run kern");
    let text = kern().args(["inspect", &name]).output().expect("run kern");
    let json = kern()
        .args(["inspect", "--json", &name])
        .output()
        .expect("run kern");
    let _ = kern().args(["rm", &name]).output();
    let said = String::from_utf8_lossy(&text.stdout).into_owned();
    assert!(
        text.status.success() && said.contains("exit 3"),
        "{said}{}",
        String::from_utf8_lossy(&text.stderr)
    );
    assert!(json.status.success() && !json.stdout.is_empty());
}

/// `kern exec` of a program that is not there names it, with a way on, and keeps Docker's 127.
#[test]
fn exec_names_the_program_that_is_not_there() {
    let name = format!("execgone-{}", std::process::id());
    if !started(&name, &["--rm"], &["sleep", "30"]) {
        return;
    }
    let out = kern()
        .args(["exec", &name, "nosuch"])
        .output()
        .expect("run kern");
    let _ = kern().args(["stop", "--timeout", "0", &name]).output();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(127), "{err}");
    assert!(err.contains("cannot start 'nosuch'"), "{err}");
    assert!(err.contains("hint: ") && !err.contains("execvp"), "{err}");
}

/// A `kern` with an image cache of its own, holding `images` by name only: enough for what is said
/// about them, on any host.
fn with_cache(tag: &str, images: &[(&str, &str)]) -> (std::path::PathBuf, Command) {
    let root = std::env::temp_dir().join(format!("kern-{tag}-{}", std::process::id()));
    let dir = root.join("kern/images");
    std::fs::create_dir_all(&dir).expect("cache");
    let _ = Command::new("chmod")
        .arg("-R")
        .arg("700")
        .arg(&root)
        .status();
    for (stem, name) in images {
        std::fs::create_dir_all(dir.join(stem)).expect("image");
        std::fs::write(dir.join(stem).join("f"), vec![b'x'; 4096]).expect("file");
        std::fs::write(dir.join(format!("{stem}.ok")), name).expect("ok");
    }
    let mut cmd = kern();
    cmd.env("XDG_CACHE_HOME", &root);
    (root, cmd)
}

/// The total under a filtered `kern images` is of the whole cache, and says so.
#[test]
fn a_filtered_image_list_says_what_its_total_is_of() {
    let (root, mut cmd) = with_cache(
        "imgtotal",
        &[("aa-1", "aa:1"), ("bb-1", "bb:1"), ("bb-2", "bb:2")],
    );
    let out = cmd.args(["images", "aa"]).output().expect("run kern");
    let _ = std::fs::remove_dir_all(&root);
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(said.contains("1 of 3 images; all 3, "), "{said}");
}

/// `kern load` of a file that is missing or no archive names the file, and does not speak of a login.
#[test]
fn load_names_the_file_it_could_not_read() {
    let (root, _) = with_cache("loadname", &[]);
    let text = root.join("f.txt");
    std::fs::write(&text, "not an archive\n").expect("file");
    for file in [root.join("nope.tar"), text] {
        let file = file.display().to_string();
        let out = kern()
            .env("XDG_CACHE_HOME", &root)
            .args(["load", "-i", &file])
            .output()
            .expect("run kern");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success());
        assert!(err.contains(&format!("load {file}: ")), "{err}");
        assert!(err.contains("kern save") && !err.contains("login"), "{err}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// `kern save` with nowhere to write but the terminal says what to type, in kern's words and not
/// `tar`'s, and before it reads the image.
#[test]
fn save_to_a_terminal_says_where_to_write() {
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut m, mut s) = (0, 0);
    // SAFETY: two out-parameters this frame owns; no name, no settings.
    let rc = unsafe {
        libc::openpty(
            &mut m,
            &mut s,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if rc != 0 {
        eprintln!("SKIP: no pseudo-terminal here");
        return;
    }
    // SAFETY: fresh descriptors from openpty, each owned once.
    let (_master, slave) = unsafe { (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s)) };
    let (root, mut cmd) = with_cache("savetty", &[("aa-1", "aa:1")]);
    let out = cmd
        .args(["save", "aa:1"])
        .stdout(std::process::Stdio::from(slave))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(std::process::Child::wait_with_output)
        .expect("run kern");
    let _ = std::fs::remove_dir_all(&root);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success());
    assert!(err.contains("`kern save aa:1 -o image.tar`"), "{err}");
    assert!(!err.contains("hint:") && !err.contains("tar:"), "{err}");
}

/// `kern gc --images` takes the images nobody uses and leaves the others whole: a running container
/// still runs programs from its image, a stopped one starts again, one built on another keeps both.
/// The whole cache went, and `kern exec` in a running container found no program at all.
#[test]
fn gc_images_keeps_what_containers_use() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let (root, _) = with_cache("gcuse", &[]);
    let me = std::process::id();
    // Its own cache, data and runtime directory: `gc` cleans all three.
    let run = |args: &[&str]| {
        let out = kern()
            .env("XDG_CACHE_HOME", root.join("c"))
            .env("XDG_DATA_HOME", root.join("d"))
            .env("XDG_RUNTIME_DIR", root.join("r"))
            .args(args)
            .output()
            .expect("run kern");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), said)
    };
    for d in ["c", "d", "r", "ctx"] {
        std::fs::create_dir_all(root.join(d)).expect("dir");
        let _ = Command::new("chmod").arg("700").arg(root.join(d)).status();
    }
    let must = |args: &[&str]| {
        let (ok, said) = run(args);
        assert!(ok, "{args:?}: {said}");
        said
    };
    let tar = root.join("a.tar").display().to_string();
    let saved = kern()
        .args(["save", "alpine:latest", "-o", &tar])
        .output()
        .expect("run kern");
    assert!(saved.status.success());
    must(&["load", "-i", &tar]);
    for name in ["used:1", "stopped:1", "unused:1", "base:1"] {
        must(&["tag", "alpine:latest", name]);
    }
    let ctx = root.join("ctx");
    std::fs::write(ctx.join("f"), "x").expect("file");
    std::fs::write(ctx.join("Dockerfile"), "FROM base:1\nCOPY f /f\n").expect("file");
    must(&["build", "-t", "built:1", &ctx.display().to_string()]);
    let (live, stopped, built) = (
        format!("gc-live-{me}"),
        format!("gc-stopped-{me}"),
        format!("gc-built-{me}"),
    );
    must(&["run", "-d", "--name", &live, "used:1", "sleep", "60"]);
    must(&["run", "-d", "--name", &built, "built:1", "sleep", "60"]);
    must(&["run", "--name", &stopped, "stopped:1", "true"]);

    let said = must(&["gc", "--images"]);
    let left = must(&["images"]);
    let alive = [
        run(&["exec", &live, "find", "/usr", "-name", "apk*"]),
        run(&["exec", &built, "cat", "/f", "/etc/alpine-release"]),
        run(&["start", &stopped]),
    ];
    for name in [&live, &built, &stopped] {
        let _ = run(&["rm", "-f", name]);
    }
    // With no container left the cache goes whole, as it always did.
    let (all_ok, all) = run(&["gc", "--images"]);
    let none = run(&["images"]).1;
    let _ = std::fs::remove_dir_all(&root);

    for (ok, why) in &alive {
        assert!(ok, "after gc --images: {why}\ngc said: {said}");
    }
    for gone in ["unused:1", "alpine:latest"] {
        assert!(!left.contains(gone), "{gone} stayed: {left}");
    }
    for (kept, holder) in [
        ("used:1", &live),
        ("stopped:1", &stopped),
        ("built:1", &built),
    ] {
        assert!(left.contains(kept), "{kept} is gone: {left}");
        assert!(
            said.contains(&format!("kept {kept}: container '{holder}' uses it")),
            "{said}"
        );
    }
    assert!(said.contains("kept base:1: container '"), "{said}");
    assert!(all_ok && all.contains("reclaimed the image cache"), "{all}");
    assert!(none.contains("no images cached yet"), "{none}");
}

/// A cache, data and two runtime directories of its own, with `alpine:latest` in, and `kern` run there:
/// `run(which runtime dir, KERN_BUILD_FLAT, args)`.
type OwnKern = Box<dyn Fn(&str, bool, &[&str]) -> (bool, String) + Sync>;
fn own_kern_with_alpine(tag: &str) -> (std::path::PathBuf, OwnKern) {
    let (root, _) = with_cache(tag, &[]);
    for d in ["c", "d", "r", "r2", "ctx"] {
        std::fs::create_dir_all(root.join(d)).expect("dir");
        let _ = Command::new("chmod").arg("700").arg(root.join(d)).status();
    }
    let tar = root.join("a.tar").display().to_string();
    let saved = kern()
        .args(["save", "alpine:latest", "-o", &tar])
        .output()
        .expect("run kern");
    assert!(saved.status.success());
    let at = root.clone();
    let run = move |runtime: &str, flat: bool, args: &[&str]| {
        let mut c = kern();
        if flat {
            c.env("KERN_BUILD_FLAT", "1");
        }
        let out = c
            .env("XDG_CACHE_HOME", at.join("c"))
            .env("XDG_DATA_HOME", at.join("d"))
            .env("XDG_RUNTIME_DIR", at.join(runtime))
            .args(args)
            .output()
            .expect("run kern");
        let said = [out.stdout, out.stderr].map(|o| String::from_utf8_lossy(&o).into_owned());
        (out.status.success(), said.concat())
    };
    assert!(run("r", false, &["load", "-i", &tar]).0);
    (root, Box::new(run))
}

/// A running container keeps its files when its tag is rebuilt and `kern gc` runs, layered or flat, and
/// when the `gc --images` is of another runtime directory. The build emptied the flat image's
/// directories, `gc` the replaced layers', and the other directory's containers were in no list.
#[test]
fn a_running_container_keeps_its_files_when_its_tag_is_rebuilt() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let (root, run) = own_kern_with_alpine("gcrebuilt");
    let ctx = root.join("ctx").display().to_string();
    let build = |flat: bool, tag: &str, version: &str| {
        std::fs::write(
            root.join("ctx/Dockerfile"),
            format!("FROM alpine:latest\nRUN mkdir /d && touch /d/{version}\n"),
        )
        .expect("file");
        let (ok, said) = run("r", flat, &["build", "-t", tag, &ctx]);
        assert!(ok, "{said}");
    };
    let me = std::process::id();
    let boxes: Vec<_> = [(false, "r"), (true, "r"), (false, "r2"), (true, "r2")]
        .into_iter()
        .map(|(flat, rt)| {
            let tag = format!("app{}{rt}:1", u8::from(flat));
            build(flat, &tag, "one");
            let name = format!("gcre{}{rt}-{me}", u8::from(flat));
            let up = run(
                rt,
                false,
                &["box", &name, "-d", "--image", &tag, "--", "sleep", "60"],
            );
            // Rebuilt, in this runtime directory; in the other, only this one's `gc` is at work.
            if rt == "r" {
                build(flat, &tag, "two");
            }
            (name, rt, up)
        })
        .collect();
    let said = [
        run("r", false, &["gc"]).1,
        run("r", false, &["gc", "--images"]).1,
    ];
    let seen: Vec<_> = boxes
        .iter()
        .map(|(name, rt, _)| run(rt, false, &["exec", name, "ls", "/d"]))
        .collect();
    for (name, rt, _) in &boxes {
        let _ = run(rt, false, &["stop", "-t", "0", name]);
    }
    let _ = run("r", false, &["gc", "--images"]);
    let left = root.join("c/kern/images").exists();
    let _ = std::fs::remove_dir_all(&root);
    for ((name, _, up), (ok, files)) in boxes.iter().zip(&seen) {
        assert!(up.0, "{name}: {}", up.1);
        assert!(
            *ok && files.trim() == "one",
            "{name}: {files}\ngc said: {said:?}"
        );
    }
    assert!(
        !left,
        "with no container left, gc --images leaves the cache"
    );
}

/// Kept containers of many images on ONE base, started together, all keep that base: each made the
/// base's copy (its pin) while another was at it, cleared the half made one, and a later `kern start`
/// asked a registry for `kern-pin/<id>`.
#[test]
fn containers_started_together_all_keep_their_common_base() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    const N: usize = 12;
    let (root, run) = own_kern_with_alpine("pinrace");
    let me = std::process::id();
    let ctx = root.join("ctx").display().to_string();
    for i in 0..N {
        std::fs::write(
            root.join("ctx/Dockerfile"),
            format!("FROM alpine:latest\nCMD [\"echo\", \"{i}\"]\n"),
        )
        .expect("file");
        let (ok, said) = run("r", false, &["build", "-t", &format!("many{i}:1"), &ctx]);
        assert!(ok, "{said}");
    }
    let name = |i: usize| format!("pinrace{i}-{me}");
    std::thread::scope(|s| {
        for i in 0..N {
            let run = &run;
            s.spawn(move || {
                run(
                    "r",
                    false,
                    &["run", "--name", &name(i), &format!("many{i}:1")],
                )
            });
        }
    });
    // The pins are made beside the containers: until all of them are there, or ten seconds.
    let images = root.join("c/kern/images");
    let pins = || -> Vec<String> {
        std::fs::read_dir(&images)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("kern-pin_"))
            .collect()
    };
    let built = |all: &[String]| -> Vec<String> {
        all.iter()
            .filter_map(|n| n.strip_suffix(".layers"))
            .filter(|n| all.contains(&format!("{n}.ok")))
            .map(str::to_string)
            .collect()
    };
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while built(&pins()).len() < N && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let all = pins();
    let bases: Vec<String> = built(&all)
        .iter()
        .map(|n| std::fs::read_to_string(images.join(format!("{n}.layers"))).unwrap_or_default())
        .map(|b| b.lines().next().unwrap_or_default().replace('/', "_"))
        .collect();
    let again: Vec<_> = (0..N)
        .map(|i| run("r", false, &["start", &name(i)]))
        .collect();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(bases.len(), N, "a pin for each: {all:?}");
    for base in &bases {
        let whole = |n: &&String| n.starts_with(base) && n.ends_with(".ok");
        assert!(
            base.starts_with("kern-pin_") && all.iter().any(|n| whole(&n)),
            "the base {base:?} is not kept: {all:?}"
        );
    }
    for (ok, said) in &again {
        assert!(ok, "{said}");
    }
}

/// Removing another image does not take the layers of a build that is running: no manifest names them
/// yet, and the build died with "/lock: No such file or directory" (measured, 6 of 6).
#[test]
fn rmi_beside_a_build_leaves_the_layers_it_has_made() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let (root, run) = own_kern_with_alpine("rmibuild");
    let ctx = root.join("ctx").display().to_string();
    std::fs::write(root.join("ctx/x"), "x").expect("file");
    std::fs::write(
        root.join("ctx/Dockerfile"),
        "FROM alpine:latest\nCOPY x /lock\nRUN sleep 2; echo q > /q\nRUN cat /lock\n",
    )
    .expect("file");
    assert!(run("r", false, &["tag", "alpine:latest", "other:1"]).0);
    let layers = root.join("c/kern/images/L");
    let (built, removed) = std::thread::scope(|s| {
        let build = s.spawn(|| run("r", false, &["build", "--no-cache", "-t", "app:1", &ctx]));
        // Until the COPY's layer is there (its sentinel), or the build ended.
        let made = || {
            std::fs::read_dir(&layers).is_ok_and(|d| {
                d.flatten()
                    .any(|e| e.file_name().to_string_lossy().ends_with(".ok"))
            })
        };
        while !made() && !build.is_finished() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // Of another runtime directory, which must see the build as well.
        let removed = run("r2", false, &["rmi", "other:1"]);
        (build.join().expect("build"), removed)
    });
    let _ = std::fs::remove_dir_all(&root);
    assert!(removed.0, "{}", removed.1);
    assert!(built.0, "{}", built.1);
}

/// An image that a start, or a build, has asked for and not mounted yet is in use: neither `gc
/// --images` nor `rmi -f` takes it, no layer is swept meanwhile, and all of it goes once they ended.
#[test]
fn gc_leaves_what_a_start_or_a_build_on_its_way_needs() {
    if let Some(why) = no_box_here() {
        eprintln!("SKIP: no box can start here: {why:.300}");
        return;
    }
    let (root, run) = own_kern_with_alpine("gcway");
    let images = root.join("c/kern/images");
    // A claim as a live process writes it: its pid and start time, then the images.
    let me = std::process::id();
    let stat = std::fs::read_to_string("/proc/self/stat").expect("stat");
    let began = stat[stat.rfind(')').expect("comm") + 2..]
        .split(' ')
        .nth(19)
        .expect("starttime");
    let layer = images.join("L/0123456789abcdef0123456789abcdef");
    let _ = run("r", false, &["ps"]);
    let claims = root.join("r/kern/claims");
    std::fs::create_dir_all(&claims).expect("dir");
    let mut seen = Vec::new();
    for claim in [claims.join("web"), images.join(format!(".claim-{me}"))] {
        assert!(run("r", false, &["tag", "alpine:latest", "wanted:1"]).0);
        std::fs::create_dir_all(&layer).expect("dir");
        std::fs::write(&claim, format!("{me} {began} wanted:1\n")).expect("claim");
        let forced = run("r", false, &["rmi", "-f", "wanted:1"]);
        let said = run("r", false, &["gc", "--images"]).1;
        let left = run("r", false, &["images"]).1;
        let kept_layer = layer.exists();
        if claim.exists() {
            std::fs::remove_file(&claim).expect("claim");
        }
        let swept = run("r", false, &["gc"]).1;
        seen.push((forced, said, left, kept_layer, layer.exists(), swept));
        let tar = root.join("a.tar").display().to_string();
        let _ = run("r", false, &["load", "-i", &tar]);
    }
    let _ = std::fs::remove_dir_all(&root);
    for (forced, said, left, kept_layer, stays, swept) in seen {
        assert!(
            !forced.0 && forced.1.contains("cannot be forced"),
            "{}",
            forced.1
        );
        assert!(left.contains("wanted:1"), "gone: {left}\ngc said: {said}");
        assert!(!left.contains("alpine:latest"), "unused, stayed: {left}");
        assert!(kept_layer, "a layer went under a start or a build: {said}");
        assert!(!stays, "nobody's layer stayed: {swept}");
    }
}

/// An image a STOPPED container uses goes only with `-f`, and the refusal says so.
#[test]
fn rmi_forces_only_the_image_of_a_stopped_container() {
    let tag = format!("kern-smoke-rmikept:{}", std::process::id());
    let name = format!("rmikept-{}", std::process::id());
    if !started(&format!("{name}-probe"), &["--rm"], &["true"]) {
        return;
    }
    let run = |args: &[&str]| {
        let out = kern().args(args).output().expect("run kern");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), err)
    };
    assert!(run(&["tag", "alpine:latest", &tag]).0);
    let (ran, why) = run(&["run", "--name", &name, &tag, "true"]);
    let (removed, said) = run(&["rmi", &tag]);
    let (forced, forced_said) = run(&["rmi", "-f", &tag]);
    let _ = run(&["rm", &name]);
    assert!(ran, "{why}");
    assert!(!removed && said.contains("(must force)"), "{said}");
    assert!(said.contains(&format!("`kern rm {name}`")), "{said}");
    assert!(forced, "{forced_said}");
}

/// `kern build rm` of what is not there fails, and `--pull never` says how to get the image.
#[test]
fn what_is_not_there_is_an_error_with_its_remedy() {
    let out = kern()
        .args(["build", "rm", "no-such-build"])
        .output()
        .expect("run kern");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("no build 'no-such-build'"), "{said}");

    let image = "kern-smoke-absent:1";
    let out = kern()
        .args(["run", "--rm", "--pull", "never", image, "true"])
        .output()
        .expect("run kern");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains(&format!("`kern pull {image}`")), "{said}");
    assert!(
        !said.contains("sentinel") && !said.contains("kern login"),
        "{said}"
    );
}
